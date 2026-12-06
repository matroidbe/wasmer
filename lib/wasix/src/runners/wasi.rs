//! WebC container support for running WASI modules

use std::{collections::HashMap, path::PathBuf, sync::Arc};

use anyhow::{Context, Error};
use tracing::Instrument;
use virtual_fs::{ArcBoxFile, FileSystem, VirtualFile};
use wasmer::{Engine, Module};
use wasmer_types::ModuleHash;
use webc::metadata::{Command, annotations::Wasi};

#[cfg(feature = "journal")]
use crate::journal::{DynJournal, DynReadableJournal, SnapshotTrigger};
#[cfg(all(feature = "ctrlc", any(unix, windows)))]
use crate::os::task::HostLifecycleSupervisor;
use crate::{
    Runtime, WasiEnvBuilder, WasiError, WasiRuntimeError,
    bin_factory::BinaryPackage,
    capabilities::Capabilities,
    os::task::{TaskJoinHandle, terminate_and_reap_abandoned_task},
    runners::{MappedDirectory, MountedDirectory, wasi_common::CommonWasiOptions},
    runtime::task_manager::VirtualTaskManagerExt,
    state::{PreinitializedMemoryImageHandle, PreinitializedMemoryImageMode},
};
use wasmer_wasix_types::wasi::{ExitCode, Signal};

use super::wasi_common::{
    ExistingMountConflictBehavior, MAPPED_CURRENT_DIR_DEFAULT_PATH, MappedCommand,
};

/// Owns a spawned root until its authoritative completion has been observed.
///
/// The admitted watcher future can still be canceled or panic after guest
/// spawn. A plain `TaskJoinHandle` drop does not terminate anything, so this
/// guard transfers every abnormal path to an independent, non-Tokio reaper.
struct RootTaskLifecycleGuard {
    task: Option<TaskJoinHandle>,
}

impl RootTaskLifecycleGuard {
    fn new(task: TaskJoinHandle) -> Self {
        Self { task: Some(task) }
    }

    fn task(&self) -> &TaskJoinHandle {
        self.task
            .as_ref()
            .expect("armed root lifecycle guard has no task")
    }

    async fn wait_finished(mut self) -> Result<ExitCode, Arc<WasiRuntimeError>> {
        let result = self
            .task
            .as_mut()
            .expect("armed root lifecycle guard has no task")
            .wait_finished()
            .await;
        // Authoritative terminal status was observed; disarm the hot path so
        // normal completion never creates a reaper thread.
        self.task.take();
        result
    }

    async fn terminate_and_reap(mut self, bind_error: Error) -> Error {
        let result = terminate_root_after_lifecycle_bind_failure(
            self.task
                .as_mut()
                .expect("armed root lifecycle guard has no task"),
            bind_error,
        )
        .await;
        self.task.take();
        result
    }
}

impl Drop for RootTaskLifecycleGuard {
    fn drop(&mut self) {
        if let Some(task) = self.task.take() {
            terminate_and_reap_abandoned_task(task, "wasmer-root-reaper", "root task", None, None);
        }
    }
}

async fn terminate_root_after_lifecycle_bind_failure(
    task: &mut TaskJoinHandle,
    bind_error: Error,
) -> Error {
    let signal_error = task.send_signal(Signal::Sigkill).err();
    let completion = task.wait_finished().await;
    let cleanup = match (signal_error, completion) {
        (None, Ok(code)) => format!(
            "root task terminated and reaped with exit code {}",
            code.raw()
        ),
        (None, Err(error)) => format!("root task terminated and reaped with error: {error}"),
        (Some(signal_error), Ok(code)) => format!(
            "root task finished and was reaped with exit code {} after SIGKILL delivery failed: {signal_error}",
            code.raw()
        ),
        (Some(signal_error), Err(error)) => format!(
            "root task finished and was reaped with error {error} after SIGKILL delivery failed: {signal_error}"
        ),
    };
    bind_error.context(cleanup)
}

/// Spawn, optionally bind, and join one root inside a single admitted future.
///
/// Keeping `spawn_root` inside this async function is deliberate: constructing
/// the future has no guest-side effects. A task manager that rejects (or
/// panics during) `spawn_and_block_on` admission drops this future without
/// creating a root that has no waiter.
async fn spawn_and_wait_for_root<Spawn, Bind>(
    spawn_root: Spawn,
    bind_root: Bind,
) -> Result<Result<ExitCode, Arc<WasiRuntimeError>>, Error>
where
    Spawn: FnOnce() -> Result<TaskJoinHandle, Error>,
    Bind: FnOnce(&TaskJoinHandle) -> Result<(), Error>,
{
    let task_handle = spawn_root()?;
    let root = RootTaskLifecycleGuard::new(task_handle);
    if let Err(bind_error) = bind_root(root.task()) {
        return Err(root.terminate_and_reap(bind_error).await);
    }
    Ok(root.wait_finished().await)
}

#[derive(Debug, Default, Clone)]
pub struct WasiRunner {
    wasi: CommonWasiOptions,
    stdin: Option<ArcBoxFile>,
    stdout: Option<ArcBoxFile>,
    stderr: Option<ArcBoxFile>,
    sealed_modules: HashMap<String, (ModuleHash, Option<PreinitializedMemoryImageHandle>)>,
    preinitialized_memory_image: Option<PreinitializedMemoryImageMode>,
    #[cfg(all(feature = "ctrlc", any(unix, windows)))]
    host_lifecycle_supervisor: Option<Arc<HostLifecycleSupervisor>>,
}

pub enum PackageOrHash<'a> {
    Package(&'a BinaryPackage),
    Hash(ModuleHash),
}

pub enum RuntimeOrEngine {
    Runtime(Arc<dyn Runtime + Send + Sync>),
    Engine(Engine),
}

impl WasiRunner {
    /// Constructs a new `WasiRunner`.
    pub fn new() -> Self {
        WasiRunner::default()
    }

    /// Returns the current entry function for this `WasiRunner`
    pub fn entry_function(&self) -> Option<String> {
        self.wasi.entry_function.clone()
    }

    /// Builder method to set the name of the entry function for this `WasiRunner`
    pub fn with_entry_function<S>(&mut self, entry_function: S) -> &mut Self
    where
        S: Into<String>,
    {
        self.wasi.entry_function = Some(entry_function.into());
        self
    }

    /// Returns the current arguments for this `WasiRunner`
    pub fn get_args(&self) -> Vec<String> {
        self.wasi.args.clone()
    }

    /// Builder method to provide CLI args to the runner
    pub fn with_args<A, S>(&mut self, args: A) -> &mut Self
    where
        A: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.wasi.args = args.into_iter().map(|s| s.into()).collect();
        self
    }

    /// Builder method to provide environment variables to the runner.
    pub fn with_env(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.wasi.env.insert(key.into(), value.into());
        self
    }

    pub fn with_envs<I, K, V>(&mut self, envs: I) -> &mut Self
    where
        I: IntoIterator<Item = (K, V)>,
        K: Into<String>,
        V: Into<String>,
    {
        for (key, value) in envs {
            self.wasi.env.insert(key.into(), value.into());
        }
        self
    }

    pub fn with_forward_host_env(&mut self, forward: bool) -> &mut Self {
        self.wasi.forward_host_env = forward;
        self
    }

    pub fn with_mapped_directories<I, D>(&mut self, dirs: I) -> &mut Self
    where
        I: IntoIterator<Item = D>,
        D: Into<MappedDirectory>,
    {
        self.with_mounted_directories(dirs.into_iter().map(Into::into).map(MountedDirectory::from))
    }

    pub fn with_home_mapped(&mut self, is_home_mapped: bool) -> &mut Self {
        self.wasi.is_home_mapped = is_home_mapped;
        self
    }

    pub fn with_mounted_directories<I, D>(&mut self, dirs: I) -> &mut Self
    where
        I: IntoIterator<Item = D>,
        D: Into<MountedDirectory>,
    {
        self.wasi.mounts.extend(dirs.into_iter().map(Into::into));
        self
    }

    /// Mount a [`FileSystem`] instance at a particular location.
    pub fn with_mount(&mut self, dest: String, fs: Arc<dyn FileSystem + Send + Sync>) -> &mut Self {
        self.wasi.mounts.push(MountedDirectory { guest: dest, fs });
        self
    }

    pub fn with_existing_mount_conflict_behavior(
        &mut self,
        behavior: ExistingMountConflictBehavior,
    ) -> &mut Self {
        self.wasi.existing_mount_conflict_behavior = behavior;
        self
    }

    /// Override the directory the WASIX instance will start in.
    pub fn with_current_dir(&mut self, dir: impl Into<PathBuf>) -> &mut Self {
        self.wasi.current_dir = Some(dir.into());
        self
    }

    /// Add a package that should be available to the instance at runtime.
    pub fn with_injected_package(&mut self, pkg: BinaryPackage) -> &mut Self {
        self.wasi.injected_packages.push(pkg);
        self
    }

    /// Add packages that should be available to the instance at runtime.
    pub fn with_injected_packages(
        &mut self,
        packages: impl IntoIterator<Item = BinaryPackage>,
    ) -> &mut Self {
        self.wasi.injected_packages.extend(packages);
        self
    }

    pub fn with_mapped_host_command(
        &mut self,
        alias: impl Into<String>,
        target: impl Into<String>,
    ) -> &mut Self {
        self.wasi.mapped_host_commands.push(MappedCommand {
            alias: alias.into(),
            target: target.into(),
        });
        self
    }

    pub fn with_mapped_host_commands(
        &mut self,
        commands: impl IntoIterator<Item = MappedCommand>,
    ) -> &mut Self {
        self.wasi.mapped_host_commands.extend(commands);
        self
    }

    pub fn capabilities_mut(&mut self) -> &mut Capabilities {
        &mut self.wasi.capabilities
    }

    pub fn with_capabilities(&mut self, capabilities: Capabilities) -> &mut Self {
        self.wasi.capabilities = capabilities;
        self
    }

    /// Registers an immutable guest executable for every process spawned by
    /// this runner. A non-empty registry closes executable lookup: paths not
    /// present in it are denied before consulting the guest filesystem.
    pub fn with_sealed_module(
        &mut self,
        guest_path: impl Into<String>,
        module_hash: ModuleHash,
        preinitialized_memory_image: Option<PreinitializedMemoryImageHandle>,
    ) -> &mut Self {
        self.sealed_modules.insert(
            guest_path.into(),
            (module_hash, preinitialized_memory_image),
        );
        self
    }

    /// Applies or captures a preinitialized memory image for only the initial
    /// module executed by this runner. Exec aliases carry their own sealed
    /// image through the immutable executable registry.
    pub fn with_preinitialized_memory_image(
        &mut self,
        image: PreinitializedMemoryImageMode,
    ) -> &mut Self {
        self.preinitialized_memory_image = Some(image);
        self
    }

    /// Routes this runner's single root task through an already-installed,
    /// process-scoped host lifecycle supervisor.
    ///
    /// `WasiRunner` never installs host signal dispositions itself. Embedders
    /// therefore retain host policy by default, while a process owner such as
    /// the CLI can opt in before any guest is scheduled.
    #[cfg(all(feature = "ctrlc", any(unix, windows)))]
    pub fn with_host_lifecycle_supervisor(
        &mut self,
        supervisor: Arc<HostLifecycleSupervisor>,
    ) -> &mut Self {
        self.host_lifecycle_supervisor = Some(supervisor);
        self
    }

    #[cfg(feature = "journal")]
    pub fn with_snapshot_trigger(&mut self, on: SnapshotTrigger) -> &mut Self {
        self.wasi.snapshot_on.push(on);
        self
    }

    #[cfg(feature = "journal")]
    pub fn with_default_snapshot_triggers(&mut self) -> &mut Self {
        for on in crate::journal::DEFAULT_SNAPSHOT_TRIGGERS {
            if !self.has_snapshot_trigger(on) {
                self.with_snapshot_trigger(on);
            }
        }
        self
    }

    #[cfg(feature = "journal")]
    pub fn has_snapshot_trigger(&self, on: SnapshotTrigger) -> bool {
        self.wasi.snapshot_on.contains(&on)
    }

    #[cfg(feature = "journal")]
    pub fn with_snapshot_interval(&mut self, period: std::time::Duration) -> &mut Self {
        if !self.has_snapshot_trigger(SnapshotTrigger::PeriodicInterval) {
            self.with_snapshot_trigger(SnapshotTrigger::PeriodicInterval);
        }
        self.wasi.snapshot_interval.replace(period);
        self
    }

    #[cfg(feature = "journal")]
    pub fn with_stop_running_after_snapshot(&mut self, stop_running: bool) -> &mut Self {
        self.wasi.stop_running_after_snapshot = stop_running;
        self
    }

    #[cfg(feature = "journal")]
    pub fn with_read_only_journal(&mut self, journal: Arc<DynReadableJournal>) -> &mut Self {
        self.wasi.read_only_journals.push(journal);
        self
    }

    #[cfg(feature = "journal")]
    pub fn with_writable_journal(&mut self, journal: Arc<DynJournal>) -> &mut Self {
        self.wasi.writable_journals.push(journal);
        self
    }

    pub fn with_skip_stdio_during_bootstrap(&mut self, skip: bool) -> &mut Self {
        self.wasi.skip_stdio_during_bootstrap = skip;
        self
    }

    pub fn with_stdin(&mut self, stdin: Box<dyn VirtualFile + Send + Sync>) -> &mut Self {
        self.stdin = Some(ArcBoxFile::new(stdin));
        self
    }

    pub fn with_stdout(&mut self, stdout: Box<dyn VirtualFile + Send + Sync>) -> &mut Self {
        self.stdout = Some(ArcBoxFile::new(stdout));
        self
    }

    pub fn with_stderr(&mut self, stderr: Box<dyn VirtualFile + Send + Sync>) -> &mut Self {
        self.stderr = Some(ArcBoxFile::new(stderr));
        self
    }

    fn ensure_tokio_runtime() -> Option<tokio::runtime::Runtime> {
        #[cfg(feature = "sys-thread")]
        {
            if tokio::runtime::Handle::try_current().is_ok() {
                return None;
            }

            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .expect(
                    "Failed to build a multi-threaded tokio runtime. This is necessary \
                for WASIX to work. You can provide a tokio runtime by building one \
                yourself and entering it before using WasiRunner.",
                );
            Some(rt)
        }

        #[cfg(not(feature = "sys-thread"))]
        {
            None
        }
    }

    pub fn with_asynchronous_threading(
        &mut self,
        enable_asynchronous_threading: bool,
    ) -> &mut Self {
        self.wasi
            .capabilities
            .threading
            .enable_asynchronous_threading = enable_asynchronous_threading;
        self
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub fn prepare_webc_env(
        &self,
        program_name: &str,
        wasi: &Wasi,
        pkg_or_hash: PackageOrHash,
        runtime_or_engine: RuntimeOrEngine,
        root_fs: Option<crate::fs::WasiFsRoot>,
    ) -> Result<WasiEnvBuilder, anyhow::Error> {
        let mut builder = WasiEnvBuilder::new(program_name);

        match runtime_or_engine {
            RuntimeOrEngine::Runtime(runtime) => {
                builder.set_runtime(runtime);
            }
            RuntimeOrEngine::Engine(engine) => {
                builder.set_engine(engine);
            }
        }

        let container_mounts = match pkg_or_hash {
            PackageOrHash::Package(pkg) => {
                builder.add_webc(pkg.clone());
                builder.set_module_hash(pkg.hash());
                builder.include_packages(pkg.package_ids.clone());

                pkg.package_mounts.as_deref()
            }
            PackageOrHash::Hash(hash) => {
                builder.set_module_hash(hash);
                None
            }
        };

        if self.wasi.is_home_mapped {
            builder.set_current_dir(MAPPED_CURRENT_DIR_DEFAULT_PATH);
        }

        if let Some(current_dir) = &self.wasi.current_dir {
            builder.set_current_dir(current_dir.clone());
        }

        if let Some(cwd) = &wasi.cwd {
            builder.set_current_dir(cwd);
        }

        self.wasi
            .prepare_webc_env(&mut builder, container_mounts, wasi, root_fs)?;

        if let Some(stdin) = &self.stdin {
            builder.set_stdin(Box::new(stdin.clone()));
        }
        if let Some(stdout) = &self.stdout {
            builder.set_stdout(Box::new(stdout.clone()));
        }
        if let Some(stderr) = &self.stderr {
            builder.set_stderr(Box::new(stderr.clone()));
        }

        Ok(builder)
    }

    pub fn run_wasm(
        &self,
        runtime_or_engine: RuntimeOrEngine,
        program_name: &str,
        module: Module,
        module_hash: ModuleHash,
    ) -> Result<(), Error> {
        // Just keep the runtime and enter guard alive until we're done running the module
        let tokio_runtime = Self::ensure_tokio_runtime();
        let _guard = tokio_runtime.as_ref().map(|rt| rt.enter());

        let runner = self.clone();

        let wasi = webc::metadata::annotations::Wasi::new(program_name);

        let mut builder = runner.prepare_webc_env(
            program_name,
            &wasi,
            PackageOrHash::Hash(module_hash),
            runtime_or_engine,
            None,
        )?;

        for (guest_path, (module_hash, image)) in &runner.sealed_modules {
            builder.add_sealed_module(guest_path.clone(), *module_hash, image.clone());
        }

        #[cfg(feature = "journal")]
        {
            for journal in runner.wasi.read_only_journals.iter().cloned() {
                builder.add_read_only_journal(journal);
            }
            for journal in runner.wasi.writable_journals.iter().cloned() {
                builder.add_writable_journal(journal);
            }

            if !runner.wasi.snapshot_on.is_empty() {
                for trigger in runner.wasi.snapshot_on.iter().cloned() {
                    builder.add_snapshot_trigger(trigger);
                }
            } else if !runner.wasi.writable_journals.is_empty() {
                for on in crate::journal::DEFAULT_SNAPSHOT_TRIGGERS {
                    builder.add_snapshot_trigger(on);
                }
            }

            if let Some(period) = runner.wasi.snapshot_interval {
                if runner.wasi.writable_journals.is_empty() {
                    return Err(anyhow::format_err!(
                        "If you specify a snapshot interval then you must also specify a writable journal file"
                    ));
                }
                builder.with_snapshot_interval(period);
            }

            builder.with_stop_running_after_snapshot(runner.wasi.stop_running_after_snapshot);
            builder.with_skip_stdio_during_bootstrap(runner.wasi.skip_stdio_during_bootstrap);
        }

        let env = builder.build()?;
        let runtime = env.runtime.clone();
        let tasks = runtime.task_manager().clone();
        let root_process = env.process.clone();
        let control_plane = env.control_plane.clone();

        #[cfg(all(feature = "ctrlc", any(unix, windows)))]
        let host_lifecycle_supervisor = runner.host_lifecycle_supervisor.clone();
        let root_task = async move {
            let result = spawn_and_wait_for_root(
                move || {
                    crate::bin_factory::spawn_exec_module_with_preinitialized_memory_image(
                        module,
                        env,
                        &runtime,
                        runner.preinitialized_memory_image,
                    )
                    .context("Spawn failed")
                },
                move |task_handle| {
                    #[cfg(not(all(feature = "ctrlc", any(unix, windows))))]
                    let _ = task_handle;

                    #[cfg(all(feature = "ctrlc", any(unix, windows)))]
                    if let Some(supervisor) = &host_lifecycle_supervisor
                        && let Err(error) = supervisor.bind_task(task_handle)
                    {
                        return Err(Error::new(error).context(
                            "Unable to bind the root task to host lifecycle supervision",
                        ));
                    }

                    Ok(())
                },
            )
            .await?;
            control_plane
                .wait_for_process_tree_quiescence(&root_process)
                .await;
            Ok::<_, Error>(result)
        }
        .in_current_span();

        // Spawn, binding, fail-closed cleanup, and the normal join all run
        // inside the same admitted future. No guest effect precedes watcher
        // admission, and bind failure never needs a second admission.
        let result = tasks.spawn_and_block_on(root_task)??;
        let exit_code = result
            .map_err(|err| {
                // We do our best to recover the error
                let msg = err.to_string();
                let weak = Arc::downgrade(&err);
                Arc::into_inner(err).unwrap_or_else(|| {
                    weak.upgrade()
                        .map(|err| wasi_runtime_error_to_owned(&err))
                        .unwrap_or_else(|| {
                            WasiRuntimeError::Anyhow(Arc::new(anyhow::format_err!("{msg}")))
                        })
                })
            })
            .context("Unable to wait for the process to exit")?;

        if exit_code.raw() == 0 {
            Ok(())
        } else {
            Err(WasiRuntimeError::Wasi(crate::WasiError::Exit(exit_code)).into())
        }
    }

    pub fn run_command(
        &mut self,
        command_name: &str,
        pkg: &BinaryPackage,
        runtime_or_engine: RuntimeOrEngine,
    ) -> Result<(), Error> {
        // Just keep the runtime and enter guard alive until we're done running the module
        let tokio_runtime = Self::ensure_tokio_runtime();
        let _guard = tokio_runtime.as_ref().map(|rt| rt.enter());

        let cmd = pkg
            .get_command(command_name)
            .with_context(|| format!("The package doesn't contain a \"{command_name}\" command"))?;

        let wasi = cmd
            .metadata()
            .annotation("wasi")?
            .unwrap_or_else(|| Wasi::new(command_name));

        let exec_name = if let Some(exec_name) = wasi.exec_name.as_ref() {
            exec_name
        } else {
            command_name
        };

        #[allow(unused_mut)]
        let mut builder = self
            .prepare_webc_env(
                exec_name,
                &wasi,
                PackageOrHash::Package(pkg),
                runtime_or_engine,
                None,
            )
            .context("Unable to prepare the WASI environment")?;

        #[cfg(feature = "journal")]
        {
            for journal in self.wasi.read_only_journals.iter().cloned() {
                builder.add_read_only_journal(journal);
            }
            for journal in self.wasi.writable_journals.iter().cloned() {
                builder.add_writable_journal(journal);
            }

            if !self.wasi.snapshot_on.is_empty() {
                for trigger in self.wasi.snapshot_on.iter().cloned() {
                    builder.add_snapshot_trigger(trigger);
                }
            } else if !self.wasi.writable_journals.is_empty() {
                for on in crate::journal::DEFAULT_SNAPSHOT_TRIGGERS {
                    builder.add_snapshot_trigger(on);
                }
            }

            if let Some(period) = self.wasi.snapshot_interval {
                if self.wasi.writable_journals.is_empty() {
                    return Err(anyhow::format_err!(
                        "If you specify a snapshot interval then you must also specify a journal file"
                    ));
                }
                builder.with_snapshot_interval(period);
            }

            builder.with_stop_running_after_snapshot(self.wasi.stop_running_after_snapshot);
        }

        let env = builder.build()?;
        let runtime = env.runtime.clone();
        let command_name = command_name.to_string();
        let tasks = runtime.task_manager().clone();
        let pkg = pkg.clone();
        #[cfg(all(feature = "ctrlc", any(unix, windows)))]
        let host_lifecycle_supervisor = self.host_lifecycle_supervisor.clone();

        // Wrapping the call to `spawn_and_block_on` in a call to `spawn_await` could help to prevent deadlocks
        // because then blocking in here won't block the tokio runtime
        //
        // See run_wasm above for a possible fix
        let exit_code = tasks.spawn_and_block_on(
            async move {
                let task_handle = crate::bin_factory::spawn_exec(pkg, &command_name, env, &runtime)
                    .await
                    .context("Spawn failed")?;
                let root = RootTaskLifecycleGuard::new(task_handle);

                #[cfg(all(feature = "ctrlc", any(unix, windows)))]
                if let Some(supervisor) = &host_lifecycle_supervisor
                    && let Err(error) = supervisor.bind_task(root.task())
                {
                    let bind_error = Error::new(error)
                        .context("Unable to bind the root task to host lifecycle supervision");
                    return Err(root.terminate_and_reap(bind_error).await);
                }

                root.wait_finished()
                    .await
                    .map_err(|err| {
                        // We do our best to recover the error
                        let msg = err.to_string();
                        let weak = Arc::downgrade(&err);
                        Arc::into_inner(err).unwrap_or_else(|| {
                            weak.upgrade()
                                .map(|err| wasi_runtime_error_to_owned(&err))
                                .unwrap_or_else(|| {
                                    WasiRuntimeError::Anyhow(Arc::new(anyhow::format_err!("{msg}")))
                                })
                        })
                    })
                    .context("Unable to wait for the process to exit")
            }
            .in_current_span(),
        )??;

        if exit_code.raw() == 0 {
            Ok(())
        } else {
            Err(WasiRuntimeError::Wasi(crate::WasiError::Exit(exit_code)).into())
        }
    }
}

impl crate::runners::Runner for WasiRunner {
    fn can_run_command(command: &Command) -> Result<bool, Error> {
        Ok(command
            .runner
            .starts_with(webc::metadata::annotations::WASI_RUNNER_URI))
    }

    #[tracing::instrument(skip_all)]
    fn run_command(
        &mut self,
        command_name: &str,
        pkg: &BinaryPackage,
        runtime: Arc<dyn Runtime + Send + Sync>,
    ) -> Result<(), Error> {
        self.run_command(command_name, pkg, RuntimeOrEngine::Runtime(runtime))
    }
}

fn wasi_runtime_error_to_owned(err: &WasiRuntimeError) -> WasiRuntimeError {
    match err {
        WasiRuntimeError::Init(a) => WasiRuntimeError::Init(a.clone()),
        WasiRuntimeError::Export(a) => WasiRuntimeError::Export(a.clone()),
        WasiRuntimeError::Instantiation(a) => WasiRuntimeError::Instantiation(a.clone()),
        WasiRuntimeError::Wasi(WasiError::Exit(a)) => WasiRuntimeError::Wasi(WasiError::Exit(*a)),
        WasiRuntimeError::Wasi(WasiError::ThreadExit) => {
            WasiRuntimeError::Wasi(WasiError::ThreadExit)
        }
        WasiRuntimeError::Wasi(WasiError::UnknownWasiVersion) => {
            WasiRuntimeError::Wasi(WasiError::UnknownWasiVersion)
        }
        WasiRuntimeError::Wasi(WasiError::DeepSleep(_)) => {
            WasiRuntimeError::Anyhow(Arc::new(anyhow::format_err!("deep-sleep")))
        }
        WasiRuntimeError::Wasi(WasiError::DlSymbolResolutionFailed(symbol)) => {
            WasiRuntimeError::Wasi(WasiError::DlSymbolResolutionFailed(symbol.clone()))
        }
        WasiRuntimeError::Wasi(WasiError::StoreSnapshot(err)) => {
            WasiRuntimeError::Wasi(WasiError::StoreSnapshot(err.clone()))
        }
        WasiRuntimeError::ControlPlane(a) => WasiRuntimeError::ControlPlane(a.clone()),
        WasiRuntimeError::Runtime(a) => WasiRuntimeError::Runtime(a.clone()),
        WasiRuntimeError::Thread(a) => WasiRuntimeError::Thread(a.clone()),
        WasiRuntimeError::Anyhow(a) => WasiRuntimeError::Anyhow(a.clone()),
    }
}

#[cfg(all(test, feature = "ctrlc", any(unix, windows)))]
mod host_lifecycle_tests {
    use std::{
        future::Future,
        sync::{Arc, mpsc},
        task::{Context as TaskContext, Poll},
        time::Duration,
    };

    use wasmer::FromToNativeWasmType;

    use super::*;
    use crate::os::task::{
        OwnedTaskStatus, TaskStatus,
        signal::{SignalDeliveryError, SignalHandlerAbi},
    };

    #[derive(Debug)]
    struct FinishingSignalHandler {
        sender: mpsc::Sender<u8>,
    }

    impl SignalHandlerAbi for FinishingSignalHandler {
        fn signal(&self, signal: u8) -> Result<(), SignalDeliveryError> {
            self.sender.send(signal).map_err(|_| SignalDeliveryError)
        }
    }

    fn finishing_root() -> (Arc<OwnedTaskStatus>, mpsc::Receiver<u8>, TaskJoinHandle) {
        let (sender, receiver) = mpsc::channel();
        let mut owned = OwnedTaskStatus::default();
        owned.set_signal_handler(Arc::new(FinishingSignalHandler { sender }));
        let owned = Arc::new(owned);
        let task = owned.handle();
        (owned, receiver, task)
    }

    fn finish_root_after_kill(
        owned: Arc<OwnedTaskStatus>,
        receiver: mpsc::Receiver<u8>,
    ) -> std::thread::JoinHandle<()> {
        std::thread::spawn(move || {
            assert_eq!(
                receiver.recv_timeout(Duration::from_secs(1)).unwrap(),
                Signal::Sigkill.to_native() as u8
            );
            owned.set_finished(Ok(0u16.into()));
        })
    }

    #[test]
    fn wasi_runner_never_owns_host_lifecycle_by_default() {
        assert!(WasiRunner::new().host_lifecycle_supervisor.is_none());
    }

    #[test]
    fn lifecycle_bind_failure_kills_and_reaps_spawned_root() {
        let (owned, receiver, mut task) = finishing_root();
        let finisher = finish_root_after_kill(owned.clone(), receiver);

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let error = runtime.block_on(terminate_root_after_lifecycle_bind_failure(
            &mut task,
            anyhow::anyhow!("synthetic bind failure"),
        ));

        finisher.join().unwrap();
        assert!(matches!(owned.status(), TaskStatus::Finished(_)));
        assert!(error.to_string().contains("terminated and reaped"));
        assert!(format!("{error:#}").contains("synthetic bind failure"));
    }

    #[test]
    fn bind_panic_terminates_and_reaps_spawned_root() {
        let (owned, receiver, task) = finishing_root();
        let finisher = finish_root_after_kill(owned.clone(), receiver);
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            virtual_mio::block_on(spawn_and_wait_for_root(
                move || Ok(task),
                |_| -> Result<(), Error> { panic!("synthetic bind panic") },
            ))
        }));

        assert!(result.is_err());
        finisher.join().unwrap();
        assert!(matches!(owned.status(), TaskStatus::Finished(_)));
    }

    #[test]
    fn dropping_admitted_watcher_terminates_and_reaps_spawned_root() {
        let (owned, receiver, task) = finishing_root();
        let finisher = finish_root_after_kill(owned.clone(), receiver);
        let mut watcher = Box::pin(spawn_and_wait_for_root(move || Ok(task), |_| Ok(())));
        let waker = futures::task::noop_waker();
        let mut context = TaskContext::from_waker(&waker);
        assert!(matches!(watcher.as_mut().poll(&mut context), Poll::Pending));

        drop(watcher);
        finisher.join().unwrap();
        assert!(matches!(owned.status(), TaskStatus::Finished(_)));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug)]
    struct RejectingSharedTaskManager;

    impl crate::runtime::task_manager::VirtualTaskManager for RejectingSharedTaskManager {
        fn sleep_now(
            &self,
            _time: std::time::Duration,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + Sync + 'static>>
        {
            Box::pin(async {})
        }

        fn task_shared(
            &self,
            _task: Box<dyn FnOnce() -> futures::future::BoxFuture<'static, ()> + Send + 'static>,
        ) -> Result<(), crate::WasiThreadError> {
            Err(crate::WasiThreadError::Unsupported)
        }

        fn task_wasm(
            &self,
            _task: crate::runtime::task_manager::TaskWasm,
        ) -> Result<(), crate::WasiThreadError> {
            unreachable!("root spawn must not reach task_wasm before shared-task admission")
        }

        fn task_dedicated(
            &self,
            _task: Box<dyn FnOnce() + Send + 'static>,
        ) -> Result<(), crate::WasiThreadError> {
            unreachable!("root admission does not use a dedicated task")
        }

        fn thread_parallelism(&self) -> Result<usize, crate::WasiThreadError> {
            Ok(1)
        }
    }

    #[test]
    fn direct_root_spawn_has_no_effect_before_watcher_admission() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let spawned = Arc::new(AtomicBool::new(false));
        let spawn_observer = spawned.clone();
        let root_task = spawn_and_wait_for_root(
            move || {
                spawn_observer.store(true, Ordering::SeqCst);
                Err(anyhow::anyhow!("root spawn should not be polled"))
            },
            |_| Ok(()),
        );
        assert!(!spawned.load(Ordering::SeqCst));

        // VirtualTaskManagerExt currently panics on a rejected task_shared
        // admission. The admitted future must be dropped unpolled in that
        // path, so its root-spawn closure must remain untouched.
        let manager = Arc::new(RejectingSharedTaskManager);
        let admission = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ = manager.spawn_and_block_on(root_task);
        }));
        assert!(admission.is_err());
        assert!(!spawned.load(Ordering::SeqCst));
    }

    #[test]
    fn send_and_sync() {
        fn assert_send<T: Send>() {}
        fn assert_sync<T: Sync>() {}

        assert_send::<WasiRunner>();
        assert_sync::<WasiRunner>();
    }

    #[cfg(all(feature = "host-fs", feature = "sys"))]
    #[tokio::test]
    async fn test_volume_mount_without_webcs() {
        use std::sync::Arc;

        let tokrt = tokio::runtime::Handle::current();

        let hostdir = virtual_fs::host_fs::FileSystem::new(tokrt.clone(), "/").unwrap();
        let hostdir_dyn: Arc<dyn virtual_fs::FileSystem + Send + Sync> = Arc::new(hostdir);

        let mut envb = crate::runners::wasi::WasiRunner::new();
        envb.with_mount("/host".to_string(), hostdir_dyn);

        let annotations = webc::metadata::annotations::Wasi::new("test");

        let tm = Arc::new(crate::runtime::task_manager::tokio::TokioTaskManager::new(
            tokrt.clone(),
        ));
        let rt = crate::PluggableRuntime::new(tm);

        let envb = envb
            .prepare_webc_env(
                "test",
                &annotations,
                PackageOrHash::Hash(ModuleHash::random()),
                RuntimeOrEngine::Runtime(Arc::new(rt)),
                None,
            )
            .unwrap();

        let init = envb.build_init().unwrap();

        let fs = &init.state.fs.root_fs;

        fs.read_dir(std::path::Path::new("/host")).unwrap();
    }

    #[cfg(all(feature = "host-fs", feature = "sys"))]
    #[tokio::test]
    async fn test_volume_mount_with_webcs() {
        use std::sync::Arc;

        use wasmer_package::utils::from_bytes;

        let tokrt = tokio::runtime::Handle::current();

        let hostdir = virtual_fs::host_fs::FileSystem::new(tokrt.clone(), "/").unwrap();
        let hostdir_dyn: Arc<dyn virtual_fs::FileSystem + Send + Sync> = Arc::new(hostdir);

        let mut envb = crate::runners::wasi::WasiRunner::new();
        envb.with_mount("/host".to_string(), hostdir_dyn);

        let annotations = webc::metadata::annotations::Wasi::new("test");

        let tm = Arc::new(crate::runtime::task_manager::tokio::TokioTaskManager::new(
            tokrt.clone(),
        ));
        let mut rt = crate::PluggableRuntime::new(tm);
        rt.set_package_loader(crate::runtime::package_loader::BuiltinPackageLoader::new());

        let webc_path = std::path::PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap())
            .join("../../wasmer-test-files/integration/webc/wasmer-tests--volume-static-webserver@0.1.0.webc");
        let webc_data = std::fs::read(webc_path).unwrap();
        let container = from_bytes(webc_data).unwrap();

        let binpkg = crate::bin_factory::BinaryPackage::from_webc(&container, &rt)
            .await
            .unwrap();

        let mut envb = envb
            .prepare_webc_env(
                "test",
                &annotations,
                PackageOrHash::Package(&binpkg),
                RuntimeOrEngine::Runtime(Arc::new(rt)),
                None,
            )
            .unwrap();

        envb = envb.preopen_dir("/host").unwrap();

        let init = envb.build_init().unwrap();

        let fs = &init.state.fs.root_fs;

        fs.read_dir(std::path::Path::new("/host")).unwrap();
        fs.read_dir(std::path::Path::new("/settings")).unwrap();
    }
}
