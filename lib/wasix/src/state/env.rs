#[cfg(feature = "journal")]
use crate::journal::{DynJournal, JournalEffector, SnapshotTrigger};
use crate::runtime::task_manager::TaskWasmAcceptedExecutionGuard;
use crate::{
    Runtime, VirtualTaskManager, WasiControlPlane, WasiEnvBuilder, WasiError, WasiFunctionEnv,
    WasiResult, WasiRuntimeError, WasiStateCreationError, WasiThreadError, WasiVFork,
    bin_factory::{BinFactory, BinaryPackage, BinaryPackageCommand},
    capabilities::Capabilities,
    fs::{WasiFsRoot, WasiInodes},
    import_object_for_all_wasi_versions,
    os::task::{
        control_plane::{ControlPlaneError, WasiProcessRegistrationGuard},
        process::{WasiProcess, WasiProcessExecutionGuard, WasiProcessId},
        thread::{WasiMemoryLayout, WasiThread, WasiThreadHandle, WasiThreadId},
    },
    syscalls::platform_clock_time_get,
};
use futures::future::BoxFuture;
use rand::RngExt;
use std::{
    collections::HashMap,
    ops::Deref,
    path::{Path, PathBuf},
    str,
    sync::{Arc, Weak},
    time::Duration,
};
use virtual_fs::{FileSystem, FsError, VirtualFile};
use virtual_mio::block_on;
use virtual_net::DynVirtualNetworking;
use wasmer::{
    AsStoreMut, AsStoreRef, ExportError, FunctionEnvMut, Instance, Memory, MemoryType, MemoryView,
    Module,
};
use wasmer_config::package::PackageSource;
use wasmer_types::ModuleHash;
use wasmer_wasix_types::{
    types::Signal,
    wasi::{Errno, ExitCode, Snapshot0Clockid},
    wasix::ThreadStartType,
};
use webc::metadata::annotations::Wasi;

pub use super::handles::*;
use super::{
    Linker, PreinitializedMemoryImageMode, WasiState,
    context_switching::ContextSwitchingEnvironment, conv_env_vars,
};

async fn write_readonly_buffer_to_fs(
    fs: &WasiFsRoot,
    path: &Path,
    contents: &shared_buffer::OwnedBuffer,
) -> Result<(), FsError> {
    if let Some(parent) = path.parent() {
        virtual_fs::create_dir_all(fs, parent)?;
    }

    if let Some(root_fs) = fs.writable_root() {
        return root_fs
            .new_open_options_ext()
            .insert_ro_file(path, contents.clone());
    }

    let mut file = fs
        .new_open_options()
        .create(true)
        .truncate(true)
        .write(true)
        .open(path)?;
    file.copy_from_owned_buffer(contents)
        .await
        .map_err(virtual_fs::FsError::from)
}

/// Data required to construct a [`WasiEnv`].
#[derive(Debug)]
pub struct WasiEnvInit {
    pub(crate) state: WasiState,
    pub runtime: Arc<dyn Runtime + Send + Sync>,
    pub webc_dependencies: Vec<BinaryPackage>,
    pub mapped_commands: HashMap<String, PathBuf>,
    pub bin_factory: BinFactory,
    pub capabilities: Capabilities,

    pub control_plane: WasiControlPlane,
    pub memory_ty: Option<MemoryType>,
    pub process: Option<WasiProcess>,
    pub thread: Option<WasiThreadHandle>,

    /// Whether to call the `_initialize` function in the WASI module.
    /// Will be true for regular new instances, but false for threads.
    pub call_initialize: bool,

    /// Indicates if the calling environment is capable of deep sleeping
    pub can_deep_sleep: bool,

    /// Indicates if extra tracing should be output
    pub extra_tracing: bool,

    /// Indicates triggers that will cause a snapshot to be taken
    #[cfg(feature = "journal")]
    pub snapshot_on: Vec<SnapshotTrigger>,

    /// Stop running after the first snapshot is taken
    #[cfg(feature = "journal")]
    pub stop_running_after_snapshot: bool,

    /// Skip writes to stdout and stderr when bootstrapping from a journal
    pub skip_stdio_during_bootstrap: bool,
}

impl WasiEnvInit {
    pub fn duplicate(&self) -> Self {
        let inodes = WasiInodes::new();

        // TODO: preserve preopens?
        let fs =
            crate::fs::WasiFs::new_with_preopen(&inodes, &[], &[], self.state.fs.root_fs.clone())
                .unwrap();

        Self {
            state: WasiState {
                secret: rand::rng().random::<[u8; 32]>(),
                inodes,
                fs,
                futexs: Default::default(),
                clock_offset: std::sync::Mutex::new(
                    self.state.clock_offset.lock().unwrap().clone(),
                ),
                args: std::sync::Mutex::new(self.state.args.lock().unwrap().clone()),
                envs: std::sync::Mutex::new(self.state.envs.lock().unwrap().deref().clone()),
                signals: std::sync::Mutex::new(self.state.signals.lock().unwrap().deref().clone()),
                shared_futex_registries: Default::default(),
                shared_memory_mappings: Default::default(),
                shared_memory_exec_phase: Default::default(),
                shared_memory_exec_reservations: Default::default(),
                preopen: self.state.preopen.clone(),
            },
            runtime: self.runtime.clone(),
            webc_dependencies: self.webc_dependencies.clone(),
            mapped_commands: self.mapped_commands.clone(),
            bin_factory: self.bin_factory.clone(),
            capabilities: self.capabilities.clone(),
            control_plane: self.control_plane.clone(),
            memory_ty: None,
            process: None,
            thread: None,
            call_initialize: self.call_initialize,
            can_deep_sleep: self.can_deep_sleep,
            extra_tracing: false,
            #[cfg(feature = "journal")]
            snapshot_on: self.snapshot_on.clone(),
            #[cfg(feature = "journal")]
            stop_running_after_snapshot: self.stop_running_after_snapshot,
            skip_stdio_during_bootstrap: self.skip_stdio_during_bootstrap,
        }
    }
}

/// The environment provided to the WASI imports.
pub struct WasiEnv {
    pub control_plane: WasiControlPlane,
    /// Represents the process this environment is attached to
    pub process: WasiProcess,
    /// Represents the thread this environment is attached to
    pub thread: WasiThread,
    /// Represents the layout of the memory
    pub layout: WasiMemoryLayout,
    /// Represents a fork of the process that is currently in play
    pub vfork: Option<WasiVFork>,
    /// Seed used to rotate around the events returned by `poll_oneoff`
    pub poll_seed: u64,
    /// Shared state of the WASI system. Manages all the data that the
    /// executing WASI program can see.
    pub(crate) state: Arc<WasiState>,
    /// Binary factory attached to this environment
    pub bin_factory: BinFactory,
    /// List of the handles that are owned by this context
    /// (this can be used to ensure that threads own themselves or others)
    pub owned_handles: Vec<WasiThreadHandle>,
    /// The sole deferred execution owner retained across an in-place vfork
    /// process switch. Nested vfork is unsupported, so an `Option` encodes the
    /// real cardinality and makes per-switch accumulation impossible.
    pub(crate) deferred_parent_execution: Option<WasiProcessExecutionGuard>,
    /// Weak identity of the accepted TaskWasm that owns the physical module
    /// instance currently stored in `inner`. It is deliberately not cloned;
    /// `swap_inner` moves it with that physical instance across vfork.
    current_task_wasm_owner: Weak<()>,
    /// Implementation of the WASI runtime.
    pub runtime: Arc<dyn Runtime + Send + Sync + 'static>,

    pub capabilities: Capabilities,

    /// Is this environment capable and setup for deep sleeping
    pub enable_deep_sleep: bool,

    /// Enables the snap shotting functionality
    pub enable_journal: bool,

    /// Enables an exponential backoff of the process CPU usage when there
    /// are no active run tokens (when set holds the maximum amount of
    /// time that it will pause the CPU)
    pub enable_exponential_cpu_backoff: Option<Duration>,

    /// Flag that indicates if the environment is currently replaying the journal
    /// (and hence it should not record new events)
    pub replaying_journal: bool,

    /// Should stdio be skipped when bootstrapping this module from an existing journal?
    pub skip_stdio_during_bootstrap: bool,

    /// Flag that indicates the cleanup of the environment is to be disabled
    /// (this is normally used so that the instance can be reused later on)
    pub(crate) disable_fs_cleanup: bool,

    /// Inner functions and references that are loaded before the environment starts
    /// (inner is not safe to send between threads and so it is private and will
    ///  not be cloned when `WasiEnv` is cloned)
    /// TODO: We should move this outside of `WasiEnv` with some refactoring
    inner: WasiInstanceHandlesPointer,

    /// Tracks the active contexts of the WASIX context switching API
    ///
    /// This is `None` when the main function was not launched with context switching
    ///
    /// Should probably only be set by [`ContextSwitchingContext::run_main_context`]
    pub(crate) context_switching_environment: Option<ContextSwitchingEnvironment>,
}

impl std::fmt::Debug for WasiEnv {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "env(pid={}, tid={})", self.pid().raw(), self.tid().raw())
    }
}

impl Clone for WasiEnv {
    fn clone(&self) -> Self {
        Self {
            control_plane: self.control_plane.clone(),
            process: self.process.clone(),
            poll_seed: self.poll_seed,
            thread: self.thread.clone(),
            layout: self.layout.clone(),
            vfork: self.vfork.clone(),
            state: self.state.clone(),
            bin_factory: self.bin_factory.clone(),
            inner: Default::default(),
            owned_handles: self.owned_handles.clone(),
            // Generic clones are non-owning. Only an explicitly declared
            // same-thread continuation may alias a deferred vfork owner.
            deferred_parent_execution: None,
            current_task_wasm_owner: Weak::new(),
            runtime: self.runtime.clone(),
            capabilities: self.capabilities.clone(),
            enable_deep_sleep: self.enable_deep_sleep,
            enable_journal: self.enable_journal,
            enable_exponential_cpu_backoff: self.enable_exponential_cpu_backoff,
            replaying_journal: self.replaying_journal,
            skip_stdio_during_bootstrap: self.skip_stdio_during_bootstrap,
            disable_fs_cleanup: self.disable_fs_cleanup,
            context_switching_environment: None,
        }
    }
}

fn retire_finished_process_tree(
    control_plane: &WasiControlPlane,
    process: &WasiProcess,
) -> Result<(), ControlPlaneError> {
    let descendants = process.begin_epoch_retirement()?;
    for descendant in &descendants {
        control_plane.retire_process_epoch(descendant)?;
        descendant.retire_epoch_task_registrations();
    }
    control_plane.retire_process_epoch(process)?;
    process.retire_epoch_task_registrations();
    for descendant in &descendants {
        descendant.clear_retired_children();
    }
    process.clear_retired_children();
    Ok(())
}

impl WasiEnv {
    /// Binds a pending TaskWasm's unforgeable identity before Wasmer can run
    /// guest start functions during instantiation. The pending guard remains
    /// fail-closed; this only establishes which physical execution may request
    /// an in-place vfork ownership handoff.
    pub(crate) fn bind_pending_task_wasm_execution(
        &mut self,
        thread: &WasiThread,
        owner_identity: &Arc<()>,
    ) {
        assert!(
            thread.same_identity(&self.thread),
            "pending TaskWasm thread does not match its environment"
        );
        let owner = Arc::downgrade(owner_identity);
        assert!(
            self.current_task_wasm_owner.upgrade().is_none()
                || Weak::ptr_eq(&self.current_task_wasm_owner, &owner),
            "environment is already bound to a different TaskWasm"
        );
        self.current_task_wasm_owner = owner;
    }

    /// Transfers bounded process-switch ownership to an accepted TaskWasm for
    /// the exact restored guest thread. The accepted successor already holds
    /// its own lease, so predecessor release remains successor-before-
    /// predecessor without consulting process-wide lease counts.
    pub(crate) fn accept_task_wasm_execution(&mut self, accepted: &TaskWasmAcceptedExecutionGuard) {
        assert!(
            accepted.thread().same_identity(&self.thread),
            "accepted TaskWasm thread does not match its environment"
        );
        let accepted_owner = Arc::downgrade(accepted.owner_identity());
        assert!(
            Weak::ptr_eq(&self.current_task_wasm_owner, &accepted_owner)
                && self.current_task_wasm_owner.upgrade().is_some(),
            "accepted TaskWasm does not match the pending owner bound before instantiation"
        );
        let Some(guard) = self.deferred_parent_execution.take() else {
            return;
        };
        assert!(
            guard.try_handoff_to_accepted_task_wasm(&self.process, accepted.thread()),
            "deferred parent execution does not match its accepted successor"
        );
    }

    pub(crate) fn clear_task_wasm_execution(&mut self) {
        self.current_task_wasm_owner = Weak::new();
        self.deferred_parent_execution.take();
    }

    /// Restores a supplemental owner after switching back to its process. The
    /// common path hands it directly to the still-accepted TaskWasm. If no
    /// such successor exists, one fail-closed owner is retained until a later
    /// accepted callback can adopt it.
    pub(crate) fn restore_parent_execution_guard(&mut self, guard: WasiProcessExecutionGuard) {
        assert!(
            guard.matches_process_thread(&self.process, &self.thread),
            "restored parent execution does not match its environment"
        );
        if guard.try_handoff_to_current_task_wasm(
            &self.process,
            &self.thread,
            &self.current_task_wasm_owner,
        ) {
            return;
        }
        assert!(
            self.deferred_parent_execution.is_none(),
            "nested deferred parent execution ownership is unsupported"
        );
        self.deferred_parent_execution = Some(guard);
    }

    pub(crate) fn acquire_parent_execution_guard(
        &self,
    ) -> Result<WasiProcessExecutionGuard, ControlPlaneError> {
        self.process.acquire_supplemental_execution_guard(
            self.thread.clone(),
            self.current_task_wasm_owner.clone(),
        )
    }

    /// Clones process-visible WASI state for a newly spawned guest thread
    /// without copying execution ownership that belongs to the calling thread.
    pub(crate) fn clone_for_thread_spawn(
        &self,
        thread: WasiThread,
        layout: WasiMemoryLayout,
    ) -> Self {
        assert!(
            self.vfork.is_none(),
            "a vfork child cannot spawn a guest thread"
        );
        let mut env = self.clone();
        env.deferred_parent_execution.take();
        env.current_task_wasm_owner = Weak::new();
        env.thread = thread;
        env.layout = layout;
        env
    }

    /// Clones an environment for a successor TaskWasm of the exact same guest
    /// thread. This is the only clone path allowed to carry the one deferred
    /// parent execution owner across deep sleep or exec continuation.
    pub(crate) fn take_for_same_thread_continuation(&mut self) -> Self {
        let mut env = self.clone();
        env.deferred_parent_execution = self.deferred_parent_execution.take();
        env
    }

    /// Construct a new [`WasiEnvBuilder`] that allows customizing an environment.
    pub fn builder(program_name: impl Into<String>) -> WasiEnvBuilder {
        WasiEnvBuilder::new(program_name)
    }

    /// Forking the WasiState is used when either fork or vfork is called
    pub fn fork(&self) -> Result<(Self, WasiThreadHandle), ControlPlaneError> {
        let (env, handle, mut registration) = self.fork_guarded()?;
        registration.commit_child()?;
        registration.complete_child_launch(self.tasks());
        Ok((env, handle))
    }

    /// Internal fork transaction whose process registration is committed only
    /// when the syscall crosses its externally observable success boundary.
    pub(crate) fn fork_guarded(
        &self,
    ) -> Result<(Self, WasiThreadHandle, WasiProcessRegistrationGuard), ControlPlaneError> {
        let (process, handle, registration) = self
            .control_plane
            .new_child_process_with_main_thread_guarded(
                &self.process,
                self.process.module_hash,
                self.layout.clone(),
            )?;

        let thread = handle.as_thread();
        thread.copy_stack_from(&self.thread);

        let state = self.state.fork_with(|_| {}).map_err(|errno| {
            tracing::warn!(%errno, "could not fork process state");
            ControlPlaneError::SharedMemoryForkUnavailable
        })?;

        let bin_factory = self.bin_factory.clone();

        let new_env = Self {
            control_plane: self.control_plane.clone(),
            process,
            thread,
            layout: self.layout.clone(),
            vfork: None,
            poll_seed: 0,
            bin_factory,
            state,
            inner: Default::default(),
            // The child owns its main-thread lifetime. Parent environments
            // must never accumulate handles for already-joined children.
            owned_handles: vec![handle.clone()],
            deferred_parent_execution: None,
            current_task_wasm_owner: Weak::new(),
            runtime: self.runtime.clone(),
            capabilities: self.capabilities.clone(),
            enable_deep_sleep: self.enable_deep_sleep,
            enable_journal: self.enable_journal,
            enable_exponential_cpu_backoff: self.enable_exponential_cpu_backoff,
            replaying_journal: false,
            skip_stdio_during_bootstrap: self.skip_stdio_during_bootstrap,
            disable_fs_cleanup: self.disable_fs_cleanup,
            context_switching_environment: None,
        };
        Ok((new_env, handle, registration))
    }

    pub fn pid(&self) -> WasiProcessId {
        self.process.pid()
    }

    pub fn tid(&self) -> WasiThreadId {
        self.thread.tid()
    }

    /// Returns true if this WASM process will need and try to use
    /// asyncify while its running which normally means.
    pub fn will_use_asyncify(&self) -> bool {
        let handles = self.inner().main_module_instance_handles();
        self.enable_deep_sleep || handles.has_stack_checkpoint
    }

    /// Re-initializes this environment so that it can be executed again
    pub fn reinit(&mut self) -> Result<(), WasiStateCreationError> {
        // Verify the whole old process tree before mutating registry, handle,
        // descriptor, or task-count state. Rejection therefore leaves the
        // reusable environment exactly as it was. Success seals the epoch;
        // any later filesystem/setup error is terminal for that old epoch and
        // a second reinit attempt is rejected as ProcessRetiring.
        retire_finished_process_tree(&self.control_plane, &self.process)?;
        self.owned_handles.clear();
        self.deferred_parent_execution.take();
        self.current_task_wasm_owner = Weak::new();

        // If the cleanup logic is enabled then we need to rebuild the
        // file descriptors which would have been destroyed when the
        // main thread exited
        if !self.disable_fs_cleanup {
            // First we clear any open files as the descriptors would
            // otherwise clash
            let removed = if let Ok(mut map) = self.state.fs.fd_map.write() {
                map.drain_deferred()
            } else {
                Vec::new()
            };
            for fd in removed {
                fd.release_descriptor();
            }
            self.state.fs.preopen_fds.write().unwrap().clear();
            *self.state.fs.current_dir.lock().unwrap() = "/".to_string();

            // We need to rebuild the basic file descriptors
            self.state.fs.create_stdin(&self.state.inodes);
            self.state.fs.create_stdout(&self.state.inodes);
            self.state.fs.create_stderr(&self.state.inodes);
            self.state
                .fs
                .create_rootfd()
                .map_err(WasiStateCreationError::WasiFsSetupError)?;
            self.state
                .fs
                .create_preopens(&self.state.inodes, true)
                .map_err(WasiStateCreationError::WasiFsSetupError)?;
        }

        // Allocate a fresh PID and register the replacement main thread through
        // the same guarded process/thread transaction used by spawn and fork.
        let module_hash = self.process.module_hash;
        let (process, handle, mut registration) = self
            .control_plane
            .new_process_with_main_thread_guarded(module_hash, self.layout.clone())?;
        let thread = handle.as_thread();
        registration.commit();
        self.process = process;
        self.thread = thread;
        self.owned_handles.push(handle);

        Ok(())
    }

    /// Returns true if this module is capable of deep sleep
    /// (needs asyncify to unwind and rewind)
    ///
    /// # Safety
    ///
    /// This function should only be called from within a syscall
    /// as it accessed objects that are a thread local (functions)
    pub unsafe fn capable_of_deep_sleep(&self) -> bool {
        self.deep_sleep_capability_requested() && self.deep_sleep_supported_by_module()
    }

    pub(crate) fn refresh_deep_sleep_capability(&mut self) {
        self.enable_deep_sleep = if cfg!(feature = "js") {
            false
        } else {
            self.deep_sleep_capability_requested() && self.deep_sleep_supported_by_module()
        };
    }

    fn deep_sleep_capability_requested(&self) -> bool {
        self.capabilities.threading.enable_deep_sleep
    }

    fn deep_sleep_supported_by_module(&self) -> bool {
        self.try_inner()
            .map(|handles| {
                handles
                    .main_module_instance_handles()
                    .supports_asyncify_stack_rewind()
                    && handles
                        .main_module_instance_handles()
                        .asyncify_get_state
                        .is_some()
            })
            .unwrap_or(false)
    }

    /// Returns true if this thread can go into a deep sleep
    pub fn layout(&self) -> &WasiMemoryLayout {
        &self.layout
    }

    #[allow(clippy::result_large_err)]
    pub(crate) fn from_init(
        init: WasiEnvInit,
        module_hash: ModuleHash,
    ) -> Result<Self, WasiRuntimeError> {
        let (process, process_registration) = if let Some(p) = init.process {
            (p, None)
        } else {
            let (process, registration) = init.control_plane.new_process_guarded(module_hash)?;
            (process, Some(registration))
        };

        #[cfg(feature = "journal")]
        {
            let mut guard = process.inner.0.lock().unwrap();
            guard.snapshot_on = init.snapshot_on.into_iter().collect();
            guard.stop_running_after_checkpoint = init.stop_running_after_snapshot;
        }

        let layout = WasiMemoryLayout::default();
        let thread = if let Some(t) = init.thread {
            t
        } else {
            process.new_thread(layout.clone(), ThreadStartType::MainThread)?
        };

        let state = Arc::new(init.state);
        let mut env = Self {
            control_plane: init.control_plane,
            process,
            thread: thread.as_thread(),
            layout,
            vfork: None,
            poll_seed: 0,
            state,
            inner: Default::default(),
            owned_handles: Vec::new(),
            deferred_parent_execution: None,
            current_task_wasm_owner: Weak::new(),
            #[cfg(feature = "journal")]
            enable_journal: init.runtime.active_journal().is_some(),
            #[cfg(not(feature = "journal"))]
            enable_journal: false,
            replaying_journal: false,
            skip_stdio_during_bootstrap: init.skip_stdio_during_bootstrap,
            enable_deep_sleep: false,
            enable_exponential_cpu_backoff: init
                .capabilities
                .threading
                .enable_exponential_cpu_backoff,
            runtime: init.runtime,
            bin_factory: init.bin_factory,
            capabilities: init.capabilities,
            disable_fs_cleanup: false,
            context_switching_environment: None,
        };
        env.owned_handles.push(thread);

        // TODO: should not be here - should be callers responsibility!
        for pkg in &init.webc_dependencies {
            env.use_package(pkg)?;
        }

        #[cfg(feature = "sys")]
        env.map_commands(init.mapped_commands.clone())?;

        if let Some(mut registration) = process_registration {
            registration.commit();
        }

        Ok(env)
    }

    // FIXME: use custom error type
    #[allow(clippy::result_large_err)]
    pub(crate) fn instantiate(
        self,
        module: Module,
        store: &mut impl AsStoreMut,
        memory: Option<Memory>,
        update_layout: bool,
        call_initialize: bool,
        preinitialized_memory_image: Option<PreinitializedMemoryImageMode>,
        fresh_zeroed_memory: bool,
        parent_linker_and_ctx: Option<(Linker, &mut FunctionEnvMut<'_, WasiEnv>)>,
    ) -> Result<(Instance, WasiFunctionEnv), WasiThreadError> {
        let pid = self.process.pid();

        let mut store = store.as_store_mut();
        let engine = self.runtime().engine();
        let mut func_env = { WasiFunctionEnv::new(&mut store, self) };

        let is_dl = super::linker::is_dynamically_linked(&module);
        if !is_dl
            && func_env
                .data(&store)
                .state
                .has_shared_memory_exec_reservations()
        {
            return Err(WasiThreadError::LinkError(Arc::new(
                super::linker::LinkError::SharedMemoryExecReservation(
                    "fresh exec images with inherited mappings require an imported linear memory that can be reserved before module start"
                        .to_string(),
                ),
            )));
        }
        if preinitialized_memory_image.is_some() && (!is_dl || parent_linker_and_ctx.is_some()) {
            let reason = if !is_dl {
                "preinitialized memory images require a fresh dynamically linked main module"
            } else {
                "preinitialized memory images cannot replace shared instance-group memory"
            };
            return Err(WasiThreadError::LinkError(Arc::new(
                super::linker::LinkError::PreinitializedMemoryImage(reason.to_string()),
            )));
        }
        if is_dl {
            let linker = match parent_linker_and_ctx {
                Some((linker, ctx)) => linker.create_instance_group(ctx, &mut store, &mut func_env),
                None => {
                    // FIXME: should we be storing envs as raw byte arrays?
                    let ld_library_path_owned;
                    let ld_library_path = {
                        let envs = func_env.data(&store).state.envs.lock().unwrap();
                        ld_library_path_owned = match envs
                            .iter()
                            .find_map(|env| env.strip_prefix(b"LD_LIBRARY_PATH="))
                        {
                            Some(path) => path
                                .split(|b| *b == b':')
                                .filter_map(|p| str::from_utf8(p).ok())
                                .map(PathBuf::from)
                                .collect::<Vec<_>>(),
                            None => vec![],
                        };
                        ld_library_path_owned
                            .iter()
                            .map(AsRef::as_ref)
                            .collect::<Vec<_>>()
                    };

                    // TODO: make stack size configurable
                    {
                        Linker::new(
                            engine,
                            &module,
                            &mut store,
                            memory,
                            &mut func_env,
                            8 * 1024 * 1024,
                            &ld_library_path,
                            preinitialized_memory_image,
                            fresh_zeroed_memory,
                        )
                    }
                }
            };

            match linker {
                Ok((_, linked_module)) => {
                    return Ok((linked_module.instance, func_env));
                }
                Err(e) => {
                    tracing::error!(
                        %pid,
                        error = &e as &dyn std::error::Error,
                        "Failed to link DL main module",
                    );
                    func_env
                        .data(&store)
                        .blocking_on_exit(Some(Errno::Noexec.into()));
                    return Err(WasiThreadError::LinkError(Arc::new(e)));
                }
            }
        }

        // Let's instantiate the module with the imports.
        let mut import_object =
            import_object_for_all_wasi_versions(&module, &mut store, &func_env.env);
        if let Some(memory) = memory.clone() {
            import_object.define("env", "memory", memory);
        }
        let runtime = func_env.data(&store).runtime.clone();
        let additional_imports = { runtime.additional_imports(&module, &mut store) }
            .map_err(|err| WasiThreadError::AdditionalImportCreationFailed(Arc::new(err)))?;

        for ((namespace, name), value) in &additional_imports {
            // Downstream runtime imports must not override WASIX imports.
            if import_object.exists(&namespace, &name) {
                tracing::warn!(
                    "Skipping duplicate additional import {}.{}",
                    namespace,
                    name
                );
            } else {
                import_object.define(&namespace, &name, value);
            }
        }

        let imported_memory = import_object
            .get_export("env", "memory")
            .and_then(|ext| match ext {
                wasmer::Extern::Memory(memory) => Some(memory),
                _ => None,
            });

        // Construct the instance.
        let instance = match { Instance::new(&mut store, &module, &import_object) } {
            Ok(a) => a,
            Err(err) => {
                tracing::error!(
                    %pid,
                    error = &err as &dyn std::error::Error,
                    "Instantiation failed",
                );
                func_env
                    .data(&store)
                    .blocking_on_exit(Some(Errno::Noexec.into()));
                return Err(WasiThreadError::InstanceCreateFailed(Box::new(err)));
            }
        };

        {
            runtime.configure_new_instance(&module, &mut store, &instance, imported_memory.as_ref())
        }
        .map_err(|err| WasiThreadError::AdditionalImportCreationFailed(Arc::new(err)))?;

        let handles = match imported_memory {
            Some(memory) => Ok(WasiModuleTreeHandles::Static(
                WasiModuleInstanceHandles::new(memory, &store, instance.clone(), None),
            )),
            None => {
                let exported_memory = instance
                    .exports
                    .iter()
                    .filter_map(|(_, export)| {
                        if let wasmer::Extern::Memory(memory) = export {
                            Some(memory.clone())
                        } else {
                            None
                        }
                    })
                    .next()
                    .ok_or(WasiThreadError::ExportError(ExportError::Missing(
                        "No imported or exported memory found".to_owned(),
                    )))?;
                Ok(WasiModuleTreeHandles::Static(
                    WasiModuleInstanceHandles::new(exported_memory, &store, instance.clone(), None),
                ))
            }
        }?;

        // Initialize the WASI environment
        if let Err(err) = {
            func_env.initialize_handles_and_layout(
                &mut store,
                instance.clone(),
                handles,
                None,
                update_layout,
            )
        } {
            tracing::error!(
                %pid,
                error = &err as &dyn std::error::Error,
                "Initialization failed",
            );
            func_env
                .data(&store)
                .blocking_on_exit(Some(Errno::Noexec.into()));
            return Err(WasiThreadError::ExportError(err));
        }

        // If this module exports an _initialize function, run that first.
        if call_initialize && let Ok(initialize) = instance.exports.get_function("_initialize") {
            let initialize_result = { initialize.call(&mut store, &[]) };
            if let Err(err) = initialize_result {
                func_env
                    .data(&store)
                    .blocking_on_exit(Some(Errno::Noexec.into()));
                return Err(WasiThreadError::InitFailed(Arc::new(anyhow::Error::from(
                    err,
                ))));
            }
        }

        Ok((instance, func_env))
    }

    /// Returns a copy of the current runtime implementation for this environment
    pub fn runtime(&self) -> &(dyn Runtime + Send + Sync) {
        self.runtime.deref()
    }

    /// Returns a copy of the current tasks implementation for this environment
    pub fn tasks(&self) -> &Arc<dyn VirtualTaskManager> {
        self.runtime.task_manager()
    }

    pub fn fs_root(&self) -> &WasiFsRoot {
        &self.state.fs.root_fs
    }

    /// Overrides the runtime implementation for this environment
    pub fn set_runtime<R>(&mut self, runtime: R)
    where
        R: Runtime + Send + Sync + 'static,
    {
        self.runtime = Arc::new(runtime);
    }

    /// Returns the number of active threads
    pub fn active_threads(&self) -> u32 {
        self.process.active_threads()
    }

    /// Called by most (if not all) syscalls to process pending operations that are
    /// cross-cutting, such as signals, thread/process exit, DL operations, etc.
    pub fn do_pending_operations(ctx: &mut FunctionEnvMut<'_, Self>) -> Result<(), WasiError> {
        Self::do_pending_link_operations(ctx, true)?;
        _ = Self::process_signals_and_exit(ctx)?;
        Ok(())
    }

    pub fn do_pending_link_operations(
        ctx: &mut FunctionEnvMut<'_, Self>,
        fast: bool,
    ) -> Result<(), WasiError> {
        if let Some(linker) = ctx.data().inner().linker().cloned()
            && let Err(e) = linker.do_pending_link_operations(ctx, fast)
        {
            tracing::warn!(err = ?e, "Failed to process pending link operations");
            return Err(WasiError::Exit(Errno::Noexec.into()));
        }
        Ok(())
    }

    /// Porcesses any signals that are batched up or any forced exit codes
    pub fn process_signals_and_exit(ctx: &mut FunctionEnvMut<'_, Self>) -> WasiResult<bool> {
        // If a signal handler has never been set then we need to handle signals
        // differently
        let env = ctx.data();
        let env_inner = env
            .try_inner()
            .ok_or_else(|| WasiError::Exit(Errno::Fault.into()))?;
        let inner = env_inner.main_module_instance_handles();
        if !inner.signal_set {
            let signals = env.thread.pop_signals();
            if !signals.is_empty() {
                for sig in signals {
                    if sig == Signal::Sigint
                        || sig == Signal::Sigquit
                        || sig == Signal::Sigkill
                        || sig == Signal::Sigabrt
                        || sig == Signal::Sigpipe
                    {
                        let exit_code = env.thread.set_or_get_exit_code_for_signal(sig);
                        return Err(WasiError::Exit(exit_code));
                    } else {
                        tracing::trace!(pid=%env.pid(), ?sig, "Signal ignored");
                    }
                }
                return Ok(Ok(true));
            }
        }

        // Check for forced exit
        if let Some(forced_exit) = env.should_exit() {
            return Err(WasiError::Exit(forced_exit));
        }

        Self::process_signals(ctx)
    }

    /// Porcesses any signals that are batched up
    pub(crate) fn process_signals(ctx: &mut FunctionEnvMut<'_, Self>) -> WasiResult<bool> {
        // If a signal handler has never been set then we need to handle signals
        // differently
        let env = ctx.data();
        let env_inner = env
            .try_inner()
            .ok_or_else(|| WasiError::Exit(Errno::Fault.into()))?;
        let inner = env_inner.main_module_instance_handles();
        if !inner.signal_set {
            return Ok(Ok(false));
        }

        // Check for any signals that we need to trigger
        // (but only if a signal handler is registered)
        let ret = if inner.signal.as_ref().is_some() {
            let signals = env.thread.pop_signals();
            Self::process_signals_internal(ctx, signals)?
        } else {
            false
        };

        Ok(Ok(ret))
    }

    pub(crate) fn process_signals_internal(
        ctx: &mut FunctionEnvMut<'_, Self>,
        mut signals: Vec<Signal>,
    ) -> Result<bool, WasiError> {
        let env = ctx.data();
        let env_inner = env
            .try_inner()
            .ok_or_else(|| WasiError::Exit(Errno::Fault.into()))?;
        let inner = env_inner.main_module_instance_handles();
        if let Some(handler) = inner.signal.clone() {
            // We might also have signals that trigger on timers
            let mut now = 0;
            {
                let mut has_signal_interval = false;
                let mut inner = env.process.inner.0.lock().unwrap();
                if !inner.signal_intervals.is_empty() {
                    now = platform_clock_time_get(Snapshot0Clockid::Monotonic, 1_000_000).unwrap()
                        as u128;
                    for signal in inner.signal_intervals.values() {
                        let elapsed = now - signal.last_signal;
                        if elapsed >= signal.interval.as_nanos() {
                            has_signal_interval = true;
                            break;
                        }
                    }
                }
                if has_signal_interval {
                    for signal in inner.signal_intervals.values_mut() {
                        let elapsed = now - signal.last_signal;
                        if elapsed >= signal.interval.as_nanos() {
                            signal.last_signal = now;
                            signals.push(signal.signal);
                        }
                    }
                    // A one-shot timer (setitimer with a zero it_interval)
                    // fires once.
                    inner
                        .signal_intervals
                        .retain(|_, signal| signal.repeat || signal.last_signal != now);
                }
            }

            let mut processed_guest_signal = false;
            for signal in signals {
                // Skip over Sigwakeup, which is host-side-only
                if matches!(signal, Signal::Sigwakeup) {
                    continue;
                }
                processed_guest_signal = true;

                tracing::trace!(
                    pid=%ctx.data().pid(),
                    ?signal,
                    "processing signal via handler",
                );
                if let Err(err) = handler.call(ctx, signal as i32) {
                    match err.downcast::<WasiError>() {
                        Ok(wasi_err) => {
                            tracing::warn!(
                                pid=%ctx.data().pid(),
                                wasi_err=&wasi_err as &dyn std::error::Error,
                                "signal handler wasi error",
                            );
                            return Err(wasi_err);
                        }
                        Err(runtime_err) => {
                            // anything other than a kill command should report
                            // the error, killed things may not gracefully close properly
                            if signal != Signal::Sigkill {
                                tracing::warn!(
                                    pid=%ctx.data().pid(),
                                    runtime_err=&runtime_err as &dyn std::error::Error,
                                    "signal handler runtime error",
                                );
                            }
                            return Err(WasiError::Exit(Errno::Intr.into()));
                        }
                    }
                }
                tracing::trace!(
                    pid=%ctx.data().pid(),
                    "signal processed",
                );
            }
            Ok(processed_guest_signal)
        } else {
            tracing::trace!("no signal handler");
            Ok(false)
        }
    }

    /// Returns an exit code if the thread or process has been forced to exit
    pub fn should_exit(&self) -> Option<ExitCode> {
        // Check for forced exit
        if let Some(forced_exit) = self.thread.try_join() {
            return Some(forced_exit.unwrap_or_else(|err| {
                tracing::debug!(
                    error = &*err as &dyn std::error::Error,
                    "exit runtime error",
                );
                Errno::Child.into()
            }));
        }
        if let Some(forced_exit) = self.process.try_join() {
            return Some(forced_exit.unwrap_or_else(|err| {
                tracing::debug!(
                    error = &*err as &dyn std::error::Error,
                    "exit runtime error",
                );
                Errno::Child.into()
            }));
        }
        None
    }

    /// Accesses the virtual networking implementation
    pub fn net(&self) -> &DynVirtualNetworking {
        self.runtime.networking()
    }

    /// Providers safe access to the initialized part of WasiEnv
    /// (it must be initialized before it can be used)
    pub(crate) fn inner(&self) -> WasiInstanceGuard<'_> {
        self.inner.get().expect(
            "You must initialize the WasiEnv before using it and can not pass it between threads",
        )
    }

    /// Provides safe access to the initialized part of WasiEnv
    /// (it must be initialized before it can be used)
    pub(crate) fn inner_mut(&mut self) -> WasiInstanceGuardMut<'_> {
        self.inner.get_mut().expect(
            "You must initialize the WasiEnv before using it and can not pass it between threads",
        )
    }

    /// Providers safe access to the initialized part of WasiEnv
    pub(crate) fn try_inner(&self) -> Option<WasiInstanceGuard<'_>> {
        self.inner.get()
    }

    /// Providers safe access to the initialized part of WasiEnv
    /// (it must be initialized before it can be used)
    #[allow(dead_code)]
    pub(crate) fn try_inner_mut(&mut self) -> Option<WasiInstanceGuardMut<'_>> {
        self.inner.get_mut()
    }

    /// Sets the inner object (this should only be called when
    /// creating the instance and eventually should be moved out
    /// of the WasiEnv)
    #[doc(hidden)]
    pub(crate) fn set_inner(&mut self, handles: WasiModuleTreeHandles) {
        self.inner.set(handles);
        self.refresh_deep_sleep_capability();
    }

    /// Swaps this inner with the WasiEnvironment of another, this
    /// is used by the vfork so that the inner handles can be restored
    /// after the vfork finishes.
    #[doc(hidden)]
    pub(crate) fn swap_inner(&mut self, other: &mut Self) {
        std::mem::swap(&mut self.inner, &mut other.inner);
        std::mem::swap(
            &mut self.current_task_wasm_owner,
            &mut other.current_task_wasm_owner,
        );
    }

    /// Tries to clone the instance from this environment, but only if it's a static
    /// module, since dynamically linked modules are made up of multiple instances.
    pub fn try_clone_instance(&self) -> Option<Instance> {
        let guard = self.inner.get();
        match guard {
            Some(guard) => guard
                .static_module_instance_handles()
                .map(|instance| instance.instance.clone()),
            None => None,
        }
    }

    /// Providers safe access to the memory
    /// (it must be initialized before it can be used)
    pub fn try_memory(&self) -> Option<WasiInstanceGuardMemory<'_>> {
        self.try_inner().map(|i| i.memory())
    }

    /// Providers safe access to the memory
    /// (it must be initialized before it can be used)
    ///
    /// # Safety
    /// This has been marked as unsafe as it will panic if its executed
    /// on the wrong thread or before the inner is set
    pub unsafe fn memory(&self) -> WasiInstanceGuardMemory<'_> {
        self.try_memory().expect(
            "You must initialize the WasiEnv before using it and can not pass it between threads",
        )
    }

    /// Providers safe access to the memory
    /// (it must be initialized before it can be used)
    pub fn try_memory_view<'a>(
        &self,
        store: &'a (impl AsStoreRef + ?Sized),
    ) -> Option<MemoryView<'a>> {
        self.try_memory().map(|m| m.view(store))
    }

    /// Providers safe access to the memory
    /// (it must be initialized before it can be used)
    ///
    /// # Safety
    /// This has been marked as unsafe as it will panic if its executed
    /// on the wrong thread or before the inner is set
    pub unsafe fn memory_view<'a>(&self, store: &'a (impl AsStoreRef + ?Sized)) -> MemoryView<'a> {
        self.try_memory_view(store).expect(
            "You must initialize the WasiEnv before using it and can not pass it between threads",
        )
    }

    /// Copy the lazy reference so that when it's initialized during the
    /// export phase, all the other references get a copy of it
    #[allow(dead_code)]
    pub(crate) fn try_memory_clone(&self) -> Option<Memory> {
        self.try_inner()
            .map(|i| i.main_module_instance_handles().memory_clone())
    }

    /// Get the WASI state
    pub(crate) fn state(&self) -> &WasiState {
        &self.state
    }

    /// Get the `VirtualFile` object at stdout
    pub fn stdout(&self) -> Result<Option<Box<dyn VirtualFile + Send + Sync + 'static>>, FsError> {
        self.state.stdout()
    }

    /// Get the `VirtualFile` object at stderr
    pub fn stderr(&self) -> Result<Option<Box<dyn VirtualFile + Send + Sync + 'static>>, FsError> {
        self.state.stderr()
    }

    /// Get the `VirtualFile` object at stdin
    pub fn stdin(&self) -> Result<Option<Box<dyn VirtualFile + Send + Sync + 'static>>, FsError> {
        self.state.stdin()
    }

    /// Returns true if the process should perform snapshots or not
    pub fn should_journal(&self) -> bool {
        self.enable_journal && !self.replaying_journal
    }

    /// Returns true if the environment has an active journal
    #[cfg(feature = "journal")]
    pub fn has_active_journal(&self) -> bool {
        self.runtime().active_journal().is_some()
    }

    /// Returns the active journal or fails with an error
    #[cfg(feature = "journal")]
    pub fn active_journal(&self) -> Result<&DynJournal, Errno> {
        self.runtime().active_journal().ok_or_else(|| {
            tracing::debug!("failed to save thread exit as there is not active journal");
            Errno::Fault
        })
    }

    /// Returns true if a particular snapshot trigger is enabled
    #[cfg(feature = "journal")]
    pub fn has_snapshot_trigger(&self, trigger: SnapshotTrigger) -> bool {
        let guard = self.process.inner.0.lock().unwrap();
        guard.snapshot_on.contains(&trigger)
    }

    /// Returns true if a particular snapshot trigger is enabled
    #[cfg(feature = "journal")]
    pub fn pop_snapshot_trigger(&mut self, trigger: SnapshotTrigger) -> bool {
        let mut guard = self.process.inner.0.lock().unwrap();
        if trigger.only_once() {
            guard.snapshot_on.remove(&trigger)
        } else {
            guard.snapshot_on.contains(&trigger)
        }
    }

    /// Internal helper function to get a standard device handle.
    /// Expects one of `__WASI_STDIN_FILENO`, `__WASI_STDOUT_FILENO`, `__WASI_STDERR_FILENO`.
    pub fn std_dev_get(
        &self,
        fd: crate::syscalls::WasiFd,
    ) -> Result<Option<Box<dyn VirtualFile + Send + Sync + 'static>>, FsError> {
        self.state.std_dev_get(fd)
    }

    /// Unsafe:
    ///
    /// This will access the memory of the WASM process and create a view into it which is
    /// inherently unsafe as it could corrupt the memory. Also accessing the memory is not
    /// thread safe.
    pub(crate) unsafe fn get_memory_and_wasi_state<'a>(
        &'a self,
        store: &'a impl AsStoreRef,
        _mem_index: u32,
    ) -> (MemoryView<'a>, &'a WasiState) {
        let memory = unsafe { self.memory_view(store) };
        let state = self.state.deref();
        (memory, state)
    }

    /// Unsafe:
    ///
    /// This will access the memory of the WASM process and create a view into it which is
    /// inherently unsafe as it could corrupt the memory. Also accessing the memory is not
    /// thread safe.
    pub(crate) unsafe fn get_memory_and_wasi_state_and_inodes<'a>(
        &'a self,
        store: &'a impl AsStoreRef,
        _mem_index: u32,
    ) -> (MemoryView<'a>, &'a WasiState, &'a WasiInodes) {
        let memory = unsafe { self.memory_view(store) };
        let state = self.state.deref();
        let inodes = &state.inodes;
        (memory, state, inodes)
    }

    pub(crate) fn get_wasi_state_and_inodes(&self) -> (&WasiState, &WasiInodes) {
        let state = self.state.deref();
        let inodes = &state.inodes;
        (state, inodes)
    }

    pub fn use_package(&self, pkg: &BinaryPackage) -> Result<(), WasiStateCreationError> {
        block_on(self.use_package_async(pkg))
    }

    /// Make all the commands in a [`BinaryPackage`] available to the WASI
    /// instance.
    ///
    /// The [`BinaryPackageCommand::atom()`][cmd-atom] will be saved to
    /// `/bin/command`.
    ///
    /// This will also merge the package's mount manifest
    /// ([`BinaryPackage::package_mounts`][pkg-fs]) into the current filesystem.
    ///
    /// [cmd-atom]: crate::bin_factory::BinaryPackageCommand::atom()
    /// [pkg-fs]: crate::bin_factory::BinaryPackage::package_mounts
    pub async fn use_package_async(
        &self,
        pkg: &BinaryPackage,
    ) -> Result<(), WasiStateCreationError> {
        tracing::trace!(package=%pkg.id, "merging package dependency into wasi environment");
        let root_fs = &self.state.fs.root_fs;

        // We first need to merge the package mounts into the main
        // filesystem, if they have not been merged already.
        if let Err(e) = self.state.fs.conditional_union(pkg).await {
            tracing::warn!(
                error = &e as &dyn std::error::Error,
                "Unable to merge the package mounts into the main filesystem",
            );
        }

        // Next, make sure all commands will be available

        if !pkg.commands.is_empty() {
            let _ = root_fs.create_dir(Path::new("/bin"));
            let _ = root_fs.create_dir(Path::new("/usr"));
            let _ = root_fs.create_dir(Path::new("/usr/bin"));

            for command in &pkg.commands {
                let path = format!("/bin/{}", command.name());
                let path2 = format!("/usr/bin/{}", command.name());
                let path = Path::new(path.as_str());
                let path2 = Path::new(path2.as_str());

                let atom = command.atom();

                if let Err(err) = write_readonly_buffer_to_fs(root_fs, path, &atom).await {
                    tracing::debug!(
                        "failed to add package [{}] command [{}] - {}",
                        pkg.id,
                        command.name(),
                        err
                    );
                    continue;
                }
                if let Err(err) = write_readonly_buffer_to_fs(root_fs, path2, &atom).await {
                    tracing::debug!(
                        "failed to add package [{}] command [{}] - {}",
                        pkg.id,
                        command.name(),
                        err
                    );
                    continue;
                }

                let mut package = pkg.clone();
                package.entrypoint_cmd = Some(command.name().to_string());
                let package_arc = Arc::new(package);
                self.bin_factory
                    .set_binary(path.to_string_lossy().as_ref(), &package_arc);
                self.bin_factory
                    .set_binary(path2.to_string_lossy().as_ref(), &package_arc);

                tracing::debug!(
                    package=%pkg.id,
                    command_name=command.name(),
                    path=%path.display(),
                    "Injected a command into the filesystem",
                );
            }
        }

        Ok(())
    }

    /// Given a list of packages, load them from the registry and make them
    /// available.
    pub fn uses<I>(&self, uses: I) -> Result<(), WasiStateCreationError>
    where
        I: IntoIterator<Item = String>,
    {
        let rt = self.runtime();

        for package_name in uses {
            let specifier = package_name.parse::<PackageSource>().map_err(|e| {
                WasiStateCreationError::WasiIncludePackageError(format!(
                    "package_name={package_name}, {e}",
                ))
            })?;
            let pkg = block_on(BinaryPackage::from_registry(&specifier, rt)).map_err(|e| {
                WasiStateCreationError::WasiIncludePackageError(format!(
                    "package_name={package_name}, {e}",
                ))
            })?;
            self.use_package(&pkg)?;
        }

        Ok(())
    }

    #[cfg(feature = "sys")]
    pub fn map_commands(
        &self,
        map_commands: std::collections::HashMap<String, std::path::PathBuf>,
    ) -> Result<(), WasiStateCreationError> {
        // Load all the mapped atoms
        #[allow(unused_imports)]
        use std::path::Path;

        use shared_buffer::OwnedBuffer;
        #[allow(unused_imports)]
        use virtual_fs::FileSystem;

        #[cfg(feature = "sys")]
        for (command, target) in map_commands.iter() {
            // Read the file
            let file = std::fs::read(target).map_err(|err| {
                WasiStateCreationError::WasiInheritError(format!(
                    "failed to read local binary [{}] - {}",
                    target.as_os_str().to_string_lossy(),
                    err
                ))
            })?;
            let file = OwnedBuffer::from(file);

            let path = format!("/bin/{command}");
            let path = Path::new(path.as_str());
            if let Err(err) = block_on(write_readonly_buffer_to_fs(
                &self.state.fs.root_fs,
                path,
                &file,
            )) {
                tracing::debug!("failed to add atom command [{}] - {}", command, err);
                continue;
            }

            let path = format!("/usr/bin/{command}");
            let path = Path::new(path.as_str());
            if let Err(err) = block_on(write_readonly_buffer_to_fs(
                &self.state.fs.root_fs,
                path,
                &file,
            )) {
                tracing::debug!("failed to add atom command [{}] - {}", command, err);
                continue;
            }
        }
        Ok(())
    }

    /// Cleans up all the open files (if this is the main thread)
    #[allow(clippy::await_holding_lock)]
    pub fn blocking_on_exit(&self, process_exit_code: Option<ExitCode>) {
        let cleanup = self.on_exit(process_exit_code);
        block_on(cleanup);
    }

    /// Cleans up all the open files (if this is the main thread)
    #[allow(clippy::await_holding_lock)]
    pub fn on_exit(&self, process_exit_code: Option<ExitCode>) -> BoxFuture<'static, ()> {
        const CLEANUP_TIMEOUT: Duration = Duration::from_secs(10);

        if process_exit_code.is_some() {}

        // If snap-shooting is enabled then we should record an event that the thread has exited.
        #[cfg(feature = "journal")]
        if self.should_journal() && self.has_active_journal() {
            if let Err(err) = JournalEffector::save_thread_exit(self, self.tid(), process_exit_code)
            {
                tracing::warn!("failed to save snapshot event for thread exit - {}", err);
            }

            if self.thread.is_main()
                && let Err(err) = JournalEffector::save_process_exit(self, process_exit_code)
            {
                tracing::warn!("failed to save snapshot event for process exit - {}", err);
            }
        }

        // If the process wants to exit, also close all files and terminate it
        if let Some(process_exit_code) = process_exit_code {
            let process = self.process.clone();
            let disable_fs_cleanup = self.disable_fs_cleanup;
            let pid = self.pid();

            let timeout = self.tasks().sleep_now(CLEANUP_TIMEOUT);
            let state = self.state.clone();
            Box::pin(async move {
                if !disable_fs_cleanup {
                    tracing::trace!(pid = %pid, "cleaning up open file handles");

                    // Perform the clean operation using the asynchronous runtime
                    tokio::select! {
                        _ = timeout => {
                            tracing::debug!(
                                "WasiEnv::cleanup has timed out after {CLEANUP_TIMEOUT:?}"
                            );
                        },
                        _ = state.fs.close_all() => { }
                    }

                    // Now send a signal that the thread is terminated
                    process.signal_process(Signal::Sigquit);
                }

                // Terminate the process
                process.terminate(process_exit_code);
            })
        } else {
            Box::pin(async {})
        }
    }

    pub fn prepare_spawn(&self, cmd: &BinaryPackageCommand) {
        if let Ok(Some(Wasi {
            main_args,
            env: env_vars,
            exec_name,
            ..
        })) = cmd.metadata().wasi()
        {
            if let Some(env_vars) = env_vars {
                let env_vars = env_vars
                    .into_iter()
                    .map(|env_var| {
                        let (k, v) = env_var.split_once('=').unwrap();

                        (k.to_string(), v.as_bytes().to_vec())
                    })
                    .collect::<Vec<_>>();

                let env_vars = conv_env_vars(env_vars);

                self.state
                    .envs
                    .lock()
                    .unwrap()
                    .extend_from_slice(env_vars.as_slice());
            }

            if let Some(main_args) = main_args {
                let mut args: std::sync::MutexGuard<'_, Vec<String>> =
                    self.state.args.lock().unwrap();
                // Insert main-args before user args
                args.splice(1..1, main_args);
            }

            if let Some(exec_name) = exec_name {
                self.state.args.lock().unwrap()[0] = exec_name;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wasmer::Engine;

    fn enter_tokio_runtime() -> Option<tokio::runtime::Runtime> {
        #[cfg(not(target_arch = "wasm32"))]
        {
            Some(
                tokio::runtime::Builder::new_multi_thread()
                    .enable_all()
                    .build()
                    .unwrap(),
            )
        }

        #[cfg(target_arch = "wasm32")]
        {
            None
        }
    }

    #[test]
    fn repeated_reinit_uses_fresh_registered_epoch_and_plateaus_counts() {
        let runtime = enter_tokio_runtime();
        let _runtime_guard = runtime.as_ref().map(|runtime| runtime.enter());
        let mut env = WasiEnv::builder("dcgi-reinit-test")
            .engine(Engine::default())
            .build()
            .unwrap();
        let plane = env.control_plane.clone();
        let mut previous_pid = env.pid();

        for _ in 0..8 {
            env.process.terminate(Errno::Success.into());
            env.reinit().unwrap();

            assert_ne!(env.pid(), previous_pid);
            previous_pid = env.pid();
            assert_eq!(plane.registered_process_count(), 1);
            assert_eq!(plane.active_task_count(), 1);
            assert_eq!(env.owned_handles.len(), 1);
            assert_eq!(env.process.active_threads(), 1);
            assert_eq!(env.process.all_threads(), vec![env.tid()]);
            let registered = plane.get_process(env.pid()).unwrap();
            assert!(registered.same_identity(&env.process));
        }

        env.process.terminate(Errno::Success.into());
        plane.retire_process_epoch(&env.process).unwrap();
        env.thread.retire_task_registration();
        env.owned_handles.clear();
        assert_eq!(plane.registered_process_count(), 0);
        assert_eq!(plane.active_task_count(), 0);
    }

    #[test]
    fn repeated_child_construction_keeps_main_handle_owned_by_child() {
        let runtime = enter_tokio_runtime();
        let _runtime_guard = runtime.as_ref().map(|runtime| runtime.enter());
        let env = WasiEnv::builder("child-handle-plateau-test")
            .engine(Engine::default())
            .build()
            .unwrap();
        let plane = env.control_plane.clone();
        let baseline_handles = env.owned_handles.len();
        let baseline_tasks = plane.active_task_count();
        let baseline_processes = plane.registered_process_count();

        for _ in 0..32 {
            let (child_env, construction_handle, registration) = env.fork_guarded().unwrap();
            assert_eq!(env.owned_handles.len(), baseline_handles);
            assert_eq!(child_env.owned_handles.len(), 1);
            assert_eq!(plane.active_task_count(), baseline_tasks + 1);
            assert_eq!(plane.registered_process_count(), baseline_processes);

            // Aborting an unpublished launch drops the child-owned clone; the
            // parent never becomes a lifetime owner for the child main task.
            drop(registration);
            drop(construction_handle);
            drop(child_env);
            assert_eq!(env.owned_handles.len(), baseline_handles);
            assert_eq!(plane.active_task_count(), baseline_tasks);
            assert_eq!(plane.registered_process_count(), baseline_processes);
            assert_eq!(env.process.lock().pending_child_publications, 0);
        }
    }

    #[test]
    fn reinit_rejects_a_running_epoch_without_mutation() {
        let runtime = enter_tokio_runtime();
        let _runtime_guard = runtime.as_ref().map(|runtime| runtime.enter());
        let mut env = WasiEnv::builder("dcgi-running-test")
            .engine(Engine::default())
            .build()
            .unwrap();
        let pid = env.pid();
        let error = env.reinit().unwrap_err();

        assert!(matches!(
            error,
            WasiStateCreationError::ControlPlane(ControlPlaneError::ProcessStillRunning {
                pid: running_pid
            }) if running_pid == pid.raw()
        ));
        assert_eq!(env.pid(), pid);
        assert_eq!(env.control_plane.registered_process_count(), 1);
        assert_eq!(env.control_plane.active_task_count(), 1);
        assert!(!env.process.lock().retiring);
    }

    #[test]
    fn reinit_requires_terminal_status_and_execution_quiescence() {
        let runtime = enter_tokio_runtime();
        let _runtime_guard = runtime.as_ref().map(|runtime| runtime.enter());
        let mut env = WasiEnv::builder("dcgi-execution-lease-test")
            .engine(Engine::default())
            .build()
            .unwrap();
        let plane = env.control_plane.clone();
        let old_pid = env.pid();
        let lease = env.process.acquire_execution_lease().unwrap();
        env.process.terminate(Errno::Success.into());

        assert_eq!(
            env.reinit().unwrap_err(),
            WasiStateCreationError::ControlPlane(ControlPlaneError::ProcessStillRunning {
                pid: old_pid.raw(),
            })
        );
        assert_eq!(env.pid(), old_pid);
        assert!(!env.process.lock().retiring);
        assert!(plane.get_process(old_pid).is_some());

        drop(lease);
        env.reinit().unwrap();
        assert_ne!(env.pid(), old_pid);
        assert!(plane.get_process(old_pid).is_none());
        assert_eq!(plane.registered_process_count(), 1);
        assert_eq!(plane.active_task_count(), 1);
    }

    #[test]
    fn reinit_rejects_live_background_thread_without_mutating_epoch() {
        let runtime = enter_tokio_runtime();
        let _runtime_guard = runtime.as_ref().map(|runtime| runtime.enter());
        let mut env = WasiEnv::builder("dcgi-live-thread-test")
            .engine(Engine::default())
            .build()
            .unwrap();
        let plane = env.control_plane.clone();
        let pid = env.pid();
        let background = env
            .process
            .new_thread(
                WasiMemoryLayout::default(),
                ThreadStartType::ThreadSpawn { start_ptr: 0 },
            )
            .unwrap();
        env.process.terminate(Errno::Success.into());

        let error = env.reinit().unwrap_err();
        assert_eq!(
            error,
            WasiStateCreationError::ControlPlane(ControlPlaneError::ProcessHasLiveThreads {
                pid: pid.raw(),
                count: 1,
            })
        );
        assert_eq!(env.pid(), pid);
        assert_eq!(env.process.active_threads(), 2);
        assert_eq!(plane.registered_process_count(), 1);
        assert_eq!(plane.active_task_count(), 2);
        assert!(!env.process.lock().retiring);

        drop(background);
        env.reinit().unwrap();
        assert_ne!(env.pid(), pid);
        assert_eq!(plane.registered_process_count(), 1);
        assert_eq!(plane.active_task_count(), 1);
    }

    #[test]
    fn reinit_rejects_live_child_then_reaps_finished_child_exactly() {
        let runtime = enter_tokio_runtime();
        let _runtime_guard = runtime.as_ref().map(|runtime| runtime.enter());
        let mut env = WasiEnv::builder("dcgi-live-child-test")
            .engine(Engine::default())
            .build()
            .unwrap();
        let plane = env.control_plane.clone();
        let parent_pid = env.pid();
        let (child, child_main, mut child_registration) = plane
            .new_child_process_with_main_thread_guarded(
                &env.process,
                ModuleHash::random(),
                WasiMemoryLayout::default(),
            )
            .unwrap();
        child_registration.commit_child().unwrap();
        child_registration.complete_child_launch(env.tasks());
        let child_pid = child.pid();
        env.process.terminate(Errno::Success.into());

        let error = env.reinit().unwrap_err();
        assert_eq!(
            error,
            WasiStateCreationError::ControlPlane(ControlPlaneError::ProcessHasLiveChildren {
                pid: parent_pid.raw(),
                count: 1,
            })
        );
        assert_eq!(env.pid(), parent_pid);
        assert_eq!(env.process.lock().children.len(), 1);
        assert_eq!(plane.registered_process_count(), 2);
        assert_eq!(plane.active_task_count(), 2);
        assert!(!env.process.lock().retiring);

        child.terminate(Errno::Success.into());
        drop(child_main);
        env.reinit().unwrap();
        assert_ne!(env.pid(), parent_pid);
        assert!(plane.get_process(child_pid).is_none());
        assert_eq!(plane.registered_process_count(), 1);
        assert_eq!(plane.active_task_count(), 1);
    }

    #[test]
    fn reinit_cannot_cross_inflight_child_publication() {
        let runtime = enter_tokio_runtime();
        let _runtime_guard = runtime.as_ref().map(|runtime| runtime.enter());
        let mut env = WasiEnv::builder("dcgi-pending-child-test")
            .engine(Engine::default())
            .build()
            .unwrap();
        let plane = env.control_plane.clone();
        let parent_pid = env.pid();
        let (child_env, child_handle, child_registration) = env.fork_guarded().unwrap();
        env.process.terminate(Errno::Success.into());

        let error = env.reinit().unwrap_err();
        assert_eq!(
            error,
            WasiStateCreationError::ControlPlane(ControlPlaneError::ProcessHasLiveChildren {
                pid: parent_pid.raw(),
                count: 1,
            })
        );
        assert_eq!(plane.registered_process_count(), 1);
        assert_eq!(plane.active_task_count(), 2);
        assert!(!env.process.lock().retiring);

        drop(child_registration);
        drop(child_handle);
        drop(child_env);
        env.reinit().unwrap();
        assert_ne!(env.pid(), parent_pid);
        assert_eq!(plane.registered_process_count(), 1);
        assert_eq!(plane.active_task_count(), 1);
    }

    #[test]
    fn sealed_epoch_is_terminal_after_later_reset_failure() {
        let runtime = enter_tokio_runtime();
        let _runtime_guard = runtime.as_ref().map(|runtime| runtime.enter());
        let mut env = WasiEnv::builder("dcgi-terminal-reset-test")
            .engine(Engine::default())
            .build()
            .unwrap();
        let plane = env.control_plane.clone();
        let pid = env.pid();
        env.process.terminate(Errno::Success.into());
        assert!(env.process.begin_epoch_retirement().unwrap().is_empty());

        let error = env.reinit().unwrap_err();
        assert_eq!(
            error,
            WasiStateCreationError::ControlPlane(ControlPlaneError::ProcessRetiring {
                pid: pid.raw(),
            })
        );
        assert_eq!(env.pid(), pid);
        assert_eq!(plane.registered_process_count(), 1);
        assert_eq!(plane.active_task_count(), 1);

        plane.retire_process_epoch(&env.process).unwrap();
        env.process.retire_epoch_task_registrations();
        env.owned_handles.clear();
    }

    #[test]
    fn public_fork_publishes_and_adopts_before_releasing_parent_permit() {
        let runtime = enter_tokio_runtime();
        let _runtime_guard = runtime.as_ref().map(|runtime| runtime.enter());
        let mut env = WasiEnv::builder("public-fork-adoption-test")
            .engine(Engine::default())
            .build()
            .unwrap();
        let plane = env.control_plane.clone();
        let (child_env, child_handle) = env.fork().unwrap();
        let child_pid = child_env.pid();

        assert!(
            env.process
                .lock()
                .children
                .iter()
                .any(|child| child.same_identity(&child_env.process))
        );
        assert!(
            plane
                .get_process(child_pid)
                .unwrap()
                .same_identity(&child_env.process)
        );
        assert_eq!(plane.registered_process_count(), 2);
        assert_eq!(plane.active_task_count(), 2);

        child_env.process.terminate(Errno::Success.into());
        drop(child_handle);
        env.process.terminate(Errno::Success.into());
        env.reinit().unwrap();
        assert!(plane.get_process(child_pid).is_none());
        assert_eq!(plane.registered_process_count(), 1);
        assert_eq!(plane.active_task_count(), 1);
    }

    #[test]
    fn reinit_recursively_retires_finished_grandchildren() {
        let runtime = enter_tokio_runtime();
        let _runtime_guard = runtime.as_ref().map(|runtime| runtime.enter());
        let mut env = WasiEnv::builder("dcgi-grandchild-retirement-test")
            .engine(Engine::default())
            .build()
            .unwrap();
        let plane = env.control_plane.clone();
        let (child_env, child_handle) = env.fork().unwrap();
        let child_pid = child_env.pid();
        let (grandchild_env, grandchild_handle) = child_env.fork().unwrap();
        let grandchild_pid = grandchild_env.pid();

        grandchild_env.process.terminate(Errno::Success.into());
        drop(grandchild_handle);
        child_env.process.terminate(Errno::Success.into());
        drop(child_handle);
        env.process.terminate(Errno::Success.into());

        env.reinit().unwrap();
        assert!(plane.get_process(child_pid).is_none());
        assert!(plane.get_process(grandchild_pid).is_none());
        assert_eq!(plane.registered_process_count(), 1);
        assert_eq!(plane.active_task_count(), 1);
        assert!(env.process.lock().children.is_empty());
    }

    #[test]
    fn descendant_validation_failure_seals_no_process_in_tree() {
        let runtime = enter_tokio_runtime();
        let _runtime_guard = runtime.as_ref().map(|runtime| runtime.enter());
        let mut env = WasiEnv::builder("dcgi-tree-validation-transaction-test")
            .engine(Engine::default())
            .build()
            .unwrap();
        let (child_env, child_handle) = env.fork().unwrap();
        let (grandchild_env, grandchild_handle) = child_env.fork().unwrap();

        child_env.process.terminate(Errno::Success.into());
        env.process.terminate(Errno::Success.into());
        assert!(matches!(
            env.reinit().unwrap_err(),
            WasiStateCreationError::ControlPlane(ControlPlaneError::ProcessHasLiveChildren {
                count: 1,
                ..
            })
        ));
        assert!(!env.process.lock().retiring);
        assert!(!child_env.process.lock().retiring);
        assert!(!grandchild_env.process.lock().retiring);

        grandchild_env.process.terminate(Errno::Success.into());
        drop(grandchild_handle);
        drop(child_handle);
        env.reinit().unwrap();
        assert_eq!(env.control_plane.registered_process_count(), 1);
        assert_eq!(env.control_plane.active_task_count(), 1);
    }

    #[test]
    fn stale_environment_cannot_fork_or_start_threads_after_reinit() {
        let runtime = enter_tokio_runtime();
        let _runtime_guard = runtime.as_ref().map(|runtime| runtime.enter());
        let mut env = WasiEnv::builder("dcgi-stale-epoch-test")
            .engine(Engine::default())
            .build()
            .unwrap();
        let stale = env.clone();
        let stale_pid = stale.pid();
        let plane = env.control_plane.clone();

        env.process.terminate(Errno::Success.into());
        env.reinit().unwrap();
        assert_ne!(env.pid(), stale_pid);

        assert_eq!(
            stale.fork().unwrap_err(),
            ControlPlaneError::ProcessRetiring {
                pid: stale_pid.raw(),
            }
        );
        assert_eq!(
            stale
                .process
                .new_thread(WasiMemoryLayout::default(), ThreadStartType::MainThread)
                .unwrap_err(),
            ControlPlaneError::ProcessRetiring {
                pid: stale_pid.raw(),
            }
        );
        assert_eq!(plane.registered_process_count(), 1);
        assert_eq!(plane.active_task_count(), 1);
        assert!(plane.get_process(stale_pid).is_none());
        assert!(stale.process.lock().children.is_empty());
        assert_eq!(stale.process.lock().pending_child_publications, 0);
    }

    #[test]
    fn retargeted_thread_clone_drops_calling_thread_execution_ownership() {
        let runtime = enter_tokio_runtime();
        let _runtime_guard = runtime.as_ref().map(|runtime| runtime.enter());
        let mut env = WasiEnv::builder("thread-clone-ownership-test")
            .engine(Engine::default())
            .build()
            .unwrap();
        let owner = Arc::new(());
        let main = env.thread.clone();
        env.bind_pending_task_wasm_execution(&main, &owner);
        let deferred = env.acquire_parent_execution_guard().unwrap();
        env.deferred_parent_execution = Some(deferred);
        assert_eq!(env.process.lock().execution_leases, 1);

        let spawned = env
            .process
            .new_thread(
                WasiMemoryLayout::default(),
                ThreadStartType::ThreadSpawn { start_ptr: 0 },
            )
            .unwrap();
        let spawned_thread = spawned.as_thread();
        let cloned =
            env.clone_for_thread_spawn(spawned_thread.clone(), WasiMemoryLayout::default());
        assert!(cloned.thread.same_identity(&spawned_thread));
        assert!(cloned.deferred_parent_execution.is_none());
        assert!(cloned.current_task_wasm_owner.upgrade().is_none());
        assert!(cloned.vfork.is_none());
        assert!(env.deferred_parent_execution.is_some());
        assert_eq!(env.process.lock().execution_leases, 1);

        let deferred = env.deferred_parent_execution.take().unwrap();
        env.restore_parent_execution_guard(deferred);
        assert_eq!(env.process.lock().execution_leases, 0);
        drop(spawned);
    }

    #[test]
    fn swap_inner_uses_exact_physical_owner_for_immediate_and_deferred_restore() {
        let runtime = enter_tokio_runtime();
        let _runtime_guard = runtime.as_ref().map(|runtime| runtime.enter());

        // Ordinary vfork restore returns to the same physical TaskWasm owner,
        // so the supplemental parent lease is consumed immediately.
        {
            let mut current = WasiEnv::builder("ordinary-vfork-owner-test")
                .engine(Engine::default())
                .build()
                .unwrap();
            let parent_process = current.process.clone();
            let parent_thread = current.thread.clone();
            let owner = Arc::new(());
            current.bind_pending_task_wasm_execution(&parent_thread, &owner);
            let supplemental = current.acquire_parent_execution_guard().unwrap();
            let (mut stored, _child_handle, mut registration) = current.fork_guarded().unwrap();
            registration.commit_child().unwrap();
            registration.complete_child_launch(current.tasks());

            stored.swap_inner(&mut current);
            std::mem::swap(&mut current, &mut stored);
            assert!(!current.process.same_identity(&stored.process));
            stored.swap_inner(&mut current);
            std::mem::swap(&mut current, &mut stored);
            assert!(current.process.same_identity(&parent_process));
            current.restore_parent_execution_guard(supplemental);
            assert!(current.deferred_parent_execution.is_none());
            assert_eq!(parent_process.lock().execution_leases, 0);
        }

        // A child successor has a different physical owner. Restoration must
        // retain exactly one parent lease and transfer it to a later exact
        // parent continuation before releasing it.
        {
            let mut current = WasiEnv::builder("deferred-vfork-owner-test")
                .engine(Engine::default())
                .build()
                .unwrap();
            let parent_process = current.process.clone();
            let parent_thread = current.thread.clone();
            let predecessor = Arc::new(());
            current.bind_pending_task_wasm_execution(&parent_thread, &predecessor);
            let supplemental = current.acquire_parent_execution_guard().unwrap();
            let (mut stored, _child_handle, mut registration) = current.fork_guarded().unwrap();
            registration.commit_child().unwrap();
            registration.complete_child_launch(current.tasks());

            stored.swap_inner(&mut current);
            std::mem::swap(&mut current, &mut stored);
            drop(predecessor);
            let child_successor = Arc::new(());
            let child_thread = current.thread.clone();
            current.bind_pending_task_wasm_execution(&child_thread, &child_successor);

            stored.swap_inner(&mut current);
            std::mem::swap(&mut current, &mut stored);
            current.restore_parent_execution_guard(supplemental);
            assert!(current.deferred_parent_execution.is_some());
            assert_eq!(parent_process.lock().execution_leases, 1);

            let mut parent_successor = current.take_for_same_thread_continuation();
            assert!(current.deferred_parent_execution.is_none());
            let successor_identity = Arc::new(());
            let successor_lease = parent_process.acquire_execution_lease().unwrap();
            parent_successor.bind_pending_task_wasm_execution(&parent_thread, &successor_identity);
            let deferred = parent_successor.deferred_parent_execution.take().unwrap();
            assert!(deferred.try_handoff_to_accepted_task_wasm(&parent_process, &parent_thread));
            assert_eq!(parent_process.lock().execution_leases, 1);
            drop(successor_lease);
            assert_eq!(parent_process.lock().execution_leases, 0);
            drop(child_successor);
        }
    }

    #[test]
    fn post_seal_main_thread_admission_failure_is_terminal_and_leak_free() {
        let runtime = enter_tokio_runtime();
        let _runtime_guard = runtime.as_ref().map(|runtime| runtime.enter());
        let mut env = WasiEnv::builder("dcgi-post-seal-admission-test")
            .engine(Engine::default())
            .build()
            .unwrap();
        let plane = env.control_plane.clone();
        let old_pid = env.pid();
        env.process.terminate(Errno::Success.into());
        plane.fail_next_task_admission();

        assert_eq!(
            env.reinit().unwrap_err(),
            WasiStateCreationError::ControlPlane(ControlPlaneError::TaskLimitReached {
                max: usize::MAX,
            })
        );
        assert_eq!(env.pid(), old_pid);
        assert!(env.process.lock().retiring);
        assert!(plane.get_process(old_pid).is_none());
        assert_eq!(plane.registered_process_count(), 0);
        assert_eq!(plane.active_task_count(), 0);

        assert_eq!(
            env.reinit().unwrap_err(),
            WasiStateCreationError::ControlPlane(ControlPlaneError::ProcessRetiring {
                pid: old_pid.raw(),
            })
        );
        assert_eq!(plane.registered_process_count(), 0);
        assert_eq!(plane.active_task_count(), 0);
    }
}
