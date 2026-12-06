//! Provides CLI-specific Wasix components.

use std::{io, sync::Arc, time::Duration};

use anyhow::Error;
use futures::future::BoxFuture;
use indicatif::ProgressBar;
use std::io::IsTerminal as _;
use wasmer::{Engine, Module};
use wasmer_config::package::PackageSource;
use wasmer_types::ModuleHash;
use wasmer_wasix::{
    SpawnError,
    bin_factory::{BinaryPackage, BinaryPackageCommand},
    runtime::{
        ModuleInput,
        module_cache::{
            HashedModuleData,
            progress::{ModuleLoadProgress, ModuleLoadProgressReporter},
        },
        resolver::{PackageSummary, QueryError},
    },
};
use webc::Container;

use oliphaunt_wasix_postmaster_executor::sealed::SealedRuntimeIdentity;

const GENERIC_TOKIO_RUNTIME_POLICY_ID: &str = "wasmer.cli.tokio.default.v1";
pub(super) const SEALED_POSTMASTER_TOKIO_RUNTIME_POLICY_ID: &str =
    "oliphaunt.wasix-postmaster.tokio.sealed-postmaster-2-worker.v1";
const SEALED_POSTMASTER_TOKIO_WORKER_THREADS: usize = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum CliTokioRuntimePolicy {
    Generic,
    SealedWasixPostmaster(SealedRuntimeIdentity),
}

impl CliTokioRuntimePolicy {
    pub(super) const fn select(identity: Option<SealedRuntimeIdentity>) -> Self {
        match identity {
            Some(identity) => Self::SealedWasixPostmaster(identity),
            None => Self::Generic,
        }
    }

    pub(super) const fn id(self) -> &'static str {
        match self {
            Self::Generic => GENERIC_TOKIO_RUNTIME_POLICY_ID,
            Self::SealedWasixPostmaster(_) => SEALED_POSTMASTER_TOKIO_RUNTIME_POLICY_ID,
        }
    }

    pub(super) const fn workload_id(self) -> Option<&'static str> {
        match self {
            Self::Generic => None,
            Self::SealedWasixPostmaster(identity) => Some(identity.workload_id()),
        }
    }

    pub(super) const fn configured_worker_threads(self) -> Option<usize> {
        match self {
            Self::Generic => None,
            Self::SealedWasixPostmaster(_) => Some(SEALED_POSTMASTER_TOKIO_WORKER_THREADS),
        }
    }

    pub(super) fn build(self) -> io::Result<tokio::runtime::Runtime> {
        match self {
            // Keep generic Wasmer behavior byte-for-byte equivalent to the
            // historical builder: Tokio owns its platform-default worker
            // selection and environment override semantics.
            Self::Generic => tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build(),
            Self::SealedWasixPostmaster(_) => tokio::runtime::Builder::new_multi_thread()
                .worker_threads(SEALED_POSTMASTER_TOKIO_WORKER_THREADS)
                .enable_all()
                .build(),
        }
    }
}

/// Special wasix runtime implementation for the CLI.
///
/// Wraps an undelrying runtime and adds progress monitoring for package
/// compilation.
#[derive(Debug)]
pub struct MonitoringRuntime<R> {
    pub runtime: Arc<R>,
    progress: ProgressBar,
    quiet_mode: bool,
}

impl<R> MonitoringRuntime<R> {
    pub fn new(runtime: R, progress: ProgressBar, quiet_mode: bool) -> Self {
        MonitoringRuntime {
            runtime: Arc::new(runtime),
            progress,
            quiet_mode,
        }
    }
}

impl<R: wasmer_wasix::Runtime + Send + Sync> wasmer_wasix::Runtime for MonitoringRuntime<R> {
    fn networking(&self) -> &virtual_net::DynVirtualNetworking {
        self.runtime.networking()
    }

    fn task_manager(&self) -> &Arc<dyn wasmer_wasix::VirtualTaskManager> {
        self.runtime.task_manager()
    }

    fn resource_limits(&self) -> wasmer_wasix::ResourceLimits {
        self.runtime.resource_limits()
    }

    fn package_loader(
        &self,
    ) -> Arc<dyn wasmer_wasix::runtime::package_loader::PackageLoader + Send + Sync> {
        let inner = self.runtime.package_loader();
        Arc::new(MonitoringPackageLoader {
            inner,
            progress: self.progress.clone(),
        })
    }

    fn module_cache(
        &self,
    ) -> Arc<dyn wasmer_wasix::runtime::module_cache::ModuleCache + Send + Sync> {
        self.runtime.module_cache()
    }

    fn source(&self) -> Arc<dyn wasmer_wasix::runtime::resolver::Source + Send + Sync> {
        let inner = self.runtime.source();
        Arc::new(MonitoringSource {
            inner,
            progress: self.progress.clone(),
        })
    }

    fn engine(&self) -> Engine {
        self.runtime.engine()
    }

    fn new_store(&self) -> wasmer::Store {
        self.runtime.new_store()
    }

    fn http_client(&self) -> Option<&wasmer_wasix::http::DynHttpClient> {
        self.runtime.http_client()
    }

    fn tty(&self) -> Option<&(dyn wasmer_wasix::os::TtyBridge + Send + Sync)> {
        self.runtime.tty()
    }

    fn additional_imports(
        &self,
        module: &Module,
        store: &mut wasmer::StoreMut,
    ) -> anyhow::Result<wasmer::Imports> {
        self.runtime.additional_imports(module, store)
    }

    fn configure_new_instance(
        &self,
        module: &Module,
        store: &mut wasmer::StoreMut,
        instance: &wasmer::Instance,
        imported_memory: Option<&wasmer::Memory>,
    ) -> anyhow::Result<()> {
        self.runtime
            .configure_new_instance(module, store, instance, imported_memory)
    }

    #[cfg(feature = "journal")]
    fn read_only_journals<'a>(
        &'a self,
    ) -> Box<dyn Iterator<Item = Arc<wasmer_wasix::journal::DynReadableJournal>> + 'a> {
        self.runtime.read_only_journals()
    }

    #[cfg(feature = "journal")]
    fn writable_journals<'a>(
        &'a self,
    ) -> Box<dyn Iterator<Item = Arc<wasmer_wasix::journal::DynJournal>> + 'a> {
        self.runtime.writable_journals()
    }

    #[cfg(feature = "journal")]
    fn active_journal(&self) -> Option<&'_ wasmer_wasix::journal::DynJournal> {
        self.runtime.active_journal()
    }

    fn resolve_module<'a>(
        &'a self,
        input: ModuleInput<'a>,
        engine: Option<&Engine>,
        on_progress: Option<ModuleLoadProgressReporter>,
    ) -> BoxFuture<'a, Result<Module, SpawnError>> {
        // If a progress reporter is already provided, or quiet mode is enabled,
        // just delegate to the inner runtime.
        if on_progress.is_some() || self.quiet_mode {
            return self.runtime.resolve_module(input, engine, on_progress);
        }

        // Compile with progress monitoring through the progress bar.

        use std::fmt::Write as _;

        let short_hash = input.hash().short_hash();
        let progress_msg = match &input {
            ModuleInput::Bytes(_) | ModuleInput::Hashed(_) => {
                format!("Compiling module ({short_hash})")
            }
            ModuleInput::Command(cmd) => format!("Compiling {}", cmd.name()),
        };

        let pb = self.progress.clone();

        let on_progress = Some(ModuleLoadProgressReporter::new({
            let base_msg = progress_msg.clone();
            move |prog| {
                let msg = match prog {
                    ModuleLoadProgress::CompilingModule(c) => {
                        let mut msg = base_msg.clone();
                        if let (Some(step), Some(step_count)) =
                            (c.phase_step(), c.phase_step_count())
                        {
                            pb.set_length(step_count);
                            pb.set_position(step);
                            // Note: writing to strings can not fail.
                            if step_count != 0 {
                                write!(
                                    &mut msg,
                                    " ({:.0}%)",
                                    100.0 * step as f32 / step_count as f32
                                )
                                .unwrap();
                            }
                        };
                        pb.tick();

                        msg
                    }
                    _ => base_msg.clone(),
                };

                pb.set_message(msg);
                Ok(())
            }
        }));

        let engine = engine.cloned();

        let style = indicatif::ProgressStyle::default_bar()
            .template("{spinner} {wide_bar:.cyan/blue} {msg}")
            .expect("invalid progress bar template");
        self.progress.set_style(style);

        self.progress.reset();
        if self.progress.is_hidden() {
            self.progress
                .set_draw_target(indicatif::ProgressDrawTarget::stderr());
        }
        self.progress.set_message(progress_msg);

        let f = async move {
            let res = self
                .runtime
                .resolve_module(input, engine.as_ref(), on_progress)
                .await;

            // Hide the progress bar and reset it to the default spinner style.
            // Needed because future module downloads should not show a bar.
            self.progress
                .set_style(indicatif::ProgressStyle::default_spinner());
            self.progress.reset();
            self.progress.finish_and_clear();

            res
        };

        Box::pin(f)
    }
}

#[derive(Debug)]
struct MonitoringSource {
    inner: Arc<dyn wasmer_wasix::runtime::resolver::Source + Send + Sync>,
    progress: ProgressBar,
}

#[async_trait::async_trait]
impl wasmer_wasix::runtime::resolver::Source for MonitoringSource {
    async fn query(&self, package: &PackageSource) -> Result<Vec<PackageSummary>, QueryError> {
        self.progress.set_message(format!("Looking up {package}"));
        self.inner.query(package).await
    }
}

#[derive(Debug)]
struct MonitoringPackageLoader {
    inner: Arc<dyn wasmer_wasix::runtime::package_loader::PackageLoader + Send + Sync>,
    progress: ProgressBar,
}

#[async_trait::async_trait]
impl wasmer_wasix::runtime::package_loader::PackageLoader for MonitoringPackageLoader {
    async fn load(&self, summary: &PackageSummary) -> Result<Container, Error> {
        let pkg_id = summary.package_id();
        self.progress.set_message(format!("Downloading {pkg_id}"));

        self.inner.load(summary).await
    }

    async fn load_package_tree(
        &self,
        root: &Container,
        resolution: &wasmer_wasix::runtime::resolver::Resolution,
        root_is_local_dir: bool,
    ) -> Result<BinaryPackage, Error> {
        self.inner
            .load_package_tree(root, resolution, root_is_local_dir)
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sealed_postmaster_policy_id_and_worker_configuration_are_stable() {
        for identity in [
            SealedRuntimeIdentity::WasixPostmasterInitdb,
            SealedRuntimeIdentity::WasixPostmasterPostgres,
        ] {
            let policy = CliTokioRuntimePolicy::select(Some(identity));
            assert_eq!(
                policy.id(),
                "oliphaunt.wasix-postmaster.tokio.sealed-postmaster-2-worker.v1"
            );
            assert_eq!(policy.workload_id(), Some(identity.workload_id()));
            assert_eq!(policy.configured_worker_threads(), Some(2));
        }
    }

    #[test]
    fn sealed_postmaster_runtime_has_exactly_two_tokio_workers() {
        let runtime =
            CliTokioRuntimePolicy::select(Some(SealedRuntimeIdentity::WasixPostmasterPostgres))
                .build()
                .unwrap();

        assert_eq!(runtime.metrics().num_workers(), 2);
    }

    #[test]
    fn generic_runtime_policy_retains_tokio_default_worker_selection() {
        let policy = CliTokioRuntimePolicy::select(None);
        assert_eq!(policy.id(), "wasmer.cli.tokio.default.v1");
        assert_eq!(policy.workload_id(), None);
        assert_eq!(policy.configured_worker_threads(), None);
    }
}
