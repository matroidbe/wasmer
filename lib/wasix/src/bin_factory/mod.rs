#![allow(clippy::result_large_err)]
use std::{
    collections::HashMap,
    future::Future,
    ops::Deref,
    path::Path,
    pin::Pin,
    sync::{Arc, RwLock},
};

use anyhow::Context;
use shared_buffer::OwnedBuffer;
use virtual_fs::{AsyncReadExt, FileSystem};
use wasmer::FunctionEnvMut;
use wasmer_package::utils::from_bytes;
use wasmer_types::ModuleHash;

mod binary_package;
mod exec;

pub use self::{
    binary_package::*,
    exec::{
        import_package_mounts, package_command_by_name, run_exec, spawn_exec, spawn_exec_module,
        spawn_exec_module_with_preinitialized_memory_image, spawn_exec_wasm, spawn_load_module,
    },
};
use crate::{
    Runtime, SpawnError, WasiEnv,
    os::{
        command::{Commands, VirtualCommand},
        task::TaskJoinHandle,
    },
    runtime::module_cache::HashedModuleData,
    state::{PreinitializedMemoryImageHandle, PreinitializedMemoryImageMode},
};

#[derive(Debug, Clone)]
pub struct BinFactory {
    pub(crate) commands: Commands,
    runtime: Arc<dyn Runtime + Send + Sync + 'static>,
    pub(crate) local: Arc<RwLock<HashMap<String, Option<Arc<BinaryPackage>>>>>,
    sealed_modules: Arc<HashMap<String, SealedExecutable>>,
}

#[derive(Debug, Clone)]
pub struct SealedExecutable {
    module_hash: ModuleHash,
    preinitialized_memory_image: Option<PreinitializedMemoryImageHandle>,
}

enum SealedAliasLookup<'a> {
    Match(&'a SealedExecutable),
    Denied,
    Unsealed,
}

fn lookup_sealed_alias<'a>(
    sealed_modules: &'a HashMap<String, SealedExecutable>,
    name: &str,
) -> SealedAliasLookup<'a> {
    if let Some(executable) = sealed_modules.get(name) {
        SealedAliasLookup::Match(executable)
    } else if sealed_modules.is_empty() {
        SealedAliasLookup::Unsealed
    } else {
        SealedAliasLookup::Denied
    }
}

impl BinFactory {
    pub fn new(runtime: Arc<dyn Runtime + Send + Sync + 'static>) -> BinFactory {
        Self::new_with_sealed_modules(runtime, HashMap::new())
    }

    pub(crate) fn new_with_sealed_modules(
        runtime: Arc<dyn Runtime + Send + Sync + 'static>,
        sealed_modules: HashMap<String, (ModuleHash, Option<PreinitializedMemoryImageHandle>)>,
    ) -> BinFactory {
        BinFactory {
            commands: Commands::new_with_builtins(runtime.clone()),
            runtime,
            local: Arc::new(RwLock::new(HashMap::new())),
            sealed_modules: Arc::new(
                sealed_modules
                    .into_iter()
                    .map(|(path, (module_hash, preinitialized_memory_image))| {
                        (
                            path,
                            SealedExecutable {
                                module_hash,
                                preinitialized_memory_image,
                            },
                        )
                    })
                    .collect(),
            ),
        }
    }

    pub fn runtime(&self) -> &(dyn Runtime + Send + Sync) {
        self.runtime.deref()
    }

    /// Register a builtin command.
    pub fn register_builtin_command<C>(&mut self, cmd: C)
    where
        C: VirtualCommand + Send + Sync + 'static,
    {
        self.commands.register_command(cmd);
    }

    /// Register a builtin command at a custom path.
    pub fn register_builtin_command_with_path<C, P>(&mut self, cmd: C, path: P)
    where
        C: VirtualCommand + Send + Sync + 'static,
        P: Into<String>,
    {
        self.commands.register_command_with_path(cmd, path.into());
    }

    /// Register a builtin command behind an [`Arc`] at a custom path.
    pub(crate) fn register_builtin_command_with_path_shared<P>(
        &mut self,
        cmd: Arc<dyn VirtualCommand + Send + Sync + 'static>,
        path: P,
    ) where
        P: Into<String>,
    {
        self.commands
            .register_command_with_path_shared(cmd, path.into());
    }

    /// Remove all registered builtin commands.
    pub fn clear_builtin_commands(&mut self) {
        self.commands.clear();
    }

    pub fn set_binary(&self, name: &str, binary: &Arc<BinaryPackage>) {
        let mut cache = self.local.write().unwrap();
        cache.insert(name.to_string(), Some(binary.clone()));
    }

    #[allow(clippy::await_holding_lock)]
    pub async fn get_binary(
        &self,
        name: &str,
        fs: Option<&dyn FileSystem>,
    ) -> Option<Arc<BinaryPackage>> {
        self.get_executable(name, fs)
            .await
            .and_then(|executable| match executable {
                Executable::Wasm(_) | Executable::SealedModule(_) => None,
                Executable::BinaryPackage(pkg) => Some(pkg),
            })
    }

    pub fn spawn<'a>(
        &'a self,
        name: String,
        env: WasiEnv,
    ) -> Pin<Box<dyn Future<Output = Result<TaskJoinHandle, SpawnError>> + 'a>> {
        Box::pin(async move {
            // Find the binary (or die trying) and make the spawn type
            let res = self
                .get_executable(name.as_str(), Some(env.fs_root()))
                .await
                .ok_or_else(|| SpawnError::BinaryNotFound {
                    binary: name.clone(),
                });
            let executable = res?;

            // Execute
            match executable {
                Executable::SealedModule(executable) => {
                    let mut env = env;
                    env.process.module_hash = executable.module_hash;
                    let module = self
                        .runtime
                        .module_cache()
                        .load(executable.module_hash, &self.runtime.engine())
                        .await
                        .map_err(SpawnError::CacheError)?;
                    let image = executable
                        .preinitialized_memory_image
                        .map(|image| image.load().map(PreinitializedMemoryImageMode::Apply))
                        .transpose()
                        .map_err(|message| SpawnError::ModuleLoad { message })?;
                    spawn_exec_module_with_preinitialized_memory_image(
                        module,
                        env,
                        &self.runtime,
                        image,
                    )
                }
                Executable::Wasm(bytes) => {
                    let data = HashedModuleData::new(bytes.clone());
                    spawn_exec_wasm(data, name.as_str(), env, &self.runtime).await
                }
                Executable::BinaryPackage(pkg) => {
                    {
                        let cmd = package_command_by_name(&pkg, name.as_str())?;
                        env.prepare_spawn(cmd);
                    }

                    spawn_exec(pkg.as_ref().clone(), name.as_str(), env, &self.runtime).await
                }
            }
        })
    }

    pub fn try_built_in(
        &self,
        name: String,
        parent_ctx: Option<&FunctionEnvMut<'_, WasiEnv>>,
        builder: &mut Option<WasiEnv>,
    ) -> Result<TaskJoinHandle, SpawnError> {
        // Syscall paths consult built-ins before `spawn`, so the sealed policy
        // must close this resolver too. Otherwise an undeclared host command
        // (currently `/bin/wasmer`) could bypass the exact manifest closure.
        if !self.sealed_modules.is_empty() {
            return Err(SpawnError::BinaryNotFound { binary: name });
        }

        // We check for built in commands
        if let Some(parent_ctx) = parent_ctx {
            if self.commands.exists(name.as_str()) {
                return self.commands.exec(parent_ctx, name.as_str(), builder);
            }
        } else if self.commands.exists(name.as_str()) {
            tracing::warn!("builtin command without a parent ctx - {}", name);
        }
        Err(SpawnError::BinaryNotFound { binary: name })
    }

    // TODO: remove allow once BinFactory is refactored
    // currently fine because a BinFactory is only used by a single process tree
    #[allow(clippy::await_holding_lock)]
    pub async fn get_executable(
        &self,
        name: &str,
        fs: Option<&dyn FileSystem>,
    ) -> Option<Executable> {
        // A sealed registry is an exact immutable-executable policy. Once it is
        // present, an unknown alias is denied before consulting mutable guest
        // filesystem state.
        match lookup_sealed_alias(&self.sealed_modules, name) {
            SealedAliasLookup::Match(executable) => {
                return Some(Executable::SealedModule(executable.clone()));
            }
            SealedAliasLookup::Denied => return None,
            SealedAliasLookup::Unsealed => {}
        }

        let name = name.to_string();

        // Return early if the path is already cached
        {
            let cache = self.local.read().unwrap();
            if let Some(data) = cache.get(&name) {
                data.clone().map(Executable::BinaryPackage);
            }
        }

        let mut cache = self.local.write().unwrap();

        // Check the cache again to avoid a race condition where the cache was populated inbetween the fast path and here
        if let Some(data) = cache.get(&name) {
            return data.clone().map(Executable::BinaryPackage);
        }

        // Check the filesystem for the file
        if name.starts_with('/')
            && let Some(fs) = fs
        {
            match load_executable_from_filesystem(fs, name.as_ref(), self.runtime()).await {
                Ok(executable) => {
                    if let Executable::BinaryPackage(pkg) = &executable {
                        cache.insert(name, Some(pkg.clone()));
                    }

                    return Some(executable);
                }
                Err(e) => {
                    tracing::warn!(
                        path = name,
                        error = &*e,
                        "Unable to load the package from disk"
                    );
                }
            }
        }

        // NAK
        cache.insert(name, None);
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sealed_aliases_are_exact_and_close_the_executable_namespace() {
        let module_hash = ModuleHash::from_bytes([0x5a; 32]);
        let sealed_modules = HashMap::from([(
            "/bin/postgres".to_string(),
            SealedExecutable {
                module_hash,
                preinitialized_memory_image: None,
            },
        )]);

        match lookup_sealed_alias(&sealed_modules, "/bin/postgres") {
            SealedAliasLookup::Match(executable) => {
                assert_eq!(executable.module_hash, module_hash)
            }
            _ => panic!("exact sealed alias was not resolved"),
        }
        assert!(matches!(
            lookup_sealed_alias(&sealed_modules, "postgres"),
            SealedAliasLookup::Denied
        ));
        assert!(matches!(
            lookup_sealed_alias(&sealed_modules, "/bin/Postgres"),
            SealedAliasLookup::Denied
        ));
        assert!(matches!(
            lookup_sealed_alias(&HashMap::new(), "/bin/postgres"),
            SealedAliasLookup::Unsealed
        ));
    }
}

pub enum Executable {
    SealedModule(SealedExecutable),
    Wasm(OwnedBuffer),
    BinaryPackage(Arc<BinaryPackage>),
}

async fn load_executable_from_filesystem(
    fs: &dyn FileSystem,
    path: &Path,
    rt: &(dyn Runtime + Send + Sync),
) -> Result<Executable, anyhow::Error> {
    let mut f = fs
        .new_open_options()
        .read(true)
        .open(path)
        .context("Unable to open the file")?;

    // Fast path if the file is fully available in memory.
    // Prevents redundant copying of the file data.
    if let Some(buf) = f.as_owned_buffer() {
        if wasmer_package::utils::is_container(buf.as_slice()) {
            let bytes = buf.clone().into_bytes();
            if let Ok(container) = from_bytes(bytes.clone()) {
                let pkg = BinaryPackage::from_webc(&container, rt)
                    .await
                    .context("Unable to load the package")?;

                return Ok(Executable::BinaryPackage(Arc::new(pkg)));
            }
        }

        Ok(Executable::Wasm(buf))
    } else {
        let mut data = Vec::with_capacity(f.size() as usize);
        f.read_to_end(&mut data).await.context("Read failed")?;

        let bytes: bytes::Bytes = data.into();

        if let Ok(container) = from_bytes(bytes.clone()) {
            let pkg = BinaryPackage::from_webc(&container, rt)
                .await
                .context("Unable to load the package")?;

            Ok(Executable::BinaryPackage(Arc::new(pkg)))
        } else {
            Ok(Executable::Wasm(OwnedBuffer::from_bytes(bytes)))
        }
    }
}
