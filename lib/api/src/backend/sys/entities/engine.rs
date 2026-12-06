//! Data types, functions and traits for `sys` runtime's `Engine` implementation.

use std::{path::Path, sync::Arc};

use shared_buffer::OwnedBuffer;
use wasmer_compiler::{ArtifactCreate, PendingArtifact};
pub use wasmer_compiler::{
    Artifact, BaseTunables, CodeMemoryPolicy, Engine, EngineBuilder, Tunables,
};
use wasmer_types::{
    CompilationProgressCallback, DeserializeError, Features, ModuleHash, target::Target,
};
use wasmer_vm::MemoryStyle;

use crate::{BackendEngine, BackendModule};

/// A detached module activation that still owns rollback of its exact
/// engine-side executable-code allocation.
///
/// Sealed loaders can inspect the activated module and complete fallible audit
/// work before calling [`Self::commit`]. Dropping this value rolls the
/// allocation back, including frame and unwind registrations.
#[doc(hidden)]
pub struct PendingModuleActivation {
    artifact: PendingArtifact,
}

/// The complete linear-memory allocation plan embedded in a serialized AOT
/// artifact.
///
/// A sealed loader can compare this plan with its admitted module contract
/// before executable-code ownership escapes the activation transaction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SerializedLinearMemoryPlan {
    /// The module's initial memory size in WebAssembly pages.
    pub minimum_pages: u32,
    /// The module's declared maximum memory size in WebAssembly pages.
    pub maximum_pages: Option<u32>,
    /// Whether the module declares shared linear memory.
    pub shared: bool,
    /// The allocation strategy compiled into the artifact.
    pub style: SerializedLinearMemoryStyle,
}

/// A stable, inspection-only description of an AOT artifact's memory style.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SerializedLinearMemoryStyle {
    /// A nonmoving reservation with a fixed bound and offset guard.
    Static {
        /// Reserved linear-memory capacity in WebAssembly pages.
        bound_pages: u32,
        /// Bytes reserved after the static bound for unchecked offsets.
        offset_guard_bytes: u64,
    },
    /// A growable allocation whose host base may need to move.
    Dynamic {
        /// Bytes reserved after the current allocation for unchecked offsets.
        offset_guard_bytes: u64,
    },
}

impl PendingModuleActivation {
    fn new(artifact: PendingArtifact) -> Self {
        Self { artifact }
    }

    /// Return the activated module hash without committing code memory.
    pub fn module_hash(&self) -> Option<ModuleHash> {
        self.artifact.module_hash()
    }

    /// Return every linear-memory type and allocation style embedded in this
    /// artifact without committing its executable-code allocation.
    pub fn linear_memory_plans(&self) -> Vec<SerializedLinearMemoryPlan> {
        let artifact = self.artifact.artifact();
        artifact
            .module_info()
            .memories
            .values()
            .zip(artifact.memory_styles().values())
            .map(|(memory, style)| SerializedLinearMemoryPlan {
                minimum_pages: memory.minimum.0,
                maximum_pages: memory.maximum.map(|pages| pages.0),
                shared: memory.shared,
                style: match style {
                    MemoryStyle::Static {
                        bound,
                        offset_guard_size,
                    } => SerializedLinearMemoryStyle::Static {
                        bound_pages: bound.0,
                        offset_guard_bytes: *offset_guard_size,
                    },
                    MemoryStyle::Dynamic { offset_guard_size } => {
                        SerializedLinearMemoryStyle::Dynamic {
                            offset_guard_bytes: *offset_guard_size,
                        }
                    }
                },
            })
            .collect()
    }

    /// Commit executable-code ownership and construct the public module.
    pub fn commit(self) -> crate::Module {
        let artifact = Arc::new(self.artifact.commit());
        crate::Module(BackendModule::Sys(super::module::Module::from_artifact(
            artifact,
        )))
    }
}

/// Get the default config for the sys Engine
#[allow(unreachable_code)]
#[cfg(feature = "compiler")]
pub fn get_default_compiler_config() -> Option<Box<dyn wasmer_compiler::CompilerConfig>> {
    cfg_if::cfg_if! {
        if #[cfg(feature = "cranelift")] {
            Some(Box::<wasmer_compiler_cranelift::Cranelift>::default())
        } else if #[cfg(feature = "llvm")] {
            Some(Box::<wasmer_compiler_llvm::LLVM>::default())
        } else if #[cfg(feature = "singlepass")] {
            Some(Box::<wasmer_compiler_singlepass::Singlepass>::default())
        }
        else {
            None
        }
    }
}

/// Returns the default engine for the Sys engine
pub fn default_engine() -> Engine {
    #[cfg(feature = "compiler")]
    fn get_engine() -> Engine {
        if let Some(config) = get_default_compiler_config() {
            EngineBuilder::new(config).engine()
        } else {
            EngineBuilder::headless().engine()
        }
    }

    #[cfg(not(feature = "compiler"))]
    fn get_engine() -> Engine {
        EngineBuilder::headless().engine()
    }

    let mut engine = get_engine();
    let tunables = BaseTunables::for_target(engine.target());
    engine.set_tunables(tunables);
    engine
}

/// The custom trait to access to all the `sys` function in the common
/// engine.
pub trait NativeEngineExt {
    /// Create a new `Engine` with the given config
    #[cfg(feature = "compiler")]
    fn new(
        compiler_config: Box<dyn wasmer_compiler::CompilerConfig>,
        target: Target,
        features: Features,
    ) -> Self;

    /// Create a headless `Engine`
    ///
    /// A headless engine is an engine without any compiler attached.
    /// This is useful for assuring a minimal runtime for running
    /// WebAssembly modules.
    ///
    /// For example, for running in IoT devices where compilers are very
    /// expensive, or also to optimize startup speed.
    ///
    /// # Important
    ///
    /// Headless engines can't compile or validate any modules,
    /// they just take already processed Modules (via `Module::serialize`).
    fn headless() -> Self;

    /// Gets the target
    fn target(&self) -> &Target;

    /// Attach a Tunable to this engine
    fn set_tunables(&mut self, tunables: impl Tunables + Send + Sync + 'static);

    /// Get a reference to attached Tunable of this engine
    fn tunables(&self) -> &dyn Tunables;

    /// Select executable-memory ownership before the first artifact allocation.
    fn set_code_memory_policy(&mut self, policy: CodeMemoryPolicy) -> Result<(), String>;

    /// Compile a module from bytes with a progress callback.
    ///
    /// The callback is invoked with progress updates during the compilation process.
    /// The callback also may return an error to abort the compilation.
    ///
    /// Signature of the callback function: `Fn(CompilationProgress) -> Result<(), UserAbort> + Send + Sync + 'static`
    ///
    /// # Aborting compilation
    ///
    /// The callback has to return a `Result<(), UserAbort>`.
    ///
    /// If the callback returns an error, the compilation will fail with a `CompileError::Aborted`.
    fn new_module_with_progress(
        &self,
        bytes: &[u8],
        on_progress: CompilationProgressCallback,
    ) -> Result<crate::Module, wasmer_types::CompileError>;

    /// Load a serialized WebAssembly module from a memory mapped file and deserialize it.
    ///
    /// NOTE: you should almost always prefer [`Self::deserialize_from_mmapped_file`].
    ///
    /// # Safety
    /// See [`Artifact::deserialize_unchecked`].
    unsafe fn deserialize_from_mmapped_file_unchecked(
        &self,
        file_ref: &Path,
    ) -> Result<crate::Module, DeserializeError>;

    /// Load a serialized WebAssembly module from a memory mapped file and deserialize it.
    ///
    /// # Safety
    /// See [`Artifact::deserialize`].
    unsafe fn deserialize_from_mmapped_file(
        &self,
        file_ref: &Path,
    ) -> Result<crate::Module, DeserializeError>;

    /// Load and validate a serialized WebAssembly module from an existing
    /// memory mapping.
    ///
    /// This is the descriptor-bound counterpart to
    /// [`Self::deserialize_from_mmapped_file`]: callers can verify the exact
    /// mapping before transferring it into the checked artifact deserializer.
    ///
    /// # Safety
    /// See [`Artifact::deserialize`].
    unsafe fn deserialize_from_mmapped_buffer(
        &self,
        buffer: OwnedBuffer,
    ) -> Result<crate::Module, DeserializeError>;

    /// Validate a serialized universal artifact and return its embedded module
    /// hash without allocating or publishing executable code.
    ///
    /// This checks the universal magic, metadata ABI, complete archived value,
    /// and native CPU-feature requirements. The buffer is borrowed so a caller
    /// can retain the exact verified snapshot for later lazy activation.
    fn inspect_serialized_artifact(
        &self,
        buffer: &OwnedBuffer,
    ) -> Result<ModuleHash, DeserializeError>;

    /// Load and validate a descriptor-bound artifact, materialize only the
    /// metadata needed for later instantiations, and release the archive.
    ///
    /// The resulting module cannot be re-serialized. This is intended for
    /// sealed precompiled-only executors that value reclaimable steady-state
    /// memory over artifact round-tripping.
    ///
    /// # Safety
    /// See [`Artifact::deserialize_detached`].
    unsafe fn deserialize_from_mmapped_buffer_detached(
        &self,
        buffer: OwnedBuffer,
    ) -> Result<crate::Module, DeserializeError>;

    /// Load and validate a detached descriptor-bound artifact while retaining
    /// rollback ownership until the caller explicitly commits activation.
    ///
    /// # Safety
    /// See [`Artifact::deserialize_detached_pending`].
    unsafe fn deserialize_from_mmapped_buffer_detached_pending(
        &self,
        buffer: OwnedBuffer,
    ) -> Result<PendingModuleActivation, DeserializeError>;
}

impl NativeEngineExt for crate::engine::Engine {
    #[cfg(feature = "compiler")]
    fn new(
        compiler_config: Box<dyn wasmer_compiler::CompilerConfig>,
        target: Target,
        features: Features,
    ) -> Self {
        Self {
            be: BackendEngine::Sys(Engine::new(compiler_config, target, features)),
            id: Self::atomic_next_engine_id(),
        }
    }

    fn headless() -> Self {
        Self {
            be: BackendEngine::Sys(Engine::headless()),
            id: Self::atomic_next_engine_id(),
        }
    }

    fn target(&self) -> &Target {
        match self.be {
            BackendEngine::Sys(ref s) => s.target(),
            _ => panic!("Not a `sys` engine!"),
        }
    }

    fn set_tunables(&mut self, tunables: impl Tunables + Send + Sync + 'static) {
        match self.be {
            BackendEngine::Sys(ref mut s) => s.set_tunables(tunables),
            _ => panic!("Not a `sys` engine!"),
        }
    }

    fn tunables(&self) -> &dyn Tunables {
        match self.be {
            BackendEngine::Sys(ref s) => s.tunables(),
            _ => panic!("Not a `sys` engine!"),
        }
    }

    fn set_code_memory_policy(&mut self, policy: CodeMemoryPolicy) -> Result<(), String> {
        match self.be {
            BackendEngine::Sys(ref mut engine) => engine.set_code_memory_policy(policy),
            _ => Err("code-memory policies require a sys engine".to_string()),
        }
    }

    fn new_module_with_progress(
        &self,
        bytes: &[u8],
        on_progress: CompilationProgressCallback,
    ) -> Result<crate::Module, wasmer_types::CompileError> {
        crate::BackendModule::new_with_progress(self, bytes, on_progress).map(crate::Module)
    }

    unsafe fn deserialize_from_mmapped_file_unchecked(
        &self,
        file_ref: &Path,
    ) -> Result<crate::Module, DeserializeError> {
        let file = std::fs::File::open(file_ref)?;
        let buffer = OwnedBuffer::from_file(&file)
            .map_err(|e| DeserializeError::Generic(format!("{e:?}")))?;
        let artifact = unsafe { Arc::new(Artifact::deserialize_unchecked(self.as_sys(), buffer)?) };
        Ok(crate::Module(BackendModule::Sys(
            super::module::Module::from_artifact(artifact),
        )))
    }

    unsafe fn deserialize_from_mmapped_file(
        &self,
        file_ref: &Path,
    ) -> Result<crate::Module, DeserializeError> {
        let file = std::fs::File::open(file_ref)?;
        let buffer = OwnedBuffer::from_file(&file)
            .map_err(|e| DeserializeError::Generic(format!("{e:?}")))?;
        let artifact = unsafe { Arc::new(Artifact::deserialize(self.as_sys(), buffer)?) };
        Ok(crate::Module(BackendModule::Sys(
            super::module::Module::from_artifact(artifact),
        )))
    }

    unsafe fn deserialize_from_mmapped_buffer(
        &self,
        buffer: OwnedBuffer,
    ) -> Result<crate::Module, DeserializeError> {
        let artifact = unsafe { Arc::new(Artifact::deserialize(self.as_sys(), buffer)?) };
        Ok(crate::Module(BackendModule::Sys(
            super::module::Module::from_artifact(artifact),
        )))
    }

    fn inspect_serialized_artifact(
        &self,
        buffer: &OwnedBuffer,
    ) -> Result<ModuleHash, DeserializeError> {
        Artifact::inspect_serialized(self.as_sys(), buffer.as_ref())
    }

    unsafe fn deserialize_from_mmapped_buffer_detached(
        &self,
        buffer: OwnedBuffer,
    ) -> Result<crate::Module, DeserializeError> {
        unsafe { self.deserialize_from_mmapped_buffer_detached_pending(buffer) }
            .map(PendingModuleActivation::commit)
    }

    unsafe fn deserialize_from_mmapped_buffer_detached_pending(
        &self,
        buffer: OwnedBuffer,
    ) -> Result<PendingModuleActivation, DeserializeError> {
        let artifact = unsafe { Artifact::deserialize_detached_pending(self.as_sys(), buffer)? };
        Ok(PendingModuleActivation::new(artifact))
    }
}

impl crate::Engine {
    /// Consume [`self`] into a [`crate::backend::sys::engine::Engine`].
    pub fn into_sys(self) -> crate::backend::sys::engine::Engine {
        match self.be {
            BackendEngine::Sys(s) => s,
            _ => panic!("Not a `sys` engine!"),
        }
    }

    /// Convert a reference to [`self`] into a reference [`crate::backend::sys::engine::Engine`].
    pub fn as_sys(&self) -> &crate::backend::sys::engine::Engine {
        match self.be {
            BackendEngine::Sys(ref s) => s,
            _ => panic!("Not a `sys` engine!"),
        }
    }

    /// Convert a mutable reference to [`self`] into a mutable reference [`crate::backend::sys::engine::Engine`].
    pub fn as_sys_mut(&mut self) -> &mut crate::backend::sys::engine::Engine {
        match self.be {
            BackendEngine::Sys(ref mut s) => s,
            _ => panic!("Not a `sys` engine!"),
        }
    }

    /// Return true if [`self`] is an engine from the `sys` runtime.
    pub fn is_sys(&self) -> bool {
        matches!(self.be, BackendEngine::Sys(_))
    }
}

impl From<Engine> for crate::Engine {
    fn from(value: Engine) -> Self {
        Self {
            be: BackendEngine::Sys(value),
            id: Self::atomic_next_engine_id(),
        }
    }
}

impl From<&Engine> for crate::Engine {
    fn from(value: &Engine) -> Self {
        Self {
            be: BackendEngine::Sys(value.cloned()),
            id: Self::atomic_next_engine_id(),
        }
    }
}

impl From<EngineBuilder> for crate::Engine {
    fn from(value: EngineBuilder) -> Self {
        Self {
            be: BackendEngine::Sys(value.engine()),
            id: Self::atomic_next_engine_id(),
        }
    }
}

#[cfg(feature = "cranelift")]
impl From<wasmer_compiler_cranelift::Cranelift> for crate::Engine {
    fn from(value: wasmer_compiler_cranelift::Cranelift) -> Self {
        Self {
            be: BackendEngine::Sys(value.into()),
            id: Self::atomic_next_engine_id(),
        }
    }
}

#[cfg(feature = "singlepass")]
impl From<wasmer_compiler_singlepass::Singlepass> for crate::Engine {
    fn from(value: wasmer_compiler_singlepass::Singlepass) -> Self {
        Self {
            be: BackendEngine::Sys(value.into()),
            id: Self::atomic_next_engine_id(),
        }
    }
}

#[cfg(feature = "llvm")]
impl From<wasmer_compiler_llvm::LLVM> for crate::Engine {
    fn from(value: wasmer_compiler_llvm::LLVM) -> Self {
        Self {
            be: BackendEngine::Sys(value.into()),
            id: Self::atomic_next_engine_id(),
        }
    }
}
