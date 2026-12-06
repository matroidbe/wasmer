use std::{
    collections::BTreeMap,
    fmt,
    fs::{File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    path::PathBuf,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use wasmer::{AsStoreMut, AsStoreRef, Memory, MemoryType, Module};
use wasmer_types::ModuleHash;

use super::linker::{DylinkInfo, LinkError, OrdinaryModuleStartCompleted};
use crate::runtime::sealed_loader_audit::{
    FileAdviceAudit, FileResidencyAudit, advise_file_away, file_residency,
};

/// Stable mapping granularity for sealed preinitialized memory images.
///
/// One WebAssembly page is aligned on the native page sizes used by Linux and
/// macOS, and on the allocation granularity required by the planned Windows
/// placeholder-backed implementation.
pub const PREINITIALIZED_MEMORY_IMAGE_ALIGNMENT: u64 = 64 * 1024;

/// The exact lifecycle point represented by a preinitialized memory image.
pub const PREINITIALIZED_MEMORY_IMAGE_PHASE: &str = "post-module-start-pre-link-relocations-v1";

/// Static-proof contract that permits one process-wide differential byte
/// validation instead of repeating it for every fresh instance.
pub const DETERMINISTIC_START_PROOF_SCHEMA: &str =
    "oliphaunt.wasix-postmaster.deterministic-start-proof.v1";
pub const DETERMINISTIC_START_ANALYZER_POLICY: &str =
    "llvm-shared-memory-init-restricted-effects.v1";
pub const DETERMINISTIC_START_MEMORY_READS: &str = "fresh-zero-atomic-guard-only";
pub const DETERMINISTIC_START_MEMORY_EFFECTS: &str =
    "passive-data-init-zero-fill-atomic-guard-only";
pub const DETERMINISTIC_START_GLOBAL_EFFECTS: &str = "local-numeric-relocations-only";
pub const DETERMINISTIC_START_TABLE_EFFECTS: &str = "none";

/// Carrier-bound static evidence that ordinary module start is deterministic
/// for a newly allocated, zeroed memory with the receipt-bound layout.
///
/// This does not authorize skipping WebAssembly start. Every instance still
/// executes ordinary Wasm instantiation. It only allows later instances to
/// reuse the first instance's exact post-start image comparison.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct DeterministicStartProof {
    pub schema: String,
    pub analyzer_policy: String,
    pub module_sha256: String,
    pub proof_sha256: String,
    pub start_function_index: u32,
    pub start_function_export: String,
    pub transitive_function_indices: Vec<u32>,
    pub imported_function_calls: u32,
    pub memory_reads: String,
    pub memory_effects: String,
    pub global_effects: String,
    pub table_effects: String,
    pub requires_fresh_zeroed_memory: bool,
    pub ordinary_start_execution_per_instance: bool,
    pub first_instance_full_byte_validation: bool,
}

/// Versioned, portable metadata bound into the sealed carrier manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct PreinitializedMemoryImageMetadata {
    pub schema: String,
    pub module_sha256: String,
    pub runtime_abi_id: String,
    pub phase: String,
    pub mapping_alignment: u64,
    pub mapped_size: u64,
    pub memory_minimum_pages: u32,
    pub memory_maximum_pages: Option<u32>,
    pub memory_shared: bool,
    pub memory_base: u64,
    pub dylink_memory_size: u32,
    pub dylink_memory_alignment: u32,
    pub stack_low: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deterministic_start_proof: Option<DeterministicStartProof>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deterministic_start_proof_output_sha256: Option<String>,
}

impl PreinitializedMemoryImageMetadata {
    pub const SCHEMA: &'static str = "oliphaunt.wasix-postmaster.memory-image.v1";
    pub const ATTESTED_SCHEMA: &'static str = "oliphaunt.wasix-postmaster.memory-image.v2";
}

/// An immutable backing file and its carrier-attested initialization metadata.
#[derive(Debug)]
pub struct PreinitializedMemoryImage {
    file: File,
    module_hash: ModuleHash,
    metadata: PreinitializedMemoryImageMetadata,
    backing: PreinitializedMemoryImageBacking,
    load_audit: PreinitializedMemoryImageLoadAudit,
    attested_runtime_validation: OnceLock<Result<(), Arc<str>>>,
    runtime_audit: PreinitializedMemoryImageRuntimeCounters,
}

#[derive(Debug, Default)]
struct PreinitializedMemoryImageRuntimeCounters {
    ordinary_start_completed_instances: AtomicU64,
    fresh_zeroed_instances: AtomicU64,
    nonfresh_instances: AtomicU64,
    validation_attempts: AtomicU64,
    full_compare_attempts: AtomicU64,
    full_compare_successes: AtomicU64,
    full_compare_failures: AtomicU64,
    compared_bytes: AtomicU64,
    reuse_successes: AtomicU64,
    reuse_failures: AtomicU64,
    skipped_bytes: AtomicU64,
    remap_successes: AtomicU64,
    remap_failures: AtomicU64,
    counter_overflow: AtomicBool,
}

/// Terminal, non-forcing audit snapshot for one attested memory image.
///
/// The product executor reads this only after the complete WASIX process tree
/// has joined. It is intentionally bounded: no per-instance records, paths,
/// timestamps, or general tracing state are retained.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PreinitializedMemoryImageRuntimeAudit {
    pub module_sha256: String,
    pub memory_image_schema: String,
    pub proof_sha256: String,
    pub proof_output_sha256: String,
    pub mapped_size: u64,
    pub ordinary_start_completed_instances: u64,
    pub fresh_zeroed_instances: u64,
    pub nonfresh_instances: u64,
    pub validation_attempts: u64,
    pub full_compare_attempts: u64,
    pub full_compare_successes: u64,
    pub full_compare_failures: u64,
    pub compared_bytes: u64,
    pub reuse_successes: u64,
    pub reuse_failures: u64,
    pub skipped_bytes: u64,
    pub remap_successes: u64,
    pub remap_failures: u64,
    pub counter_overflow: bool,
}

impl PreinitializedMemoryImageRuntimeCounters {
    fn add(&self, counter: &AtomicU64, value: u64) {
        if value == 0 {
            return;
        }
        if counter
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |current| {
                current.checked_add(value)
            })
            .is_err()
        {
            self.counter_overflow.store(true, Ordering::Release);
        }
    }

    fn record_start_boundary(&self, fresh_zeroed_memory: bool) {
        self.add(&self.ordinary_start_completed_instances, 1);
        self.add(&self.validation_attempts, 1);
        if fresh_zeroed_memory {
            self.add(&self.fresh_zeroed_instances, 1);
        } else {
            self.add(&self.nonfresh_instances, 1);
        }
    }

    fn record_validation(&self, compared: bool, succeeded: bool, mapped_size: u64) {
        match (compared, succeeded) {
            (true, true) => {
                self.add(&self.full_compare_attempts, 1);
                self.add(&self.full_compare_successes, 1);
                self.add(&self.compared_bytes, mapped_size);
            }
            (true, false) => {
                self.add(&self.full_compare_attempts, 1);
                self.add(&self.full_compare_failures, 1);
            }
            (false, true) => {
                self.add(&self.reuse_successes, 1);
                self.add(&self.skipped_bytes, mapped_size);
            }
            (false, false) => self.add(&self.reuse_failures, 1),
        }
    }

    fn record_remap(&self, succeeded: bool) {
        if succeeded {
            self.add(&self.remap_successes, 1);
        } else {
            self.add(&self.remap_failures, 1);
        }
    }
}

/// Loader evidence captured while the verified source mapping is still live.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PreinitializedMemoryImageLoadAudit {
    pub source_residency_after_hash_inspect: Option<FileResidencyAudit>,
    pub mapping_cache_eviction: FileAdviceAudit,
}

/// Storage retained behind a preinitialized memory image.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PreinitializedMemoryImageBacking {
    /// Runtime-owned, sealed anonymous storage populated from a mutable source.
    SealedCopy,
    /// The carrier inode itself, admitted only after kernel-backed immutability.
    DirectIntrinsic(IntrinsicFileImmutability),
}

impl PreinitializedMemoryImageBacking {
    pub const fn audit_mode(self) -> &'static str {
        match self {
            Self::SealedCopy => "streamed-copy-sealed-backing",
            Self::DirectIntrinsic(IntrinsicFileImmutability::ReadOnlyFilesystem) => {
                "direct-read-only-filesystem"
            }
            Self::DirectIntrinsic(IntrinsicFileImmutability::ImmutableInode) => {
                "direct-immutable-inode"
            }
        }
    }
}

/// Kernel property that makes a live file descriptor safe as immutable mmap
/// backing. Unix permission bits are intentionally not sufficient.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IntrinsicFileImmutability {
    /// The opened inode resides on SquashFS or EROFS.
    ReadOnlyFilesystem,
    /// `FS_IMMUTABLE_FL` is set and this process cannot clear it.
    ImmutableInode,
}

/// Deferred, single-flight source for a preinitialized memory image.
///
/// Sealed carriers use this indirection so an exec-only image does not consume
/// RSS or copy bytes until the corresponding executable is actually selected.
/// Implementations must return the same immutable image (or the same failure)
/// to every caller.
pub trait PreinitializedMemoryImageLoader: fmt::Debug + Send + Sync + 'static {
    fn load(&self) -> Result<Arc<PreinitializedMemoryImage>, String>;

    /// Return terminal audit counters only when this loader has already
    /// materialized an attested image. This must never force image loading.
    fn runtime_audit_if_loaded(&self) -> Option<PreinitializedMemoryImageRuntimeAudit> {
        None
    }
}

/// Cloneable handle to a deferred preinitialized memory image.
#[derive(Clone)]
pub struct PreinitializedMemoryImageHandle {
    loader: Arc<dyn PreinitializedMemoryImageLoader>,
}

impl PreinitializedMemoryImageHandle {
    pub fn new(loader: Arc<dyn PreinitializedMemoryImageLoader>) -> Self {
        Self { loader }
    }

    pub fn load(&self) -> Result<Arc<PreinitializedMemoryImage>, String> {
        self.loader.load()
    }

    /// Snapshot an already-loaded attested image without activating the
    /// underlying loader or faulting image bytes.
    pub fn runtime_audit_if_loaded(&self) -> Option<PreinitializedMemoryImageRuntimeAudit> {
        self.loader.runtime_audit_if_loaded()
    }
}

impl fmt::Debug for PreinitializedMemoryImageHandle {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PreinitializedMemoryImageHandle")
            .finish_non_exhaustive()
    }
}

impl PreinitializedMemoryImage {
    /// Validates carrier metadata without reading or materializing image bytes.
    pub fn validate_metadata(
        metadata: &PreinitializedMemoryImageMetadata,
        module_hash: ModuleHash,
    ) -> Result<(), String> {
        validate_metadata_shape(metadata, module_hash)
    }

    /// Copies an image into runtime-owned immutable storage while verifying its
    /// carrier-attested digest. The source file is never used as mmap backing,
    /// so a concurrent carrier-path replacement or later source write cannot
    /// change the bytes between comparison and remapping.
    pub fn from_verified_reader(
        mut source: impl Read,
        expected_image_sha256: [u8; 32],
        module_hash: ModuleHash,
        metadata: PreinitializedMemoryImageMetadata,
    ) -> Result<Self, String> {
        validate_metadata_shape(&metadata, module_hash)?;

        let mut file = new_immutable_snapshot_backing()?;
        let mut hasher = Sha256::new();
        let mut copied = 0_u64;
        let mut buffer = [0_u8; 128 * 1024];
        loop {
            let count = source
                .read(&mut buffer)
                .map_err(|err| format!("read preinitialized memory image: {err}"))?;
            if count == 0 {
                break;
            }
            copied = copied
                .checked_add(count as u64)
                .ok_or_else(|| "preinitialized memory image size overflow".to_string())?;
            if copied > metadata.mapped_size {
                return Err(format!(
                    "preinitialized memory image exceeds metadata size: metadata={} copied={copied}",
                    metadata.mapped_size
                ));
            }
            hasher.update(&buffer[..count]);
            file.write_all(&buffer[..count])
                .map_err(|err| format!("copy preinitialized memory image: {err}"))?;
        }
        if copied != metadata.mapped_size {
            return Err(format!(
                "preinitialized memory image size mismatch: metadata={} copied={copied}",
                metadata.mapped_size,
            ));
        }
        let actual: [u8; 32] = hasher.finalize().into();
        if actual != expected_image_sha256 {
            return Err(format!(
                "preinitialized memory image SHA-256 mismatch: expected={} actual={}",
                hex::encode(expected_image_sha256),
                hex::encode(actual)
            ));
        }
        // This is a private, live-FD runtime snapshot, not a durable
        // publication. Completed writes are coherent with the later mapping;
        // hashing plus sealing supplies integrity. A filesystem sync would add
        // latency (and possibly flash traffic for an unlinked temp backing)
        // without strengthening correctness.
        seal_immutable_snapshot(&file)?;
        let mapping = shared_buffer::OwnedBuffer::from_file(&file)
            .map_err(|err| format!("map sealed preinitialized memory image: {err}"))?;
        let mapped_len = u64::try_from(mapping.len())
            .map_err(|_| "sealed memory-image mapping length exceeds u64".to_string())?;
        if mapped_len != metadata.mapped_size {
            return Err(format!(
                "sealed preinitialized memory image mapping size mismatch: metadata={} mapping={mapped_len}",
                metadata.mapped_size
            ));
        }
        let backing_digest: [u8; 32] = Sha256::digest(mapping.as_slice()).into();
        if backing_digest != expected_image_sha256 {
            return Err(format!(
                "sealed preinitialized memory image backing SHA-256 mismatch: expected={} actual={}",
                hex::encode(expected_image_sha256),
                hex::encode(backing_digest)
            ));
        }
        let mapping_cache_eviction = advise_mapping_away(&mapping);
        file.seek(SeekFrom::Start(0))
            .map_err(|err| format!("rewind preinitialized memory image: {err}"))?;

        Ok(Self {
            file,
            module_hash,
            metadata,
            backing: PreinitializedMemoryImageBacking::SealedCopy,
            load_audit: PreinitializedMemoryImageLoadAudit {
                source_residency_after_hash_inspect: None,
                mapping_cache_eviction,
            },
            attested_runtime_validation: OnceLock::new(),
            runtime_audit: PreinitializedMemoryImageRuntimeCounters::default(),
        })
    }

    /// Retains an intrinsically immutable carrier inode as the MAP_PRIVATE
    /// backing after hashing the exact file mapping. This avoids an anonymous
    /// copy while preserving a fresh private mapping for every instance.
    #[cfg(target_os = "linux")]
    pub fn from_verified_immutable_file(
        file: File,
        expected_image_sha256: [u8; 32],
        module_hash: ModuleHash,
        metadata: PreinitializedMemoryImageMetadata,
    ) -> Result<Self, String> {
        (move || {
            validate_metadata_shape(&metadata, module_hash)?;
            let immutable = intrinsic_file_immutability(&file)?;
            let actual_size = file
                .metadata()
                .map_err(|err| format!("stat immutable preinitialized memory image: {err}"))?
                .len();
            if actual_size != metadata.mapped_size {
                return Err(format!(
                    "preinitialized memory image size mismatch: metadata={} actual={actual_size}",
                    metadata.mapped_size
                ));
            }

            let mapping = shared_buffer::OwnedBuffer::from_file(&file)
                .map_err(|err| format!("map immutable preinitialized memory image: {err}"))?;
            let mapped_len = u64::try_from(mapping.len())
                .map_err(|_| "immutable memory-image mapping length exceeds u64".to_string())?;
            if mapped_len != metadata.mapped_size {
                return Err(format!(
                    "immutable preinitialized memory image mapping size mismatch: metadata={} mapping={}",
                    metadata.mapped_size, mapped_len
                ));
            }
            let actual: [u8; 32] = Sha256::digest(mapping.as_slice()).into();
            if actual != expected_image_sha256 {
                return Err(format!(
                    "preinitialized memory image SHA-256 mismatch: expected={} actual={}",
                    hex::encode(expected_image_sha256),
                    hex::encode(actual)
                ));
            }
            let source_residency_after_hash_inspect = file_residency(&file, metadata.mapped_size);
            let mapping_cache_eviction = advise_mapping_away(&mapping);

            Ok(Self {
                file,
                module_hash,
                metadata,
                backing: PreinitializedMemoryImageBacking::DirectIntrinsic(immutable),
                load_audit: PreinitializedMemoryImageLoadAudit {
                    source_residency_after_hash_inspect: Some(source_residency_after_hash_inspect),
                    mapping_cache_eviction,
                },
                attested_runtime_validation: OnceLock::new(),
                runtime_audit: PreinitializedMemoryImageRuntimeCounters::default(),
            })
        })()
    }

    #[cfg(not(target_os = "linux"))]
    pub fn from_verified_immutable_file(
        _file: File,
        _expected_image_sha256: [u8; 32],
        _module_hash: ModuleHash,
        _metadata: PreinitializedMemoryImageMetadata,
    ) -> Result<Self, String> {
        Err("direct immutable memory-image backing is only implemented on Linux".to_string())
    }

    pub fn metadata(&self) -> &PreinitializedMemoryImageMetadata {
        &self.metadata
    }

    pub fn backing(&self) -> PreinitializedMemoryImageBacking {
        self.backing
    }

    pub fn load_audit(&self) -> PreinitializedMemoryImageLoadAudit {
        self.load_audit
    }

    /// Return the bounded process-lifetime counters for a v2 attested image.
    /// Legacy v1 images deliberately have no summary in the attested schema.
    pub fn runtime_audit(&self) -> Option<PreinitializedMemoryImageRuntimeAudit> {
        let proof = self.metadata.deterministic_start_proof.as_ref()?;
        let proof_output_sha256 = self
            .metadata
            .deterministic_start_proof_output_sha256
            .as_ref()?;
        Some(PreinitializedMemoryImageRuntimeAudit {
            module_sha256: self.module_hash.to_string().to_ascii_lowercase(),
            memory_image_schema: self.metadata.schema.clone(),
            proof_sha256: proof.proof_sha256.clone(),
            proof_output_sha256: proof_output_sha256.clone(),
            mapped_size: self.metadata.mapped_size,
            ordinary_start_completed_instances: self
                .runtime_audit
                .ordinary_start_completed_instances
                .load(Ordering::Acquire),
            fresh_zeroed_instances: self
                .runtime_audit
                .fresh_zeroed_instances
                .load(Ordering::Acquire),
            nonfresh_instances: self
                .runtime_audit
                .nonfresh_instances
                .load(Ordering::Acquire),
            validation_attempts: self
                .runtime_audit
                .validation_attempts
                .load(Ordering::Acquire),
            full_compare_attempts: self
                .runtime_audit
                .full_compare_attempts
                .load(Ordering::Acquire),
            full_compare_successes: self
                .runtime_audit
                .full_compare_successes
                .load(Ordering::Acquire),
            full_compare_failures: self
                .runtime_audit
                .full_compare_failures
                .load(Ordering::Acquire),
            compared_bytes: self.runtime_audit.compared_bytes.load(Ordering::Acquire),
            reuse_successes: self.runtime_audit.reuse_successes.load(Ordering::Acquire),
            reuse_failures: self.runtime_audit.reuse_failures.load(Ordering::Acquire),
            skipped_bytes: self.runtime_audit.skipped_bytes.load(Ordering::Acquire),
            remap_successes: self.runtime_audit.remap_successes.load(Ordering::Acquire),
            remap_failures: self.runtime_audit.remap_failures.load(Ordering::Acquire),
            counter_overflow: self.runtime_audit.counter_overflow.load(Ordering::Acquire),
        })
    }

    pub(crate) fn apply(
        &self,
        _ordinary_start_completed: OrdinaryModuleStartCompleted,
        main_module: &Module,
        memory: &Memory,
        store: &mut impl AsStoreMut,
        memory_type: MemoryType,
        dylink: &DylinkInfo,
        memory_base: u64,
        stack_low: u64,
        fresh_zeroed_memory: bool,
    ) -> Result<(), LinkError> {
        // `Linker::new` can call this method only after
        // `Instance::new_with_export_names` has synchronously completed the
        // module start function. This is therefore the exact ordinary-start
        // completion boundary for every image-backed fresh backend.
        self.runtime_audit
            .record_start_boundary(fresh_zeroed_memory);
        validate_runtime_layout(
            &self.metadata,
            self.module_hash,
            main_module,
            memory_type,
            dylink,
            memory_base,
            stack_low,
            fresh_zeroed_memory,
        )
        .map_err(LinkError::PreinitializedMemoryImage)?;

        #[cfg(unix)]
        {
            let mapped_size = usize::try_from(self.metadata.mapped_size).map_err(|_| {
                LinkError::PreinitializedMemoryImage(format!(
                    "preinitialized memory image exceeds host address width: {}",
                    self.metadata.mapped_size
                ))
            })?;
            let runtime_bytes = self.validate_runtime_bytes(fresh_zeroed_memory, || {
                compare_memory_to_file(memory, store, &self.file, self.metadata.mapped_size)
            });
            self.runtime_audit.record_validation(
                runtime_bytes.compared_this_instance,
                runtime_bytes.validation.is_ok(),
                self.metadata.mapped_size,
            );
            // Comparison necessarily faults the complete image source, but a
            // backend may touch only a fraction of that prefix. Release those
            // validation-only cache references before installing the private
            // file mapping so its steady-state working set is demand-paged.
            // This deliberately trades at most one later refault per used clean
            // page for not pinning every compared page. DONTNEED does not
            // modify the still-live anonymous guest memory, and correctness
            // remains independent of whether the kernel accepts or acts on it.
            // An attested cache hit faulted no validation-only pages and must
            // not evict clean pages that active private mappings may share.
            let source_cache_eviction = if runtime_bytes.compared_this_instance {
                release_validation_faulted_source_pages(self.backing, &self.file)
            } else {
                FileAdviceAudit::not_applicable()
            };
            let compared_bytes = if runtime_bytes.compared_this_instance {
                self.metadata.mapped_size
            } else {
                0
            };
            let skipped_bytes =
                if runtime_bytes.validation.is_ok() && !runtime_bytes.compared_this_instance {
                    self.metadata.mapped_size
                } else {
                    0
                };
            let validation_state = if self.metadata.deterministic_start_proof.is_none() {
                "compared-per-instance"
            } else if runtime_bytes.compared_this_instance {
                "attested-first-instance-compared"
            } else if runtime_bytes.validation.is_ok() {
                "attested-validation-reused"
            } else {
                "attested-failure-reused"
            };
            tracing::debug!(
                target: "wasmer_wasix::preinitialized_memory_image_audit",
                audit_schema = "oliphaunt.wasix-postmaster.sealed-loader-audit.v2",
                artifact_kind = "preinitialized-memory-runtime-validation",
                module_sha256 = %self.module_hash,
                validation_state,
                validation_succeeded = runtime_bytes.validation.is_ok(),
                compared_bytes,
                skipped_bytes,
                backing_mode = self.backing.audit_mode(),
                source_cache_eviction_supported = source_cache_eviction.supported,
                source_cache_eviction_calls = source_cache_eviction.calls,
                source_cache_eviction_successes = source_cache_eviction.successes,
                source_cache_eviction_errno = source_cache_eviction.first_errno,
                "validated deterministic module-start bytes"
            );
            runtime_bytes
                .validation
                .map_err(LinkError::PreinitializedMemoryImage)?;
            // SAFETY: module start has returned, the linker exclusively owns
            // the store, and no guest thread can run before linking returns.
            // `self.file` is runtime-owned and immutable for this image's
            // lifetime.
            let remap =
                unsafe { memory.remap_private_file_fixed(store, 0, mapped_size, &self.file, 0) };
            self.runtime_audit.record_remap(remap.is_ok());
            remap.map_err(|err| {
                LinkError::PreinitializedMemoryImage(format!(
                    "private file remapping failed: {err}"
                ))
            })?;
            Ok(())
        }

        #[cfg(not(unix))]
        {
            let _ = (memory, store);
            Err(LinkError::PreinitializedMemoryImage(
                "private preinitialized memory-image mapping is not implemented on this host"
                    .to_string(),
            ))
        }
    }

    /// Run ordinary per-instance validation for v1 images. For an analyzer-
    /// proven v2 image, execute one process-wide differential validation and
    /// reuse its immutable success or failure. The proof contract requires a
    /// freshly allocated zeroed memory and ordinary start on every instance.
    fn validate_runtime_bytes(
        &self,
        fresh_zeroed_memory: bool,
        compare: impl FnOnce() -> Result<(), String>,
    ) -> RuntimeByteValidation {
        if self.metadata.deterministic_start_proof.is_none() {
            return RuntimeByteValidation {
                validation: compare(),
                compared_this_instance: true,
            };
        }
        if !fresh_zeroed_memory {
            return RuntimeByteValidation {
                validation: Err(
                    "attested deterministic-start validation requires fresh zeroed memory"
                        .to_string(),
                ),
                compared_this_instance: false,
            };
        }

        let mut compared_this_instance = false;
        let validation = self.attested_runtime_validation.get_or_init(|| {
            compared_this_instance = true;
            compare().map_err(Arc::<str>::from)
        });
        RuntimeByteValidation {
            validation: validation.clone().map_err(|message| message.to_string()),
            compared_this_instance,
        }
    }
}

#[derive(Debug)]
struct RuntimeByteValidation {
    validation: Result<(), String>,
    compared_this_instance: bool,
}

/// A builder-only request to capture the exact post-start memory prefix.
#[derive(Debug, Clone)]
pub struct PreinitializedMemoryImageCapture {
    pub image_path: PathBuf,
    pub receipt_path: PathBuf,
    pub module_hash: ModuleHash,
}

impl PreinitializedMemoryImageCapture {
    pub(crate) fn capture(
        &self,
        main_module: &Module,
        memory: &Memory,
        store: &impl AsStoreRef,
        memory_type: MemoryType,
        dylink: &DylinkInfo,
        memory_base: u64,
        stack_low: u64,
    ) -> Result<(), LinkError> {
        let module_hash = main_module.info().hash.ok_or_else(|| {
            LinkError::PreinitializedMemoryImage(
                "captured module has no embedded raw module hash".to_string(),
            )
        })?;
        if module_hash != self.module_hash {
            return Err(LinkError::PreinitializedMemoryImage(format!(
                "capture module hash mismatch: request={} module={module_hash}",
                self.module_hash
            )));
        }

        let mapped_size = stack_low / PREINITIALIZED_MEMORY_IMAGE_ALIGNMENT
            * PREINITIALIZED_MEMORY_IMAGE_ALIGNMENT;
        if mapped_size == 0 {
            return Err(LinkError::PreinitializedMemoryImage(
                "capture layout has no full 64-KiB page before the guest stack".to_string(),
            ));
        }
        let view = memory.view(store);
        if mapped_size > view.data_size() {
            return Err(LinkError::PreinitializedMemoryImage(format!(
                "capture range exceeds current memory: range={mapped_size} memory={}",
                view.data_size()
            )));
        }

        let mut image = create_new_regular_file(&self.image_path)
            .map_err(LinkError::PreinitializedMemoryImage)?;
        // SAFETY: module start has returned and no guest code can execute while
        // the linker owns the store. The view is dropped before any remapping.
        let initialized = unsafe { view.data_unchecked() };
        let mapped_size_usize = usize::try_from(mapped_size).map_err(|_| {
            LinkError::PreinitializedMemoryImage(format!(
                "captured memory image exceeds host address width: {mapped_size}"
            ))
        })?;
        image
            .write_all(&initialized[..mapped_size_usize])
            .map_err(|err| {
                LinkError::PreinitializedMemoryImage(format!(
                    "write captured memory image {}: {err}",
                    self.image_path.display()
                ))
            })?;
        image.sync_all().map_err(|err| {
            LinkError::PreinitializedMemoryImage(format!(
                "sync captured memory image {}: {err}",
                self.image_path.display()
            ))
        })?;
        drop(image);

        let metadata = PreinitializedMemoryImageMetadata {
            schema: PreinitializedMemoryImageMetadata::SCHEMA.to_string(),
            module_sha256: module_hash.to_string().to_ascii_lowercase(),
            runtime_abi_id: option_env!("OLIPHAUNT_WASIX_RUNTIME_ABI_ID")
                .unwrap_or("")
                .to_string(),
            phase: PREINITIALIZED_MEMORY_IMAGE_PHASE.to_string(),
            mapping_alignment: PREINITIALIZED_MEMORY_IMAGE_ALIGNMENT,
            mapped_size,
            memory_minimum_pages: memory_type.minimum.0,
            memory_maximum_pages: memory_type.maximum.map(|pages| pages.0),
            memory_shared: memory_type.shared,
            memory_base,
            dylink_memory_size: dylink.mem_info.memory_size,
            dylink_memory_alignment: dylink.mem_info.memory_alignment,
            stack_low,
            deterministic_start_proof: None,
            deterministic_start_proof_output_sha256: None,
        };
        validate_metadata_shape(&metadata, module_hash)
            .map_err(LinkError::PreinitializedMemoryImage)?;

        let mut receipt = create_new_regular_file(&self.receipt_path)
            .map_err(LinkError::PreinitializedMemoryImage)?;
        serde_json::to_writer_pretty(&mut receipt, &metadata).map_err(|err| {
            LinkError::PreinitializedMemoryImage(format!(
                "write memory image receipt {}: {err}",
                self.receipt_path.display()
            ))
        })?;
        receipt.write_all(b"\n").map_err(|err| {
            LinkError::PreinitializedMemoryImage(format!(
                "finish memory image receipt {}: {err}",
                self.receipt_path.display()
            ))
        })?;
        receipt.sync_all().map_err(|err| {
            LinkError::PreinitializedMemoryImage(format!(
                "sync memory image receipt {}: {err}",
                self.receipt_path.display()
            ))
        })?;
        Ok(())
    }
}

/// Operation performed at the post-module-start linker boundary.
#[derive(Debug, Clone)]
pub enum PreinitializedMemoryImageMode {
    Apply(Arc<PreinitializedMemoryImage>),
    Capture(PreinitializedMemoryImageCapture),
}

fn validate_metadata_shape(
    metadata: &PreinitializedMemoryImageMetadata,
    module_hash: ModuleHash,
) -> Result<(), String> {
    if metadata.schema != PreinitializedMemoryImageMetadata::SCHEMA
        && metadata.schema != PreinitializedMemoryImageMetadata::ATTESTED_SCHEMA
    {
        return Err(format!(
            "preinitialized memory image schema mismatch: {}",
            metadata.schema
        ));
    }
    if metadata.phase != PREINITIALIZED_MEMORY_IMAGE_PHASE {
        return Err(format!(
            "preinitialized memory image phase mismatch: {}",
            metadata.phase
        ));
    }
    if metadata.module_sha256 != module_hash.to_string().to_ascii_lowercase() {
        return Err(format!(
            "preinitialized memory image module hash mismatch: metadata={} module={module_hash}",
            metadata.module_sha256
        ));
    }
    if metadata.runtime_abi_id != option_env!("OLIPHAUNT_WASIX_RUNTIME_ABI_ID").unwrap_or("") {
        return Err(format!(
            "preinitialized memory image runtime ABI mismatch: metadata={} runtime={}",
            metadata.runtime_abi_id,
            option_env!("OLIPHAUNT_WASIX_RUNTIME_ABI_ID").unwrap_or("")
        ));
    }
    if metadata.mapping_alignment != PREINITIALIZED_MEMORY_IMAGE_ALIGNMENT
        || metadata.mapped_size == 0
        || !metadata
            .mapped_size
            .is_multiple_of(PREINITIALIZED_MEMORY_IMAGE_ALIGNMENT)
    {
        return Err("preinitialized memory image has an invalid 64-KiB mapping range".to_string());
    }
    usize::try_from(metadata.mapped_size).map_err(|_| {
        format!(
            "preinitialized memory image exceeds host address width: {}",
            metadata.mapped_size
        )
    })?;
    match (
        metadata.schema.as_str(),
        metadata.deterministic_start_proof.as_ref(),
        metadata.deterministic_start_proof_output_sha256.as_deref(),
    ) {
        (PreinitializedMemoryImageMetadata::SCHEMA, None, None) => {}
        (PreinitializedMemoryImageMetadata::ATTESTED_SCHEMA, Some(proof), Some(output_sha256)) => {
            validate_deterministic_start_proof(proof, output_sha256, module_hash)?;
        }
        (PreinitializedMemoryImageMetadata::SCHEMA, _, _) => {
            return Err(
                "v1 preinitialized memory images cannot contain start-proof evidence".to_string(),
            );
        }
        (PreinitializedMemoryImageMetadata::ATTESTED_SCHEMA, _, _) => {
            return Err(
                "v2 preinitialized memory images require a start proof and canonical output digest"
                    .to_string(),
            );
        }
        _ => unreachable!("memory image schema was checked above"),
    }
    Ok(())
}

fn validate_deterministic_start_proof(
    proof: &DeterministicStartProof,
    output_sha256: &str,
    module_hash: ModuleHash,
) -> Result<(), String> {
    if proof.schema != DETERMINISTIC_START_PROOF_SCHEMA
        || proof.analyzer_policy != DETERMINISTIC_START_ANALYZER_POLICY
        || proof.module_sha256 != module_hash.to_string().to_ascii_lowercase()
        || proof.imported_function_calls != 0
        || proof.memory_reads != DETERMINISTIC_START_MEMORY_READS
        || proof.memory_effects != DETERMINISTIC_START_MEMORY_EFFECTS
        || proof.global_effects != DETERMINISTIC_START_GLOBAL_EFFECTS
        || proof.table_effects != DETERMINISTIC_START_TABLE_EFFECTS
        || !proof.requires_fresh_zeroed_memory
        || !proof.ordinary_start_execution_per_instance
        || !proof.first_instance_full_byte_validation
    {
        return Err(
            "preinitialized memory image has an invalid deterministic-start proof policy"
                .to_string(),
        );
    }
    if proof.start_function_export.is_empty()
        || proof.transitive_function_indices.is_empty()
        || !proof
            .transitive_function_indices
            .contains(&proof.start_function_index)
        || proof
            .transitive_function_indices
            .windows(2)
            .any(|pair| pair[0] >= pair[1])
    {
        return Err("deterministic-start proof has an invalid function closure".to_string());
    }
    if proof.proof_sha256.len() != 64
        || !proof
            .proof_sha256
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err("deterministic-start proof digest is not canonical SHA-256".to_string());
    }
    if output_sha256.len() != 64
        || !output_sha256
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        || output_sha256 != canonical_deterministic_start_proof_sha256(proof)?
    {
        return Err(
            "deterministic-start proof canonical output digest does not match the proof"
                .to_string(),
        );
    }
    Ok(())
}

fn canonical_deterministic_start_proof_sha256(
    proof: &DeterministicStartProof,
) -> Result<String, String> {
    let value = serde_json::to_value(proof)
        .map_err(|err| format!("serialize deterministic-start proof: {err}"))?;
    let object = value
        .as_object()
        .ok_or_else(|| "deterministic-start proof did not serialize as an object".to_string())?;
    let canonical = object
        .iter()
        .map(|(key, value)| (key.clone(), value.clone()))
        .collect::<BTreeMap<_, _>>();
    let bytes = serde_json::to_vec(&canonical)
        .map_err(|err| format!("canonicalize deterministic-start proof: {err}"))?;
    Ok(hex::encode(Sha256::digest(bytes)))
}

#[allow(clippy::too_many_arguments)]
fn validate_runtime_layout(
    metadata: &PreinitializedMemoryImageMetadata,
    module_hash: ModuleHash,
    main_module: &Module,
    memory_type: MemoryType,
    dylink: &DylinkInfo,
    memory_base: u64,
    stack_low: u64,
    fresh_zeroed_memory: bool,
) -> Result<(), String> {
    validate_metadata_shape(metadata, module_hash)?;
    if main_module.info().hash != Some(module_hash) {
        return Err("preinitialized memory image is paired with a different module".to_string());
    }
    let expected_mapped_size =
        stack_low / PREINITIALIZED_MEMORY_IMAGE_ALIGNMENT * PREINITIALIZED_MEMORY_IMAGE_ALIGNMENT;
    if metadata.mapped_size != expected_mapped_size
        || metadata.memory_minimum_pages != memory_type.minimum.0
        || metadata.memory_maximum_pages != memory_type.maximum.map(|pages| pages.0)
        || metadata.memory_shared != memory_type.shared
        || metadata.memory_base != memory_base
        || metadata.dylink_memory_size != dylink.mem_info.memory_size
        || metadata.dylink_memory_alignment != dylink.mem_info.memory_alignment
        || metadata.stack_low != stack_low
    {
        return Err(
            "preinitialized memory image layout does not match the linked module".to_string(),
        );
    }
    if let Some(proof) = &metadata.deterministic_start_proof {
        if !fresh_zeroed_memory {
            return Err(
                "attested deterministic-start image requires fresh zeroed memory".to_string(),
            );
        }
        let expected_start = wasmer_types::FunctionIndex::from_u32(proof.start_function_index);
        if main_module.info().start_function != Some(expected_start)
            || main_module.info().exports.get(&proof.start_function_export)
                != Some(&wasmer_types::ExportIndex::Function(expected_start))
        {
            return Err(
                "deterministic-start proof does not match the module start function".to_string(),
            );
        }
    }
    Ok(())
}

#[cfg(unix)]
fn compare_memory_to_file(
    memory: &Memory,
    store: &impl AsStoreRef,
    file: &File,
    len: u64,
) -> Result<(), String> {
    use std::os::unix::fs::FileExt;

    let view = memory.view(store);
    if len > view.data_size() {
        return Err(format!(
            "preinitialized memory image exceeds current memory: image={len} memory={}",
            view.data_size()
        ));
    }
    // SAFETY: module start has returned and the linker exclusively owns the
    // store. No guest code runs until this function returns.
    let len = usize::try_from(len)
        .map_err(|_| format!("preinitialized memory image exceeds host address width: {len}"))?;
    let current = unsafe { &view.data_unchecked()[..len] };
    let mut buffer = vec![0_u8; PREINITIALIZED_MEMORY_IMAGE_ALIGNMENT as usize];
    let mut offset = 0_usize;
    while offset < current.len() {
        let count = buffer.len().min(current.len() - offset);
        let mut read = 0_usize;
        while read < count {
            let got = file
                .read_at(&mut buffer[read..count], (offset + read) as u64)
                .map_err(|err| format!("read preinitialized memory image: {err}"))?;
            if got == 0 {
                return Err("preinitialized memory image ended during comparison".to_string());
            }
            read += got;
        }
        if current[offset..offset + count] != buffer[..count] {
            let mismatch = current[offset..offset + count]
                .iter()
                .zip(&buffer[..count])
                .position(|(actual, expected)| actual != expected)
                .unwrap_or(0);
            return Err(format!(
                "preinitialized memory image differs from module-start state at byte {}",
                offset + mismatch
            ));
        }
        offset += count;
    }
    Ok(())
}

fn create_new_regular_file(path: &PathBuf) -> Result<File, String> {
    let mut options = OpenOptions::new();
    options.create_new(true).read(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600).custom_flags(libc::O_CLOEXEC);
    }
    options
        .open(path)
        .map_err(|err| format!("create {}: {err}", path.display()))
}

#[cfg(target_os = "linux")]
fn new_immutable_snapshot_backing() -> Result<File, String> {
    use std::{ffi::CString, os::fd::FromRawFd};

    let name = CString::new("oliphaunt-wasix-preinitialized-memory")
        .map_err(|err| format!("construct memory-image backing name: {err}"))?;
    // SAFETY: the name is NUL terminated and the flags are valid for
    // memfd_create. A successful descriptor is transferred into File below.
    let descriptor = unsafe {
        libc::syscall(
            libc::SYS_memfd_create,
            name.as_ptr(),
            libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING,
        )
    };
    if descriptor < 0 {
        return Err(format!(
            "create sealed memory-image backing: {}",
            std::io::Error::last_os_error()
        ));
    }
    // SAFETY: memfd_create returned a new owned descriptor on success.
    Ok(unsafe { File::from_raw_fd(descriptor as i32) })
}

#[cfg(not(target_os = "linux"))]
fn new_immutable_snapshot_backing() -> Result<File, String> {
    tempfile::tempfile().map_err(|err| format!("create unlinked memory-image backing: {err}"))
}

#[cfg(target_os = "linux")]
fn seal_immutable_snapshot(file: &File) -> Result<(), String> {
    use std::os::fd::AsRawFd;

    let seals = libc::F_SEAL_WRITE | libc::F_SEAL_GROW | libc::F_SEAL_SHRINK | libc::F_SEAL_SEAL;
    // SAFETY: fcntl is called with F_ADD_SEALS on a live memfd descriptor.
    let result = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_ADD_SEALS, seals) };
    if result != 0 {
        return Err(format!(
            "seal memory-image backing: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn seal_immutable_snapshot(_file: &File) -> Result<(), String> {
    // The backing is an unlinked file and its only writable handle is retained
    // privately by this type. Mapping support still fails closed on non-Unix.
    Ok(())
}

/// Proves that the opened Linux inode cannot be modified through ordinary
/// runtime privileges. The decision is tied to the live descriptor, not its
/// path or advisory Unix mode bits.
#[cfg(target_os = "linux")]
pub fn intrinsic_file_immutability(file: &File) -> Result<IntrinsicFileImmutability, String> {
    use std::os::fd::AsRawFd;

    if !file
        .metadata()
        .map_err(|err| format!("stat immutable-file candidate: {err}"))?
        .is_file()
    {
        return Err("immutable-file candidate is not a regular file".to_string());
    }

    let mut stat = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: `stat` points to writable storage and the descriptor remains live.
    let result = unsafe { libc::fstatfs(file.as_raw_fd(), stat.as_mut_ptr()) };
    if result != 0 {
        return Err(format!(
            "identify immutable-file filesystem: {}",
            std::io::Error::last_os_error()
        ));
    }
    // SAFETY: successful fstatfs initialized the value.
    let filesystem_type = unsafe { stat.assume_init() }.f_type as u64;
    if let Some(read_only) = classify_intrinsic_immutability(filesystem_type, None, true) {
        return Ok(read_only);
    }

    let mut inode_flags: libc::c_long = 0;
    // SAFETY: FS_IOC_GETFLAGS only reads flags from this live descriptor into
    // the suitably sized output word.
    let flags_result =
        unsafe { libc::ioctl(file.as_raw_fd(), libc::FS_IOC_GETFLAGS, &mut inode_flags) };
    let flags_error = (flags_result != 0).then(std::io::Error::last_os_error);
    let inode_flags = (flags_result == 0).then_some(inode_flags as u32);
    let can_clear_immutable = process_has_permitted_linux_immutable()?;

    classify_intrinsic_immutability(filesystem_type, inode_flags, can_clear_immutable)
        .ok_or_else(|| {
            if flags_result == 0 {
                "file is neither on SquashFS/EROFS nor protected by an immutable inode flag the runtime cannot clear".to_string()
            } else {
                format!(
                    "file is not on SquashFS/EROFS and inode flags are unavailable: {}",
                    flags_error.expect("failed ioctl must retain its error")
                )
            }
        })
}

#[cfg(not(target_os = "linux"))]
pub fn intrinsic_file_immutability(_file: &File) -> Result<IntrinsicFileImmutability, String> {
    Err("intrinsically immutable file detection is only implemented on Linux".to_string())
}

#[cfg(target_os = "linux")]
fn classify_intrinsic_immutability(
    filesystem_type: u64,
    inode_flags: Option<u32>,
    can_clear_immutable: bool,
) -> Option<IntrinsicFileImmutability> {
    const SQUASHFS_MAGIC: u64 = 0x7371_7368;
    const EROFS_SUPER_MAGIC: u64 = 0xe0f5_e1e2;
    const FS_IMMUTABLE_FL: u32 = 0x0000_0010;

    if matches!(filesystem_type, SQUASHFS_MAGIC | EROFS_SUPER_MAGIC) {
        Some(IntrinsicFileImmutability::ReadOnlyFilesystem)
    } else if inode_flags.is_some_and(|flags| flags & FS_IMMUTABLE_FL != 0) && !can_clear_immutable
    {
        Some(IntrinsicFileImmutability::ImmutableInode)
    } else {
        None
    }
}

#[cfg(target_os = "linux")]
fn process_has_permitted_linux_immutable() -> Result<bool, String> {
    #[repr(C)]
    struct CapabilityHeader {
        version: u32,
        pid: i32,
    }
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct CapabilityData {
        effective: u32,
        permitted: u32,
        inheritable: u32,
    }

    const LINUX_CAPABILITY_VERSION_3: u32 = 0x2008_0522;
    const CAP_LINUX_IMMUTABLE: u32 = 9;
    let mut header = CapabilityHeader {
        version: LINUX_CAPABILITY_VERSION_3,
        pid: 0,
    };
    let mut data = [CapabilityData {
        effective: 0,
        permitted: 0,
        inheritable: 0,
    }; 2];
    // SAFETY: capget writes exactly two v3 data words for the calling thread.
    let result = unsafe {
        libc::syscall(
            libc::SYS_capget,
            &mut header as *mut CapabilityHeader,
            data.as_mut_ptr(),
        )
    };
    if result != 0 {
        return Err(format!(
            "read process capabilities for immutable-file admission: {}",
            std::io::Error::last_os_error()
        ));
    }
    let word = (CAP_LINUX_IMMUTABLE / 32) as usize;
    let bit = 1_u32 << (CAP_LINUX_IMMUTABLE % 32);
    Ok(data[word].permitted & bit != 0)
}

#[cfg(unix)]
fn advise_mapping_away(mapping: &shared_buffer::OwnedBuffer) -> FileAdviceAudit {
    if mapping.is_empty() {
        FileAdviceAudit::not_applicable()
    } else {
        // SAFETY: the read-only mapping remains live for this call and the hint
        // does not affect file contents.
        let result = unsafe {
            libc::madvise(
                mapping.as_ptr().cast_mut().cast(),
                mapping.len(),
                libc::MADV_DONTNEED,
            )
        };
        let errno = (result != 0).then(|| {
            std::io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(libc::EIO)
        });
        FileAdviceAudit {
            supported: true,
            calls: 1,
            successes: u64::from(result == 0),
            first_errno: errno,
        }
    }
}

fn release_validation_faulted_source_pages(
    backing: PreinitializedMemoryImageBacking,
    file: &File,
) -> FileAdviceAudit {
    if matches!(
        backing,
        PreinitializedMemoryImageBacking::DirectIntrinsic(_)
    ) {
        advise_file_away(file)
    } else {
        FileAdviceAudit::not_applicable()
    }
}

#[cfg(not(unix))]
fn advise_mapping_away(_mapping: &shared_buffer::OwnedBuffer) -> FileAdviceAudit {
    FileAdviceAudit::unsupported()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn metadata(module_hash: ModuleHash) -> PreinitializedMemoryImageMetadata {
        PreinitializedMemoryImageMetadata {
            schema: PreinitializedMemoryImageMetadata::SCHEMA.to_string(),
            module_sha256: module_hash.to_string().to_ascii_lowercase(),
            runtime_abi_id: option_env!("OLIPHAUNT_WASIX_RUNTIME_ABI_ID")
                .unwrap_or("")
                .to_string(),
            phase: PREINITIALIZED_MEMORY_IMAGE_PHASE.to_string(),
            mapping_alignment: PREINITIALIZED_MEMORY_IMAGE_ALIGNMENT,
            mapped_size: PREINITIALIZED_MEMORY_IMAGE_ALIGNMENT,
            memory_minimum_pages: 1,
            memory_maximum_pages: None,
            memory_shared: true,
            memory_base: 4096,
            dylink_memory_size: 1,
            dylink_memory_alignment: 12,
            stack_low: PREINITIALIZED_MEMORY_IMAGE_ALIGNMENT,
            deterministic_start_proof: None,
            deterministic_start_proof_output_sha256: None,
        }
    }

    fn deterministic_start_proof(module_hash: ModuleHash) -> DeterministicStartProof {
        DeterministicStartProof {
            schema: DETERMINISTIC_START_PROOF_SCHEMA.to_string(),
            analyzer_policy: DETERMINISTIC_START_ANALYZER_POLICY.to_string(),
            module_sha256: module_hash.to_string().to_ascii_lowercase(),
            proof_sha256: "ab".repeat(32),
            start_function_index: 7,
            start_function_export: "__wasm_init_memory".to_string(),
            transitive_function_indices: vec![7, 8],
            imported_function_calls: 0,
            memory_reads: DETERMINISTIC_START_MEMORY_READS.to_string(),
            memory_effects: DETERMINISTIC_START_MEMORY_EFFECTS.to_string(),
            global_effects: DETERMINISTIC_START_GLOBAL_EFFECTS.to_string(),
            table_effects: DETERMINISTIC_START_TABLE_EFFECTS.to_string(),
            requires_fresh_zeroed_memory: true,
            ordinary_start_execution_per_instance: true,
            first_instance_full_byte_validation: true,
        }
    }

    #[test]
    fn metadata_rejects_mapping_ranges_that_are_not_wasm_page_aligned() {
        let module_hash = ModuleHash::from_bytes([0x42; 32]);
        let mut metadata = metadata(module_hash);
        metadata.mapped_size -= 1;
        assert!(validate_metadata_shape(&metadata, module_hash).is_err());
    }

    #[test]
    fn verified_reader_rejects_short_long_and_corrupt_images() {
        let module_hash = ModuleHash::from_bytes([0x42; 32]);
        let metadata = metadata(module_hash);
        let bytes = vec![0x5a; metadata.mapped_size as usize];
        let digest: [u8; 32] = Sha256::digest(&bytes).into();

        assert!(
            PreinitializedMemoryImage::from_verified_reader(
                Cursor::new(&bytes[..bytes.len() - 1]),
                digest,
                module_hash,
                metadata.clone(),
            )
            .is_err()
        );

        let mut long = bytes.clone();
        long.push(0);
        assert!(
            PreinitializedMemoryImage::from_verified_reader(
                Cursor::new(long),
                digest,
                module_hash,
                metadata.clone(),
            )
            .is_err()
        );

        let mut corrupt = bytes.clone();
        corrupt[1] ^= 1;
        assert!(
            PreinitializedMemoryImage::from_verified_reader(
                Cursor::new(corrupt),
                digest,
                module_hash,
                metadata,
            )
            .is_err()
        );
    }

    fn verified_image() -> Arc<PreinitializedMemoryImage> {
        let module_hash = ModuleHash::from_bytes([0x42; 32]);
        let metadata = metadata(module_hash);
        let bytes = vec![0x5a; metadata.mapped_size as usize];
        let digest: [u8; 32] = Sha256::digest(&bytes).into();
        Arc::new(
            PreinitializedMemoryImage::from_verified_reader(
                Cursor::new(bytes),
                digest,
                module_hash,
                metadata,
            )
            .unwrap(),
        )
    }

    fn verified_attested_image() -> Arc<PreinitializedMemoryImage> {
        let module_hash = ModuleHash::from_bytes([0x42; 32]);
        let mut metadata = metadata(module_hash);
        metadata.schema = PreinitializedMemoryImageMetadata::ATTESTED_SCHEMA.to_string();
        let proof = deterministic_start_proof(module_hash);
        metadata.deterministic_start_proof_output_sha256 =
            Some(canonical_deterministic_start_proof_sha256(&proof).unwrap());
        metadata.deterministic_start_proof = Some(proof);
        let bytes = vec![0x5a; metadata.mapped_size as usize];
        let digest: [u8; 32] = Sha256::digest(&bytes).into();
        Arc::new(
            PreinitializedMemoryImage::from_verified_reader(
                Cursor::new(bytes),
                digest,
                module_hash,
                metadata,
            )
            .unwrap(),
        )
    }

    #[test]
    fn attested_runtime_audit_has_exact_terminal_conservation() {
        let image = verified_attested_image();
        let mapped_size = image.metadata.mapped_size;

        image.runtime_audit.record_start_boundary(true);
        image
            .runtime_audit
            .record_validation(true, true, mapped_size);
        image.runtime_audit.record_remap(true);
        for _ in 0..3 {
            image.runtime_audit.record_start_boundary(true);
            image
                .runtime_audit
                .record_validation(false, true, mapped_size);
            image.runtime_audit.record_remap(true);
        }

        let audit = image.runtime_audit().unwrap();
        assert_eq!(audit.ordinary_start_completed_instances, 4);
        assert_eq!(audit.fresh_zeroed_instances, 4);
        assert_eq!(audit.nonfresh_instances, 0);
        assert_eq!(audit.validation_attempts, 4);
        assert_eq!(audit.full_compare_attempts, 1);
        assert_eq!(audit.full_compare_successes, 1);
        assert_eq!(audit.full_compare_failures, 0);
        assert_eq!(audit.compared_bytes, mapped_size);
        assert_eq!(audit.reuse_successes, 3);
        assert_eq!(audit.reuse_failures, 0);
        assert_eq!(audit.skipped_bytes, 3 * mapped_size);
        assert_eq!(audit.remap_successes, 4);
        assert_eq!(audit.remap_failures, 0);
        assert!(!audit.counter_overflow);
    }

    #[test]
    fn attested_runtime_audit_reports_counter_overflow_without_wrapping() {
        let image = verified_attested_image();
        image
            .runtime_audit
            .skipped_bytes
            .store(u64::MAX, Ordering::Release);
        image
            .runtime_audit
            .record_validation(false, true, image.metadata.mapped_size);

        let audit = image.runtime_audit().unwrap();
        assert_eq!(audit.skipped_bytes, u64::MAX);
        assert_eq!(audit.reuse_successes, 1);
        assert!(audit.counter_overflow);
    }

    #[test]
    fn metadata_requires_proof_and_attested_schema_as_a_pair() {
        let module_hash = ModuleHash::from_bytes([0x42; 32]);
        let mut metadata = metadata(module_hash);
        let proof = deterministic_start_proof(module_hash);
        metadata.deterministic_start_proof_output_sha256 =
            Some(canonical_deterministic_start_proof_sha256(&proof).unwrap());
        metadata.deterministic_start_proof = Some(proof);
        assert!(validate_metadata_shape(&metadata, module_hash).is_err());

        metadata.schema = PreinitializedMemoryImageMetadata::ATTESTED_SCHEMA.to_string();
        metadata.deterministic_start_proof = None;
        assert!(validate_metadata_shape(&metadata, module_hash).is_err());

        metadata.deterministic_start_proof = Some(deterministic_start_proof(module_hash));
        validate_metadata_shape(&metadata, module_hash).unwrap();
    }

    #[test]
    fn metadata_rejects_valid_proof_for_another_module_and_output_digest_drift() {
        let module_hash = ModuleHash::from_bytes([0x42; 32]);
        let other_hash = ModuleHash::from_bytes([0x43; 32]);
        let proof = deterministic_start_proof(other_hash);
        let mut metadata = metadata(module_hash);
        metadata.schema = PreinitializedMemoryImageMetadata::ATTESTED_SCHEMA.to_string();
        metadata.deterministic_start_proof_output_sha256 =
            Some(canonical_deterministic_start_proof_sha256(&proof).unwrap());
        metadata.deterministic_start_proof = Some(proof);
        let error = validate_metadata_shape(&metadata, module_hash).unwrap_err();
        assert!(error.contains("proof policy"), "unexpected error: {error}");

        let proof = deterministic_start_proof(module_hash);
        metadata.deterministic_start_proof_output_sha256 = Some("cd".repeat(32));
        metadata.deterministic_start_proof = Some(proof);
        let error = validate_metadata_shape(&metadata, module_hash).unwrap_err();
        assert!(
            error.contains("canonical output digest"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn attested_runtime_validation_is_single_flight() {
        use std::sync::{
            Barrier,
            atomic::{AtomicUsize, Ordering},
        };

        let image = verified_attested_image();
        let comparisons = Arc::new(AtomicUsize::new(0));
        let barrier = Arc::new(Barrier::new(8));
        let threads = (0..8)
            .map(|_| {
                let image = image.clone();
                let comparisons = comparisons.clone();
                let barrier = barrier.clone();
                std::thread::spawn(move || {
                    barrier.wait();
                    image.validate_runtime_bytes(true, || {
                        comparisons.fetch_add(1, Ordering::Relaxed);
                        Ok(())
                    })
                })
            })
            .collect::<Vec<_>>();
        let results = threads
            .into_iter()
            .map(|thread| thread.join().unwrap())
            .collect::<Vec<_>>();

        assert!(results.iter().all(|result| result.validation.is_ok()));
        assert_eq!(comparisons.load(Ordering::Relaxed), 1);
        assert_eq!(
            results
                .iter()
                .filter(|result| result.compared_this_instance)
                .count(),
            1
        );
    }

    #[test]
    fn attested_runtime_validation_caches_failure_and_rejects_reused_memory() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let image = verified_attested_image();
        let comparisons = AtomicUsize::new(0);
        let reused = image.validate_runtime_bytes(false, || {
            comparisons.fetch_add(1, Ordering::Relaxed);
            Ok(())
        });
        assert!(
            reused
                .validation
                .unwrap_err()
                .contains("fresh zeroed memory")
        );
        assert!(!reused.compared_this_instance);
        assert_eq!(comparisons.load(Ordering::Relaxed), 0);

        let first = image.validate_runtime_bytes(true, || {
            comparisons.fetch_add(1, Ordering::Relaxed);
            Err("captured image mismatch".to_string())
        });
        assert_eq!(first.validation.unwrap_err(), "captured image mismatch");
        assert!(first.compared_this_instance);

        let cached = image.validate_runtime_bytes(true, || {
            comparisons.fetch_add(1, Ordering::Relaxed);
            Ok(())
        });
        assert_eq!(cached.validation.unwrap_err(), "captured image mismatch");
        assert!(!cached.compared_this_instance);
        assert_eq!(comparisons.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn runtime_byte_validation_runs_for_every_fresh_instance() {
        use std::sync::{
            Barrier,
            atomic::{AtomicUsize, Ordering},
        };

        let image = verified_image();
        let comparisons = Arc::new(AtomicUsize::new(0));
        let barrier = Arc::new(Barrier::new(8));
        let threads = (0..8)
            .map(|_| {
                let image = image.clone();
                let comparisons = comparisons.clone();
                let barrier = barrier.clone();
                std::thread::spawn(move || {
                    barrier.wait();
                    image
                        .validate_runtime_bytes(true, || {
                            comparisons.fetch_add(1, Ordering::Relaxed);
                            Ok(())
                        })
                        .validation
                })
            })
            .collect::<Vec<_>>();
        let results = threads
            .into_iter()
            .map(|thread| thread.join().unwrap())
            .collect::<Vec<_>>();

        assert!(results.iter().all(Result::is_ok));
        assert_eq!(comparisons.load(Ordering::Relaxed), 8);

        image
            .validate_runtime_bytes(true, || {
                comparisons.fetch_add(1, Ordering::Relaxed);
                Ok(())
            })
            .validation
            .unwrap();
        assert_eq!(comparisons.load(Ordering::Relaxed), 9);
    }

    #[test]
    fn runtime_byte_validation_does_not_cache_a_prior_mismatch() {
        use std::sync::{
            Barrier,
            atomic::{AtomicUsize, Ordering},
        };

        let image = verified_image();
        let comparisons = Arc::new(AtomicUsize::new(0));
        let barrier = Arc::new(Barrier::new(8));
        let threads = (0..8)
            .map(|_| {
                let image = image.clone();
                let comparisons = comparisons.clone();
                let barrier = barrier.clone();
                std::thread::spawn(move || {
                    barrier.wait();
                    image
                        .validate_runtime_bytes(true, || {
                            comparisons.fetch_add(1, Ordering::Relaxed);
                            Err("deterministic module-start mismatch".to_string())
                        })
                        .validation
                })
            })
            .collect::<Vec<_>>();
        let results = threads
            .into_iter()
            .map(|thread| thread.join().unwrap())
            .collect::<Vec<_>>();

        assert!(results.iter().all(|result| {
            result.as_ref().unwrap_err() == "deterministic module-start mismatch"
        }));
        assert_eq!(comparisons.load(Ordering::Relaxed), 8);

        image
            .validate_runtime_bytes(true, || {
                comparisons.fetch_add(1, Ordering::Relaxed);
                Ok(())
            })
            .validation
            .unwrap();
        assert_eq!(comparisons.load(Ordering::Relaxed), 9);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn validation_cache_release_is_direct_only_and_preserves_file_bytes() {
        use std::os::unix::fs::FileExt;

        let mut source = tempfile::tempfile().unwrap();
        let bytes = vec![0x5a; PREINITIALIZED_MEMORY_IMAGE_ALIGNMENT as usize];
        source.write_all(&bytes).unwrap();
        let direct = release_validation_faulted_source_pages(
            PreinitializedMemoryImageBacking::DirectIntrinsic(
                IntrinsicFileImmutability::ReadOnlyFilesystem,
            ),
            &source,
        );
        assert!(direct.supported);
        assert_eq!(direct.calls, 1);
        assert_eq!(direct.successes, 1);
        assert_eq!(direct.first_errno, None);

        let copied = release_validation_faulted_source_pages(
            PreinitializedMemoryImageBacking::SealedCopy,
            &source,
        );
        assert_eq!(copied, FileAdviceAudit::not_applicable());

        let mut retained = vec![0_u8; bytes.len()];
        source.read_at(&mut retained, 0).unwrap();
        assert_eq!(retained, bytes);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn intrinsic_immutability_classifier_is_fail_closed() {
        const EXT4_SUPER_MAGIC: u64 = 0xef53;
        const SQUASHFS_MAGIC: u64 = 0x7371_7368;
        const EROFS_SUPER_MAGIC: u64 = 0xe0f5_e1e2;
        const FS_IMMUTABLE_FL: u32 = 0x10;

        assert_eq!(
            classify_intrinsic_immutability(SQUASHFS_MAGIC, None, true),
            Some(IntrinsicFileImmutability::ReadOnlyFilesystem)
        );
        assert_eq!(
            classify_intrinsic_immutability(EROFS_SUPER_MAGIC, None, true),
            Some(IntrinsicFileImmutability::ReadOnlyFilesystem)
        );
        assert_eq!(
            classify_intrinsic_immutability(EXT4_SUPER_MAGIC, Some(FS_IMMUTABLE_FL), false),
            Some(IntrinsicFileImmutability::ImmutableInode)
        );
        assert_eq!(
            classify_intrinsic_immutability(EXT4_SUPER_MAGIC, Some(FS_IMMUTABLE_FL), true),
            None
        );
        assert_eq!(
            classify_intrinsic_immutability(EXT4_SUPER_MAGIC, Some(0), false),
            None
        );
        assert_eq!(
            classify_intrinsic_immutability(EXT4_SUPER_MAGIC, None, false),
            None
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn direct_image_constructor_rejects_a_mutable_inode() {
        let module_hash = ModuleHash::from_bytes([0x42; 32]);
        let metadata = metadata(module_hash);
        let bytes = vec![0x5a; metadata.mapped_size as usize];
        let digest: [u8; 32] = Sha256::digest(&bytes).into();
        let mut source = tempfile::tempfile().unwrap();
        source.write_all(&bytes).unwrap();

        let error = PreinitializedMemoryImage::from_verified_immutable_file(
            source,
            digest,
            module_hash,
            metadata,
        )
        .unwrap_err();
        assert!(error.contains("neither on SquashFS/EROFS nor protected"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn sealed_copy_is_isolated_from_later_source_mutation() {
        use std::os::unix::fs::FileExt;

        let module_hash = ModuleHash::from_bytes([0x42; 32]);
        let metadata = metadata(module_hash);
        let bytes = vec![0x5a; metadata.mapped_size as usize];
        let digest: [u8; 32] = Sha256::digest(&bytes).into();
        let mut source = tempfile::tempfile().unwrap();
        source.write_all(&bytes).unwrap();
        source.seek(SeekFrom::Start(0)).unwrap();
        let image =
            PreinitializedMemoryImage::from_verified_reader(&source, digest, module_hash, metadata)
                .unwrap();

        source.write_at(&[0x33], 0).unwrap();
        let mut retained = [0_u8; 1];
        image.file.read_at(&mut retained, 0).unwrap();
        assert_eq!(retained, [0x5a]);
        assert_eq!(
            image.backing(),
            PreinitializedMemoryImageBacking::SealedCopy
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn verified_reader_owns_a_sealed_backing() {
        use std::os::{fd::AsRawFd, unix::fs::FileExt};

        let module_hash = ModuleHash::from_bytes([0x42; 32]);
        let metadata = metadata(module_hash);
        let bytes = vec![0x5a; metadata.mapped_size as usize];
        let digest: [u8; 32] = Sha256::digest(&bytes).into();
        let image = PreinitializedMemoryImage::from_verified_reader(
            Cursor::new(bytes),
            digest,
            module_hash,
            metadata,
        )
        .unwrap();

        // SAFETY: F_GET_SEALS does not mutate the live memfd descriptor.
        let seals = unsafe { libc::fcntl(image.file.as_raw_fd(), libc::F_GET_SEALS) };
        let expected =
            libc::F_SEAL_WRITE | libc::F_SEAL_GROW | libc::F_SEAL_SHRINK | libc::F_SEAL_SEAL;
        assert_eq!(seals & expected, expected);
        assert!(image.file.write_at(&[0], 0).is_err());
    }
}
