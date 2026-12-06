//! WARNING: the API exposed here is unstable and very experimental.  Certain things are not ready
//! yet and may be broken in patch releases.  If you're using this and have any specific needs,
//! please [let us know here](https://github.com/wasmerio/wasmer/issues/583) or by filing an issue.
//!
//! Wasmer always has a virtual root directory located at `/` at which all pre-opened directories can
//! be found.  It's possible to traverse between preopened directories this way as well (for example
//! `preopen-dir1/../preopen-dir2`).
//!
//! A preopened directory is a directory or directory + name combination passed into the
//! `generate_import_object` function.  These are directories that the caller has given
//! the WASI module permission to access.
//!
//! You can implement `VirtualFile` for your own types to get custom behavior and extend WASI, see the
//! [WASI plugin example](https://github.com/wasmerio/wasmer/blob/main/examples/plugin.rs).

#![allow(clippy::cognitive_complexity, clippy::too_many_arguments)]

mod builder;
pub mod context_switching;
mod env;
mod func_env;
mod handles;
mod linker;
mod preinitialized_memory_image;
mod types;

use std::{
    collections::{BTreeMap, HashMap},
    ops::Bound::{Excluded, Unbounded},
    path::Path,
    sync::{Arc, Mutex, Weak},
    task::Waker,
    time::Duration,
};

#[cfg(feature = "enable-serde")]
use serde::{Deserialize, Serialize};
use virtual_fs::{FileOpener, FileSystem, FsError, OpenOptions, VirtualFile};
use wasmer_wasix_types::wasi::{
    Disposition, Errno, Fd as WasiFd, Rights, Signal, Snapshot0Clockid,
};

pub use self::{
    builder::*,
    env::{WasiEnv, WasiEnvInit, WasiModuleInstanceHandles, WasiModuleTreeHandles},
    func_env::WasiFunctionEnv,
    preinitialized_memory_image::{
        DETERMINISTIC_START_ANALYZER_POLICY, DETERMINISTIC_START_GLOBAL_EFFECTS,
        DETERMINISTIC_START_MEMORY_EFFECTS, DETERMINISTIC_START_MEMORY_READS,
        DETERMINISTIC_START_PROOF_SCHEMA, DETERMINISTIC_START_TABLE_EFFECTS,
        DeterministicStartProof, IntrinsicFileImmutability, PREINITIALIZED_MEMORY_IMAGE_ALIGNMENT,
        PREINITIALIZED_MEMORY_IMAGE_PHASE, PreinitializedMemoryImage,
        PreinitializedMemoryImageBacking, PreinitializedMemoryImageCapture,
        PreinitializedMemoryImageHandle, PreinitializedMemoryImageLoadAudit,
        PreinitializedMemoryImageLoader, PreinitializedMemoryImageMetadata,
        PreinitializedMemoryImageMode, PreinitializedMemoryImageRuntimeAudit,
        intrinsic_file_immutability,
    },
    types::*,
};
pub use crate::fs::{InodeGuard, InodeWeakGuard};
use crate::{
    fs::{WasiFs, WasiFsRoot, WasiInodes, WasiStateFileGuard, fs_error_into_wasi_err},
    syscalls::types::*,
    utils::WasiParkingLot,
};
pub(crate) use handles::*;
pub(crate) use linker::*;

/// all the rights enabled
pub const ALL_RIGHTS: Rights = Rights::all();

#[allow(dead_code)]
struct WasiStateOpener {
    root_fs: WasiFsRoot,
}

impl FileOpener for WasiStateOpener {
    fn open(
        &self,
        path: &Path,
        conf: &virtual_fs::OpenOptionsConfig,
    ) -> virtual_fs::Result<Box<dyn VirtualFile + Send + Sync + 'static>> {
        let mut new_options = self.root_fs.new_open_options();
        new_options.options(conf.clone());
        new_options.open(path)
    }
}

/// Represents a futex which will make threads wait for completion in a more
/// CPU efficient manner
#[derive(Debug, Default)]
pub struct WasiFutex {
    pub(crate) wakers: BTreeMap<u64, Option<Waker>>,
}

/// Structure that holds the state of BUS calls to this process and from
/// this process. BUS calls are the equivalent of RPC's with support
/// for all the major serializers
#[derive(Debug, Default)]
pub struct WasiBusState {
    poll_waker: WasiParkingLot,
}

impl WasiBusState {
    /// Gets a reference to the waker that can be used for
    /// asynchronous calls
    // TODO: review allow...
    #[allow(dead_code)]
    pub fn get_poll_waker(&self) -> Waker {
        self.poll_waker.get_waker()
    }

    /// Wakes one of the reactors thats currently waiting
    // TODO: review allow...
    #[allow(dead_code)]
    pub fn poll_wake(&self) {
        self.poll_waker.wake()
    }

    /// Will wait until either the reactor is triggered
    /// or the timeout occurs
    // TODO: review allow...
    #[allow(dead_code)]
    pub fn poll_wait(&self, timeout: Duration) -> bool {
        self.poll_waker.wait(timeout)
    }
}

/// Stores the state of the futexes
#[derive(Debug, Default)]
#[cfg_attr(feature = "enable-serde", derive(Serialize, Deserialize))]
pub(crate) struct WasiFutexState {
    pub poller_seed: u64,
    pub futexes: HashMap<u64, WasiFutex>,
}

#[derive(Debug, Clone, Copy, Hash, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) struct WasiSharedFileIdentity {
    device: u64,
    file: u64,
}

impl WasiSharedFileIdentity {
    #[cfg(unix)]
    fn for_file(file: &std::fs::File) -> Result<Self, Errno> {
        use std::os::unix::fs::MetadataExt;

        let metadata = file.metadata().map_err(|_| Errno::Io)?;
        Ok(Self {
            device: metadata.dev(),
            file: metadata.ino(),
        })
    }

    #[cfg(windows)]
    fn for_file(file: &std::fs::File) -> Result<Self, Errno> {
        use std::os::windows::fs::MetadataExt;

        let metadata = file.metadata().map_err(|_| Errno::Io)?;
        Ok(Self {
            device: metadata.volume_serial_number().ok_or(Errno::Notsup)? as u64,
            file: metadata.file_index().ok_or(Errno::Notsup)?,
        })
    }

    #[cfg(not(any(unix, windows)))]
    fn for_file(_file: &std::fs::File) -> Result<Self, Errno> {
        Err(Errno::Notsup)
    }
}

/// Number of weak shared-futex registry slots inspected on each lookup.
///
/// Registries normally remove their own slot when the last live mapping or
/// waiter drops. This bounded sweep is a deterministic backstop for a lookup
/// racing that final drop without making mmap latency proportional to the
/// lifetime number of mapped files.
const SHARED_FUTEX_REGISTRY_PRUNE_BUDGET: usize = 16;

#[derive(Debug)]
pub(crate) struct WasiSharedFutexRegistry {
    futexs: Mutex<WasiFutexState>,

    // The mapping's live file description is the generation token for the
    // device/inode identity above. Keeping the same Arc with the wait registry
    // prevents the backing inode (or Windows file index) from being recycled
    // while a mapping or an in-flight futex wait can still reach old wait state.
    _file_anchor: Arc<std::fs::File>,
    identity: WasiSharedFileIdentity,
    generation: Arc<()>,
    owner: Weak<Mutex<WasiSharedFutexRegistries>>,
}

impl WasiSharedFutexRegistry {
    #[cfg(test)]
    fn detached(file_anchor: Arc<std::fs::File>) -> Arc<Self> {
        Arc::new(Self {
            futexs: Default::default(),
            identity: WasiSharedFileIdentity::for_file(&file_anchor).unwrap(),
            _file_anchor: file_anchor,
            generation: Arc::new(()),
            owner: Weak::new(),
        })
    }
}

impl Drop for WasiSharedFutexRegistry {
    fn drop(&mut self) {
        let Some(owner) = self.owner.upgrade() else {
            return;
        };

        // Drop must not panic while unwinding. Recovering a poisoned table is
        // safe here because removing this exact generation is self-contained.
        let mut owner = owner.lock().unwrap_or_else(|err| err.into_inner());
        owner.remove_if_current(self.identity, &self.generation);
    }
}

#[derive(Debug)]
struct WasiSharedFutexRegistryEntry {
    generation: Arc<()>,
    registry: Weak<WasiSharedFutexRegistry>,
}

#[derive(Debug, Default)]
pub(crate) struct WasiSharedFutexRegistries {
    entries: BTreeMap<WasiSharedFileIdentity, WasiSharedFutexRegistryEntry>,
    prune_cursor: Option<WasiSharedFileIdentity>,
}

impl WasiSharedFutexRegistries {
    fn registry_for_file(
        owner: &Arc<Mutex<Self>>,
        file_anchor: Arc<std::fs::File>,
    ) -> Result<Arc<WasiSharedFutexRegistry>, Errno> {
        let identity = WasiSharedFileIdentity::for_file(&file_anchor)?;

        let mut registries = owner.lock().unwrap_or_else(|err| err.into_inner());
        registries.prune_stale(SHARED_FUTEX_REGISTRY_PRUNE_BUDGET);

        if let Some(registry) = registries
            .entries
            .get(&identity)
            .and_then(|entry| entry.registry.upgrade())
        {
            return Ok(registry);
        }
        registries.entries.remove(&identity);

        let generation = Arc::new(());
        let registry = Arc::new(WasiSharedFutexRegistry {
            futexs: Default::default(),
            _file_anchor: file_anchor,
            identity,
            generation: generation.clone(),
            owner: Arc::downgrade(owner),
        });
        registries.entries.insert(
            identity,
            WasiSharedFutexRegistryEntry {
                generation,
                registry: Arc::downgrade(&registry),
            },
        );
        Ok(registry)
    }

    fn remove_if_current(&mut self, identity: WasiSharedFileIdentity, generation: &Arc<()>) {
        let is_current = self
            .entries
            .get(&identity)
            .is_some_and(|entry| Arc::ptr_eq(&entry.generation, generation));
        if is_current {
            self.entries.remove(&identity);
            if self.entries.is_empty() {
                self.prune_cursor = None;
            }
        }
    }

    fn prune_stale(&mut self, budget: usize) -> usize {
        if budget == 0 || self.entries.is_empty() {
            return 0;
        }

        let mut keys = Vec::with_capacity(budget.min(self.entries.len()));
        if let Some(cursor) = self.prune_cursor {
            keys.extend(
                self.entries
                    .range((Excluded(cursor), Unbounded))
                    .take(budget)
                    .map(|(identity, _)| *identity),
            );
            let remaining = budget.saturating_sub(keys.len());
            keys.extend(
                self.entries
                    .range(..=cursor)
                    .take(remaining)
                    .map(|(identity, _)| *identity),
            );
        } else {
            keys.extend(self.entries.keys().take(budget).copied());
        }

        self.prune_cursor = keys.last().copied();
        let before = self.entries.len();
        for identity in keys {
            let stale = self
                .entries
                .get(&identity)
                .is_some_and(|entry| entry.registry.strong_count() == 0);
            if stale {
                self.entries.remove(&identity);
            }
        }
        if self.entries.is_empty() {
            self.prune_cursor = None;
        }
        before - self.entries.len()
    }

    #[cfg(test)]
    fn counts(&self) -> (usize, usize) {
        self.entries
            .values()
            .fold((0usize, 0usize), |(active, stale), entry| {
                if entry.registry.strong_count() == 0 {
                    (active, stale + 1)
                } else {
                    (active + 1, stale)
                }
            })
    }
}

#[derive(Debug, Clone)]
pub(crate) enum WasiFutexRegistry {
    Private(Arc<WasiState>),
    Shared(Arc<WasiSharedFutexRegistry>),
}

impl WasiFutexRegistry {
    pub(crate) fn resolve(state: &Arc<WasiState>, addr: u64) -> Result<(Self, u64), Errno> {
        if let Some((futexs, key)) = state.shared_futex_registry(addr)? {
            Ok((Self::Shared(futexs), key))
        } else {
            Ok((Self::Private(state.clone()), addr))
        }
    }

    pub(crate) fn with<R>(&self, f: impl FnOnce(&mut WasiFutexState) -> R) -> R {
        match self {
            Self::Private(state) => {
                let mut guard = state.futexs.lock().unwrap();
                f(&mut guard)
            }
            Self::Shared(futexs) => {
                let mut guard = futexs.futexs.lock().unwrap();
                f(&mut guard)
            }
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct WasiSharedMemoryMapping {
    pub start: u64,
    pub len: u64,
    pub file: Arc<std::fs::File>,
    pub file_offset: u64,
    pub futexs: Arc<WasiSharedFutexRegistry>,
}

impl WasiSharedMemoryMapping {
    fn end(&self) -> Result<u64, Errno> {
        self.start.checked_add(self.len).ok_or(Errno::Overflow)
    }

    fn same_exec_reservation(&self, candidate: &Self) -> bool {
        self.start == candidate.start
            && self.same_exec_backing(candidate.len, candidate.file_offset, &candidate.futexs)
    }

    fn same_exec_backing(
        &self,
        len: u64,
        file_offset: u64,
        futexs: &Arc<WasiSharedFutexRegistry>,
    ) -> bool {
        self.len == len && self.file_offset == file_offset && Arc::ptr_eq(&self.futexs, futexs)
    }
}

#[derive(Debug, Default, Clone)]
pub(crate) struct WasiSharedMemoryMappings {
    mappings: Vec<WasiSharedMemoryMapping>,
}

impl WasiSharedMemoryMappings {
    pub fn snapshot(&self) -> Vec<WasiSharedMemoryMapping> {
        self.mappings.clone()
    }

    fn max_end(&self) -> Result<Option<u64>, Errno> {
        self.mappings.iter().try_fold(None, |maximum, mapping| {
            let end = mapping.end()?;
            Ok(Some(maximum.map_or(end, |old: u64| old.max(end))))
        })
    }

    fn overlaps(&self, start: u64, len: u64) -> Result<bool, Errno> {
        if len == 0 {
            return Err(Errno::Inval);
        }
        let end = start.checked_add(len).ok_or(Errno::Overflow)?;
        for mapping in &self.mappings {
            let mapping_end = mapping.end()?;
            if mapping.start < end && start < mapping_end {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn covers(&self, start: u64, len: u64) -> Result<bool, Errno> {
        if len == 0 {
            return Err(Errno::Inval);
        }
        let end = start.checked_add(len).ok_or(Errno::Overflow)?;
        let mut covered_until = start;
        for mapping in &self.mappings {
            let mapping_end = mapping.end()?;
            if mapping_end <= covered_until {
                continue;
            }
            if mapping.start > covered_until {
                return Ok(false);
            }
            covered_until = mapping_end;
            if covered_until >= end {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn exact_exec_reservation_index(&self, candidate: &WasiSharedMemoryMapping) -> Option<usize> {
        self.mappings
            .iter()
            .position(|mapping| mapping.same_exec_reservation(candidate))
    }

    fn exec_backing_reservation_index(
        &self,
        len: u64,
        file_offset: u64,
        futexs: &Arc<WasiSharedFutexRegistry>,
    ) -> Option<usize> {
        self.mappings
            .iter()
            .position(|mapping| mapping.same_exec_backing(len, file_offset, futexs))
    }

    fn replacing(&self, mapping: WasiSharedMemoryMapping) -> Result<Self, Errno> {
        if mapping.len == 0 {
            return Err(Errno::Inval);
        }

        let start = mapping.start;
        let end = mapping.end()?;
        let mut updated = Vec::with_capacity(self.mappings.len() + 1);

        for old in &self.mappings {
            let old_end = old.end()?;
            if old_end <= start || old.start >= end {
                updated.push(old.clone());
                continue;
            }

            if old.start < start {
                updated.push(WasiSharedMemoryMapping {
                    start: old.start,
                    len: start - old.start,
                    file: old.file.clone(),
                    file_offset: old.file_offset,
                    futexs: old.futexs.clone(),
                });
            }

            if old_end > end {
                updated.push(WasiSharedMemoryMapping {
                    start: end,
                    len: old_end - end,
                    file: old.file.clone(),
                    file_offset: old
                        .file_offset
                        .checked_add(end - old.start)
                        .ok_or(Errno::Overflow)?,
                    futexs: old.futexs.clone(),
                });
            }
        }

        updated.push(mapping);
        updated.sort_by_key(|mapping| mapping.start);
        Ok(Self { mappings: updated })
    }

    pub fn replace(&mut self, mapping: WasiSharedMemoryMapping) -> Result<(), Errno> {
        *self = self.replacing(mapping)?;
        Ok(())
    }

    fn removing(&self, start: u64, len: u64) -> Result<Self, Errno> {
        if len == 0 {
            return Err(Errno::Inval);
        }

        let end = start.checked_add(len).ok_or(Errno::Overflow)?;
        let mut updated = Vec::with_capacity(self.mappings.len());

        for old in &self.mappings {
            let old_end = old.end()?;
            if old_end <= start || old.start >= end {
                updated.push(old.clone());
                continue;
            }

            if old.start < start {
                updated.push(WasiSharedMemoryMapping {
                    start: old.start,
                    len: start - old.start,
                    file: old.file.clone(),
                    file_offset: old.file_offset,
                    futexs: old.futexs.clone(),
                });
            }

            if old_end > end {
                updated.push(WasiSharedMemoryMapping {
                    start: end,
                    len: old_end - end,
                    file: old.file.clone(),
                    file_offset: old
                        .file_offset
                        .checked_add(end - old.start)
                        .ok_or(Errno::Overflow)?,
                    futexs: old.futexs.clone(),
                });
            }
        }

        updated.sort_by_key(|mapping| mapping.start);
        Ok(Self { mappings: updated })
    }

    #[cfg(test)]
    pub fn remove(&mut self, start: u64, len: u64) -> Result<(), Errno> {
        *self = self.removing(start, len)?;
        Ok(())
    }

    fn shared_futex_registry(&self, addr: u64) -> Option<(Arc<WasiSharedFutexRegistry>, u64)> {
        let idx = self
            .mappings
            .partition_point(|mapping| mapping.start <= addr);
        let mapping = self.mappings.get(idx.checked_sub(1)?)?;
        let end = mapping.end().ok()?;
        if addr >= end {
            return None;
        }

        let key = mapping.file_offset.checked_add(addr - mapping.start)?;
        Some((mapping.futexs.clone(), key))
    }
}

/// Identifies the fixed-address path. Runtime-selected mappings use a separate
/// API that atomically reserves fresh WebAssembly pages and therefore never
/// need permission to replace existing private memory.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub(crate) enum WasiSharedMemoryMapOrigin {
    GuestFixed,
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub(crate) enum WasiSharedMemoryRuntimePlacement {
    Fresh { minimum_start: u64 },
    Inherited { start: u64 },
}

/// Serializes the address-space handoff from an old process image to a fresh
/// EXEC_BACKEND image. The two independent completion conditions are recorded
/// explicitly: the linker must install the reserved address window, and the
/// task manager must commit successor admission. Exact reattachment alone can
/// therefore never discard rollback authority.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub(crate) enum WasiSharedMemoryExecPhase {
    Normal,
    Transition {
        reservations_installed: bool,
        successor_committed: bool,
    },
}

impl Default for WasiSharedMemoryExecPhase {
    fn default() -> Self {
        Self::Normal
    }
}

/// Rollback guard for the point at which an old process image gives its active
/// shared mappings to a fresh exec image as address-only reservations. Spawn
/// failures restore the old process-visible registry exactly; a successfully
/// accepted successor commits the transition.
#[derive(Debug)]
pub(crate) struct WasiSharedMemoryExecTransition {
    state: Arc<WasiState>,
    original_mappings: Option<Vec<WasiSharedMemoryMapping>>,
}

impl WasiSharedMemoryExecTransition {
    pub(crate) fn commit(mut self) {
        if self.original_mappings.is_some() {
            self.state.commit_shared_memory_exec_transition();
        }
        self.original_mappings.take();
    }
}

impl Drop for WasiSharedMemoryExecTransition {
    fn drop(&mut self) {
        let Some(original_mappings) = self.original_mappings.take() else {
            return;
        };

        // Use the same lock order as every multi-registry mapping operation.
        let mut phase = self
            .state
            .shared_memory_exec_phase
            .lock()
            .unwrap_or_else(|err| err.into_inner());
        if !matches!(*phase, WasiSharedMemoryExecPhase::Transition { .. }) {
            tracing::error!(
                ?phase,
                "shared-memory exec rollback refused after phase advanced"
            );
            return;
        }
        let mut reservations = self
            .state
            .shared_memory_exec_reservations
            .lock()
            .unwrap_or_else(|err| err.into_inner());
        let mut active = self
            .state
            .shared_memory_mappings
            .lock()
            .unwrap_or_else(|err| err.into_inner());
        // Linker pre-growth marks reservations installed before synchronous
        // Instance::new can fail. A start function may also have consumed
        // exact reservations before trapping. Rollback is still safe when the
        // reservation+active partition is exactly the original set: all host
        // remaps occurred in the discarded fresh memory, while the old image's
        // mapping never moved.
        let mut current = reservations.snapshot();
        current.extend(active.snapshot());
        current.sort_by_key(|mapping| (mapping.start, mapping.len, mapping.file_offset));
        let mut original = original_mappings.clone();
        original.sort_by_key(|mapping| (mapping.start, mapping.len, mapping.file_offset));
        let exact_partition = current.len() == original.len()
            && current
                .iter()
                .zip(&original)
                .all(|(current, original)| original.same_exec_reservation(current));
        if !exact_partition {
            tracing::error!(
                reservations = reservations.mappings.len(),
                active = active.mappings.len(),
                original = original_mappings.len(),
                "shared-memory exec rollback refused for a non-exact successor partition"
            );
            return;
        }
        reservations.mappings.clear();
        active.mappings = original_mappings;
        *phase = WasiSharedMemoryExecPhase::Normal;
    }
}

/// Top level data type containing all* the state with which WASI can
/// interact.
///
/// * The contents of files are not stored and may be modified by
///   other, concurrently running programs.  Data such as the contents
///   of directories are lazily loaded.
#[derive(Debug)]
#[cfg_attr(feature = "enable-serde", derive(Serialize, Deserialize))]
pub(crate) struct WasiState {
    pub secret: [u8; 32],

    pub fs: WasiFs,
    pub inodes: WasiInodes,
    pub futexs: Mutex<WasiFutexState>,
    pub clock_offset: Mutex<HashMap<Snapshot0Clockid, i64>>,
    pub args: Mutex<Vec<String>>,
    pub envs: Mutex<Vec<Vec<u8>>>,
    pub signals: Mutex<HashMap<Signal, Disposition>>,
    #[cfg_attr(feature = "enable-serde", serde(skip))]
    pub(crate) shared_futex_registries: Arc<Mutex<WasiSharedFutexRegistries>>,
    #[cfg_attr(feature = "enable-serde", serde(skip))]
    pub(crate) shared_memory_mappings: Mutex<WasiSharedMemoryMappings>,
    #[cfg_attr(feature = "enable-serde", serde(skip))]
    pub(crate) shared_memory_exec_phase: Mutex<WasiSharedMemoryExecPhase>,
    #[cfg_attr(feature = "enable-serde", serde(skip))]
    pub(crate) shared_memory_exec_reservations: Mutex<WasiSharedMemoryMappings>,
    // TODO: should not be here, since this requires active work to resolve.
    // State should only hold active runtime state that can be reproducibly re-created.
    pub preopen: Vec<String>,
}

impl WasiState {
    // fn new(fs: WasiFs, inodes: Arc<RwLock<WasiInodes>>) -> Self {
    //     WasiState {
    //         fs,
    //         secret: rand::thread_rng().gen::<[u8; 32]>(),
    //         inodes,
    //         args: Vec::new(),
    //         preopen: Vec::new(),
    //         threading: Default::default(),
    //         futexs: Default::default(),
    //         clock_offset: Default::default(),
    //         envs: Vec::new(),
    //     }
    // }
}

// Implementations of direct to FS calls so that we can easily change their implementation
impl WasiState {
    pub(crate) fn fs_read_dir<P: AsRef<Path>>(
        &self,
        path: P,
    ) -> Result<virtual_fs::ReadDir, Errno> {
        self.fs
            .root_fs
            .read_dir(path.as_ref())
            .map_err(fs_error_into_wasi_err)
    }

    pub(crate) fn fs_create_dir<P: AsRef<Path>>(&self, path: P) -> Result<(), Errno> {
        self.fs
            .root_fs
            .create_dir(path.as_ref())
            .map_err(fs_error_into_wasi_err)
    }

    pub(crate) fn fs_remove_dir<P: AsRef<Path>>(&self, path: P) -> Result<(), Errno> {
        self.fs
            .root_fs
            .remove_dir(path.as_ref())
            .map_err(fs_error_into_wasi_err)
    }

    pub(crate) async fn fs_rename<P: AsRef<Path>, Q: AsRef<Path>>(
        &self,
        from: P,
        to: Q,
    ) -> Result<(), Errno> {
        self.fs
            .root_fs
            .rename(from.as_ref(), to.as_ref())
            .await
            .map_err(fs_error_into_wasi_err)
    }

    pub(crate) fn fs_remove_file<P: AsRef<Path>>(&self, path: P) -> Result<(), Errno> {
        self.fs
            .root_fs
            .remove_file(path.as_ref())
            .map_err(fs_error_into_wasi_err)
    }

    pub(crate) fn fs_new_open_options(&self) -> OpenOptions<'_> {
        self.fs.root_fs.new_open_options()
    }

    #[cfg(test)]
    pub(crate) fn shared_memory_mappings(&self) -> Vec<WasiSharedMemoryMapping> {
        self.shared_memory_mappings.lock().unwrap().snapshot()
    }

    /// Converts the current image's active shared mappings into reservations
    /// for a fresh exec image. Reservations deliberately do not participate in
    /// futex address resolution until the child proves and installs the exact
    /// backing object again.
    pub(crate) fn prepare_shared_memory_for_exec(
        self: &Arc<Self>,
    ) -> Result<WasiSharedMemoryExecTransition, Errno> {
        // Global order: phase, reservations, active mappings.
        let mut phase = self
            .shared_memory_exec_phase
            .lock()
            .unwrap_or_else(|err| err.into_inner());
        if *phase != WasiSharedMemoryExecPhase::Normal {
            return Err(Errno::Busy);
        }
        let mut reservations = self
            .shared_memory_exec_reservations
            .lock()
            .unwrap_or_else(|err| err.into_inner());
        if !reservations.mappings.is_empty() {
            return Err(Errno::Busy);
        }
        let mut active = self
            .shared_memory_mappings
            .lock()
            .unwrap_or_else(|err| err.into_inner());
        let original_mappings = active.snapshot();
        if original_mappings.is_empty() {
            return Ok(WasiSharedMemoryExecTransition {
                state: self.clone(),
                original_mappings: None,
            });
        }
        *phase = WasiSharedMemoryExecPhase::Transition {
            reservations_installed: false,
            successor_committed: false,
        };
        reservations.mappings = std::mem::take(&mut active.mappings);
        drop(active);
        drop(reservations);
        drop(phase);

        Ok(WasiSharedMemoryExecTransition {
            state: self.clone(),
            original_mappings: Some(original_mappings),
        })
    }

    #[cfg(test)]
    pub(crate) fn shared_memory_exec_reservation_end(&self) -> Result<Option<u64>, Errno> {
        self.shared_memory_exec_reservations
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .max_end()
    }

    pub(crate) fn shared_memory_exec_reservations(&self) -> Vec<WasiSharedMemoryMapping> {
        self.shared_memory_exec_reservations
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .snapshot()
    }

    pub(crate) fn has_shared_memory_exec_reservations(&self) -> bool {
        !self
            .shared_memory_exec_reservations
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .mappings
            .is_empty()
    }

    /// Advances a rollback-capable exec handoff only after the linker has
    /// grown the fresh memory above every reserved range. Once installed, the
    /// guest may consume reservations only through exact fixed reattachments.
    pub(crate) fn mark_shared_memory_exec_reservations_installed(&self) -> Result<(), Errno> {
        let mut phase = self
            .shared_memory_exec_phase
            .lock()
            .unwrap_or_else(|err| err.into_inner());
        let reservations = self
            .shared_memory_exec_reservations
            .lock()
            .unwrap_or_else(|err| err.into_inner());
        if reservations.mappings.is_empty() {
            return Err(Errno::Inval);
        }
        match *phase {
            WasiSharedMemoryExecPhase::Transition {
                reservations_installed: false,
                successor_committed,
            } => {
                *phase = WasiSharedMemoryExecPhase::Transition {
                    reservations_installed: true,
                    successor_committed,
                };
            }
            _ => return Err(Errno::Busy),
        }
        Ok(())
    }

    fn commit_shared_memory_exec_transition(&self) {
        let mut phase = self
            .shared_memory_exec_phase
            .lock()
            .unwrap_or_else(|err| err.into_inner());
        let reservations = self
            .shared_memory_exec_reservations
            .lock()
            .unwrap_or_else(|err| err.into_inner());
        match *phase {
            WasiSharedMemoryExecPhase::Transition {
                reservations_installed,
                ..
            } if reservations_installed && reservations.mappings.is_empty() => {
                *phase = WasiSharedMemoryExecPhase::Normal;
            }
            WasiSharedMemoryExecPhase::Transition {
                reservations_installed,
                ..
            } => {
                *phase = WasiSharedMemoryExecPhase::Transition {
                    reservations_installed,
                    successor_committed: true,
                };
            }
            WasiSharedMemoryExecPhase::Normal => {
                // A transition with inherited mappings cannot reach Normal
                // before this commit. Keep the task live, but surface an
                // internal invariant violation loudly in debug telemetry.
                tracing::error!("shared-memory exec commit observed no active transition");
            }
        }
    }

    /// Runs the host remap and publishes its active mapping as one atomic state
    /// transition. A reattach must match range, file offset, and the stable
    /// shared-backing registry identity inherited across exec. Other fixed
    /// remaps require full coverage by an already active mapping.
    pub(crate) fn install_shared_memory_mapping(
        &self,
        mapping: WasiSharedMemoryMapping,
        origin: WasiSharedMemoryMapOrigin,
        remap: impl FnOnce() -> Result<(), Errno>,
    ) -> Result<(), Errno> {
        let mut phase = self
            .shared_memory_exec_phase
            .lock()
            .unwrap_or_else(|err| err.into_inner());
        let mut reservations = self
            .shared_memory_exec_reservations
            .lock()
            .unwrap_or_else(|err| err.into_inner());
        let mut active = self
            .shared_memory_mappings
            .lock()
            .unwrap_or_else(|err| err.into_inner());

        let reservation_index = match (*phase, origin) {
            (
                WasiSharedMemoryExecPhase::Transition {
                    reservations_installed: false,
                    ..
                },
                _,
            ) => return Err(Errno::Busy),
            (
                WasiSharedMemoryExecPhase::Transition {
                    reservations_installed: true,
                    ..
                },
                WasiSharedMemoryMapOrigin::GuestFixed,
            ) => Some(
                reservations
                    .exact_exec_reservation_index(&mapping)
                    .ok_or(Errno::Inval)?,
            ),
            (WasiSharedMemoryExecPhase::Normal, WasiSharedMemoryMapOrigin::GuestFixed) => {
                if reservations.mappings.is_empty() && active.covers(mapping.start, mapping.len)? {
                    // POSIX also permits MAP_FIXED to replace a known mapping
                    // in the same image. Requiring full active coverage keeps
                    // that behavior without allowing a raw fixed request to
                    // overwrite an untracked heap allocation.
                    None
                } else {
                    return Err(Errno::Inval);
                }
            }
        };

        // Compute every fallible metadata transformation before touching the
        // host mapping. Publication after remap is an infallible assignment.
        let updated_active = active.replacing(mapping)?;
        remap()?;

        if let Some(index) = reservation_index {
            reservations.mappings.remove(index);
        }
        *active = updated_active;
        if reservations.mappings.is_empty()
            && matches!(
                *phase,
                WasiSharedMemoryExecPhase::Transition {
                    reservations_installed: true,
                    successor_committed: true,
                }
            )
        {
            *phase = WasiSharedMemoryExecPhase::Normal;
        }
        Ok(())
    }

    /// Atomically installs an original non-fixed `mmap`. During exec, a
    /// request for an inherited backing consumes its matching reservation and
    /// reuses that address; otherwise `reserve_and_remap` must use WebAssembly
    /// memory.grow and return its old end, which is unique even when another
    /// guest thread grows the heap concurrently. Holding the mapping locks
    /// across either operation serializes it with fixed remaps and keeps the
    /// registry publication atomic.
    pub(crate) fn install_runtime_selected_shared_memory_mapping(
        &self,
        len: u64,
        file: Arc<std::fs::File>,
        file_offset: u64,
        futexs: Arc<WasiSharedFutexRegistry>,
        reserve_and_remap: impl FnOnce(WasiSharedMemoryRuntimePlacement) -> Result<u64, Errno>,
    ) -> Result<u64, Errno> {
        if len == 0 {
            return Err(Errno::Inval);
        }

        let mut phase = self
            .shared_memory_exec_phase
            .lock()
            .unwrap_or_else(|err| err.into_inner());
        let mut reservations = self
            .shared_memory_exec_reservations
            .lock()
            .unwrap_or_else(|err| err.into_inner());
        let mut active = self
            .shared_memory_mappings
            .lock()
            .unwrap_or_else(|err| err.into_inner());

        if let WasiSharedMemoryExecPhase::Transition {
            reservations_installed: true,
            successor_committed,
        } = *phase
        {
            let reservation_index = reservations
                .exec_backing_reservation_index(len, file_offset, &futexs)
                .ok_or(Errno::Busy)?;
            let start = reservations.mappings[reservation_index].start;
            let mapping = WasiSharedMemoryMapping {
                start,
                len,
                file,
                file_offset,
                futexs,
            };
            let updated_active = active.replacing(mapping)?;
            let selected =
                reserve_and_remap(WasiSharedMemoryRuntimePlacement::Inherited { start })?;
            if selected != start {
                return Err(Errno::Inval);
            }
            reservations.mappings.remove(reservation_index);
            *active = updated_active;
            if reservations.mappings.is_empty() && successor_committed {
                *phase = WasiSharedMemoryExecPhase::Normal;
            }
            return Ok(start);
        }
        if *phase != WasiSharedMemoryExecPhase::Normal {
            return Err(Errno::Busy);
        }

        let minimum_start = reservations
            .max_end()?
            .into_iter()
            .chain(active.max_end()?)
            .max()
            .unwrap_or(0);
        let start = reserve_and_remap(WasiSharedMemoryRuntimePlacement::Fresh { minimum_start })?;
        let _end = start.checked_add(len).ok_or(Errno::Overflow)?;
        if start < minimum_start
            || reservations.overlaps(start, len)?
            || active.overlaps(start, len)?
        {
            return Err(Errno::Inval);
        }

        active.replace(WasiSharedMemoryMapping {
            start,
            len,
            file,
            file_offset,
            futexs,
        })?;
        Ok(start)
    }

    pub(crate) fn futex_registry_for_shared_file(
        &self,
        file: Arc<std::fs::File>,
    ) -> Result<Arc<WasiSharedFutexRegistry>, Errno> {
        WasiSharedFutexRegistries::registry_for_file(&self.shared_futex_registries, file)
    }

    /// Serializes a host-file shrink against creation and lifetime of shared mappings for the
    /// same backing inode. The returned guard must be kept alive until the shrinking operation
    /// has completed. Growth is harmless and returns no guard.
    #[cfg(feature = "host-fs")]
    pub(crate) fn guard_shared_mapping_file_shrink(
        &self,
        file: &std::fs::File,
        new_len: u64,
    ) -> Result<Option<std::sync::MutexGuard<'_, WasiSharedFutexRegistries>>, Errno> {
        let current_len = file.metadata().map_err(|_| Errno::Io)?.len();
        if new_len >= current_len {
            return Ok(None);
        }

        let identity = WasiSharedFileIdentity::for_file(file)?;
        let registries = self
            .shared_futex_registries
            .lock()
            .unwrap_or_else(|err| err.into_inner());
        if registries
            .entries
            .get(&identity)
            .and_then(|entry| entry.registry.upgrade())
            .is_some()
        {
            return Err(Errno::Busy);
        }
        Ok(Some(registries))
    }

    fn shared_futex_registry(
        &self,
        addr: u64,
    ) -> Result<Option<(Arc<WasiSharedFutexRegistry>, u64)>, Errno> {
        let phase = self
            .shared_memory_exec_phase
            .lock()
            .unwrap_or_else(|err| err.into_inner());
        let reservations = self
            .shared_memory_exec_reservations
            .lock()
            .unwrap_or_else(|err| err.into_inner());
        let active = self
            .shared_memory_mappings
            .lock()
            .unwrap_or_else(|err| err.into_inner());

        if let Some(resolved) = active.shared_futex_registry(addr) {
            return Ok(Some(resolved));
        }
        if matches!(*phase, WasiSharedMemoryExecPhase::Transition { .. })
            && reservations.shared_futex_registry(addr).is_some()
        {
            return Err(Errno::Busy);
        }
        Ok(None)
    }

    #[cfg(test)]
    pub(crate) fn replace_shared_memory_mapping(
        &self,
        mapping: WasiSharedMemoryMapping,
    ) -> Result<(), Errno> {
        self.shared_memory_mappings.lock().unwrap().replace(mapping)
    }

    /// Runs an operation only while the requested range is fully backed by
    /// active shared mappings. Exec reservations are deliberately excluded:
    /// they describe addresses that a fresh image must not touch until it has
    /// reattached the exact backing object. `Noent` has the ABI-significant
    /// meaning that the raw requested range has zero runtime ownership, so
    /// wasix-libc may dispatch to its legacy malloc-backed implementation.
    pub(crate) fn with_active_shared_memory_mapping(
        &self,
        start: u64,
        requested_len: u64,
        operation_len: u64,
        operation: impl FnOnce() -> Result<(), Errno>,
    ) -> Result<(), Errno> {
        let phase = self
            .shared_memory_exec_phase
            .lock()
            .unwrap_or_else(|err| err.into_inner());
        if *phase != WasiSharedMemoryExecPhase::Normal {
            return Err(Errno::Busy);
        }
        let reservations = self
            .shared_memory_exec_reservations
            .lock()
            .unwrap_or_else(|err| err.into_inner());
        let active = self
            .shared_memory_mappings
            .lock()
            .unwrap_or_else(|err| err.into_inner());
        if !active.overlaps(start, requested_len)? {
            return Err(Errno::Noent);
        }
        if reservations.overlaps(start, requested_len)? || !active.covers(start, operation_len)? {
            return Err(Errno::Inval);
        }
        operation()
    }

    /// Restores private memory and removes an active shared range as one state
    /// transition. The host operation runs only after ownership validation and
    /// while both mapping registries are locked, so a rejected or racing
    /// `munmap` cannot mutate an exec reservation or unrelated guest memory.
    /// `Noent` is returned only for zero runtime overlap; partial ownership is
    /// `Inval` and must never fall through to guest legacy metadata.
    pub(crate) fn remove_shared_memory_mapping(
        &self,
        start: u64,
        requested_len: u64,
        operation_len: u64,
        restore_private: impl FnOnce() -> Result<(), Errno>,
    ) -> Result<(), Errno> {
        let phase = self
            .shared_memory_exec_phase
            .lock()
            .unwrap_or_else(|err| err.into_inner());
        if *phase != WasiSharedMemoryExecPhase::Normal {
            return Err(Errno::Busy);
        }
        let reservations = self
            .shared_memory_exec_reservations
            .lock()
            .unwrap_or_else(|err| err.into_inner());
        let mut active = self
            .shared_memory_mappings
            .lock()
            .unwrap_or_else(|err| err.into_inner());
        if !active.overlaps(start, requested_len)? {
            return Err(Errno::Noent);
        }
        if reservations.overlaps(start, requested_len)? || !active.covers(start, operation_len)? {
            return Err(Errno::Inval);
        }
        let updated_active = active.removing(start, operation_len)?;
        restore_private()?;
        *active = updated_active;
        Ok(())
    }

    /// Turn the WasiState into bytes
    #[cfg(feature = "enable-serde")]
    pub fn freeze(&self) -> Option<Vec<u8>> {
        bincode::serialize(self).ok()
    }

    /// Get a WasiState from bytes
    #[cfg(feature = "enable-serde")]
    pub fn unfreeze(bytes: &[u8]) -> Option<Self> {
        bincode::deserialize(bytes).ok()
    }

    /// Get the `VirtualFile` object at stdout
    pub fn stdout(&self) -> Result<Option<Box<dyn VirtualFile + Send + Sync + 'static>>, FsError> {
        self.std_dev_get(__WASI_STDOUT_FILENO)
    }

    /// Get the `VirtualFile` object at stderr
    pub fn stderr(&self) -> Result<Option<Box<dyn VirtualFile + Send + Sync + 'static>>, FsError> {
        self.std_dev_get(__WASI_STDERR_FILENO)
    }

    /// Get the `VirtualFile` object at stdin
    pub fn stdin(&self) -> Result<Option<Box<dyn VirtualFile + Send + Sync + 'static>>, FsError> {
        self.std_dev_get(__WASI_STDIN_FILENO)
    }

    /// Internal helper function to get a standard device handle.
    /// Expects one of `__WASI_STDIN_FILENO`, `__WASI_STDOUT_FILENO`, `__WASI_STDERR_FILENO`.
    fn std_dev_get(
        &self,
        fd: WasiFd,
    ) -> Result<Option<Box<dyn VirtualFile + Send + Sync + 'static>>, FsError> {
        let ret = WasiStateFileGuard::new(self, fd)?.map(|a| {
            let ret = Box::new(a);
            let ret: Box<dyn VirtualFile + Send + Sync + 'static> = ret;
            ret
        });
        Ok(ret)
    }

    /// Creates an owned process-local fork and applies caller-specific state
    /// before the new identity becomes observable.
    pub(crate) fn fork_with(&self, prepare: impl FnOnce(&mut Self)) -> Result<Arc<Self>, Errno> {
        let mut state = self.fork()?;
        prepare(&mut state);
        Ok(Arc::new(state))
    }

    /// Raw fork construction is private to the state module. Runtime callers
    /// must use the owned fork boundary; unit tests in this module may inspect
    /// the unwrapped value directly.
    fn fork(&self) -> Result<Self, Errno> {
        // Mapping state is one logical object. Capture it under the global
        // phase -> reservations -> active lock order, and reject fork while an
        // exec image handoff is in flight.
        let phase = self
            .shared_memory_exec_phase
            .lock()
            .unwrap_or_else(|err| err.into_inner());
        if *phase != WasiSharedMemoryExecPhase::Normal {
            return Err(Errno::Busy);
        }
        let reservations = self
            .shared_memory_exec_reservations
            .lock()
            .unwrap_or_else(|err| err.into_inner());
        if !reservations.mappings.is_empty() {
            return Err(Errno::Inval);
        }
        let active = self
            .shared_memory_mappings
            .lock()
            .unwrap_or_else(|err| err.into_inner());
        let active = active.clone();
        let reservations = reservations.clone();
        drop(phase);

        Ok(WasiState {
            fs: self.fs.fork(),
            secret: self.secret,
            inodes: self.inodes.clone(),
            futexs: Default::default(),
            clock_offset: Mutex::new(self.clock_offset.lock().unwrap().clone()),
            args: Mutex::new(self.args.lock().unwrap().clone()),
            envs: Mutex::new(self.envs.lock().unwrap().clone()),
            signals: Mutex::new(self.signals.lock().unwrap().clone()),
            shared_futex_registries: self.shared_futex_registries.clone(),
            shared_memory_mappings: Mutex::new(active),
            shared_memory_exec_phase: Default::default(),
            shared_memory_exec_reservations: Mutex::new(reservations),
            preopen: self.preopen.clone(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        sync::{Barrier, mpsc},
        thread,
        time::Instant,
    };

    fn temporary_file() -> Arc<std::fs::File> {
        Arc::new(tempfile::tempfile().unwrap())
    }

    fn mapping(start: u64, len: u64, file_offset: u64) -> WasiSharedMemoryMapping {
        let file = temporary_file();
        let futexs = WasiSharedFutexRegistry::detached(file.clone());

        WasiSharedMemoryMapping {
            start,
            len,
            file,
            file_offset,
            futexs,
        }
    }

    #[test]
    #[cfg(feature = "host-fs")]
    fn live_shared_mapping_registry_blocks_backing_file_shrink() {
        #[cfg(not(target_arch = "wasm32"))]
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        #[cfg(not(target_arch = "wasm32"))]
        let _runtime_guard = runtime.enter();
        let state = test_state("shared-memory-file-shrink-test");
        let file = temporary_file();
        file.set_len(0x20_000).unwrap();
        let registry = state.futex_registry_for_shared_file(file.clone()).unwrap();

        assert!(matches!(
            state.guard_shared_mapping_file_shrink(&file, 0x10_000),
            Err(Errno::Busy)
        ));

        drop(registry);
        let guard = state
            .guard_shared_mapping_file_shrink(&file, 0x10_000)
            .unwrap();
        assert!(guard.is_some());
        file.set_len(0x10_000).unwrap();
        drop(guard);
        assert_eq!(file.metadata().unwrap().len(), 0x10_000);
    }

    fn test_state(program: &str) -> Arc<WasiState> {
        Arc::new(
            WasiEnv::builder(program)
                .engine(wasmer::Engine::default())
                .build_init()
                .unwrap()
                .state,
        )
    }

    #[test]
    fn exec_transition_hides_active_mappings_and_rolls_back_exactly() {
        #[cfg(not(target_arch = "wasm32"))]
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        #[cfg(not(target_arch = "wasm32"))]
        let _runtime_guard = runtime.enter();
        let state = test_state("shared-memory-exec-rollback-test");
        let file = temporary_file();
        let futexs = state.futex_registry_for_shared_file(file.clone()).unwrap();
        let original = WasiSharedMemoryMapping {
            start: 0x20_000,
            len: 0x30_000,
            file,
            file_offset: 0x10_000,
            futexs: futexs.clone(),
        };
        state
            .replace_shared_memory_mapping(original.clone())
            .unwrap();
        assert!(matches!(
            WasiFutexRegistry::resolve(&state, original.start),
            Ok((WasiFutexRegistry::Shared(_), _))
        ));

        let transition = state.prepare_shared_memory_for_exec().unwrap();
        assert!(state.shared_memory_mappings().is_empty());
        assert_eq!(
            state.shared_memory_exec_reservation_end().unwrap(),
            Some(original.start + original.len)
        );
        assert!(matches!(
            WasiFutexRegistry::resolve(&state, original.start),
            Err(Errno::Busy)
        ));

        drop(transition);
        let restored = state.shared_memory_mappings();
        assert_eq!(restored.len(), 1);
        assert_eq!(restored[0].start, original.start);
        assert_eq!(restored[0].len, original.len);
        assert_eq!(restored[0].file_offset, original.file_offset);
        assert!(Arc::ptr_eq(&restored[0].futexs, &futexs));
        assert_eq!(state.shared_memory_exec_reservation_end().unwrap(), None);
    }

    #[test]
    fn exec_transition_rolls_back_an_exact_partially_installed_successor() {
        #[cfg(not(target_arch = "wasm32"))]
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        #[cfg(not(target_arch = "wasm32"))]
        let _runtime_guard = runtime.enter();
        let state = test_state("shared-memory-exec-installed-rollback-test");
        let first = mapping(0x20_000, 0x10_000, 0);
        let second = mapping(0x40_000, 0x20_000, 0x10_000);
        state.replace_shared_memory_mapping(first.clone()).unwrap();
        state.replace_shared_memory_mapping(second.clone()).unwrap();

        let transition = state.prepare_shared_memory_for_exec().unwrap();
        state
            .mark_shared_memory_exec_reservations_installed()
            .unwrap();
        state
            .install_shared_memory_mapping(
                first.clone(),
                WasiSharedMemoryMapOrigin::GuestFixed,
                || Ok(()),
            )
            .unwrap();
        assert_eq!(state.shared_memory_mappings().len(), 1);
        assert_eq!(state.shared_memory_exec_reservations().len(), 1);

        // Model synchronous Instance::new failure after linker pre-growth and
        // a start function's first exact reattachment.
        drop(transition);
        let restored = state.shared_memory_mappings();
        assert_eq!(restored.len(), 2);
        assert_eq!(
            (restored[0].start, restored[0].len),
            (first.start, first.len)
        );
        assert_eq!(
            (restored[1].start, restored[1].len),
            (second.start, second.len)
        );
        assert!(state.shared_memory_exec_reservations().is_empty());
        assert_eq!(
            *state.shared_memory_exec_phase.lock().unwrap(),
            WasiSharedMemoryExecPhase::Normal
        );
    }

    #[test]
    fn exec_transition_resolves_only_reattached_futex_mappings() {
        #[cfg(not(target_arch = "wasm32"))]
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        #[cfg(not(target_arch = "wasm32"))]
        let _runtime_guard = runtime.enter();
        let state = test_state("shared-memory-exec-partial-futex-test");
        let active = mapping(0x20_000, 0x10_000, 0x1000);
        let reserved = mapping(0x40_000, 0x10_000, 0x2000);
        state.replace_shared_memory_mapping(active.clone()).unwrap();
        state
            .replace_shared_memory_mapping(reserved.clone())
            .unwrap();

        let transition = state.prepare_shared_memory_for_exec().unwrap();
        state
            .mark_shared_memory_exec_reservations_installed()
            .unwrap();
        state
            .install_shared_memory_mapping(
                active.clone(),
                WasiSharedMemoryMapOrigin::GuestFixed,
                || Ok(()),
            )
            .unwrap();
        transition.commit();

        let (registry, key) = WasiFutexRegistry::resolve(&state, active.start + 4).unwrap();
        let WasiFutexRegistry::Shared(registry) = registry else {
            panic!("reattached mapping resolved as a private futex");
        };
        assert!(Arc::ptr_eq(&registry, &active.futexs));
        assert_eq!(key, active.file_offset + 4);
        assert!(matches!(
            WasiFutexRegistry::resolve(&state, reserved.start + 4),
            Err(Errno::Busy)
        ));

        state
            .install_shared_memory_mapping(reserved, WasiSharedMemoryMapOrigin::GuestFixed, || {
                Ok(())
            })
            .unwrap();
        assert_eq!(
            *state.shared_memory_exec_phase.lock().unwrap(),
            WasiSharedMemoryExecPhase::Normal
        );
    }

    #[test]
    fn exact_reattach_does_not_relinquish_rollback_before_admission() {
        #[cfg(not(target_arch = "wasm32"))]
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        #[cfg(not(target_arch = "wasm32"))]
        let _runtime_guard = runtime.enter();
        let state = test_state("shared-memory-exec-reattached-rollback-test");
        let original = mapping(0x20_000, 0x10_000, 0);
        state
            .replace_shared_memory_mapping(original.clone())
            .unwrap();

        let transition = state.prepare_shared_memory_for_exec().unwrap();
        state
            .mark_shared_memory_exec_reservations_installed()
            .unwrap();
        state
            .install_shared_memory_mapping(
                original.clone(),
                WasiSharedMemoryMapOrigin::GuestFixed,
                || Ok(()),
            )
            .unwrap();

        assert!(state.shared_memory_exec_reservations().is_empty());
        assert!(matches!(
            *state.shared_memory_exec_phase.lock().unwrap(),
            WasiSharedMemoryExecPhase::Transition {
                reservations_installed: true,
                successor_committed: false,
            }
        ));
        assert!(matches!(state.fork(), Err(Errno::Busy)));
        let new_file = temporary_file();
        let new_futexs = state
            .futex_registry_for_shared_file(new_file.clone())
            .unwrap();
        assert_eq!(
            state.install_runtime_selected_shared_memory_mapping(
                0x10_000,
                new_file,
                0,
                new_futexs,
                |_| Ok(0x40_000),
            ),
            Err(Errno::Busy)
        );

        // Model a start function that reattached every range and then trapped
        // before task admission. The old image is still restored exactly.
        drop(transition);
        assert_eq!(state.shared_memory_mappings().len(), 1);
        assert!(state.shared_memory_exec_reservations().is_empty());
        assert_eq!(
            *state.shared_memory_exec_phase.lock().unwrap(),
            WasiSharedMemoryExecPhase::Normal
        );
    }

    #[test]
    fn admission_and_exact_reattach_jointly_finish_exec_in_either_order() {
        #[cfg(not(target_arch = "wasm32"))]
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        #[cfg(not(target_arch = "wasm32"))]
        let _runtime_guard = runtime.enter();
        let state = test_state("shared-memory-exec-two-condition-commit-test");
        let original = mapping(0x20_000, 0x10_000, 0);
        state
            .replace_shared_memory_mapping(original.clone())
            .unwrap();

        let transition = state.prepare_shared_memory_for_exec().unwrap();
        state
            .mark_shared_memory_exec_reservations_installed()
            .unwrap();
        state
            .install_shared_memory_mapping(original, WasiSharedMemoryMapOrigin::GuestFixed, || {
                Ok(())
            })
            .unwrap();
        transition.commit();

        assert_eq!(
            *state.shared_memory_exec_phase.lock().unwrap(),
            WasiSharedMemoryExecPhase::Normal
        );
        assert!(state.fork().is_ok());
    }

    #[test]
    fn exec_reattach_consumes_only_exact_range_offset_and_backing_identity() {
        #[cfg(not(target_arch = "wasm32"))]
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        #[cfg(not(target_arch = "wasm32"))]
        let _runtime_guard = runtime.enter();
        let state = test_state("shared-memory-exec-identity-test");
        let file = temporary_file();
        file.set_len(0x80_000).unwrap();
        let futexs = state.futex_registry_for_shared_file(file.clone()).unwrap();
        let original = WasiSharedMemoryMapping {
            start: 0x40_000,
            len: 0x20_000,
            file: file.clone(),
            file_offset: 0x10_000,
            futexs: futexs.clone(),
        };
        state
            .replace_shared_memory_mapping(original.clone())
            .unwrap();
        let transition = state.prepare_shared_memory_for_exec().unwrap();

        let mut remap_called = false;
        assert_eq!(
            state.install_shared_memory_mapping(
                original.clone(),
                WasiSharedMemoryMapOrigin::GuestFixed,
                || {
                    remap_called = true;
                    Ok(())
                },
            ),
            Err(Errno::Busy)
        );
        assert!(!remap_called);
        transition.commit();
        state
            .mark_shared_memory_exec_reservations_installed()
            .unwrap();

        let wrong_file = temporary_file();
        wrong_file.set_len(0x80_000).unwrap();
        let wrong_futexs = state
            .futex_registry_for_shared_file(wrong_file.clone())
            .unwrap();
        assert_eq!(
            state.install_shared_memory_mapping(
                WasiSharedMemoryMapping {
                    file: wrong_file,
                    futexs: wrong_futexs,
                    ..original.clone()
                },
                WasiSharedMemoryMapOrigin::GuestFixed,
                || {
                    remap_called = true;
                    Ok(())
                },
            ),
            Err(Errno::Inval)
        );
        assert!(!remap_called);

        assert_eq!(
            state.install_shared_memory_mapping(
                WasiSharedMemoryMapping {
                    file_offset: original.file_offset + 4096,
                    ..original.clone()
                },
                WasiSharedMemoryMapOrigin::GuestFixed,
                || {
                    remap_called = true;
                    Ok(())
                },
            ),
            Err(Errno::Inval)
        );
        assert!(!remap_called);

        let reopened = Arc::new(file.try_clone().unwrap());
        let reopened_futexs = state
            .futex_registry_for_shared_file(reopened.clone())
            .unwrap();
        state
            .install_shared_memory_mapping(
                WasiSharedMemoryMapping {
                    file: reopened,
                    futexs: reopened_futexs,
                    ..original.clone()
                },
                WasiSharedMemoryMapOrigin::GuestFixed,
                || {
                    remap_called = true;
                    Ok(())
                },
            )
            .unwrap();
        assert!(remap_called);
        assert_eq!(state.shared_memory_exec_reservation_end().unwrap(), None);
        assert_eq!(state.shared_memory_mappings().len(), 1);
    }

    #[test]
    fn runtime_selected_mapping_starts_after_reservations_and_active_ranges() {
        #[cfg(not(target_arch = "wasm32"))]
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        #[cfg(not(target_arch = "wasm32"))]
        let _runtime_guard = runtime.enter();
        let state = test_state("shared-memory-runtime-selection-test");
        let original = mapping(0x40_000, 0x20_000, 0);
        state
            .replace_shared_memory_mapping(original.clone())
            .unwrap();
        let transition = state.prepare_shared_memory_for_exec().unwrap();
        transition.commit();

        let rejected = mapping(0, 0x10_000, 0);
        let mut remap_called = false;
        assert_eq!(
            state.install_runtime_selected_shared_memory_mapping(
                rejected.len,
                rejected.file,
                rejected.file_offset,
                rejected.futexs,
                |_| {
                    remap_called = true;
                    Ok(0x80_000)
                },
            ),
            Err(Errno::Busy)
        );
        assert!(!remap_called);

        state
            .mark_shared_memory_exec_reservations_installed()
            .unwrap();
        let installed_rejected = mapping(0, 0x10_000, 0);
        assert_eq!(
            state.install_runtime_selected_shared_memory_mapping(
                installed_rejected.len,
                installed_rejected.file,
                installed_rejected.file_offset,
                installed_rejected.futexs,
                |_| {
                    remap_called = true;
                    Ok(0x80_000)
                },
            ),
            Err(Errno::Busy)
        );
        assert!(!remap_called);

        state
            .install_shared_memory_mapping(
                original.clone(),
                WasiSharedMemoryMapOrigin::GuestFixed,
                || Ok(()),
            )
            .unwrap();

        let bad_selection = mapping(0, 0x10_000, 0);
        assert_eq!(
            state.install_runtime_selected_shared_memory_mapping(
                bad_selection.len,
                bad_selection.file,
                bad_selection.file_offset,
                bad_selection.futexs,
                |placement| {
                    assert_eq!(
                        placement,
                        WasiSharedMemoryRuntimePlacement::Fresh {
                            minimum_start: original.start + original.len,
                        }
                    );
                    Err(Errno::Inval)
                },
            ),
            Err(Errno::Inval)
        );

        let selected_mapping = mapping(0, 0x10_000, 0);
        let selected = state
            .install_runtime_selected_shared_memory_mapping(
                selected_mapping.len,
                selected_mapping.file,
                selected_mapping.file_offset,
                selected_mapping.futexs,
                |placement| {
                    assert_eq!(
                        placement,
                        WasiSharedMemoryRuntimePlacement::Fresh {
                            minimum_start: original.start + original.len,
                        }
                    );
                    remap_called = true;
                    Ok(0x80_000)
                },
            )
            .unwrap();
        assert!(remap_called);
        assert_eq!(selected, 0x80_000);
        assert_eq!(state.shared_memory_mappings()[1].start, selected);
    }

    #[test]
    fn runtime_selected_exec_reattach_consumes_matching_inherited_backing() {
        #[cfg(not(target_arch = "wasm32"))]
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        #[cfg(not(target_arch = "wasm32"))]
        let _runtime_guard = runtime.enter();
        let state = test_state("shared-memory-runtime-exec-reattach-test");
        let main = mapping(0x20_000, 0x10_000, 0);
        let dsm = mapping(0x40_000, 0x20_000, 0);
        state.replace_shared_memory_mapping(main.clone()).unwrap();
        state.replace_shared_memory_mapping(dsm.clone()).unwrap();

        let transition = state.prepare_shared_memory_for_exec().unwrap();
        state
            .mark_shared_memory_exec_reservations_installed()
            .unwrap();
        state
            .install_shared_memory_mapping(main, WasiSharedMemoryMapOrigin::GuestFixed, || Ok(()))
            .unwrap();
        transition.commit();

        let mut observed_placement = None;
        let selected = state
            .install_runtime_selected_shared_memory_mapping(
                dsm.len,
                dsm.file.clone(),
                dsm.file_offset,
                dsm.futexs.clone(),
                |placement| {
                    observed_placement = Some(placement);
                    match placement {
                        WasiSharedMemoryRuntimePlacement::Inherited { start } => Ok(start),
                        WasiSharedMemoryRuntimePlacement::Fresh { .. } => Err(Errno::Inval),
                    }
                },
            )
            .unwrap();

        assert_eq!(selected, dsm.start);
        assert_eq!(
            observed_placement,
            Some(WasiSharedMemoryRuntimePlacement::Inherited { start: dsm.start })
        );
        assert!(state.shared_memory_exec_reservations().is_empty());
        assert_eq!(state.shared_memory_mappings().len(), 2);
        assert_eq!(
            *state.shared_memory_exec_phase.lock().unwrap(),
            WasiSharedMemoryExecPhase::Normal
        );
    }

    #[test]
    fn runtime_selected_exec_reattach_rolls_back_before_admission() {
        #[cfg(not(target_arch = "wasm32"))]
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        #[cfg(not(target_arch = "wasm32"))]
        let _runtime_guard = runtime.enter();
        let state = test_state("shared-memory-runtime-exec-rollback-test");
        let original = mapping(0x40_000, 0x20_000, 0x10_000);
        state
            .replace_shared_memory_mapping(original.clone())
            .unwrap();

        let transition = state.prepare_shared_memory_for_exec().unwrap();
        state
            .mark_shared_memory_exec_reservations_installed()
            .unwrap();
        state
            .install_runtime_selected_shared_memory_mapping(
                original.len,
                original.file.clone(),
                original.file_offset,
                original.futexs.clone(),
                |placement| match placement {
                    WasiSharedMemoryRuntimePlacement::Inherited { start } => Ok(start),
                    WasiSharedMemoryRuntimePlacement::Fresh { .. } => Err(Errno::Inval),
                },
            )
            .unwrap();

        drop(transition);
        let restored = state.shared_memory_mappings();
        assert_eq!(restored.len(), 1);
        assert!(restored[0].same_exec_reservation(&original));
        assert!(state.shared_memory_exec_reservations().is_empty());
        assert_eq!(
            *state.shared_memory_exec_phase.lock().unwrap(),
            WasiSharedMemoryExecPhase::Normal
        );
    }

    #[test]
    fn exec_phase_rejects_fork_until_exact_reattach_finishes() {
        #[cfg(not(target_arch = "wasm32"))]
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        #[cfg(not(target_arch = "wasm32"))]
        let _runtime_guard = runtime.enter();
        let state = test_state("shared-memory-exec-fork-exclusion-test");
        let original = mapping(0x40_000, 0x20_000, 0);
        state
            .replace_shared_memory_mapping(original.clone())
            .unwrap();

        let transition = state.prepare_shared_memory_for_exec().unwrap();
        assert!(matches!(state.fork(), Err(Errno::Busy)));
        transition.commit();
        state
            .mark_shared_memory_exec_reservations_installed()
            .unwrap();
        assert!(matches!(state.fork(), Err(Errno::Busy)));

        state
            .install_shared_memory_mapping(original, WasiSharedMemoryMapOrigin::GuestFixed, || {
                Ok(())
            })
            .unwrap();
        assert!(state.fork().is_ok());
    }

    #[test]
    fn guest_fixed_mapping_requires_full_known_coverage_without_exec_reservation() {
        #[cfg(not(target_arch = "wasm32"))]
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        #[cfg(not(target_arch = "wasm32"))]
        let _runtime_guard = runtime.enter();
        let state = test_state("shared-memory-fixed-coverage-test");
        state
            .replace_shared_memory_mapping(mapping(0x20_000, 0x20_000, 0))
            .unwrap();

        let mut remap_called = false;
        state
            .install_shared_memory_mapping(
                mapping(0x28_000, 0x8_000, 0),
                WasiSharedMemoryMapOrigin::GuestFixed,
                || {
                    remap_called = true;
                    Ok(())
                },
            )
            .unwrap();
        assert!(remap_called);

        remap_called = false;
        assert_eq!(
            state.install_shared_memory_mapping(
                mapping(0x38_000, 0x10_000, 0),
                WasiSharedMemoryMapOrigin::GuestFixed,
                || {
                    remap_called = true;
                    Ok(())
                },
            ),
            Err(Errno::Inval)
        );
        assert!(!remap_called);
    }

    #[test]
    fn shared_mapping_operations_validate_ownership_before_host_mutation() {
        #[cfg(not(target_arch = "wasm32"))]
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        #[cfg(not(target_arch = "wasm32"))]
        let _runtime_guard = runtime.enter();
        let state = test_state("shared-memory-operation-ownership-test");
        state
            .replace_shared_memory_mapping(mapping(0x20_000, 0x20_000, 0))
            .unwrap();

        let mut operation_called = false;
        assert_eq!(
            state.remove_shared_memory_mapping(0x50_000, 0x10_000, 0x10_000, || {
                operation_called = true;
                Ok(())
            }),
            Err(Errno::Noent)
        );
        assert!(!operation_called);

        assert_eq!(
            state.remove_shared_memory_mapping(0x18_000, 0x10_000, 0x10_000, || {
                operation_called = true;
                Ok(())
            }),
            Err(Errno::Inval)
        );
        assert!(!operation_called);

        assert_eq!(
            state.remove_shared_memory_mapping(0x28_000, 0x8_000, 0x8_000, || Err(Errno::Io)),
            Err(Errno::Io)
        );
        assert_eq!(state.shared_memory_mappings().len(), 1);

        state
            .with_active_shared_memory_mapping(0x28_000, 0x8_000, 0x8_000, || {
                operation_called = true;
                Ok(())
            })
            .unwrap();
        assert!(operation_called);

        operation_called = false;
        let transition = state.prepare_shared_memory_for_exec().unwrap();
        assert_eq!(
            state.with_active_shared_memory_mapping(0x28_000, 0x8_000, 0x8_000, || {
                operation_called = true;
                Ok(())
            }),
            Err(Errno::Busy)
        );
        assert!(!operation_called);
        drop(transition);

        state
            .remove_shared_memory_mapping(0x28_000, 0x8_000, 0x8_000, || {
                operation_called = true;
                Ok(())
            })
            .unwrap();
        assert!(operation_called);
        let remaining = state.shared_memory_mappings();
        assert_eq!(remaining.len(), 2);
        assert_eq!((remaining[0].start, remaining[0].len), (0x20_000, 0x8_000));
        assert_eq!((remaining[1].start, remaining[1].len), (0x30_000, 0x10_000));
    }

    #[test]
    fn replacing_shared_memory_mapping_splits_overlapping_ranges() {
        let mut mappings = WasiSharedMemoryMappings::default();
        mappings.replace(mapping(0, 16, 128)).unwrap();
        mappings.replace(mapping(4, 4, 512)).unwrap();

        let snapshot = mappings.snapshot();
        let ranges = snapshot
            .iter()
            .map(|mapping| (mapping.start, mapping.len, mapping.file_offset))
            .collect::<Vec<_>>();

        assert_eq!(ranges, vec![(0, 4, 128), (4, 4, 512), (8, 8, 136)]);
    }

    #[test]
    fn removing_shared_memory_mapping_splits_overlapping_ranges() {
        let mut mappings = WasiSharedMemoryMappings::default();
        mappings.replace(mapping(0, 16, 128)).unwrap();
        mappings.remove(4, 4).unwrap();

        let snapshot = mappings.snapshot();
        let ranges = snapshot
            .iter()
            .map(|mapping| (mapping.start, mapping.len, mapping.file_offset))
            .collect::<Vec<_>>();

        assert_eq!(ranges, vec![(0, 4, 128), (8, 8, 136)]);
    }

    #[test]
    fn shared_memory_mapping_splits_reuse_futex_registry() {
        let mut mappings = WasiSharedMemoryMappings::default();
        let original = mapping(0, 16, 128);
        let registry = original.futexs.clone();
        mappings.replace(original).unwrap();
        mappings.replace(mapping(4, 4, 512)).unwrap();

        let snapshot = mappings.snapshot();
        assert!(Arc::ptr_eq(&snapshot[0].futexs, &registry));
        assert!(!Arc::ptr_eq(&snapshot[1].futexs, &registry));
        assert!(Arc::ptr_eq(&snapshot[2].futexs, &registry));

        let left = mappings.shared_futex_registry(2).unwrap();
        let right = mappings.shared_futex_registry(12).unwrap();
        assert!(Arc::ptr_eq(&left.0, &right.0));
        assert_eq!(left.1, 130);
        assert_eq!(right.1, 140);
    }

    #[test]
    fn shared_futex_registry_uses_containing_mapping_only() {
        let mut mappings = WasiSharedMemoryMappings::default();
        mappings.replace(mapping(16, 8, 128)).unwrap();
        mappings.replace(mapping(32, 8, 256)).unwrap();

        assert!(mappings.shared_futex_registry(15).is_none());
        assert!(mappings.shared_futex_registry(24).is_none());
        assert!(mappings.shared_futex_registry(31).is_none());
        assert!(mappings.shared_futex_registry(40).is_none());

        assert_eq!(mappings.shared_futex_registry(16).unwrap().1, 128);
        assert_eq!(mappings.shared_futex_registry(23).unwrap().1, 135);
        assert_eq!(mappings.shared_futex_registry(32).unwrap().1, 256);
        assert_eq!(mappings.shared_futex_registry(39).unwrap().1, 263);
    }

    #[test]
    fn shared_file_identity_survives_file_clone() {
        let mapping = mapping(0, 4096, 0);
        let cloned = mapping.file.try_clone().unwrap();

        assert_eq!(
            WasiSharedFileIdentity::for_file(&mapping.file).unwrap(),
            WasiSharedFileIdentity::for_file(&cloned).unwrap()
        );
    }

    #[test]
    fn shared_futex_registry_reuses_same_live_file() {
        let registries = Arc::new(Mutex::new(WasiSharedFutexRegistries::default()));
        let mapping = mapping(0, 4096, 0);
        let cloned = mapping.file.try_clone().unwrap();

        let first = WasiSharedFutexRegistries::registry_for_file(&registries, mapping.file.clone())
            .unwrap();
        let second =
            WasiSharedFutexRegistries::registry_for_file(&registries, Arc::new(cloned)).unwrap();

        assert!(Arc::ptr_eq(&first, &second));
        assert_eq!(registries.lock().unwrap().counts(), (1, 0));
    }

    #[test]
    fn shared_futex_registry_pins_file_identity_until_last_live_reference() {
        let registries = Arc::new(Mutex::new(WasiSharedFutexRegistries::default()));
        let mapping = mapping(0, 4096, 0);
        let expected_identity = WasiSharedFileIdentity::for_file(&mapping.file).unwrap();

        let registry =
            WasiSharedFutexRegistries::registry_for_file(&registries, mapping.file.clone())
                .unwrap();
        let wait_reference = registry.clone();
        assert!(Arc::ptr_eq(&registry._file_anchor, &mapping.file));
        assert_eq!(
            WasiSharedFileIdentity::for_file(&registry._file_anchor).unwrap(),
            expected_identity
        );

        drop(registry);
        assert_eq!(registries.lock().unwrap().counts(), (1, 0));
        assert_eq!(
            WasiSharedFileIdentity::for_file(&wait_reference._file_anchor).unwrap(),
            expected_identity
        );
    }

    #[test]
    fn shared_futex_registry_replaces_entry_after_last_live_drop() {
        let registries = Arc::new(Mutex::new(WasiSharedFutexRegistries::default()));
        let mapping = mapping(0, 4096, 0);

        let first = WasiSharedFutexRegistries::registry_for_file(&registries, mapping.file.clone())
            .unwrap();
        let first_weak = Arc::downgrade(&first);
        drop(first);
        assert_eq!(registries.lock().unwrap().counts(), (0, 0));

        let replacement =
            WasiSharedFutexRegistries::registry_for_file(&registries, mapping.file.clone())
                .unwrap();
        assert!(!Weak::ptr_eq(&first_weak, &Arc::downgrade(&replacement)));
        assert_eq!(registries.lock().unwrap().counts(), (1, 0));
    }

    #[test]
    fn shared_futex_registry_last_drop_racing_lookup_keeps_exact_replacement() {
        let registries = Arc::new(Mutex::new(WasiSharedFutexRegistries::default()));
        let file = temporary_file();
        let identity = WasiSharedFileIdentity::for_file(&file).unwrap();
        let old = WasiSharedFutexRegistries::registry_for_file(&registries, file.clone()).unwrap();
        let old_weak = Arc::downgrade(&old);
        let old_generation = old.generation.clone();

        // Hold the owner table while the final strong reference starts its
        // destructor. This makes the old Drop and the replacement lookup
        // contend on the exact production mutex after the Weak can no longer
        // be upgraded.
        let owner_guard = registries.lock().unwrap();
        let drop_barrier = Arc::new(Barrier::new(2));
        let drop_thread = {
            let drop_barrier = drop_barrier.clone();
            thread::spawn(move || {
                drop_barrier.wait();
                drop(old);
            })
        };
        drop_barrier.wait();

        let deadline = Instant::now() + Duration::from_secs(5);
        while old_weak.strong_count() != 0 && Instant::now() < deadline {
            thread::yield_now();
        }
        assert_eq!(
            old_weak.strong_count(),
            0,
            "final registry Drop did not reach the owner-table boundary"
        );

        let (lookup_started_tx, lookup_started_rx) = mpsc::channel();
        let lookup_thread = {
            let registries = registries.clone();
            let file = file.clone();
            thread::spawn(move || {
                lookup_started_tx.send(()).unwrap();
                WasiSharedFutexRegistries::registry_for_file(&registries, file).unwrap()
            })
        };
        lookup_started_rx
            .recv_timeout(Duration::from_secs(5))
            .unwrap();

        // Either waiter may acquire the table first. Both legal orderings must
        // leave the replacement installed after the old destructor completes.
        drop(owner_guard);
        let replacement = lookup_thread.join().unwrap();
        drop_thread.join().unwrap();

        assert!(old_weak.upgrade().is_none());
        assert!(!Weak::ptr_eq(&old_weak, &Arc::downgrade(&replacement)));
        assert!(!Arc::ptr_eq(&old_generation, &replacement.generation));
        {
            let registries = registries.lock().unwrap();
            let current = registries.entries.get(&identity).unwrap();
            assert!(Arc::ptr_eq(&current.generation, &replacement.generation));
            assert!(Arc::ptr_eq(
                &current.registry.upgrade().unwrap(),
                &replacement
            ));
            assert_eq!(registries.counts(), (1, 0));
            assert_eq!(registries.entries.len(), 1);
        }

        drop(replacement);
        let registries = registries.lock().unwrap();
        assert_eq!(registries.counts(), (0, 0));
        assert!(registries.entries.is_empty());
    }

    #[test]
    fn forked_states_share_mapping_registry_and_return_to_zero_plateau() {
        #[cfg(not(target_arch = "wasm32"))]
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        #[cfg(not(target_arch = "wasm32"))]
        let _runtime_guard = runtime.enter();

        let parent = WasiEnv::builder("shared-futex-fork-ownership-test")
            .engine(wasmer::Engine::default())
            .build_init()
            .unwrap()
            .state;
        let file = temporary_file();
        let registry = parent.futex_registry_for_shared_file(file.clone()).unwrap();
        let start = 0x10_000;
        let file_offset = 0x20_000;
        parent
            .replace_shared_memory_mapping(WasiSharedMemoryMapping {
                start,
                len: 4096,
                file,
                file_offset,
                futexs: registry.clone(),
            })
            .unwrap();

        let first_fork = Arc::new(parent.fork().unwrap());
        let second_fork = Arc::new(parent.fork().unwrap());
        let owner = parent.shared_futex_registries.clone();
        assert!(Arc::ptr_eq(&owner, &first_fork.shared_futex_registries));
        assert!(Arc::ptr_eq(&owner, &second_fork.shared_futex_registries));

        let address = start + 512;
        let (first_registry, first_key) = WasiFutexRegistry::resolve(&first_fork, address).unwrap();
        let (second_registry, second_key) =
            WasiFutexRegistry::resolve(&second_fork, address).unwrap();
        let WasiFutexRegistry::Shared(first_registry) = first_registry else {
            panic!("first fork resolved a shared mapping as a private futex")
        };
        let WasiFutexRegistry::Shared(second_registry) = second_registry else {
            panic!("second fork resolved a shared mapping as a private futex")
        };
        assert!(Arc::ptr_eq(&first_registry, &registry));
        assert!(Arc::ptr_eq(&second_registry, &registry));
        assert_eq!(first_key, file_offset + 512);
        assert_eq!(second_key, first_key);
        {
            let registries = owner.lock().unwrap();
            assert_eq!(registries.counts(), (1, 0));
            assert_eq!(registries.entries.len(), 1);
        }

        drop(first_registry);
        drop(second_registry);
        drop(registry);
        drop(first_fork);
        drop(second_fork);
        drop(parent);

        let registries = owner.lock().unwrap();
        assert_eq!(registries.counts(), (0, 0));
        assert!(registries.entries.is_empty());
    }

    #[cfg(target_os = "linux")]
    fn linux_fd_count_for(identity: WasiSharedFileIdentity) -> usize {
        use std::os::unix::fs::MetadataExt;

        std::fs::read_dir("/proc/self/fd")
            .unwrap()
            .filter_map(Result::ok)
            .filter_map(|entry| entry.path().metadata().ok())
            .filter(|metadata| metadata.dev() == identity.device && metadata.ino() == identity.file)
            .count()
    }

    #[test]
    fn repeated_shared_futex_registry_churn_returns_to_slot_and_fd_plateau() {
        let registries = Arc::new(Mutex::new(WasiSharedFutexRegistries::default()));
        let file = temporary_file();

        #[cfg(target_os = "linux")]
        let (identity, baseline_fds) = {
            let identity = WasiSharedFileIdentity::for_file(&file).unwrap();
            let baseline_fds = linux_fd_count_for(identity);
            assert_eq!(baseline_fds, 1);
            (identity, baseline_fds)
        };

        for _ in 0..512 {
            let registry =
                WasiSharedFutexRegistries::registry_for_file(&registries, file.clone()).unwrap();
            {
                let registries = registries.lock().unwrap();
                assert_eq!(registries.counts(), (1, 0));
                assert_eq!(registries.entries.len(), 1);
            }
            drop(registry);
            {
                let registries = registries.lock().unwrap();
                assert_eq!(registries.counts(), (0, 0));
                assert!(registries.entries.is_empty());
            }
        }

        #[cfg(target_os = "linux")]
        assert_eq!(linux_fd_count_for(identity), baseline_fds);
    }

    #[test]
    fn shared_futex_registry_old_generation_cannot_remove_replacement() {
        let identity = WasiSharedFileIdentity { device: 1, file: 2 };
        let old_generation = Arc::new(());
        let current_generation = Arc::new(());
        let mut registries = WasiSharedFutexRegistries::default();
        registries.entries.insert(
            identity,
            WasiSharedFutexRegistryEntry {
                generation: current_generation.clone(),
                registry: Weak::new(),
            },
        );

        registries.remove_if_current(identity, &old_generation);
        assert!(registries.entries.contains_key(&identity));

        registries.remove_if_current(identity, &current_generation);
        assert!(!registries.entries.contains_key(&identity));
    }

    #[test]
    fn shared_futex_registry_prunes_stale_slots_in_bounded_order() {
        let registries = Arc::new(Mutex::new(WasiSharedFutexRegistries::default()));
        let stale_slots = SHARED_FUTEX_REGISTRY_PRUNE_BUDGET * 3;
        {
            let mut registries = registries.lock().unwrap();
            for file in 0..stale_slots as u64 {
                registries.entries.insert(
                    WasiSharedFileIdentity {
                        device: u64::MAX,
                        file,
                    },
                    WasiSharedFutexRegistryEntry {
                        generation: Arc::new(()),
                        registry: Weak::new(),
                    },
                );
            }
        }

        let mapping = mapping(0, 4096, 0);
        let live = WasiSharedFutexRegistries::registry_for_file(&registries, mapping.file.clone())
            .unwrap();
        {
            let registries = registries.lock().unwrap();
            assert_eq!(
                registries.prune_cursor,
                Some(WasiSharedFileIdentity {
                    device: u64::MAX,
                    file: SHARED_FUTEX_REGISTRY_PRUNE_BUDGET as u64 - 1,
                })
            );
            assert_eq!(
                registries.counts(),
                (1, stale_slots - SHARED_FUTEX_REGISTRY_PRUNE_BUDGET)
            );
        }

        let reused =
            WasiSharedFutexRegistries::registry_for_file(&registries, mapping.file.clone())
                .unwrap();
        assert!(Arc::ptr_eq(&live, &reused));
        assert_eq!(
            registries.lock().unwrap().counts(),
            (1, stale_slots - SHARED_FUTEX_REGISTRY_PRUNE_BUDGET * 2)
        );

        let reused =
            WasiSharedFutexRegistries::registry_for_file(&registries, mapping.file.clone())
                .unwrap();
        assert!(Arc::ptr_eq(&live, &reused));
        assert_eq!(registries.lock().unwrap().counts(), (1, 0));
    }
}
