// This file contains code from external sources.
// Attributions: https://github.com/wasmerio/wasmer/blob/main/docs/ATTRIBUTIONS.md

//! Memory management for executable code.
use super::unwind::UnwindRegistry;
use crate::{
    GlobalFrameInfoRegistration,
    types::{
        function::FunctionBodyLike,
        section::CustomSectionLike,
        unwind::{CompiledFunctionUnwindInfoLike, CompiledFunctionUnwindInfoReference},
    },
};
use std::path::Path;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use wasmer_vm::{Mmap, VMFunctionBody};

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
use std::{
    ffi::CStr,
    fs::{File, OpenOptions},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{fs::MetadataExt, fs::OpenOptionsExt},
    },
    sync::Arc,
};

/// The optimal alignment for functions.
///
/// On x86-64, this is 16 since it's what the optimizations assume.
/// When we add support for other architectures, we should also figure out their
/// optimal alignment values.
const ARCH_FUNCTION_ALIGNMENT: usize = 16;

/// The optimal alignment for data.
///
const DATA_SECTION_ALIGNMENT: usize = 64;

/// Stable identity of the strict Linux x86-64 file-backed code-memory policy.
pub const STRICT_LINUX_X86_64_CODE_MEMORY_POLICY_ID: &str =
    "wasmer.code-memory.relocated-regular-file.linux-x86_64.v1";

/// Process-unique identity of one engine-owned executable-code allocation.
///
/// This identity exists so a sealed activation can retain rollback ownership
/// after executable publication without relying on vector position. It is not
/// serialized and has no cross-process meaning.
#[doc(hidden)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "artifact-size", derive(loupe::MemoryUsage))]
pub(crate) struct CodeMemoryId(usize);

static NEXT_CODE_MEMORY_ID: AtomicUsize = AtomicUsize::new(0);

fn next_code_memory_id() -> CodeMemoryId {
    let id = NEXT_CODE_MEMORY_ID
        .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |id| id.checked_add(1))
        .expect("process exhausted unique code-memory allocation identities");
    CodeMemoryId(id)
}

/// Per-engine ownership policy for relocated executable memory.
///
/// Generic Wasmer engines use anonymous memory. The strict file-backed mode is
/// deliberately opt-in and is available only on Linux x86-64. Its constructor
/// opens and pins the selected directory; allocation never searches for a
/// different directory or silently falls back to anonymous memory.
#[derive(Clone, Debug)]
pub struct CodeMemoryPolicy {
    kind: CodeMemoryPolicyKind,
}

#[derive(Clone, Debug)]
enum CodeMemoryPolicyKind {
    Anonymous,
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    StrictLinuxX86_64FileBacked(StrictLinuxX86_64FileBackedPolicy),
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[derive(Clone, Debug)]
struct StrictLinuxX86_64FileBackedPolicy {
    directory: Arc<File>,
    canonical_directory: Arc<PathBuf>,
    directory_device: u64,
    directory_inode: u64,
}

impl Default for CodeMemoryPolicy {
    fn default() -> Self {
        Self::anonymous()
    }
}

impl CodeMemoryPolicy {
    /// Select ordinary anonymous executable memory.
    pub fn anonymous() -> Self {
        Self {
            kind: CodeMemoryPolicyKind::Anonymous,
        }
    }

    /// Select strict regular-file-backed relocated code memory on Linux x86-64.
    ///
    /// `directory` is opened once and retained by descriptor. Every later code
    /// allocation uses `openat(O_TMPFILE)` against that descriptor, so path
    /// replacement after engine configuration cannot redirect allocations.
    pub fn strict_linux_x86_64_file_backed(directory: impl AsRef<Path>) -> Result<Self, String> {
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        {
            let requested_metadata =
                std::fs::symlink_metadata(directory.as_ref()).map_err(|error| {
                    format!(
                        "inspect strict code-memory directory {}: {error}",
                        directory.as_ref().display()
                    )
                })?;
            if requested_metadata.file_type().is_symlink() || !requested_metadata.is_dir() {
                return Err(format!(
                    "strict code-memory path must be a non-symlink directory: {}",
                    directory.as_ref().display()
                ));
            }
            let directory_file = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_CLOEXEC | libc::O_DIRECTORY | libc::O_NOFOLLOW)
                .open(directory.as_ref())
                .map_err(|error| {
                    format!(
                        "open strict code-memory directory {}: {error}",
                        directory.as_ref().display()
                    )
                })?;
            let metadata = directory_file.metadata().map_err(|error| {
                format!(
                    "inspect strict code-memory directory {}: {error}",
                    directory.as_ref().display()
                )
            })?;
            if requested_metadata.dev() != metadata.dev()
                || requested_metadata.ino() != metadata.ino()
            {
                return Err(format!(
                    "strict code-memory directory changed identity while being pinned: {}",
                    directory.as_ref().display()
                ));
            }
            if !metadata.is_dir() {
                return Err(format!(
                    "strict code-memory path is not a directory: {}",
                    directory.as_ref().display()
                ));
            }
            if metadata.uid() != unsafe { libc::geteuid() } {
                return Err(format!(
                    "strict code-memory directory is not owned by the effective user: {}",
                    directory.as_ref().display()
                ));
            }
            if metadata.mode() & 0o7777 != 0o700 {
                return Err(format!(
                    "strict code-memory directory must have exact mode 0700: {}",
                    directory.as_ref().display()
                ));
            }
            let canonical_directory =
                std::fs::canonicalize(directory.as_ref()).map_err(|error| {
                    format!(
                        "canonicalize pinned strict code-memory directory {}: {error}",
                        directory.as_ref().display()
                    )
                })?;
            let canonical_metadata = std::fs::metadata(&canonical_directory).map_err(|error| {
                format!(
                    "inspect canonical strict code-memory directory {}: {error}",
                    canonical_directory.display()
                )
            })?;
            if canonical_metadata.dev() != metadata.dev()
                || canonical_metadata.ino() != metadata.ino()
            {
                return Err(format!(
                    "strict code-memory directory changed identity while canonicalizing: {}",
                    directory.as_ref().display()
                ));
            }
            reject_memory_backed_filesystem(directory_file.as_raw_fd()).map_err(|error| {
                format!(
                    "reject strict code-memory directory {}: {error}",
                    canonical_directory.display()
                )
            })?;
            Ok(Self {
                kind: CodeMemoryPolicyKind::StrictLinuxX86_64FileBacked(
                    StrictLinuxX86_64FileBackedPolicy {
                        directory: Arc::new(directory_file),
                        canonical_directory: Arc::new(canonical_directory),
                        directory_device: metadata.dev(),
                        directory_inode: metadata.ino(),
                    },
                ),
            })
        }

        #[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
        {
            let _ = directory;
            Err("strict file-backed code memory is supported only on Linux x86-64".to_string())
        }
    }

    /// Return the stable policy identity.
    pub fn id(&self) -> &'static str {
        match self.kind {
            CodeMemoryPolicyKind::Anonymous => "wasmer.code-memory.anonymous.v1",
            #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
            CodeMemoryPolicyKind::StrictLinuxX86_64FileBacked(_) => {
                STRICT_LINUX_X86_64_CODE_MEMORY_POLICY_ID
            }
        }
    }

    /// Return the pinned directory selected by a strict file-backed policy.
    pub fn pinned_directory(&self) -> Option<&Path> {
        match &self.kind {
            CodeMemoryPolicyKind::Anonymous => None,
            #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
            CodeMemoryPolicyKind::StrictLinuxX86_64FileBacked(policy) => {
                Some(policy.canonical_directory.as_path())
            }
        }
    }

    /// Return the device containing the pinned strict-policy directory.
    pub fn pinned_directory_device(&self) -> Option<u64> {
        match &self.kind {
            CodeMemoryPolicyKind::Anonymous => None,
            #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
            CodeMemoryPolicyKind::StrictLinuxX86_64FileBacked(policy) => {
                Some(policy.directory_device)
            }
        }
    }

    /// Return the inode of the pinned strict-policy directory.
    pub fn pinned_directory_inode(&self) -> Option<u64> {
        match &self.kind {
            CodeMemoryPolicyKind::Anonymous => None,
            #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
            CodeMemoryPolicyKind::StrictLinuxX86_64FileBacked(policy) => {
                Some(policy.directory_inode)
            }
        }
    }
}

enum CodeMemoryBacking {
    Anonymous(Mmap),
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    StrictLinuxX86_64FileBacked(StrictLinuxX86_64CodeMapping),
}

impl CodeMemoryBacking {
    fn empty() -> Self {
        Self::Anonymous(Mmap::new())
    }

    fn allocate(policy: &CodeMemoryPolicy, len: usize) -> Result<Self, String> {
        match &policy.kind {
            CodeMemoryPolicyKind::Anonymous => Mmap::with_at_least(len).map(Self::Anonymous),
            #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
            CodeMemoryPolicyKind::StrictLinuxX86_64FileBacked(policy) => {
                StrictLinuxX86_64CodeMapping::allocate(policy, len)
                    .map(Self::StrictLinuxX86_64FileBacked)
            }
        }
    }

    fn as_mut_slice(&mut self) -> &mut [u8] {
        match self {
            Self::Anonymous(mapping) => mapping.as_mut_slice(),
            #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
            Self::StrictLinuxX86_64FileBacked(mapping) => mapping.as_mut_slice(),
        }
    }

    fn len(&self) -> usize {
        match self {
            Self::Anonymous(mapping) => mapping.len(),
            #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
            Self::StrictLinuxX86_64FileBacked(mapping) => mapping.len,
        }
    }

    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn publish(&mut self, executable_prefix_len: usize) -> Result<(), String> {
        match self {
            Self::Anonymous(mapping) => {
                if executable_prefix_len == 0 {
                    return Ok(());
                }
                unsafe {
                    region::protect(
                        mapping.as_mut_ptr(),
                        executable_prefix_len,
                        region::Protection::READ_EXECUTE,
                    )
                }
                .map_err(|error| format!("make anonymous code memory executable: {error}"))
            }
            #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
            Self::StrictLinuxX86_64FileBacked(mapping) => mapping.publish(executable_prefix_len),
        }
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
struct StrictLinuxX86_64CodeMapping {
    ptr: usize,
    len: usize,
    writable_file: Option<File>,
    read_only_file: Option<File>,
    device: u64,
    inode: u64,
    published: bool,
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
impl StrictLinuxX86_64CodeMapping {
    fn allocate(policy: &StrictLinuxX86_64FileBackedPolicy, len: usize) -> Result<Self, String> {
        if len == 0 {
            return Ok(Self {
                ptr: Vec::<u8>::new().as_ptr() as usize,
                len: 0,
                writable_file: None,
                read_only_file: None,
                device: 0,
                inode: 0,
                published: false,
            });
        }
        let len = len.next_multiple_of(region::page::size());

        verify_pinned_directory(policy)?;
        let dot = c".";
        let descriptor = unsafe {
            libc::openat(
                policy.directory.as_raw_fd(),
                dot.as_ptr(),
                libc::O_CLOEXEC | libc::O_RDWR | libc::O_TMPFILE | libc::O_EXCL,
                0o600,
            )
        };
        if descriptor < 0 {
            return Err(format!(
                "create O_TMPFILE in pinned code-memory directory {}: {}",
                policy.canonical_directory.display(),
                std::io::Error::last_os_error()
            ));
        }
        let writable_file = unsafe { File::from_raw_fd(descriptor) };
        let metadata = validate_anonymous_regular_file(&writable_file)?;
        if metadata.dev() != policy.directory_device {
            return Err("strict code-memory O_TMPFILE changed filesystem device".to_string());
        }
        if metadata.uid() != unsafe { libc::geteuid() } {
            return Err(
                "strict code-memory O_TMPFILE is not owned by the effective user".to_string(),
            );
        }
        if metadata.mode() & 0o7777 != 0o600 {
            return Err("strict code-memory O_TMPFILE must have exact mode 0600".to_string());
        }
        reject_memory_backed_filesystem(writable_file.as_raw_fd())?;

        let length: libc::off_t = len
            .try_into()
            .map_err(|_| "code-memory allocation does not fit off_t".to_string())?;
        if unsafe { libc::ftruncate(writable_file.as_raw_fd(), length) } != 0 {
            return Err(format!(
                "ftruncate strict code-memory file to {len} bytes: {}",
                std::io::Error::last_os_error()
            ));
        }
        let allocation_result =
            unsafe { libc::posix_fallocate(writable_file.as_raw_fd(), 0, length) };
        if allocation_result != 0 {
            return Err(format!(
                "posix_fallocate strict code-memory file to {len} bytes: {}",
                std::io::Error::from_raw_os_error(allocation_result)
            ));
        }

        // Probe and retain the exact read-only inode descriptor before any
        // relocation writes begin. A missing /proc descriptor bridge is a hard
        // admission error, never a reason to fall back after linking starts.
        let read_only_file = reopen_read_only(&writable_file)?;
        validate_same_anonymous_regular_file(&writable_file, &read_only_file)?;

        let ptr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                writable_file.as_raw_fd(),
                0,
            )
        };
        if ptr == libc::MAP_FAILED {
            return Err(format!(
                "map strict code-memory file shared read-write: {}",
                std::io::Error::last_os_error()
            ));
        }

        Ok(Self {
            ptr: ptr as usize,
            len,
            writable_file: Some(writable_file),
            read_only_file: Some(read_only_file),
            device: metadata.dev(),
            inode: metadata.ino(),
            published: false,
        })
    }

    fn as_mut_slice(&mut self) -> &mut [u8] {
        unsafe { std::slice::from_raw_parts_mut(self.ptr as *mut u8, self.len) }
    }

    fn publish(&mut self, executable_prefix_len: usize) -> Result<(), String> {
        if self.len == 0 {
            self.published = true;
            return Ok(());
        }
        if self.published {
            return Err("strict code-memory mapping was already published".to_string());
        }
        if executable_prefix_len > self.len {
            return Err("executable code-memory prefix exceeds its mapping".to_string());
        }
        let page_size = region::page::size();
        let executable_pages = if executable_prefix_len == 0 {
            0
        } else {
            executable_prefix_len.next_multiple_of(page_size)
        };
        if executable_pages > self.len {
            return Err("rounded executable code-memory prefix exceeds its mapping".to_string());
        }

        let writable_file = self
            .writable_file
            .as_ref()
            .ok_or_else(|| "strict code-memory writable descriptor is missing".to_string())?;
        let read_only_file = self
            .read_only_file
            .as_ref()
            .ok_or_else(|| "strict code-memory read-only descriptor is missing".to_string())?;
        validate_same_anonymous_regular_file(writable_file, read_only_file)?;
        let current_metadata = writable_file
            .metadata()
            .map_err(|error| format!("inspect strict code-memory inode before publish: {error}"))?;
        if current_metadata.dev() != self.device || current_metadata.ino() != self.inode {
            return Err("strict code-memory inode identity changed before publish".to_string());
        }

        if unsafe { libc::fchmod(writable_file.as_raw_fd(), 0o400) } != 0 {
            return Err(format!(
                "make strict code-memory inode read-only: {}",
                std::io::Error::last_os_error()
            ));
        }
        if unsafe { libc::msync(self.ptr as *mut libc::c_void, self.len, libc::MS_SYNC) } != 0 {
            return Err(format!(
                "synchronize relocated strict code memory: {}",
                std::io::Error::last_os_error()
            ));
        }

        // Remove the writable mapping before dropping the only writable file
        // description. From this point onward there is no writable alias.
        if unsafe { libc::mprotect(self.ptr as *mut libc::c_void, self.len, libc::PROT_READ) } != 0
        {
            return Err(format!(
                "remove write permission from relocated strict code memory: {}",
                std::io::Error::last_os_error()
            ));
        }
        drop(self.writable_file.take());

        let remapped = unsafe {
            libc::mmap(
                self.ptr as *mut libc::c_void,
                self.len,
                libc::PROT_READ,
                libc::MAP_PRIVATE | libc::MAP_FIXED,
                read_only_file.as_raw_fd(),
                0,
            )
        };
        if remapped == libc::MAP_FAILED {
            return Err(format!(
                "remap relocated strict code memory private read-only: {}",
                std::io::Error::last_os_error()
            ));
        }
        if remapped as usize != self.ptr {
            return Err("fixed strict code-memory remap changed its base address".to_string());
        }
        if executable_pages != 0
            && unsafe {
                libc::mprotect(
                    self.ptr as *mut libc::c_void,
                    executable_pages,
                    libc::PROT_READ | libc::PROT_EXEC,
                )
            } != 0
        {
            return Err(format!(
                "make relocated strict code-memory prefix executable: {}",
                std::io::Error::last_os_error()
            ));
        }

        // The MAP_PRIVATE view is clean and reconstructible from its unlinked
        // regular inode. Discard residency now; demanded code pages fault back
        // as file cache instead of permanently accounting as anonymous RSS.
        if unsafe { libc::madvise(self.ptr as *mut libc::c_void, self.len, libc::MADV_DONTNEED) }
            != 0
        {
            return Err(format!(
                "discard clean strict code-memory pages: {}",
                std::io::Error::last_os_error()
            ));
        }
        let advice_result = unsafe {
            libc::posix_fadvise(read_only_file.as_raw_fd(), 0, 0, libc::POSIX_FADV_DONTNEED)
        };
        if advice_result != 0 {
            return Err(format!(
                "discard strict code-memory file cache: {}",
                std::io::Error::from_raw_os_error(advice_result)
            ));
        }
        drop(self.read_only_file.take());
        self.published = true;
        Ok(())
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
impl Drop for StrictLinuxX86_64CodeMapping {
    fn drop(&mut self) {
        if self.len != 0 {
            unsafe {
                libc::munmap(self.ptr as *mut libc::c_void, self.len);
            }
        }
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn verify_pinned_directory(policy: &StrictLinuxX86_64FileBackedPolicy) -> Result<(), String> {
    let metadata = policy
        .directory
        .metadata()
        .map_err(|error| format!("inspect pinned code-memory directory: {error}"))?;
    if !metadata.is_dir()
        || metadata.dev() != policy.directory_device
        || metadata.ino() != policy.directory_inode
    {
        return Err("pinned code-memory directory identity changed".to_string());
    }
    if metadata.uid() != unsafe { libc::geteuid() } {
        return Err("pinned code-memory directory is not owned by the effective user".to_string());
    }
    if metadata.mode() & 0o7777 != 0o700 {
        return Err("pinned code-memory directory must retain exact mode 0700".to_string());
    }
    reject_memory_backed_filesystem(policy.directory.as_raw_fd())
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn validate_anonymous_regular_file(file: &File) -> Result<std::fs::Metadata, String> {
    let metadata = file
        .metadata()
        .map_err(|error| format!("inspect anonymous code-memory file: {error}"))?;
    if !metadata.file_type().is_file() {
        return Err("strict code-memory O_TMPFILE inode is not a regular file".to_string());
    }
    if metadata.nlink() != 0 {
        return Err("strict code-memory O_TMPFILE inode unexpectedly has a name".to_string());
    }
    Ok(metadata)
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn validate_same_anonymous_regular_file(writable: &File, read_only: &File) -> Result<(), String> {
    let writable_metadata = validate_anonymous_regular_file(writable)?;
    let read_only_metadata = validate_anonymous_regular_file(read_only)?;
    if writable_metadata.dev() != read_only_metadata.dev()
        || writable_metadata.ino() != read_only_metadata.ino()
    {
        return Err("read-only code-memory descriptor changed inode identity".to_string());
    }
    let writable_flags = unsafe { libc::fcntl(writable.as_raw_fd(), libc::F_GETFL) };
    if writable_flags < 0 {
        return Err(format!(
            "inspect writable code-memory descriptor: {}",
            std::io::Error::last_os_error()
        ));
    }
    if writable_flags & libc::O_ACCMODE != libc::O_RDWR {
        return Err("code-memory relocation descriptor is not read-write".to_string());
    }
    let flags = unsafe { libc::fcntl(read_only.as_raw_fd(), libc::F_GETFL) };
    if flags < 0 {
        return Err(format!(
            "inspect read-only code-memory descriptor: {}",
            std::io::Error::last_os_error()
        ));
    }
    if flags & libc::O_ACCMODE != libc::O_RDONLY {
        return Err("code-memory descriptor bridge did not remove write access".to_string());
    }
    Ok(())
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn reopen_read_only(file: &File) -> Result<File, String> {
    let descriptor_path = format!("/proc/self/fd/{}\0", file.as_raw_fd());
    let descriptor_path = CStr::from_bytes_with_nul(descriptor_path.as_bytes())
        .map_err(|error| format!("construct code-memory descriptor path: {error}"))?;
    let descriptor =
        unsafe { libc::open(descriptor_path.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
    if descriptor < 0 {
        return Err(format!(
            "reopen anonymous code-memory inode read-only: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(unsafe { File::from_raw_fd(descriptor) })
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn reject_memory_backed_filesystem(descriptor: libc::c_int) -> Result<(), String> {
    let mut status = std::mem::MaybeUninit::<libc::statfs>::uninit();
    if unsafe { libc::fstatfs(descriptor, status.as_mut_ptr()) } != 0 {
        return Err(format!(
            "identify code-memory filesystem: {}",
            std::io::Error::last_os_error()
        ));
    }
    let filesystem_type = unsafe { status.assume_init() }.f_type as u64;
    const TMPFS_MAGIC: u64 = 0x0102_1994;
    const RAMFS_MAGIC: u64 = 0x8584_58f6;
    const HUGETLBFS_MAGIC: u64 = 0x9584_58f6;
    if matches!(filesystem_type, TMPFS_MAGIC | RAMFS_MAGIC | HUGETLBFS_MAGIC) {
        return Err(format!(
            "code-memory filesystem is memory-backed (type 0x{filesystem_type:x})"
        ));
    }
    Ok(())
}

/// Memory manager for executable code.
pub struct CodeMemory {
    id: CodeMemoryId,
    // frame info is placed first, to ensure it's dropped before the mmap
    frame_info_registration: Option<GlobalFrameInfoRegistration>,
    unwind_registry: UnwindRegistry,
    backing: CodeMemoryBacking,
    policy: CodeMemoryPolicy,
    start_of_nonexecutable_pages: usize,
}

impl CodeMemory {
    /// Create a new `CodeMemory` instance.
    pub fn new() -> Self {
        Self::with_policy(CodeMemoryPolicy::anonymous())
    }

    pub(crate) fn with_policy(policy: CodeMemoryPolicy) -> Self {
        Self {
            id: next_code_memory_id(),
            unwind_registry: UnwindRegistry::new(),
            backing: CodeMemoryBacking::empty(),
            policy,
            start_of_nonexecutable_pages: 0,
            frame_info_registration: None,
        }
    }

    /// Return this process-local allocation identity.
    pub(crate) fn id(&self) -> CodeMemoryId {
        self.id
    }

    /// Mutably get the UnwindRegistry.
    pub fn unwind_registry_mut(&mut self) -> &mut UnwindRegistry {
        &mut self.unwind_registry
    }

    /// Allocate a single contiguous block of memory at a fixed virtual address for the functions and custom sections, and copy the data in place.
    #[allow(clippy::type_complexity)]
    pub fn allocate<'module, 'memory, FunctionBody, CustomSection>(
        &'memory mut self,
        functions: &'memory [&'module FunctionBody],
        executable_sections: &'memory [&'module CustomSection],
        data_sections: &'memory [&'module CustomSection],
    ) -> Result<
        (
            Vec<&'memory mut [VMFunctionBody]>,
            Vec<&'memory mut [u8]>,
            Vec<&'memory mut [u8]>,
        ),
        String,
    >
    where
        FunctionBody: FunctionBodyLike<'module> + 'module,
        CustomSection: CustomSectionLike<'module> + 'module,
    {
        let mut function_result = vec![];
        let mut data_section_result = vec![];
        let mut executable_section_result = vec![];

        let page_size = region::page::size();

        // 1. Calculate the total size, that is:
        // - function body size, including all trampolines
        // -- windows unwind info
        // -- padding between functions
        // - executable section body
        // -- padding between executable sections
        // - padding until a new page to change page permissions
        // - data section body size
        // -- padding between data sections

        let total_len = round_up(
            functions.iter().fold(0, |acc, func| {
                round_up(
                    acc + Self::function_allocation_size(*func),
                    ARCH_FUNCTION_ALIGNMENT,
                )
            }) + executable_sections.iter().fold(0, |acc, exec| {
                round_up(acc + exec.bytes().len(), ARCH_FUNCTION_ALIGNMENT)
            }),
            page_size,
        ) + data_sections.iter().fold(0, |acc, data| {
            round_up(acc + data.bytes().len(), DATA_SECTION_ALIGNMENT)
        });

        // 2. Allocate the pages. Mark them all read-write.

        self.backing = CodeMemoryBacking::allocate(&self.policy, total_len)?;

        // 3. Determine where the pointers to each function, executable section
        // or data section are. Copy the functions. Collect the addresses of each and return them.

        let mut bytes = 0;
        let mut buf = self.backing.as_mut_slice();
        for func in functions {
            let len = round_up(
                Self::function_allocation_size(*func),
                ARCH_FUNCTION_ALIGNMENT,
            );
            let (func_buf, next_buf) = buf.split_at_mut(len);
            buf = next_buf;
            bytes += len;

            let vmfunc = Self::copy_function(&mut self.unwind_registry, *func, func_buf);
            assert!((vmfunc.as_ptr() as usize).is_multiple_of(ARCH_FUNCTION_ALIGNMENT));
            function_result.push(vmfunc);
        }
        for section in executable_sections {
            let section = section.bytes();
            assert!((buf.as_mut_ptr() as usize).is_multiple_of(ARCH_FUNCTION_ALIGNMENT));
            let len = round_up(section.len(), ARCH_FUNCTION_ALIGNMENT);
            let (s, next_buf) = buf.split_at_mut(len);
            buf = next_buf;
            bytes += len;
            s[..section.len()].copy_from_slice(section);
            executable_section_result.push(s);
        }

        self.start_of_nonexecutable_pages = bytes;

        if !data_sections.is_empty() {
            // Data sections have different page permissions from the executable
            // code that came before it, so they need to be on different pages.
            let padding = round_up(bytes, page_size) - bytes;
            buf = buf.split_at_mut(padding).1;

            for section in data_sections {
                let section = section.bytes();
                assert!((buf.as_mut_ptr() as usize).is_multiple_of(DATA_SECTION_ALIGNMENT));
                let len = round_up(section.len(), DATA_SECTION_ALIGNMENT);
                let (s, next_buf) = buf.split_at_mut(len);
                buf = next_buf;
                s[..section.len()].copy_from_slice(section);
                data_section_result.push(s);
            }
        }

        Ok((
            function_result,
            executable_section_result,
            data_section_result,
        ))
    }

    /// Apply the page permissions.
    pub fn publish(&mut self) -> Result<(), String> {
        if self.backing.is_empty() {
            return Ok(());
        }
        if self.backing.len() < self.start_of_nonexecutable_pages {
            return Err("executable code-memory prefix exceeds allocation".to_string());
        }
        self.backing.publish(self.start_of_nonexecutable_pages)
    }

    /// Calculates the allocation size of the given compiled function.
    fn function_allocation_size<'a>(func: &'a impl FunctionBodyLike<'a>) -> usize {
        match &func.unwind_info().map(|o| o.get()) {
            Some(CompiledFunctionUnwindInfoReference::WindowsX64(info)) => {
                // Windows unwind information is required to be emitted into code memory
                // This is because it must be a positive relative offset from the start of the memory
                // Account for necessary unwind information alignment padding (32-bit alignment)
                func.body().len().next_multiple_of(4) + info.len()
            }
            _ => func.body().len(),
        }
    }

    /// Copies the data of the compiled function to the given buffer.
    ///
    /// This will also add the function to the current function table.
    fn copy_function<'module, 'memory>(
        registry: &mut UnwindRegistry,
        func: &'module impl FunctionBodyLike<'module>,
        buf: &'memory mut [u8],
    ) -> &'memory mut [VMFunctionBody] {
        assert!((buf.as_ptr() as usize).is_multiple_of(ARCH_FUNCTION_ALIGNMENT));

        let func_len = func.body().len();

        let (body, remainder) = buf.split_at_mut(func_len);
        body.copy_from_slice(func.body());
        let vmfunc = Self::view_as_mut_vmfunc_slice(body);

        let unwind_info = func.unwind_info().map(|o| o.get());
        if let Some(CompiledFunctionUnwindInfoReference::WindowsX64(info)) = unwind_info {
            // Windows unwind information is written following the function body
            // Keep unwind information 32-bit aligned (round up to the nearest 4 byte boundary)
            let unwind_start = func_len.next_multiple_of(4);
            let unwind_size = info.len();
            let padding = unwind_start - func_len;
            assert!((func_len + padding).is_multiple_of(4));
            let slice = remainder.split_at_mut(padding + unwind_size).0;
            slice[padding..].copy_from_slice(info);
        }

        if let Some(ref info) = unwind_info {
            registry
                .register(vmfunc.as_ptr() as usize, 0, func_len as u32, info)
                .expect("failed to register unwind information");
        }

        vmfunc
    }

    /// Convert mut a slice from u8 to VMFunctionBody.
    fn view_as_mut_vmfunc_slice(slice: &mut [u8]) -> &mut [VMFunctionBody] {
        let byte_ptr: *mut [u8] = slice;
        let body_ptr = byte_ptr as *mut [VMFunctionBody];
        unsafe { &mut *body_ptr }
    }

    /// Register the frame info, so it's free when the mememory gets freed
    pub fn register_frame_info(&mut self, frame_info: GlobalFrameInfoRegistration) {
        self.frame_info_registration = Some(frame_info);
    }
}

fn round_up(size: usize, multiple: usize) -> usize {
    debug_assert!(multiple.is_power_of_two());
    size.next_multiple_of(multiple)
}

#[cfg(test)]
mod tests {
    use super::{CodeMemory, CodeMemoryPolicy};

    fn _assert() {
        fn _assert_send_sync<T: Send + Sync>() {}
        _assert_send_sync::<CodeMemory>();
    }

    #[test]
    fn generic_code_memory_policy_remains_anonymous() {
        let policy = CodeMemoryPolicy::default();
        assert_eq!(policy.id(), "wasmer.code-memory.anonymous.v1");
        assert!(policy.pinned_directory().is_none());
        assert!(policy.pinned_directory_device().is_none());
        assert!(policy.pinned_directory_inode().is_none());
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    mod strict_linux_x86_64 {
        use super::super::{
            CodeMemoryPolicy, CodeMemoryPolicyKind, StrictLinuxX86_64CodeMapping,
            StrictLinuxX86_64FileBackedPolicy,
        };
        use std::{
            ffi::CString,
            fs,
            os::{
                fd::AsRawFd,
                unix::{
                    ffi::OsStrExt,
                    fs::{PermissionsExt, symlink},
                },
            },
            path::Path,
        };

        fn disk_directory() -> tempfile::TempDir {
            let directory = tempfile::Builder::new()
                .prefix("wasmer-code-memory-test-")
                .tempdir_in("/var/tmp")
                .expect("create strict code-memory test directory on /var/tmp");
            fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700))
                .expect("make strict code-memory test directory private");
            directory
        }

        fn strict_policy(directory: &Path) -> StrictLinuxX86_64FileBackedPolicy {
            match CodeMemoryPolicy::strict_linux_x86_64_file_backed(directory)
                .expect("admit strict code-memory test directory")
                .kind
            {
                CodeMemoryPolicyKind::StrictLinuxX86_64FileBacked(policy) => policy,
                CodeMemoryPolicyKind::Anonymous => panic!("strict policy became anonymous"),
            }
        }

        fn mapping_line(address: usize) -> String {
            fs::read_to_string("/proc/self/maps")
                .expect("read process mappings")
                .lines()
                .find(|line| {
                    let range = line.split_whitespace().next().expect("mapping range");
                    let (start, end) = range.split_once('-').expect("mapping range separator");
                    let start = usize::from_str_radix(start, 16).expect("mapping start");
                    let end = usize::from_str_radix(end, 16).expect("mapping end");
                    start <= address && address < end
                })
                .expect("address is present in process mappings")
                .to_string()
        }

        fn smaps_kib(address: usize, field: &str) -> usize {
            let smaps = fs::read_to_string("/proc/self/smaps").expect("read process smaps");
            let mut selected = false;
            for line in smaps.lines() {
                let range = line
                    .split_whitespace()
                    .next()
                    .and_then(|value| value.split_once('-'))
                    .and_then(|(start, end)| {
                        Some((
                            usize::from_str_radix(start, 16).ok()?,
                            usize::from_str_radix(end, 16).ok()?,
                        ))
                    });
                if let Some((start, end)) = range {
                    if selected {
                        break;
                    }
                    selected = start <= address && address < end;
                    continue;
                }
                if selected && line.starts_with(field) {
                    return line
                        .split_whitespace()
                        .nth(1)
                        .expect("smaps value")
                        .parse()
                        .expect("numeric smaps value");
                }
            }
            panic!("smaps field {field} is present for address {address:#x}");
        }

        #[test]
        fn relocated_regular_file_preserves_base_bytes_permissions_and_execution() {
            let directory = disk_directory();
            let policy = strict_policy(directory.path());
            let page_size = region::page::size();
            let mut mapping = StrictLinuxX86_64CodeMapping::allocate(&policy, page_size * 2)
                .expect("allocate strict code memory");
            let base = mapping.ptr;
            let inode = mapping.inode;

            // O_EXCL has a distinct meaning with O_TMPFILE: it permanently
            // forbids turning the anonymous inode into a named file. Prove
            // that property before publication while the writer descriptor is
            // still available.
            let writable_fd = mapping
                .writable_file
                .as_ref()
                .expect("strict allocation retains its writer before publication")
                .as_raw_fd();
            let source = CString::new(format!("/proc/self/fd/{writable_fd}"))
                .expect("descriptor path contains no NUL");
            let linked_path = directory.path().join("must-remain-unnameable");
            let destination = CString::new(linked_path.as_os_str().as_bytes())
                .expect("test destination contains no NUL");
            let link_result = unsafe {
                libc::linkat(
                    libc::AT_FDCWD,
                    source.as_ptr(),
                    libc::AT_FDCWD,
                    destination.as_ptr(),
                    libc::AT_SYMLINK_FOLLOW,
                )
            };
            assert_eq!(
                link_result, -1,
                "O_TMPFILE|O_EXCL code image must never become nameable"
            );
            assert!(!linked_path.exists());

            // ENDBR64; mov eax, 42; ret. ENDBR64 keeps this indirect call valid
            // on hosts enforcing Intel CET while remaining a NOP elsewhere.
            let function = [0xf3, 0x0f, 0x1e, 0xfa, 0xb8, 42, 0, 0, 0, 0xc3];
            mapping.as_mut_slice()[..function.len()].copy_from_slice(&function);
            let data = b"relocated-code-memory-byte-stability";
            mapping.as_mut_slice()[page_size..page_size + data.len()].copy_from_slice(data);

            mapping
                .publish(page_size)
                .expect("publish strict code memory");
            assert_eq!(mapping.ptr, base, "fixed remap must preserve the link base");
            assert!(mapping.writable_file.is_none());
            assert!(mapping.read_only_file.is_none());

            let executable = mapping_line(base);
            let read_only = mapping_line(base + page_size);
            assert_eq!(
                executable.split_whitespace().nth(1),
                Some("r-xp"),
                "executable prefix must be private RX: {executable}"
            );
            assert_eq!(
                read_only.split_whitespace().nth(1),
                Some("r--p"),
                "data suffix must be private RO: {read_only}"
            );
            assert!(executable.contains("(deleted)"));
            assert!(read_only.contains("(deleted)"));
            assert_eq!(
                smaps_kib(base, "Rss:"),
                0,
                "MADV_DONTNEED must remove the relocated executable PTE"
            );
            assert_eq!(
                smaps_kib(base + page_size, "Rss:"),
                0,
                "MADV_DONTNEED must remove the relocated data PTE"
            );
            let inode = inode.to_string();
            for line in fs::read_to_string("/proc/self/maps")
                .expect("read process mappings")
                .lines()
            {
                let fields = line.split_whitespace().collect::<Vec<_>>();
                if fields.get(4) == Some(&inode.as_str()) {
                    assert!(
                        !fields[1].contains('w'),
                        "published inode retained a writable mapping: {line}"
                    );
                }
            }

            assert_eq!(
                unsafe { std::slice::from_raw_parts(base as *const u8, function.len()) },
                function
            );
            assert_eq!(
                unsafe { std::slice::from_raw_parts((base + page_size) as *const u8, data.len()) },
                data
            );

            let call: unsafe extern "C" fn() -> u32 = unsafe { std::mem::transmute(base) };
            assert_eq!(unsafe { call() }, 42);
            for address in [base, base + page_size] {
                assert_eq!(smaps_kib(address, "Anonymous:"), 0);
                assert_eq!(smaps_kib(address, "Private_Dirty:"), 0);
                assert_eq!(smaps_kib(address, "Shared_Dirty:"), 0);
            }
        }

        #[test]
        fn strict_policy_rejects_memory_backed_symlink_and_non_private_directories() {
            if Path::new("/dev/shm").is_dir() {
                let memory_backed = tempfile::Builder::new()
                    .prefix("wasmer-code-memory-test-")
                    .tempdir_in("/dev/shm")
                    .expect("create tmpfs rejection fixture");
                let error = CodeMemoryPolicy::strict_linux_x86_64_file_backed(memory_backed.path())
                    .expect_err("tmpfs must be rejected");
                assert!(error.contains("memory-backed"), "unexpected error: {error}");
            }

            let owner = disk_directory();
            let target = owner.path().join("target");
            fs::create_dir(&target).expect("create symlink target");
            fs::set_permissions(&target, fs::Permissions::from_mode(0o700))
                .expect("set target permissions");
            let link = owner.path().join("link");
            symlink(&target, &link).expect("create directory symlink");
            let error = CodeMemoryPolicy::strict_linux_x86_64_file_backed(&link)
                .expect_err("symlink must be rejected");
            assert!(error.contains("non-symlink"), "unexpected error: {error}");

            fs::set_permissions(&target, fs::Permissions::from_mode(0o750))
                .expect("make target non-private");
            let error = CodeMemoryPolicy::strict_linux_x86_64_file_backed(&target)
                .expect_err("non-0700 directory must be rejected");
            assert!(
                error.contains("exact mode 0700"),
                "unexpected error: {error}"
            );

            let pinned = disk_directory();
            let policy = strict_policy(pinned.path());
            fs::set_permissions(pinned.path(), fs::Permissions::from_mode(0o750))
                .expect("mutate pinned directory permissions");
            let error = StrictLinuxX86_64CodeMapping::allocate(&policy, region::page::size())
                .err()
                .expect("allocation must revalidate its pinned directory");
            assert!(
                error.contains("retain exact mode 0700"),
                "unexpected error: {error}"
            );
        }
    }
}
