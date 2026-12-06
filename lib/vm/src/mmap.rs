// This file contains code from external sources.
// Attributions: https://github.com/wasmerio/wasmer/blob/main/docs/ATTRIBUTIONS.md

//! Low-level abstraction for allocating and managing zero-filled pages
//! of memory.

use more_asserts::assert_le;
use std::io;
use std::ptr;
use std::slice;

/// A simple struct consisting of a page-aligned pointer to page-aligned
/// and initially-zeroed memory and a length.
#[derive(Debug)]
pub struct Mmap {
    // Note that this is stored as a `usize` instead of a `*const` or `*mut`
    // pointer to allow this structure to be natively `Send` and `Sync` without
    // `unsafe impl`. This type is sendable across threads and shareable since
    // the coordination all happens at the OS layer.
    ptr: usize,
    total_size: usize,
    accessible_size: usize,
    #[cfg_attr(target_os = "windows", allow(dead_code))]
    sync_on_drop: bool,
}

/// The type of mmap to create
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MmapType {
    /// The memory is private to the process and not shared with other processes.
    Private,
    /// The memory is shared with other processes. This is only supported on Unix.
    /// When the memory is flushed it will update the file data.
    Shared,
}

impl Mmap {
    /// Construct a new empty instance of `Mmap`.
    pub fn new() -> Self {
        // Rust's slices require non-null pointers, even when empty. `Vec`
        // contains code to create a non-null dangling pointer value when
        // constructed empty, so we reuse that here.
        let empty = Vec::<u8>::new();
        Self {
            ptr: empty.as_ptr() as usize,
            total_size: 0,
            accessible_size: 0,
            sync_on_drop: false,
        }
    }

    /// Create a new `Mmap` pointing to at least `size` bytes of page-aligned accessible memory.
    pub fn with_at_least(size: usize) -> Result<Self, String> {
        let page_size = region::page::size();
        let rounded_size = size.next_multiple_of(page_size);
        Self::accessible_reserved(rounded_size, rounded_size, None, MmapType::Private)
    }

    /// Create a new `Mmap` pointing to `accessible_size` bytes of page-aligned accessible memory,
    /// within a reserved mapping of `mapping_size` bytes. `accessible_size` and `mapping_size`
    /// must be native page-size multiples.
    #[cfg(not(target_os = "windows"))]
    pub fn accessible_reserved(
        mut accessible_size: usize,
        mapping_size: usize,
        mut backing_file: Option<std::path::PathBuf>,
        memory_type: MmapType,
    ) -> Result<Self, String> {
        use std::os::fd::IntoRawFd;

        let page_size = region::page::size();
        assert_le!(accessible_size, mapping_size);
        assert_eq!(mapping_size & (page_size - 1), 0);
        assert_eq!(accessible_size & (page_size - 1), 0);

        // Mmap may return EINVAL if the size is zero, so just
        // special-case that.
        if mapping_size == 0 {
            return Ok(Self::new());
        }

        // If there is a backing file, resize the file so that its at least
        // `mapping_size` bytes.
        let mut memory_fd = -1;
        if let Some(backing_file_path) = &mut backing_file {
            let file = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&backing_file_path)
                .map_err(|e| e.to_string())?;

            let mut backing_file_accessible = backing_file_path.clone();
            backing_file_accessible.set_extension("accessible");

            let len = file.metadata().map_err(|e| e.to_string())?.len() as usize;
            if len < mapping_size {
                std::fs::write(&backing_file_accessible, format!("{len}").as_bytes()).ok();

                file.set_len(mapping_size as u64)
                    .map_err(|e| e.to_string())?;
            }

            if backing_file_accessible.exists() {
                let accessible = std::fs::read_to_string(&backing_file_accessible)
                    .map_err(|e| e.to_string())?
                    .parse::<usize>()
                    .map_err(|e| e.to_string())?;
                accessible_size = accessible_size.max(accessible);
            } else {
                accessible_size = accessible_size.max(len);
            }

            accessible_size = accessible_size.min(mapping_size);
            memory_fd = file.into_raw_fd();
        }

        // Compute the flags
        let mut flags = match memory_fd {
            fd if fd < 0 => libc::MAP_ANON,
            _ => libc::MAP_FILE,
        };
        flags |= match memory_type {
            MmapType::Private => libc::MAP_PRIVATE,
            MmapType::Shared => libc::MAP_SHARED,
        };

        Ok(if accessible_size == mapping_size {
            // Allocate a single read-write region at once.
            let ptr = unsafe {
                libc::mmap(
                    ptr::null_mut(),
                    mapping_size,
                    libc::PROT_READ | libc::PROT_WRITE,
                    flags,
                    memory_fd,
                    0,
                )
            };
            if ptr as isize == -1_isize {
                return Err(io::Error::last_os_error().to_string());
            }

            Self {
                ptr: ptr as usize,
                total_size: mapping_size,
                accessible_size,
                sync_on_drop: memory_fd != -1 && memory_type == MmapType::Shared,
            }
        } else {
            // Reserve the mapping size.
            let ptr = unsafe {
                libc::mmap(
                    ptr::null_mut(),
                    mapping_size,
                    libc::PROT_NONE,
                    flags,
                    memory_fd,
                    0,
                )
            };
            if ptr as isize == -1_isize {
                return Err(io::Error::last_os_error().to_string());
            }

            let mut result = Self {
                ptr: ptr as usize,
                total_size: mapping_size,
                accessible_size,
                sync_on_drop: memory_fd != -1 && memory_type == MmapType::Shared,
            };

            if accessible_size != 0 {
                // Commit the accessible size.
                result.make_accessible(0, accessible_size)?;
            }

            result
        })
    }

    /// Create a new `Mmap` pointing to `accessible_size` bytes of page-aligned accessible memory,
    /// within a reserved mapping of `mapping_size` bytes. `accessible_size` and `mapping_size`
    /// must be native page-size multiples.
    #[cfg(target_os = "windows")]
    pub fn accessible_reserved(
        accessible_size: usize,
        mapping_size: usize,
        _backing_file: Option<std::path::PathBuf>,
        _memory_type: MmapType,
    ) -> Result<Self, String> {
        use windows_sys::Win32::System::Memory::{
            MEM_COMMIT, MEM_RESERVE, PAGE_NOACCESS, PAGE_READWRITE, VirtualAlloc,
        };

        let page_size = region::page::size();
        assert_le!(accessible_size, mapping_size);
        assert_eq!(mapping_size & (page_size - 1), 0);
        assert_eq!(accessible_size & (page_size - 1), 0);

        // VirtualAlloc may return ERROR_INVALID_PARAMETER if the size is zero,
        // so just special-case that.
        if mapping_size == 0 {
            return Ok(Self::new());
        }

        Ok(if accessible_size == mapping_size {
            // Allocate a single read-write region at once.
            let ptr = unsafe {
                VirtualAlloc(
                    ptr::null_mut(),
                    mapping_size,
                    MEM_RESERVE | MEM_COMMIT,
                    PAGE_READWRITE,
                )
            };
            if ptr.is_null() {
                return Err(io::Error::last_os_error().to_string());
            }

            Self {
                ptr: ptr as usize,
                total_size: mapping_size,
                accessible_size,
                sync_on_drop: false,
            }
        } else {
            // Reserve the mapping size.
            let ptr =
                unsafe { VirtualAlloc(ptr::null_mut(), mapping_size, MEM_RESERVE, PAGE_NOACCESS) };
            if ptr.is_null() {
                return Err(io::Error::last_os_error().to_string());
            }

            let mut result = Self {
                ptr: ptr as usize,
                total_size: mapping_size,
                accessible_size,
                sync_on_drop: false,
            };

            if accessible_size != 0 {
                // Commit the accessible size.
                result.make_accessible(0, accessible_size)?;
            }

            result
        })
    }

    /// Make the memory starting at `start` and extending for `len` bytes accessible.
    /// `start` and `len` must be native page-size multiples and describe a range within
    /// `self`'s reserved memory.
    #[cfg(not(target_os = "windows"))]
    pub fn make_accessible(&mut self, start: usize, len: usize) -> Result<(), String> {
        let page_size = region::page::size();
        assert_eq!(start & (page_size - 1), 0);
        assert_eq!(len & (page_size - 1), 0);
        assert_le!(len, self.total_size);
        assert_le!(start, self.total_size - len);

        // Commit the accessible size.
        let ptr = self.ptr as *const u8;
        unsafe { region::protect(ptr.add(start), len, region::Protection::READ_WRITE) }
            .map_err(|e| e.to_string())
    }

    /// Replace a page-aligned range inside this mapping with a shared,
    /// read-write file mapping at the same host address.
    ///
    /// # Safety
    ///
    /// No thread may concurrently access the linear memory, and no live Rust reference may point
    /// into the replaced range while this operation runs. The backing inode must not shrink below
    /// the size validated by this call while the mapping is accessible; only the validated final
    /// partial page may extend beyond EOF.
    #[cfg(not(target_os = "windows"))]
    pub unsafe fn remap_shared_file_fixed(
        &mut self,
        start: usize,
        len: usize,
        file: &std::fs::File,
        file_offset: usize,
    ) -> Result<(), String> {
        use std::os::fd::AsRawFd;

        let page_size = region::page::size();
        if len == 0 {
            return Err("mapping length must be non-zero".to_string());
        }
        if start & (page_size - 1) != 0 {
            return Err("mapping start must be page-aligned".to_string());
        }
        if len & (page_size - 1) != 0 {
            return Err("mapping length must be page-aligned".to_string());
        }
        if file_offset & (page_size - 1) != 0 {
            return Err("file offset must be page-aligned".to_string());
        }
        if len > self.total_size || start > self.total_size - len {
            return Err("mapping range is outside the reserved memory".to_string());
        }
        let file_len: usize = file
            .metadata()
            .map_err(|err| err.to_string())?
            .len()
            .try_into()
            .map_err(|_| "backing file length does not fit usize".to_string())?;
        let available_file_bytes = file_len
            .checked_sub(file_offset)
            .ok_or_else(|| "file offset is beyond the backing file".to_string())?;
        let rounded_available_file_bytes = available_file_bytes
            .checked_add(page_size - 1)
            .ok_or_else(|| "rounded file mapping range overflowed".to_string())?
            & !(page_size - 1);
        if len > rounded_available_file_bytes {
            return Err("mapping includes a page wholly beyond the backing file".to_string());
        }
        let file_offset = file_offset
            .try_into()
            .map_err(|_| "file offset does not fit off_t".to_string())?;

        let fixed_ptr = unsafe { (self.ptr as *mut u8).add(start) };
        let ptr = unsafe {
            libc::mmap(
                fixed_ptr.cast(),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED | libc::MAP_FIXED,
                file.as_raw_fd(),
                file_offset,
            )
        };
        if ptr as isize == -1_isize {
            return Err(io::Error::last_os_error().to_string());
        }
        if ptr != fixed_ptr.cast() {
            return Err("fixed mapping returned an unexpected address".to_string());
        }

        self.accessible_size = self.accessible_size.max(start + len);
        Ok(())
    }

    /// Replace a page-aligned range inside this mapping with a private,
    /// copy-on-write file mapping at the same host address.
    ///
    /// Unlike [`Self::remap_shared_file_fixed`], writes are never propagated
    /// to the backing file. This is intended for immutable initialization
    /// images whose clean pages should be shared between independent linear
    /// memories while preserving normal per-instance write isolation.
    ///
    /// # Safety
    ///
    /// No thread may concurrently access the linear memory, and no live Rust reference may point
    /// into the replaced range while this operation runs. The backing inode must not be truncated
    /// or replaced below `file_offset + len` while the mapping is accessible.
    #[cfg(not(target_os = "windows"))]
    pub unsafe fn remap_private_file_fixed(
        &mut self,
        start: usize,
        len: usize,
        file: &std::fs::File,
        file_offset: usize,
    ) -> Result<(), String> {
        use std::os::fd::AsRawFd;

        let page_size = region::page::size();
        if len == 0 {
            return Err("mapping length must be non-zero".to_string());
        }
        if start & (page_size - 1) != 0 {
            return Err("mapping start must be page-aligned".to_string());
        }
        if len & (page_size - 1) != 0 {
            return Err("mapping length must be page-aligned".to_string());
        }
        if file_offset & (page_size - 1) != 0 {
            return Err("file offset must be page-aligned".to_string());
        }
        if len > self.total_size || start > self.total_size - len {
            return Err("mapping range is outside the reserved memory".to_string());
        }
        let file_end = file_offset
            .checked_add(len)
            .ok_or_else(|| "file mapping range overflowed".to_string())?;
        let file_len: usize = file
            .metadata()
            .map_err(|err| err.to_string())?
            .len()
            .try_into()
            .map_err(|_| "backing file length does not fit usize".to_string())?;
        if file_end > file_len {
            return Err("mapping range extends beyond the backing file".to_string());
        }
        let file_offset = file_offset
            .try_into()
            .map_err(|_| "file offset does not fit off_t".to_string())?;

        let fixed_ptr = unsafe { (self.ptr as *mut u8).add(start) };
        let ptr = unsafe {
            libc::mmap(
                fixed_ptr.cast(),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_FIXED,
                file.as_raw_fd(),
                file_offset,
            )
        };
        if ptr as isize == -1_isize {
            return Err(io::Error::last_os_error().to_string());
        }
        if ptr != fixed_ptr.cast() {
            return Err("fixed mapping returned an unexpected address".to_string());
        }

        self.accessible_size = self.accessible_size.max(start + len);
        Ok(())
    }

    /// Replace a page-aligned range inside this mapping with private,
    /// zero-filled memory at the same host address.
    ///
    /// # Safety
    ///
    /// No thread may concurrently access the linear memory, and no live Rust reference may point
    /// into the replaced range while this operation runs.
    #[cfg(not(target_os = "windows"))]
    pub unsafe fn remap_private_fixed(&mut self, start: usize, len: usize) -> Result<(), String> {
        let page_size = region::page::size();
        if len == 0 {
            return Err("mapping length must be non-zero".to_string());
        }
        if start & (page_size - 1) != 0 {
            return Err("mapping start must be page-aligned".to_string());
        }
        if len & (page_size - 1) != 0 {
            return Err("mapping length must be page-aligned".to_string());
        }
        if len > self.total_size || start > self.total_size - len {
            return Err("mapping range is outside the reserved memory".to_string());
        }

        let fixed_ptr = unsafe { (self.ptr as *mut u8).add(start) };
        let ptr = unsafe {
            libc::mmap(
                fixed_ptr.cast(),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANON | libc::MAP_FIXED,
                -1,
                0,
            )
        };
        if ptr as isize == -1_isize {
            return Err(io::Error::last_os_error().to_string());
        }
        if ptr != fixed_ptr.cast() {
            return Err("fixed mapping returned an unexpected address".to_string());
        }

        self.accessible_size = self.accessible_size.max(start + len);
        Ok(())
    }

    /// Synchronize a page-aligned range in this mapping with its backing file.
    #[cfg(not(target_os = "windows"))]
    pub fn msync(&self, start: usize, len: usize, flags: i32) -> Result<(), String> {
        let page_size = region::page::size();
        if start & (page_size - 1) != 0 {
            return Err("mapping start must be page-aligned".to_string());
        }
        if len & (page_size - 1) != 0 {
            return Err("mapping length must be page-aligned".to_string());
        }
        if len > self.total_size || start > self.total_size - len {
            return Err("mapping range is outside the reserved memory".to_string());
        }
        if len == 0 {
            return Ok(());
        }

        let ptr = unsafe { (self.ptr as *mut u8).add(start) };
        if unsafe { libc::msync(ptr.cast(), len, flags) } != 0 {
            return Err(io::Error::last_os_error().to_string());
        }

        Ok(())
    }

    /// Replace a page-aligned range inside this mapping with a shared,
    /// read-write file mapping at the same host address.
    ///
    /// # Safety
    /// See the non-Windows implementation; this stub performs no remap.
    #[cfg(target_os = "windows")]
    pub unsafe fn remap_shared_file_fixed(
        &mut self,
        _start: usize,
        _len: usize,
        _file: &std::fs::File,
        _file_offset: usize,
    ) -> Result<(), String> {
        Err("fixed shared file remapping is not implemented on Windows".to_string())
    }

    /// Replace a page-aligned range inside this mapping with a private,
    /// copy-on-write file mapping at the same host address.
    ///
    /// # Safety
    /// See the non-Windows implementation; this stub performs no remap.
    #[cfg(target_os = "windows")]
    pub unsafe fn remap_private_file_fixed(
        &mut self,
        _start: usize,
        _len: usize,
        _file: &std::fs::File,
        _file_offset: usize,
    ) -> Result<(), String> {
        Err("fixed private file remapping is not implemented on Windows".to_string())
    }

    /// Replace a page-aligned range inside this mapping with private,
    /// zero-filled memory at the same host address.
    ///
    /// # Safety
    /// See the non-Windows implementation; this stub performs no remap.
    #[cfg(target_os = "windows")]
    pub unsafe fn remap_private_fixed(&mut self, _start: usize, _len: usize) -> Result<(), String> {
        Err("fixed private memory remapping is not implemented on Windows".to_string())
    }

    /// Synchronize a page-aligned range in this mapping with its backing file.
    #[cfg(target_os = "windows")]
    pub fn msync(&self, _start: usize, _len: usize, _flags: i32) -> Result<(), String> {
        Err("memory synchronization is not implemented on Windows".to_string())
    }

    /// Make the memory starting at `start` and extending for `len` bytes accessible.
    /// `start` and `len` must be native page-size multiples and describe a range within
    /// `self`'s reserved memory.
    #[cfg(target_os = "windows")]
    pub fn make_accessible(&mut self, start: usize, len: usize) -> Result<(), String> {
        use std::ffi::c_void;
        use windows_sys::Win32::System::Memory::{MEM_COMMIT, PAGE_READWRITE, VirtualAlloc};
        let page_size = region::page::size();
        assert_eq!(start & (page_size - 1), 0);
        assert_eq!(len & (page_size - 1), 0);
        assert_le!(len, self.len());
        assert_le!(start, self.len() - len);

        // Commit the accessible size.
        let ptr = self.ptr as *const u8;
        if unsafe {
            VirtualAlloc(
                ptr.add(start) as *mut c_void,
                len,
                MEM_COMMIT,
                PAGE_READWRITE,
            )
        }
        .is_null()
        {
            return Err(io::Error::last_os_error().to_string());
        }

        Ok(())
    }

    /// Return the allocated memory as a slice of u8.
    pub fn as_slice(&self) -> &[u8] {
        unsafe { slice::from_raw_parts(self.ptr as *const u8, self.total_size) }
    }

    /// Return the allocated memory as a slice of u8.
    pub fn as_slice_accessible(&self) -> &[u8] {
        unsafe { slice::from_raw_parts(self.ptr as *const u8, self.accessible_size) }
    }

    /// Return the allocated memory as a slice of u8.
    pub fn as_slice_arbitary(&self, size: usize) -> &[u8] {
        let size = usize::min(size, self.total_size);
        unsafe { slice::from_raw_parts(self.ptr as *const u8, size) }
    }

    /// Return the allocated memory as a mutable slice of u8.
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        unsafe { slice::from_raw_parts_mut(self.ptr as *mut u8, self.total_size) }
    }

    /// Return the allocated memory as a mutable slice of u8.
    pub fn as_mut_slice_accessible(&mut self) -> &mut [u8] {
        unsafe { slice::from_raw_parts_mut(self.ptr as *mut u8, self.accessible_size) }
    }

    /// Return the allocated memory as a mutable slice of u8.
    pub fn as_mut_slice_arbitary(&mut self, size: usize) -> &mut [u8] {
        let size = usize::min(size, self.total_size);
        unsafe { slice::from_raw_parts_mut(self.ptr as *mut u8, size) }
    }

    /// Return the allocated memory as a pointer to u8.
    pub fn as_ptr(&self) -> *const u8 {
        self.ptr as *const u8
    }

    /// Return the allocated memory as a mutable pointer to u8.
    pub fn as_mut_ptr(&mut self) -> *mut u8 {
        self.ptr as *mut u8
    }

    /// Return the length of the allocated memory.
    pub fn len(&self) -> usize {
        self.total_size
    }

    /// Return whether any memory has been allocated.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Duplicate in a new memory mapping.
    #[deprecated = "use `copy` instead"]
    pub fn duplicate(&mut self, size_hint: Option<usize>) -> Result<Self, String> {
        self.copy(size_hint)
    }

    /// Duplicate in a new memory mapping.
    pub fn copy(&mut self, size_hint: Option<usize>) -> Result<Self, String> {
        // NOTE: accessible_size != used size as the value is not
        //       automatically updated when the pre-provisioned space is used
        let mut copy_size = self.accessible_size;
        if let Some(size_hint) = size_hint {
            copy_size = usize::max(copy_size, size_hint);
        }

        let mut new =
            Self::accessible_reserved(copy_size, self.total_size, None, MmapType::Private)?;
        let src = self.as_slice_arbitary(copy_size);
        let dst = new.as_mut_slice_arbitary(copy_size);
        copy_sparse_range(src, dst, 0, copy_size);
        Ok(new)
    }
}

fn copy_sparse_range(src: &[u8], dst: &mut [u8], start: usize, end: usize) {
    let page_size = region::page::size();
    let mut cursor = start;

    while cursor < end {
        let next_page = cursor
            .checked_add(page_size - (cursor % page_size))
            .unwrap_or(end);
        let next = next_page.min(end);
        let src_chunk = &src[cursor..next];

        if src_chunk.iter().any(|byte| *byte != 0) {
            dst[cursor..next].copy_from_slice(src_chunk);
        }
        cursor = next;
    }
}

impl Drop for Mmap {
    #[cfg(not(target_os = "windows"))]
    fn drop(&mut self) {
        if self.total_size != 0 {
            if self.sync_on_drop {
                let r = unsafe {
                    libc::msync(
                        self.ptr as *mut libc::c_void,
                        self.total_size,
                        libc::MS_SYNC | libc::MS_INVALIDATE,
                    )
                };
                assert_eq!(r, 0, "msync failed: {}", io::Error::last_os_error());
            }
            let r = unsafe { libc::munmap(self.ptr as *mut libc::c_void, self.total_size) };
            assert_eq!(r, 0, "munmap failed: {}", io::Error::last_os_error());
        }
    }

    #[cfg(target_os = "windows")]
    fn drop(&mut self) {
        if !self.is_empty() {
            use std::ffi::c_void;
            use windows_sys::Win32::System::Memory::{MEM_RELEASE, VirtualFree};
            let r = unsafe { VirtualFree(self.ptr as *mut c_void, 0, MEM_RELEASE) };
            assert_ne!(r, 0);
        }
    }
}

fn _assert() {
    fn _assert_send_sync<T: Send + Sync>() {}
    _assert_send_sync::<Mmap>();
}

#[cfg(all(test, not(target_os = "windows")))]
mod tests {
    use super::*;
    use std::io::{Read, Seek, SeekFrom, Write};
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_file_path(name: &str) -> std::path::PathBuf {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("wasmer-{name}-{unique}"))
    }

    #[test]
    fn remap_shared_file_fixed_replaces_only_requested_pages() {
        let page_size = region::page::size();
        let path = temp_file_path("mmap-fixed-shared");
        let mut file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&path)
            .unwrap();
        file.set_len(page_size as u64).unwrap();
        file.write_all(&vec![0x7a; page_size]).unwrap();
        file.sync_all().unwrap();

        let mut mmap =
            Mmap::accessible_reserved(page_size * 2, page_size * 2, None, MmapType::Private)
                .unwrap();
        mmap.as_mut_slice()[0] = 0x11;
        mmap.as_mut_slice()[page_size] = 0x22;

        unsafe { mmap.remap_shared_file_fixed(page_size, page_size, &file, 0) }.unwrap();

        assert_eq!(mmap.as_slice()[0], 0x11);
        assert_eq!(mmap.as_slice()[page_size], 0x7a);

        mmap.as_mut_slice()[page_size] = 0x42;
        let r = unsafe {
            libc::msync(
                mmap.as_mut_ptr().add(page_size).cast(),
                page_size,
                libc::MS_SYNC,
            )
        };
        assert_eq!(r, 0, "msync failed: {}", io::Error::last_os_error());

        let mut got = [0u8; 1];
        file.seek(SeekFrom::Start(0)).unwrap();
        file.read_exact(&mut got).unwrap();
        assert_eq!(got[0], 0x42);

        drop(mmap);
        drop(file);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn remap_shared_file_fixed_accepts_a_partial_final_file_page() {
        let page_size = region::page::size();
        let path = temp_file_path("mmap-fixed-shared-partial-page");
        let mut file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&path)
            .unwrap();
        file.set_len((page_size - 1) as u64).unwrap();
        file.write_all(&[0x7a]).unwrap();
        file.sync_all().unwrap();

        let mut mmap =
            Mmap::accessible_reserved(page_size, page_size, None, MmapType::Private).unwrap();
        unsafe { mmap.remap_shared_file_fixed(0, page_size, &file, 0) }.unwrap();
        assert_eq!(mmap.as_slice()[0], 0x7a);
        assert_eq!(mmap.as_slice()[page_size - 1], 0);

        let mut oversized =
            Mmap::accessible_reserved(page_size * 2, page_size * 2, None, MmapType::Private)
                .unwrap();
        assert!(
            unsafe { oversized.remap_shared_file_fixed(0, page_size * 2, &file, 0) }
                .unwrap_err()
                .contains("wholly beyond")
        );
        assert_eq!(file.metadata().unwrap().len(), (page_size - 1) as u64);

        drop(mmap);
        drop(oversized);
        drop(file);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn remap_private_file_fixed_shares_clean_bytes_but_isolates_writes() {
        let page_size = region::page::size();
        let path = temp_file_path("mmap-fixed-private-file");
        let mut file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&path)
            .unwrap();
        file.set_len(page_size as u64).unwrap();
        file.write_all(&vec![0x7a; page_size]).unwrap();
        file.sync_all().unwrap();

        let mut first =
            Mmap::accessible_reserved(page_size, page_size, None, MmapType::Private).unwrap();
        let mut second =
            Mmap::accessible_reserved(page_size, page_size, None, MmapType::Private).unwrap();
        unsafe { first.remap_private_file_fixed(0, page_size, &file, 0) }.unwrap();
        unsafe { second.remap_private_file_fixed(0, page_size, &file, 0) }.unwrap();

        assert_eq!(first.as_slice()[0], 0x7a);
        assert_eq!(second.as_slice()[0], 0x7a);
        first.as_mut_slice()[0] = 0x42;
        assert_eq!(first.as_slice()[0], 0x42);
        assert_eq!(second.as_slice()[0], 0x7a);

        let mut got = [0u8; 1];
        file.seek(SeekFrom::Start(0)).unwrap();
        file.read_exact(&mut got).unwrap();
        assert_eq!(got[0], 0x7a);

        drop(first);
        drop(second);
        drop(file);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn copy_preserves_nonzero_and_zero_pages() {
        let page_size = region::page::size();
        let mut mmap =
            Mmap::accessible_reserved(page_size * 3, page_size * 3, None, MmapType::Private)
                .unwrap();

        mmap.as_mut_slice_arbitary(page_size * 3)[..page_size].fill(0x11);
        mmap.as_mut_slice_arbitary(page_size * 3)[page_size * 2..page_size * 3].fill(0x33);

        let copied = mmap.copy(Some(page_size * 3)).unwrap();

        assert!(
            copied.as_slice_arbitary(page_size)[..page_size]
                .iter()
                .all(|byte| *byte == 0x11)
        );
        assert!(
            copied.as_slice_arbitary(page_size * 2)[page_size..page_size * 2]
                .iter()
                .all(|byte| *byte == 0)
        );
        assert!(
            copied.as_slice_arbitary(page_size * 3)[page_size * 2..page_size * 3]
                .iter()
                .all(|byte| *byte == 0x33)
        );
    }
}
