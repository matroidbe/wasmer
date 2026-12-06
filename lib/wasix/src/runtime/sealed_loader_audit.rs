//! Non-faulting host-page-cache evidence for sealed loader inputs.
//!
//! These helpers describe advisory calls and Linux `mincore(2)` observations;
//! they never participate in artifact admission or integrity decisions.

use std::fs::File;

/// Outcome of one or more best-effort file-cache advisory calls.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileAdviceAudit {
    pub supported: bool,
    pub calls: u64,
    pub successes: u64,
    /// The first nonzero error returned by an advisory call.
    pub first_errno: Option<i32>,
}

impl FileAdviceAudit {
    pub const fn unsupported() -> Self {
        Self {
            supported: false,
            calls: 0,
            successes: 0,
            first_errno: None,
        }
    }

    pub const fn not_applicable() -> Self {
        Self {
            supported: true,
            calls: 0,
            successes: 0,
            first_errno: None,
        }
    }
}

/// A point-in-time observation of file-backed page-cache residency.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileResidencyAudit {
    pub state: FileResidencyState,
    pub page_size: Option<u64>,
    pub total_pages: Option<u64>,
    pub resident_pages: Option<u64>,
    pub resident_bytes: Option<u64>,
    pub errno: Option<i32>,
}

impl FileResidencyAudit {
    pub const fn unsupported() -> Self {
        Self {
            state: FileResidencyState::Unsupported,
            page_size: None,
            total_pages: None,
            resident_pages: None,
            resident_bytes: None,
            errno: None,
        }
    }

    pub const fn not_applicable() -> Self {
        Self {
            state: FileResidencyState::NotApplicable,
            page_size: None,
            total_pages: None,
            resident_pages: None,
            resident_bytes: None,
            errno: None,
        }
    }

    #[cfg(target_os = "linux")]
    const fn error(errno: i32) -> Self {
        Self {
            state: FileResidencyState::Error,
            page_size: None,
            total_pages: None,
            resident_pages: None,
            resident_bytes: None,
            errno: Some(errno),
        }
    }
}

/// Portable state attached to a residency checkpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileResidencyState {
    Measured,
    Unsupported,
    NotApplicable,
    Error,
}

impl FileResidencyState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Measured => "measured",
            Self::Unsupported => "unsupported-platform",
            Self::NotApplicable => "not-applicable",
            Self::Error => "error",
        }
    }
}

/// Apply sequential and no-reuse hints before a one-shot verified read.
#[cfg(target_os = "linux")]
pub fn advise_file_for_one_shot_read(file: &File) -> FileAdviceAudit {
    use std::os::fd::AsRawFd;

    let results = [
        // SAFETY: `file` owns this live descriptor and no memory is accessed.
        unsafe { libc::posix_fadvise(file.as_raw_fd(), 0, 0, libc::POSIX_FADV_SEQUENTIAL) },
        // SAFETY: as above; this is a best-effort page-replacement hint.
        unsafe { libc::posix_fadvise(file.as_raw_fd(), 0, 0, libc::POSIX_FADV_NOREUSE) },
    ];
    FileAdviceAudit {
        supported: true,
        calls: results.len() as u64,
        successes: results.iter().filter(|&&result| result == 0).count() as u64,
        first_errno: results.into_iter().find(|&result| result != 0),
    }
}

#[cfg(not(target_os = "linux"))]
pub fn advise_file_for_one_shot_read(_file: &File) -> FileAdviceAudit {
    FileAdviceAudit::unsupported()
}

/// Ask the kernel to release clean source pages after verified activation.
#[cfg(target_os = "linux")]
pub fn advise_file_away(file: &File) -> FileAdviceAudit {
    use std::os::fd::AsRawFd;

    // SAFETY: `file` owns this live descriptor. DONTNEED neither changes file
    // contents nor forms part of the loader's correctness contract.
    let result = unsafe { libc::posix_fadvise(file.as_raw_fd(), 0, 0, libc::POSIX_FADV_DONTNEED) };
    FileAdviceAudit {
        supported: true,
        calls: 1,
        successes: u64::from(result == 0),
        first_errno: (result != 0).then_some(result),
    }
}

#[cfg(not(target_os = "linux"))]
pub fn advise_file_away(_file: &File) -> FileAdviceAudit {
    FileAdviceAudit::unsupported()
}

/// Observe file-backed residency without reading or faulting payload bytes.
///
/// Linux maps the descriptor `PROT_NONE`, asks `mincore(2)` for the existing
/// page-cache vector, and immediately unmaps it. The mapping itself cannot be
/// dereferenced and therefore cannot make a cold artifact resident.
#[cfg(target_os = "linux")]
pub fn file_residency(file: &File, logical_bytes: u64) -> FileResidencyAudit {
    use std::os::fd::AsRawFd;

    fn errno_or(fallback: i32) -> i32 {
        std::io::Error::last_os_error()
            .raw_os_error()
            .filter(|errno| *errno != 0)
            .unwrap_or(fallback)
    }

    let metadata = match file.metadata() {
        Ok(metadata) => metadata,
        Err(error) => {
            return FileResidencyAudit::error(error.raw_os_error().unwrap_or(libc::EIO));
        }
    };
    if metadata.len() != logical_bytes {
        return FileResidencyAudit::error(libc::ESTALE);
    }

    let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    if page_size <= 0 {
        return FileResidencyAudit::error(errno_or(libc::EINVAL));
    }
    let page_size = page_size as u64;
    if logical_bytes == 0 {
        return FileResidencyAudit {
            state: FileResidencyState::Measured,
            page_size: Some(page_size),
            total_pages: Some(0),
            resident_pages: Some(0),
            resident_bytes: Some(0),
            errno: None,
        };
    }

    let Ok(mapping_len) = usize::try_from(logical_bytes) else {
        return FileResidencyAudit::error(libc::EOVERFLOW);
    };
    let total_pages = logical_bytes.div_ceil(page_size);
    let Ok(vector_len) = usize::try_from(total_pages) else {
        return FileResidencyAudit::error(libc::EOVERFLOW);
    };
    let mut vector = Vec::new();
    if vector.try_reserve_exact(vector_len).is_err() {
        return FileResidencyAudit::error(libc::ENOMEM);
    }
    vector.resize(vector_len, 0_u8);

    // SAFETY: this creates a new non-dereferenceable mapping over the live
    // descriptor. No loader mapping or executable allocation is modified.
    let address = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            mapping_len,
            libc::PROT_NONE,
            libc::MAP_SHARED,
            file.as_raw_fd(),
            0,
        )
    };
    if address == libc::MAP_FAILED {
        return FileResidencyAudit::error(errno_or(libc::EIO));
    }

    // SAFETY: `address` names the full live mapping and `vector` has exactly
    // one byte for every native page in that range.
    let mincore_result = unsafe { libc::mincore(address, mapping_len, vector.as_mut_ptr()) };
    let mincore_errno = (mincore_result != 0).then(|| errno_or(libc::EIO));
    // SAFETY: this releases exactly the mapping created above.
    let unmap_result = unsafe { libc::munmap(address, mapping_len) };
    let unmap_errno = (unmap_result != 0).then(|| errno_or(libc::EIO));
    if let Some(errno) = mincore_errno.or(unmap_errno) {
        return FileResidencyAudit::error(errno);
    }

    let resident_pages = vector.iter().filter(|entry| **entry & 1 != 0).count() as u64;
    let resident_bytes = vector
        .iter()
        .enumerate()
        .filter(|(_, entry)| **entry & 1 != 0)
        .map(|(index, _)| {
            let offset = index as u64 * page_size;
            (logical_bytes - offset).min(page_size)
        })
        .sum();
    FileResidencyAudit {
        state: FileResidencyState::Measured,
        page_size: Some(page_size),
        total_pages: Some(total_pages),
        resident_pages: Some(resident_pages),
        resident_bytes: Some(resident_bytes),
        errno: None,
    }
}

#[cfg(not(target_os = "linux"))]
pub fn file_residency(_file: &File, _logical_bytes: u64) -> FileResidencyAudit {
    FileResidencyAudit::unsupported()
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use std::io::{Read, Seek, SeekFrom, Write};

    #[test]
    fn mincore_checkpoint_does_not_move_or_read_the_descriptor() {
        let mut file = tempfile::tempfile().unwrap();
        let bytes = vec![0x5a; 8193];
        file.write_all(&bytes).unwrap();
        file.seek(SeekFrom::Start(7)).unwrap();

        let audit = file_residency(&file, bytes.len() as u64);
        assert_eq!(audit.state, FileResidencyState::Measured);
        assert_eq!(audit.total_pages, Some(3));
        assert_eq!(audit.resident_pages, Some(3));
        assert_eq!(audit.resident_bytes, Some(bytes.len() as u64));

        let mut byte = [0_u8; 1];
        file.read_exact(&mut byte).unwrap();
        assert_eq!(byte[0], 0x5a);
        assert_eq!(file.stream_position().unwrap(), 8);
    }

    #[test]
    fn mincore_checkpoint_rejects_a_changed_file_size() {
        let mut file = tempfile::tempfile().unwrap();
        file.write_all(b"stable-size").unwrap();

        let audit = file_residency(&file, 12);
        assert_eq!(audit.state, FileResidencyState::Error);
        assert_eq!(audit.errno, Some(libc::ESTALE));
        assert_eq!(audit.resident_pages, None);
        assert_eq!(audit.resident_bytes, None);
    }

    #[test]
    fn advisory_audits_preserve_call_and_errno_shape() {
        let mut file = tempfile::tempfile().unwrap();
        file.write_all(b"advice").unwrap();
        let read = advise_file_for_one_shot_read(&file);
        assert!(read.supported);
        assert_eq!(read.calls, 2);
        assert_eq!(read.successes + u64::from(read.first_errno.is_some()), 2);

        let eviction = advise_file_away(&file);
        assert!(eviction.supported);
        assert_eq!(eviction.calls, 1);
        assert_eq!(
            eviction.successes,
            u64::from(eviction.first_errno.is_none())
        );
    }
}
