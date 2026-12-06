use crate::{
    DirEntry, FileAdvice, FileType, FileWritebackFlags, FsError, Metadata, OpenOptions,
    OpenOptionsConfig, ReadDir, Result, VirtualDirectory, VirtualFile,
};
use bytes::{Buf, Bytes};
use futures::future::BoxFuture;
#[cfg(feature = "enable-serde")]
use serde::{Deserialize, Serialize, de};
use std::convert::TryInto;
use std::fs;
use std::io::{self, Seek};
#[cfg(not(any(unix, windows)))]
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
#[cfg(unix)]
use std::sync::OnceLock;
use std::task::{Context, Poll};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::fs as tfs;
use tokio::io::{AsyncRead, AsyncSeek, AsyncWrite, ReadBuf};
use tokio::runtime::Handle;

#[derive(Debug, Clone)]
#[cfg_attr(feature = "enable-serde", derive(Serialize, Deserialize))]
pub struct FileSystem {
    #[cfg_attr(feature = "enable-serde", serde(skip, default = "default_handle"))]
    handle: Handle,
    root: PathBuf,
}

#[allow(dead_code)]
fn default_handle() -> Handle {
    Handle::current()
}

pub fn canonicalize(path: &Path) -> Result<PathBuf> {
    if !path.exists() {
        return Err(FsError::InvalidInput);
    }
    dunce::canonicalize(path).map_err(Into::into)
}

// Copied from cargo
// https://github.com/rust-lang/cargo/blob/fede83ccf973457de319ba6fa0e36ead454d2e20/src/cargo/util/paths.rs#L61
pub fn normalize_path(path: &Path) -> PathBuf {
    let mut components = path.components().peekable();
    let mut ret = if let Some(c @ Component::Prefix(..)) = components.peek().cloned() {
        components.next();
        PathBuf::from(c.as_os_str())
    } else {
        PathBuf::new()
    };

    for component in components {
        match component {
            Component::Prefix(..) => unreachable!(),
            Component::RootDir => {
                ret.push(component.as_os_str());
            }
            Component::CurDir => {}
            Component::ParentDir => {
                ret.pop();
            }
            Component::Normal(c) => {
                ret.push(c);
            }
        }
    }
    ret
}

impl FileSystem {
    pub fn new(handle: Handle, root: impl Into<PathBuf>) -> Result<Self> {
        let root = canonicalize(&root.into())?;

        Ok(FileSystem { handle, root })
    }

    fn prepare_path(&self, path: &Path) -> Result<PathBuf> {
        let path = normalize_path(path);

        if matches!(path.components().next(), Some(Component::Prefix(..))) {
            return Err(FsError::InvalidInput);
        }

        if self.root != Path::new("/") && path.starts_with(&self.root) {
            return Err(FsError::InvalidInput);
        }

        let path = path.strip_prefix("/").unwrap_or(&path);
        let path = self.root.join(path);

        debug_assert!(path.starts_with(&self.root));
        Ok(path)
    }
}

impl crate::FileSystem for FileSystem {
    fn readlink(&self, path: &Path) -> Result<PathBuf> {
        let path = self.prepare_path(path)?;

        fs::read_link(path).map_err(Into::into)
    }

    fn read_dir(&self, path: &Path) -> Result<ReadDir> {
        let path = self.prepare_path(path)?;

        let read_dir = fs::read_dir(path)?;
        let mut data = read_dir
            .map(|entry| {
                let entry = entry?;

                let path = entry
                    .path()
                    .strip_prefix(&self.root)
                    .map_err(|_| FsError::InvalidData)?
                    .to_owned();
                let path = Path::new("/").join(path);

                let metadata = entry.metadata()?;

                Ok(DirEntry {
                    path,
                    metadata: Ok(metadata.try_into()?),
                })
            })
            .collect::<std::result::Result<Vec<DirEntry>, io::Error>>()
            .map_err::<FsError, _>(Into::into)?;
        data.sort_by(|a, b| a.path.file_name().cmp(&b.path.file_name()));
        Ok(ReadDir::new(data))
    }

    fn create_dir(&self, path: &Path) -> Result<()> {
        let path = self.prepare_path(path)?;

        if path.parent().is_none() {
            return Err(FsError::BaseNotDirectory);
        }

        fs::create_dir(path).map_err(Into::into)
    }

    fn remove_dir(&self, path: &Path) -> Result<()> {
        let path = self.prepare_path(path)?;

        if path.parent().is_none() {
            return Err(FsError::BaseNotDirectory);
        }

        // https://github.com/rust-lang/rust/issues/86442
        // DirectoryNotEmpty is not implemented consistently
        if path.is_dir()
            && fs::read_dir(&path)
                .map(|mut s| s.next().is_some())
                .unwrap_or(false)
        {
            return Err(FsError::DirectoryNotEmpty);
        }
        fs::remove_dir(path).map_err(Into::into)
    }

    fn rename<'a>(&'a self, from: &'a Path, to: &'a Path) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            use filetime::{FileTime, set_file_mtime};
            let norm_from = normalize_path(from);
            let norm_to = normalize_path(to);

            if norm_from.parent().is_none() {
                return Err(FsError::BaseNotDirectory);
            }
            if norm_to.parent().is_none() {
                return Err(FsError::BaseNotDirectory);
            }

            let from = self.prepare_path(from)?;
            let to = self.prepare_path(to)?;

            if !from.exists() {
                return Err(FsError::EntryNotFound);
            }
            let from_parent = from.parent().unwrap();
            let to_parent = to.parent().unwrap();
            if !from_parent.exists() {
                return Err(FsError::EntryNotFound);
            }
            if !to_parent.exists() {
                return Err(FsError::EntryNotFound);
            }
            let result = if from_parent != to_parent {
                let _ = std::fs::create_dir_all(to_parent);
                if from.is_dir() {
                    fs_extra::move_items(
                        &[&from],
                        &to,
                        &fs_extra::dir::CopyOptions {
                            copy_inside: true,
                            ..Default::default()
                        },
                    )
                    .map(|_| ())
                    .map_err(|_| FsError::UnknownError)?;
                    let _ = fs_extra::remove_items(&[&from]);
                    Ok(())
                } else {
                    fs::copy(&from, &to).map(|_| ()).map_err(FsError::from)?;
                    fs::remove_file(&from).map(|_| ()).map_err(Into::into)
                }
            } else {
                fs::rename(&from, &to).map_err(Into::into)
            };
            let _ = set_file_mtime(&to, FileTime::now()).map(|_| ());
            result
        })
    }

    fn remove_file(&self, path: &Path) -> Result<()> {
        let path = self.prepare_path(path)?;

        if path.parent().is_none() {
            return Err(FsError::BaseNotDirectory);
        }

        fs::remove_file(path).map_err(Into::into)
    }

    fn open_dir(&self, path: &Path) -> Result<Box<dyn VirtualDirectory + Send + Sync>> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;

            let host_path = self.prepare_path(path)?;
            let file = fs::OpenOptions::new()
                .read(true)
                // O_DIRECTORY rejects non-directories while retaining a real
                // read descriptor that supports fsync (unlike Linux O_PATH).
                .custom_flags(libc::O_DIRECTORY)
                .open(&host_path)?;
            Ok(Box::new(Directory { file }))
        }

        #[cfg(not(unix))]
        {
            let _ = path;
            Err(FsError::Unsupported)
        }
    }

    fn new_open_options(&self) -> OpenOptions<'_> {
        OpenOptions::new(self)
    }

    fn metadata(&self, path: &Path) -> Result<Metadata> {
        let path = self.prepare_path(path)?;

        fs::metadata(path)
            .and_then(TryInto::try_into)
            .map_err(Into::into)
    }

    fn symlink_metadata(&self, path: &Path) -> Result<Metadata> {
        let path = self.prepare_path(path)?;

        fs::symlink_metadata(path)
            .and_then(TryInto::try_into)
            .map_err(Into::into)
    }
}

#[cfg(unix)]
#[derive(Debug)]
struct Directory {
    file: fs::File,
}

#[cfg(unix)]
impl VirtualDirectory for Directory {
    fn sync_all_to_disk(&self) -> BoxFuture<'_, io::Result<()>> {
        Box::pin(async move { host_sync_all(&self.file) })
    }

    fn has_blocking_sync_all_to_disk(&self) -> bool {
        true
    }

    fn sync_all_to_disk_blocking(&self) -> io::Result<()> {
        host_sync_all(&self.file)
    }
}

impl TryInto<Metadata> for std::fs::Metadata {
    type Error = io::Error;

    fn try_into(self) -> std::result::Result<Metadata, Self::Error> {
        let filetype = self.file_type();
        let (char_device, block_device, socket, fifo) = {
            #[cfg(unix)]
            {
                use std::os::unix::fs::FileTypeExt;
                (
                    filetype.is_char_device(),
                    filetype.is_block_device(),
                    filetype.is_socket(),
                    filetype.is_fifo(),
                )
            }
            #[cfg(not(unix))]
            {
                (false, false, false, false)
            }
        };

        Ok(Metadata {
            ft: FileType {
                dir: filetype.is_dir(),
                file: filetype.is_file(),
                symlink: filetype.is_symlink(),
                char_device,
                block_device,
                socket,
                fifo,
            },
            accessed: self
                .accessed()
                .and_then(|time| time.duration_since(UNIX_EPOCH).map_err(io::Error::other))
                .map_or(0, |time| time.as_nanos() as u64),
            created: self
                .created()
                .and_then(|time| time.duration_since(UNIX_EPOCH).map_err(io::Error::other))
                .map_or(0, |time| time.as_nanos() as u64),
            modified: self
                .modified()
                .and_then(|time| time.duration_since(UNIX_EPOCH).map_err(io::Error::other))
                .map_or(0, |time| time.as_nanos() as u64),
            len: self.len(),
        })
    }
}

impl crate::FileOpener for FileSystem {
    fn open(
        &self,
        path: &Path,
        conf: &OpenOptionsConfig,
    ) -> Result<Box<dyn VirtualFile + Send + Sync + 'static>> {
        let path = self.prepare_path(path)?;

        // TODO: handle create implying write, etc.
        let read = conf.read();
        let write = conf.write();

        // according to Rust's stdlib, specifying both truncate and append is nonsensical,
        // and it will return an error if we try to open a file with both flags set.
        // in order to prevent this, and stay compatible with native binaries, we just ignore
        // the append flag if truncate is set. the rationale behind this decision is that
        // truncate is going to be applied first and append is going to be ignored anyway.
        let append = if conf.truncate { false } else { conf.append() };

        let mut oo = fs::OpenOptions::new();
        let (sync, data_sync) = apply_sync_open_options(&mut oo, conf.sync(), conf.data_sync());
        oo.read(conf.read())
            .write(conf.write())
            .create_new(conf.create_new())
            .create(conf.create())
            .append(append)
            .truncate(conf.truncate())
            .open(&path)
            .map_err(Into::into)
            .map(|file| {
                Box::new(File::new(
                    self.handle.clone(),
                    file,
                    path.to_owned(),
                    read,
                    write,
                    append,
                    sync,
                    data_sync,
                )) as Box<dyn VirtualFile + Send + Sync + 'static>
            })
    }
}

#[cfg(unix)]
fn apply_sync_open_options(
    options: &mut fs::OpenOptions,
    sync: bool,
    data_sync: bool,
) -> (bool, bool) {
    use std::os::unix::fs::OpenOptionsExt;

    let mut flags = 0;
    if sync {
        flags |= libc::O_SYNC;
    } else if data_sync {
        flags |= libc::O_DSYNC;
    }
    if flags != 0 {
        options.custom_flags(flags);
    }
    (sync, !sync && data_sync)
}

#[cfg(not(unix))]
fn apply_sync_open_options(
    _options: &mut fs::OpenOptions,
    _sync: bool,
    _data_sync: bool,
) -> (bool, bool) {
    (false, false)
}

/// A thin wrapper around `std::fs::File`
#[derive(Debug)]
#[cfg_attr(feature = "enable-serde", derive(Serialize))]
pub struct File {
    #[cfg_attr(feature = "enable-serde", serde(skip, default = "default_handle"))]
    handle: Handle,
    #[cfg_attr(feature = "enable-serde", serde(skip))]
    inner: Option<tfs::File>,
    #[cfg_attr(feature = "enable-serde", serde(skip_serializing))]
    inner_std: fs::File,
    pub host_path: PathBuf,
    sync: bool,
    data_sync: bool,
    flags: u16,
}

#[cfg(feature = "enable-serde")]
impl<'de> Deserialize<'de> for File {
    fn deserialize<D>(deserializer: D) -> std::result::Result<File, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(field_identifier, rename_all = "snake_case")]
        enum Field {
            HostPath,
            Flags,
        }

        struct FileVisitor;

        impl<'de> de::Visitor<'de> for FileVisitor {
            type Value = File;

            fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
                formatter.write_str("struct File")
            }

            fn visit_seq<V>(self, mut seq: V) -> std::result::Result<Self::Value, V::Error>
            where
                V: de::SeqAccess<'de>,
            {
                let host_path = seq
                    .next_element()?
                    .ok_or_else(|| de::Error::invalid_length(0, &self))?;
                let flags = seq
                    .next_element()?
                    .ok_or_else(|| de::Error::invalid_length(1, &self))?;
                let read = flags & File::READ != 0;
                let write = flags & File::WRITE != 0;
                let append = flags & File::APPEND != 0;
                let sync = flags & File::SYNC != 0;
                let data_sync = flags & File::DATA_SYNC != 0;
                let mut open_options = fs::OpenOptions::new();
                let (sync, data_sync) = apply_sync_open_options(&mut open_options, sync, data_sync);
                let inner = open_options
                    .read(read)
                    .write(write)
                    .append(append)
                    .open(&host_path)
                    .map_err(|_| de::Error::custom("Could not open file on this system"))?;
                Ok(File {
                    handle: Handle::current(),
                    inner: None,
                    inner_std: inner,
                    host_path,
                    sync,
                    data_sync,
                    flags,
                })
            }

            fn visit_map<V>(self, mut map: V) -> std::result::Result<Self::Value, V::Error>
            where
                V: de::MapAccess<'de>,
            {
                let mut host_path = None;
                let mut flags = None;
                while let Some(key) = map.next_key()? {
                    match key {
                        Field::HostPath => {
                            if host_path.is_some() {
                                return Err(de::Error::duplicate_field("host_path"));
                            }
                            host_path = Some(map.next_value()?);
                        }
                        Field::Flags => {
                            if flags.is_some() {
                                return Err(de::Error::duplicate_field("flags"));
                            }
                            flags = Some(map.next_value()?);
                        }
                    }
                }
                let host_path = host_path.ok_or_else(|| de::Error::missing_field("host_path"))?;
                let flags = flags.ok_or_else(|| de::Error::missing_field("flags"))?;
                let read = flags & File::READ != 0;
                let write = flags & File::WRITE != 0;
                let append = flags & File::APPEND != 0;
                let sync = flags & File::SYNC != 0;
                let data_sync = flags & File::DATA_SYNC != 0;
                let mut open_options = fs::OpenOptions::new();
                let (sync, data_sync) = apply_sync_open_options(&mut open_options, sync, data_sync);
                let inner = open_options
                    .read(read)
                    .write(write)
                    .append(append)
                    .open(&host_path)
                    .map_err(|_| de::Error::custom("Could not open file on this system"))?;
                Ok(File {
                    handle: Handle::current(),
                    inner: None,
                    inner_std: inner,
                    host_path,
                    sync,
                    data_sync,
                    flags,
                })
            }
        }

        const FIELDS: &[&str] = &["host_path", "flags"];
        deserializer.deserialize_struct("File", FIELDS, FileVisitor)
    }
}

impl File {
    const READ: u16 = 1;
    const WRITE: u16 = 2;
    const APPEND: u16 = 4;
    const SYNC: u16 = 8;
    const DATA_SYNC: u16 = 16;

    /// creates a new host file from a `std::fs::File` and a path
    pub fn new(
        handle: Handle,
        file: fs::File,
        host_path: PathBuf,
        read: bool,
        write: bool,
        append: bool,
        sync: bool,
        data_sync: bool,
    ) -> Self {
        let mut _flags = 0;
        if read {
            _flags |= Self::READ;
        }

        if write {
            _flags |= Self::WRITE;
        }

        if append {
            _flags |= Self::APPEND;
        }

        if sync {
            _flags |= Self::SYNC;
        }

        if data_sync {
            _flags |= Self::DATA_SYNC;
        }

        Self {
            handle,
            inner_std: file,
            inner: None,
            host_path,
            sync,
            data_sync,
            flags: _flags,
        }
    }

    fn metadata(&self) -> std::fs::Metadata {
        // FIXME: no unwrap!
        self.inner_std.metadata().unwrap()
    }

    pub fn try_clone_std_file(&self) -> io::Result<fs::File> {
        self.inner_std.try_clone()
    }

    /// Materializes the Tokio view only for callers that actually use the
    /// asynchronous I/O traits. Most WASIX host-file operations use the
    /// blocking/positioned fast paths and therefore need only one host fd.
    fn async_file(&mut self) -> io::Result<&mut tfs::File> {
        if self.inner.is_none() {
            self.inner = Some(tfs::File::from_std(self.inner_std.try_clone()?));
        }
        Ok(self.inner.as_mut().unwrap())
    }
}

#[cfg(target_os = "linux")]
fn host_file_advise(file: &fs::File, offset: u64, len: u64, advice: FileAdvice) -> io::Result<()> {
    use std::os::fd::AsRawFd;

    let range_error = || io::Error::from_raw_os_error(libc::EOVERFLOW);
    let _end = offset.checked_add(len).ok_or_else(range_error)?;
    let offset: libc::off_t = offset.try_into().map_err(|_| range_error())?;
    let len: libc::off_t = len.try_into().map_err(|_| range_error())?;
    let advice = match advice {
        FileAdvice::Normal => libc::POSIX_FADV_NORMAL,
        FileAdvice::Sequential => libc::POSIX_FADV_SEQUENTIAL,
        FileAdvice::Random => libc::POSIX_FADV_RANDOM,
        FileAdvice::WillNeed => libc::POSIX_FADV_WILLNEED,
        FileAdvice::DontNeed => libc::POSIX_FADV_DONTNEED,
        FileAdvice::NoReuse => libc::POSIX_FADV_NOREUSE,
    };

    // Unlike most libc calls, posix_fadvise returns the errno value directly
    // and does not communicate failures through the thread-local errno slot.
    let result = unsafe { libc::posix_fadvise(file.as_raw_fd(), offset, len, advice) };
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(result))
    }
}

#[cfg(not(target_os = "linux"))]
fn host_file_advise(
    _file: &fs::File,
    _offset: u64,
    _len: u64,
    _advice: FileAdvice,
) -> io::Result<()> {
    Err(io::ErrorKind::Unsupported.into())
}

#[cfg(target_os = "linux")]
fn host_file_writeback_range(
    file: &fs::File,
    offset: u64,
    len: u64,
    flags: FileWritebackFlags,
) -> io::Result<()> {
    use std::os::fd::AsRawFd;

    let representation_error = || io::Error::from_raw_os_error(libc::EOVERFLOW);
    let invalid_range = || io::Error::from_raw_os_error(libc::EINVAL);
    let offset: libc::off64_t = offset.try_into().map_err(|_| representation_error())?;
    let len: libc::off64_t = len.try_into().map_err(|_| representation_error())?;

    // Linux requires a signed, representable exclusive end. A zero length
    // means from offset through EOF and therefore has no finite end to check.
    if len > 0 {
        let end = offset.checked_add(len).ok_or_else(invalid_range)?;
        let _end: libc::off64_t = end;
    }

    let mut host_flags = 0;
    if flags.contains(FileWritebackFlags::WAIT_BEFORE) {
        host_flags |= libc::SYNC_FILE_RANGE_WAIT_BEFORE;
    }
    if flags.contains(FileWritebackFlags::WRITE) {
        host_flags |= libc::SYNC_FILE_RANGE_WRITE;
    }
    if flags.contains(FileWritebackFlags::WAIT_AFTER) {
        host_flags |= libc::SYNC_FILE_RANGE_WAIT_AFTER;
    }

    let result = unsafe { libc::sync_file_range(file.as_raw_fd(), offset, len, host_flags) };
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(not(target_os = "linux"))]
fn host_file_writeback_range(
    _file: &fs::File,
    _offset: u64,
    _len: u64,
    _flags: FileWritebackFlags,
) -> io::Result<()> {
    Err(io::ErrorKind::Unsupported.into())
}

#[cfg(unix)]
fn positioned_read(file: &fs::File, buf: &mut [u8], offset: u64) -> io::Result<usize> {
    use std::os::unix::fs::FileExt;
    file.read_at(buf, offset)
}

#[cfg(unix)]
fn positioned_write(file: &fs::File, buf: &[u8], offset: u64) -> io::Result<usize> {
    use std::os::unix::fs::FileExt;
    file.write_at(buf, offset)
}

#[cfg(unix)]
fn positioned_write_vectored(
    file: &fs::File,
    bufs: &[io::IoSlice<'_>],
    offset: u64,
) -> io::Result<usize> {
    use std::os::unix::io::AsRawFd;

    let offset: libc::off_t = offset
        .try_into()
        .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    let iovcnt: libc::c_int = bufs
        .len()
        .try_into()
        .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    let raw_iov = bufs
        .iter()
        .map(|buf| {
            let bytes: &[u8] = buf;
            libc::iovec {
                iov_base: bytes.as_ptr() as *mut libc::c_void,
                iov_len: bytes.len(),
            }
        })
        .collect::<Vec<_>>();

    loop {
        let rc = unsafe { libc::pwritev(file.as_raw_fd(), raw_iov.as_ptr(), iovcnt, offset) };
        if rc >= 0 {
            return Ok(rc as usize);
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        return Err(err);
    }
}

const ZERO_WRITE_CHUNK_LEN: usize = 8192;
static ZERO_WRITE_CHUNK: [u8; ZERO_WRITE_CHUNK_LEN] = [0; ZERO_WRITE_CHUNK_LEN];

fn try_extend_with_zeroes(file: &fs::File, len: u64, offset: u64) -> io::Result<Option<usize>> {
    let written = usize::try_from(len).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    let end = offset
        .checked_add(len)
        .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;

    if len == 0 {
        return Ok(Some(0));
    }

    if offset >= file.metadata()?.len() {
        file.set_len(end)?;
        return Ok(Some(written));
    }

    Ok(None)
}

#[cfg(unix)]
fn host_iov_max() -> usize {
    static IOV_MAX: OnceLock<usize> = OnceLock::new();
    *IOV_MAX.get_or_init(|| {
        let max = unsafe { libc::sysconf(libc::_SC_IOV_MAX) };
        if max > 0 { max as usize } else { 1024 }
    })
}

#[cfg(unix)]
fn positioned_write_zeroes(file: &fs::File, len: u64, offset: u64) -> io::Result<usize> {
    if let Some(written) = try_extend_with_zeroes(file, len, offset)? {
        return Ok(written);
    }

    let mut written = 0usize;
    let mut remaining = len;
    let max_batch = host_iov_max().max(1) * ZERO_WRITE_CHUNK_LEN;

    while remaining > 0 {
        let batch_len = (remaining.min(max_batch as u64)) as usize;
        let full_chunks = batch_len / ZERO_WRITE_CHUNK_LEN;
        let tail = batch_len % ZERO_WRITE_CHUNK_LEN;
        let mut bufs = Vec::with_capacity(full_chunks + usize::from(tail > 0));
        for _ in 0..full_chunks {
            bufs.push(io::IoSlice::new(&ZERO_WRITE_CHUNK));
        }
        if tail > 0 {
            bufs.push(io::IoSlice::new(&ZERO_WRITE_CHUNK[..tail]));
        }

        let local = positioned_write_vectored(file, &bufs, offset + written as u64)?;
        if local == 0 {
            break;
        }
        written = written
            .checked_add(local)
            .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidData))?;
        if local < batch_len {
            break;
        }
        remaining -= local as u64;
    }

    Ok(written)
}

#[cfg(windows)]
fn positioned_read(file: &fs::File, buf: &mut [u8], offset: u64) -> io::Result<usize> {
    use std::os::windows::fs::FileExt;
    file.seek_read(buf, offset)
}

#[cfg(windows)]
fn positioned_write(file: &fs::File, buf: &[u8], offset: u64) -> io::Result<usize> {
    use std::os::windows::fs::FileExt;
    file.seek_write(buf, offset)
}

#[cfg(not(any(unix, windows)))]
fn positioned_read(file: &mut fs::File, buf: &mut [u8], offset: u64) -> io::Result<usize> {
    let cursor = file.stream_position()?;
    file.seek(io::SeekFrom::Start(offset))?;
    let read_result = file.read(buf);
    let restore_result = file.seek(io::SeekFrom::Start(cursor));

    match (read_result, restore_result) {
        (Ok(read), Ok(_)) => Ok(read),
        (Err(err), _) => Err(err),
        (Ok(_), Err(err)) => Err(err),
    }
}

#[cfg(not(any(unix, windows)))]
fn positioned_write(file: &mut fs::File, buf: &[u8], offset: u64) -> io::Result<usize> {
    let cursor = file.stream_position()?;
    file.seek(io::SeekFrom::Start(offset))?;
    let write_result = file.write(buf);
    let restore_result = file.seek(io::SeekFrom::Start(cursor));

    match (write_result, restore_result) {
        (Ok(written), Ok(_)) => Ok(written),
        (Err(err), _) => Err(err),
        (Ok(_), Err(err)) => Err(err),
    }
}

#[cfg(not(unix))]
fn positioned_write_zeroes(file: &mut fs::File, len: u64, offset: u64) -> io::Result<usize> {
    if let Some(written) = try_extend_with_zeroes(file, len, offset)? {
        return Ok(written);
    }

    let mut written = 0usize;
    while (written as u64) < len {
        let remaining = (len - written as u64) as usize;
        let local_len = remaining.min(ZERO_WRITE_CHUNK_LEN);
        let local = positioned_write(
            file,
            &ZERO_WRITE_CHUNK[..local_len],
            offset + written as u64,
        )?;
        if local == 0 {
            break;
        }
        written = written
            .checked_add(local)
            .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidData))?;
        if local < local_len {
            break;
        }
    }
    Ok(written)
}

#[cfg(unix)]
fn cvt_sync_result(mut sync: impl FnMut() -> libc::c_int) -> io::Result<()> {
    loop {
        if sync() == 0 {
            return Ok(());
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        return Err(err);
    }
}

#[cfg(unix)]
fn host_sync_all(file: &fs::File) -> io::Result<()> {
    use std::os::unix::io::AsRawFd;

    cvt_sync_result(|| unsafe { libc::fsync(file.as_raw_fd()) })
}

#[cfg(any(
    target_os = "android",
    target_os = "freebsd",
    target_os = "fuchsia",
    target_os = "hurd",
    target_os = "linux",
    target_os = "netbsd",
    target_os = "nto",
    target_os = "openbsd",
))]
fn host_sync_data(file: &fs::File) -> io::Result<()> {
    use std::os::unix::io::AsRawFd;

    cvt_sync_result(|| unsafe { libc::fdatasync(file.as_raw_fd()) })
}

#[cfg(target_vendor = "apple")]
fn host_sync_data(file: &fs::File) -> io::Result<()> {
    use std::os::unix::io::AsRawFd;

    unsafe extern "C" {
        fn fdatasync(fd: libc::c_int) -> libc::c_int;
    }

    cvt_sync_result(|| unsafe { fdatasync(file.as_raw_fd()) })
}

#[cfg(all(
    unix,
    not(any(
        target_os = "android",
        target_os = "freebsd",
        target_os = "fuchsia",
        target_os = "hurd",
        target_os = "linux",
        target_os = "netbsd",
        target_os = "nto",
        target_os = "openbsd",
        target_vendor = "apple",
    ))
))]
fn host_sync_data(file: &fs::File) -> io::Result<()> {
    host_sync_all(file)
}

#[cfg(not(unix))]
fn host_sync_all(file: &fs::File) -> io::Result<()> {
    file.sync_all()
}

#[cfg(not(unix))]
fn host_sync_data(file: &fs::File) -> io::Result<()> {
    file.sync_data()
}

//#[cfg_attr(feature = "enable-serde", typetag::serde)]
#[async_trait::async_trait]
impl VirtualFile for File {
    fn last_accessed(&self) -> u64 {
        self.metadata()
            .accessed()
            .ok()
            .and_then(|ct| ct.duration_since(SystemTime::UNIX_EPOCH).ok())
            .map(|ct| ct.as_nanos() as u64)
            .unwrap_or(0)
    }

    fn last_modified(&self) -> u64 {
        self.metadata()
            .modified()
            .ok()
            .and_then(|ct| ct.duration_since(SystemTime::UNIX_EPOCH).ok())
            .map(|ct| ct.as_nanos() as u64)
            .unwrap_or(0)
    }

    fn created_time(&self) -> u64 {
        self.metadata()
            .created()
            .ok()
            .and_then(|ct| ct.duration_since(SystemTime::UNIX_EPOCH).ok())
            .map(|ct| ct.as_nanos() as u64)
            .unwrap_or(0)
    }

    fn set_times(&mut self, atime: Option<u64>, mtime: Option<u64>) -> crate::Result<()> {
        let atime = atime.map(|t| filetime::FileTime::from_unix_time(t as i64, 0));
        let mtime = mtime.map(|t| filetime::FileTime::from_unix_time(t as i64, 0));

        filetime::set_file_handle_times(&self.inner_std, atime, mtime)
            .map_err(|_| crate::FsError::IOError)
    }

    fn size(&self) -> u64 {
        self.metadata().len()
    }

    fn set_len(&mut self, new_size: u64) -> crate::Result<()> {
        fs::File::set_len(&self.inner_std, new_size).map_err(Into::into)
    }

    fn unlink(&mut self) -> Result<()> {
        fs::remove_file(&self.host_path).map_err(Into::into)
    }

    fn get_special_fd(&self) -> Option<u32> {
        None
    }

    fn open_read(&self) -> Option<bool> {
        Some(self.flags & Self::READ != 0)
    }

    fn open_write(&self) -> Option<bool> {
        Some(self.flags & (Self::WRITE | Self::APPEND) != 0)
    }

    fn poll_read_ready(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<usize>> {
        let cursor = match self.inner_std.stream_position() {
            Ok(a) => a,
            Err(err) => return Poll::Ready(Err(err)),
        };
        let end = match self.inner_std.seek(io::SeekFrom::End(0)) {
            Ok(a) => a,
            Err(err) => return Poll::Ready(Err(err)),
        };
        let _ = self.inner_std.seek(io::SeekFrom::Start(cursor));

        let remaining = end - cursor;
        Poll::Ready(Ok(remaining as usize))
    }

    fn poll_write_ready(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<usize>> {
        Poll::Ready(Ok(8192))
    }

    fn has_blocking_seek(&self) -> bool {
        true
    }

    fn seek_blocking(&mut self, pos: io::SeekFrom) -> io::Result<u64> {
        std::io::Seek::seek(&mut self.inner_std, pos)
    }

    fn has_blocking_read(&self) -> bool {
        true
    }

    fn read_blocking(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        std::io::Read::read(&mut self.inner_std, buf)
    }

    fn has_blocking_read_at(&self) -> bool {
        true
    }

    fn read_at_blocking(&mut self, buf: &mut [u8], offset: u64) -> io::Result<usize> {
        #[cfg(any(unix, windows))]
        {
            positioned_read(&self.inner_std, buf, offset)
        }
        #[cfg(not(any(unix, windows)))]
        {
            positioned_read(&mut self.inner_std, buf, offset)
        }
    }

    fn has_blocking_read_at_shared(&self) -> bool {
        cfg!(any(unix, windows))
    }

    fn read_at_blocking_shared(&self, buf: &mut [u8], offset: u64) -> io::Result<usize> {
        #[cfg(any(unix, windows))]
        {
            positioned_read(&self.inner_std, buf, offset)
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = buf;
            let _ = offset;
            Err(io::ErrorKind::Unsupported.into())
        }
    }

    fn has_blocking_write(&self) -> bool {
        true
    }

    fn write_blocking(&mut self, buf: &[u8]) -> io::Result<usize> {
        std::io::Write::write(&mut self.inner_std, buf)
    }

    fn write_at<'a>(&'a mut self, buf: &'a [u8], offset: u64) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(async move {
            #[cfg(any(unix, windows))]
            {
                positioned_write(&self.inner_std, buf, offset)
            }
            #[cfg(not(any(unix, windows)))]
            {
                positioned_write(&mut self.inner_std, buf, offset)
            }
        })
    }

    fn has_blocking_write_at(&self) -> bool {
        true
    }

    fn write_at_blocking(&mut self, buf: &[u8], offset: u64) -> io::Result<usize> {
        #[cfg(any(unix, windows))]
        {
            positioned_write(&self.inner_std, buf, offset)
        }
        #[cfg(not(any(unix, windows)))]
        {
            positioned_write(&mut self.inner_std, buf, offset)
        }
    }

    fn has_blocking_write_at_shared(&self) -> bool {
        cfg!(any(unix, windows))
    }

    fn write_at_blocking_shared(&self, buf: &[u8], offset: u64) -> io::Result<usize> {
        #[cfg(any(unix, windows))]
        {
            positioned_write(&self.inner_std, buf, offset)
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = buf;
            let _ = offset;
            Err(io::ErrorKind::Unsupported.into())
        }
    }

    fn has_blocking_write_vectored_at(&self) -> bool {
        cfg!(unix)
    }

    fn write_vectored_at_blocking(
        &mut self,
        bufs: &[io::IoSlice<'_>],
        offset: u64,
    ) -> io::Result<usize> {
        #[cfg(unix)]
        {
            positioned_write_vectored(&self.inner_std, bufs, offset)
        }
        #[cfg(not(unix))]
        {
            let _ = bufs;
            let _ = offset;
            Err(io::ErrorKind::Unsupported.into())
        }
    }

    fn has_blocking_write_vectored_at_shared(&self) -> bool {
        cfg!(unix)
    }

    fn write_vectored_at_blocking_shared(
        &self,
        bufs: &[io::IoSlice<'_>],
        offset: u64,
    ) -> io::Result<usize> {
        #[cfg(unix)]
        {
            positioned_write_vectored(&self.inner_std, bufs, offset)
        }
        #[cfg(not(unix))]
        {
            let _ = bufs;
            let _ = offset;
            Err(io::ErrorKind::Unsupported.into())
        }
    }

    fn has_blocking_write_zeroes_at(&self) -> bool {
        true
    }

    fn write_zeroes_at_blocking(&mut self, len: u64, offset: u64) -> io::Result<usize> {
        #[cfg(unix)]
        {
            positioned_write_zeroes(&self.inner_std, len, offset)
        }
        #[cfg(not(unix))]
        {
            positioned_write_zeroes(&mut self.inner_std, len, offset)
        }
    }

    fn has_blocking_write_zeroes_at_shared(&self) -> bool {
        cfg!(unix)
    }

    fn write_zeroes_at_blocking_shared(&self, len: u64, offset: u64) -> io::Result<usize> {
        #[cfg(unix)]
        {
            positioned_write_zeroes(&self.inner_std, len, offset)
        }
        #[cfg(not(unix))]
        {
            let _ = len;
            let _ = offset;
            Err(io::ErrorKind::Unsupported.into())
        }
    }

    fn sync_data_to_disk(&mut self) -> BoxFuture<'_, io::Result<()>> {
        Box::pin(async move { host_sync_data(&self.inner_std) })
    }

    fn sync_all_to_disk(&mut self) -> BoxFuture<'_, io::Result<()>> {
        Box::pin(async move { host_sync_all(&self.inner_std) })
    }

    fn has_blocking_sync_data_to_disk(&self) -> bool {
        true
    }

    fn sync_data_to_disk_blocking(&mut self) -> io::Result<()> {
        host_sync_data(&self.inner_std)
    }

    fn has_blocking_sync_all_to_disk(&self) -> bool {
        true
    }

    fn sync_all_to_disk_blocking(&mut self) -> io::Result<()> {
        host_sync_all(&self.inner_std)
    }

    fn is_sync_on_write(&self, sync_metadata: bool) -> bool {
        if sync_metadata {
            self.sync
        } else {
            self.sync || self.data_sync
        }
    }

    fn advise(&self, offset: u64, len: u64, advice: FileAdvice) -> io::Result<()> {
        host_file_advise(&self.inner_std, offset, len, advice)
    }

    fn writeback_range(&self, offset: u64, len: u64, flags: FileWritebackFlags) -> io::Result<()> {
        host_file_writeback_range(&self.inner_std, offset, len, flags)
    }
}

impl AsyncRead for File {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        let handle = this.handle.clone();
        let _guard = Handle::try_current().map_err(|_| handle.enter());
        let inner = match this.async_file() {
            Ok(inner) => Pin::new(inner),
            Err(err) => return Poll::Ready(Err(err)),
        };
        inner.poll_read(cx, buf)
    }
}

impl AsyncWrite for File {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.as_mut().get_mut();
        let handle = this.handle.clone();
        let _guard = Handle::try_current().map_err(|_| handle.enter());
        let inner = match this.async_file() {
            Ok(inner) => Pin::new(inner),
            Err(err) => return Poll::Ready(Err(err)),
        };
        inner.poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        let handle = this.handle.clone();
        let _guard = Handle::try_current().map_err(|_| handle.enter());
        let inner = match this.async_file() {
            Ok(inner) => Pin::new(inner),
            Err(err) => return Poll::Ready(Err(err)),
        };
        inner.poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        let handle = this.handle.clone();
        let _guard = Handle::try_current().map_err(|_| handle.enter());
        let inner = match this.async_file() {
            Ok(inner) => Pin::new(inner),
            Err(err) => return Poll::Ready(Err(err)),
        };
        inner.poll_shutdown(cx)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.as_mut().get_mut();
        let handle = this.handle.clone();
        let _guard = Handle::try_current().map_err(|_| handle.enter());
        let inner = match this.async_file() {
            Ok(inner) => Pin::new(inner),
            Err(err) => return Poll::Ready(Err(err)),
        };
        inner.poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner
            .as_ref()
            .map(AsyncWrite::is_write_vectored)
            .unwrap_or(true)
    }
}

impl AsyncSeek for File {
    fn start_seek(mut self: Pin<&mut Self>, position: io::SeekFrom) -> io::Result<()> {
        let this = self.as_mut().get_mut();
        let handle = this.handle.clone();
        let _guard = Handle::try_current().map_err(|_| handle.enter());
        let inner = Pin::new(this.async_file()?);
        inner.start_seek(position)
    }

    fn poll_complete(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<u64>> {
        let this = self.as_mut().get_mut();
        let handle = this.handle.clone();
        let _guard = Handle::try_current().map_err(|_| handle.enter());
        let inner = match this.async_file() {
            Ok(inner) => Pin::new(inner),
            Err(err) => return Poll::Ready(Err(err)),
        };
        inner.poll_complete(cx)
    }
}

impl Drop for File {
    fn drop(&mut self) {
        tracing::trace!(?self.host_path, "Closing host file");
    }
}

/// A wrapper type around Stdout that implements `VirtualFile`.
#[derive(Debug)]
#[cfg_attr(feature = "enable-serde", derive(Serialize, Deserialize))]
pub struct Stdout {
    #[cfg_attr(feature = "enable-serde", serde(skip, default = "default_handle"))]
    handle: Handle,
    #[cfg_attr(feature = "enable-serde", serde(skip, default = "default_stdout"))]
    inner: tokio::io::Stdout,
}
#[allow(dead_code)]
fn default_stdout() -> tokio::io::Stdout {
    tokio::io::stdout()
}
impl Default for Stdout {
    fn default() -> Self {
        Self {
            handle: Handle::current(),
            inner: tokio::io::stdout(),
        }
    }
}

/// Default size for write buffers.
///
/// Chosen to be both sufficiently large, and a multiple of the default page
/// size on most systems.
///
/// This value has limited meaning, since it is only used for buffer size hints,
/// and those hints are often ignored.
const DEFAULT_BUF_SIZE_HINT: usize = 8 * 1024;

//#[cfg_attr(feature = "enable-serde", typetag::serde)]
#[async_trait::async_trait]
impl VirtualFile for Stdout {
    fn last_accessed(&self) -> u64 {
        0
    }

    fn last_modified(&self) -> u64 {
        0
    }

    fn created_time(&self) -> u64 {
        0
    }

    fn size(&self) -> u64 {
        0
    }

    fn set_len(&mut self, _new_size: u64) -> crate::Result<()> {
        Ok(())
    }

    fn unlink(&mut self) -> Result<()> {
        Ok(())
    }

    fn get_special_fd(&self) -> Option<u32> {
        Some(1)
    }

    fn poll_read_ready(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<usize>> {
        Poll::Ready(Ok(0))
    }

    fn poll_write_ready(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<usize>> {
        Poll::Ready(Ok(DEFAULT_BUF_SIZE_HINT))
    }
}

impl AsyncRead for Stdout {
    fn poll_read(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        _buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Ready(Err(io::Error::other("can not read from stdout")))
    }
}

impl AsyncWrite for Stdout {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let _guard = Handle::try_current().map_err(|_| self.handle.enter());
        let inner = Pin::new(&mut self.inner);
        inner.poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let _guard = Handle::try_current().map_err(|_| self.handle.enter());
        let inner = Pin::new(&mut self.inner);
        inner.poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let _guard = Handle::try_current().map_err(|_| self.handle.enter());
        let inner = Pin::new(&mut self.inner);
        inner.poll_shutdown(cx)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let _guard = Handle::try_current().map_err(|_| self.handle.enter());
        let inner = Pin::new(&mut self.inner);
        inner.poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}

impl AsyncSeek for Stdout {
    fn start_seek(self: Pin<&mut Self>, _position: io::SeekFrom) -> io::Result<()> {
        Err(io::Error::other("can not seek stdout"))
    }

    fn poll_complete(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<u64>> {
        Poll::Ready(Err(io::Error::other("can not seek stdout")))
    }
}

/// A wrapper type around Stderr that implements `VirtualFile`.
#[derive(Debug)]
#[cfg_attr(feature = "enable-serde", derive(Serialize, Deserialize))]
pub struct Stderr {
    #[cfg_attr(feature = "enable-serde", serde(skip, default = "default_handle"))]
    handle: Handle,
    #[cfg_attr(feature = "enable-serde", serde(skip, default = "default_stderr"))]
    inner: tokio::io::Stderr,
}
#[allow(dead_code)]
fn default_stderr() -> tokio::io::Stderr {
    tokio::io::stderr()
}
impl Default for Stderr {
    fn default() -> Self {
        Self {
            handle: Handle::current(),
            inner: tokio::io::stderr(),
        }
    }
}

impl AsyncRead for Stderr {
    fn poll_read(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        _buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Ready(Err(io::Error::other("can not read from stderr")))
    }
}

impl AsyncWrite for Stderr {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let _guard = Handle::try_current().map_err(|_| self.handle.enter());
        let inner = Pin::new(&mut self.inner);
        inner.poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let _guard = Handle::try_current().map_err(|_| self.handle.enter());
        let inner = Pin::new(&mut self.inner);
        inner.poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let _guard = Handle::try_current().map_err(|_| self.handle.enter());
        let inner = Pin::new(&mut self.inner);
        inner.poll_shutdown(cx)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let _guard = Handle::try_current().map_err(|_| self.handle.enter());
        let inner = Pin::new(&mut self.inner);
        inner.poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}

impl AsyncSeek for Stderr {
    fn start_seek(self: Pin<&mut Self>, _position: io::SeekFrom) -> io::Result<()> {
        Err(io::Error::other("can not seek stderr"))
    }

    fn poll_complete(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<u64>> {
        Poll::Ready(Err(io::Error::other("can not seek stderr")))
    }
}

//#[cfg_attr(feature = "enable-serde", typetag::serde)]
#[async_trait::async_trait]
impl VirtualFile for Stderr {
    fn last_accessed(&self) -> u64 {
        0
    }

    fn last_modified(&self) -> u64 {
        0
    }

    fn created_time(&self) -> u64 {
        0
    }

    fn size(&self) -> u64 {
        0
    }

    fn set_len(&mut self, _new_size: u64) -> crate::Result<()> {
        Ok(())
    }

    fn unlink(&mut self) -> Result<()> {
        Ok(())
    }

    fn get_special_fd(&self) -> Option<u32> {
        Some(2)
    }

    fn poll_read_ready(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<usize>> {
        Poll::Ready(Ok(0))
    }

    fn poll_write_ready(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<usize>> {
        Poll::Ready(Ok(8192))
    }
}

/// A wrapper type around Stdin that implements `VirtualFile`.
#[derive(Debug)]
#[cfg_attr(feature = "enable-serde", derive(Serialize, Deserialize))]
pub struct Stdin {
    read_buffer: Arc<std::sync::Mutex<Option<Bytes>>>,
    #[cfg_attr(feature = "enable-serde", serde(skip, default = "default_handle"))]
    handle: Handle,
    #[cfg_attr(feature = "enable-serde", serde(skip, default = "default_stdin"))]
    inner: tokio::io::Stdin,
}
#[allow(dead_code)]
fn default_stdin() -> tokio::io::Stdin {
    tokio::io::stdin()
}
impl Default for Stdin {
    fn default() -> Self {
        Self {
            handle: Handle::current(),
            read_buffer: Arc::new(std::sync::Mutex::new(None)),
            inner: tokio::io::stdin(),
        }
    }
}

impl AsyncRead for Stdin {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let max_size = buf.remaining();
        {
            let mut read_buffer = self.read_buffer.lock().unwrap();
            if let Some(read_buffer) = read_buffer.as_mut() {
                let buf_len = read_buffer.len();
                if buf_len > 0 {
                    let read = buf_len.min(max_size);
                    buf.put_slice(&read_buffer[..read]);
                    read_buffer.advance(read);
                    return Poll::Ready(Ok(()));
                }
            }
        }

        let _guard = Handle::try_current().map_err(|_| self.handle.enter());
        let inner = Pin::new(&mut self.inner);
        inner.poll_read(cx, buf)
    }
}

impl AsyncWrite for Stdin {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        _buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Ready(Err(io::Error::other("can not wrote to stdin")))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Err(io::Error::other("can not flush stdin")))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Err(io::Error::other("can not wrote to stdin")))
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        _bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Poll::Ready(Err(io::Error::other("can not wrote to stdin")))
    }
}

impl AsyncSeek for Stdin {
    fn start_seek(self: Pin<&mut Self>, _position: io::SeekFrom) -> io::Result<()> {
        Err(io::Error::other("can not seek stdin"))
    }

    fn poll_complete(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<u64>> {
        Poll::Ready(Err(io::Error::other("can not seek stdin")))
    }
}

//#[cfg_attr(feature = "enable-serde", typetag::serde)]
#[async_trait::async_trait]
impl VirtualFile for Stdin {
    fn last_accessed(&self) -> u64 {
        0
    }
    fn last_modified(&self) -> u64 {
        0
    }
    fn created_time(&self) -> u64 {
        0
    }
    fn size(&self) -> u64 {
        0
    }
    fn set_len(&mut self, _new_size: u64) -> crate::Result<()> {
        Ok(())
    }
    fn unlink(&mut self) -> Result<()> {
        Ok(())
    }
    fn get_special_fd(&self) -> Option<u32> {
        Some(0)
    }
    fn poll_read_ready(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<usize>> {
        {
            let read_buffer = self.read_buffer.lock().unwrap();
            if let Some(read_buffer) = read_buffer.as_ref() {
                let buf_len = read_buffer.len();
                if buf_len > 0 {
                    return Poll::Ready(Ok(buf_len));
                }
            }
        }

        let _guard = Handle::try_current().map_err(|_| self.handle.enter());
        let inner = Pin::new(&mut self.inner);

        let mut buf = [0u8; 8192];
        let mut read_buf = ReadBuf::new(&mut buf[..]);
        match inner.poll_read(cx, &mut read_buf) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
            Poll::Ready(Ok(())) => {
                let buf = read_buf.filled();
                let buf_len = buf.len();

                let mut read_buffer = self.read_buffer.lock().unwrap();
                read_buffer.replace(Bytes::from(buf.to_vec()));
                Poll::Ready(Ok(buf_len))
            }
        }
    }
    fn poll_write_ready(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<usize>> {
        Poll::Ready(Ok(0))
    }
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;
    use tokio::runtime::Handle;

    use super::{File, FileSystem};
    use crate::AsyncSeekExt;
    use crate::FileSystem as FileSystemTrait;
    use crate::FsError;
    use crate::VirtualFile;
    use crate::{FileAdvice, FileWritebackFlags};
    use std::io::{IoSlice, SeekFrom};
    use std::path::Path;
    use std::sync::{Arc, Barrier};

    #[tokio::test]
    async fn host_file_defers_async_descriptor_until_async_io_is_requested() {
        let temp = TempDir::new().unwrap();
        let path = temp.path().join("lazy-async-file.txt");
        std::fs::write(&path, b"contents").unwrap();
        let std_file = std::fs::OpenOptions::new().read(true).open(&path).unwrap();

        let mut file = File::new(
            Handle::current(),
            std_file,
            path,
            true,
            false,
            false,
            false,
            false,
        );

        assert!(file.inner.is_none());
        file.async_file().unwrap();
        assert!(file.inner.is_some());
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn host_file_advice_uses_existing_descriptor_without_async_clone() {
        let temp = TempDir::new().unwrap();
        let path = temp.path().join("advice.txt");
        std::fs::write(&path, vec![0u8; 8192]).unwrap();
        let std_file = std::fs::OpenOptions::new().read(true).open(&path).unwrap();

        let file = File::new(
            Handle::current(),
            std_file,
            path,
            true,
            false,
            false,
            false,
            false,
        );

        assert!(file.inner.is_none());
        file.advise(0, 4096, FileAdvice::WillNeed).unwrap();
        file.advise(0, 4096, FileAdvice::DontNeed).unwrap();
        assert!(file.inner.is_none());
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn host_file_advice_rejects_unrepresentable_range_without_async_clone() {
        let temp = TempDir::new().unwrap();
        let path = temp.path().join("advice-overflow.txt");
        std::fs::write(&path, b"contents").unwrap();
        let std_file = std::fs::OpenOptions::new().read(true).open(&path).unwrap();

        let file = File::new(
            Handle::current(),
            std_file,
            path,
            true,
            false,
            false,
            false,
            false,
        );

        let beyond_off_t = (libc::off_t::MAX as u64) + 1;
        for (offset, len) in [(u64::MAX, 1), (beyond_off_t, 0), (0, beyond_off_t)] {
            let error = file.advise(offset, len, FileAdvice::WillNeed).unwrap_err();
            assert_eq!(error.raw_os_error(), Some(libc::EOVERFLOW));
        }
        assert!(file.inner.is_none());
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn host_file_advice_accepts_individually_representable_boundary_ranges() {
        let temp = TempDir::new().unwrap();
        let path = temp.path().join("advice-boundary.txt");
        std::fs::write(&path, b"contents").unwrap();
        let std_file = std::fs::OpenOptions::new().read(true).open(&path).unwrap();

        let file = File::new(
            Handle::current(),
            std_file,
            path,
            true,
            false,
            false,
            false,
            false,
        );

        let off_max = libc::off_t::MAX as u64;
        file.advise(off_max, 1, FileAdvice::WillNeed).unwrap();
        file.advise(off_max - 1, 3, FileAdvice::WillNeed).unwrap();
        assert!(file.inner.is_none());
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn host_file_range_writeback_uses_existing_descriptor_without_async_clone() {
        let temp = TempDir::new().unwrap();
        let path = temp.path().join("writeback.txt");
        std::fs::write(&path, vec![0u8; 8192]).unwrap();
        let std_file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .unwrap();

        let file = File::new(
            Handle::current(),
            std_file,
            path,
            true,
            true,
            false,
            false,
            false,
        );

        assert!(file.inner.is_none());
        file.writeback_range(0, 4096, FileWritebackFlags::WRITE)
            .unwrap();
        file.writeback_range(0, 0, FileWritebackFlags::empty())
            .unwrap();
        assert!(file.inner.is_none());
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn host_file_range_writeback_rejects_unrepresentable_ranges() {
        let temp = TempDir::new().unwrap();
        let path = temp.path().join("writeback-overflow.txt");
        std::fs::write(&path, b"contents").unwrap();
        let std_file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .unwrap();

        let file = File::new(
            Handle::current(),
            std_file,
            path,
            true,
            true,
            false,
            false,
            false,
        );

        let beyond_off_t = (libc::off64_t::MAX as u64) + 1;
        for (offset, len) in [(beyond_off_t, 0), (0, beyond_off_t)] {
            let error = file
                .writeback_range(offset, len, FileWritebackFlags::WRITE)
                .unwrap_err();
            assert_eq!(error.raw_os_error(), Some(libc::EOVERFLOW));
        }
        for (offset, len) in [
            (libc::off64_t::MAX as u64, 1),
            (libc::off64_t::MAX as u64 - 1, 2),
        ] {
            let error = file
                .writeback_range(offset, len, FileWritebackFlags::WRITE)
                .unwrap_err();
            assert_eq!(error.raw_os_error(), Some(libc::EINVAL));
        }
        assert!(file.inner.is_none());
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn host_file_range_writeback_accepts_maximum_finite_boundary() {
        let temp = TempDir::new().unwrap();
        let path = temp.path().join("writeback-boundary.txt");
        std::fs::write(&path, b"contents").unwrap();
        let std_file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .unwrap();

        let file = File::new(
            Handle::current(),
            std_file,
            path,
            true,
            true,
            false,
            false,
            false,
        );

        file.writeback_range(
            libc::off64_t::MAX as u64 - 1,
            1,
            FileWritebackFlags::empty(),
        )
        .unwrap();
        assert!(file.inner.is_none());
    }

    #[tokio::test]
    async fn test_new_filesystem() {
        let temp = TempDir::new().unwrap();
        std::fs::write(temp.path().join("foo2.txt"), b"").unwrap();

        let fs = FileSystem::new(Handle::current(), temp.path()).expect("get filesystem");
        assert!(
            fs.read_dir(Path::new("/")).is_ok(),
            "NativeFS can read root"
        );
        assert!(
            fs.new_open_options()
                .read(true)
                .open(Path::new("/foo2.txt"))
                .is_ok(),
            "created foo2.txt"
        );
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn host_directory_sync_retains_identity_after_rename() {
        let temp = TempDir::new().unwrap();
        let original = temp.path().join("original");
        let renamed = temp.path().join("renamed");
        std::fs::create_dir(&original).unwrap();

        let fs = FileSystem::new(Handle::current(), temp.path()).expect("get filesystem");
        let directory = fs.open_dir(Path::new("/original")).unwrap();
        assert!(directory.has_blocking_sync_all_to_disk());

        std::fs::rename(&original, &renamed).unwrap();
        assert!(!original.exists());

        // A path-reopen implementation would fail here. The retained host
        // descriptor continues to refer to the directory opened above.
        directory.sync_all_to_disk_blocking().unwrap();
        directory.sync_all_to_disk().await.unwrap();
    }

    #[tokio::test]
    async fn host_file_write_at_preserves_cursor_and_syncs() {
        let temp = TempDir::new().unwrap();
        let path = temp.path().join("foo.txt");
        std::fs::write(&path, b"abcdef").unwrap();

        let fs = FileSystem::new(Handle::current(), temp.path()).expect("get filesystem");
        let mut file = fs
            .new_open_options()
            .read(true)
            .write(true)
            .open(Path::new("/foo.txt"))
            .expect("open file");

        file.seek(SeekFrom::Start(3)).await.unwrap();
        assert_eq!(file.write_at(b"XY", 1).await.unwrap(), 2);
        assert_eq!(file.seek(SeekFrom::Current(0)).await.unwrap(), 3);
        assert!(file.has_blocking_read_at());
        let mut read_buf = [0; 2];
        assert_eq!(file.read_at_blocking(&mut read_buf, 1).unwrap(), 2);
        assert_eq!(&read_buf, b"XY");
        assert_eq!(file.seek(SeekFrom::Current(0)).await.unwrap(), 3);
        assert!(file.has_blocking_read_at_shared());
        let mut shared_read_buf = [0; 2];
        assert_eq!(
            file.read_at_blocking_shared(&mut shared_read_buf, 1)
                .unwrap(),
            2
        );
        assert_eq!(&shared_read_buf, b"XY");
        assert_eq!(file.seek(SeekFrom::Current(0)).await.unwrap(), 3);
        assert!(file.has_blocking_read());
        file.seek_blocking(SeekFrom::Start(0)).unwrap();
        let mut read_buf = [0; 1];
        assert_eq!(file.read_blocking(&mut read_buf).unwrap(), 1);
        assert_eq!(&read_buf, b"a");
        file.seek_blocking(SeekFrom::Start(3)).unwrap();
        assert!(file.has_blocking_write_at());
        assert_eq!(file.write_at_blocking(b"ZZ", 4).unwrap(), 2);
        assert_eq!(file.seek(SeekFrom::Current(0)).await.unwrap(), 3);
        assert!(file.has_blocking_write_at_shared());
        assert_eq!(file.write_at_blocking_shared(b"QQ", 4).unwrap(), 2);
        assert_eq!(file.seek(SeekFrom::Current(0)).await.unwrap(), 3);
        assert!(file.has_blocking_write_vectored_at());
        let bufs = [IoSlice::new(b"12"), IoSlice::new(b"34")];
        assert_eq!(file.write_vectored_at_blocking(&bufs, 1).unwrap(), 4);
        assert_eq!(file.seek(SeekFrom::Current(0)).await.unwrap(), 3);
        assert!(file.has_blocking_write_vectored_at_shared());
        let bufs = [IoSlice::new(b"56"), IoSlice::new(b"78")];
        assert_eq!(file.write_vectored_at_blocking_shared(&bufs, 1).unwrap(), 4);
        assert_eq!(file.seek(SeekFrom::Current(0)).await.unwrap(), 3);
        assert!(file.has_blocking_write_zeroes_at());
        assert_eq!(file.write_zeroes_at_blocking(2, 2).unwrap(), 2);
        assert_eq!(file.seek(SeekFrom::Current(0)).await.unwrap(), 3);
        assert!(file.has_blocking_write_zeroes_at_shared());
        assert_eq!(file.write_zeroes_at_blocking_shared(2, 2).unwrap(), 2);
        assert_eq!(file.seek(SeekFrom::Current(0)).await.unwrap(), 3);
        assert!(file.has_blocking_seek());
        assert!(file.has_blocking_write());
        assert_eq!(file.seek_blocking(SeekFrom::Start(3)).unwrap(), 3);
        assert_eq!(file.write_blocking(b"Y").unwrap(), 1);
        assert_eq!(file.seek(SeekFrom::Current(0)).await.unwrap(), 4);
        assert!(file.has_blocking_sync_data_to_disk());
        assert!(file.has_blocking_sync_all_to_disk());
        file.sync_data_to_disk_blocking().unwrap();
        file.sync_all_to_disk_blocking().unwrap();
        file.sync_data_to_disk().await.unwrap();
        file.sync_all_to_disk().await.unwrap();
        assert_eq!(file.write_zeroes_at_blocking(3, 6).unwrap(), 3);
        assert_eq!(file.seek(SeekFrom::Current(0)).await.unwrap(), 4);

        drop(file);
        assert_eq!(std::fs::read(path).unwrap(), b"a5\0Y8Q\0\0\0");
    }

    #[cfg(any(unix, windows))]
    #[tokio::test]
    async fn host_file_shared_positioned_reads_are_concurrent_and_cursor_invariant() {
        let temp = TempDir::new().unwrap();
        let path = temp.path().join("shared-positioned-read.txt");
        let contents = b"0123456789abcdefghijklmnopqrstuv";
        std::fs::write(&path, contents).unwrap();

        let fs = FileSystem::new(Handle::current(), temp.path()).expect("get filesystem");
        let mut file = fs
            .new_open_options()
            .read(true)
            .open(Path::new("/shared-positioned-read.txt"))
            .expect("open file");
        file.seek_blocking(SeekFrom::Start(7)).unwrap();
        assert!(file.has_blocking_read_at_shared());

        let file = Arc::new(file);
        let barrier = Arc::new(Barrier::new(4));
        let readers = [(0_u64, b"0123"), (8, b"89ab"), (16, b"ghij"), (24, b"opqr")]
            .into_iter()
            .map(|(offset, expected)| {
                let file = file.clone();
                let barrier = barrier.clone();
                std::thread::spawn(move || {
                    barrier.wait();
                    for _ in 0..256 {
                        let mut buf = [0_u8; 4];
                        assert_eq!(
                            file.read_at_blocking_shared(&mut buf, offset).unwrap(),
                            buf.len()
                        );
                        assert_eq!(&buf, expected);
                    }
                })
            })
            .collect::<Vec<_>>();

        for reader in readers {
            reader.join().unwrap();
        }
        let mut file = Arc::try_unwrap(file).expect("reader retained the host file");
        assert_eq!(file.seek_blocking(SeekFrom::Current(0)).unwrap(), 7);
    }

    #[tokio::test]
    async fn host_file_reports_native_sync_open_modes() {
        let temp = TempDir::new().unwrap();
        std::fs::write(temp.path().join("foo.txt"), b"").unwrap();

        let fs = FileSystem::new(Handle::current(), temp.path()).expect("get filesystem");
        let data_sync_file = fs
            .new_open_options()
            .write(true)
            .data_sync(true)
            .open(Path::new("/foo.txt"))
            .expect("open data-sync file");
        assert!(data_sync_file.is_sync_on_write(false));
        assert!(!data_sync_file.is_sync_on_write(true));

        let sync_file = fs
            .new_open_options()
            .write(true)
            .sync(true)
            .open(Path::new("/foo.txt"))
            .expect("open sync file");
        assert!(sync_file.is_sync_on_write(false));
        assert!(sync_file.is_sync_on_write(true));
    }

    #[tokio::test]
    async fn test_create_dir() {
        let temp: TempDir = TempDir::new().unwrap();
        let fs = FileSystem::new(Handle::current(), temp.path()).expect("get filesystem");

        assert_eq!(
            fs.create_dir(Path::new("../")),
            Err(FsError::AlreadyExists),
            "creating a directory out of bounds",
        );

        assert_eq!(
            fs.create_dir(Path::new("/foo")),
            Ok(()),
            "creating a directory",
        );

        assert!(
            temp.path().join("foo").exists(),
            "foo dir exists in host_fs"
        );

        let cur_dir = read_dir_names(&fs, "/");

        if !cur_dir.contains(&"foo".to_string()) {
            panic!("cur_dir does not contain foo: {cur_dir:#?}");
        }

        assert!(
            cur_dir.contains(&"foo".to_string()),
            "the root is updated and well-defined"
        );

        assert_eq!(
            fs.create_dir(Path::new("foo/bar")),
            Ok(()),
            "creating a sub-directory",
        );

        assert!(
            temp.path().join("foo").join("bar").exists(),
            "foo dir exists in host_fs"
        );

        let foo_dir = read_dir_names(&fs, Path::new("/foo"));

        assert!(
            foo_dir.contains(&"bar".to_string()),
            "the foo directory is updated and well-defined"
        );

        let bar_dir = read_dir_names(&fs, Path::new("/foo/bar"));

        assert!(
            bar_dir.is_empty(),
            "the foo directory is updated and well-defined"
        );
    }

    #[tokio::test]
    async fn test_remove_dir() {
        let temp: TempDir = TempDir::new().unwrap();
        let fs = FileSystem::new(Handle::current(), temp.path()).expect("get filesystem");

        assert_eq!(
            fs.remove_dir(Path::new("/foo")),
            Err(FsError::EntryNotFound),
            "cannot remove a directory that doesn't exist",
        );

        assert_eq!(
            fs.create_dir(Path::new("foo")),
            Ok(()),
            "creating a directory",
        );

        assert_eq!(
            fs.create_dir(Path::new("foo/bar")),
            Ok(()),
            "creating a sub-directory",
        );

        assert!(temp.path().join("foo/bar").exists(), "./foo/bar exists");

        assert_eq!(
            fs.remove_dir(Path::new("foo")),
            Err(FsError::DirectoryNotEmpty),
            "removing a directory that has children",
        );

        assert_eq!(
            fs.remove_dir(Path::new("foo/bar")),
            Ok(()),
            "removing a sub-directory",
        );

        assert_eq!(
            fs.remove_dir(Path::new("foo")),
            Ok(()),
            "removing a directory",
        );

        let cur_dir = read_dir_names(&fs, "/");

        assert!(
            !cur_dir.contains(&"foo".to_string()),
            "the foo directory still exists"
        );
    }

    fn read_dir_names(fs: &FileSystem, path: impl AsRef<Path>) -> Vec<String> {
        fs.read_dir(path.as_ref())
            .unwrap()
            .filter_map(|entry| Some(entry.ok()?.file_name().to_str()?.to_string()))
            .collect::<Vec<_>>()
    }

    #[tokio::test]
    async fn test_rename() {
        let temp: TempDir = TempDir::new().unwrap();
        let fs = FileSystem::new(Handle::current(), temp.path()).expect("get filesystem");
        std::fs::create_dir_all(temp.path().join("foo").join("qux")).unwrap();
        let foo = Path::new("foo");
        let bar = Path::new("bar");
        let foo_realpath = temp.path().join(foo);
        let bar_realpath = temp.path().join(bar);

        assert_eq!(
            fs.rename(Path::new("/"), Path::new("/bar")).await,
            Err(FsError::BaseNotDirectory),
            "renaming a directory that has no parent",
        );
        assert_eq!(
            fs.rename(Path::new("/foo"), Path::new("/")).await,
            Err(FsError::BaseNotDirectory),
            "renaming to a directory that has no parent",
        );

        assert_eq!(
            fs.rename(foo, &foo.join("bar").join("baz"),).await,
            Err(FsError::EntryNotFound),
            "renaming to a directory that has parent that doesn't exist",
        );

        // On Windows, rename "to" must not be an existing directory
        #[cfg(not(target_os = "windows"))]
        assert_eq!(fs.create_dir(bar), Ok(()));

        assert_eq!(
            fs.rename(foo, bar).await,
            Ok(()),
            "renaming to a directory that has parent that exists",
        );

        assert!(
            fs.new_open_options()
                .write(true)
                .create_new(true)
                .open(bar.join("hello1.txt"))
                .is_ok(),
            "creating a new file (`hello1.txt`)",
        );
        assert!(
            fs.new_open_options()
                .write(true)
                .create_new(true)
                .open(bar.join("hello2.txt"))
                .is_ok(),
            "creating a new file (`hello2.txt`)",
        );

        let cur_dir = read_dir_names(&fs, Path::new("/"));

        assert!(
            !cur_dir.contains(&"foo".to_string()),
            "the foo directory still exists"
        );

        assert!(
            cur_dir.contains(&"bar".to_string()),
            "the bar directory still exists"
        );

        let bar_dir = read_dir_names(&fs, bar);

        if !bar_dir.contains(&"qux".to_string()) {
            println!("qux does not exist: {bar_dir:?}")
        }

        let qux_dir = read_dir_names(&fs, bar.join("qux"));

        assert!(qux_dir.is_empty(), "the qux directory is empty");

        assert!(
            bar_realpath.join("hello1.txt").exists(),
            "the /bar/hello1.txt file exists"
        );

        assert!(
            bar_realpath.join("hello2.txt").exists(),
            "the /bar/hello2.txt file exists"
        );

        assert_eq!(fs.create_dir(foo), Ok(()), "create ./foo again");

        assert_eq!(
            fs.rename(&bar.join("hello2.txt"), &foo.join("world2.txt"))
                .await,
            Ok(()),
            "renaming (and moving) a file",
        );

        assert_eq!(
            fs.rename(foo, &bar.join("baz")).await,
            Ok(()),
            "renaming a directory",
        );

        assert_eq!(
            fs.rename(&bar.join("hello1.txt"), &bar.join("world1.txt"))
                .await,
            Ok(()),
            "renaming a file (in the same directory)",
        );

        assert!(bar_realpath.exists(), "./bar exists");
        assert!(bar_realpath.join("baz").exists(), "./bar/baz exists");
        assert!(!foo_realpath.exists(), "foo does not exist anymore");
        assert!(
            bar_realpath.join("baz/world2.txt").exists(),
            "/bar/baz/world2.txt exists"
        );
        assert!(
            bar_realpath.join("world1.txt").exists(),
            "/bar/world1.txt (ex hello1.txt) exists"
        );
        assert!(
            !bar_realpath.join("hello1.txt").exists(),
            "hello1.txt was moved"
        );
        assert!(
            !bar_realpath.join("hello2.txt").exists(),
            "hello2.txt was moved"
        );
        assert!(
            bar_realpath.join("baz/world2.txt").exists(),
            "world2.txt was moved to the correct place"
        );
    }

    #[tokio::test]
    async fn test_metadata() {
        use std::thread::sleep;
        use std::time::Duration;

        let temp = TempDir::new().unwrap();

        let fs = FileSystem::new(Handle::current(), temp.path()).expect("get filesystem");

        let root_metadata = fs.metadata(Path::new("/")).unwrap();

        assert!(root_metadata.ft.dir);
        // it seems created is not evailable on musl, at least on CI testing.
        #[cfg(not(target_env = "musl"))]
        assert_eq!(root_metadata.accessed, root_metadata.created);
        #[cfg(not(target_env = "musl"))]
        assert_eq!(root_metadata.modified, root_metadata.created);
        assert!(root_metadata.modified > 0);

        let foo = Path::new("foo");

        assert_eq!(fs.create_dir(foo), Ok(()));

        let foo_metadata = fs.metadata(foo);
        assert!(foo_metadata.is_ok());
        let foo_metadata = foo_metadata.unwrap();

        assert!(foo_metadata.ft.dir);
        #[cfg(not(target_env = "musl"))]
        assert_eq!(foo_metadata.accessed, foo_metadata.created);
        #[cfg(not(target_env = "musl"))]
        assert_eq!(foo_metadata.modified, foo_metadata.created);
        assert!(foo_metadata.modified > 0);

        sleep(Duration::from_secs(3));

        let bar = Path::new("bar");

        assert_eq!(fs.rename(foo, bar).await, Ok(()));

        let bar_metadata = fs.metadata(bar).unwrap();
        assert!(bar_metadata.ft.dir);
        assert!(bar_metadata.accessed >= foo_metadata.accessed);
        assert_eq!(bar_metadata.created, foo_metadata.created);
        assert!(bar_metadata.modified > foo_metadata.modified);

        let root_metadata = fs.metadata(bar).unwrap();
        assert!(
            root_metadata.modified > foo_metadata.modified,
            "the parent modified time was updated"
        );
    }

    #[tokio::test]
    async fn test_rejects_host_absolute_paths_inside_root() {
        let temp = TempDir::new().unwrap();
        // Some platforms (e.g. mac) symlink /tmp to /private/tmp, so we need to canonicalize
        // the path to get the real one, making sure the guest and host paths line up.
        let temp_canon = super::canonicalize(temp.path()).expect("canonicalize temp dir");

        let file_path = temp_canon.join("foo.txt");
        std::fs::write(&file_path, b"hello").unwrap();

        let fs = FileSystem::new(Handle::current(), &temp_canon).expect("get filesystem");

        assert_eq!(fs.metadata(&file_path), Err(FsError::InvalidInput));
        assert!(matches!(
            fs.new_open_options().read(true).open(&file_path),
            Err(FsError::InvalidInput)
        ));
    }

    #[tokio::test]
    async fn test_remove_file() {
        let temp = TempDir::new().unwrap();
        let fs = FileSystem::new(Handle::current(), temp.path()).expect("get filesystem");

        assert!(
            fs.new_open_options()
                .write(true)
                .create_new(true)
                .open(Path::new("foo.txt"))
                .is_ok(),
            "creating a new file",
        );

        assert!(read_dir_names(&fs, Path::new("/")).contains(&"foo.txt".to_string()));

        assert!(temp.path().join("foo.txt").is_file());

        assert_eq!(
            fs.remove_file(Path::new("foo.txt")),
            Ok(()),
            "removing a file that exists",
        );

        assert!(!temp.path().join("foo.txt").exists());

        assert_eq!(
            fs.remove_file(Path::new("foo.txt")),
            Err(FsError::EntryNotFound),
            "removing a file that doesn't exists",
        );
    }

    #[tokio::test]
    async fn test_readdir() {
        let temp = TempDir::new().unwrap();
        let fs = FileSystem::new(Handle::current(), temp.path()).expect("get filesystem");

        assert_eq!(fs.create_dir(Path::new("foo")), Ok(()), "creating `foo`");
        assert_eq!(
            fs.create_dir(Path::new("foo/sub")),
            Ok(()),
            "creating `sub`"
        );
        assert_eq!(fs.create_dir(Path::new("bar")), Ok(()), "creating `bar`");
        assert_eq!(fs.create_dir(Path::new("baz")), Ok(()), "creating `bar`");
        assert!(
            fs.new_open_options()
                .write(true)
                .create_new(true)
                .open(Path::new("a.txt"))
                .is_ok(),
            "creating `a.txt`",
        );
        assert!(
            fs.new_open_options()
                .write(true)
                .create_new(true)
                .open(Path::new("b.txt"))
                .is_ok(),
            "creating `b.txt`",
        );

        let readdir = fs.read_dir(Path::new("/"));

        assert!(
            readdir.is_ok(),
            "reading the directory `{}`",
            Path::new("/").display()
        );

        let mut readdir = readdir.unwrap();

        let next = readdir.next().unwrap().unwrap();
        assert!(next.path.ends_with("a.txt"), "checking entry #1");
        assert!(next.metadata().unwrap().is_file(), "checking entry #1");

        let next = readdir.next().unwrap().unwrap();
        assert!(next.path.ends_with("b.txt"), "checking entry #2");
        assert!(next.metadata().unwrap().is_file(), "checking entry #2");

        let next = readdir.next().unwrap().unwrap();
        assert!(next.path.ends_with("bar"), "checking entry #3");
        assert!(next.metadata().unwrap().is_dir(), "checking entry #3");

        let next = readdir.next().unwrap().unwrap();
        assert!(next.path.ends_with("baz"), "checking entry #4");
        assert!(next.metadata().unwrap().is_dir(), "checking entry #4");

        let next = readdir.next().unwrap().unwrap();
        assert!(next.path.ends_with("foo"), "checking entry #5");
        assert!(next.metadata().unwrap().is_dir(), "checking entry #5");

        if let Some(s) = readdir.next() {
            panic!("next: {s:?}");
        }
    }
}
