#![cfg_attr(docsrs, feature(doc_cfg))]

#[cfg(test)]
#[macro_use]
extern crate pretty_assertions;

use futures::future::BoxFuture;
use shared_buffer::OwnedBuffer;
use std::any::Any;
use std::ffi::OsString;
use std::fmt;
use std::io::{self, SeekFrom};
use std::ops::Deref;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::task::Context;
use std::task::Poll;
use thiserror::Error;

pub mod arc_box_file;
pub mod arc_file;
pub mod arc_fs;
pub mod buffer_file;
pub mod builder;
pub mod combine_file;
pub mod cow_file;
pub mod dual_write_file;
pub mod empty_fs;
#[cfg(feature = "host-fs")]
pub mod host_fs;
pub mod mem_fs;
pub mod mount_fs;
pub mod null_file;
pub mod passthru_fs;
pub mod random_file;
pub mod special_file;
pub mod tmp_fs;
pub mod zero_file;
// tty_file -> see wasmer_wasi::tty_file
mod filesystems;
pub(crate) mod ops;
mod overlay_fs;
pub mod pipe;
mod static_file;
#[cfg(feature = "static-fs")]
pub mod static_fs;
mod trace_fs;
#[cfg(feature = "webc-fs")]
mod webc_volume_fs;

pub mod limiter;

pub use arc_box_file::*;
pub use arc_file::*;
pub use arc_fs::*;
pub use buffer_file::*;
pub use builder::*;
pub use combine_file::*;
pub use cow_file::*;
pub use dual_write_file::*;
pub use empty_fs::*;
pub use filesystems::FileSystems;
pub use mount_fs::*;
pub use null_file::*;
pub use overlay_fs::OverlayFileSystem;
pub use passthru_fs::*;
pub use pipe::*;
pub use special_file::*;
pub use static_file::StaticFile;
pub use tmp_fs::*;
pub use trace_fs::TraceFileSystem;
#[cfg(feature = "webc-fs")]
pub use webc_volume_fs::WebcVolumeFileSystem;
pub use zero_file::*;

pub type Result<T> = std::result::Result<T, FsError>;

// re-exports
pub use tokio::io::ReadBuf;
pub use tokio::io::{AsyncRead, AsyncReadExt};
pub use tokio::io::{AsyncSeek, AsyncSeekExt};
pub use tokio::io::{AsyncWrite, AsyncWriteExt};

pub trait ClonableVirtualFile: VirtualFile + Clone {}

pub use ops::{copy_reference, copy_reference_ext, create_dir_all, walk};

/// Backend-neutral file access advice.
///
/// These variants correspond one-for-one with the six defined WASI
/// `advice` values. Backends must treat advice as a range-scoped hint; a
/// backend that cannot preserve those semantics should return
/// [`io::ErrorKind::Unsupported`] instead of approximating them with a
/// process-wide or persistent cache policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileAdvice {
    Normal,
    Sequential,
    Random,
    WillNeed,
    DontNeed,
    NoReuse,
}

/// Backend-neutral controls for range-scoped file writeback.
///
/// These bits intentionally mirror Linux `sync_file_range(2)`, but this type
/// does not imply durability: writeback does not flush file metadata or a
/// device's volatile write cache. Backends that cannot preserve these exact
/// advisory semantics must report [`io::ErrorKind::Unsupported`].
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct FileWritebackFlags(u8);

impl FileWritebackFlags {
    pub const WAIT_BEFORE: Self = Self(1);
    pub const WRITE: Self = Self(2);
    pub const WAIT_AFTER: Self = Self(4);

    const VALID_BITS: u32 = Self::WAIT_BEFORE.bits() | Self::WRITE.bits() | Self::WAIT_AFTER.bits();

    pub const fn empty() -> Self {
        Self(0)
    }

    pub const fn from_bits(bits: u32) -> Option<Self> {
        if bits & !Self::VALID_BITS == 0 {
            Some(Self(bits as u8))
        } else {
            None
        }
    }

    pub const fn bits(self) -> u32 {
        self.0 as u32
    }

    pub const fn contains(self, other: Self) -> bool {
        self.bits() & other.bits() == other.bits()
    }
}

impl std::ops::BitOr for FileWritebackFlags {
    type Output = Self;

    fn bitor(self, rhs: Self) -> Self::Output {
        Self(self.0 | rhs.0)
    }
}

pub trait FileSystem: fmt::Debug + Send + Sync + 'static + Upcastable {
    fn readlink(&self, path: &Path) -> Result<PathBuf>;
    fn read_dir(&self, path: &Path) -> Result<ReadDir>;
    fn create_dir(&self, path: &Path) -> Result<()>;
    fn create_symlink(&self, _source: &Path, _target: &Path) -> Result<()> {
        Err(FsError::Unsupported)
    }
    fn remove_dir(&self, path: &Path) -> Result<()>;
    fn rename<'a>(&'a self, from: &'a Path, to: &'a Path) -> BoxFuture<'a, Result<()>>;
    fn metadata(&self, path: &Path) -> Result<Metadata>;
    /// This method gets metadata without following symlinks in the path.
    /// Currently identical to `metadata` because symlinks aren't implemented
    /// yet.
    fn symlink_metadata(&self, path: &Path) -> Result<Metadata>;
    fn remove_file(&self, path: &Path) -> Result<()>;

    /// Open a directory as a stable object that can be synchronized later.
    ///
    /// This is deliberately separate from [`FileOpener`]: a directory handle
    /// must retain the identity of the opened directory across renames and
    /// unlinks, while reopening a path at sync time can target a different
    /// directory. Backends without a real directory-sync primitive must fail
    /// closed instead of reporting a successful no-op.
    fn open_dir(&self, _path: &Path) -> Result<Box<dyn VirtualDirectory + Send + Sync>> {
        Err(FsError::Unsupported)
    }

    fn new_open_options(&self) -> OpenOptions<'_>;
}

impl dyn FileSystem + 'static {
    #[inline]
    pub fn downcast_ref<T: 'static>(&'_ self) -> Option<&'_ T> {
        self.upcast_any_ref().downcast_ref::<T>()
    }
    #[inline]
    pub fn downcast_mut<T: 'static>(&'_ mut self) -> Option<&'_ mut T> {
        self.upcast_any_mut().downcast_mut::<T>()
    }
}

#[async_trait::async_trait]
impl<D, F> FileSystem for D
where
    D: Deref<Target = F> + std::fmt::Debug + Send + Sync + 'static,
    F: FileSystem + ?Sized,
{
    fn read_dir(&self, path: &Path) -> Result<ReadDir> {
        (**self).read_dir(path)
    }

    fn readlink(&self, path: &Path) -> Result<PathBuf> {
        (**self).readlink(path)
    }

    fn create_dir(&self, path: &Path) -> Result<()> {
        (**self).create_dir(path)
    }

    fn create_symlink(&self, source: &Path, target: &Path) -> Result<()> {
        (**self).create_symlink(source, target)
    }

    fn remove_dir(&self, path: &Path) -> Result<()> {
        (**self).remove_dir(path)
    }

    fn rename<'a>(&'a self, from: &'a Path, to: &'a Path) -> BoxFuture<'a, Result<()>> {
        Box::pin(async { (**self).rename(from, to).await })
    }

    fn metadata(&self, path: &Path) -> Result<Metadata> {
        (**self).metadata(path)
    }

    fn symlink_metadata(&self, path: &Path) -> Result<Metadata> {
        (**self).symlink_metadata(path)
    }

    fn remove_file(&self, path: &Path) -> Result<()> {
        (**self).remove_file(path)
    }

    fn open_dir(&self, path: &Path) -> Result<Box<dyn VirtualDirectory + Send + Sync>> {
        (**self).open_dir(path)
    }

    fn new_open_options(&self) -> OpenOptions<'_> {
        (**self).new_open_options()
    }
}

/// An opened directory whose identity is independent of its current path.
///
/// Directory entries are metadata on POSIX filesystems, so both WASI
/// `fd_sync` and `fd_datasync` use the full-directory sync operation exposed
/// here. Implementations must not substitute a flush/no-op for durable sync.
pub trait VirtualDirectory: fmt::Debug + Send + Sync + 'static {
    fn sync_all_to_disk(&self) -> BoxFuture<'_, io::Result<()>> {
        Box::pin(async { Err(io::ErrorKind::Unsupported.into()) })
    }

    fn has_blocking_sync_all_to_disk(&self) -> bool {
        false
    }

    fn sync_all_to_disk_blocking(&self) -> io::Result<()> {
        Err(io::ErrorKind::Unsupported.into())
    }
}

pub trait FileOpener {
    fn open(
        &self,
        path: &Path,
        conf: &OpenOptionsConfig,
    ) -> Result<Box<dyn VirtualFile + Send + Sync + 'static>>;
}

#[derive(Debug, Clone)]
pub struct OpenOptionsConfig {
    pub read: bool,
    pub write: bool,
    pub create_new: bool,
    pub create: bool,
    pub append: bool,
    pub truncate: bool,
    pub sync: bool,
    pub data_sync: bool,
}

impl OpenOptionsConfig {
    /// Returns the minimum allowed rights, given the rights of the parent directory
    pub fn minimum_rights(&self, parent_rights: &Self) -> Self {
        Self {
            read: parent_rights.read && self.read,
            write: parent_rights.write && self.write,
            create_new: parent_rights.create_new && self.create_new,
            create: parent_rights.create && self.create,
            append: parent_rights.append && self.append,
            truncate: parent_rights.truncate && self.truncate,
            sync: self.sync,
            data_sync: self.data_sync,
        }
    }

    pub const fn read(&self) -> bool {
        self.read
    }

    pub const fn write(&self) -> bool {
        self.write
    }

    pub const fn create_new(&self) -> bool {
        self.create_new
    }

    pub const fn create(&self) -> bool {
        self.create
    }

    pub const fn append(&self) -> bool {
        self.append
    }

    pub const fn truncate(&self) -> bool {
        self.truncate
    }

    pub const fn sync(&self) -> bool {
        self.sync
    }

    pub const fn data_sync(&self) -> bool {
        self.data_sync
    }

    /// Would a file opened with this [`OpenOptionsConfig`] change files on the
    /// filesystem.
    pub const fn would_mutate(&self) -> bool {
        let OpenOptionsConfig {
            read: _,
            write,
            create_new,
            create,
            append,
            truncate,
            sync: _,
            data_sync: _,
        } = *self;
        append || write || create || create_new || truncate
    }
}

impl fmt::Debug for OpenOptions<'_> {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        self.conf.fmt(f)
    }
}

pub struct OpenOptions<'a> {
    opener: &'a dyn FileOpener,
    conf: OpenOptionsConfig,
}

impl<'a> OpenOptions<'a> {
    pub fn new(opener: &'a dyn FileOpener) -> Self {
        Self {
            opener,
            conf: OpenOptionsConfig {
                read: false,
                write: false,
                create_new: false,
                create: false,
                append: false,
                truncate: false,
                sync: false,
                data_sync: false,
            },
        }
    }

    pub fn get_config(&self) -> OpenOptionsConfig {
        self.conf.clone()
    }

    /// Use an existing [`OpenOptionsConfig`] to configure this [`OpenOptions`].
    pub fn options(&mut self, options: OpenOptionsConfig) -> &mut Self {
        self.conf = options;
        self
    }

    /// Sets the option for read access.
    ///
    /// This option, when true, will indicate that the file should be
    /// `read`-able if opened.
    pub fn read(&mut self, read: bool) -> &mut Self {
        self.conf.read = read;
        self
    }

    /// Sets the option for write access.
    ///
    /// This option, when true, will indicate that the file should be
    /// `write`-able if opened.
    ///
    /// If the file already exists, any write calls on it will overwrite its
    /// contents, without truncating it.
    pub fn write(&mut self, write: bool) -> &mut Self {
        self.conf.write = write;
        self
    }

    /// Sets the option for the append mode.
    ///
    /// This option, when true, means that writes will append to a file instead
    /// of overwriting previous contents.
    /// Note that setting `.write(true).append(true)` has the same effect as
    /// setting only `.append(true)`.
    pub fn append(&mut self, append: bool) -> &mut Self {
        self.conf.append = append;
        self
    }

    /// Sets the option for truncating a previous file.
    ///
    /// If a file is successfully opened with this option set it will truncate
    /// the file to 0 length if it already exists.
    ///
    /// The file must be opened with write access for truncate to work.
    pub fn truncate(&mut self, truncate: bool) -> &mut Self {
        self.conf.truncate = truncate;
        self
    }

    /// Sets the option to create a new file, or open it if it already exists.
    pub fn create(&mut self, create: bool) -> &mut Self {
        self.conf.create = create;
        self
    }

    /// Sets the option to create a new file, failing if it already exists.
    pub fn create_new(&mut self, create_new: bool) -> &mut Self {
        self.conf.create_new = create_new;
        self
    }

    /// Sets synchronous write-through semantics for file data and metadata.
    pub fn sync(&mut self, sync: bool) -> &mut Self {
        self.conf.sync = sync;
        self
    }

    /// Sets synchronous write-through semantics for file data.
    pub fn data_sync(&mut self, data_sync: bool) -> &mut Self {
        self.conf.data_sync = data_sync;
        self
    }

    pub fn open<P: AsRef<Path>>(
        &mut self,
        path: P,
    ) -> Result<Box<dyn VirtualFile + Send + Sync + 'static>> {
        self.opener.open(path.as_ref(), &self.conf)
    }
}

/// This trait relies on your file closing when it goes out of scope via `Drop`
//#[cfg_attr(feature = "enable-serde", typetag::serde)]
pub trait VirtualFile:
    fmt::Debug + AsyncRead + AsyncWrite + AsyncSeek + Unpin + Upcastable + Send
{
    /// the last time the file was accessed in nanoseconds as a UNIX timestamp
    fn last_accessed(&self) -> u64;

    /// the last time the file was modified in nanoseconds as a UNIX timestamp
    fn last_modified(&self) -> u64;

    /// the time at which the file was created in nanoseconds as a UNIX timestamp
    fn created_time(&self) -> u64;

    #[allow(unused_variables)]
    /// sets accessed and modified time
    fn set_times(&mut self, atime: Option<u64>, mtime: Option<u64>) -> crate::Result<()> {
        Ok(())
    }

    /// the size of the file in bytes
    fn size(&self) -> u64;

    /// Change the size of the file, if the `new_size` is greater than the current size
    /// the extra bytes will be allocated and zeroed
    fn set_len(&mut self, new_size: u64) -> Result<()>;

    /// Request deletion of the file
    fn unlink(&mut self) -> Result<()>;

    /// Indicates if the file is opened or closed. This function must not block
    /// Defaults to a status of being constantly open
    fn is_open(&self) -> bool {
        true
    }

    /// Used for "special" files such as `stdin`, `stdout` and `stderr`.
    /// Always returns the same file descriptor (0, 1 or 2). Returns `None`
    /// on normal files
    fn get_special_fd(&self) -> Option<u32> {
        None
    }

    /// Returns whether this handle was opened with read access when the backend
    /// can report that cheaply.
    fn open_read(&self) -> Option<bool> {
        None
    }

    /// Returns whether this handle was opened with write access when the backend
    /// can report that cheaply.
    fn open_write(&self) -> Option<bool> {
        None
    }

    /// Writes to this file using an mmap offset and reference
    /// (this method only works for mmap optimized file systems)
    fn write_from_mmap(&mut self, _offset: u64, _len: u64) -> std::io::Result<()> {
        Err(std::io::ErrorKind::Unsupported.into())
    }

    /// Advise the backing filesystem about access to one byte range.
    ///
    /// The default is deliberately unsupported: silently accepting advice
    /// would prevent callers from distinguishing a real range-scoped hint
    /// from a no-op.
    fn advise(&self, _offset: u64, _len: u64, _advice: FileAdvice) -> io::Result<()> {
        Err(io::ErrorKind::Unsupported.into())
    }

    /// Initiate and/or wait for writeback of one file range.
    ///
    /// This is an advisory writeback operation, not a durability primitive.
    /// In particular, callers must continue using data/full sync operations
    /// wherever crash durability is required.
    fn writeback_range(
        &self,
        _offset: u64,
        _len: u64,
        _flags: FileWritebackFlags,
    ) -> io::Result<()> {
        Err(io::ErrorKind::Unsupported.into())
    }

    /// Returns whether this file has a native blocking seek path.
    ///
    /// Runtime users can use this to avoid async scheduling overhead for host
    /// regular files while preserving the async fallback for virtual files.
    fn has_blocking_seek(&self) -> bool {
        false
    }

    /// Seek using a backend-native blocking primitive.
    ///
    /// Only call this when [`VirtualFile::has_blocking_seek`] returns true.
    fn seek_blocking(&mut self, _pos: SeekFrom) -> io::Result<u64> {
        Err(io::ErrorKind::Unsupported.into())
    }

    /// Returns whether this file has a native blocking cursor-read path.
    fn has_blocking_read(&self) -> bool {
        false
    }

    /// Read from the current file cursor using a backend-native blocking
    /// primitive.
    ///
    /// Only call this when [`VirtualFile::has_blocking_read`] returns true.
    fn read_blocking(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
        Err(io::ErrorKind::Unsupported.into())
    }

    /// Returns whether this file has a native blocking positioned-read path.
    fn has_blocking_read_at(&self) -> bool {
        false
    }

    /// Read at a file offset using a backend-native blocking primitive.
    ///
    /// Only call this when [`VirtualFile::has_blocking_read_at`] returns true.
    fn read_at_blocking(&mut self, _buf: &mut [u8], _offset: u64) -> io::Result<usize> {
        Err(io::ErrorKind::Unsupported.into())
    }

    /// Returns whether this file has a native blocking positioned-read path
    /// that can be called through a shared reference.
    ///
    /// Backends should only return true when the operation does not mutate
    /// backend cursor state and the backend is safe to use concurrently.
    fn has_blocking_read_at_shared(&self) -> bool {
        false
    }

    /// Read at a file offset through a shared reference using a backend-native
    /// blocking primitive.
    ///
    /// Only call this when [`VirtualFile::has_blocking_read_at_shared`]
    /// returns true.
    fn read_at_blocking_shared(&self, _buf: &mut [u8], _offset: u64) -> io::Result<usize> {
        Err(io::ErrorKind::Unsupported.into())
    }

    /// Returns whether this file has a native blocking cursor-write path.
    fn has_blocking_write(&self) -> bool {
        false
    }

    /// Write at the current file cursor using a backend-native blocking
    /// primitive.
    ///
    /// Only call this when [`VirtualFile::has_blocking_write`] returns true.
    fn write_blocking(&mut self, _buf: &[u8]) -> io::Result<usize> {
        Err(io::ErrorKind::Unsupported.into())
    }

    /// Write at a file offset without changing the file cursor.
    ///
    /// File-system backends should override this when they have a native
    /// positioned-write primitive. The fallback preserves POSIX `pwrite`
    /// cursor semantics for backends that only expose seek/write.
    fn write_at<'a>(&'a mut self, buf: &'a [u8], offset: u64) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(async move {
            let cursor = self.seek(SeekFrom::Current(0)).await?;
            self.seek(SeekFrom::Start(offset)).await?;
            let write_result = self.write(buf).await;
            let restore_result = self.seek(SeekFrom::Start(cursor)).await;

            match (write_result, restore_result) {
                (Ok(written), Ok(_)) => Ok(written),
                (Err(err), _) => Err(err),
                (Ok(_), Err(err)) => Err(err),
            }
        })
    }

    /// Returns whether this file has a native blocking positioned-write path.
    ///
    /// Runtime users can use this to avoid async scheduling overhead for host
    /// regular files while preserving the async fallback for virtual files.
    fn has_blocking_write_at(&self) -> bool {
        false
    }

    /// Write at a file offset using a backend-native blocking primitive.
    ///
    /// Only call this when [`VirtualFile::has_blocking_write_at`] returns true.
    fn write_at_blocking(&mut self, _buf: &[u8], _offset: u64) -> io::Result<usize> {
        Err(io::ErrorKind::Unsupported.into())
    }

    /// Returns whether this file has a native blocking positioned-write path
    /// that can be called through a shared reference.
    ///
    /// Backends should only return true when the operation does not mutate
    /// backend cursor state and the backend is safe to use concurrently.
    fn has_blocking_write_at_shared(&self) -> bool {
        false
    }

    /// Write at a file offset through a shared reference using a backend-native
    /// blocking primitive.
    ///
    /// Only call this when [`VirtualFile::has_blocking_write_at_shared`]
    /// returns true.
    fn write_at_blocking_shared(&self, _buf: &[u8], _offset: u64) -> io::Result<usize> {
        Err(io::ErrorKind::Unsupported.into())
    }

    /// Returns whether this file has a native blocking vectored
    /// positioned-write path.
    fn has_blocking_write_vectored_at(&self) -> bool {
        false
    }

    /// Vectored write at a file offset using a backend-native blocking
    /// primitive.
    ///
    /// Only call this when [`VirtualFile::has_blocking_write_vectored_at`]
    /// returns true.
    fn write_vectored_at_blocking(
        &mut self,
        _bufs: &[io::IoSlice<'_>],
        _offset: u64,
    ) -> io::Result<usize> {
        Err(io::ErrorKind::Unsupported.into())
    }

    /// Returns whether this file has a native blocking vectored
    /// positioned-write path that can be called through a shared reference.
    fn has_blocking_write_vectored_at_shared(&self) -> bool {
        false
    }

    /// Vectored write at a file offset through a shared reference using a
    /// backend-native blocking primitive.
    ///
    /// Only call this when [`VirtualFile::has_blocking_write_vectored_at_shared`]
    /// returns true.
    fn write_vectored_at_blocking_shared(
        &self,
        _bufs: &[io::IoSlice<'_>],
        _offset: u64,
    ) -> io::Result<usize> {
        Err(io::ErrorKind::Unsupported.into())
    }

    /// Returns whether this file has a native blocking positioned zero-write
    /// path.
    fn has_blocking_write_zeroes_at(&self) -> bool {
        false
    }

    /// Write zero bytes at a file offset using a backend-native blocking
    /// primitive.
    ///
    /// Only call this when [`VirtualFile::has_blocking_write_zeroes_at`]
    /// returns true.
    fn write_zeroes_at_blocking(&mut self, _len: u64, _offset: u64) -> io::Result<usize> {
        Err(io::ErrorKind::Unsupported.into())
    }

    /// Returns whether this file has a native blocking positioned zero-write
    /// path that can be called through a shared reference.
    fn has_blocking_write_zeroes_at_shared(&self) -> bool {
        false
    }

    /// Write zero bytes at a file offset through a shared reference using a
    /// backend-native blocking primitive.
    ///
    /// Only call this when [`VirtualFile::has_blocking_write_zeroes_at_shared`]
    /// returns true.
    fn write_zeroes_at_blocking_shared(&self, _len: u64, _offset: u64) -> io::Result<usize> {
        Err(io::ErrorKind::Unsupported.into())
    }

    /// Synchronize file data to durable storage.
    fn sync_data_to_disk(&mut self) -> BoxFuture<'_, io::Result<()>> {
        Box::pin(async move { self.flush().await })
    }

    /// Synchronize file data and metadata to durable storage.
    fn sync_all_to_disk(&mut self) -> BoxFuture<'_, io::Result<()>> {
        Box::pin(async move { self.flush().await })
    }

    /// Returns whether this file has a native blocking data-only sync path.
    fn has_blocking_sync_data_to_disk(&self) -> bool {
        false
    }

    /// Synchronize file data using a backend-native blocking primitive.
    ///
    /// Only call this when [`VirtualFile::has_blocking_sync_data_to_disk`]
    /// returns true.
    fn sync_data_to_disk_blocking(&mut self) -> io::Result<()> {
        Err(io::ErrorKind::Unsupported.into())
    }

    /// Returns whether this file has a native blocking full sync path.
    fn has_blocking_sync_all_to_disk(&self) -> bool {
        false
    }

    /// Synchronize file data and metadata using a backend-native blocking
    /// primitive.
    ///
    /// Only call this when [`VirtualFile::has_blocking_sync_all_to_disk`]
    /// returns true.
    fn sync_all_to_disk_blocking(&mut self) -> io::Result<()> {
        Err(io::ErrorKind::Unsupported.into())
    }

    /// Returns whether this file handle was opened with host-native
    /// synchronous write-through semantics.
    fn is_sync_on_write(&self, _sync_metadata: bool) -> bool {
        false
    }

    /// This method will copy a file from a source to this destination where
    /// the default is to do a straight byte copy however file system implementors
    /// may optimize this to do a zero copy
    fn copy_reference(
        &mut self,
        mut src: Box<dyn VirtualFile + Send + Sync + 'static>,
    ) -> BoxFuture<'_, std::io::Result<()>> {
        Box::pin(async move {
            let bytes_written = tokio::io::copy(&mut src, self).await?;
            tracing::trace!(bytes_written, "Copying file into host filesystem");
            Ok(())
        })
    }

    /// This method will copy a file from a source to this destination where
    /// the default is to do a straight byte copy however file system implementors
    /// may optimize this to cheaply clone and store the OwnedBuffer directly
    fn copy_from_owned_buffer(&mut self, src: &OwnedBuffer) -> BoxFuture<'_, std::io::Result<()>> {
        let src = src.clone();
        Box::pin(async move {
            let mut bytes = src.as_slice();
            let bytes_written = tokio::io::copy(&mut bytes, self).await?;
            tracing::trace!(bytes_written, "Copying file into host filesystem");
            Ok(())
        })
    }

    /// Get the full contents of this file as an [`OwnedBuffer`].
    ///
    /// **NOTE**: Only implement this if the file is already available in-memory
    /// and can be cloned cheaply!
    ///
    /// Allows consumers to do zero-copy cloning of the underlying data.
    fn as_owned_buffer(&self) -> Option<OwnedBuffer> {
        None
    }

    /// Polls the file for when there is data to be read
    fn poll_read_ready(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<usize>>;

    /// Polls the file for when it is available for writing
    fn poll_write_ready(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<usize>>;
}

// Implementation of `Upcastable` taken from https://users.rust-lang.org/t/why-does-downcasting-not-work-for-subtraits/33286/7 .
/// Trait needed to get downcasting from `VirtualFile` to work.
pub trait Upcastable {
    fn upcast_any_ref(&'_ self) -> &'_ dyn Any;
    fn upcast_any_mut(&'_ mut self) -> &'_ mut dyn Any;
    fn upcast_any_box(self: Box<Self>) -> Box<dyn Any>;
}

impl<T: Any + fmt::Debug + 'static> Upcastable for T {
    #[inline]
    fn upcast_any_ref(&'_ self) -> &'_ dyn Any {
        self
    }
    #[inline]
    fn upcast_any_mut(&'_ mut self) -> &'_ mut dyn Any {
        self
    }
    #[inline]
    fn upcast_any_box(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

/// Determines the mode that stdio handlers will operate in
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum StdioMode {
    /// Stdio will be piped to a file descriptor
    Piped,
    /// Stdio will inherit the file handlers of its parent
    Inherit,
    /// Stdio will be dropped
    Null,
    /// Stdio will be sent to the log handler
    Log,
}

/// Error type for external users
#[derive(Error, Copy, Clone, Debug, PartialEq, Eq)]
pub enum FsError {
    /// The fd given as a base was not a directory so the operation was not possible
    #[error("fd not a directory")]
    BaseNotDirectory,
    /// Expected a file but found not a file
    #[error("fd not a file")]
    NotAFile,
    /// The fd given was not usable
    #[error("invalid fd")]
    InvalidFd,
    /// File exists
    #[error("file exists")]
    AlreadyExists,
    /// The filesystem has failed to lock a resource.
    #[error("lock error")]
    Lock,
    /// Something failed when doing IO. These errors can generally not be handled.
    /// It may work if tried again.
    #[error("io error")]
    IOError,
    /// The address was in use
    #[error("address is in use")]
    AddressInUse,
    /// The address could not be found
    #[error("address could not be found")]
    AddressNotAvailable,
    /// A pipe was closed
    #[error("broken pipe (was closed)")]
    BrokenPipe,
    /// The connection was aborted
    #[error("connection aborted")]
    ConnectionAborted,
    /// The connection request was refused
    #[error("connection refused")]
    ConnectionRefused,
    /// The connection was reset
    #[error("connection reset")]
    ConnectionReset,
    /// The operation was interrupted before it could finish
    #[error("operation interrupted")]
    Interrupted,
    /// Invalid internal data, if the argument data is invalid, use `InvalidInput`
    #[error("invalid internal data")]
    InvalidData,
    /// The provided data is invalid
    #[error("invalid input")]
    InvalidInput,
    /// Could not perform the operation because there was not an open connection
    #[error("connection is not open")]
    NotConnected,
    /// The requested file or directory could not be found
    #[error("entry not found")]
    EntryNotFound,
    /// The requested device couldn't be accessed
    #[error("can't access device")]
    NoDevice,
    /// Caller was not allowed to perform this operation
    #[error("permission denied")]
    PermissionDenied,
    /// The operation did not complete within the given amount of time
    #[error("time out")]
    TimedOut,
    /// Found EOF when EOF was not expected
    #[error("unexpected eof")]
    UnexpectedEof,
    /// Operation would block, this error lets the caller know that they can try again
    #[error("blocking operation. try again")]
    WouldBlock,
    /// A call to write returned 0
    #[error("write returned 0")]
    WriteZero,
    /// Directory not Empty
    #[error("directory not empty")]
    DirectoryNotEmpty,
    #[error("storage full")]
    StorageFull,
    /// Some other unhandled error. If you see this, it's probably a bug.
    #[error("unknown error found")]
    UnknownError,
    /// Operation is not supported on this filesystem
    #[error("unsupported")]
    Unsupported,
}

impl From<io::Error> for FsError {
    fn from(io_error: io::Error) -> Self {
        match io_error.kind() {
            io::ErrorKind::AddrInUse => FsError::AddressInUse,
            io::ErrorKind::AddrNotAvailable => FsError::AddressNotAvailable,
            io::ErrorKind::AlreadyExists => FsError::AlreadyExists,
            io::ErrorKind::BrokenPipe => FsError::BrokenPipe,
            io::ErrorKind::ConnectionAborted => FsError::ConnectionAborted,
            io::ErrorKind::ConnectionRefused => FsError::ConnectionRefused,
            io::ErrorKind::ConnectionReset => FsError::ConnectionReset,
            io::ErrorKind::Interrupted => FsError::Interrupted,
            io::ErrorKind::InvalidData => FsError::InvalidData,
            io::ErrorKind::InvalidInput => FsError::InvalidInput,
            io::ErrorKind::NotConnected => FsError::NotConnected,
            io::ErrorKind::NotFound => FsError::EntryNotFound,
            io::ErrorKind::PermissionDenied => FsError::PermissionDenied,
            io::ErrorKind::TimedOut => FsError::TimedOut,
            io::ErrorKind::UnexpectedEof => FsError::UnexpectedEof,
            io::ErrorKind::WouldBlock => FsError::WouldBlock,
            io::ErrorKind::WriteZero => FsError::WriteZero,
            // NOTE: Add this once the "io_error_more" Rust feature is stabilized
            // io::ErrorKind::StorageFull => FsError::StorageFull,
            io::ErrorKind::Other => FsError::IOError,
            // if the following triggers, a new error type was added to this non-exhaustive enum
            _ => FsError::UnknownError,
        }
    }
}

impl From<FsError> for io::Error {
    fn from(val: FsError) -> Self {
        let kind = match val {
            FsError::AddressInUse => io::ErrorKind::AddrInUse,
            FsError::AddressNotAvailable => io::ErrorKind::AddrNotAvailable,
            FsError::AlreadyExists => io::ErrorKind::AlreadyExists,
            FsError::BrokenPipe => io::ErrorKind::BrokenPipe,
            FsError::ConnectionAborted => io::ErrorKind::ConnectionAborted,
            FsError::ConnectionRefused => io::ErrorKind::ConnectionRefused,
            FsError::ConnectionReset => io::ErrorKind::ConnectionReset,
            FsError::Interrupted => io::ErrorKind::Interrupted,
            FsError::InvalidData => io::ErrorKind::InvalidData,
            FsError::InvalidInput => io::ErrorKind::InvalidInput,
            FsError::NotConnected => io::ErrorKind::NotConnected,
            FsError::EntryNotFound => io::ErrorKind::NotFound,
            FsError::PermissionDenied => io::ErrorKind::PermissionDenied,
            FsError::TimedOut => io::ErrorKind::TimedOut,
            FsError::UnexpectedEof => io::ErrorKind::UnexpectedEof,
            FsError::WouldBlock => io::ErrorKind::WouldBlock,
            FsError::WriteZero => io::ErrorKind::WriteZero,
            FsError::IOError => io::ErrorKind::Other,
            FsError::BaseNotDirectory => io::ErrorKind::Other,
            FsError::NotAFile => io::ErrorKind::Other,
            FsError::InvalidFd => io::ErrorKind::Other,
            FsError::Lock => io::ErrorKind::Other,
            FsError::NoDevice => io::ErrorKind::Other,
            FsError::DirectoryNotEmpty => io::ErrorKind::Other,
            FsError::UnknownError => io::ErrorKind::Other,
            FsError::StorageFull => io::ErrorKind::Other,
            FsError::Unsupported => io::ErrorKind::Unsupported,
            // NOTE: Add this once the "io_error_more" Rust feature is stabilized
            // FsError::StorageFull => io::ErrorKind::StorageFull,
        };
        kind.into()
    }
}

#[derive(Debug)]
pub struct ReadDir {
    // TODO: to do this properly we need some kind of callback to the core FS abstraction
    pub(crate) data: Vec<DirEntry>,
    index: usize,
}

impl ReadDir {
    pub fn new(data: Vec<DirEntry>) -> Self {
        Self { data, index: 0 }
    }
    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirEntry {
    pub path: PathBuf,
    // weird hack, to fix this we probably need an internal trait object or callbacks or something
    pub metadata: Result<Metadata>,
}

impl DirEntry {
    pub fn path(&self) -> PathBuf {
        self.path.clone()
    }

    pub fn metadata(&self) -> Result<Metadata> {
        self.metadata.clone()
    }

    pub fn file_type(&self) -> Result<FileType> {
        let metadata = self.metadata.clone()?;
        Ok(metadata.file_type())
    }

    pub fn file_name(&self) -> OsString {
        self.path
            .file_name()
            .unwrap_or(self.path.as_os_str())
            .to_owned()
    }

    pub fn is_white_out(&self) -> Option<PathBuf> {
        ops::is_white_out(&self.path)
    }
}

#[allow(clippy::len_without_is_empty)] // Clippy thinks it's an iterator.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
// TODO: review this, proper solution would probably use a trait object internally
pub struct Metadata {
    pub ft: FileType,
    pub accessed: u64,
    pub created: u64,
    pub modified: u64,
    pub len: u64,
}

impl Metadata {
    pub fn is_file(&self) -> bool {
        self.ft.is_file()
    }

    pub fn is_dir(&self) -> bool {
        self.ft.is_dir()
    }

    pub fn accessed(&self) -> u64 {
        self.accessed
    }

    pub fn created(&self) -> u64 {
        self.created
    }

    pub fn modified(&self) -> u64 {
        self.modified
    }

    pub fn file_type(&self) -> FileType {
        self.ft.clone()
    }

    pub fn len(&self) -> u64 {
        self.len
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
// TODO: review this, proper solution would probably use a trait object internally
pub struct FileType {
    pub dir: bool,
    pub file: bool,
    pub symlink: bool,
    // TODO: the following 3 only exist on unix in the standard FS API.
    // We should mirror that API and extend with that trait too.
    pub char_device: bool,
    pub block_device: bool,
    pub socket: bool,
    pub fifo: bool,
}

impl FileType {
    pub fn new_dir() -> Self {
        Self {
            dir: true,
            ..Default::default()
        }
    }

    pub fn new_file() -> Self {
        Self {
            file: true,
            ..Default::default()
        }
    }

    pub fn is_dir(&self) -> bool {
        self.dir
    }
    pub fn is_file(&self) -> bool {
        self.file
    }
    pub fn is_symlink(&self) -> bool {
        self.symlink
    }
    pub fn is_char_device(&self) -> bool {
        self.char_device
    }
    pub fn is_block_device(&self) -> bool {
        self.block_device
    }
    pub fn is_socket(&self) -> bool {
        self.socket
    }
    pub fn is_fifo(&self) -> bool {
        self.fifo
    }
}

impl Iterator for ReadDir {
    type Item = Result<DirEntry>;

    fn next(&mut self) -> Option<Result<DirEntry>> {
        if let Some(v) = self.data.get(self.index).cloned() {
            self.index += 1;
            return Some(Ok(v));
        }
        None
    }
}

#[cfg(test)]
mod advice_tests {
    use super::{FileAdvice, FileWritebackFlags, NullFile, VirtualFile};

    #[test]
    fn virtual_file_advice_defaults_to_unsupported() {
        let file = NullFile::default();
        let error = file.advise(0, 4096, FileAdvice::WillNeed).unwrap_err();

        assert_eq!(error.kind(), std::io::ErrorKind::Unsupported);
    }

    #[test]
    fn virtual_file_shared_positioned_read_defaults_to_unsupported() {
        let file = NullFile::default();
        let mut buf = [0_u8; 1];

        assert!(!file.has_blocking_read_at_shared());
        let error = file.read_at_blocking_shared(&mut buf, 0).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::Unsupported);
    }

    #[test]
    fn file_writeback_flags_preserve_the_linux_abi_bits() {
        assert_eq!(FileWritebackFlags::WAIT_BEFORE.bits(), 1);
        assert_eq!(FileWritebackFlags::WRITE.bits(), 2);
        assert_eq!(FileWritebackFlags::WAIT_AFTER.bits(), 4);
        assert_eq!(FileWritebackFlags::empty().bits(), 0);
        assert_eq!(
            (FileWritebackFlags::WAIT_BEFORE
                | FileWritebackFlags::WRITE
                | FileWritebackFlags::WAIT_AFTER)
                .bits(),
            7
        );
        assert!(FileWritebackFlags::from_bits(7).is_some());
        assert!(FileWritebackFlags::from_bits(8).is_none());
    }

    #[test]
    fn virtual_file_writeback_defaults_to_unsupported() {
        let file = NullFile::default();
        let error = file
            .writeback_range(0, 4096, FileWritebackFlags::WRITE)
            .unwrap_err();

        assert_eq!(error.kind(), std::io::ErrorKind::Unsupported);
    }
}
