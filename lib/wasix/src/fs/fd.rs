use std::{
    borrow::Cow,
    collections::HashMap,
    path::PathBuf,
    sync::{
        Arc, Mutex, OnceLock, RwLock, RwLockReadGuard, RwLockWriteGuard, Weak,
        atomic::{AtomicU64, Ordering},
    },
};

#[cfg(feature = "enable-serde")]
use serde_derive::{Deserialize, Serialize};
use virtual_fs::{Pipe, PipeRx, PipeTx, VirtualDirectory, VirtualFile};
use virtual_mio::InterestHandlerFanout;
use wasmer_wasix_types::wasi::{
    Errno, Fd as WasiFd, Fdflags, Fdflagsext, Filestat, Filetype, Rights,
};

use crate::net::socket::InodeSocket;
use crate::os::epoll::{EpollState, EpollSubState, EpollSubscriptionKey};

use super::{InodeGuard, InodeWeakGuard, NotificationInner};

pub type ReaddirSnapshot = Arc<Vec<(String, Filetype, u64)>>;
pub type ReaddirCache = Arc<RwLock<Option<ReaddirSnapshot>>>;
pub(crate) type DirectorySyncHandle = Arc<dyn VirtualDirectory + Send + Sync + 'static>;

static NEXT_OPEN_FILE_DESCRIPTION_ID: AtomicU64 = AtomicU64::new(1);

#[derive(Debug)]
struct EpollReverseRegistration {
    state: Weak<EpollState>,
    subscription: Weak<EpollSubState>,
    key: EpollSubscriptionKey,
}

#[derive(Debug, Default)]
struct OpenFileDescriptionMutable {
    descriptor_count: u32,
    next_registration_id: u64,
    registrations: HashMap<u64, EpollReverseRegistration>,
}

/// Lifecycle shared by descriptors produced by dup/fork from one open file
/// description. Independent opens get distinct identities even when they
/// reference the same inode.
#[derive(Debug)]
pub(crate) struct OpenFileDescription {
    id: u64,
    mutable: Mutex<OpenFileDescriptionMutable>,
    interest_fanout: OnceLock<InterestHandlerFanout>,
    /// A real opened directory descriptor, or the error encountered while
    /// acquiring one. `None` means this OFD is not a sync-capable directory.
    /// Keeping the result on the OFD preserves identity across dup/fork and
    /// ensures unsupported backends fail closed when sync is requested.
    directory_sync: Option<Result<DirectorySyncHandle, Errno>>,
}

impl OpenFileDescription {
    pub(crate) fn new() -> Arc<Self> {
        Self::new_with_directory_sync(None)
    }

    pub(crate) fn new_with_directory_sync(
        directory_sync: Option<Result<DirectorySyncHandle, Errno>>,
    ) -> Arc<Self> {
        let id = NEXT_OPEN_FILE_DESCRIPTION_ID
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |current| {
                current.checked_add(1)
            })
            .expect("open-file-description identity space exhausted");
        Arc::new(Self {
            id,
            mutable: Mutex::new(OpenFileDescriptionMutable::default()),
            interest_fanout: OnceLock::new(),
            directory_sync,
        })
    }

    pub(crate) fn directory_sync(&self) -> Option<Result<DirectorySyncHandle, Errno>> {
        self.directory_sync.clone()
    }

    pub(crate) fn id(&self) -> u64 {
        self.id
    }

    #[cfg(test)]
    pub(crate) fn descriptor_count(&self) -> u32 {
        self.mutable.lock().unwrap().descriptor_count
    }

    pub(crate) fn interest_fanout(&self) -> InterestHandlerFanout {
        self.interest_fanout
            .get_or_init(InterestHandlerFanout::default)
            .clone()
    }

    #[cfg(test)]
    pub(crate) fn interest_fanout_initialized(&self) -> bool {
        self.interest_fanout.get().is_some()
    }

    #[cfg(test)]
    pub(crate) fn epoll_registration_count(&self) -> usize {
        self.mutable.lock().unwrap().registrations.len()
    }

    pub(crate) fn acquire_descriptor(&self) {
        let mut mutable = self.mutable.lock().unwrap();
        mutable.descriptor_count = mutable
            .descriptor_count
            .checked_add(1)
            .expect("open-file-description descriptor count overflow");
    }

    /// Releases one user-visible descriptor. Reverse epoll records are drained
    /// under the OFD lock and applied only after releasing it, avoiding an
    /// OFD-registry -> epoll-state lock-order dependency.
    pub(crate) fn release_descriptor(&self) -> bool {
        let registrations = {
            let mut mutable = self.mutable.lock().unwrap();
            mutable.descriptor_count = mutable
                .descriptor_count
                .checked_sub(1)
                .expect("open-file-description descriptor dropped too many times");
            if mutable.descriptor_count != 0 {
                return false;
            }
            std::mem::take(&mut mutable.registrations)
        };

        for registration in registrations.into_values() {
            let Some(state) = registration.state.upgrade() else {
                continue;
            };
            let Some(subscription) = registration.subscription.upgrade() else {
                continue;
            };
            state.remove_if_same(registration.key, &subscription);
        }
        true
    }

    pub(crate) fn register_epoll(
        self: &Arc<Self>,
        state: &Arc<EpollState>,
        subscription: &Arc<EpollSubState>,
        key: EpollSubscriptionKey,
    ) -> Option<EpollRegistrationGuard> {
        let mut mutable = self.mutable.lock().unwrap();
        if mutable.descriptor_count == 0 {
            return None;
        }

        let registration_id = mutable.next_registration_id;
        mutable.next_registration_id = mutable
            .next_registration_id
            .checked_add(1)
            .expect("epoll reverse-registration identity space exhausted");
        mutable.registrations.insert(
            registration_id,
            EpollReverseRegistration {
                state: Arc::downgrade(state),
                subscription: Arc::downgrade(subscription),
                key,
            },
        );
        Some(EpollRegistrationGuard {
            description: Arc::downgrade(self),
            registration_id,
        })
    }
}

#[cfg(feature = "enable-serde")]
fn default_open_file_description() -> Arc<OpenFileDescription> {
    OpenFileDescription::new()
}

#[derive(Debug)]
pub(crate) struct EpollRegistrationGuard {
    description: Weak<OpenFileDescription>,
    registration_id: u64,
}

impl Drop for EpollRegistrationGuard {
    fn drop(&mut self) {
        let Some(description) = self.description.upgrade() else {
            return;
        };
        description
            .mutable
            .lock()
            .unwrap()
            .registrations
            .remove(&self.registration_id);
    }
}

#[derive(Debug, Clone)]
#[cfg_attr(feature = "enable-serde", derive(Serialize, Deserialize))]
pub struct Fd {
    #[cfg_attr(feature = "enable-serde", serde(flatten))]
    pub inner: FdInner,

    /// Flags that determine how the [`Fd`] can be used.
    ///
    /// Used when reopening a [`VirtualFile`] during deserialization.
    pub open_flags: u16,
    pub inode: InodeGuard,
    pub is_stdio: bool,
}

// This struct contains the bits of Fd that are safe to mutate, so that
// FdList::get_mut can safely return mutable references.
#[derive(Debug, Clone)]
#[cfg_attr(feature = "enable-serde", derive(Serialize, Deserialize))]
pub struct FdInner {
    pub rights: Rights,
    pub rights_inheriting: Rights,
    pub flags: Fdflags,         // This is file table related flags, not fd flags
    pub offset: Arc<AtomicU64>, // This also belongs in the file table
    /// Identity and lifecycle of the underlying open file description. This
    /// is shared by dup/fork but not by independent opens of the same inode.
    ///
    /// `enable-serde` currently reconstructs this skipped field independently
    /// for every deserialized `Fd`; it therefore does not preserve dup/fork
    /// OFD topology, reverse epoll registrations, or live directory-sync
    /// handles. A topology-aware snapshot representation is required before
    /// restored descriptors can make the same lifecycle/durability guarantees
    /// as live descriptors. The sealed PostgreSQL runtime does not enable
    /// journaling; enabling it remains a release blocker for this path.
    #[cfg_attr(
        feature = "enable-serde",
        serde(skip, default = "default_open_file_description")
    )]
    pub(crate) ofd: Arc<OpenFileDescription>,
    #[cfg_attr(feature = "enable-serde", serde(skip, default))]
    pub readdir_cache: ReaddirCache,
    pub fd_flags: Fdflagsext, // This is the actual FD flags that belongs here
}

impl Fd {
    /// This [`Fd`] can be used with read system calls.
    pub const READ: u16 = 1;
    /// This [`Fd`] can be used with write system calls.
    pub const WRITE: u16 = 2;
    /// This [`Fd`] can append in write system calls. Note that the append
    /// permission implies the write permission.
    pub const APPEND: u16 = 4;
    /// This [`Fd`] will delete everything before writing. Note that truncate
    /// permissions require the write permission.
    ///
    /// This permission is currently unused when deserializing.
    pub const TRUNCATE: u16 = 8;
    /// This [`Fd`] may create a file before writing to it. Note that create
    /// permissions require write permissions.
    ///
    /// This permission is currently unused when deserializing.
    pub const CREATE: u16 = 16;

    pub(crate) fn acquire_descriptor(&self) {
        self.inner.ofd.acquire_descriptor();
        self.inode.acquire_handle();
    }

    pub(crate) fn release_descriptor(&self) {
        let last_description_handle = self.inner.ofd.release_descriptor();
        if last_description_handle && let Kind::Epoll { state } = &*self.inode.read() {
            state.close();
        }
        self.inode.drop_one_handle();
    }
}

/// A file that Wasi knows about that may or may not be open
#[derive(Debug)]
#[cfg_attr(feature = "enable-serde", derive(Serialize, Deserialize))]
pub struct InodeVal {
    pub stat: RwLock<Filestat>,
    pub is_preopened: bool,
    pub name: RwLock<Cow<'static, str>>,
    pub kind: RwLock<Kind>,
}

impl InodeVal {
    pub fn read(&self) -> RwLockReadGuard<'_, Kind> {
        self.kind.read().unwrap()
    }

    pub fn write(&self) -> RwLockWriteGuard<'_, Kind> {
        self.kind.write().unwrap()
    }
}

/// The core of the filesystem abstraction.  Includes directories,
/// files, and symlinks.
#[derive(Debug)]
#[cfg_attr(feature = "enable-serde", derive(Serialize, Deserialize))]
pub enum Kind {
    File {
        /// The open file, if it's open
        #[cfg_attr(feature = "enable-serde", serde(skip))]
        handle: Option<Arc<RwLock<Box<dyn VirtualFile + Send + Sync + 'static>>>>,
        /// The path on the host system where the file is located
        /// This is deprecated and will be removed soon
        path: PathBuf,
        /// Marks the file as a special file that only one `fd` can exist for
        /// This is useful when dealing with host-provided special files that
        /// should be looked up by path
        /// TOOD: clarify here?
        fd: Option<u32>,
    },
    #[cfg_attr(feature = "enable-serde", serde(skip))]
    Socket {
        /// Represents a networking socket
        socket: InodeSocket,
    },
    #[cfg_attr(feature = "enable-serde", serde(skip))]
    PipeTx {
        tx: PipeTx,
    },
    #[cfg_attr(feature = "enable-serde", serde(skip))]
    PipeRx {
        rx: PipeRx,
    },
    #[cfg_attr(feature = "enable-serde", serde(skip))]
    DuplexPipe {
        pipe: Pipe,
    },
    #[cfg_attr(feature = "enable-serde", serde(skip))]
    Epoll {
        state: Arc<EpollState>,
    },
    Dir {
        /// Parent directory
        parent: InodeWeakGuard,
        /// The path on the host system where the directory is located
        // TODO: wrap it like VirtualFile
        path: PathBuf,
        /// The entries of a directory are lazily filled.
        entries: HashMap<String, InodeGuard>,
    },
    /// The same as Dir but without the irrelevant bits
    /// The root is immutable after creation; generally the Kind::Root
    /// branch of whatever code you're writing will be a simpler version of
    /// your Kind::Dir logic
    Root {
        entries: HashMap<String, InodeGuard>,
    },
    /// The first two fields are data _about_ the symlink
    /// the last field is the data _inside_ the symlink
    ///
    /// `base_po_dir` should never be the root because:
    /// - Right now symlinks are not allowed in the immutable root
    /// - There is always a closer pre-opened dir to the symlink file (by definition of the root being a collection of preopened dirs)
    Symlink {
        /// The preopened dir that this symlink file is relative to (via `path_to_symlink`)
        base_po_dir: WasiFd,
        /// The path to the symlink from the `base_po_dir`
        path_to_symlink: PathBuf,
        /// the value of the symlink as a relative path
        relative_path: PathBuf,
    },
    Buffer {
        buffer: Vec<u8>,
    },
    EventNotifications {
        inner: Arc<NotificationInner>,
    },
}
