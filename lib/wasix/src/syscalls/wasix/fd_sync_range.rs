use super::*;
use crate::syscalls::*;
use virtual_fs::FileWritebackFlags;

const SYNC_FILE_RANGE_WAIT_BEFORE: u32 = 1;
const SYNC_FILE_RANGE_WRITE: u32 = 2;
const SYNC_FILE_RANGE_WAIT_AFTER: u32 = 4;
const SYNC_FILE_RANGE_WAIT_BEFORE_WRITE: u32 = SYNC_FILE_RANGE_WAIT_BEFORE | SYNC_FILE_RANGE_WRITE;
const SYNC_FILE_RANGE_WAIT_BEFORE_WAIT_AFTER: u32 =
    SYNC_FILE_RANGE_WAIT_BEFORE | SYNC_FILE_RANGE_WAIT_AFTER;
const SYNC_FILE_RANGE_WRITE_WAIT_AFTER: u32 = SYNC_FILE_RANGE_WRITE | SYNC_FILE_RANGE_WAIT_AFTER;
const SYNC_FILE_RANGE_VALID_FLAGS: u32 =
    SYNC_FILE_RANGE_WAIT_BEFORE | SYNC_FILE_RANGE_WRITE | SYNC_FILE_RANGE_WAIT_AFTER;

/// ### `fd_sync_range()`
///
/// Starts and/or waits for writeback of a byte range without implying crash
/// durability. This is the WASIX counterpart of Linux `sync_file_range(2)`;
/// callers must still use `fd_datasync` or `fd_sync` at durability boundaries.
#[instrument(
    level = "trace",
    skip_all,
    fields(%fd, %offset, %len, flags = format_args!("{flags:#x}")),
    ret
)]
pub fn fd_sync_range(
    mut ctx: FunctionEnvMut<'_, WasiEnv>,
    fd: WasiFd,
    offset: i64,
    len: i64,
    flags: u32,
) -> Result<Errno, WasiError> {
    WasiEnv::do_pending_operations(&mut ctx)?;

    match fd_sync_range_internal(&mut ctx, fd, offset, len, flags) {
        Ok(()) => Ok(Errno::Success),
        Err(error) => Ok(error),
    }
}

pub(crate) fn fd_sync_range_internal(
    ctx: &mut FunctionEnvMut<'_, WasiEnv>,
    fd: WasiFd,
    offset: i64,
    len: i64,
    flags: u32,
) -> Result<(), Errno> {
    let env = ctx.data();
    let (_, mut state) = unsafe { env.get_memory_and_wasi_state(&ctx, 0) };
    let fd_entry = state.fs.get_fd(fd)?;
    let inode = fd_entry.inode;

    require_fd_sync_range_right(fd_entry.inner.rights)?;

    delegate_fd_sync_range(offset, len, flags, |offset, len, flags| {
        let guard = inode.read();
        sync_range_inode_kind(guard.deref(), offset, len, flags)
    })
}

fn sync_range_inode_kind(
    kind: &Kind,
    offset: u64,
    len: u64,
    flags: FileWritebackFlags,
) -> Result<(), Errno> {
    match kind {
        Kind::File {
            handle: Some(handle),
            ..
        } => handle
            .read()
            .map_err(|_| Errno::Fault)?
            .writeback_range(offset, len, flags)
            .map_err(fd_sync_range_io_error),
        Kind::File { handle: None, .. } => Err(Errno::Badf),
        Kind::Buffer { .. } => Err(Errno::Nosys),
        Kind::PipeRx { .. } | Kind::PipeTx { .. } | Kind::DuplexPipe { .. } => Err(Errno::Spipe),
        // The product ABI exposes range writeback only for regular
        // VirtualFile handles. Linux may accept native directory fds, but that
        // is outside PostgreSQL's use and is not emulated here.
        Kind::Dir { .. } | Kind::Root { .. } => Err(Errno::Badf),
        Kind::Socket { .. } => Err(Errno::Spipe),
        Kind::Symlink { .. } | Kind::EventNotifications { .. } | Kind::Epoll { .. } => {
            Err(Errno::Badf)
        }
    }
}

fn require_fd_sync_range_right(rights: Rights) -> Result<(), Errno> {
    // sync_file_range schedules or waits for writeback; it is not a
    // durability boundary. PostgreSQL intentionally invokes it on O_RDONLY
    // descriptors, so require the range-advice capability rather than a write
    // or data-sync capability.
    if rights.contains(Rights::FD_ADVISE) {
        Ok(())
    } else {
        Err(Errno::Notcapable)
    }
}

fn delegate_fd_sync_range(
    offset: i64,
    len: i64,
    flags: u32,
    delegate: impl FnOnce(u64, u64, FileWritebackFlags) -> Result<(), Errno>,
) -> Result<(), Errno> {
    if offset < 0 || len < 0 || flags & !SYNC_FILE_RANGE_VALID_FLAGS != 0 {
        return Err(Errno::Inval);
    }

    // Linux requires a representable signed exclusive end. len=0 is the
    // through-EOF sentinel and therefore has no finite end to check.
    if len > 0 {
        offset.checked_add(len).ok_or(Errno::Inval)?;
    }

    let flags = FileWritebackFlags::from_bits(flags).ok_or(Errno::Inval)?;
    delegate(offset as u64, len as u64, flags)
}

fn fd_sync_range_io_error(error: io::Error) -> Errno {
    #[cfg(target_os = "linux")]
    if let Some(error) = error.raw_os_error() {
        return match error {
            libc::EACCES => Errno::Access,
            libc::EBADF => Errno::Badf,
            libc::EINVAL => Errno::Inval,
            libc::EIO => Errno::Io,
            libc::ENOMEM => Errno::Nomem,
            libc::ENOSPC => Errno::Nospc,
            libc::ENOSYS => Errno::Nosys,
            libc::EOPNOTSUPP => Errno::Notsup,
            libc::EOVERFLOW => Errno::Overflow,
            libc::EPERM => Errno::Perm,
            libc::ESPIPE => Errno::Spipe,
            _ => return map_io_err(io::Error::from_raw_os_error(error)),
        };
    }

    match error.kind() {
        io::ErrorKind::InvalidInput => Errno::Inval,
        io::ErrorKind::Unsupported => Errno::Nosys,
        _ => map_io_err(error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fd_sync_range_maps_all_exact_flag_combinations() {
        for raw_flags in 0..=SYNC_FILE_RANGE_VALID_FLAGS {
            let mut observed = None;
            delegate_fd_sync_range(17, 23, raw_flags, |offset, len, flags| {
                observed = Some((offset, len, flags.bits()));
                Ok(())
            })
            .unwrap();

            assert_eq!(observed, Some((17, 23, raw_flags)));
        }
    }

    #[test]
    fn fd_sync_range_rejects_negative_overflowing_and_unknown_ranges() {
        let cases = [
            (-1, 0, 0),
            (0, -1, 0),
            (i64::MAX, 1, 0),
            (i64::MAX - 1, 2, 0),
            (0, 0, SYNC_FILE_RANGE_VALID_FLAGS + 1),
        ];

        for (offset, len, flags) in cases {
            let mut calls = 0;
            let result = delegate_fd_sync_range(offset, len, flags, |_, _, _| {
                calls += 1;
                Ok(())
            });
            assert_eq!(result, Err(Errno::Inval));
            assert_eq!(calls, 0);
        }
    }

    #[test]
    fn fd_sync_range_preserves_zero_length_and_maximum_finite_range() {
        let mut observed = Vec::new();
        for (offset, len) in [(9, 0), (i64::MAX - 1, 1)] {
            delegate_fd_sync_range(offset, len, 0, |offset, len, flags| {
                observed.push((offset, len, flags.bits()));
                Ok(())
            })
            .unwrap();
        }

        assert_eq!(observed, vec![(9, 0, 0), (i64::MAX as u64 - 1, 1, 0)]);
    }

    #[test]
    fn fd_sync_range_maps_unsupported_backends_to_nosys() {
        let result = delegate_fd_sync_range(0, 4096, SYNC_FILE_RANGE_WRITE, |_, _, _| {
            Err(fd_sync_range_io_error(io::ErrorKind::Unsupported.into()))
        });

        assert_eq!(result, Err(Errno::Nosys));
    }

    #[test]
    fn fd_sync_range_read_only_advice_right_is_accepted() {
        assert_eq!(
            require_fd_sync_range_right(Rights::FD_READ),
            Err(Errno::Notcapable)
        );
        assert_eq!(
            require_fd_sync_range_right(Rights::FD_READ | Rights::FD_ADVISE),
            Ok(())
        );
    }

    #[test]
    fn fd_sync_range_directory_is_badf() {
        let directory = Kind::Root {
            entries: Default::default(),
        };
        assert_eq!(
            sync_range_inode_kind(&directory, 0, 0, FileWritebackFlags::empty()),
            Err(Errno::Badf)
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn fd_sync_range_preserves_linux_writeback_errnos() {
        let cases = [
            (libc::EBADF, Errno::Badf),
            (libc::EINVAL, Errno::Inval),
            (libc::EIO, Errno::Io),
            (libc::ENOMEM, Errno::Nomem),
            (libc::ENOSPC, Errno::Nospc),
            (libc::ESPIPE, Errno::Spipe),
        ];

        for (host_errno, expected) in cases {
            assert_eq!(
                fd_sync_range_io_error(io::Error::from_raw_os_error(host_errno)),
                expected
            );
        }
    }
}
