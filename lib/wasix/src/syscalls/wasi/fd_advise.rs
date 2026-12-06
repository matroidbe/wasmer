use super::*;
use crate::syscalls::*;
use virtual_fs::FileAdvice;

/// ### `fd_advise()`
/// Advise the system about how a file will be used
/// Inputs:
/// - `Fd fd`
///     The file descriptor the advice applies to
/// - `Filesize offset`
///     The offset from which the advice applies
/// - `Filesize len`
///     The length from the offset to which the advice applies
/// - `__wasi_advice_t advice`
///     The advice to give
#[instrument(level = "trace", skip_all, fields(%fd, %offset, %len, ?advice), ret)]
pub fn fd_advise(
    mut ctx: FunctionEnvMut<'_, WasiEnv>,
    fd: WasiFd,
    offset: Filesize,
    len: Filesize,
    advice: Advice,
) -> Result<Errno, WasiError> {
    WasiEnv::do_pending_operations(&mut ctx)?;

    if let Err(error) = fd_advise_internal(&mut ctx, fd, offset, len, advice) {
        return Ok(error);
    }
    let env = ctx.data();

    #[cfg(feature = "journal")]
    if env.enable_journal {
        JournalEffector::save_fd_advise(&mut ctx, fd, offset, len, advice).map_err(|err| {
            tracing::error!("failed to save file descriptor advise event - {}", err);
            WasiError::Exit(ExitCode::from(Errno::Fault))
        })?;
    }

    Ok(Errno::Success)
}

pub(crate) fn fd_advise_internal(
    ctx: &mut FunctionEnvMut<'_, WasiEnv>,
    fd: WasiFd,
    offset: Filesize,
    len: Filesize,
    advice: Advice,
) -> Result<(), Errno> {
    let env = ctx.data();
    let (_, mut state) = unsafe { env.get_memory_and_wasi_state(&ctx, 0) };
    let fd_entry = state.fs.get_fd(fd)?;
    let inode = fd_entry.inode;

    require_fd_advise_right(fd_entry.inner.rights)?;

    delegate_fd_advice(offset, len, advice, |offset, len, advice| {
        let guard = inode.read();
        advise_inode_kind(guard.deref(), offset, len, advice)
    })
}

fn require_fd_advise_right(rights: Rights) -> Result<(), Errno> {
    if rights.contains(Rights::FD_ADVISE) {
        Ok(())
    } else {
        Err(Errno::Notcapable)
    }
}

fn advise_inode_kind(
    kind: &Kind,
    offset: Filesize,
    len: Filesize,
    advice: FileAdvice,
) -> Result<(), Errno> {
    match kind {
        Kind::File {
            handle: Some(handle),
            ..
        } => handle
            .read()
            .map_err(|_| Errno::Fault)?
            .advise(offset, len, advice)
            .map_err(fd_advise_io_error),
        Kind::File { handle: None, .. } => Err(Errno::Badf),
        Kind::Buffer { .. } => Err(Errno::Notsup),
        Kind::PipeRx { .. } | Kind::PipeTx { .. } | Kind::DuplexPipe { .. } => Err(Errno::Spipe),
        // Preview1 fd_advise classifies directories as invalid descriptors
        // even though Linux posix_fadvise happens to accept directory fds.
        Kind::Dir { .. } | Kind::Root { .. } => Err(Errno::Badf),
        Kind::Socket { .. }
        | Kind::Symlink { .. }
        | Kind::EventNotifications { .. }
        | Kind::Epoll { .. } => Err(Errno::Badf),
    }
}

fn delegate_fd_advice(
    offset: Filesize,
    len: Filesize,
    advice: Advice,
    delegate: impl FnOnce(Filesize, Filesize, FileAdvice) -> Result<(), Errno>,
) -> Result<(), Errno> {
    offset.checked_add(len).ok_or(Errno::Inval)?;
    let advice = match advice {
        Advice::Normal => FileAdvice::Normal,
        Advice::Sequential => FileAdvice::Sequential,
        Advice::Random => FileAdvice::Random,
        Advice::Willneed => FileAdvice::WillNeed,
        Advice::Dontneed => FileAdvice::DontNeed,
        Advice::Noreuse => FileAdvice::NoReuse,
        Advice::Unknown => return Err(Errno::Inval),
        _ => return Err(Errno::Inval),
    };
    delegate(offset, len, advice)
}

fn fd_advise_io_error(error: io::Error) -> Errno {
    #[cfg(target_os = "linux")]
    if let Some(error) = error.raw_os_error() {
        return match error {
            libc::EACCES => Errno::Access,
            libc::EBADF => Errno::Badf,
            libc::EINVAL => Errno::Inval,
            libc::EIO => Errno::Io,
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
        io::ErrorKind::Unsupported => Errno::Notsup,
        _ => map_io_err(error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fd_advise_maps_every_wasi_advice_exactly() {
        let cases = [
            (Advice::Normal, FileAdvice::Normal),
            (Advice::Sequential, FileAdvice::Sequential),
            (Advice::Random, FileAdvice::Random),
            (Advice::Willneed, FileAdvice::WillNeed),
            (Advice::Dontneed, FileAdvice::DontNeed),
            (Advice::Noreuse, FileAdvice::NoReuse),
        ];

        for (wasi_advice, expected) in cases {
            let mut observed = None;
            delegate_fd_advice(17, 23, wasi_advice, |offset, len, advice| {
                observed = Some((offset, len, advice));
                Ok(())
            })
            .unwrap();
            assert_eq!(observed, Some((17, 23, expected)));
        }
    }

    #[test]
    fn fd_advise_delegates_willneed_and_dontneed() {
        let mut observed = Vec::new();
        for advice in [Advice::Willneed, Advice::Dontneed] {
            delegate_fd_advice(4096, 8192, advice, |offset, len, advice| {
                observed.push((offset, len, advice));
                Ok(())
            })
            .unwrap();
        }

        assert_eq!(
            observed,
            vec![
                (4096, 8192, FileAdvice::WillNeed),
                (4096, 8192, FileAdvice::DontNeed),
            ]
        );
    }

    #[test]
    fn fd_advise_rejects_invalid_ranges_and_unknown_advice_without_delegating() {
        let mut calls = 0;
        let overflow = delegate_fd_advice(u64::MAX, 1, Advice::Willneed, |_, _, _| {
            calls += 1;
            Ok(())
        });
        assert_eq!(overflow, Err(Errno::Inval));

        let unknown = delegate_fd_advice(0, 0, Advice::Unknown, |_, _, _| {
            calls += 1;
            Ok(())
        });
        assert_eq!(unknown, Err(Errno::Inval));
        assert_eq!(calls, 0);
    }

    #[test]
    fn fd_advise_maps_unsupported_backend_to_notsup() {
        let result = delegate_fd_advice(0, 4096, Advice::Dontneed, |_, _, _| {
            Err(fd_advise_io_error(io::ErrorKind::Unsupported.into()))
        });

        assert_eq!(result, Err(Errno::Notsup));
    }

    #[test]
    fn fd_advise_missing_right_is_notcapable() {
        assert_eq!(
            require_fd_advise_right(Rights::empty()),
            Err(Errno::Notcapable)
        );
        assert_eq!(require_fd_advise_right(Rights::FD_ADVISE), Ok(()));
    }

    #[test]
    fn fd_advise_directory_is_badf() {
        let directory = Kind::Root {
            entries: Default::default(),
        };
        assert_eq!(
            advise_inode_kind(&directory, 0, 4096, FileAdvice::WillNeed),
            Err(Errno::Badf)
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn fd_advise_preserves_posix_fadvise_errnos() {
        let cases = [
            (libc::EBADF, Errno::Badf),
            (libc::EINVAL, Errno::Inval),
            (libc::EOVERFLOW, Errno::Overflow),
            (libc::ESPIPE, Errno::Spipe),
        ];

        for (host_errno, expected) in cases {
            assert_eq!(
                fd_advise_io_error(io::Error::from_raw_os_error(host_errno)),
                expected
            );
        }
    }
}
