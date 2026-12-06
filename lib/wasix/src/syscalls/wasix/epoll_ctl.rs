use wasmer_wasix_types::wasi::{EpollCtl, EpollEvent, EpollEventCtl, SubscriptionClock, Userdata};

use super::*;
use crate::{
    WasiInodes,
    fs::{Fd, InodeValFilePollGuard, InodeValFilePollGuardJoin},
    os::epoll::{EpollFd, EpollState, EpollSubState, EpollSubscriptionKey, register_epoll_handler},
    state::PollEventSet,
    syscalls::*,
};

fn install_subscription(
    target: &Fd,
    key: EpollSubscriptionKey,
    epoll_fd: &EpollFd,
    state: &Arc<EpollState>,
    subscription: &Arc<EpollSubState>,
) -> Result<(), Errno> {
    let close_registration = target
        .inner
        .ofd
        .register_epoll(state, subscription, key)
        .ok_or(Errno::Badf)?;
    subscription
        .attach_close_registration(close_registration)
        .map_err(|_| Errno::Badf)?;

    if let Some(join) =
        register_epoll_handler(target, key, epoll_fd, state.clone(), subscription.clone())?
    {
        subscription.add_join(join).map_err(|_| Errno::Badf)?;
    }
    Ok(())
}

fn add_subscription(
    target: &Fd,
    key: EpollSubscriptionKey,
    state: &Arc<EpollState>,
    event: &EpollEventCtl,
) -> Result<(), Errno> {
    let (epoll_fd, subscription) = state.prepare_add(key, event)?;
    match install_subscription(target, key, &epoll_fd, state, &subscription) {
        Ok(()) => Ok(()),
        Err(err) => {
            state.rollback_registration(key, &subscription);
            Err(err)
        }
    }
}

fn modify_subscription(
    target: &Fd,
    key: EpollSubscriptionKey,
    state: &Arc<EpollState>,
    event: &EpollEventCtl,
) -> Result<(), Errno> {
    let (epoll_fd, subscription, old_subscription) = state.prepare_mod(key, event)?;
    let old_epoll_fd = old_subscription.fd_meta();
    old_subscription.deactivate_and_detach();

    match install_subscription(target, key, &epoll_fd, state, &subscription) {
        Ok(()) => Ok(()),
        Err(err) => {
            state.rollback_registration(key, &subscription);
            let restored = state.prepare_restore(key, old_epoll_fd.clone())?;
            if let Err(reinstall_err) =
                install_subscription(target, key, &old_epoll_fd, state, &restored)
            {
                state.rollback_registration(key, &restored);
                tracing::warn!(
                    fd = key.fd(),
                    ?err,
                    ?reinstall_err,
                    "failed to reinstall previous epoll handler after MOD failure"
                );
                return Err(reinstall_err);
            }
            Err(err)
        }
    }
}

/// ### `epoll_ctl()`
/// Modifies an epoll interest list
/// Output:
/// - `Fd fd`
///   The new file handle that is used to modify or wait on the interest list
#[instrument(level = "trace", skip_all, fields(timeout_ms = field::Empty, fd_guards = field::Empty, seen = field::Empty, fd), ret)]
pub fn epoll_ctl<M: MemorySize + 'static>(
    mut ctx: FunctionEnvMut<'_, WasiEnv>,
    epfd: WasiFd,
    op: EpollCtl,
    fd: WasiFd,
    event_ref: WasmPtr<EpollEvent<M>, M>,
) -> Result<Errno, WasiError> {
    WasiEnv::do_pending_operations(&mut ctx)?;

    let env = ctx.data();

    let memory = unsafe { env.memory_view(&ctx) };
    let event = if event_ref.offset() != M::ZERO {
        Some(wasi_try_mem_ok!(event_ref.read(&memory)))
    } else {
        None
    };

    let event_ctl = event.map(|evt| EpollEventCtl {
        events: evt.events,
        ptr: evt.data.ptr.into(),
        fd: evt.data.fd,
        data1: evt.data.data1,
        data2: evt.data.data2,
    });

    wasi_try_ok!(epoll_ctl_internal(
        &mut ctx,
        epfd,
        op,
        fd,
        event_ctl.as_ref()
    )?);
    let env = ctx.data();

    #[cfg(feature = "journal")]
    if env.enable_journal {
        JournalEffector::save_epoll_ctl(&mut ctx, epfd, op, fd, event_ctl).map_err(|err| {
            tracing::error!("failed to save epoll_create event - {}", err);
            WasiError::Exit(ExitCode::from(Errno::Fault))
        })?;
    }

    Ok(Errno::Success)
}

pub(crate) fn epoll_ctl_internal(
    ctx: &mut FunctionEnvMut<'_, WasiEnv>,
    epfd: WasiFd,
    op: EpollCtl,
    fd: WasiFd,
    event_ctl: Option<&EpollEventCtl>,
) -> Result<Result<(), Errno>, WasiError> {
    let env = ctx.data();
    let epoll_entry = wasi_try_ok_ok!(env.state.fs.get_fd(epfd));
    let state = {
        let inode_guard = epoll_entry.inode.read();
        match inode_guard.deref() {
            Kind::Epoll { state } => state.clone(),
            _ => return Ok(Err(Errno::Inval)),
        }
    };
    if epfd == fd {
        return Ok(Err(Errno::Inval));
    }

    // Capture the target once. Numeric fd reuse after this point must not make
    // registration attach to a different open file description.
    let target = wasi_try_ok_ok!(env.state.fs.get_fd(fd));
    let key = EpollSubscriptionKey::new(fd, target.inner.ofd.id());

    let result = state.with_ctl_transaction(|| match op {
        EpollCtl::Add => event_ctl
            .ok_or(Errno::Inval)
            .and_then(|event| add_subscription(&target, key, &state, event)),
        EpollCtl::Mod => event_ctl
            .ok_or(Errno::Inval)
            .and_then(|event| modify_subscription(&target, key, &state, event)),
        EpollCtl::Del => state.apply_del(key),
        EpollCtl::Unknown => Err(Errno::Inval),
    });
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        fs::{FdInner, InodeVal, OpenFileDescription},
        net::socket::{InodeSocket, InodeSocketKind},
        os::epoll::drain_ready_events,
    };
    use std::{
        borrow::Cow,
        net::{Ipv4Addr, SocketAddr},
        sync::{Arc, Mutex, RwLock, atomic::AtomicU64},
        task::{Context, Poll},
    };
    use virtual_net::{
        InterestHandler, NetworkError, Result as NetResult, VirtualIoSource, VirtualTcpListener,
        VirtualTcpSocket,
    };
    use wasmer_wasix_types::wasi::EpollType;

    #[derive(Debug)]
    struct FailSecondHandlerInstall {
        calls: Arc<std::sync::atomic::AtomicUsize>,
        handler: Arc<Mutex<Option<Box<dyn InterestHandler + Send + Sync>>>>,
    }

    impl VirtualIoSource for FailSecondHandlerInstall {
        fn remove_handler(&mut self) {
            self.handler.lock().unwrap().take();
        }

        fn poll_read_ready(&mut self, _cx: &mut Context<'_>) -> Poll<NetResult<usize>> {
            Poll::Pending
        }

        fn poll_write_ready(&mut self, _cx: &mut Context<'_>) -> Poll<NetResult<usize>> {
            Poll::Pending
        }
    }

    impl VirtualTcpListener for FailSecondHandlerInstall {
        fn try_accept(&mut self) -> NetResult<(Box<dyn VirtualTcpSocket + Sync>, SocketAddr)> {
            Err(NetworkError::WouldBlock)
        }

        fn set_handler(
            &mut self,
            handler: Box<dyn InterestHandler + Send + Sync>,
        ) -> NetResult<()> {
            let call = self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
            if call == 2 {
                return Err(NetworkError::IOError);
            }
            *self.handler.lock().unwrap() = Some(handler);
            Ok(())
        }

        fn addr_local(&self) -> NetResult<SocketAddr> {
            Ok(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        }

        fn set_ttl(&mut self, _ttl: u8) -> NetResult<()> {
            Ok(())
        }

        fn ttl(&self) -> NetResult<u8> {
            Ok(64)
        }
    }

    #[test]
    fn failed_mod_rebuilds_active_old_subscription_with_fresh_identity() {
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let installed_handler = Arc::new(Mutex::new(None));
        let socket = InodeSocket::new(InodeSocketKind::TcpListener {
            socket: Box::new(FailSecondHandlerInstall {
                calls: calls.clone(),
                handler: installed_handler.clone(),
            }),
            accept_timeout: None,
        });
        let inodes = WasiInodes::new();
        let inode = inodes.add_inode_val(InodeVal {
            stat: RwLock::new(Default::default()),
            is_preopened: false,
            name: RwLock::new(Cow::Borrowed("mod-rollback-listener")),
            kind: RwLock::new(Kind::Socket { socket }),
        });
        let ofd = OpenFileDescription::new();
        let rights = Rights::POLL_FD_READWRITE | Rights::FD_READ;
        let target = Fd {
            inner: FdInner {
                rights,
                rights_inheriting: rights,
                flags: Fdflags::empty(),
                offset: Arc::new(AtomicU64::new(0)),
                ofd: ofd.clone(),
                readdir_cache: Default::default(),
                fd_flags: Fdflagsext::empty(),
            },
            open_flags: 0,
            inode,
            is_stdio: false,
        };
        target.acquire_descriptor();

        let state = Arc::new(EpollState::new());
        let key = EpollSubscriptionKey::new(42, ofd.id());
        let old_event = EpollEventCtl {
            events: EpollType::EPOLLIN,
            ptr: 0,
            fd: 42,
            data1: 11,
            data2: 0,
        };
        let new_event = EpollEventCtl {
            data1: 22,
            ..old_event
        };
        add_subscription(&target, key, &state, &old_event).unwrap();

        assert_eq!(
            modify_subscription(&target, key, &state, &new_event),
            Err(Errno::Pipe)
        );
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 3);
        assert_eq!(state.subscription_count(), 1);
        assert_eq!(ofd.epoll_registration_count(), 1);

        installed_handler
            .lock()
            .unwrap()
            .as_mut()
            .unwrap()
            .push_interest(virtual_mio::InterestType::Error);
        let events = drain_ready_events(&state, 8);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].0.data1(), 11);

        target.release_descriptor();
        assert_eq!(state.subscription_count(), 0);
    }
}
