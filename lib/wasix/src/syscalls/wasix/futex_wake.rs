use super::*;
use crate::syscalls::*;

fn remove_waiter_to_wake(futex: &mut WasiFutex) -> Option<(u64, Option<Waker>)> {
    let registered = futex
        .wakers
        .iter()
        .find_map(|(id, waker)| waker.as_ref().map(|_| *id));
    if let Some(id) = registered {
        return futex.wakers.remove(&id).map(|waker| (id, waker));
    }

    let first = futex.wakers.keys().copied().next()?;
    futex.wakers.remove(&first).map(|waker| (first, waker))
}

/// Wake up one thread that's blocked on futex_wait on this futex.
/// Returns true if this actually woke up such a thread,
/// or false if no thread was waiting on this futex.
///
/// ## Parameters
///
/// * `futex` - Memory location that holds a futex that others may be waiting on
#[instrument(level = "trace", skip_all, fields(futex_idx = field::Empty, woken = field::Empty), ret)]
pub fn futex_wake<M: MemorySize>(
    mut ctx: FunctionEnvMut<'_, WasiEnv>,
    futex_ptr: WasmPtr<u32, M>,
    ret_woken: WasmPtr<Bool, M>,
) -> Result<Errno, WasiError> {
    WasiEnv::do_pending_operations(&mut ctx)?;

    let env = ctx.data();
    let memory = unsafe { env.memory_view(&ctx) };

    let futex_addr: u64 = futex_ptr.offset().into();
    let (registry, futex_idx) = wasi_try_ok!(WasiFutexRegistry::resolve(&env.state, futex_addr));
    Span::current().record("futex_idx", futex_idx);
    let (woken, waker_to_wake) = registry.with(|guard| {
        if let Some(futex) = guard.futexes.get_mut(&futex_idx) {
            let mut waker_to_wake = None;
            if let Some((_poller_idx, waker)) = remove_waiter_to_wake(futex) {
                match waker {
                    Some(w) => {
                        waker_to_wake = Some(w);
                    }
                    None => {}
                }
            }
            if futex.wakers.is_empty() {
                guard.futexes.remove(&futex_idx);
            }
            tracing::trace!("wake(hit) on {futex_idx}");
            (true, waker_to_wake)
        } else {
            tracing::trace!("wake(miss) on {futex_idx}");
            (false, None)
        }
    });
    if let Some(waker) = waker_to_wake {
        waker.wake();
    }
    Span::current().record("woken", woken);

    let woken = match woken {
        false => Bool::False,
        true => Bool::True,
    };
    wasi_try_mem_ok!(ret_woken.write(&memory, woken));

    Ok(Errno::Success)
}

#[cfg(test)]
mod tests {
    use futures::task::noop_waker;

    use super::*;

    #[test]
    fn futex_wake_prefers_registered_waker() {
        let mut futex = WasiFutex::default();
        futex.wakers.insert(1, None);
        futex.wakers.insert(2, Some(noop_waker()));

        assert!(remove_waiter_to_wake(&mut futex).unwrap().1.is_some());
        assert!(futex.wakers.contains_key(&1));
        assert!(!futex.wakers.contains_key(&2));
    }

    #[test]
    fn futex_wake_consumes_unregistered_waiter_when_no_waker_exists() {
        let mut futex = WasiFutex::default();
        futex.wakers.insert(1, None);
        futex.wakers.insert(2, None);

        assert!(remove_waiter_to_wake(&mut futex).unwrap().1.is_none());
        assert!(!futex.wakers.contains_key(&1));
        assert!(futex.wakers.contains_key(&2));
    }
}
