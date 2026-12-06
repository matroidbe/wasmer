use super::*;
use crate::syscalls::*;

/// Wake up all threads that are waiting on futex_wait on this futex.
///
/// ## Parameters
///
/// * `futex` - Memory location that holds a futex that others may be waiting on
#[instrument(level = "trace", skip_all, fields(futex_idx = field::Empty, woken = field::Empty), ret)]
pub fn futex_wake_all<M: MemorySize>(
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
    let (woken, wakers_to_wake) = registry.with(|guard| {
        if let Some(futex) = guard.futexes.remove(&futex_idx) {
            let mut wakers_to_wake = Vec::new();
            for (poller_idx, waker) in futex.wakers {
                if let Some(waker) = waker {
                    wakers_to_wake.push(waker);
                }
            }
            tracing::trace!("wake_all (hit) on {futex_idx}");
            (true, wakers_to_wake)
        } else {
            tracing::trace!("wake_all (miss) on {futex_idx}");
            (false, Vec::new())
        }
    });
    for waker in wakers_to_wake {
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
