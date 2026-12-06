use super::*;
use crate::syscalls::*;

const RLIMIT_STACK: u32 = 3;
const RLIMIT_CORE: u32 = 4;
const RLIMIT_NOFILE: u32 = 7;
const RLIM_INFINITY: u64 = u64::MAX;

/// ### `proc_rlimit_get()`
/// Returns the current and maximum resource limit for the current process.
#[instrument(level = "trace", skip_all, fields(%resource, cur = field::Empty, max = field::Empty), ret)]
pub fn proc_rlimit_get<M: MemorySize>(
    ctx: FunctionEnvMut<'_, WasiEnv>,
    resource: u32,
    ret_cur: WasmPtr<Filesize, M>,
    ret_max: WasmPtr<Filesize, M>,
) -> Errno {
    let limit = match resource {
        RLIMIT_STACK => ctx
            .data()
            .runtime
            .resource_limits()
            .stack
            .unwrap_or(RLIM_INFINITY),
        RLIMIT_CORE => 0,
        RLIMIT_NOFILE => RLIM_INFINITY,
        _ => return Errno::Inval,
    };

    Span::current().record("cur", limit);
    Span::current().record("max", limit);

    let env = ctx.data();
    let memory = unsafe { env.memory_view(&ctx) };
    wasi_try_mem!(ret_cur.write(&memory, limit));
    wasi_try_mem!(ret_max.write(&memory, limit));
    Errno::Success
}
