use super::*;
use crate::WasiControlPlane;
use crate::syscalls::*;

/// ### `proc_signal()`
/// Sends a signal to a child process
///
/// ## Parameters
///
/// * `pid` - Handle of the child process to wait on
/// * `sig` - Signal to send the child process
#[instrument(level = "trace", skip_all, fields(%pid, ?sig), ret)]
pub fn proc_signal(
    mut ctx: FunctionEnvMut<'_, WasiEnv>,
    pid: Pid,
    sig: Signal,
) -> Result<Errno, WasiError> {
    let result = signal_registered_process(&ctx.data().control_plane, pid, sig);

    WasiEnv::do_pending_operations(&mut ctx)?;

    Ok(result)
}

fn signal_registered_process(control_plane: &WasiControlPlane, pid: Pid, sig: Signal) -> Errno {
    let pid: WasiProcessId = pid.into();
    let Some(process) = control_plane.get_process(pid) else {
        return Errno::Srch;
    };

    // POSIX signal zero is a liveness/permission probe. WASIX has no process
    // permission model here, so registry presence is the complete answer and
    // no signal may enter the guest's pending queue.
    if sig != Signal::Signone {
        process.signal_process(sig);
    }
    Errno::Success
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::os::task::thread::WasiMemoryLayout;
    use wasmer_types::ModuleHash;

    #[test]
    fn absent_pid_returns_srch_for_liveness_probe() {
        let plane = WasiControlPlane::default();

        assert_eq!(
            signal_registered_process(&plane, 42, Signal::Signone),
            Errno::Srch
        );
    }

    #[test]
    fn signal_zero_observes_existing_pid_without_delivery() {
        let plane = WasiControlPlane::default();
        let (process, main) = plane
            .new_process_with_main_thread(ModuleHash::random(), WasiMemoryLayout::default())
            .unwrap();

        assert_eq!(
            signal_registered_process(&plane, process.pid().raw(), Signal::Signone),
            Errno::Success
        );
        assert!(main.pop_signals().is_empty());
    }

    #[test]
    fn real_signal_delivery_is_unchanged() {
        let plane = WasiControlPlane::default();
        let (process, main) = plane
            .new_process_with_main_thread(ModuleHash::random(), WasiMemoryLayout::default())
            .unwrap();

        assert_eq!(
            signal_registered_process(&plane, process.pid().raw(), Signal::Sigusr1),
            Errno::Success
        );
        assert_eq!(main.pop_signals(), vec![Signal::Sigusr1]);
    }
}
