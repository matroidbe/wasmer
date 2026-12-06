use std::task::Waker;

use serde::{Deserialize, Serialize};
use wasmer::FromToNativeWasmType;
use wasmer_wasix_types::wasi::{JoinFlags, JoinStatus, JoinStatusType, JoinStatusUnion, OptionPid};

use super::*;
use crate::{WasiProcess, syscalls::*};

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
enum JoinStatusResult {
    Nothing,
    ExitNormal(WasiProcessId, ExitCode),
    Err(Errno),
}

async fn wait_for_any_child(mut process: WasiProcess) -> JoinStatusResult {
    match process.join_any_child().await {
        Ok(Some((pid, exit_code))) => {
            tracing::trace!(%pid, %exit_code, "triggered child join");
            trace!(ret_id = pid.raw(), exit_code = exit_code.raw());
            JoinStatusResult::ExitNormal(pid, exit_code)
        }
        Ok(None) => {
            tracing::trace!("triggered child join (no child)");
            JoinStatusResult::Err(Errno::Child)
        }
        Err(err) => {
            tracing::trace!(%err, "error triggered on child join");
            JoinStatusResult::Err(err)
        }
    }
}

async fn wait_for_explicit_process(
    parent: Option<WasiProcess>,
    process: WasiProcess,
    pid: WasiProcessId,
) -> JoinStatusResult {
    let Some(status) = process.claim_join().await else {
        return JoinStatusResult::Nothing;
    };
    if let Some(parent) = parent {
        parent.remove_child_if_same(&process);
    }
    process.reap();
    let exit_code = status.unwrap_or_else(|_| Errno::Child.into());
    tracing::trace!(%exit_code, "triggered child join");
    JoinStatusResult::ExitNormal(pid, exit_code)
}

/// ### `proc_join()`
/// Joins the child process, blocking this one until the other finishes
///
/// ## Parameters
///
/// * `pid` - Handle of the child process to wait on
//#[instrument(level = "trace", skip_all, fields(pid = ctx.data().process.pid().raw()), ret)]
pub fn proc_join<M: MemorySize + 'static>(
    mut ctx: FunctionEnvMut<'_, WasiEnv>,
    pid_ptr: WasmPtr<OptionPid, M>,
    flags: JoinFlags,
    status_ptr: WasmPtr<JoinStatus, M>,
) -> Result<Errno, WasiError> {
    WasiEnv::do_pending_operations(&mut ctx)?;

    proc_join_internal(ctx, pid_ptr, flags, status_ptr)
}

pub(super) fn proc_join_internal<M: MemorySize + 'static>(
    mut ctx: FunctionEnvMut<'_, WasiEnv>,
    pid_ptr: WasmPtr<OptionPid, M>,
    flags: JoinFlags,
    status_ptr: WasmPtr<JoinStatus, M>,
) -> Result<Errno, WasiError> {
    ctx = wasi_try_ok!(maybe_snapshot::<M>(ctx)?);

    // This lambda will look at what we wrote in the status variable
    // and use this to determine the return code sent back to the caller
    let ret_result = {
        move |ctx: FunctionEnvMut<'_, WasiEnv>, status: JoinStatusResult| {
            let mut ret = Errno::Success;

            let view = unsafe { ctx.data().memory_view(&ctx) };
            let status = match status {
                JoinStatusResult::Nothing => JoinStatus {
                    tag: JoinStatusType::Nothing,
                    u: JoinStatusUnion { nothing: 0 },
                },
                JoinStatusResult::ExitNormal(pid, exit_code) => {
                    let option_pid = OptionPid {
                        tag: OptionTag::Some,
                        pid: pid.raw() as Pid,
                    };
                    pid_ptr.write(&view, option_pid).ok();

                    JoinStatus {
                        tag: JoinStatusType::ExitNormal,
                        u: JoinStatusUnion {
                            exit_normal: exit_code.into(),
                        },
                    }
                }
                JoinStatusResult::Err(err) => {
                    ret = err;
                    JoinStatus {
                        tag: JoinStatusType::Nothing,
                        u: JoinStatusUnion { nothing: 0 },
                    }
                }
            };
            wasi_try_mem_ok!(status_ptr.write(&view, status));
            Ok(ret)
        }
    };

    // If we were just restored the stack then we were woken after a deep sleep
    // and the return calues are already set
    if let Some(status) = unsafe { handle_rewind::<M, _>(&mut ctx) } {
        let ret = ret_result(ctx, status);
        tracing::trace!("rewound join ret={:?}", ret);
        return ret;
    }

    let env = ctx.data();
    let memory = unsafe { env.memory_view(&ctx) };
    let option_pid = wasi_try_mem_ok!(pid_ptr.read(&memory));
    let option_pid = match option_pid.tag {
        OptionTag::None => None,
        OptionTag::Some => Some(option_pid.pid),
        _ => return Ok(Errno::Inval),
    };
    tracing::trace!("filter_pid = {:?}", option_pid);

    // Clear the existing values (in case something goes wrong)
    wasi_try_mem_ok!(pid_ptr.write(
        &memory,
        OptionPid {
            tag: OptionTag::None,
            pid: 0,
        }
    ));
    wasi_try_mem_ok!(status_ptr.write(
        &memory,
        JoinStatus {
            tag: JoinStatusType::Nothing,
            u: JoinStatusUnion { nothing: 0 },
        }
    ));

    // If the ID is maximum then it means wait for any of the children
    let pid = match option_pid {
        None => {
            let mut process = ctx.data_mut().process.clone();

            if flags.contains(JoinFlags::NON_BLOCKING) {
                let result = match process.try_join_any_child() {
                    Ok(Some((pid, exit_code))) => {
                        tracing::trace!(%pid, %exit_code, "triggered child join");
                        trace!(ret_id = pid.raw(), exit_code = exit_code.raw());
                        JoinStatusResult::ExitNormal(pid, exit_code)
                    }
                    Ok(None) => {
                        tracing::trace!("nonblocking child join found no exited child");
                        JoinStatusResult::Nothing
                    }
                    Err(err) => {
                        tracing::trace!(%err, "error triggered on child join");
                        JoinStatusResult::Err(err)
                    }
                };
                return ret_result(ctx, result);
            }

            // A postmaster wait must release the instance and linear memory
            // after the deep-sleep threshold rather than pinning both for the
            // lifetime of a child. The future performs claim/removal/reap
            // before its serializable result is captured for rewind.
            let action = __asyncify_with_deep_sleep::<M, _, _>(ctx, wait_for_any_child(process))?;
            return match action {
                AsyncifyAction::Finish(ctx, result) => ret_result(ctx, result),
                AsyncifyAction::Unwind => Ok(Errno::Success),
            };
        }
        Some(pid) => pid,
    };

    // Otherwise we wait for the specific PID
    let pid: WasiProcessId = pid.into();

    // Waiting for a process that is an explicit child will join it
    // meaning it will no longer be a sub-process of the main process
    let (mut process, is_child_process) = {
        let inner = ctx.data().process.lock();
        let process = inner
            .children
            .iter()
            .filter(|c| c.pid == pid)
            .map(Clone::clone)
            .next();
        let is_child_process = process.is_some();
        (process, is_child_process)
    };

    // Otherwise it could be the case that we are waiting for a process
    // that is not a child of this process but may still be running
    if process.is_none() {
        process = ctx.data().control_plane.get_process(pid);
    }

    if let Some(process) = process {
        // We can already set the process ID
        wasi_try_mem_ok!(pid_ptr.write(
            &memory,
            OptionPid {
                tag: OptionTag::Some,
                pid: pid.raw(),
            }
        ));

        if flags.contains(JoinFlags::NON_BLOCKING) {
            if let Some(status) = process.try_claim_join() {
                if is_child_process {
                    ctx.data().process.remove_child_if_same(&process);
                }
                let exit_code = status.unwrap_or_else(|_| Errno::Child.into());
                process.reap();
                ret_result(ctx, JoinStatusResult::ExitNormal(pid, exit_code))
            } else {
                ret_result(ctx, JoinStatusResult::Nothing)
            }
        } else {
            // Wait for the process to finish
            let parent = is_child_process.then(|| ctx.data().process.clone());
            let action = __asyncify_with_deep_sleep::<M, _, _>(
                ctx,
                wait_for_explicit_process(parent, process, pid),
            )?;
            match action {
                AsyncifyAction::Finish(ctx, result) => ret_result(ctx, result),
                AsyncifyAction::Unwind => Ok(Errno::Success),
            }
        }
    } else {
        trace!(ret_id = pid.raw(), "status=nothing");
        ret_result(ctx, JoinStatusResult::Nothing)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{WasiControlPlane, os::task::thread::WasiMemoryLayout};
    use wasmer_types::ModuleHash;

    #[test]
    fn explicit_blocking_wait_claims_and_reaps_before_serialization() {
        let plane = WasiControlPlane::default();
        let (parent, _parent_main) = plane
            .new_process_with_main_thread(ModuleHash::random(), WasiMemoryLayout::default())
            .unwrap();
        let (child, _child_main) = plane
            .new_process_with_main_thread(ModuleHash::random(), WasiMemoryLayout::default())
            .unwrap();
        let child_pid = child.pid();
        parent.lock().children.push(child.clone());
        child.terminate(Errno::Success.into());

        let result = virtual_mio::block_on(wait_for_explicit_process(
            Some(parent.clone()),
            child.clone(),
            child_pid,
        ));

        assert_eq!(
            result,
            JoinStatusResult::ExitNormal(child_pid, Errno::Success.into())
        );
        assert!(parent.lock().children.is_empty());
        assert!(plane.get_process(child_pid).is_none());

        let encoded = bincode::serde::encode_to_vec(&result, bincode::config::legacy()).unwrap();
        let (decoded, _): (JoinStatusResult, usize) =
            bincode::serde::decode_from_slice(&encoded, bincode::config::legacy()).unwrap();
        assert_eq!(decoded, result);

        assert_eq!(
            virtual_mio::block_on(wait_for_explicit_process(Some(parent), child, child_pid,)),
            JoinStatusResult::Nothing
        );
    }

    #[test]
    fn any_child_blocking_wait_returns_one_serializable_claim() {
        let plane = WasiControlPlane::default();
        let (parent, _parent_main) = plane
            .new_process_with_main_thread(ModuleHash::random(), WasiMemoryLayout::default())
            .unwrap();
        let (child, _child_main) = plane
            .new_process_with_main_thread(ModuleHash::random(), WasiMemoryLayout::default())
            .unwrap();
        let child_pid = child.pid();
        parent.lock().children.push(child.clone());
        child.terminate(Errno::Success.into());

        let result = virtual_mio::block_on(wait_for_any_child(parent.clone()));
        assert_eq!(
            result,
            JoinStatusResult::ExitNormal(child_pid, Errno::Success.into())
        );
        assert!(parent.lock().children.is_empty());
        assert!(plane.get_process(child_pid).is_none());
    }

    #[test]
    fn blocking_join_payload_survives_beyond_the_deep_sleep_threshold() {
        use std::{
            thread,
            time::{Duration, Instant},
        };

        let plane = WasiControlPlane::default();
        let (parent, _parent_main) = plane
            .new_process_with_main_thread(ModuleHash::random(), WasiMemoryLayout::default())
            .unwrap();
        let (child, _child_main) = plane
            .new_process_with_main_thread(ModuleHash::random(), WasiMemoryLayout::default())
            .unwrap();
        let child_pid = child.pid();
        parent.lock().children.push(child.clone());

        let terminating_child = child.clone();
        let terminator = thread::spawn(move || {
            thread::sleep(Duration::from_millis(75));
            terminating_child.terminate(Errno::Success.into());
        });
        let started = Instant::now();
        let result = virtual_mio::block_on(wait_for_any_child(parent.clone()));
        let elapsed = started.elapsed();
        terminator.join().unwrap();

        assert!(
            elapsed >= Duration::from_millis(50),
            "join completed before the deep-sleep threshold: {elapsed:?}"
        );
        assert_eq!(
            result,
            JoinStatusResult::ExitNormal(child_pid, Errno::Success.into())
        );
        let encoded = bincode::serde::encode_to_vec(&result, bincode::config::legacy()).unwrap();
        let (decoded, _): (JoinStatusResult, usize) =
            bincode::serde::decode_from_slice(&encoded, bincode::config::legacy()).unwrap();
        assert_eq!(decoded, result);
        assert!(parent.lock().children.is_empty());
        assert!(plane.get_process(child_pid).is_none());
    }
}
