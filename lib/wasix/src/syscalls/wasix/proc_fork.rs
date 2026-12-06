use super::*;
use crate::{WasiVForkAsyncify, syscalls::*};
use serde::{Deserialize, Serialize};
use wasmer::AsStoreMut;

#[derive(Serialize, Deserialize)]
pub(crate) struct ForkResult {
    pub pid: Pid,
    pub ret: Errno,
}

/// ### `proc_fork()`
/// Forks the current process into a new subprocess. If the function
/// returns a zero then its the new subprocess. If it returns a positive
/// number then its the current process and the $pid represents the child.
#[instrument(level = "trace", skip_all, fields(pid = ctx.data().process.pid().raw()), ret)]
pub fn proc_fork<M: MemorySize>(
    mut ctx: FunctionEnvMut<'_, WasiEnv>,
    copy_memory: Bool,
    pid_ptr: WasmPtr<Pid, M>,
) -> Result<Errno, WasiError> {
    WasiEnv::do_pending_operations(&mut ctx)?;

    if let Some(context_switching_environment) = ctx.data().context_switching_environment.as_ref()
        && context_switching_environment.active_context_id()
            != context_switching_environment.main_context_id()
    {
        warn!(
            "process forking is only supported from the main context when using WASIX context-switching features"
        );
        return Ok(Errno::Notsup);
    }

    // If we were just restored then we need to return the value instead
    if let Some(result) = unsafe { handle_rewind::<M, ForkResult>(&mut ctx) } {
        if result.pid == 0 {
            trace!("handle_rewind - i am child (ret={})", result.ret);
        } else {
            trace!(
                "handle_rewind - i am parent (child={}, ret={})",
                result.pid, result.ret
            );
        }
        let memory = unsafe { ctx.data().memory_view(&ctx) };
        wasi_try_mem_ok!(pid_ptr.write(&memory, result.pid));
        return Ok(result.ret);
    }

    if copy_memory == Bool::True {
        warn!("copied-memory fork is unsupported; use vfork followed by exec");
        return Ok(Errno::Notsup);
    }
    trace!(%copy_memory, "capturing");

    if let Some(vfork) = ctx.data().vfork.as_ref() {
        warn!("process forking not supported in an active vfork");
        return Ok(Errno::Notsup);
    }

    let supports_asyncify = ctx
        .data()
        .inner()
        .main_module_instance_handles()
        .supports_asyncify_stack_rewind();
    if !supports_asyncify {
        warn!("process forking requires complete Asyncify stack-rewind exports");
        return Ok(Errno::Notsup);
    }
    trace!("using Asyncify vfork continuation backend");

    let env = ctx.data();
    let memory = unsafe { env.memory_view(&ctx) };

    // Seed the child return slot before stack capture. The parent continuation
    // overwrites it with the child pid when it rewinds.
    wasi_try_mem_ok!(pid_ptr.write(&memory, 0));

    // Fork the environment for a vfork continuation. The child shares the
    // current memory until proc_exec installs a fresh process image.
    let (mut child_env, child_handle, mut child_registration) = match ctx.data().fork_guarded() {
        Ok(p) => p,
        Err(err) => {
            debug!("could not fork process: {err}");
            // TODO: evaluate the appropriate error code, document it in the spec.
            return Ok(Errno::Perm);
        }
    };
    unwind::<M, _>(ctx, move |mut ctx, memory_stack, rewind_stack| {
        // Grab all the globals and serialize them
        let snapshot = match crate::utils::store::capture_store_snapshot(&mut ctx.as_store_mut()) {
            Ok(snapshot) => snapshot,
            Err(err) => return OnCalledAction::Trap(Box::new(WasiError::from(err))),
        };
        let store_data = { snapshot.serialize().unwrap() };
        let store_data = Bytes::from(store_data);
        let parent_tasks = ctx.data().tasks().clone();

        // Publish and lease both sides before the in-place process switch.
        // The current TaskWasm continues to own its original parent lease;
        // these guards make both identities explicit across deep sleep and
        // the later parent-resume transition.
        if let Err(err) = child_registration.commit_child() {
            warn!("failed to publish forked process: {err}");
            return OnCalledAction::Trap(Box::new(WasiError::Exit(Errno::Perm.into())));
        }
        let child_execution = match child_env.process.acquire_execution_guard() {
            Ok(execution) => execution,
            Err(err) => {
                warn!("failed to lease forked child execution: {err}");
                child_registration.rollback_child(Errno::Canceled.into());
                return OnCalledAction::Trap(Box::new(WasiError::Exit(Errno::Perm.into())));
            }
        };
        let parent_execution = match ctx.data().acquire_parent_execution_guard() {
            Ok(execution) => execution,
            Err(err) => {
                warn!("failed to retain vfork parent execution: {err}");
                child_execution.finish(Ok(Errno::Canceled.into()));
                child_registration.rollback_child(Errno::Canceled.into());
                return OnCalledAction::Trap(Box::new(WasiError::Exit(Errno::Perm.into())));
            }
        };

        // Replace the current environment only after both process leases
        // coexist. The parent environment remains local until rewind has
        // succeeded, making failure rollback non-blocking and exact.
        child_env.swap_inner(ctx.data_mut());
        std::mem::swap(ctx.data_mut(), &mut child_env);

        // Carry on as if the fork had taken place (which basically means
        // it prevents to be the new process with the old one suspended)
        // Rewind the stack and carry on
        match rewind::<M, _>(
            ctx.as_mut(),
            Some(memory_stack.freeze()),
            rewind_stack.clone().freeze(),
            store_data.clone(),
            ForkResult {
                pid: 0,
                ret: Errno::Success,
            },
        ) {
            Errno::Success => {
                parent_execution.arm_fail_closed();
                let previous_vfork = ctx.data_mut().vfork.replace(WasiVFork {
                    asyncify: Some(WasiVForkAsyncify {
                        rewind_stack: rewind_stack.clone(),
                        store_data: store_data.clone(),
                        is_64bit: M::is_64bit(),
                    }),
                    env: Box::new(child_env),
                    handle: child_handle,
                    parent_execution,
                    child_execution,
                });
                assert!(previous_vfork.is_none()); // Already checked above
                child_registration.complete_child_launch(&parent_tasks);
                OnCalledAction::InvokeAgain
            }
            err => {
                warn!("failed - could not rewind the stack - errno={}", err);
                // Restore the parent before releasing either side of the
                // failed switch. The original parent TaskWasm still owns
                // execution, so its supplemental guard is a safe handoff.
                ctx.data_mut().swap_inner(&mut child_env);
                let mut failed_child = std::mem::replace(ctx.data_mut(), child_env);
                failed_child.owned_handles.push(child_handle);
                child_execution.finish(Ok(err.into()));
                ctx.data_mut()
                    .restore_parent_execution_guard(parent_execution);
                child_registration.rollback_child(err.into());
                OnCalledAction::Trap(Box::new(WasiError::Exit(err.into())))
            }
        }
    })
}
