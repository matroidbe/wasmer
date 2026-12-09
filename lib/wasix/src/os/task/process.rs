use crate::{WasiEnv, WasiRuntimeError, journal::SnapshotTrigger, runtime::VirtualTaskManager};
#[cfg(feature = "journal")]
use crate::{WasiResult, journal::JournalEffector, syscalls::do_checkpoint_from_outside, unwind};
use serde::{Deserialize, Serialize};
use std::{
    collections::{HashMap, HashSet},
    convert::TryInto,
    future::Future,
    ops::Range,
    pin::Pin,
    sync::{
        Arc, Condvar, Mutex, MutexGuard, RwLock, Weak,
        atomic::{AtomicBool, AtomicU32, Ordering},
    },
    task::{Context, Poll, Waker},
    time::Duration,
};
use tracing::trace;
use wasmer::FunctionEnvMut;
use wasmer_types::ModuleHash;
use wasmer_wasix_types::{
    types::Signal,
    wasi::{Errno, ExitCode, Snapshot0Clockid},
    wasix::ThreadStartType,
};

use crate::{
    WasiThread, WasiThreadHandle, WasiThreadId, os::task::signal::WasiSignalInterval,
    syscalls::platform_clock_time_get,
};

use super::{
    TaskStatus,
    backoff::WasiProcessCpuBackoff,
    control_plane::{ControlPlaneError, WasiControlPlaneHandle},
    signal::{SignalDeliveryError, SignalHandlerAbi},
    task_join_handle::{
        OwnedTaskStatus, TaskAbandonCallback, TaskCompletionCallback, TaskJoinHandle,
        terminate_and_reap_abandoned_task,
    },
    thread::{WasiMemoryLayout, WasiThreadError},
};

/// Represents the ID of a sub-process
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct WasiProcessId(u32);

impl WasiProcessId {
    pub fn raw(&self) -> u32 {
        self.0
    }
}

impl From<i32> for WasiProcessId {
    fn from(id: i32) -> Self {
        Self(id as u32)
    }
}

impl From<WasiProcessId> for i32 {
    fn from(val: WasiProcessId) -> Self {
        val.0 as i32
    }
}

impl From<u32> for WasiProcessId {
    fn from(id: u32) -> Self {
        Self(id)
    }
}

impl From<WasiProcessId> for u32 {
    fn from(val: WasiProcessId) -> Self {
        val.0
    }
}

impl std::fmt::Display for WasiProcessId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl std::fmt::Debug for WasiProcessId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

pub type LockableWasiProcessInner = Arc<(Mutex<WasiProcessInner>, Condvar)>;

/// Serializes process-tree admission and topology changes against reusable
/// epoch retirement. Every descendant inherits the same gate.
pub(crate) type WasiProcessTreeEpoch = Arc<RwLock<()>>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WasiProcessStartState {
    Pending,
    Committed,
    Aborted,
}

#[derive(Debug)]
struct WasiProcessStartInner {
    state: WasiProcessStartState,
}

/// A one-shot publication barrier for a tentative child. Task admission is
/// rejected while pending, because Wasmer instantiation itself may execute a
/// guest start function. Adoption and registry publication commit this gate
/// before any TaskWasm can be constructed.
#[derive(Debug, Clone)]
pub(crate) struct WasiProcessStartGate {
    inner: Arc<Mutex<WasiProcessStartInner>>,
}

impl WasiProcessStartGate {
    fn new(state: WasiProcessStartState) -> Self {
        Self {
            inner: Arc::new(Mutex::new(WasiProcessStartInner { state })),
        }
    }

    fn pending() -> Self {
        Self::new(WasiProcessStartState::Pending)
    }

    fn committed() -> Self {
        Self::new(WasiProcessStartState::Committed)
    }

    fn transition(&self, next: WasiProcessStartState) {
        let mut inner = self.inner.lock().unwrap();
        if inner.state != WasiProcessStartState::Pending {
            return;
        }
        inner.state = next;
    }

    pub(crate) fn commit(&self) {
        self.transition(WasiProcessStartState::Committed);
    }

    pub(crate) fn abort(&self) {
        self.transition(WasiProcessStartState::Aborted);
    }

    pub(crate) fn is_committed(&self) -> bool {
        self.inner.lock().unwrap().state == WasiProcessStartState::Committed
    }
}

/// Keeps a process non-reapable while accepted Wasm work can still execute.
/// It deliberately outlives terminal status and is released only after the
/// final callback (or cancellation/drop) has completed.
#[derive(Debug)]
pub struct WasiProcessExecutionLease {
    inner: Weak<(Mutex<WasiProcessInner>, Condvar)>,
}

struct WasiProcessQuiescenceFuture {
    inner: LockableWasiProcessInner,
}

impl Future for WasiProcessQuiescenceFuture {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let mut inner = self.inner.0.lock().unwrap();
        if inner.execution_leases == 0 && inner.pending_child_publications == 0 {
            return Poll::Ready(());
        }
        if !inner
            .quiescence_wakers
            .iter()
            .any(|waker| waker.will_wake(cx.waker()))
        {
            inner.quiescence_wakers.push(cx.waker().clone());
        }
        Poll::Pending
    }
}

impl Drop for WasiProcessExecutionLease {
    fn drop(&mut self) {
        let Some(inner) = self.inner.upgrade() else {
            return;
        };
        let mut state = inner.0.lock().unwrap();
        state.execution_leases = state
            .execution_leases
            .checked_sub(1)
            .expect("process execution lease underflow");
        notify_process_quiescence_if_ready(&mut state, &inner.1);
    }
}

fn notify_process_quiescence_if_ready(state: &mut WasiProcessInner, condvar: &Condvar) {
    if state.execution_leases == 0 && state.pending_child_publications == 0 {
        for waker in state.quiescence_wakers.drain(..) {
            waker.wake();
        }
        condvar.notify_all();
    }
}

/// Represents a process running within the compute state
/// TODO: fields should be private and only accessed via methods.
#[derive(Debug, Clone)]
pub struct WasiProcess {
    /// Unique ID of this process
    pub(crate) pid: WasiProcessId,
    /// Hash of the module that this process is using
    pub(crate) module_hash: ModuleHash,
    /// List of all the children spawned from this thread
    pub(crate) parent: Option<Weak<(Mutex<WasiProcessInner>, Condvar)>>,
    /// The inner protected region of the process with a conditional
    /// variable that is used for coordination such as snapshots.
    pub(crate) inner: LockableWasiProcessInner,
    /// Shared by this process and every descendant. The lock order is tree
    /// epoch, process inner, then the control-plane registry.
    pub(crate) tree_epoch: WasiProcessTreeEpoch,
    /// Child publication barrier inherited by every TaskWasm for this process.
    pub(crate) start_gate: WasiProcessStartGate,
    /// Reference back to the compute engine
    // TODO: remove this reference, access should happen via separate state instead
    // (we don't want cyclical references)
    pub(crate) compute: WasiControlPlaneHandle,
    /// Reference to the exit code for the main thread
    pub(crate) finished: Arc<OwnedTaskStatus>,
    /// POSIX wait status is consumable once, even when multiple parent waiters
    /// race through clones of the same process handle.
    pub(crate) join_claimed: Arc<AtomicBool>,
    /// Number of threads waiting for children to exit
    pub(crate) waiting: Arc<AtomicU32>,
    /// Number of tokens that are currently active and thus
    /// the exponential backoff of CPU is halted (as in CPU
    /// is allowed to run freely)
    pub(crate) cpu_run_tokens: Arc<AtomicU32>,
}

/// Execution ownership for host commands and vfork continuations that do not
/// naturally live inside one `TaskWasm`. Clones share one lease. Completing
/// the associated task publishes terminal status before releasing that lease;
/// abandoning the guard fails closed with `Canceled`.
#[derive(Clone, Debug)]
pub struct WasiProcessExecutionGuard {
    inner: Arc<WasiProcessExecutionGuardInner>,
}

#[derive(Debug)]
struct WasiProcessExecutionGuardInner {
    process: WasiProcess,
    lease: Mutex<Option<WasiProcessExecutionLease>>,
    fail_closed: AtomicBool,
    handoff_owner: Option<WasiProcessExecutionHandoffOwner>,
}

#[derive(Debug)]
struct WasiProcessExecutionHandoffOwner {
    thread: WasiThread,
    task_wasm_owner: Weak<()>,
}

impl WasiProcessExecutionGuardInner {
    fn finish(&self, status: Result<ExitCode, Arc<WasiRuntimeError>>) {
        let lease = self.lease.lock().unwrap().take();
        if lease.is_none() {
            return;
        }
        self.process.finished.set_finished(status);
        drop(lease);
    }
}

impl Drop for WasiProcessExecutionGuardInner {
    fn drop(&mut self) {
        let lease = self.lease.get_mut().unwrap().take();
        if lease.is_none() {
            return;
        }
        if self.fail_closed.load(Ordering::Acquire) {
            if let Some(owner) = &self.handoff_owner {
                owner.thread.set_status_finished(Ok(Errno::Canceled.into()));
            }
            // Losing an armed vfork owner is process-terminal. Mark every
            // registered thread before releasing the final quiescence lease;
            // the exact recorded thread above also covers a concurrent
            // registry removal.
            self.process.terminate(Errno::Canceled.into());
            self.process
                .finished
                .set_finished(Ok(Errno::Canceled.into()));
        }
        drop(lease);
    }
}

impl WasiProcessExecutionGuard {
    fn new(
        process: WasiProcess,
        lease: WasiProcessExecutionLease,
        fail_closed: bool,
        handoff_owner: Option<WasiProcessExecutionHandoffOwner>,
    ) -> Self {
        Self {
            inner: Arc::new(WasiProcessExecutionGuardInner {
                process,
                lease: Mutex::new(Some(lease)),
                fail_closed: AtomicBool::new(fail_closed),
                handoff_owner,
            }),
        }
    }

    pub(crate) fn finish(&self, status: Result<ExitCode, Arc<WasiRuntimeError>>) {
        self.inner.finish(status);
    }

    /// Converts a setup-only supplemental guard into authoritative execution
    /// ownership once an in-place vfork commits. Before commit, rollback can
    /// hand it back to the original TaskWasm; after commit, abandoning the
    /// stored/restored parent environment must fail closed.
    pub(crate) fn arm_fail_closed(&self) {
        self.inner.fail_closed.store(true, Ordering::Release);
    }

    pub(crate) fn matches_process_thread(
        &self,
        process: &WasiProcess,
        thread: &WasiThread,
    ) -> bool {
        self.inner.process.same_identity(process)
            && self
                .inner
                .handoff_owner
                .as_ref()
                .is_some_and(|owner| owner.thread.same_identity(thread))
    }

    fn release_handoff_lease(&self) -> bool {
        let mut lease = self.inner.lease.lock().unwrap();
        let Some(current) = lease.take() else {
            return false;
        };
        drop(lease);
        drop(current);
        true
    }

    /// Releases a supplemental owner only when the currently executing
    /// physical TaskWasm is exactly the owner recorded before the process
    /// switch. Process-wide lease counts cannot authorize this transition.
    pub(crate) fn try_handoff_to_current_task_wasm(
        &self,
        process: &WasiProcess,
        thread: &WasiThread,
        current_owner: &Weak<()>,
    ) -> bool {
        let Some(expected) = self.inner.handoff_owner.as_ref() else {
            return false;
        };
        if !self.matches_process_thread(process, thread)
            || !Weak::ptr_eq(&expected.task_wasm_owner, current_owner)
            || current_owner.upgrade().is_none()
        {
            return false;
        }
        self.release_handoff_lease()
    }

    /// An accepted successor may adopt deferred ownership for the exact same
    /// guest thread. The caller holds the successor guard while invoking this
    /// method, so releasing the predecessor is successor-before-predecessor.
    pub(crate) fn try_handoff_to_accepted_task_wasm(
        &self,
        process: &WasiProcess,
        thread: &WasiThread,
    ) -> bool {
        self.matches_process_thread(process, thread) && self.release_handoff_lease()
    }

    /// Retains execution ownership until the command's authoritative task
    /// status becomes terminal. The task-manager acceptance boundary is the
    /// handoff: rejection, panic, or cancellation transfers the command and
    /// its execution guard to an independent reaper.
    pub(crate) fn monitor(
        self,
        handle: TaskJoinHandle,
        tasks: &Arc<dyn VirtualTaskManager>,
    ) -> Result<(), WasiThreadError> {
        let watcher = ProcessMonitorLifecycleGuard::new(handle, self);
        let admission = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            tasks.task_shared(Box::new(move || {
                Box::pin(async move { watcher.wait_finished().await })
            }))
        }));
        match admission {
            Ok(result) => result,
            Err(_) => {
                tracing::error!("task manager panicked while admitting a process monitor");
                Err(WasiThreadError::InvalidWasmContext)
            }
        }
    }
}

/// Owns both sides of an admitted command-monitor relationship.
///
/// A task manager may reject or panic while consuming the closure, or cancel
/// the returned future later. Dropping a `TaskJoinHandle` is only a detach, so
/// every abnormal path must transfer the exact handle and execution lease to a
/// stable host reaper.
struct ProcessMonitorLifecycleGuard {
    task: Option<TaskJoinHandle>,
    execution: Option<WasiProcessExecutionGuard>,
}

impl ProcessMonitorLifecycleGuard {
    fn new(task: TaskJoinHandle, execution: WasiProcessExecutionGuard) -> Self {
        Self {
            task: Some(task),
            execution: Some(execution),
        }
    }

    async fn wait_finished(mut self) {
        let Some(task) = self.task.as_mut() else {
            return;
        };
        let status = task.wait_finished().await;
        if let Some(execution) = self.execution.take() {
            execution.finish(status);
        }
        // Normal completion observed the authoritative status and published
        // process terminal state before releasing the lease. Disarm so the hot
        // path never creates a reaper thread.
        self.task.take();
    }
}

impl Drop for ProcessMonitorLifecycleGuard {
    fn drop(&mut self) {
        let Some(task) = self.task.take() else {
            return;
        };
        let process = self
            .execution
            .as_ref()
            .map(|execution| execution.inner.process.clone());
        let abandon = process.map(|process| {
            Box::new(move || process.terminate(Errno::Canceled.into())) as TaskAbandonCallback
        });
        let completion = self.execution.take().map(|execution| {
            Box::new(move |status| execution.finish(status)) as TaskCompletionCallback
        });
        terminate_and_reap_abandoned_task(
            task,
            "wasmer-process-monitor-reaper",
            "process monitor",
            abandon,
            completion,
        );
    }
}

/// Represents a freeze of all threads to perform some action
/// on the total state-machine. This is normally done for
/// things like snapshots which require the memory to remain
/// stable while it performs a diff.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum WasiProcessCheckpoint {
    /// No checkpoint will take place and the process
    /// should just execute as per normal
    Execute,
    /// The process needs to take a snapshot of the
    /// memory and state-machine
    Snapshot { trigger: SnapshotTrigger },
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MemorySnapshotRegion {
    pub start: u64,
    pub end: u64,
}

impl From<Range<u64>> for MemorySnapshotRegion {
    fn from(value: Range<u64>) -> Self {
        Self {
            start: value.start,
            end: value.end,
        }
    }
}

#[allow(clippy::from_over_into)]
impl Into<Range<u64>> for MemorySnapshotRegion {
    fn into(self) -> Range<u64> {
        self.start..self.end
    }
}

// TODO: fields should be private and only accessed via methods.
#[derive(Debug)]
pub struct WasiProcessInner {
    /// Unique ID of this process
    pub pid: WasiProcessId,
    /// Number of threads waiting for children to exit
    pub(crate) waiting: Arc<AtomicU32>,
    /// The threads that make up this process
    pub threads: HashMap<WasiThreadId, WasiThread>,
    /// Number of threads running for this process
    pub thread_count: u32,
    /// Signals that will be triggered at specific intervals
    pub signal_intervals: HashMap<Signal, WasiSignalInterval>,
    /// List of all the children spawned from this thread
    pub children: Vec<WasiProcess>,
    /// Prevents new threads/children from entering an execution epoch once a
    /// reusable environment has begun terminal retirement.
    pub(crate) retiring: bool,
    /// Fork/spawn operations that have reserved the right to publish a child
    /// but have not yet completed parent adoption.
    pub(crate) pending_child_publications: u32,
    /// Accepted Wasm tasks which have not reached their final callback/drop.
    pub(crate) execution_leases: u32,
    /// Joiners waiting for terminal execution quiescence.
    pub(crate) quiescence_wakers: Vec<Waker>,
    /// Represents a checkpoint which blocks all the threads
    /// and then executes some maintenance action
    pub checkpoint: WasiProcessCheckpoint,
    /// If true then the journaling will be disabled after the
    /// next snapshot is taken
    pub disable_journaling_after_checkpoint: bool,
    /// If true then the process will stop running after the
    /// next snapshot is taken
    pub stop_running_after_checkpoint: bool,
    /// List of situations that the process will checkpoint on
    #[cfg(feature = "journal")]
    pub snapshot_on: HashSet<SnapshotTrigger>,
    /// Any wakers waiting on this process (for example for a checkpoint)
    pub wakers: Vec<Waker>,
    /// The snapshot memory significantly reduce the amount of
    /// duplicate entries in the journal for memory that has not changed
    #[cfg(feature = "journal")]
    pub snapshot_memory_hash: HashMap<MemorySnapshotRegion, u64>,
    /// Represents all the backoff properties for this process
    /// which will be used to determine if the CPU should be
    /// throttled or not
    pub(super) backoff: WasiProcessCpuBackoff,
}

pub enum MaybeCheckpointResult<'a> {
    NotThisTime(FunctionEnvMut<'a, WasiEnv>),
    Unwinding,
}

impl WasiProcessInner {
    /// Checkpoints the process which will cause all other threads to
    /// pause and for the thread and memory state to be saved
    #[cfg(feature = "journal")]
    pub fn checkpoint<M: wasmer_types::MemorySize>(
        inner: LockableWasiProcessInner,
        ctx: FunctionEnvMut<'_, WasiEnv>,
        for_what: WasiProcessCheckpoint,
    ) -> WasiResult<MaybeCheckpointResult<'_>> {
        // Set the checkpoint flag and then enter the normal processing loop
        {
            let mut guard = inner.0.lock().unwrap();
            guard.checkpoint = for_what;
            for waker in guard.wakers.drain(..) {
                waker.wake();
            }
            inner.1.notify_all();
        }

        Self::maybe_checkpoint::<M>(inner, ctx)
    }

    /// If a checkpoint has been started this will block the current process
    /// until the checkpoint operation has completed
    #[cfg(feature = "journal")]
    pub fn maybe_checkpoint<M: wasmer_types::MemorySize>(
        inner: LockableWasiProcessInner,
        ctx: FunctionEnvMut<'_, WasiEnv>,
    ) -> WasiResult<MaybeCheckpointResult<'_>> {
        // Enter the lock which will determine if we are in a checkpoint or not

        use bytes::Bytes;
        use wasmer::AsStoreMut;
        use wasmer_types::OnCalledAction;

        use crate::{WasiError, os::task::thread::RewindResultType, rewind_ext};
        let guard = inner.0.lock().unwrap();
        if guard.checkpoint == WasiProcessCheckpoint::Execute {
            // No checkpoint so just carry on
            return Ok(Ok(MaybeCheckpointResult::NotThisTime(ctx)));
        }
        trace!("checkpoint capture");
        drop(guard);

        // Perform the unwind action
        let thread_layout = ctx.data().thread.memory_layout().clone();
        unwind::<M, _>(ctx, move |mut ctx, memory_stack, rewind_stack| {
            // Grab all the globals and serialize them
            let snapshot =
                match crate::utils::store::capture_store_snapshot(&mut ctx.as_store_mut()) {
                    Ok(snapshot) => snapshot,
                    Err(err) => return OnCalledAction::Trap(Box::new(WasiError::from(err))),
                };
            let store_data = snapshot.serialize().unwrap();
            let memory_stack = memory_stack.freeze();
            let rewind_stack = rewind_stack.freeze();
            let store_data = Bytes::from(store_data);

            tracing::debug!(
                "stack snapshot unwind (memory_stack={}, rewind_stack={}, store_data={})",
                memory_stack.len(),
                rewind_stack.len(),
                store_data.len(),
            );

            // Write our thread state to the snapshot
            let thread_start = ctx.data().thread.thread_start_type();
            let tid = ctx.data().thread.tid();
            if let Err(err) = JournalEffector::save_thread_state::<M>(
                &mut ctx,
                tid,
                memory_stack.clone(),
                rewind_stack.clone(),
                store_data.clone(),
                thread_start,
                thread_layout,
            ) {
                return wasmer_types::OnCalledAction::Trap(err.into());
            }

            let mut guard = inner.0.lock().unwrap();

            // Wait for the checkpoint to finish (or if we are the last thread
            // to freeze then we have to execute the checksum operation)
            loop {
                if let WasiProcessCheckpoint::Snapshot { trigger } = guard.checkpoint {
                    ctx.data().thread.set_checkpointing(true);

                    // Now if we are the last thread we also write the memory
                    let is_last_thread = guard
                        .threads
                        .values()
                        .all(|t| t.is_check_pointing() || t.is_deep_sleeping());
                    if is_last_thread {
                        if let Err(err) =
                            JournalEffector::save_memory_and_snapshot(&mut ctx, &mut guard, trigger)
                        {
                            inner.1.notify_all();
                            return wasmer_types::OnCalledAction::Trap(err.into());
                        }

                        // Clear the checkpointing flag and notify everyone to wake up
                        ctx.data().thread.set_checkpointing(false);
                        trace!("checkpoint complete");
                        if guard.disable_journaling_after_checkpoint {
                            ctx.data_mut().enable_journal = false;
                        }
                        guard.checkpoint = WasiProcessCheckpoint::Execute;
                        for waker in guard.wakers.drain(..) {
                            waker.wake();
                        }
                        inner.1.notify_all();
                    } else {
                        guard = inner.1.wait(guard).unwrap();
                    }
                    continue;
                }

                ctx.data().thread.set_checkpointing(false);
                trace!("checkpoint finished");

                if guard.stop_running_after_checkpoint {
                    trace!("will stop running now");
                    // Need to stop recording journal events so we don't also record the
                    // thread and process exit events
                    ctx.data_mut().enable_journal = false;
                    return OnCalledAction::Finish;
                }

                // Rewind the stack and carry on
                return match rewind_ext::<M>(
                    &mut ctx,
                    Some(memory_stack),
                    rewind_stack,
                    store_data,
                    RewindResultType::RewindWithoutResult,
                ) {
                    Errno::Success => OnCalledAction::InvokeAgain,
                    err => {
                        tracing::warn!(
                            "snapshot resumption failed - could not rewind the stack - errno={}",
                            err
                        );
                        OnCalledAction::Trap(Box::new(WasiError::Exit(err.into())))
                    }
                };
            }
        })?;

        Ok(Ok(MaybeCheckpointResult::Unwinding))
    }

    // Execute any checkpoints that can be executed while outside of the WASM process
    #[cfg(not(feature = "journal"))]
    pub fn do_checkpoints_from_outside(_ctx: &mut FunctionEnvMut<'_, WasiEnv>) {}

    // Execute any checkpoints that can be executed while outside of the WASM process
    #[cfg(feature = "journal")]
    pub fn do_checkpoints_from_outside(ctx: &mut FunctionEnvMut<'_, WasiEnv>) {
        let inner = ctx.data().process.inner.clone();
        let mut guard = inner.0.lock().unwrap();

        // Wait for the checkpoint to finish (or if we are the last thread
        // to freeze then we have to execute the checksum operation)
        while let WasiProcessCheckpoint::Snapshot { trigger } = guard.checkpoint {
            ctx.data().thread.set_checkpointing(true);

            // Now if we are the last thread we also write the memory
            let is_last_thread = guard
                .threads
                .values()
                .all(|t| t.is_check_pointing() || t.is_deep_sleeping());
            if is_last_thread {
                if let Err(err) =
                    JournalEffector::save_memory_and_snapshot(ctx, &mut guard, trigger)
                {
                    inner.1.notify_all();
                    tracing::error!("failed to snapshot memory and threads - {}", err);
                    return;
                }

                // Clear the checkpointing flag and notify everyone to wake up
                ctx.data().thread.set_checkpointing(false);
                trace!("checkpoint complete");
                if guard.disable_journaling_after_checkpoint {
                    ctx.data_mut().enable_journal = false;
                }
                guard.checkpoint = WasiProcessCheckpoint::Execute;
                for waker in guard.wakers.drain(..) {
                    waker.wake();
                }
                inner.1.notify_all();
            } else {
                guard = inner.1.wait(guard).unwrap();
            }
            continue;
        }

        ctx.data().thread.set_checkpointing(false);
        trace!("checkpoint finished");
    }
}

// TODO: why do we need this, how is it used?
pub(crate) struct WasiProcessWait {
    waiting: Arc<AtomicU32>,
}

impl WasiProcessWait {
    pub fn new(process: &WasiProcess) -> Self {
        process.waiting.fetch_add(1, Ordering::AcqRel);
        Self {
            waiting: process.waiting.clone(),
        }
    }
}

impl Drop for WasiProcessWait {
    fn drop(&mut self) {
        self.waiting.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Holds one parent-side child publication reservation across process
/// construction, registry commit, and exact parent adoption.
#[derive(Debug)]
pub(crate) struct WasiChildPublicationGuard {
    parent: WasiProcess,
    child_identity: Option<usize>,
    active: bool,
}

impl Drop for WasiChildPublicationGuard {
    fn drop(&mut self) {
        if !self.active {
            return;
        }
        let _epoch = self.parent.tree_epoch.read().unwrap();
        let mut inner = self.parent.inner.0.lock().unwrap();
        inner.pending_child_publications = inner
            .pending_child_publications
            .checked_sub(1)
            .expect("pending child publication count underflow");
        notify_process_quiescence_if_ready(&mut inner, &self.parent.inner.1);
    }
}

impl WasiChildPublicationGuard {
    pub(crate) fn bind_child(mut self, child: &WasiProcess) -> Self {
        assert!(
            self.child_identity.is_none(),
            "child publication bound twice"
        );
        self.child_identity = Some(Arc::as_ptr(&child.inner) as usize);
        self
    }

    fn matches(&self, parent: &WasiProcess, child: &WasiProcess) -> bool {
        self.active
            && self.parent.same_identity(parent)
            && self.child_identity == Some(Arc::as_ptr(&child.inner) as usize)
    }
}

impl WasiProcess {
    pub fn new(pid: WasiProcessId, module_hash: ModuleHash, plane: WasiControlPlaneHandle) -> Self {
        Self::new_with_lifecycle(
            pid,
            module_hash,
            plane,
            None,
            Arc::new(RwLock::new(())),
            WasiProcessStartGate::committed(),
        )
    }

    pub(crate) fn new_pending_child(
        pid: WasiProcessId,
        module_hash: ModuleHash,
        plane: WasiControlPlaneHandle,
        parent: &WasiProcess,
        tree_epoch: WasiProcessTreeEpoch,
    ) -> Self {
        Self::new_with_lifecycle(
            pid,
            module_hash,
            plane,
            Some(Arc::downgrade(&parent.inner)),
            tree_epoch,
            WasiProcessStartGate::pending(),
        )
    }

    fn new_with_lifecycle(
        pid: WasiProcessId,
        module_hash: ModuleHash,
        plane: WasiControlPlaneHandle,
        parent: Option<Weak<(Mutex<WasiProcessInner>, Condvar)>>,
        tree_epoch: WasiProcessTreeEpoch,
        start_gate: WasiProcessStartGate,
    ) -> Self {
        let max_cpu_backoff_time = plane
            .upgrade()
            .and_then(|p| p.config().enable_exponential_cpu_backoff)
            .unwrap_or(Duration::from_secs(30));
        let max_cpu_cool_off_time = Duration::from_millis(500);

        let waiting = Arc::new(AtomicU32::new(0));
        let inner = Arc::new((
            Mutex::new(WasiProcessInner {
                pid,
                threads: Default::default(),
                thread_count: Default::default(),
                signal_intervals: Default::default(),
                children: Default::default(),
                retiring: false,
                pending_child_publications: 0,
                execution_leases: 0,
                quiescence_wakers: Default::default(),
                checkpoint: WasiProcessCheckpoint::Execute,
                wakers: Default::default(),
                waiting: waiting.clone(),
                #[cfg(feature = "journal")]
                snapshot_on: Default::default(),
                #[cfg(feature = "journal")]
                snapshot_memory_hash: Default::default(),
                disable_journaling_after_checkpoint: false,
                stop_running_after_checkpoint: false,
                backoff: WasiProcessCpuBackoff::new(max_cpu_backoff_time, max_cpu_cool_off_time),
            }),
            Condvar::new(),
        ));

        #[derive(Debug)]
        struct SignalHandler(LockableWasiProcessInner);
        impl SignalHandlerAbi for SignalHandler {
            fn signal(&self, signal: u8) -> Result<(), SignalDeliveryError> {
                if let Ok(signal) = signal.try_into() {
                    signal_process_internal(&self.0, signal);
                    Ok(())
                } else {
                    Err(SignalDeliveryError)
                }
            }
        }

        WasiProcess {
            pid,
            module_hash,
            parent,
            compute: plane,
            inner: inner.clone(),
            tree_epoch,
            start_gate,
            finished: Arc::new(
                OwnedTaskStatus::new(TaskStatus::Pending)
                    .with_signal_handler(Arc::new(SignalHandler(inner))),
            ),
            join_claimed: Arc::new(AtomicBool::new(false)),
            waiting,
            cpu_run_tokens: Arc::new(AtomicU32::new(0)),
        }
    }

    #[cfg(test)]
    pub(super) fn set_pid(&mut self, pid: WasiProcessId) {
        self.pid = pid;
    }

    /// Gets the process ID of this process
    pub fn pid(&self) -> WasiProcessId {
        self.pid
    }

    pub(crate) fn same_identity(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.inner, &other.inner)
    }

    pub(crate) fn same_tree(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.tree_epoch, &other.tree_epoch)
    }

    pub(crate) fn has_exact_parent(&self, parent: &Self) -> bool {
        self.parent
            .as_ref()
            .and_then(Weak::upgrade)
            .is_some_and(|candidate| Arc::ptr_eq(&candidate, &parent.inner))
    }

    pub(crate) fn tree_epoch(&self) -> WasiProcessTreeEpoch {
        self.tree_epoch.clone()
    }

    pub(crate) fn start_gate(&self) -> WasiProcessStartGate {
        self.start_gate.clone()
    }

    pub(crate) fn guest_start_is_committed(&self) -> bool {
        self.start_gate.is_committed()
    }

    pub(crate) fn commit_guest_start(&self) {
        self.start_gate.commit();
    }

    pub(crate) fn abort_guest_start(&self) {
        self.start_gate.abort();
    }

    pub(crate) fn acquire_execution_lease(
        &self,
    ) -> Result<WasiProcessExecutionLease, ControlPlaneError> {
        if !self.guest_start_is_committed() {
            return Err(ControlPlaneError::ProcessNotPublished {
                pid: self.pid().raw(),
            });
        }
        let _epoch = self.tree_epoch.read().unwrap();
        let mut inner = self.inner.0.lock().unwrap();
        if inner.retiring {
            return Err(ControlPlaneError::ProcessRetiring {
                pid: self.pid().raw(),
            });
        }
        if self.finished.status().into_finished().is_some() {
            return Err(ControlPlaneError::ProcessFinished {
                pid: self.pid().raw(),
            });
        }
        inner.execution_leases = inner
            .execution_leases
            .checked_add(1)
            .expect("process execution lease count exhausted");
        Ok(WasiProcessExecutionLease {
            inner: Arc::downgrade(&self.inner),
        })
    }

    pub(crate) fn acquire_execution_guard(
        &self,
    ) -> Result<WasiProcessExecutionGuard, ControlPlaneError> {
        let lease = self.acquire_execution_lease()?;
        Ok(WasiProcessExecutionGuard::new(
            self.clone(),
            lease,
            true,
            None,
        ))
    }

    pub(crate) fn acquire_supplemental_execution_guard(
        &self,
        thread: WasiThread,
        task_wasm_owner: Weak<()>,
    ) -> Result<WasiProcessExecutionGuard, ControlPlaneError> {
        let owns_thread = self
            .inner
            .0
            .lock()
            .unwrap()
            .threads
            .values()
            .any(|candidate| candidate.same_identity(&thread));
        if !owns_thread || task_wasm_owner.upgrade().is_none() {
            return Err(ControlPlaneError::ExecutionOwnerUnavailable {
                pid: self.pid().raw(),
                tid: thread.tid().raw(),
            });
        }
        let lease = self.acquire_execution_lease()?;
        Ok(WasiProcessExecutionGuard::new(
            self.clone(),
            lease,
            false,
            Some(WasiProcessExecutionHandoffOwner {
                thread,
                task_wasm_owner,
            }),
        ))
    }

    pub(crate) fn wait_for_execution_quiescence_blocking(&self) {
        let mut inner = self.inner.0.lock().unwrap();
        while inner.execution_leases != 0 {
            inner = self.inner.1.wait(inner).unwrap();
        }
    }

    /// Gets the process ID of the parent process
    pub fn ppid(&self) -> WasiProcessId {
        self.parent
            .iter()
            .filter_map(|parent| parent.upgrade())
            .map(|parent| parent.0.lock().unwrap().pid)
            .next()
            .unwrap_or(WasiProcessId(0))
    }

    /// Gains access to the process internals
    // TODO: Make this private, all inner access should be exposed with methods.
    pub fn lock(&self) -> MutexGuard<'_, WasiProcessInner> {
        self.inner.0.lock().unwrap()
    }

    /// Creates a a thread and returns it
    pub fn new_thread(
        &self,
        layout: WasiMemoryLayout,
        start: ThreadStartType,
    ) -> Result<WasiThreadHandle, ControlPlaneError> {
        let control_plane = self.compute.must_upgrade();

        // Determine if its the main thread or not
        let is_main = matches!(start, ThreadStartType::MainThread);

        // Generate a new process ID (this is because the process ID and thread ID
        // address space must not overlap in libc). For the main proecess the TID=PID
        let tid: WasiThreadId = if is_main {
            self.pid().raw().into()
        } else {
            let tid: u32 = control_plane.generate_id()?.into();
            tid.into()
        };

        self.new_thread_with_id(layout, start, tid)
    }

    /// Creates a a thread and returns it
    pub fn new_thread_with_id(
        &self,
        layout: WasiMemoryLayout,
        start: ThreadStartType,
        tid: WasiThreadId,
    ) -> Result<WasiThreadHandle, ControlPlaneError> {
        let control_plane = self.compute.must_upgrade();
        let is_main = matches!(start, ThreadStartType::MainThread);

        // Numeric TID ownership and insertion linearize under the shared tree
        // admission gate followed by the process lock.
        // Task admission itself is an atomic reservation and rolls back if any
        // construction below returns before the handle is published.
        let _epoch = self.tree_epoch.read().unwrap();
        let mut inner = self.inner.0.lock().unwrap();
        if inner.retiring {
            return Err(ControlPlaneError::ProcessRetiring {
                pid: self.pid().raw(),
            });
        }
        if self.finished.status().into_finished().is_some() {
            return Err(ControlPlaneError::ProcessFinished {
                pid: self.pid().raw(),
            });
        }
        if inner.threads.contains_key(&tid) {
            return Err(ControlPlaneError::DuplicateThreadId { tid: tid.raw() });
        }
        let task_count_guard = control_plane.register_task()?;

        // The wait finished should be the process version if its the main thread
        let finished = if is_main {
            self.finished.clone()
        } else {
            Arc::new(OwnedTaskStatus::default())
        };

        // Insert the thread into the pool
        let ctrl = WasiThread::new(
            self.pid(),
            tid,
            is_main,
            finished,
            task_count_guard,
            layout,
            start,
        );
        inner.threads.insert(tid, ctrl.clone());
        inner.thread_count = inner
            .thread_count
            .checked_add(1)
            .expect("process thread count exhausted");

        Ok(WasiThreadHandle::new(ctrl, &self.inner))
    }

    pub fn all_threads(&self) -> Vec<WasiThreadId> {
        let inner = self.inner.0.lock().unwrap();
        inner.threads.keys().cloned().collect()
    }

    /// Gets a reference to a particular thread
    pub fn get_thread(&self, tid: &WasiThreadId) -> Option<WasiThread> {
        let inner = self.inner.0.lock().unwrap();
        inner.threads.get(tid).cloned()
    }

    /// Signals a particular thread in the process
    pub fn signal_thread(&self, tid: &WasiThreadId, signal: Signal) {
        // Sometimes we will signal the process rather than the thread hence this libc hardcoded value
        let mut tid = tid.raw();
        if tid == 1073741823 {
            tid = self.pid().raw();
        }
        let tid: WasiThreadId = tid.into();

        let pid = self.pid();
        tracing::trace!(%pid, %tid, "signal-thread({:?})", signal);

        let inner = self.inner.0.lock().unwrap();
        if let Some(thread) = inner.threads.get(&tid) {
            thread.signal(signal);
        } else {
            trace!(
                "wasi[{}]::lost-signal(tid={}, sig={:?})",
                self.pid(),
                tid,
                signal
            );
        }
    }

    /// Signals all the threads in this process
    pub fn signal_process(&self, signal: Signal) {
        signal_process_internal(&self.inner, signal);
    }

    /// Adds and publishes the exact child authorized by `publication` while
    /// holding the parent epoch lock. Retirement therefore linearizes either
    /// before the reservation or after both the parent link and registry entry.
    pub(crate) fn adopt_child_process(
        &self,
        child: WasiProcess,
        mut publication: WasiChildPublicationGuard,
        publish: impl FnOnce(),
    ) -> Result<(), ControlPlaneError> {
        if !publication.matches(self, &child) {
            return Err(ControlPlaneError::InvalidChildPublication {
                parent_pid: self.pid().raw(),
                child_pid: child.pid().raw(),
            });
        }
        if !self.same_tree(&child) || !child.has_exact_parent(self) {
            return Err(ControlPlaneError::InvalidChildPublication {
                parent_pid: self.pid().raw(),
                child_pid: child.pid().raw(),
            });
        }

        let _epoch = self.tree_epoch.read().unwrap();
        let mut inner = self.inner.0.lock().unwrap();
        if inner.retiring {
            drop(inner);
            return Err(ControlPlaneError::ProcessRetiring {
                pid: self.pid().raw(),
            });
        }
        if self.finished.status().into_finished().is_some() {
            drop(inner);
            return Err(ControlPlaneError::ProcessFinished {
                pid: self.pid().raw(),
            });
        }
        if inner.pending_child_publications == 0
            || inner
                .children
                .iter()
                .any(|candidate| candidate.same_identity(&child))
        {
            drop(inner);
            return Err(ControlPlaneError::InvalidChildPublication {
                parent_pid: self.pid().raw(),
                child_pid: child.pid().raw(),
            });
        }

        inner.pending_child_publications -= 1;
        publication.active = false;
        inner.children.push(child);
        publish();
        notify_process_quiescence_if_ready(&mut inner, &self.inner.1);
        Ok(())
    }

    /// Arranges POSIX-style child-exit notification after the child
    /// publication transaction has become externally visible.
    pub(crate) fn notify_on_child_exit(
        &self,
        child: WasiProcess,
        tasks: &Arc<dyn VirtualTaskManager>,
    ) {
        let parent = self.clone();
        let parent_pid = parent.pid();
        let child_pid = child.pid();
        if let Err(err) = tasks.task_shared(Box::new(move || {
            Box::pin(async move {
                let _ = child.join().await;
                tracing::trace!(%parent_pid, %child_pid, "signaling child exit");
                parent.signal_process(Signal::Sigchld);
            })
        })) {
            tracing::warn!(
                %parent_pid,
                %child_pid,
                "failed to schedule child-exit signal delivery: {err}"
            );
        }
    }

    /// Reserves an in-flight child publication so epoch retirement cannot
    /// pass quiescence while fork/spawn is between construction and adoption.
    pub(crate) fn begin_child_publication(
        &self,
    ) -> Result<WasiChildPublicationGuard, ControlPlaneError> {
        let _epoch = self.tree_epoch.read().unwrap();
        let mut inner = self.inner.0.lock().unwrap();
        if inner.retiring {
            return Err(ControlPlaneError::ProcessRetiring {
                pid: self.pid().raw(),
            });
        }
        if self.finished.status().into_finished().is_some() {
            return Err(ControlPlaneError::ProcessFinished {
                pid: self.pid().raw(),
            });
        }
        inner.pending_child_publications = inner
            .pending_child_publications
            .checked_add(1)
            .expect("pending child publication count exhausted");
        Ok(WasiChildPublicationGuard {
            parent: self.clone(),
            child_identity: None,
            active: true,
        })
    }

    /// Verifies and seals a complete process tree without changing any node on
    /// rejection. The exclusive tree gate makes the validation and sealing
    /// passes one atomic admission epoch: descendants cannot add work or
    /// topology between the two passes.
    ///
    /// The returned descendants are in post-order. Every returned process and
    /// `self` is already sealed when this method succeeds.
    pub(crate) fn begin_epoch_retirement(&self) -> Result<Vec<WasiProcess>, ControlPlaneError> {
        let _epoch = self.tree_epoch.write().unwrap();
        self.validate_retirement_node()?;

        let children = self.inner.0.lock().unwrap().children.clone();
        let mut visited = HashSet::from([Arc::as_ptr(&self.inner) as usize]);
        let mut descendants = Vec::new();
        let mut live_children = 0;
        for child in children {
            if child.collect_retirement_candidates(&self.tree_epoch, &mut visited, &mut descendants)
            {
                descendants.push(child);
            } else {
                live_children += 1;
            }
        }
        if live_children != 0 {
            return Err(ControlPlaneError::ProcessHasLiveChildren {
                pid: self.pid().raw(),
                count: live_children,
            });
        }

        // Pass two begins only after every node passed validation. No
        // admission or topology mutation can interleave while `_epoch` lives.
        for process in descendants.iter().chain(std::iter::once(self)) {
            let mut inner = process.inner.0.lock().unwrap();
            debug_assert!(!inner.retiring);
            inner.retiring = true;
        }
        Ok(descendants)
    }

    fn validate_retirement_node(&self) -> Result<(), ControlPlaneError> {
        if self.finished.status().into_finished().is_none() {
            return Err(ControlPlaneError::ProcessStillRunning {
                pid: self.pid().raw(),
            });
        }
        let inner = self.inner.0.lock().unwrap();
        if inner.retiring {
            return Err(ControlPlaneError::ProcessRetiring {
                pid: self.pid().raw(),
            });
        }
        if inner.execution_leases != 0 {
            return Err(ControlPlaneError::ProcessStillRunning {
                pid: self.pid().raw(),
            });
        }
        let live_non_main_threads = inner
            .threads
            .values()
            .filter(|thread| !thread.is_main())
            .count();
        if live_non_main_threads != 0 {
            return Err(ControlPlaneError::ProcessHasLiveThreads {
                pid: self.pid().raw(),
                count: live_non_main_threads,
            });
        }
        if inner.pending_child_publications != 0 {
            return Err(ControlPlaneError::ProcessHasLiveChildren {
                pid: self.pid().raw(),
                count: inner.pending_child_publications as usize,
            });
        }
        Ok(())
    }

    fn collect_retirement_candidates(
        &self,
        expected_tree: &WasiProcessTreeEpoch,
        visited: &mut HashSet<usize>,
        descendants: &mut Vec<WasiProcess>,
    ) -> bool {
        let identity = Arc::as_ptr(&self.inner) as usize;
        if !Arc::ptr_eq(&self.tree_epoch, expected_tree) || !visited.insert(identity) {
            // Process children are a tree. A cycle is malformed retained state,
            // and must block retirement rather than deadlock recursive locks.
            return false;
        }
        if self.validate_retirement_node().is_err() {
            return false;
        }
        let children = self.inner.0.lock().unwrap().children.clone();
        for child in children {
            if !child.collect_retirement_candidates(expected_tree, visited, descendants) {
                return false;
            }
            descendants.push(child);
        }
        true
    }

    /// Releases task-count reservations for a sealed, quiescent epoch. The
    /// thread objects may remain referenced by stale handles, but can no
    /// longer consume embedded-runtime admission or execute new work.
    pub(crate) fn retire_epoch_task_registrations(&self) {
        let inner = self.inner.0.lock().unwrap();
        assert!(inner.retiring, "task retirement requires a sealed epoch");
        for thread in inner.threads.values() {
            thread.retire_task_registration();
        }
    }

    /// Removes only the exact child identity. PID equality alone is not safe
    /// once stale handles and eventual PID reuse are considered.
    pub(crate) fn remove_child_if_same(&self, child: &WasiProcess) -> bool {
        let _epoch = self.tree_epoch.read().unwrap();
        let mut inner = self.inner.0.lock().unwrap();
        let before = inner.children.len();
        inner
            .children
            .retain(|candidate| !candidate.same_identity(child));
        inner.children.len() != before
    }

    pub(crate) fn clear_retired_children(&self) {
        let _epoch = self.tree_epoch.read().unwrap();
        let mut inner = self.inner.0.lock().unwrap();
        assert!(inner.retiring, "child cleanup requires a sealed epoch");
        inner.children.clear();
    }

    /// Takes a snapshot of the process and disables journaling returning
    /// a future that can be waited on for the snapshot to complete
    ///
    /// Note: If you ignore the returned future the checkpoint will still
    /// occur but it will execute asynchronously
    pub fn snapshot_and_disable_journaling(
        &self,
        trigger: SnapshotTrigger,
    ) -> std::pin::Pin<Box<dyn futures::Future<Output = ()> + Send + Sync>> {
        let mut guard = self.inner.0.lock().unwrap();
        guard.disable_journaling_after_checkpoint = true;
        guard.checkpoint = WasiProcessCheckpoint::Snapshot { trigger };
        self.wait_for_checkpoint_finish()
    }

    /// Takes a snapshot of the process and shuts it down after the snapshot
    /// is taken.
    ///
    /// Note: If you ignore the returned future the checkpoint will still
    /// occur but it will execute asynchronously
    pub fn snapshot_and_stop(
        &self,
        trigger: SnapshotTrigger,
    ) -> std::pin::Pin<Box<dyn futures::Future<Output = ()> + Send + Sync>> {
        let mut guard = self.inner.0.lock().unwrap();
        guard.stop_running_after_checkpoint = true;
        guard.checkpoint = WasiProcessCheckpoint::Snapshot { trigger };
        self.wait_for_checkpoint_finish()
    }

    /// Takes a snapshot of the process
    ///
    /// Note: If you ignore the returned future the checkpoint will still
    /// occur but it will execute asynchronously
    pub fn snapshot(
        &self,
        trigger: SnapshotTrigger,
    ) -> std::pin::Pin<Box<dyn futures::Future<Output = ()> + Send + Sync>> {
        let mut guard = self.inner.0.lock().unwrap();
        guard.checkpoint = WasiProcessCheckpoint::Snapshot { trigger };
        self.wait_for_checkpoint_finish()
    }

    /// Disables the journaling functionality
    pub fn disable_journaling_after_checkpoint(&self) {
        let mut guard = self.inner.0.lock().unwrap();
        guard.disable_journaling_after_checkpoint = true;
    }

    /// Stop running once a checkpoint is taken
    pub fn stop_running_after_checkpoint(&self) {
        let mut guard = self.inner.0.lock().unwrap();
        guard.stop_running_after_checkpoint = true;
    }

    /// Wait for the checkout process to finish
    #[cfg(not(feature = "journal"))]
    pub fn wait_for_checkpoint(
        &self,
    ) -> std::pin::Pin<Box<dyn futures::Future<Output = ()> + Send + Sync>> {
        Box::pin(std::future::pending())
    }

    /// Wait for the checkout process to finish
    #[cfg(feature = "journal")]
    pub fn wait_for_checkpoint(
        &self,
    ) -> std::pin::Pin<Box<dyn futures::Future<Output = ()> + Send + Sync>> {
        use futures::Future;
        use std::{
            pin::Pin,
            task::{Context, Poll},
        };

        struct Poller {
            inner: LockableWasiProcessInner,
        }
        impl Future for Poller {
            type Output = ();
            fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
                let mut guard = self.inner.0.lock().unwrap();
                if !matches!(guard.checkpoint, WasiProcessCheckpoint::Execute) {
                    return Poll::Ready(());
                }
                if !guard.wakers.iter().any(|w| w.will_wake(cx.waker())) {
                    guard.wakers.push(cx.waker().clone());
                }
                Poll::Pending
            }
        }
        Box::pin(Poller {
            inner: self.inner.clone(),
        })
    }

    /// Wait for the checkout process to finish
    #[cfg(not(feature = "journal"))]
    pub fn wait_for_checkpoint_finish(
        &self,
    ) -> std::pin::Pin<Box<dyn futures::Future<Output = ()> + Send + Sync>> {
        Box::pin(std::future::pending())
    }

    /// Wait for the checkout process to finish
    #[cfg(feature = "journal")]
    pub fn wait_for_checkpoint_finish(
        &self,
    ) -> std::pin::Pin<Box<dyn futures::Future<Output = ()> + Send + Sync>> {
        use futures::Future;
        use std::{
            pin::Pin,
            task::{Context, Poll},
        };

        struct Poller {
            inner: LockableWasiProcessInner,
        }
        impl Future for Poller {
            type Output = ();
            fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
                let mut guard = self.inner.0.lock().unwrap();
                if matches!(guard.checkpoint, WasiProcessCheckpoint::Execute) {
                    return Poll::Ready(());
                }
                if !guard.wakers.iter().any(|w| w.will_wake(cx.waker())) {
                    guard.wakers.push(cx.waker().clone());
                }
                Poll::Pending
            }
        }
        Box::pin(Poller {
            inner: self.inner.clone(),
        })
    }

    /// Signals one of the threads every interval
    pub fn signal_interval(&self, signal: Signal, interval: Option<Duration>, repeat: bool) {
        let mut inner = self.inner.0.lock().unwrap();

        let interval = match interval {
            None => {
                inner.signal_intervals.remove(&signal);
                return;
            }
            Some(a) => a,
        };

        let now = monotonic_nanos();
        #[cfg(not(target_family = "wasm"))]
        let generation = super::signal::interval_timer::next_generation();
        #[cfg(target_family = "wasm")]
        let generation = 0;
        inner.signal_intervals.insert(
            signal,
            WasiSignalInterval {
                signal,
                interval,
                last_signal: now,
                repeat,
                generation,
            },
        );
        drop(inner);
        #[cfg(not(target_family = "wasm"))]
        super::signal::interval_timer::schedule(&self.inner, signal, generation, interval);
    }

    /// Returns the number of active threads for this process
    pub fn active_threads(&self) -> u32 {
        let inner = self.inner.0.lock().unwrap();
        inner.thread_count
    }

    /// Waits until the process is finished.
    pub async fn join(&self) -> Result<ExitCode, Arc<WasiRuntimeError>> {
        let _guard = WasiProcessWait::new(self);
        let status = self.finished.await_termination().await;
        WasiProcessQuiescenceFuture {
            inner: self.inner.clone(),
        }
        .await;
        status
    }

    /// Attempts to join on the process
    pub fn try_join(&self) -> Option<Result<ExitCode, Arc<WasiRuntimeError>>> {
        let status = self.finished.status().into_finished()?;
        let inner = self.inner.0.lock().unwrap();
        (inner.execution_leases == 0 && inner.pending_child_publications == 0).then_some(status)
    }

    /// Attempts to observe and atomically consume this process's wait status.
    pub(crate) fn try_claim_join(&self) -> Option<Result<ExitCode, Arc<WasiRuntimeError>>> {
        let status = self.try_join()?;
        self.join_claimed
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .ok()
            .map(|_| status)
    }

    /// Waits for termination and atomically consumes the status. A competing
    /// waiter that already claimed it causes `None` rather than a duplicate
    /// successful wait result.
    pub(crate) async fn claim_join(&self) -> Option<Result<ExitCode, Arc<WasiRuntimeError>>> {
        let status = self.join().await;
        self.join_claimed
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .ok()
            .map(|_| status)
    }

    /// Removes this process from the control-plane registry after its exit
    /// status has been consumed by a join path. Process exit alone deliberately
    /// does not call this so zombie/wait semantics remain intact.
    pub(crate) fn reap(&self) -> bool {
        self.compute
            .upgrade()
            .is_some_and(|control_plane| control_plane.reap_process(self))
    }

    /// Attempts to join any finished child without blocking.
    pub fn try_join_any_child(&mut self) -> Result<Option<(WasiProcessId, ExitCode)>, Errno> {
        let children: Vec<_> = {
            let inner = self.inner.0.lock().unwrap();
            inner.children.clone()
        };
        if children.is_empty() {
            return Err(Errno::Child);
        }

        for child in children {
            let process = self
                .compute
                .must_upgrade()
                .get_process(child.pid)
                .unwrap_or_else(|| child.clone());
            let Some(status) = process.try_claim_join() else {
                continue;
            };

            self.remove_child_if_same(&child);
            let code = status
                .unwrap_or_else(|e| e.as_exit_code().unwrap_or_else(|| Errno::Canceled.into()));
            process.reap();
            return Ok(Some((child.pid, code)));
        }

        Ok(None)
    }

    /// Waits for all the children to be finished
    pub async fn join_children(&mut self) -> Option<Result<ExitCode, Arc<WasiRuntimeError>>> {
        let _guard = WasiProcessWait::new(self);
        let children: Vec<_> = {
            let inner = self.inner.0.lock().unwrap();
            inner.children.clone()
        };
        if children.is_empty() {
            return None;
        }
        let mut waits = Vec::new();
        for child in children {
            let process = self
                .compute
                .must_upgrade()
                .get_process(child.pid)
                .unwrap_or_else(|| child.clone());
            let parent = self.clone();
            waits.push(async move {
                let join = process.claim_join().await;
                parent.remove_child_if_same(&child);
                if join.is_some() {
                    process.reap();
                }
                join
            })
        }
        futures::future::join_all(waits)
            .await
            .into_iter()
            .flatten()
            .next()
    }

    /// Waits for any of the children to finished
    pub async fn join_any_child(&mut self) -> Result<Option<(WasiProcessId, ExitCode)>, Errno> {
        let _guard = WasiProcessWait::new(self);
        let children: Vec<_> = {
            let inner = self.inner.0.lock().unwrap();
            inner.children.clone()
        };
        if children.is_empty() {
            return Err(Errno::Child);
        }

        let mut waits = Vec::new();
        for child in children {
            let process = self
                .compute
                .must_upgrade()
                .get_process(child.pid)
                .unwrap_or_else(|| child.clone());
            let parent = self.clone();
            waits.push(async move {
                let join = process.claim_join().await;
                parent.remove_child_if_same(&child);
                (child, process, join)
            })
        }
        let mut waits: Vec<_> = waits.into_iter().map(Box::pin).collect();
        while !waits.is_empty() {
            let ((child, process, claimed), _, remaining) =
                futures::future::select_all(waits).await;
            waits = remaining;
            let Some(res) = claimed else {
                continue;
            };
            process.reap();
            let code =
                res.unwrap_or_else(|e| e.as_exit_code().unwrap_or_else(|| Errno::Canceled.into()));
            return Ok(Some((child.pid, code)));
        }

        Ok(None)
    }

    /// Terminate the process and all its threads
    /// POSIX `exit()` semantics for a multi-threaded process: mark every thread finished
    /// with `exit_code` and wake each one, so threads parked in a wait (futex, poll, sleep)
    /// observe `should_exit()` and leave instead of keeping the process alive. Without this a
    /// PostgreSQL backend whose extension started a thread pool (rayon, Polars, HiGHS) never
    /// quiesces after exit and the postmaster waits for it forever. Threads are signalled
    /// directly (not via `signal_process`, which forwards to children while waiting), with
    /// `Sigwakeup`, which never reaches a guest signal handler.
    pub fn exit_other_threads(&self, exit_code: ExitCode) {
        let guard = self.inner.0.lock().unwrap();
        for thread in guard.threads.values() {
            thread.set_status_finished(Ok(exit_code));
            thread.signal(Signal::Sigwakeup);
        }
    }

    pub fn terminate(&self, exit_code: ExitCode) {
        // FIXME: this is wrong, threads might still be running!
        // Need special logic for the main thread.
        let guard = self.inner.0.lock().unwrap();
        for thread in guard.threads.values() {
            thread.set_status_finished(Ok(exit_code))
        }
    }
}

/// Signals all the threads in this process
/// The monotonic clock interval signals are measured on, in nanoseconds.
pub(crate) fn monotonic_nanos() -> u128 {
    platform_clock_time_get(Snapshot0Clockid::Monotonic, 1_000_000).unwrap() as u128
}

/// Delivers `signal` to a process from outside any of its threads (the
/// interval timer).
pub(crate) fn signal_process_cell(process: &LockableWasiProcessInner, signal: Signal) {
    signal_process_internal(process, signal);
}

fn signal_process_internal(process: &LockableWasiProcessInner, signal: Signal) {
    #[allow(unused_mut)]
    let mut guard = process.0.lock().unwrap();
    let pid = guard.pid;
    tracing::trace!(%pid, "signal-process({:?})", signal);

    // If the snapshot on ctrl-c is currently registered then we need
    // to take a snapshot and exit
    #[cfg(feature = "journal")]
    {
        if signal == Signal::Sigint
            && (guard.snapshot_on.contains(&SnapshotTrigger::Sigint)
                || guard.snapshot_on.remove(&SnapshotTrigger::FirstSigint))
        {
            drop(guard);

            tracing::debug!(%pid, "snapshot-on-interrupt-signal");

            do_checkpoint_from_outside(
                process,
                WasiProcessCheckpoint::Snapshot {
                    trigger: SnapshotTrigger::Sigint,
                },
            );
            return;
        };
    }

    // Check if there are subprocesses that will receive this signal
    // instead of this process
    if guard.waiting.load(Ordering::Acquire) > 0 {
        let mut triggered = false;
        for child in guard.children.iter() {
            child.signal_process(signal);
            triggered = true;
        }
        if triggered {
            return;
        }
    }

    // Otherwise just send the signal to all the threads
    for thread in guard.threads.values() {
        thread.signal(signal);
    }
}

impl SignalHandlerAbi for WasiProcess {
    fn signal(&self, sig: u8) -> Result<(), SignalDeliveryError> {
        if let Ok(sig) = sig.try_into() {
            self.signal_process(sig);
            Ok(())
        } else {
            Err(SignalDeliveryError)
        }
    }
}
