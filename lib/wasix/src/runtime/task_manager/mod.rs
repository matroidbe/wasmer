// TODO: should be behind a different , tokio specific feature flag.
#[cfg(feature = "sys-thread")]
pub mod tokio;

use std::ops::Deref;
use std::task::{Context, Poll};
use std::{pin::Pin, sync::Arc, time::Duration};

use bytes::Bytes;
use derive_more::Debug;
use futures::future::BoxFuture;
use futures::{Future, TryFutureExt};
use wasmer::{
    AsStoreMut, AsStoreRef, FunctionEnv, Memory, MemoryType, Module, Store, StoreMut, StoreRef,
};
use wasmer_wasix_types::wasi::{Errno, ExitCode};

use crate::syscalls::AsyncifyFuture;
use crate::{StoreSnapshot, WasiEnv, WasiFunctionEnv, WasiThread, capture_store_snapshot};
use crate::{
    os::task::{
        process::{WasiProcessExecutionLease, WasiProcessStartGate},
        thread::WasiThreadError,
    },
    state::{Linker, PreinitializedMemoryImageMode},
};

pub use virtual_mio::waker::*;

#[derive(Debug)]
pub enum SpawnType<'a> {
    CreateMemory,
    CreateMemoryOfType(MemoryType),
    // TODO: is there a way to get rid of the memory reference
    ShareMemory(Memory, StoreRef<'a>),
    // TODO: is there a way to get rid of the memory reference
    // Note: The message sender is triggered once the memory
    // has been copied, this makes sure its not modified until
    // its been properly copied
    CopyMemory(Memory, StoreRef<'a>),
    #[debug("NewLinkerInstanceGroup(..)")]
    NewLinkerInstanceGroup(Linker, FunctionEnv<WasiEnv>, StoreMut<'a>),
}

/// Describes whether a new memory should be created (and, in case, its type) or if it was already
/// created and the store it belongs to.
///
/// # Note
///
/// This type is necessary for now because we can't pass a [`wasmer::StoreRef`] between threads, so this
/// conceptually is a Send-able [`SpawnMemoryTypeOrStore`].
pub enum SpawnMemoryTypeOrStore {
    New,
    Type(wasmer::MemoryType),
    StoreAndMemory(wasmer::Store, Option<wasmer::Memory>),
}

pub type WasmResumeTask = dyn FnOnce(WasiFunctionEnv, Store, Bytes, Option<TaskWasmAcceptedExecutionGuard>)
    + Send
    + 'static;

pub type WasmResumeTrigger = dyn FnOnce() -> Pin<Box<dyn Future<Output = Result<Bytes, ExitCode>> + Send + 'static>>
    + Send
    + Sync;

/// Fail-closed ownership for a `TaskWasm` that has not entered its accepted
/// run callback yet.
///
/// Memory construction, Wasmer instantiation, async trigger polling, and the
/// blocking worker queue all happen before the callback owns execution. If
/// any of those stages drops the task, this guard terminalizes the exact WASI
/// thread before releasing the process-quiescence lease. The only successful
/// disarm boundary is [`Self::accept_callback`], invoked from inside the
/// worker callback immediately before calling `TaskWasmRun`.
#[derive(Debug)]
#[must_use = "dropping pending TaskWasm execution terminalizes its thread"]
pub struct TaskWasmExecutionGuard {
    thread: WasiThread,
    lease: Option<WasiProcessExecutionLease>,
    owner_identity: Arc<()>,
}

impl TaskWasmExecutionGuard {
    fn new(thread: WasiThread, lease: WasiProcessExecutionLease) -> Self {
        Self {
            thread,
            lease: Some(lease),
            owner_identity: Arc::new(()),
        }
    }

    /// Transfers responsibility to an accepted `TaskWasmRun` callback.
    ///
    /// Task-manager implementations must call this only from within the
    /// worker closure, after every fallible pre-run stage has completed and
    /// immediately before invoking the callback. The callback must publish a
    /// terminal thread status or acquire an accepted successor lease before
    /// the returned guard is dropped.
    fn into_accepted_callback(mut self) -> TaskWasmAcceptedExecutionGuard {
        TaskWasmAcceptedExecutionGuard {
            thread: self.thread.clone(),
            lease: self.lease.take(),
            owner_identity: Arc::clone(&self.owner_identity),
        }
    }

    fn bind_pending_owner(&self, env: &mut WasiEnv) {
        env.bind_pending_task_wasm_execution(&self.thread, &self.owner_identity);
    }

    /// Accepts this callback only if [`TaskWasm::new`] bound this exact guard's
    /// unforgeable identity to the physical instance in `env`.
    ///
    /// Every [`VirtualTaskManager`] implementation must invoke this from the
    /// accepted worker closure after all fallible setup and immediately before
    /// constructing [`TaskWasmRunProperties`]. The exact-token assertion and
    /// private raw conversion make alternate task managers follow the same
    /// vfork ownership contract as the built-in Tokio implementation.
    pub fn accept_callback(self, env: &mut WasiEnv) -> TaskWasmAcceptedExecutionGuard {
        let accepted = self.into_accepted_callback();
        env.accept_task_wasm_execution(&accepted);
        accepted
    }
}

impl Drop for TaskWasmExecutionGuard {
    fn drop(&mut self) {
        let Some(lease) = self.lease.take() else {
            return;
        };
        if self.thread.try_join().is_none() {
            self.thread
                .set_status_finished(Err(crate::RuntimeError::new(
                    "TaskWasm execution canceled before callback acceptance",
                )
                .into()));
        }
        // Exact-thread terminal status must happen-before process quiescence.
        drop(lease);
    }
}

/// Fail-closed ownership after a `TaskWasm` callback has been admitted.
///
/// Arbitrary callback code may panic or abandon its properties. Keeping the
/// exact thread beside the process lease makes that path safe by construction:
/// dropping an armed guard publishes terminal thread status before releasing
/// process quiescence. A deep-sleep continuation can disarm it only through
/// [`Self::admit_successor`], which performs successor admission itself and
/// releases the predecessor lease only after admission returns successfully.
#[derive(Debug)]
#[must_use = "dropping accepted TaskWasm execution terminalizes its thread"]
pub struct TaskWasmAcceptedExecutionGuard {
    thread: WasiThread,
    lease: Option<WasiProcessExecutionLease>,
    owner_identity: Arc<()>,
}

impl TaskWasmAcceptedExecutionGuard {
    pub(crate) fn thread(&self) -> &WasiThread {
        &self.thread
    }

    pub(crate) fn owner_identity(&self) -> &Arc<()> {
        &self.owner_identity
    }

    fn admit_successor<T, E>(mut self, admission: impl FnOnce() -> Result<T, E>) -> Result<T, E> {
        let accepted = admission()?;
        // `admission` constructed and transferred the successor TaskWasm,
        // whose pending guard acquired its lease in TaskWasm::new. Taking the
        // predecessor lease only after Ok makes successor-before-predecessor
        // ordering structural, including unwinding inside `admission`.
        let lease = self
            .lease
            .take()
            .expect("accepted TaskWasm execution handed off twice");
        drop(lease);
        Ok(accepted)
    }
}

impl Drop for TaskWasmAcceptedExecutionGuard {
    fn drop(&mut self) {
        let Some(lease) = self.lease.take() else {
            return;
        };
        if self.thread.try_join().is_none() {
            self.thread
                .set_status_finished(Err(crate::RuntimeError::new(
                    "TaskWasm callback ended without terminal status or an accepted successor",
                )
                .into()));
        }
        // Exact-thread terminal status must happen-before process quiescence.
        drop(lease);
    }
}

/// The properties passed to the task
#[derive(derive_more::Debug)]
pub struct TaskWasmRunProperties {
    /// Accepted execution ownership. It is deliberately the first field so
    /// abandoning the complete properties value terminalizes before dropping
    /// the environment's owning handles. Callbacks that move it out retain
    /// the same fail-closed guarantee through the guard's own destructor.
    #[debug(ignore)]
    pub execution_guard: Option<TaskWasmAcceptedExecutionGuard>,
    pub ctx: WasiFunctionEnv,
    pub store: Store,
    /// The result of the asynchronous trigger serialized into bytes using the bincode serializer
    /// When no trigger is associated with the run operation (i.e. spawning threads) then this will be None.
    /// (if the trigger returns an ExitCode then the WASM process will be terminated without resuming)
    pub trigger_result: Option<Result<Bytes, ExitCode>>,
    /// The instance will be recycled back to this function when the WASM run has finished
    #[debug(ignore)]
    pub recycle: Option<Box<TaskWasmRecycle>>,
}

pub type TaskWasmPreRun = dyn (for<'a> FnOnce(
        &'a mut WasiFunctionEnv,
        &'a mut Store,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>>)
    + Send;

/// Callback that will be invoked
pub type TaskWasmRun = dyn FnOnce(TaskWasmRunProperties) + Send + 'static;

/// Callback that will be invoked
pub type TaskExecModule = dyn FnOnce(Module) + Send + 'static;

/// The properties passed to the task
#[derive(Debug)]
pub struct TaskWasmRecycleProperties {
    pub env: WasiEnv,
    pub memory: Memory,
    pub store: Store,
}

/// Callback that will be invoked
pub type TaskWasmRecycle = dyn FnOnce(TaskWasmRecycleProperties) + Send + 'static;

/// Represents a WASM task that will be executed on a dedicated thread
pub struct TaskWasm<'a> {
    /// Held fail-closed from construction through every pre-callback stage.
    /// This is deliberately the first field so abandoning the whole task
    /// terminalizes before its environment can drop owning thread handles.
    /// Task managers disarm it only from inside the accepted run callback.
    pub execution_lease:
        Result<TaskWasmExecutionGuard, crate::os::task::control_plane::ControlPlaneError>,
    /// Immutable proof that child publication committed before construction;
    /// Wasmer instantiation itself may execute guest start functions.
    pub(crate) start_gate: WasiProcessStartGate,
    pub run: Box<TaskWasmRun>,
    pub recycle: Option<Box<TaskWasmRecycle>>,
    pub env: WasiEnv,
    pub module: Module,
    pub globals: Option<StoreSnapshot>,
    pub spawn_type: SpawnType<'a>,
    pub trigger: Option<Box<WasmResumeTrigger>>,
    pub update_layout: bool,
    pub call_initialize: bool,
    pub preinitialized_memory_image: Option<PreinitializedMemoryImageMode>,
    pub pre_run: Option<Box<TaskWasmPreRun>>,
}

impl<'a> TaskWasm<'a> {
    pub fn new(
        run: Box<TaskWasmRun>,
        mut env: WasiEnv,
        module: Module,
        update_layout: bool,
        call_initialize: bool,
    ) -> Self {
        let execution_lease = if env.process.guest_start_is_committed() {
            env.process
                .acquire_execution_lease()
                .map(|lease| TaskWasmExecutionGuard::new(env.thread.clone(), lease))
        } else {
            Err(
                crate::os::task::control_plane::ControlPlaneError::ProcessNotPublished {
                    pid: env.pid().raw(),
                },
            )
        };
        if let Ok(execution) = &execution_lease {
            // Bind structurally in the constructor: every successfully
            // constructed TaskWasm is ready for guest imports that may run
            // during instantiation, independent of task-manager behavior.
            execution.bind_pending_owner(&mut env);
        }
        let start_gate = env.process.start_gate();
        let shared_memory = module.imports().memories().next().map(|a| *a.ty());
        Self {
            run,
            env,
            module,
            globals: None,
            spawn_type: match shared_memory {
                Some(ty) => SpawnType::CreateMemoryOfType(ty),
                None => SpawnType::CreateMemory,
            },
            trigger: None,
            update_layout,
            call_initialize,
            preinitialized_memory_image: None,
            recycle: None,
            pre_run: None,
            execution_lease,
            start_gate,
        }
    }

    /// Must be called by task-manager implementations before allocating or
    /// instantiating guest state. Keeping lifecycle failure inside TaskWasm
    /// preserves the long-standing infallible constructor while making task
    /// acceptance fail closed.
    pub fn validate_lifecycle(&self) -> Result<(), WasiThreadError> {
        self.execution_lease
            .as_ref()
            .map(|_| ())
            .map_err(|err| WasiThreadError::ProcessLifecycle(err.clone()))
    }

    pub fn with_memory(mut self, spawn_type: SpawnType<'a>) -> Self {
        self.spawn_type = spawn_type;
        self
    }

    pub fn with_optional_memory(mut self, spawn_type: Option<SpawnType<'a>>) -> Self {
        if let Some(spawn_type) = spawn_type {
            self.spawn_type = spawn_type;
        }
        self
    }

    pub fn with_globals(mut self, snapshot: StoreSnapshot) -> Self {
        self.globals.replace(snapshot);
        self
    }

    pub fn with_trigger(mut self, trigger: Box<WasmResumeTrigger>) -> Self {
        self.trigger.replace(trigger);
        self
    }

    pub fn with_recycle(mut self, recycle: Box<TaskWasmRecycle>) -> Self {
        self.recycle.replace(recycle);
        self
    }

    pub fn with_pre_run(mut self, pre_run: Box<TaskWasmPreRun>) -> Self {
        self.pre_run.replace(pre_run);
        self
    }

    pub fn with_preinitialized_memory_image(
        mut self,
        image: PreinitializedMemoryImageMode,
    ) -> Self {
        self.preinitialized_memory_image = Some(image);
        self
    }
}

/// A task executor backed by a thread pool.
///
/// ## Thread Safety
///
/// Due to [#4158], it is possible to pass non-thread safe objects across
/// threads by capturing them in the task passed to
/// [`VirtualTaskManager::task_shared()`] or
/// [`VirtualTaskManager::task_dedicated()`].
///
/// If your task needs access to a [`wasmer::Module`], [`wasmer::Memory`], or
/// [`wasmer::Instance`], it should explicitly transfer the objects using
/// either [`VirtualTaskManager::task_wasm()`] when in syscall context or
/// [`VirtualTaskManager::spawn_with_module()`] for higher level code.
///
/// [#4158]: https://github.com/wasmerio/wasmer/issues/4158
#[allow(unused_variables)]
pub trait VirtualTaskManager: std::fmt::Debug + Send + Sync + 'static {
    /// Build a new Webassembly memory.
    ///
    /// May return `None` if the memory can just be auto-constructed.
    fn build_memory(
        &self,
        mut store: &mut StoreMut,
        spawn_type: &SpawnType,
    ) -> Result<Option<Memory>, WasiThreadError> {
        match spawn_type {
            SpawnType::CreateMemoryOfType(ty) => {
                let mut ty = *ty;
                ty.shared = true;

                // Note: If memory is shared, maximum needs to be set in the
                // browser otherwise creation will fail.
                let _ = ty.maximum.get_or_insert(wasmer_types::Pages::max_value());

                let mem = { Memory::new(&mut store, ty) }.map_err(|err| {
                    tracing::error!(
                        error = &err as &dyn std::error::Error,
                        memory_type=?ty,
                        "could not create memory",
                    );
                    WasiThreadError::MemoryCreateFailed(err)
                })?;
                Ok(Some(mem))
            }
            SpawnType::ShareMemory(mem, old_store) => {
                let mem = { mem.share_in_store(&old_store, store) }.map_err(|err| {
                    tracing::warn!(
                        error = &err as &dyn std::error::Error,
                        "could not clone memory",
                    );
                    WasiThreadError::MemoryCreateFailed(err)
                })?;
                Ok(Some(mem))
            }
            SpawnType::CopyMemory(mem, old_store) => {
                let mem = { mem.copy_to_store(&old_store, store) }.map_err(|err| {
                    tracing::warn!(
                        error = &err as &dyn std::error::Error,
                        "could not copy memory",
                    );
                    WasiThreadError::MemoryCreateFailed(err)
                })?;
                Ok(Some(mem))
            }
            SpawnType::CreateMemory | SpawnType::NewLinkerInstanceGroup(..) => Ok(None),
        }
    }

    /// Pause the current thread of execution.
    ///
    /// This is typically invoked whenever a WASM thread goes idle. Besides
    /// acting as a platform-agnostic [`std::thread::sleep()`], this also gives
    /// the runtime a chance to do asynchronous work like pumping an event
    /// loop.
    fn sleep_now(
        &self,
        time: Duration,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + Sync + 'static>>;

    /// Run an asynchronous operation on the thread pool.
    ///
    /// This task must not block execution or it could cause deadlocks.
    ///
    /// See the "Thread Safety" documentation on [`VirtualTaskManager`] for
    /// limitations on what a `task` can and can't contain.
    fn task_shared(
        &self,
        task: Box<dyn FnOnce() -> BoxFuture<'static, ()> + Send + 'static>,
    ) -> Result<(), WasiThreadError>;

    /// Run a blocking WebAssembly operation on the thread pool.
    ///
    /// This is primarily used inside the context of a syscall and allows
    /// the transfer of things like [`wasmer::Module`] across threads.
    /// Implementations must call [`TaskWasm::validate_lifecycle`] before any
    /// guest memory allocation, instantiation, initialization, or execution.
    /// From inside the accepted worker closure, after all other fallible setup,
    /// they must convert the pending guard with
    /// [`TaskWasmExecutionGuard::accept_callback`] against the callback's
    /// concrete [`WasiEnv`] immediately before invoking [`TaskWasmRun`].
    fn task_wasm(&self, task: TaskWasm) -> Result<(), WasiThreadError>;

    /// Run a blocking operation on the thread pool.
    ///
    /// It is okay for this task to block execution and any async futures within
    /// its scope.
    fn task_dedicated(
        &self,
        task: Box<dyn FnOnce() + Send + 'static>,
    ) -> Result<(), WasiThreadError>;

    /// Returns the amount of parallelism that is possible on this platform.
    fn thread_parallelism(&self) -> Result<usize, WasiThreadError>;

    /// Schedule a blocking task to run on the threadpool, explicitly
    /// transferring a [`Module`] to the task.
    ///
    /// This should be preferred over [`VirtualTaskManager::task_dedicated()`]
    /// where possible because [`wasmer::Module`] is actually `!Send` in the
    /// browser and can only be transferred to background threads via
    /// an explicit `postMessage()`. See [#4158] for more details.
    ///
    /// This is very similar to [`VirtualTaskManager::task_wasm()`], but
    /// intended for use outside of a syscall context. For example, when you are
    /// running in the browser and want to run a WebAssembly module in the
    /// background.
    ///
    /// [#4158]: https://github.com/wasmerio/wasmer/issues/4158
    fn spawn_with_module(
        &self,
        module: Module,
        task: Box<dyn FnOnce(Module) + Send + 'static>,
    ) -> Result<(), WasiThreadError> {
        // Note: Ideally, this function and task_wasm() would be superseded by
        // a more general mechanism for transferring non-thread safe values
        // to the thread pool.
        self.task_dedicated(Box::new(move || task(module)))
    }
}

impl<D, T> VirtualTaskManager for D
where
    D: Deref<Target = T> + std::fmt::Debug + Send + Sync + 'static,
    T: VirtualTaskManager + ?Sized,
{
    fn build_memory(
        &self,
        store: &mut StoreMut,
        spawn_type: &SpawnType,
    ) -> Result<Option<Memory>, WasiThreadError> {
        (**self).build_memory(store, spawn_type)
    }

    fn sleep_now(
        &self,
        time: Duration,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + Sync + 'static>> {
        (**self).sleep_now(time)
    }

    fn task_shared(
        &self,
        task: Box<dyn FnOnce() -> BoxFuture<'static, ()> + Send + 'static>,
    ) -> Result<(), WasiThreadError> {
        (**self).task_shared(task)
    }

    fn task_wasm(&self, task: TaskWasm) -> Result<(), WasiThreadError> {
        (**self).task_wasm(task)
    }

    fn task_dedicated(
        &self,
        task: Box<dyn FnOnce() + Send + 'static>,
    ) -> Result<(), WasiThreadError> {
        (**self).task_dedicated(task)
    }

    fn thread_parallelism(&self) -> Result<usize, WasiThreadError> {
        (**self).thread_parallelism()
    }

    fn spawn_with_module(
        &self,
        module: Module,
        task: Box<dyn FnOnce(Module) + Send + 'static>,
    ) -> Result<(), WasiThreadError> {
        (**self).spawn_with_module(module, task)
    }
}

impl dyn VirtualTaskManager {
    /// Starts an WebAssembly task will run on a dedicated thread
    /// pulled from the worker pool that has a stateful thread local variable
    /// After the poller has succeeded
    #[doc(hidden)]
    pub unsafe fn resume_wasm_after_poller(
        &self,
        task: Box<WasmResumeTask>,
        ctx: WasiFunctionEnv,
        mut store: Store,
        trigger: Pin<Box<AsyncifyFuture>>,
        current_execution: Option<TaskWasmAcceptedExecutionGuard>,
    ) -> Result<(), WasiThreadError> {
        // This poller will process any signals when the main working function is idle
        struct AsyncifyPollerOwned {
            thread: WasiThread,
            trigger: Pin<Box<AsyncifyFuture>>,
        }
        impl Future for AsyncifyPollerOwned {
            type Output = Result<Bytes, ExitCode>;
            fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
                let work = self.trigger.as_mut();
                Poll::Ready(if let Poll::Ready(res) = work.poll(cx) {
                    Ok(res)
                } else if let Some(forced_exit) = self.thread.try_join() {
                    return Poll::Ready(Err(forced_exit.unwrap_or_else(|err| {
                        tracing::debug!("exit runtime error - {}", err);
                        Errno::Child.into()
                    })));
                } else {
                    return Poll::Pending;
                })
            }
        }

        let snapshot = capture_store_snapshot(&mut store.as_store_mut())
            .map_err(WasiThreadError::StoreSnapshotCaptureFailed)?;
        let env = ctx.data_mut(&mut store);
        let (module, memory) = {
            let env_inner = env.inner();
            let handles = env_inner
                .static_module_instance_handles()
                .ok_or(WasiThreadError::Unsupported)?;
            (handles.module_clone(), handles.memory_clone())
        };
        let thread = env.thread.clone();
        let observer_env = env.clone();
        let continuation_env = env.take_for_same_thread_continuation();

        let thread_inner = thread.clone();
        let admit_successor = || {
            self.task_wasm(
                TaskWasm::new(
                    Box::new(move |mut props| {
                        let result = props.trigger_result.expect(
                            "If there is no result then its likely the trigger did not run",
                        );
                        let result = match result {
                            Ok(r) => r,
                            Err(exit_code) => {
                                thread.set_status_finished(Ok(exit_code));
                                return;
                            }
                        };
                        task(props.ctx, props.store, result, props.execution_guard.take())
                    }),
                    continuation_env,
                    module,
                    false,
                    false,
                )
                .with_memory(SpawnType::ShareMemory(memory, store.as_store_ref()))
                .with_globals(snapshot)
                .with_trigger(Box::new(move || {
                    Box::pin(async move {
                        let mut poller = AsyncifyPollerOwned {
                            thread: thread_inner,
                            trigger,
                        };
                        let res = Pin::new(&mut poller).await;
                        let res = match res {
                            Ok(res) => res,
                            Err(exit_code) => {
                                observer_env.thread.set_status_finished(Ok(exit_code));
                                return Err(exit_code);
                            }
                        };

                        tracing::trace!("deep sleep woken - res.len={}", res.len());
                        Ok(res)
                    })
                })),
            )
        };

        match current_execution {
            Some(execution) => execution.admit_successor(admit_successor),
            None => admit_successor(),
        }
    }
}

/// Generic utility methods for VirtualTaskManager
pub trait VirtualTaskManagerExt {
    /// Runs the work in the background via the task managers shared background
    /// threads while blocking the current execution until it finishs
    fn spawn_and_block_on<A>(
        &self,
        task: impl Future<Output = A> + Send + 'static,
    ) -> Result<A, anyhow::Error>
    where
        A: Send + 'static;

    fn spawn_await<O, F>(
        &self,
        f: F,
    ) -> Box<dyn Future<Output = Result<O, Box<dyn std::error::Error>>> + Unpin + Send + 'static>
    where
        O: Send + 'static,
        F: FnOnce() -> O + Send + 'static;
}

impl<D, T> VirtualTaskManagerExt for D
where
    D: Deref<Target = T>,
    T: VirtualTaskManager + ?Sized,
{
    /// Runs the work in the background via the task managers shared background
    /// threads while blocking the current execution until it finishs
    fn spawn_and_block_on<A>(
        &self,
        task: impl Future<Output = A> + Send + 'static,
    ) -> Result<A, anyhow::Error>
    where
        A: Send + 'static,
    {
        let (tx, rx) = ::tokio::sync::oneshot::channel();
        let work = Box::pin(async move {
            let ret = task.await;
            tx.send(ret).ok();
        });
        self.task_shared(Box::new(move || work)).unwrap();
        rx.blocking_recv()
            .map_err(|_| anyhow::anyhow!("task execution failed - result channel dropped"))
    }

    fn spawn_await<O, F>(
        &self,
        f: F,
    ) -> Box<dyn Future<Output = Result<O, Box<dyn std::error::Error>>> + Unpin + Send + 'static>
    where
        O: Send + 'static,
        F: FnOnce() -> O + Send + 'static,
    {
        let (sender, receiver) = ::tokio::sync::oneshot::channel();

        self.task_dedicated(Box::new(move || {
            let result = f();
            let _ = sender.send(result);
        }))
        .unwrap();

        Box::new(receiver.map_err(|e| Box::new(e).into()))
    }
}

#[cfg(test)]
mod lifecycle_tests {
    use std::{sync::mpsc, thread, time::Duration};

    use wasmer_types::ModuleHash;
    use wasmer_wasix_types::wasi::Errno;

    use crate::{WasiControlPlane, os::task::thread::WasiMemoryLayout};

    use super::{TaskWasmAcceptedExecutionGuard, TaskWasmExecutionGuard};

    fn pending_execution() -> (
        crate::WasiProcess,
        crate::WasiThreadHandle,
        TaskWasmExecutionGuard,
    ) {
        let plane = WasiControlPlane::default();
        let (process, handle) = plane
            .new_process_with_main_thread(ModuleHash::random(), WasiMemoryLayout::default())
            .unwrap();
        let lease = process.acquire_execution_lease().unwrap();
        let guard = TaskWasmExecutionGuard::new(handle.as_thread(), lease);
        (process, handle, guard)
    }

    fn accepted_execution() -> (
        crate::WasiProcess,
        crate::WasiThreadHandle,
        TaskWasmAcceptedExecutionGuard,
    ) {
        let (process, handle, pending) = pending_execution();
        (process, handle, pending.into_accepted_callback())
    }

    #[test]
    fn canceled_task_wasm_terminalizes_exact_thread_before_quiescence() {
        let (process, handle, guard) = pending_execution();
        let observer_process = process.clone();
        let observer_thread = handle.as_thread();
        let (observed_tx, observed_rx) = mpsc::channel();
        let observer = thread::spawn(move || {
            observer_process.wait_for_execution_quiescence_blocking();
            observed_tx.send(observer_thread.try_join()).unwrap();
        });

        drop(guard);

        let status = observed_rx
            .recv_timeout(Duration::from_secs(1))
            .unwrap()
            .expect("thread was not terminal when process became quiescent");
        assert!(status.is_err());
        assert_eq!(process.lock().execution_leases, 0);
        observer.join().unwrap();
        drop(handle);
    }

    #[test]
    fn closed_worker_queue_drops_pending_execution_fail_closed() {
        let (process, handle, guard) = pending_execution();
        let queued_callback: Box<dyn FnOnce() + Send> = Box::new(move || {
            let _accepted = guard.into_accepted_callback();
        });

        // A closed queue owns and drops its callback without invoking it.
        drop(queued_callback);

        assert!(handle.try_join().is_some_and(|status| status.is_err()));
        assert_eq!(process.lock().execution_leases, 0);
        drop(handle);
    }

    #[test]
    fn accepted_callback_conversion_is_the_only_successful_disarm() {
        let (process, handle, guard) = pending_execution();
        let lease = guard.into_accepted_callback();

        assert!(handle.try_join().is_none());
        assert_eq!(process.lock().execution_leases, 1);

        handle.set_status_finished(Ok(Errno::Success.into()));
        drop(lease);
        assert_eq!(process.lock().execution_leases, 0);
        assert_eq!(handle.try_join().unwrap().unwrap(), Errno::Success.into());
    }

    #[test]
    fn accepted_callback_panic_terminalizes_before_quiescence() {
        let (process, handle, accepted) = accepted_execution();
        let observer_process = process.clone();
        let observer_thread = handle.as_thread();
        let (observed_tx, observed_rx) = mpsc::channel();
        let observer = thread::spawn(move || {
            observer_process.wait_for_execution_quiescence_blocking();
            let _ = observed_tx.send(observer_thread.try_join());
        });

        let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ = accepted.admit_successor(|| -> Result<(), ()> {
                panic!("synthetic accepted-callback panic")
            });
        }));

        assert!(panic.is_err());
        let status = observed_rx
            .recv_timeout(Duration::from_secs(1))
            .unwrap()
            .expect("accepted callback released quiescence before terminal status");
        assert!(status.is_err());
        assert_eq!(process.lock().execution_leases, 0);
        observer.join().unwrap();
        drop(handle);
    }

    #[test]
    fn rejected_successor_keeps_predecessor_until_fail_closed_drop() {
        let (process, handle, accepted) = accepted_execution();

        let result = accepted.admit_successor(|| {
            assert_eq!(process.lock().execution_leases, 1);
            Err::<(), _>("synthetic admission rejection")
        });

        assert_eq!(result.unwrap_err(), "synthetic admission rejection");
        assert!(handle.try_join().is_some_and(|status| status.is_err()));
        assert_eq!(process.lock().execution_leases, 0);
        drop(handle);
    }

    #[test]
    fn deep_sleep_handoff_keeps_thread_live_until_successor_guard_finishes() {
        let (process, handle, accepted) = accepted_execution();
        let mut successor = None;

        accepted
            .admit_successor(|| {
                assert_eq!(process.lock().execution_leases, 1);
                let lease = process.acquire_execution_lease().unwrap();
                successor = Some(TaskWasmExecutionGuard::new(handle.as_thread(), lease));
                assert_eq!(process.lock().execution_leases, 2);
                Ok::<_, ()>(())
            })
            .unwrap();

        assert!(handle.try_join().is_none());
        assert_eq!(process.lock().execution_leases, 1);
        drop(successor);
        assert!(handle.try_join().is_some_and(|status| status.is_err()));
        assert_eq!(process.lock().execution_leases, 0);
        drop(handle);
    }
}
