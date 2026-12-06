use std::sync::Mutex;
use std::{pin::Pin, sync::Arc, time::Duration};

use futures::{Future, future::BoxFuture};
use tokio::runtime::{Handle, Runtime};
use virtual_mio::block_on;
use wasmer::AsStoreMut;

use crate::runtime::SpawnType;
use crate::{WasiFunctionEnv, os::task::thread::WasiThreadError};

use super::{SpawnMemoryTypeOrStore, TaskWasm, TaskWasmRunProperties, VirtualTaskManager};

#[derive(Debug, Clone)]
pub enum RuntimeOrHandle {
    Handle(Handle),
    Runtime(Handle, Arc<Mutex<Option<Runtime>>>),
}
impl From<Handle> for RuntimeOrHandle {
    fn from(value: Handle) -> Self {
        Self::Handle(value)
    }
}
impl From<Runtime> for RuntimeOrHandle {
    fn from(value: Runtime) -> Self {
        Self::Runtime(value.handle().clone(), Arc::new(Mutex::new(Some(value))))
    }
}

impl Drop for RuntimeOrHandle {
    fn drop(&mut self) {
        if let Self::Runtime(_, runtime) = self
            && let Some(h) = runtime.lock().unwrap().take()
        {
            h.shutdown_timeout(Duration::from_secs(0))
        }
    }
}

impl RuntimeOrHandle {
    pub fn handle(&self) -> &Handle {
        match self {
            Self::Handle(h) => h,
            Self::Runtime(h, _) => h,
        }
    }
}

#[derive(Clone)]
pub struct ThreadPool {
    inner: rusty_pool::ThreadPool,
}

impl std::ops::Deref for ThreadPool {
    type Target = rusty_pool::ThreadPool;

    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

impl std::fmt::Debug for ThreadPool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ThreadPool")
            .field("name", &self.get_name())
            .field("current_worker_count", &self.get_current_worker_count())
            .field("idle_worker_count", &self.get_idle_worker_count())
            .finish()
    }
}

/// A task manager that uses tokio to spawn tasks.
#[derive(Clone, Debug)]
pub struct TokioTaskManager {
    rt: RuntimeOrHandle,
    pool: Arc<ThreadPool>,
    config: TokioTaskManagerConfig,
}

/// Host worker policy for blocking WASIX tasks.
///
/// A small persistent core avoids retaining one host thread and allocator arena
/// for every guest task ever observed. The pool can still grow to `max_threads`
/// while guests are active, and excess workers retire after `idle_timeout`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TokioTaskManagerConfig {
    pub core_threads: usize,
    pub max_threads: usize,
    pub idle_timeout: Duration,
}

impl Default for TokioTaskManagerConfig {
    fn default() -> Self {
        let concurrency = std::thread::available_parallelism()
            .map(usize::from)
            .unwrap_or(1);

        Self {
            core_threads: 1,
            max_threads: 200usize.max(concurrency.saturating_mul(100)),
            idle_timeout: Duration::from_secs(1),
        }
    }
}

impl TokioTaskManager {
    pub fn new<I>(rt: I) -> Self
    where
        I: Into<RuntimeOrHandle>,
    {
        Self::new_with_config(rt, TokioTaskManagerConfig::default())
    }

    pub fn new_with_config<I>(rt: I, config: TokioTaskManagerConfig) -> Self
    where
        I: Into<RuntimeOrHandle>,
    {
        assert!(
            config.core_threads > 0,
            "core_threads must be greater than 0"
        );
        assert!(
            config.max_threads >= config.core_threads,
            "max_threads must be greater than or equal to core_threads"
        );

        Self {
            rt: rt.into(),
            pool: Arc::new(ThreadPool {
                inner: rusty_pool::Builder::new()
                    .name("TokioTaskManager Thread Pool".to_string())
                    .core_size(config.core_threads)
                    .max_size(config.max_threads)
                    .keep_alive(config.idle_timeout)
                    .build(),
            }),
            config,
        }
    }

    pub fn runtime_handle(&self) -> tokio::runtime::Handle {
        self.rt.handle().clone()
    }

    pub fn pool_handle(&self) -> Arc<ThreadPool> {
        self.pool.clone()
    }

    pub fn config(&self) -> TokioTaskManagerConfig {
        self.config
    }
}

impl Default for TokioTaskManager {
    fn default() -> Self {
        Self::new(Handle::current())
    }
}

impl VirtualTaskManager for TokioTaskManager {
    /// See [`VirtualTaskManager::sleep_now`].
    fn sleep_now(&self, time: Duration) -> Pin<Box<dyn Future<Output = ()> + Send + Sync>> {
        let handle = self.runtime_handle();
        Box::pin(async move {
            SleepNow::default()
                .enter(handle, time)
                .await
                .ok()
                .unwrap_or(())
        })
    }

    /// See [`VirtualTaskManager::task_shared`].
    fn task_shared(
        &self,
        task: Box<dyn FnOnce() -> BoxFuture<'static, ()> + Send + 'static>,
    ) -> Result<(), WasiThreadError> {
        self.rt.handle().spawn(async move {
            let fut = task();
            fut.await
        });
        Ok(())
    }

    /// See [`VirtualTaskManager::task_wasm`].
    fn task_wasm(&self, task: TaskWasm) -> Result<(), WasiThreadError> {
        // This must precede memory creation and instance construction: Wasmer
        // may execute a module start function while instantiating.
        task.validate_lifecycle()?;
        let run = task.run;
        let recycle = task.recycle;
        let env = task.env;
        let lifecycle_thread = env.thread.clone();
        let pre_run = task.pre_run;
        let preinitialized_memory_image = task.preinitialized_memory_image;
        let execution_guard = task
            .execution_lease
            .expect("TaskWasm lifecycle was validated above");
        let start_gate = task.start_gate;

        let make_memory: SpawnMemoryTypeOrStore = match &task.spawn_type {
            SpawnType::CreateMemory | SpawnType::NewLinkerInstanceGroup(..) => {
                SpawnMemoryTypeOrStore::New
            }
            SpawnType::CreateMemoryOfType(t) => SpawnMemoryTypeOrStore::Type(*t),
            SpawnType::ShareMemory(_, _) | SpawnType::CopyMemory(_, _) => {
                let mut store = env.runtime().new_store();
                let memory = self
                    .build_memory(&mut store.as_store_mut(), &task.spawn_type)
                    .map_err(|err| {
                        lifecycle_thread.set_status_finished(Err(crate::RuntimeError::new(
                            format!("Wasm task memory construction failed: {err}"),
                        )
                        .into()));
                        err
                    })?;
                SpawnMemoryTypeOrStore::StoreAndMemory(store, memory)
            }
        };

        // This should actually run in the blocking thread, just like the task itself.
        // See the comment below for why we can't do it there yet.
        //
        // For now block_in_place at least ensures that we don't block the async runtime
        let ret = tokio::task::block_in_place(move || match task.spawn_type {
            SpawnType::NewLinkerInstanceGroup(linker, func_env, mut store) => {
                WasiFunctionEnv::new_with_store(
                    task.module,
                    env,
                    task.globals,
                    make_memory,
                    task.update_layout,
                    task.call_initialize,
                    preinitialized_memory_image,
                    Some((linker, &mut func_env.into_mut(&mut store))),
                )
            }
            _ => WasiFunctionEnv::new_with_store(
                task.module,
                env,
                task.globals,
                make_memory,
                task.update_layout,
                task.call_initialize,
                preinitialized_memory_image,
                None,
            ),
        });

        // `new_with_store` can fail after a task has been accepted but before
        // its run callback (and its normal run guard) exists. Publish terminal
        // status while the execution lease is still held instead of relying
        // on environment/handle field drop order.
        let (mut ctx, mut store) = match ret {
            Ok(context) => context,
            Err(err) => {
                lifecycle_thread.set_status_finished(Err(crate::RuntimeError::new(format!(
                    "Wasm task instantiation failed: {err}"
                ))
                .into()));
                return Err(err);
            }
        };

        if let Some(trigger) = task.trigger {
            tracing::trace!("spawning task_wasm trigger in async pool");
            // In principle, we'd need to create this in the `pool.execute` function below, that is
            //
            // ```
            // 227: pool.execute(move || {
            // ...:      let (ctx, mut store) = WasiFunctionEnv::new_with_store(
            // ...:      ...
            // ```
            //
            // However, in the loop spawned below we need to have a `FunctionEnvMut<WasiEnv>`, which
            // must be created with a mutable reference to the store. We can't, however since
            // ```
            // pool.execute(move || {
            //      let (ctx, mut store) = WasiFunctionEnv::new_with_store(
            //      ...
            //      tx.send(store.as_store_mut())
            // ```
            // or
            // ```
            // pool.execute(move || {
            //      let (ctx, mut store) = WasiFunctionEnv::new_with_store(
            //      ...
            //      tx.send(ctx.env.clone().into_mut(&mut store.as_store_mut()))
            // ```
            // Since the reference would outlive the owned value.
            //
            // So, we create the store (and memory, and instance) outside the execution thread (the
            // pool's one), and let it fail for runtimes that don't support entities created in a
            // thread that's not the one in which execution happens in; this until we can clone
            // stores.
            let mut trigger = trigger();
            let pool = self.pool.clone();
            self.rt.handle().spawn(async move {
                debug_assert!(start_gate.is_committed());

                // We wait for either the trigger or for a snapshot to take place
                let result = loop {
                    let env = ctx.data(&store);
                    break tokio::select! {
                        r = &mut trigger => r,
                        _ = env.thread.wait_for_signal() => {
                            tracing::debug!("wait-for-signal(triggered)");
                            let mut ctx = ctx.env.clone().into_mut(&mut store);
                            if let Err(err) =
                                crate::WasiEnv::do_pending_link_operations(
                                    &mut ctx,
                                    false
                                ).and_then(|()|
                                    crate::WasiEnv::process_signals_and_exit(&mut ctx)
                                )
                            {
                                match err {
                                    crate::WasiError::Exit(code) => Err(code),
                                    err => {
                                        tracing::error!("failed to process signals - {}", err);
                                        continue;
                                    }
                                }
                            } else {
                                continue;
                            }
                        }
                        _ = crate::wait_for_snapshot(env) => {
                            tracing::debug!("wait-for-snapshot(triggered)");
                            let mut ctx = ctx.env.clone().into_mut(&mut store);
                            crate::os::task::WasiProcessInner::do_checkpoints_from_outside(&mut ctx);
                            continue;
                        }
                    };
                };

                if let Some(pre_run) = pre_run {
                    pre_run(&mut ctx, &mut store).await;
                }

                // Build the task that will go on the callback
                pool.execute(move || {
                    // This is the sole successful disarm boundary: all
                    // fallible setup and queueing stages are behind us, and
                    // the accepted callback now owns terminal/successor state.
                    let execution_guard =
                        execution_guard.accept_callback(ctx.data_mut(&mut store));
                    run(TaskWasmRunProperties {
                        ctx,
                        store,
                        trigger_result: Some(result),
                        recycle,
                        execution_guard: Some(execution_guard),
                    });
                });
            });
        } else {
            tracing::trace!("spawning task_wasm in blocking thread");

            let (sx, rx) = std::sync::mpsc::channel();

            // Run the callback on a dedicated thread
            self.pool.execute(move || {
                tracing::trace!("task_wasm started in blocking thread");
                let _ = sx.send(());

                debug_assert!(start_gate.is_committed());

                if let Some(pre_run) = pre_run {
                    block_on(pre_run(&mut ctx, &mut store));
                }

                // Disarm only after the queue and pre-run stages completed.
                let execution_guard = execution_guard.accept_callback(ctx.data_mut(&mut store));
                run(TaskWasmRunProperties {
                    ctx,
                    store,
                    trigger_result: None,
                    recycle,
                    execution_guard: Some(execution_guard),
                });
            });

            rx.recv().map_err(|_| WasiThreadError::InvalidWasmContext)?;
        }
        Ok(())
    }

    /// See [`VirtualTaskManager::task_dedicated`].
    fn task_dedicated(
        &self,
        task: Box<dyn FnOnce() + Send + 'static>,
    ) -> Result<(), WasiThreadError> {
        self.pool.execute(move || {
            task();
        });
        Ok(())
    }

    /// See [`VirtualTaskManager::thread_parallelism`].
    fn thread_parallelism(&self) -> Result<usize, WasiThreadError> {
        Ok(std::thread::available_parallelism()
            .map(usize::from)
            .unwrap_or(8))
    }
}

// Used by [`VirtualTaskManager::sleep_now`] to abort a sleep task when drop.
#[derive(Default)]
pub struct SleepNow {
    abort_handle: Option<tokio::task::AbortHandle>,
}

impl SleepNow {
    pub async fn enter(
        &mut self,
        handle: tokio::runtime::Handle,
        time: Duration,
    ) -> Result<(), tokio::task::JoinError> {
        let handle = handle.spawn(async move {
            if time == Duration::ZERO {
                tokio::task::yield_now().await;
            } else {
                tokio::time::sleep(time).await;
            }
        });
        self.abort_handle = Some(handle.abort_handle());
        handle.await
    }
}

impl Drop for SleepNow {
    fn drop(&mut self) {
        if let Some(h) = self.abort_handle.as_ref() {
            h.abort()
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Barrier, Mutex, mpsc};
    use std::time::{Duration, Instant};

    use wasmer::{AsStoreRef, Engine, Function, Imports, Memory, MemoryType, Module, Store};
    use wasmer_wasix_types::wasi::Errno;

    use crate::{
        PluggableRuntime, WasiControlPlane, WasiEnv, WasiProcess, WasiThreadError,
        runtime::task_manager::{SpawnType, TaskWasm},
    };

    use super::{TokioTaskManager, TokioTaskManagerConfig};

    fn task_wasm_test_env(
        runtime: &tokio::runtime::Runtime,
        engine: &Engine,
        name: &str,
    ) -> WasiEnv {
        let mut wasix_runtime =
            PluggableRuntime::new(Arc::new(TokioTaskManager::new(runtime.handle().clone())));
        wasix_runtime.set_engine(engine.clone());
        WasiEnv::builder(name)
            .runtime(Arc::new(wasix_runtime))
            .build()
            .unwrap()
    }

    #[test]
    fn non_core_workers_retire_after_the_idle_timeout() {
        const TASKS: usize = 8;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let config = TokioTaskManagerConfig {
            core_threads: 1,
            max_threads: TASKS,
            idle_timeout: Duration::from_millis(20),
        };
        let manager = TokioTaskManager::new_with_config(runtime.handle().clone(), config);
        let pool = manager.pool_handle();
        let barrier = Arc::new(Barrier::new(TASKS + 1));

        for _ in 0..TASKS {
            let barrier = Arc::clone(&barrier);
            pool.execute(move || {
                barrier.wait();
            });
        }

        barrier.wait();
        pool.join();
        assert_eq!(manager.config(), config);
        assert_eq!(pool.get_current_worker_count(), TASKS);

        let deadline = Instant::now() + Duration::from_secs(2);
        while pool.get_current_worker_count() != config.core_threads && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }

        assert_eq!(pool.get_current_worker_count(), config.core_threads);
    }

    #[test]
    fn memory_construction_failure_terminalizes_before_releasing_lease() {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        let _runtime_guard = runtime.enter();
        let engine = Engine::default();
        let env = task_wasm_test_env(&runtime, &engine, "memory-failure-test");
        let process = env.process.clone();
        let thread = env.thread.clone();
        let tasks = env.tasks().clone();
        let module = Module::new(
            &engine,
            br#"(module
                (memory (export "memory") 1)
                (func (export "_start")))"#,
        )
        .unwrap();
        let mut old_store = Store::new(engine.clone());
        let non_shared = Memory::new(&mut old_store, MemoryType::new(1, Some(1), false)).unwrap();
        let run_called = Arc::new(AtomicBool::new(false));
        let run_called_inner = Arc::clone(&run_called);

        let result = tasks.task_wasm(
            TaskWasm::new(
                Box::new(move |_| run_called_inner.store(true, Ordering::Release)),
                env,
                module,
                false,
                false,
            )
            .with_memory(SpawnType::ShareMemory(non_shared, old_store.as_store_ref())),
        );

        assert!(matches!(
            result,
            Err(WasiThreadError::MemoryCreateFailed(_))
        ));
        assert!(!run_called.load(Ordering::Acquire));
        assert!(thread.try_join().is_some_and(|status| status.is_err()));
        assert_eq!(process.lock().execution_leases, 0);
    }

    #[test]
    fn instantiation_failure_terminalizes_before_releasing_lease() {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        let _runtime_guard = runtime.enter();
        let engine = Engine::default();
        let env = task_wasm_test_env(&runtime, &engine, "instantiation-failure-test");
        let process = env.process.clone();
        let thread = env.thread.clone();
        let tasks = env.tasks().clone();
        let module = Module::new(
            &engine,
            br#"(module
                (import "wasi_snapshot_preview1" "proc_exit" (func $proc_exit (param i32)))
                (import "missing" "function" (func $missing))
                (memory (export "memory") 1)
                (func (export "_start")))"#,
        )
        .unwrap();
        let run_called = Arc::new(AtomicBool::new(false));
        let run_called_inner = Arc::clone(&run_called);

        let result = tasks.task_wasm(TaskWasm::new(
            Box::new(move |_| run_called_inner.store(true, Ordering::Release)),
            env,
            module,
            false,
            false,
        ));

        assert!(result.is_err(), "missing import unexpectedly instantiated");
        assert!(!run_called.load(Ordering::Acquire));
        assert!(thread.try_join().is_some(), "thread remained nonterminal");
        assert_eq!(process.lock().execution_leases, 0);
    }

    #[test]
    fn panicking_custom_task_wasm_callback_terminalizes_before_quiescence() {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        let _runtime_guard = runtime.enter();
        let engine = Engine::default();
        let env = task_wasm_test_env(&runtime, &engine, "callback-panic-test");
        let process = env.process.clone();
        let thread = env.thread.clone();
        let tasks = env.tasks().clone();
        let module = Module::new(
            &engine,
            br#"(module
                (memory (export "memory") 1)
                (func (export "_start")))"#,
        )
        .unwrap();
        let (entered_tx, entered_rx) = mpsc::channel();

        tasks
            .task_wasm(TaskWasm::new(
                Box::new(move |_props| {
                    let _ = entered_tx.send(());
                    panic!("synthetic custom TaskWasmRun panic");
                }),
                env,
                module,
                false,
                false,
            ))
            .unwrap();
        entered_rx.recv_timeout(Duration::from_secs(2)).unwrap();

        let observer_process = process.clone();
        let observer_thread = thread.clone();
        let (observed_tx, observed_rx) = mpsc::channel();
        let observer = std::thread::spawn(move || {
            observer_process.wait_for_execution_quiescence_blocking();
            let _ = observed_tx.send(observer_thread.try_join());
        });
        let status = observed_rx
            .recv_timeout(Duration::from_secs(2))
            .unwrap()
            .expect("custom callback released quiescence before terminal status");

        assert!(status.is_err());
        assert_eq!(process.lock().execution_leases, 0);
        observer.join().unwrap();
    }

    #[test]
    fn accepted_restored_process_adopts_its_single_deferred_parent_guard() {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        let _runtime_guard = runtime.enter();
        let engine = Engine::default();
        let mut env = task_wasm_test_env(&runtime, &engine, "restored-parent-handoff-test");
        let process = env.process.clone();
        let thread = env.thread.clone();
        let tasks = env.tasks().clone();
        let prior_owner = Arc::new(());
        let deferred = process
            .acquire_supplemental_execution_guard(thread.clone(), Arc::downgrade(&prior_owner))
            .unwrap();
        deferred.arm_fail_closed();
        env.deferred_parent_execution = Some(deferred);
        assert_eq!(process.lock().execution_leases, 1);

        let module = Module::new(
            &engine,
            br#"(module
                (memory (export "memory") 1)
                (func (export "_start")))"#,
        )
        .unwrap();
        let callback_process = process.clone();
        let (observed_tx, observed_rx) = mpsc::channel();
        tasks
            .task_wasm(TaskWasm::new(
                Box::new(move |props| {
                    let env = props.ctx.data(&props.store);
                    observed_tx
                        .send((
                            env.deferred_parent_execution.is_none(),
                            callback_process.lock().execution_leases,
                        ))
                        .unwrap();
                    env.thread.set_status_finished(Ok(Errno::Success.into()));
                }),
                env,
                module,
                false,
                false,
            ))
            .unwrap();

        assert_eq!(
            observed_rx.recv_timeout(Duration::from_secs(2)).unwrap(),
            (true, 1)
        );
        process.wait_for_execution_quiescence_blocking();
        assert_eq!(process.lock().execution_leases, 0);
        assert!(thread.try_join().is_some());
    }

    #[test]
    fn task_wasm_constructor_binds_owner_before_manager_instantiation() {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        let _runtime_guard = runtime.enter();
        let engine = Engine::default();
        let env = task_wasm_test_env(&runtime, &engine, "constructor-owner-bind-test");
        let process = env.process.clone();
        let thread = env.thread.clone();
        let module = Module::new(
            &engine,
            br#"(module
                (memory (export "memory") 1)
                (func (export "_start")))"#,
        )
        .unwrap();
        let mut task = TaskWasm::new(Box::new(|_| unreachable!()), env, module, false, false);
        assert_eq!(process.lock().execution_leases, 1);

        let supplemental = task.env.acquire_parent_execution_guard().unwrap();
        assert_eq!(process.lock().execution_leases, 2);
        task.env.restore_parent_execution_guard(supplemental);
        assert_eq!(process.lock().execution_leases, 1);

        drop(task);
        process.wait_for_execution_quiescence_blocking();
        assert!(thread.try_join().is_some_and(|status| status.is_err()));
        assert_eq!(process.lock().execution_leases, 0);
    }

    #[test]
    fn pending_task_drop_with_deferred_owner_is_fail_closed_and_bounded() {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        let _runtime_guard = runtime.enter();
        let engine = Engine::default();
        let mut env = task_wasm_test_env(&runtime, &engine, "deferred-queue-drop-test");
        let process = env.process.clone();
        let thread = env.thread.clone();
        let predecessor = Arc::new(());
        env.bind_pending_task_wasm_execution(&thread, &predecessor);
        let deferred = env.acquire_parent_execution_guard().unwrap();
        deferred.arm_fail_closed();
        env.deferred_parent_execution = Some(deferred);
        drop(predecessor);
        let module = Module::new(
            &engine,
            br#"(module
                (memory (export "memory") 1)
                (func (export "_start")))"#,
        )
        .unwrap();
        let task = TaskWasm::new(Box::new(|_| unreachable!()), env, module, false, false);
        assert_eq!(process.lock().execution_leases, 2);

        drop(task);

        process.wait_for_execution_quiescence_blocking();
        assert!(thread.try_join().is_some());
        assert_eq!(process.lock().execution_leases, 0);
    }

    #[test]
    fn foreign_pending_token_cannot_accept_same_guest_thread() {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        let _runtime_guard = runtime.enter();
        let engine = Engine::default();
        let env = task_wasm_test_env(&runtime, &engine, "foreign-owner-bind-test");
        let process = env.process.clone();
        let thread = env.thread.clone();
        let module = Module::new(
            &engine,
            br#"(module
                (memory (export "memory") 1)
                (func (export "_start")))"#,
        )
        .unwrap();
        let task_a = TaskWasm::new(
            Box::new(|_| unreachable!()),
            env.clone(),
            module.clone(),
            false,
            false,
        );
        let mut task_b = TaskWasm::new(Box::new(|_| unreachable!()), env, module, false, false);
        assert_eq!(process.lock().execution_leases, 2);
        let pending_a = task_a.execution_lease.unwrap();

        let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ = pending_a.accept_callback(&mut task_b.env);
        }));
        assert!(panic.is_err());
        assert!(thread.try_join().is_some_and(|status| status.is_err()));
        assert_eq!(process.lock().execution_leases, 1);

        let observer_process = process.clone();
        let observer_thread = thread.clone();
        let (observed_tx, observed_rx) = mpsc::channel();
        let observer = std::thread::spawn(move || {
            observer_process.wait_for_execution_quiescence_blocking();
            observed_tx.send(observer_thread.try_join()).unwrap();
        });
        assert!(observed_rx.recv_timeout(Duration::from_millis(20)).is_err());
        drop(task_b);
        assert!(
            observed_rx
                .recv_timeout(Duration::from_secs(1))
                .unwrap()
                .is_some_and(|status| status.is_err())
        );
        observer.join().unwrap();
        assert_eq!(process.lock().execution_leases, 0);
    }

    #[test]
    fn module_start_observes_child_parent_after_exact_publication() {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        let _runtime_guard = runtime.enter();
        let engine = Engine::default();

        type ExpectedPublication = (WasiProcess, WasiProcess, WasiControlPlane);
        let expected_publication = Arc::new(Mutex::new(None::<ExpectedPublication>));
        let (start_observed_tx, start_observed_rx) = mpsc::channel();
        let mut wasix_runtime =
            PluggableRuntime::new(Arc::new(TokioTaskManager::new(runtime.handle().clone())));
        wasix_runtime.set_engine(engine.clone());
        let expected_for_import = Arc::clone(&expected_publication);
        wasix_runtime.with_additional_imports(move |_module, store| {
            let expected_for_start = Arc::clone(&expected_for_import);
            let start_observed_tx = start_observed_tx.clone();
            let observe_publication = Function::new_typed(store, move || {
                let expected = expected_for_start.lock().unwrap();
                let (parent, child, plane) = expected
                    .as_ref()
                    .expect("module start ran before the test installed its expectation");
                let registered = plane
                    .get_process(child.pid())
                    .is_some_and(|process| process.same_identity(child));
                let adopted = parent
                    .lock()
                    .children
                    .iter()
                    .any(|process| process.same_identity(child));
                start_observed_tx
                    .send((child.ppid().raw(), registered, adopted))
                    .unwrap();
            });
            let mut imports = Imports::new();
            imports.define("test", "observe_publication", observe_publication);
            Ok(imports)
        });
        let parent_env = WasiEnv::builder("publication-before-start-test")
            .runtime(Arc::new(wasix_runtime))
            .build()
            .unwrap();
        let parent = parent_env.process.clone();
        let plane = parent_env.control_plane.clone();
        let tasks = parent_env.tasks().clone();
        let (child_env, child_handle, mut registration) = parent_env.fork_guarded().unwrap();
        let child = child_env.process.clone();

        let module = Module::new(
            &engine,
            br#"(module
                (import "test" "observe_publication" (func $observe_publication))
                (memory (export "memory") 1)
                (func $constructor call $observe_publication)
                (start $constructor)
                (func (export "_start")))"#,
        )
        .unwrap();

        assert!(matches!(
            TaskWasm::new(
                Box::new(|_| unreachable!()),
                child_env.clone(),
                module.clone(),
                false,
                false
            )
            .validate_lifecycle(),
            Err(crate::WasiThreadError::ProcessLifecycle(
                crate::os::task::control_plane::ControlPlaneError::ProcessNotPublished { .. }
            ))
        ));

        registration.commit_child().unwrap();
        *expected_publication.lock().unwrap() = Some((parent.clone(), child, plane));
        let (run_tx, run_rx) = mpsc::channel();
        let expected_parent_pid = parent.pid().raw();
        let run = move |props: crate::runtime::task_manager::TaskWasmRunProperties| {
            props
                .ctx
                .data(&props.store)
                .thread
                .set_status_finished(Ok(Errno::Success.into()));
            run_tx.send(()).unwrap();
        };

        tasks
            .task_wasm(TaskWasm::new(
                Box::new(run),
                child_env,
                module,
                false,
                false,
            ))
            .unwrap();
        registration.complete_child_launch(&tasks);
        let (observed_parent, registered, adopted) = start_observed_rx
            .recv_timeout(Duration::from_secs(2))
            .unwrap();
        assert_eq!(observed_parent, expected_parent_pid);
        assert!(registered);
        assert!(adopted);
        run_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        drop(child_handle);
    }
}
