use std::{
    collections::HashMap,
    sync::{
        Arc, RwLock,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

#[cfg(test)]
use std::sync::atomic::AtomicBool;

use crate::os::task::process::WasiChildPublicationGuard;
use crate::os::task::thread::WasiMemoryLayout;
use crate::{WasiProcess, WasiProcessId, WasiThreadHandle};
use wasmer_types::ModuleHash;
use wasmer_wasix_types::wasix::ThreadStartType;

#[derive(Debug, Clone)]
pub struct WasiControlPlane {
    state: Arc<State>,
}

#[derive(Debug, Clone)]
pub struct WasiControlPlaneHandle {
    inner: std::sync::Weak<State>,
}

impl WasiControlPlaneHandle {
    fn new(inner: &Arc<State>) -> Self {
        Self {
            inner: Arc::downgrade(inner),
        }
    }

    pub fn upgrade(&self) -> Option<WasiControlPlane> {
        self.inner.upgrade().map(|state| WasiControlPlane { state })
    }

    pub fn must_upgrade(&self) -> WasiControlPlane {
        let state = self.inner.upgrade().expect("control plane unavailable");
        WasiControlPlane { state }
    }
}

#[derive(Debug, Clone)]
pub struct ControlPlaneConfig {
    /// Total number of tasks (processes + threads) that can be spawned.
    pub max_task_count: Option<usize>,
    /// Flag that indicates if asynchronous threading is enables (opt-in)
    pub enable_asynchronous_threading: bool,
    /// Enables an exponential backoff of the process CPU usage when there
    /// are no active run tokens (when set holds the maximum amount of
    /// time that it will pause the CPU)
    /// (default = off)
    pub enable_exponential_cpu_backoff: Option<Duration>,
}

impl ControlPlaneConfig {
    pub fn new() -> Self {
        Self {
            max_task_count: None,
            enable_asynchronous_threading: false,
            enable_exponential_cpu_backoff: None,
        }
    }
}

impl Default for ControlPlaneConfig {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug)]
struct State {
    config: ControlPlaneConfig,

    /// Total number of active tasks (threads) across all processes.
    task_count: Arc<AtomicUsize>,

    /// Deterministic failure injection for post-seal transaction tests.
    #[cfg(test)]
    fail_next_task_admission: AtomicBool,

    /// Mutable state.
    mutable: RwLock<MutableState>,
}

#[derive(Debug)]
struct MutableState {
    /// Seed used to generate process ID's
    process_seed: u32,
    /// The processes running on this machine
    processes: HashMap<WasiProcessId, WasiProcess>,
    // TODO: keep a queue of terminated process ids for id reuse.
}

impl WasiControlPlane {
    pub fn new(config: ControlPlaneConfig) -> Self {
        Self {
            state: Arc::new(State {
                config,
                task_count: Arc::new(AtomicUsize::new(0)),
                #[cfg(test)]
                fail_next_task_admission: AtomicBool::new(false),
                mutable: RwLock::new(MutableState {
                    process_seed: 0,
                    processes: Default::default(),
                }),
            }),
        }
    }

    pub fn handle(&self) -> WasiControlPlaneHandle {
        WasiControlPlaneHandle::new(&self.state)
    }

    /// Get the current count of active tasks (threads).
    pub(crate) fn active_task_count(&self) -> usize {
        self.state.task_count.load(Ordering::Acquire)
    }

    /// Returns the configuration for this control plane
    pub(crate) fn config(&self) -> &ControlPlaneConfig {
        &self.state.config
    }

    /// Register a new task.
    ///
    // The CAS is the authoritative admission decision. An advisory process
    // precheck cannot enforce a global limit when threads start concurrently.
    pub(crate) fn register_task(&self) -> Result<TaskCountGuard, ControlPlaneError> {
        #[cfg(test)]
        if self
            .state
            .fail_next_task_admission
            .swap(false, Ordering::AcqRel)
        {
            return Err(ControlPlaneError::TaskLimitReached {
                max: self.state.config.max_task_count.unwrap_or(usize::MAX),
            });
        }

        let mut current = self.state.task_count.load(Ordering::Acquire);
        loop {
            if let Some(max) = self.state.config.max_task_count
                && current >= max
            {
                return Err(ControlPlaneError::TaskLimitReached { max });
            }
            let Some(next) = current.checked_add(1) else {
                return Err(ControlPlaneError::TaskLimitReached { max: usize::MAX });
            };
            match self.state.task_count.compare_exchange_weak(
                current,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Ok(TaskCountGuard(self.state.task_count.clone())),
                Err(observed) => current = observed,
            }
        }
    }

    /// Creates and publishes a process together with its main thread.
    ///
    /// A process is never globally visible without a successfully admitted
    /// main thread. Finished processes remain registered as zombies until a
    /// successful join reaps them.
    pub fn new_process_with_main_thread(
        &self,
        module_hash: ModuleHash,
        layout: WasiMemoryLayout,
    ) -> Result<(WasiProcess, WasiThreadHandle), ControlPlaneError> {
        let (process, handle, mut registration) =
            self.new_process_with_main_thread_guarded(module_hash, layout)?;
        registration.commit();
        Ok((process, handle))
    }

    /// Reserves a unique PID and constructs a process off-map. Until the
    /// returned guard is committed, registry lookups, signals, joins, and
    /// process enumeration cannot observe or retain the tentative process.
    pub(crate) fn new_process_guarded(
        &self,
        module_hash: ModuleHash,
    ) -> Result<(WasiProcess, WasiProcessRegistrationGuard), ControlPlaneError> {
        self.new_process_guarded_with_lifecycle(module_hash, None)
    }

    fn new_process_guarded_with_lifecycle(
        &self,
        module_hash: ModuleHash,
        child_parent: Option<&WasiProcess>,
    ) -> Result<(WasiProcess, WasiProcessRegistrationGuard), ControlPlaneError> {
        if let Some(max) = self.state.config.max_task_count
            && self.active_task_count() >= max
        {
            // NOTE: task count is not incremented here, only when new threads are spawned.
            // A process will always have a main thread.
            return Err(ControlPlaneError::TaskLimitReached { max });
        }

        let pid = self.state.mutable.write().unwrap().next_process_id()?;
        let process = match child_parent {
            Some(parent) => WasiProcess::new_pending_child(
                pid,
                module_hash,
                self.handle(),
                parent,
                parent.tree_epoch(),
            ),
            None => WasiProcess::new(pid, module_hash, self.handle()),
        };
        let guard = WasiProcessRegistrationGuard {
            control_plane: self.clone(),
            process: process.clone(),
            parent: None,
            parent_publication: None,
            committed: false,
            launch_complete: false,
        };
        Ok((process, guard))
    }

    /// Atomically publishes a PID reserved by `new_process_guarded`. Reserved
    /// IDs are monotonic and never reused, so occupancy indicates an internal
    /// invariant violation rather than a recoverable runtime race.
    fn publish_reserved_process(&self, process: &WasiProcess) {
        let mut mutable = self.state.mutable.write().unwrap();
        match mutable.processes.entry(process.pid()) {
            std::collections::hash_map::Entry::Vacant(entry) => {
                entry.insert(process.clone());
            }
            std::collections::hash_map::Entry::Occupied(_) => {
                panic!("reserved process ID was published more than once");
            }
        }
    }

    /// Creates an off-map process and a registered main thread as one
    /// failure-safe unit. Task admission failure drops the tentative object;
    /// successful callers publish it by committing the returned guard.
    pub(crate) fn new_process_with_main_thread_guarded(
        &self,
        module_hash: ModuleHash,
        layout: WasiMemoryLayout,
    ) -> Result<(WasiProcess, WasiThreadHandle, WasiProcessRegistrationGuard), ControlPlaneError>
    {
        let (process, guard) = self.new_process_guarded(module_hash)?;
        let handle = process.new_thread(layout, ThreadStartType::MainThread)?;
        Ok((process, handle, guard))
    }

    /// Reserves parent publication first, then creates the tentative child in
    /// the parent's tree epoch with a pending guest-start gate. This is the
    /// only supported constructor for a process that will be adopted.
    pub(crate) fn new_child_process_with_main_thread_guarded(
        &self,
        parent: &WasiProcess,
        module_hash: ModuleHash,
        layout: WasiMemoryLayout,
    ) -> Result<(WasiProcess, WasiThreadHandle, WasiProcessRegistrationGuard), ControlPlaneError>
    {
        let publication = parent.begin_child_publication()?;
        let (process, guard) =
            self.new_process_guarded_with_lifecycle(module_hash, Some(parent))?;
        let handle = process.new_thread(layout, ThreadStartType::MainThread)?;
        let guard = guard.with_parent(parent, publication);
        Ok((process, handle, guard))
    }

    /// Generates a new process ID
    pub fn generate_id(&self) -> Result<WasiProcessId, ControlPlaneError> {
        let mut mutable = self.state.mutable.write().unwrap();
        mutable.next_process_id()
    }

    /// Gets a reference to a running process
    pub fn get_process(&self, pid: WasiProcessId) -> Option<WasiProcess> {
        self.state
            .mutable
            .read()
            .unwrap()
            .processes
            .get(&pid)
            .cloned()
    }

    /// Removes a finished process from the global registry after it has been
    /// joined. The identity check prevents a stale handle from removing a
    /// future process if PID reuse is introduced.
    pub(crate) fn reap_process(&self, process: &WasiProcess) -> bool {
        if process.try_join().is_none() {
            return false;
        }

        let mut mutable = self.state.mutable.write().unwrap();
        let is_registered_process = mutable
            .processes
            .get(&process.pid())
            .is_some_and(|registered| Arc::ptr_eq(&registered.inner, &process.inner));
        if !is_registered_process {
            return false;
        }
        mutable.processes.remove(&process.pid());
        true
    }

    /// Retires a completed reusable execution epoch. An already-absent entry
    /// is accepted (another legitimate join may have reaped it); a different
    /// identity under the same PID is never removed.
    pub(crate) fn retire_process_epoch(
        &self,
        process: &WasiProcess,
    ) -> Result<(), ControlPlaneError> {
        if process.try_join().is_none() {
            return Err(ControlPlaneError::ProcessStillRunning {
                pid: process.pid().raw(),
            });
        }

        let mut mutable = self.state.mutable.write().unwrap();
        match mutable.processes.get(&process.pid()) {
            None => Ok(()),
            Some(registered) if registered.same_identity(process) => {
                mutable.processes.remove(&process.pid());
                Ok(())
            }
            Some(_) => Err(ControlPlaneError::ProcessIdentityChanged {
                pid: process.pid().raw(),
            }),
        }
    }

    /// Returns the number of process identities currently published in this
    /// control plane. This is used by opt-in lifecycle diagnostics as well as
    /// invariant tests; callers must not use it for admission decisions.
    #[cfg(test)]
    pub(crate) fn registered_process_count(&self) -> usize {
        self.state.mutable.read().unwrap().processes.len()
    }

    fn process_epoch_snapshot(&self, root: &WasiProcess) -> Vec<WasiProcess> {
        let mut processes = vec![root.clone()];
        processes.extend(
            self.state
                .mutable
                .read()
                .unwrap()
                .processes
                .values()
                .filter(|process| process.same_tree(root) && !process.same_identity(root))
                .cloned(),
        );
        processes
    }

    /// Wait for every published process in `root`'s epoch to publish terminal
    /// status and release both execution and child-publication ownership.
    ///
    /// The final exclusive epoch pass linearizes against a child published
    /// after the preceding registry snapshot. A process removed from the
    /// registry is already join-claimed and quiescent, so it cannot hide live
    /// guest work. Once this returns, terminal product evidence can take a
    /// coherent process-tree snapshot without polling or timing assumptions.
    pub(crate) async fn wait_for_process_tree_quiescence(&self, root: &WasiProcess) {
        loop {
            for process in self.process_epoch_snapshot(root) {
                let _ = process.join().await;
            }

            let epoch = root.tree_epoch();
            let _exclusive_epoch = epoch.write().unwrap();
            let stable = self.process_epoch_snapshot(root);
            let all_quiescent = stable.iter().all(|process| {
                if !process.finished.status().is_finished() {
                    return false;
                }
                let inner = process.inner.0.lock().unwrap();
                inner.execution_leases == 0 && inner.pending_child_publications == 0
            });
            if all_quiescent {
                return;
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn fail_next_task_admission(&self) {
        self.state
            .fail_next_task_admission
            .store(true, Ordering::Release);
    }
}

/// Rollback token for a process registration that has not yet crossed its
/// public success boundary.
#[derive(Debug)]
pub(crate) struct WasiProcessRegistrationGuard {
    control_plane: WasiControlPlane,
    process: WasiProcess,
    parent: Option<WasiProcess>,
    parent_publication: Option<WasiChildPublicationGuard>,
    committed: bool,
    launch_complete: bool,
}

impl WasiProcessRegistrationGuard {
    /// Records the potential parent so rollback also removes an adoption link
    /// if a later construction step fails.
    pub(crate) fn with_parent(
        mut self,
        parent: &WasiProcess,
        publication: WasiChildPublicationGuard,
    ) -> Self {
        assert!(
            self.process.same_tree(parent),
            "child process must inherit its parent's tree epoch"
        );
        self.parent = Some(parent.clone());
        self.parent_publication = Some(publication.bind_child(&self.process));
        self
    }

    pub(crate) fn commit(&mut self) {
        assert!(
            self.parent.is_none() && self.parent_publication.is_none(),
            "child process registration requires commit_child"
        );
        assert!(!self.committed, "process registration committed twice");
        self.control_plane.publish_reserved_process(&self.process);
        self.committed = true;
        self.launch_complete = true;
    }

    /// Atomically adopts and publishes a child while its exact parent-side
    /// publication reservation prevents epoch retirement. No published child
    /// can be observed without its parent link, and no permit can authorize a
    /// different parent/child pair.
    pub(crate) fn commit_child(&mut self) -> Result<(), ControlPlaneError> {
        assert!(!self.committed, "process registration committed twice");
        let parent = self
            .parent
            .clone()
            .ok_or(ControlPlaneError::InvalidChildPublication {
                parent_pid: 0,
                child_pid: self.process.pid().raw(),
            })?;
        let publication =
            self.parent_publication
                .take()
                .ok_or(ControlPlaneError::InvalidChildPublication {
                    parent_pid: parent.pid().raw(),
                    child_pid: self.process.pid().raw(),
                })?;
        let control_plane = self.control_plane.clone();
        let process = self.process.clone();
        parent.adopt_child_process(process.clone(), publication, || {
            control_plane.publish_reserved_process(&process);
        })?;
        self.committed = true;
        process.commit_guest_start();
        Ok(())
    }

    /// Completes the child launch transaction after a task/command has been
    /// accepted. Exit notification is deliberately delayed until this point,
    /// so a launch rollback cannot emit a spurious SIGCHLD.
    pub(crate) fn complete_child_launch(
        &mut self,
        tasks: &Arc<dyn crate::runtime::VirtualTaskManager>,
    ) {
        assert!(self.committed, "child launch completed before publication");
        assert!(!self.launch_complete, "child launch completed twice");
        let parent = self
            .parent
            .clone()
            .expect("child registration has no parent");
        parent.notify_on_child_exit(self.process.clone(), tasks);
        self.launch_complete = true;
    }

    /// Rolls back an already-published embryonic child whose launch failed.
    /// The start gate was committed before instantiation, so termination and a
    /// real lease-quiescence wait are required before exact topology/registry
    /// removal. No polling or terminate-as-cancel shortcut is used.
    pub(crate) fn rollback_child(&mut self, exit_code: wasmer_wasix_types::wasi::ExitCode) {
        assert!(self.committed, "cannot roll back an unpublished child");
        assert!(
            !self.launch_complete,
            "cannot roll back a completed child launch"
        );
        self.process.terminate(exit_code);
        self.process.wait_for_execution_quiescence_blocking();
        if let Some(parent) = self.parent.as_ref() {
            // A concurrent POSIX waiter may already have consumed the failed
            // child's status and removed this exact link.
            parent.remove_child_if_same(&self.process);
        }
        // Likewise, reap is idempotent with a concurrent exact-identity wait.
        // PIDs are monotonic, so an absent entry cannot name a replacement.
        self.control_plane.reap_process(&self.process);
        self.committed = false;
        self.launch_complete = true;
    }
}

impl Drop for WasiProcessRegistrationGuard {
    fn drop(&mut self) {
        if self.committed && !self.launch_complete {
            self.rollback_child(wasmer_wasix_types::wasi::Errno::Canceled.into());
            return;
        }
        if self.committed || self.launch_complete {
            return;
        }
        self.process.abort_guest_start();
        if let Some(parent) = self.parent.as_ref() {
            parent.remove_child_if_same(&self.process);
        }
    }
}

impl MutableState {
    fn next_process_id(&mut self) -> Result<WasiProcessId, ControlPlaneError> {
        // TODO: reuse terminated ids, handle wrap-around, ...
        let id = self.process_seed.checked_add(1).ok_or({
            ControlPlaneError::TaskLimitReached {
                max: u32::MAX as usize,
            }
        })?;
        self.process_seed = id;
        Ok(WasiProcessId::from(id))
    }
}

impl Default for WasiControlPlane {
    fn default() -> Self {
        let config = ControlPlaneConfig::default();
        Self::new(config)
    }
}

/// Guard that ensures the [`WasiControlPlane`] task counter is decremented when dropped.
#[derive(Debug)]
pub struct TaskCountGuard(Arc<AtomicUsize>);

impl Drop for TaskCountGuard {
    fn drop(&mut self) {
        self.0
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |current| {
                current.checked_sub(1)
            })
            .expect("control-plane task counter underflow");
    }
}

#[derive(thiserror::Error, PartialEq, Eq, Clone, Debug)]
pub enum ControlPlaneError {
    /// The maximum number of execution tasks has been reached.
    #[error("The maximum number of execution tasks has been reached ({max})")]
    TaskLimitReached {
        /// The maximum number of tasks.
        max: usize,
    },
    /// A live thread already owns the requested numeric thread ID.
    #[error("Thread ID {tid} is already registered")]
    DuplicateThreadId { tid: u32 },
    /// A reusable environment may only be reset after its current process exits.
    #[error("Process {pid} is still running")]
    ProcessStillRunning { pid: u32 },
    /// Terminal processes cannot accept a new thread or execution task.
    #[error("Process {pid} has already finished")]
    ProcessFinished { pid: u32 },
    /// Tentative children cannot instantiate guest code until their exact
    /// parent adoption and registry publication transaction has committed.
    #[error("Process {pid} has not been published for guest execution")]
    ProcessNotPublished { pid: u32 },
    /// In-place process switching must begin inside an accepted TaskWasm so
    /// its exact physical execution owner can authorize a later handoff.
    #[error("Process {pid} thread {tid} has no accepted TaskWasm execution owner")]
    ExecutionOwnerUnavailable { pid: u32, tid: u32 },
    /// The process registry no longer contains the expected process identity.
    #[error("Process {pid} registration changed identity")]
    ProcessIdentityChanged { pid: u32 },
    /// The process epoch has begun terminal retirement.
    #[error("Process {pid} is retiring")]
    ProcessRetiring { pid: u32 },
    /// Background thread handles/tasks still retain the process epoch.
    #[error("Process {pid} still has {count} live non-main thread(s)")]
    ProcessHasLiveThreads { pid: u32, count: usize },
    /// Child processes or in-flight child publications still retain the epoch.
    #[error("Process {pid} still has {count} live child process(es)")]
    ProcessHasLiveChildren { pid: u32, count: usize },
    /// A child publication token was used for a different process pair.
    #[error("Invalid child publication for parent {parent_pid} and child {child_pid}")]
    InvalidChildPublication { parent_pid: u32, child_pid: u32 },
    /// Fork must not snapshot address-space metadata while a fresh exec image
    /// is taking ownership of inherited shared mappings.
    #[error("shared-memory exec transition prevents a consistent fork snapshot")]
    SharedMemoryForkUnavailable,
}

#[cfg(test)]
mod tests {
    use wasmer_wasix_types::{wasi::Errno, wasix::ThreadStartType};

    use crate::os::task::thread::WasiMemoryLayout;

    use super::*;

    /// Simple test to ensure task limits are respected.
    #[test]
    fn test_control_plane_task_limits() {
        let p = WasiControlPlane::new(ControlPlaneConfig {
            max_task_count: Some(2),
            enable_asynchronous_threading: false,
            enable_exponential_cpu_backoff: None,
        });

        let (p1, _t1) = p
            .new_process_with_main_thread(ModuleHash::random(), WasiMemoryLayout::default())
            .unwrap();
        let _t2 = p1
            .new_thread(
                WasiMemoryLayout::default(),
                ThreadStartType::ThreadSpawn { start_ptr: 0 },
            )
            .unwrap();

        assert_eq!(
            p1.new_thread(
                WasiMemoryLayout::default(),
                ThreadStartType::ThreadSpawn { start_ptr: 0 },
            )
            .unwrap_err(),
            ControlPlaneError::TaskLimitReached { max: 2 }
        );

        assert_eq!(
            p.new_process_with_main_thread(ModuleHash::random(), WasiMemoryLayout::default())
                .unwrap_err(),
            ControlPlaneError::TaskLimitReached { max: 2 }
        );
    }

    /// Simple test to ensure task limits are respected and that thread drop guards work.
    #[test]
    fn test_control_plane_task_limits_with_dropped_threads() {
        let p = WasiControlPlane::new(ControlPlaneConfig {
            max_task_count: Some(2),
            enable_asynchronous_threading: false,
            enable_exponential_cpu_backoff: None,
        });

        let (p1, _initial_main) = p
            .new_process_with_main_thread(ModuleHash::random(), WasiMemoryLayout::default())
            .unwrap();

        for _ in 0..10 {
            let _thread = p1
                .new_thread(
                    WasiMemoryLayout::default(),
                    ThreadStartType::ThreadSpawn { start_ptr: 0 },
                )
                .unwrap();
        }

        let _t2 = p1
            .new_thread(
                WasiMemoryLayout::default(),
                ThreadStartType::ThreadSpawn { start_ptr: 0 },
            )
            .unwrap();

        assert_eq!(
            p.new_process_with_main_thread(ModuleHash::random(), WasiMemoryLayout::default())
                .unwrap_err(),
            ControlPlaneError::TaskLimitReached { max: 2 }
        );
    }

    #[test]
    fn finished_process_remains_until_join_reaps_it() {
        let plane = WasiControlPlane::default();
        let (process, _main) = plane
            .new_process_with_main_thread(ModuleHash::random(), WasiMemoryLayout::default())
            .unwrap();

        assert!(!plane.reap_process(&process));
        assert!(plane.get_process(process.pid()).is_some());
        process.terminate(0u16.into());
        assert!(process.try_join().is_some());
        assert!(plane.get_process(process.pid()).is_some());

        assert!(plane.reap_process(&process));
        assert!(plane.get_process(process.pid()).is_none());
        assert_eq!(plane.registered_process_count(), 0);
        assert!(!plane.reap_process(&process));
    }

    #[test]
    fn stale_process_identity_cannot_reap_registered_process() {
        let plane = WasiControlPlane::default();
        let (registered, _registered_main) = plane
            .new_process_with_main_thread(ModuleHash::random(), WasiMemoryLayout::default())
            .unwrap();
        let mut stale = WasiProcess::new(registered.pid(), ModuleHash::random(), plane.handle());
        stale.set_pid(registered.pid());
        let _main = stale
            .new_thread(WasiMemoryLayout::default(), ThreadStartType::MainThread)
            .unwrap();
        stale.terminate(0u16.into());

        assert!(!plane.reap_process(&stale));
        let current = plane.get_process(registered.pid()).unwrap();
        assert!(Arc::ptr_eq(&current.inner, &registered.inner));
    }

    #[test]
    fn try_join_any_child_removes_parent_link_and_reaps_registry_entry() {
        let plane = WasiControlPlane::default();
        let (mut parent, _parent_main) = plane
            .new_process_with_main_thread(ModuleHash::random(), WasiMemoryLayout::default())
            .unwrap();
        let (child, _main) = plane
            .new_process_with_main_thread(ModuleHash::random(), WasiMemoryLayout::default())
            .unwrap();
        let child_pid = child.pid();
        parent.lock().children.push(child.clone());

        child.terminate(0u16.into());
        let joined = parent.try_join_any_child().unwrap().unwrap();

        assert_eq!(joined.0, child_pid);
        assert_eq!(joined.1, 0u16.into());
        assert!(parent.lock().children.is_empty());
        assert!(plane.get_process(child_pid).is_none());
        assert!(plane.get_process(parent.pid()).is_some());
    }

    #[test]
    fn task_admission_honors_zero_and_one_as_exact_limits() {
        let zero = WasiControlPlane::new(ControlPlaneConfig {
            max_task_count: Some(0),
            ..Default::default()
        });
        assert_eq!(
            zero.register_task().unwrap_err(),
            ControlPlaneError::TaskLimitReached { max: 0 }
        );
        assert_eq!(zero.active_task_count(), 0);

        let one = WasiControlPlane::new(ControlPlaneConfig {
            max_task_count: Some(1),
            ..Default::default()
        });
        let (process, main) = one
            .new_process_with_main_thread(ModuleHash::random(), WasiMemoryLayout::default())
            .unwrap();
        assert_eq!(one.active_task_count(), 1);
        assert_eq!(
            process
                .new_thread(
                    WasiMemoryLayout::default(),
                    ThreadStartType::ThreadSpawn { start_ptr: 0 },
                )
                .unwrap_err(),
            ControlPlaneError::TaskLimitReached { max: 1 }
        );
        assert_eq!(one.active_task_count(), 1);
        drop(main);
        assert_eq!(one.active_task_count(), 0);
    }

    #[test]
    fn concurrent_task_reservations_never_oversubscribe_limit() {
        use std::sync::{Barrier, mpsc};
        use std::thread;

        const LIMIT: usize = 4;
        const CONTENDERS: usize = 24;
        let plane = WasiControlPlane::new(ControlPlaneConfig {
            max_task_count: Some(LIMIT),
            ..Default::default()
        });
        let start = Arc::new(Barrier::new(CONTENDERS + 1));
        let release = Arc::new(Barrier::new(LIMIT + 1));
        let (tx, rx) = mpsc::channel();
        let mut workers = Vec::new();

        for _ in 0..CONTENDERS {
            let plane = plane.clone();
            let start = start.clone();
            let release = release.clone();
            let tx = tx.clone();
            workers.push(thread::spawn(move || {
                start.wait();
                match plane.register_task() {
                    Ok(guard) => {
                        tx.send(true).unwrap();
                        release.wait();
                        drop(guard);
                    }
                    Err(ControlPlaneError::TaskLimitReached { max: LIMIT }) => {
                        tx.send(false).unwrap();
                    }
                    Err(other) => panic!("unexpected admission error: {other}"),
                }
            }));
        }
        drop(tx);
        start.wait();
        let admitted = (0..CONTENDERS)
            .map(|_| rx.recv().unwrap())
            .filter(|admitted| *admitted)
            .count();
        assert_eq!(admitted, LIMIT);
        assert_eq!(plane.active_task_count(), LIMIT);
        release.wait();
        for worker in workers {
            worker.join().unwrap();
        }
        assert_eq!(plane.active_task_count(), 0);
    }

    #[test]
    fn duplicate_live_tid_is_rejected_without_count_or_slot_corruption() {
        let plane = WasiControlPlane::default();
        let (process, main) = plane
            .new_process_with_main_thread(ModuleHash::random(), WasiMemoryLayout::default())
            .unwrap();
        let main_alias = main.clone();
        let observational_thread_clone = main.as_thread();
        let tid = main.id();

        assert_eq!(
            process
                .new_thread_with_id(
                    WasiMemoryLayout::default(),
                    ThreadStartType::ThreadSpawn { start_ptr: 0 },
                    tid,
                )
                .unwrap_err(),
            ControlPlaneError::DuplicateThreadId { tid: tid.raw() }
        );
        assert_eq!(process.active_threads(), 1);
        assert_eq!(plane.active_task_count(), 1);
        assert!(process.get_thread(&tid).unwrap().same_identity(&main));

        drop(main);
        assert_eq!(process.active_threads(), 1);
        assert_eq!(plane.active_task_count(), 1);
        assert_eq!(
            process
                .new_thread_with_id(
                    WasiMemoryLayout::default(),
                    ThreadStartType::ThreadSpawn { start_ptr: 0 },
                    tid,
                )
                .unwrap_err(),
            ControlPlaneError::DuplicateThreadId { tid: tid.raw() }
        );
        drop(main_alias);
        assert_eq!(process.active_threads(), 0);
        assert_eq!(plane.active_task_count(), 0);
        assert_eq!(observational_thread_clone.tid(), tid);

        assert_eq!(
            process
                .new_thread_with_id(
                    WasiMemoryLayout::default(),
                    ThreadStartType::ThreadSpawn { start_ptr: 0 },
                    tid,
                )
                .unwrap_err(),
            ControlPlaneError::ProcessFinished {
                pid: process.pid().raw(),
            }
        );
        assert_eq!(process.active_threads(), 0);
        assert_eq!(plane.active_task_count(), 0);
        drop(observational_thread_clone);
    }

    #[test]
    fn unpublished_process_guard_rolls_back_registry_and_parent_link() {
        let plane = WasiControlPlane::default();
        let (parent, _parent_main) = plane
            .new_process_with_main_thread(ModuleHash::random(), WasiMemoryLayout::default())
            .unwrap();
        let baseline = plane.registered_process_count();
        let (child, child_main, guard) = plane
            .new_child_process_with_main_thread_guarded(
                &parent,
                ModuleHash::random(),
                WasiMemoryLayout::default(),
            )
            .unwrap();
        parent.lock().children.push(child.clone());
        assert_eq!(plane.registered_process_count(), baseline);
        assert!(plane.get_process(child.pid()).is_none());
        assert_eq!(parent.lock().children.len(), 1);

        drop(guard);

        assert_eq!(plane.registered_process_count(), baseline);
        assert!(parent.lock().children.is_empty());
        assert!(plane.get_process(child.pid()).is_none());
        drop(child_main);
    }

    #[test]
    fn main_thread_admission_failure_cannot_leave_published_process() {
        let plane = WasiControlPlane::new(ControlPlaneConfig {
            max_task_count: Some(1),
            ..Default::default()
        });
        let (process, registration) = plane.new_process_guarded(ModuleHash::random()).unwrap();
        assert_eq!(plane.registered_process_count(), 0);
        assert!(plane.get_process(process.pid()).is_none());

        // Deterministically fill the only task slot after process publication,
        // reproducing the race that an advisory precheck cannot prevent.
        let competing_reservation = plane.register_task().unwrap();
        assert_eq!(
            process
                .new_thread(WasiMemoryLayout::default(), ThreadStartType::MainThread)
                .unwrap_err(),
            ControlPlaneError::TaskLimitReached { max: 1 }
        );
        drop(registration);

        assert_eq!(plane.registered_process_count(), 0);
        assert!(plane.get_process(process.pid()).is_none());
        assert_eq!(plane.active_task_count(), 1);
        drop(competing_reservation);
        assert_eq!(plane.active_task_count(), 0);
    }

    #[test]
    fn tentative_process_is_invisible_and_abort_releases_last_object() {
        use std::sync::Barrier;
        use std::thread;

        let plane = WasiControlPlane::default();
        let (process, registration) = plane.new_process_guarded(ModuleHash::random()).unwrap();
        let pid = process.pid();
        let weak_process = Arc::downgrade(&process.inner);
        let phases = Arc::new(Barrier::new(2));
        let observer_plane = plane.clone();
        let observer_phases = phases.clone();
        let observer = thread::spawn(move || {
            observer_phases.wait();
            let visible_before_abort = observer_plane.get_process(pid).is_some();
            observer_phases.wait();
            observer_phases.wait();
            let visible_after_abort = observer_plane.get_process(pid).is_some();
            (visible_before_abort, visible_after_abort)
        });

        phases.wait();
        phases.wait();
        assert!(plane.get_process(pid).is_none());
        assert_eq!(plane.registered_process_count(), 0);
        drop(registration);
        drop(process);
        assert!(weak_process.upgrade().is_none());
        phases.wait();

        assert_eq!(observer.join().unwrap(), (false, false));
        assert_eq!(plane.registered_process_count(), 0);
    }

    #[test]
    fn process_wait_status_has_exactly_one_concurrent_consumer() {
        use std::sync::Barrier;
        use std::thread;

        let plane = WasiControlPlane::default();
        let (process, _main) = plane
            .new_process_with_main_thread(ModuleHash::random(), WasiMemoryLayout::default())
            .unwrap();
        process.terminate(0u16.into());
        let start = Arc::new(Barrier::new(3));
        let mut waiters = Vec::new();
        for _ in 0..2 {
            let process = process.clone();
            let start = start.clone();
            waiters.push(thread::spawn(move || {
                start.wait();
                process.try_claim_join().is_some()
            }));
        }
        start.wait();
        let winners = waiters
            .into_iter()
            .map(|waiter| waiter.join().unwrap())
            .filter(|won| *won)
            .count();
        assert_eq!(winners, 1);
        assert!(
            process.try_join().is_some(),
            "observation remains non-consuming"
        );
        assert!(process.try_claim_join().is_none());
    }

    #[test]
    fn concurrent_parent_waiters_return_one_child_status() {
        use std::sync::Barrier;
        use std::thread;

        let plane = WasiControlPlane::default();
        let (parent, _parent_main) = plane
            .new_process_with_main_thread(ModuleHash::random(), WasiMemoryLayout::default())
            .unwrap();
        let (child, _child_main) = plane
            .new_process_with_main_thread(ModuleHash::random(), WasiMemoryLayout::default())
            .unwrap();
        let child_pid = child.pid();
        parent.lock().children.push(child.clone());
        child.terminate(0u16.into());

        let start = Arc::new(Barrier::new(3));
        let mut waiters = Vec::new();
        for _ in 0..2 {
            let mut parent = parent.clone();
            let start = start.clone();
            waiters.push(thread::spawn(move || {
                start.wait();
                parent.try_join_any_child()
            }));
        }
        start.wait();
        let results: Vec<_> = waiters
            .into_iter()
            .map(|waiter| waiter.join().unwrap())
            .collect();
        let joined: Vec<_> = results
            .iter()
            .filter_map(|result| result.as_ref().ok().and_then(|status| *status))
            .collect();

        assert_eq!(joined, vec![(child_pid, 0u16.into())]);
        assert!(parent.lock().children.is_empty());
        assert!(plane.get_process(child_pid).is_none());
    }

    #[test]
    fn public_process_construction_never_publishes_without_a_main_thread() {
        let plane = WasiControlPlane::new(ControlPlaneConfig {
            max_task_count: Some(0),
            ..Default::default()
        });

        assert_eq!(
            plane
                .new_process_with_main_thread(ModuleHash::random(), WasiMemoryLayout::default(),)
                .unwrap_err(),
            ControlPlaneError::TaskLimitReached { max: 0 }
        );
        assert_eq!(plane.registered_process_count(), 0);
        assert_eq!(plane.active_task_count(), 0);
    }

    #[test]
    fn retirement_seals_a_finished_process_against_new_threads() {
        use std::sync::Barrier;
        use std::thread;

        let plane = WasiControlPlane::default();
        let (process, main) = plane
            .new_process_with_main_thread(ModuleHash::random(), WasiMemoryLayout::default())
            .unwrap();
        process.terminate(0u16.into());

        let start = Arc::new(Barrier::new(3));
        let thread_process = process.clone();
        let thread_start = start.clone();
        let thread_racer = thread::spawn(move || {
            thread_start.wait();
            thread_process.new_thread(
                WasiMemoryLayout::default(),
                ThreadStartType::ThreadSpawn { start_ptr: 0 },
            )
        });
        let retirement_process = process.clone();
        let retirement_start = start.clone();
        let retirement_racer = thread::spawn(move || {
            retirement_start.wait();
            retirement_process.begin_epoch_retirement()
        });
        start.wait();

        let thread_result = thread_racer.join().unwrap();
        let retirement_result = retirement_racer.join().unwrap();
        match (thread_result, retirement_result) {
            (
                Err(
                    ControlPlaneError::ProcessFinished { .. }
                    | ControlPlaneError::ProcessRetiring { .. },
                ),
                Ok(children),
            ) => {
                assert!(children.is_empty());
                assert!(process.lock().retiring);
            }
            (thread_result, retirement_result) => panic!(
                "finished-process retirement admitted a new thread: thread={thread_result:?}, retirement={retirement_result:?}"
            ),
        }

        assert_eq!(process.active_threads(), 1);
        assert_eq!(plane.active_task_count(), 1);
        process.retire_epoch_task_registrations();
        plane.retire_process_epoch(&process).unwrap();
        drop(main);
        assert_eq!(plane.active_task_count(), 0);
        assert_eq!(plane.registered_process_count(), 0);
    }

    #[test]
    fn retirement_and_child_publication_linearize_without_leaking_permit() {
        use std::sync::Barrier;
        use std::thread;

        let plane = WasiControlPlane::default();
        let (process, main) = plane
            .new_process_with_main_thread(ModuleHash::random(), WasiMemoryLayout::default())
            .unwrap();
        process.terminate(0u16.into());

        let start = Arc::new(Barrier::new(3));
        let publication_process = process.clone();
        let publication_start = start.clone();
        let publication_racer = thread::spawn(move || {
            publication_start.wait();
            publication_process.begin_child_publication()
        });
        let retirement_process = process.clone();
        let retirement_start = start.clone();
        let retirement_racer = thread::spawn(move || {
            retirement_start.wait();
            retirement_process.begin_epoch_retirement()
        });
        start.wait();

        let publication_result = publication_racer.join().unwrap();
        let retirement_result = retirement_racer.join().unwrap();
        match (publication_result, retirement_result) {
            (
                Err(
                    ControlPlaneError::ProcessFinished { .. }
                    | ControlPlaneError::ProcessRetiring { .. },
                ),
                Ok(children),
            ) => {
                assert!(children.is_empty());
                assert!(process.lock().retiring);
                assert_eq!(process.lock().pending_child_publications, 0);
            }
            (publication_result, retirement_result) => panic!(
                "race did not produce exactly one winner: publication={publication_result:?}, retirement={retirement_result:?}"
            ),
        }

        process.retire_epoch_task_registrations();
        plane.retire_process_epoch(&process).unwrap();
        drop(main);
        assert_eq!(plane.active_task_count(), 0);
        assert_eq!(plane.registered_process_count(), 0);
    }

    #[test]
    fn child_adoption_rejects_a_permit_for_a_different_parent_without_panic() {
        let plane = WasiControlPlane::default();
        let (parent, _parent_main) = plane
            .new_process_with_main_thread(ModuleHash::random(), WasiMemoryLayout::default())
            .unwrap();
        let (other_parent, _other_main) = plane
            .new_process_with_main_thread(ModuleHash::random(), WasiMemoryLayout::default())
            .unwrap();
        let (child, child_handle, registration) = plane
            .new_process_with_main_thread_guarded(ModuleHash::random(), WasiMemoryLayout::default())
            .unwrap();
        let publication = parent.begin_child_publication().unwrap().bind_child(&child);

        let error = other_parent
            .adopt_child_process(child.clone(), publication, || {
                panic!("invalid adoption must not publish the child")
            })
            .unwrap_err();
        assert_eq!(
            error,
            ControlPlaneError::InvalidChildPublication {
                parent_pid: other_parent.pid().raw(),
                child_pid: child.pid().raw(),
            }
        );
        assert_eq!(parent.lock().pending_child_publications, 0);
        assert!(other_parent.lock().children.is_empty());
        assert!(plane.get_process(child.pid()).is_none());
        drop(registration);
        drop(child_handle);
    }

    #[test]
    fn child_execution_admission_requires_exact_publication() {
        let plane = WasiControlPlane::default();
        let (parent, _parent_main) = plane
            .new_process_with_main_thread(ModuleHash::random(), WasiMemoryLayout::default())
            .unwrap();
        let (child, child_main, mut registration) = plane
            .new_child_process_with_main_thread_guarded(
                &parent,
                ModuleHash::random(),
                WasiMemoryLayout::default(),
            )
            .unwrap();

        assert_eq!(
            child.acquire_execution_lease().unwrap_err(),
            ControlPlaneError::ProcessNotPublished {
                pid: child.pid().raw(),
            }
        );
        assert!(plane.get_process(child.pid()).is_none());
        assert!(parent.lock().children.is_empty());

        registration.commit_child().unwrap();
        let lease = child.acquire_execution_lease().unwrap();
        assert_eq!(child.ppid(), parent.pid());
        assert!(child.has_exact_parent(&parent));
        assert!(
            plane
                .get_process(child.pid())
                .is_some_and(|registered| registered.same_identity(&child))
        );
        assert!(
            parent
                .lock()
                .children
                .iter()
                .any(|candidate| candidate.same_identity(&child))
        );

        child.terminate(Errno::Canceled.into());
        assert!(
            child.try_join().is_none(),
            "terminal status is not quiescence"
        );
        assert!(!plane.reap_process(&child));
        drop(lease);
        registration.rollback_child(Errno::Canceled.into());
        assert!(plane.get_process(child.pid()).is_none());
        assert!(parent.lock().children.is_empty());
        drop(child_main);
    }

    #[test]
    fn failed_launch_rollback_waits_for_real_execution_quiescence() {
        use std::{sync::mpsc, thread, time::Duration};

        let plane = WasiControlPlane::default();
        let (parent, _parent_main) = plane
            .new_process_with_main_thread(ModuleHash::random(), WasiMemoryLayout::default())
            .unwrap();
        let (child, child_main, mut registration) = plane
            .new_child_process_with_main_thread_guarded(
                &parent,
                ModuleHash::random(),
                WasiMemoryLayout::default(),
            )
            .unwrap();
        registration.commit_child().unwrap();
        let lease = child.acquire_execution_lease().unwrap();

        let (entered_tx, entered_rx) = mpsc::channel();
        let (done_tx, done_rx) = mpsc::channel();
        let rollback = thread::spawn(move || {
            entered_tx.send(()).unwrap();
            registration.rollback_child(Errno::Canceled.into());
            done_tx.send(()).unwrap();
        });

        entered_rx.recv().unwrap();
        assert!(done_rx.recv_timeout(Duration::from_millis(20)).is_err());
        assert!(plane.get_process(child.pid()).is_some());
        assert!(
            parent
                .lock()
                .children
                .iter()
                .any(|candidate| candidate.same_identity(&child))
        );

        drop(lease);
        done_rx.recv_timeout(Duration::from_secs(1)).unwrap();
        rollback.join().unwrap();
        assert!(plane.get_process(child.pid()).is_none());
        assert!(parent.lock().children.is_empty());
        drop(child_main);
    }

    #[test]
    fn process_tree_barrier_waits_for_late_descendant_execution_quiescence() {
        use std::{sync::mpsc, thread, time::Duration};

        let plane = WasiControlPlane::default();
        let (root, _root_main) = plane
            .new_process_with_main_thread(ModuleHash::random(), WasiMemoryLayout::default())
            .unwrap();
        let root_lease = root.acquire_execution_lease().unwrap();
        let (child, _child_main, mut child_registration) = plane
            .new_child_process_with_main_thread_guarded(
                &root,
                ModuleHash::random(),
                WasiMemoryLayout::default(),
            )
            .unwrap();
        child_registration.commit_child().unwrap();
        let child_lease = child.acquire_execution_lease().unwrap();

        root.terminate(Errno::Success.into());
        drop(root_lease);

        let waiting_plane = plane.clone();
        let waiting_root = root.clone();
        let (done_tx, done_rx) = mpsc::channel();
        let waiter = thread::spawn(move || {
            futures::executor::block_on(
                waiting_plane.wait_for_process_tree_quiescence(&waiting_root),
            );
            done_tx.send(()).unwrap();
        });
        assert!(done_rx.recv_timeout(Duration::from_millis(20)).is_err());

        // Publish a grandchild after the barrier's first registry snapshot.
        // The terminal child cannot hide it: the exclusive epoch recheck must
        // discover the new identity and wait for its execution lease too.
        let (grandchild, _grandchild_main, mut grandchild_registration) = plane
            .new_child_process_with_main_thread_guarded(
                &child,
                ModuleHash::random(),
                WasiMemoryLayout::default(),
            )
            .unwrap();
        grandchild_registration.commit_child().unwrap();
        let grandchild_lease = grandchild.acquire_execution_lease().unwrap();

        child.terminate(Errno::Success.into());
        drop(child_lease);
        assert!(done_rx.recv_timeout(Duration::from_millis(20)).is_err());

        grandchild.terminate(Errno::Success.into());
        drop(grandchild_lease);
        done_rx.recv_timeout(Duration::from_secs(1)).unwrap();
        waiter.join().unwrap();

        grandchild_registration.rollback_child(Errno::Success.into());
        child_registration.rollback_child(Errno::Success.into());
    }

    #[test]
    fn process_join_waits_for_pending_child_publication_ownership() {
        use std::{sync::mpsc, thread, time::Duration};

        let plane = WasiControlPlane::default();
        let (process, _main) = plane
            .new_process_with_main_thread(ModuleHash::random(), WasiMemoryLayout::default())
            .unwrap();
        let publication = process.begin_child_publication().unwrap();
        process.terminate(Errno::Success.into());
        assert!(process.try_join().is_none());

        let waiting_process = process.clone();
        let (done_tx, done_rx) = mpsc::channel();
        let waiter = thread::spawn(move || {
            futures::executor::block_on(waiting_process.join()).unwrap();
            done_tx.send(()).unwrap();
        });
        assert!(done_rx.recv_timeout(Duration::from_millis(20)).is_err());

        drop(publication);
        assert!(process.try_join().is_some());
        done_rx.recv_timeout(Duration::from_secs(1)).unwrap();
        waiter.join().unwrap();
        assert_eq!(process.lock().pending_child_publications, 0);
    }

    #[test]
    fn execution_guard_publishes_terminal_before_quiescence() {
        use std::{sync::mpsc, thread, time::Duration};

        let plane = WasiControlPlane::default();
        let (process, _main) = plane
            .new_process_with_main_thread(ModuleHash::random(), WasiMemoryLayout::default())
            .unwrap();
        let guard = process.acquire_execution_guard().unwrap();
        assert_eq!(process.lock().execution_leases, 1);

        let observer = process.clone();
        let (observed_tx, observed_rx) = mpsc::channel();
        let waiter = thread::spawn(move || {
            observer.wait_for_execution_quiescence_blocking();
            observed_tx.send(observer.try_join()).unwrap();
        });

        assert!(observed_rx.recv_timeout(Duration::from_millis(20)).is_err());
        guard.finish(Ok(7u16.into()));

        let observed = observed_rx.recv_timeout(Duration::from_secs(1)).unwrap();
        assert_eq!(
            observed.expect("process never became joinable").unwrap(),
            7u16.into()
        );
        waiter.join().unwrap();
        assert_eq!(process.lock().execution_leases, 0);
    }

    #[test]
    fn panicking_monitor_manager_terminates_and_reaps_before_quiescence() {
        use std::{future::Future, pin::Pin, sync::mpsc, thread, time::Duration};

        use crate::{
            WasiThreadError,
            os::task::{OwnedTaskStatus, signal::SignalHandlerAbi},
            runtime::task_manager::{TaskWasm, VirtualTaskManager},
        };
        use wasmer::FromToNativeWasmType;
        use wasmer_wasix_types::wasi::Signal;

        #[derive(Debug)]
        struct FinishingSignalHandler {
            sender: mpsc::Sender<u8>,
        }

        impl SignalHandlerAbi for FinishingSignalHandler {
            fn signal(
                &self,
                signal: u8,
            ) -> Result<(), crate::os::task::signal::SignalDeliveryError> {
                self.sender
                    .send(signal)
                    .map_err(|_| crate::os::task::signal::SignalDeliveryError)
            }
        }

        #[derive(Debug)]
        struct PanickingMonitorTaskManager;

        impl VirtualTaskManager for PanickingMonitorTaskManager {
            fn sleep_now(
                &self,
                _time: Duration,
            ) -> Pin<Box<dyn Future<Output = ()> + Send + Sync + 'static>> {
                Box::pin(async {})
            }

            fn task_shared(
                &self,
                task: Box<dyn FnOnce() -> futures::future::BoxFuture<'static, ()> + Send + 'static>,
            ) -> Result<(), WasiThreadError> {
                // Model a custom manager that constructs, then cancels, the
                // admitted watcher before panicking out of task admission.
                drop(task());
                panic!("synthetic process-monitor admission panic")
            }

            fn task_wasm(&self, _task: TaskWasm) -> Result<(), WasiThreadError> {
                unreachable!("process monitoring does not schedule Wasm")
            }

            fn task_dedicated(
                &self,
                _task: Box<dyn FnOnce() + Send + 'static>,
            ) -> Result<(), WasiThreadError> {
                unreachable!("process monitoring does not use a dedicated task")
            }

            fn thread_parallelism(&self) -> Result<usize, WasiThreadError> {
                Ok(1)
            }
        }

        let plane = WasiControlPlane::default();
        let (process, _main) = plane
            .new_process_with_main_thread(ModuleHash::random(), WasiMemoryLayout::default())
            .unwrap();
        let execution = process.acquire_execution_guard().unwrap();

        let (signal_tx, signal_rx) = mpsc::channel();
        let mut command = OwnedTaskStatus::default();
        command.set_signal_handler(Arc::new(FinishingSignalHandler { sender: signal_tx }));
        let command = Arc::new(command);
        let command_handle = command.handle();
        let command_finisher = command.clone();
        let finisher = thread::spawn(move || {
            assert_eq!(
                signal_rx.recv_timeout(Duration::from_secs(1)).unwrap(),
                Signal::Sigkill.to_native() as u8
            );
            command_finisher.set_finished(Ok(9u16.into()));
        });

        let observed_process = process.clone();
        let (observed_tx, observed_rx) = mpsc::channel();
        let observer = thread::spawn(move || {
            observed_process.wait_for_execution_quiescence_blocking();
            let _ = observed_tx.send(observed_process.try_join());
        });

        let tasks: Arc<dyn VirtualTaskManager> = Arc::new(PanickingMonitorTaskManager);
        assert!(matches!(
            execution.monitor(command_handle, &tasks),
            Err(WasiThreadError::InvalidWasmContext)
        ));

        finisher.join().unwrap();
        let status = observed_rx
            .recv_timeout(Duration::from_secs(1))
            .unwrap()
            .expect("monitor released quiescence before publishing terminal status");
        assert_eq!(status.unwrap(), Errno::Canceled.into());
        assert_eq!(
            command
                .status()
                .into_finished()
                .expect("authoritative command handle was not reaped")
                .unwrap(),
            9u16.into()
        );
        assert_eq!(process.lock().execution_leases, 0);
        observer.join().unwrap();
    }

    #[test]
    fn abandoned_host_execution_fails_closed_only_after_last_guard_clone() {
        let plane = WasiControlPlane::default();
        let (process, _main) = plane
            .new_process_with_main_thread(ModuleHash::random(), WasiMemoryLayout::default())
            .unwrap();
        let guard = process.acquire_execution_guard().unwrap();
        let successor = guard.clone();

        drop(guard);
        assert!(process.try_join().is_none());
        assert_eq!(process.lock().execution_leases, 1);

        drop(successor);
        assert_eq!(process.lock().execution_leases, 0);
        assert_eq!(
            process
                .try_join()
                .expect("abandoned execution never became joinable")
                .unwrap(),
            Errno::Canceled.into()
        );
    }

    #[test]
    fn supplemental_parent_guard_requires_an_accepted_successor() {
        let plane = WasiControlPlane::default();
        let (process, main) = plane
            .new_process_with_main_thread(ModuleHash::random(), WasiMemoryLayout::default())
            .unwrap();
        let thread = main.as_thread();
        let owner = Arc::new(());
        let owner_weak = Arc::downgrade(&owner);
        let task_wasm_lease = process.acquire_execution_lease().unwrap();
        let parent_guard = process
            .acquire_supplemental_execution_guard(thread.clone(), owner_weak.clone())
            .unwrap();
        assert_eq!(process.lock().execution_leases, 2);

        assert!(parent_guard.try_handoff_to_current_task_wasm(&process, &thread, &owner_weak));
        assert_eq!(process.lock().execution_leases, 1);
        assert!(process.finished.status().into_finished().is_none());

        drop(task_wasm_lease);
        assert_eq!(process.lock().execution_leases, 0);
        assert!(process.finished.status().into_finished().is_none());
    }

    #[test]
    fn repeated_parent_switch_guards_remain_bounded_without_a_task_successor() {
        let plane = WasiControlPlane::default();
        let (process, main) = plane
            .new_process_with_main_thread(ModuleHash::random(), WasiMemoryLayout::default())
            .unwrap();
        let thread = main.as_thread();
        let owner = Arc::new(());
        let owner_weak = Arc::downgrade(&owner);
        let task_wasm_lease = process.acquire_execution_lease().unwrap();
        assert_eq!(process.lock().execution_leases, 1);

        for _ in 0..2_000 {
            let supplemental = process
                .acquire_supplemental_execution_guard(thread.clone(), owner_weak.clone())
                .unwrap();
            assert!(supplemental.try_handoff_to_current_task_wasm(&process, &thread, &owner_weak));
            assert_eq!(process.lock().execution_leases, 1);
        }
        drop(task_wasm_lease);
        assert_eq!(process.lock().execution_leases, 0);
    }

    #[test]
    fn concurrent_guard_clones_have_one_linearizable_handoff_winner() {
        let plane = WasiControlPlane::default();
        let (process, main) = plane
            .new_process_with_main_thread(ModuleHash::random(), WasiMemoryLayout::default())
            .unwrap();
        let thread = main.as_thread();
        let owner = Arc::new(());
        let owner_weak = Arc::downgrade(&owner);
        let successor = process.acquire_execution_lease().unwrap();
        let guard = process
            .acquire_supplemental_execution_guard(thread.clone(), owner_weak.clone())
            .unwrap();
        let barrier = Arc::new(std::sync::Barrier::new(3));
        let (result_tx, result_rx) = std::sync::mpsc::channel();
        let mut workers = Vec::new();

        for candidate in [guard.clone(), guard] {
            let process = process.clone();
            let thread = thread.clone();
            let owner_weak = owner_weak.clone();
            let barrier = barrier.clone();
            let result_tx = result_tx.clone();
            workers.push(std::thread::spawn(move || {
                barrier.wait();
                result_tx
                    .send(candidate.try_handoff_to_current_task_wasm(
                        &process,
                        &thread,
                        &owner_weak,
                    ))
                    .unwrap();
            }));
        }
        barrier.wait();
        let outcomes = [result_rx.recv().unwrap(), result_rx.recv().unwrap()];
        assert_eq!(outcomes.into_iter().filter(|won| *won).count(), 1);
        for worker in workers {
            worker.join().unwrap();
        }
        assert_eq!(process.lock().execution_leases, 1);
        drop(successor);
        assert_eq!(process.lock().execution_leases, 0);
    }

    #[test]
    fn unrelated_task_or_thread_cannot_authorize_parent_guard_handoff() {
        let plane = WasiControlPlane::default();
        let (process, main) = plane
            .new_process_with_main_thread(ModuleHash::random(), WasiMemoryLayout::default())
            .unwrap();
        let main_thread = main.as_thread();
        let other_thread = process
            .new_thread(
                WasiMemoryLayout::default(),
                ThreadStartType::ThreadSpawn { start_ptr: 0 },
            )
            .unwrap();
        let owner = Arc::new(());
        let wrong_owner = Arc::new(());
        let owner_weak = Arc::downgrade(&owner);
        let guard = process
            .acquire_supplemental_execution_guard(main_thread.clone(), owner_weak.clone())
            .unwrap();

        assert!(!guard.try_handoff_to_current_task_wasm(
            &process,
            &main_thread,
            &Arc::downgrade(&wrong_owner)
        ));
        assert!(!guard.try_handoff_to_accepted_task_wasm(&process, &other_thread));
        assert_eq!(process.lock().execution_leases, 1);
        assert!(guard.try_handoff_to_current_task_wasm(&process, &main_thread, &owner_weak));
        assert_eq!(process.lock().execution_leases, 0);
    }

    #[test]
    fn committed_vfork_parent_guard_fails_closed_before_quiescence() {
        use std::{sync::mpsc, thread, time::Duration};

        let plane = WasiControlPlane::default();
        let (parent, main) = plane
            .new_process_with_main_thread(ModuleHash::random(), WasiMemoryLayout::default())
            .unwrap();
        let owner = Arc::new(());
        let original_execution = parent.acquire_execution_lease().unwrap();
        let parent_vfork = parent
            .acquire_supplemental_execution_guard(main.as_thread(), Arc::downgrade(&owner))
            .unwrap();
        parent_vfork.arm_fail_closed();
        drop(original_execution);

        let observer_process = parent.clone();
        let (observed_tx, observed_rx) = mpsc::channel();
        let observer = thread::spawn(move || {
            observer_process.wait_for_execution_quiescence_blocking();
            let _ = observed_tx.send(observer_process.try_join());
        });
        assert!(observed_rx.recv_timeout(Duration::from_millis(20)).is_err());

        drop(parent_vfork);
        let status = observed_rx
            .recv_timeout(Duration::from_secs(1))
            .unwrap()
            .expect("committed vfork parent became quiescent before terminal status");
        assert_eq!(status.unwrap(), Errno::Canceled.into());
        assert_eq!(parent.lock().execution_leases, 0);
        observer.join().unwrap();
    }

    #[test]
    fn abandoned_non_main_vfork_owner_terminalizes_whole_process_before_quiescence() {
        use std::{sync::mpsc, thread, time::Duration};

        let plane = WasiControlPlane::default();
        let (process, main) = plane
            .new_process_with_main_thread(ModuleHash::random(), WasiMemoryLayout::default())
            .unwrap();
        let worker = process
            .new_thread(
                WasiMemoryLayout::default(),
                ThreadStartType::ThreadSpawn { start_ptr: 0 },
            )
            .unwrap();
        let owner = Arc::new(());
        let original_execution = process.acquire_execution_lease().unwrap();
        let vfork_owner = process
            .acquire_supplemental_execution_guard(worker.as_thread(), Arc::downgrade(&owner))
            .unwrap();
        vfork_owner.arm_fail_closed();
        drop(original_execution);

        let observer_process = process.clone();
        let observer_main = main.as_thread();
        let observer_worker = worker.clone();
        let (observed_tx, observed_rx) = mpsc::channel();
        let observer = thread::spawn(move || {
            observer_process.wait_for_execution_quiescence_blocking();
            observed_tx
                .send((observer_main.try_join(), observer_worker.try_join()))
                .unwrap();
        });
        assert!(observed_rx.recv_timeout(Duration::from_millis(20)).is_err());

        drop(vfork_owner);
        let (main_status, worker_status) =
            observed_rx.recv_timeout(Duration::from_secs(1)).unwrap();
        assert_eq!(main_status.unwrap().unwrap(), Errno::Canceled.into());
        assert_eq!(worker_status.unwrap().unwrap(), Errno::Canceled.into());
        assert_eq!(process.lock().execution_leases, 0);
        observer.join().unwrap();
    }

    #[test]
    fn vfork_parent_and_child_ownership_coexist_across_deep_sleep_handoffs() {
        let plane = WasiControlPlane::default();
        let (parent, parent_main) = plane
            .new_process_with_main_thread(ModuleHash::random(), WasiMemoryLayout::default())
            .unwrap();
        let (child, child_main, mut registration) = plane
            .new_child_process_with_main_thread_guarded(
                &parent,
                ModuleHash::random(),
                WasiMemoryLayout::default(),
            )
            .unwrap();
        registration.commit_child().unwrap();

        // The currently executing TaskWasm and the supplemental vfork guard
        // both own the suspended parent while the in-place child has its own
        // fail-closed guard.
        let parent_owner = Arc::new(());
        let parent_task = parent.acquire_execution_lease().unwrap();
        let parent_vfork = parent
            .acquire_supplemental_execution_guard(
                parent_main.as_thread(),
                Arc::downgrade(&parent_owner),
            )
            .unwrap();
        let child_vfork = child.acquire_execution_guard().unwrap();
        assert_eq!(parent.lock().execution_leases, 2);
        assert_eq!(child.lock().execution_leases, 1);

        // A deep-sleep child successor acquires before the old callback gives
        // up the parent TaskWasm lease.
        let child_successor = child.acquire_execution_lease().unwrap();
        assert_eq!(child.lock().execution_leases, 2);
        drop(parent_task);
        assert_eq!(parent.lock().execution_leases, 1);

        // Restoring the parent terminalizes the child in-place ownership, but
        // the accepted child successor remains until its callback returns.
        child_vfork.finish(Ok(Errno::Success.into()));
        assert_eq!(child.lock().execution_leases, 1);
        assert!(child.try_join().is_none());

        // Parent resume acquires its successor before the supplemental guard
        // follows the restored environment to terminal cleanup.
        let parent_successor = parent.acquire_execution_lease().unwrap();
        assert_eq!(parent.lock().execution_leases, 2);
        drop(child_successor);
        assert!(child.try_join().is_some());

        parent.terminate(Errno::Success.into());
        drop(parent_vfork);
        assert_eq!(parent.lock().execution_leases, 1);
        assert!(parent.try_join().is_none());
        drop(parent_successor);
        assert!(parent.try_join().is_some());

        registration.rollback_child(Errno::Success.into());
        drop(child_main);
    }
}
