use std::{
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
};

#[cfg(all(feature = "ctrlc", windows))]
use std::{
    ffi::c_void,
    io,
    sync::atomic::{AtomicBool, AtomicPtr, AtomicU32, AtomicUsize, Ordering},
    thread::JoinHandle,
};
#[cfg(all(feature = "ctrlc", unix))]
use std::{
    io,
    mem::MaybeUninit,
    os::fd::RawFd,
    sync::atomic::{AtomicBool, AtomicI32, AtomicU32, AtomicUsize, Ordering},
    thread::JoinHandle,
};

#[cfg(all(feature = "ctrlc", windows))]
use windows_sys::{
    Win32::{
        Foundation::{CloseHandle, HANDLE, WAIT_OBJECT_0},
        System::{
            Console::{
                CTRL_BREAK_EVENT, CTRL_C_EVENT, CTRL_CLOSE_EVENT, CTRL_LOGOFF_EVENT,
                CTRL_SHUTDOWN_EVENT, SetConsoleCtrlHandler,
            },
            Threading::{CreateEventW, INFINITE, SetEvent, WaitForSingleObject},
        },
    },
    core::BOOL,
};

use wasmer_wasix_types::wasi::{Errno, ExitCode};

use wasmer::FromToNativeWasmType;
use wasmer_wasix_types::wasi::Signal;

use crate::WasiRuntimeError;

use super::signal::{DynSignalHandlerAbi, SignalDeliveryError, default_signal_handler};

#[derive(Clone, Debug)]
pub enum TaskStatus {
    Pending,
    Running,
    Finished(Result<ExitCode, Arc<WasiRuntimeError>>),
}

impl TaskStatus {
    /// Returns `true` if the task status is [`Pending`].
    ///
    /// [`Pending`]: TaskStatus::Pending
    #[must_use]
    pub fn is_pending(&self) -> bool {
        matches!(self, Self::Pending)
    }

    /// Returns `true` if the task status is [`Running`].
    ///
    /// [`Running`]: TaskStatus::Running
    #[must_use]
    pub fn is_running(&self) -> bool {
        matches!(self, Self::Running)
    }

    pub fn into_finished(self) -> Option<Result<ExitCode, Arc<WasiRuntimeError>>> {
        match self {
            Self::Finished(res) => Some(res),
            _ => None,
        }
    }

    /// Returns `true` if the task status is [`Finished`].
    ///
    /// [`Finished`]: TaskStatus::Finished
    #[must_use]
    pub fn is_finished(&self) -> bool {
        matches!(self, Self::Finished(..))
    }
}

#[derive(thiserror::Error, Debug)]
#[error("Task already terminated")]
pub struct TaskTerminatedError;

/// A platform-neutral, cloneable controller for delivering a WASI signal to
/// one task. It does not install or mutate host operating-system signal
/// dispositions.
#[derive(Clone, Debug)]
pub struct TaskSignalController {
    signal_handler: Arc<DynSignalHandlerAbi>,
    watch: tokio::sync::watch::Receiver<TaskStatus>,
}

#[derive(thiserror::Error, Debug)]
pub enum TaskSignalError {
    #[error("task already terminated")]
    Terminated,
    #[error(transparent)]
    Delivery(#[from] SignalDeliveryError),
}

impl TaskSignalController {
    /// Retrieve the current task status without changing it.
    pub fn status(&self) -> TaskStatus {
        self.watch.borrow().clone()
    }

    /// Deliver a WASI signal directly to this task.
    ///
    /// The status check prevents knowingly targeting a completed task. Task
    /// completion can still race signal delivery, exactly as it can for a
    /// native process.
    pub fn send_signal(&self, signal: Signal) -> Result<(), TaskSignalError> {
        if self.status().is_finished() {
            return Err(TaskSignalError::Terminated);
        }
        self.signal_handler
            .signal(signal.to_native() as u8)
            .map_err(TaskSignalError::from)
    }
}

pub trait VirtualTaskHandle: std::fmt::Debug + Send + Sync + 'static {
    fn status(&self) -> TaskStatus;

    /// Polls to check if the process is ready yet to receive commands
    fn poll_ready(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), TaskTerminatedError>>;

    fn poll_finished(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<ExitCode, Arc<WasiRuntimeError>>>;
}

/// A handle that allows awaiting the termination of a task, and retrieving its exit code.
#[derive(Debug)]
pub struct OwnedTaskStatus {
    // The signal handler that can be invoked for this owned task
    signal_handler: Arc<DynSignalHandlerAbi>,

    watch_tx: tokio::sync::watch::Sender<TaskStatus>,
    // Even through unused, without this receive there is a race condition
    // where the previously sent values are lost.
    #[allow(dead_code)]
    watch_rx: tokio::sync::watch::Receiver<TaskStatus>,
}

impl OwnedTaskStatus {
    pub fn new(status: TaskStatus) -> Self {
        let (tx, rx) = tokio::sync::watch::channel(status);
        Self {
            signal_handler: default_signal_handler(),
            watch_tx: tx,
            watch_rx: rx,
        }
    }

    /// Sets the signal handler used for this owned task
    pub fn set_signal_handler(&mut self, handler: Arc<DynSignalHandlerAbi>) {
        self.signal_handler = handler;
    }

    /// Attaches a signal handler
    pub fn with_signal_handler(mut self, handler: Arc<DynSignalHandlerAbi>) -> Self {
        self.set_signal_handler(handler);
        self
    }

    pub fn new_finished_with_code(code: ExitCode) -> Self {
        Self::new(TaskStatus::Finished(Ok(code)))
    }

    /// Marks the task as finished.
    pub fn set_running(&self) {
        self.watch_tx.send_modify(|value| {
            // Only set to running if task was pending, otherwise the transition would be invalid.
            if value.is_pending() {
                *value = TaskStatus::Running;
            }
        })
    }

    /// Marks the task as finished.
    pub(crate) fn set_finished(&self, res: Result<ExitCode, Arc<WasiRuntimeError>>) {
        let inner = match res {
            Ok(code) => Ok(code),
            Err(err) => {
                if let Some(code) = err.as_exit_code() {
                    Ok(code)
                } else {
                    Err(err)
                }
            }
        };
        self.watch_tx.send_modify(move |old| {
            if !old.is_finished() {
                *old = TaskStatus::Finished(inner);
            }
        });
    }

    pub fn status(&self) -> TaskStatus {
        self.watch_tx.borrow().clone()
    }

    pub async fn await_termination(&self) -> Result<ExitCode, Arc<WasiRuntimeError>> {
        let mut receiver = self.watch_tx.subscribe();
        loop {
            let status = receiver.borrow_and_update().clone();
            match status {
                TaskStatus::Pending | TaskStatus::Running => {}
                TaskStatus::Finished(res) => {
                    return res;
                }
            }
            // NOTE: unwrap() is fine, because &self always holds on to the sender.
            receiver.changed().await.unwrap();
        }
    }

    pub async fn await_termination_anyhow(&self) -> anyhow::Result<ExitCode> {
        Ok(self.await_termination().await?)
    }

    pub fn handle(&self) -> TaskJoinHandle {
        TaskJoinHandle {
            signal_handler: self.signal_handler.clone(),
            watch: self.watch_tx.subscribe(),
        }
    }
}

impl Default for OwnedTaskStatus {
    fn default() -> Self {
        Self::new(TaskStatus::Pending)
    }
}

/// A handle that allows awaiting the termination of a task, and retrieving its exit code.
#[derive(Clone, Debug)]
pub struct TaskJoinHandle {
    signal_handler: Arc<DynSignalHandlerAbi>,
    watch: tokio::sync::watch::Receiver<TaskStatus>,
}

impl TaskJoinHandle {
    /// Retrieve the current status.
    pub fn status(&self) -> TaskStatus {
        self.watch.borrow().clone()
    }

    /// Create a platform-neutral controller that can deliver WASI signals to
    /// this task without taking ownership of host OS signal policy.
    pub fn signal_controller(&self) -> TaskSignalController {
        TaskSignalController {
            signal_handler: self.signal_handler.clone(),
            watch: self.watch.clone(),
        }
    }

    /// Deliver a WASI signal directly to this task.
    pub fn send_signal(&self, signal: Signal) -> Result<(), TaskSignalError> {
        self.signal_controller().send_signal(signal)
    }

    /// Wait until the task finishes.
    pub async fn wait_finished(&mut self) -> Result<ExitCode, Arc<WasiRuntimeError>> {
        loop {
            let status = self.watch.borrow_and_update().clone();
            match status {
                TaskStatus::Pending | TaskStatus::Running => {}
                TaskStatus::Finished(res) => {
                    return res;
                }
            }
            if self.watch.changed().await.is_err() {
                return Ok(Errno::Noent.into());
            }
        }
    }
}

pub(crate) type TaskCompletion = Result<ExitCode, Arc<WasiRuntimeError>>;
pub(crate) type TaskAbandonCallback = Box<dyn FnOnce() + Send + 'static>;
pub(crate) type TaskCompletionCallback = Box<dyn FnOnce(TaskCompletion) + Send + 'static>;

type AbandonedTask = (
    TaskJoinHandle,
    Option<TaskAbandonCallback>,
    Option<TaskCompletionCallback>,
);

fn take_abandoned_task(slot: &Mutex<Option<AbandonedTask>>) -> Option<AbandonedTask> {
    match slot.lock() {
        Ok(mut slot) => slot.take(),
        Err(poisoned) => poisoned.into_inner().take(),
    }
}

fn terminate_and_wait_for_abandoned_task(
    mut task: TaskJoinHandle,
    abandon: Option<TaskAbandonCallback>,
    completion: Option<TaskCompletionCallback>,
    task_description: &'static str,
) {
    if let Some(abandon) = abandon
        && std::panic::catch_unwind(std::panic::AssertUnwindSafe(abandon)).is_err()
    {
        tracing::error!(
            task = task_description,
            "abandoned task termination callback panicked"
        );
    }

    let signal = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        task.send_signal(Signal::Sigkill)
    }));
    match signal {
        Ok(Ok(())) => {}
        Ok(Err(error)) => {
            tracing::debug!(%error, task = task_description, "abandoned task rejected SIGKILL")
        }
        Err(_) => {
            tracing::error!(
                task = task_description,
                "abandoned task signal handler panicked"
            )
        }
    }

    let status = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        virtual_mio::block_on(task.wait_finished())
    }));
    let Ok(status) = status else {
        // Dropping the completion callback is intentional. Lifecycle callbacks
        // own their fail-closed process guard, so even a broken task-status
        // implementation cannot unwind this independent reaper or release a
        // live process lease without first publishing terminal status.
        tracing::error!(
            task = task_description,
            "abandoned task reaper panicked while waiting"
        );
        return;
    };

    match &status {
        Ok(code) => {
            tracing::debug!(
                exit_code = code.raw(),
                task = task_description,
                "abandoned task reaped"
            )
        }
        Err(error) => {
            tracing::debug!(%error, task = task_description, "abandoned task reaped with error")
        }
    }

    if let Some(completion) = completion
        && std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| completion(status))).is_err()
    {
        tracing::error!(
            task = task_description,
            "abandoned task completion callback panicked"
        );
    }
}

/// Transfers an abandoned accepted task to a stable host reaper.
///
/// `Builder::spawn` consumes its closure even on failure. The shared slot lets
/// the caller recover both the authoritative task handle and its terminal
/// callback for a synchronous fallback, so neither cancellation nor unwinding
/// can silently detach accepted guest work.
pub(crate) fn terminate_and_reap_abandoned_task(
    task: TaskJoinHandle,
    reaper_name: &'static str,
    task_description: &'static str,
    abandon: Option<TaskAbandonCallback>,
    completion: Option<TaskCompletionCallback>,
) {
    let abandoned = Arc::new(Mutex::new(Some((task, abandon, completion))));
    let reaper_task = abandoned.clone();
    let spawn = std::thread::Builder::new()
        .name(reaper_name.to_string())
        .spawn(move || {
            if let Some((task, abandon, completion)) = take_abandoned_task(&reaper_task) {
                terminate_and_wait_for_abandoned_task(task, abandon, completion, task_description);
            }
        });
    if let Err(error) = spawn {
        tracing::error!(%error, task = task_description, "failed to spawn task reaper; waiting synchronously");
        if let Some((task, abandon, completion)) = take_abandoned_task(&abandoned) {
            terminate_and_wait_for_abandoned_task(task, abandon, completion, task_description);
        }
    }
}

#[cfg(all(feature = "ctrlc", unix))]
const UNIX_HOST_SIGNALS: [(libc::c_int, u32, Signal, &str); 4] = [
    (libc::SIGINT, 1 << 0, Signal::Sigint, "SIGINT"),
    (libc::SIGTERM, 1 << 1, Signal::Sigterm, "SIGTERM"),
    (libc::SIGQUIT, 1 << 2, Signal::Sigquit, "SIGQUIT"),
    (libc::SIGHUP, 1 << 3, Signal::Sighup, "SIGHUP"),
];

#[cfg(all(feature = "ctrlc", unix))]
static UNIX_HOST_SIGNAL_OWNER_ACTIVE: AtomicBool = AtomicBool::new(false);
#[cfg(all(feature = "ctrlc", unix))]
static UNIX_HOST_SIGNAL_WRITE_FD: AtomicI32 = AtomicI32::new(-1);
#[cfg(all(feature = "ctrlc", unix))]
static UNIX_HOST_SIGNAL_PENDING: AtomicU32 = AtomicU32::new(0);
#[cfg(all(feature = "ctrlc", unix))]
static UNIX_HOST_SIGNAL_HANDLERS_IN_FLIGHT: AtomicUsize = AtomicUsize::new(0);

/// Failure to install or bind the explicit Unix host lifecycle supervisor.
#[cfg(all(feature = "ctrlc", unix))]
#[derive(thiserror::Error, Debug)]
pub enum UnixHostLifecycleError {
    #[error(
        "Unix host lifecycle supervision is unsupported on this target; use TaskSignalController"
    )]
    UnsupportedPlatform,
    #[error("another Unix host lifecycle supervisor already owns this process")]
    AlreadyOwned,
    #[error("this Unix host lifecycle supervisor is already bound to a task")]
    AlreadyBound,
    #[error("{operation} failed: {source}")]
    Io {
        operation: &'static str,
        #[source]
        source: io::Error,
    },
    #[error("{operation} failed for signal {signal}: {source}")]
    Sigaction {
        operation: &'static str,
        signal: libc::c_int,
        #[source]
        source: io::Error,
    },
    #[error("buffered {signal:?} could not be delivered when the task was bound: {source}")]
    BufferedSignalDelivery {
        signal: Signal,
        #[source]
        source: TaskSignalError,
    },
}

#[cfg(all(feature = "ctrlc", unix))]
#[derive(Default)]
struct UnixHostSignalRoute {
    target: Option<TaskSignalController>,
    buffered: u32,
    bound: bool,
    stopping: bool,
}

/// Exclusive process-scoped Unix lifecycle signal supervision.
///
/// This is an explicit CLI/supervisor adapter, not an embedded-library
/// default. It captures all of SIGINT, SIGTERM, SIGQUIT, and SIGHUP before a
/// guest is scheduled, buffers signals until exactly one root task is bound,
/// and restores the exact previous `sigaction` values when the final owner is
/// dropped. Use [`TaskSignalController`] directly in embedded applications.
///
/// The low-level errno adapters cover Linux, Android, Apple, the supported BSD
/// families, and Solaris/illumos. Installation fails without changing
/// dispositions on any other Unix target; its process owner can still route
/// signals through [`TaskSignalController`] directly.
#[cfg(all(feature = "ctrlc", unix))]
pub struct UnixHostLifecycleSupervisor {
    resources: UnixHostSignalResources,
}

#[cfg(all(feature = "ctrlc", unix))]
pub type HostLifecycleSupervisor = UnixHostLifecycleSupervisor;

#[cfg(all(feature = "ctrlc", unix))]
impl std::fmt::Debug for UnixHostLifecycleSupervisor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UnixHostLifecycleSupervisor")
            .field("read_fd", &self.resources.read_fd)
            .field("write_fd", &self.resources.write_fd)
            .finish_non_exhaustive()
    }
}

#[cfg(all(feature = "ctrlc", unix))]
struct UnixHostSignalResources {
    read_fd: RawFd,
    write_fd: RawFd,
    previous_actions: Vec<(libc::c_int, libc::sigaction)>,
    route: Arc<Mutex<UnixHostSignalRoute>>,
    forwarder: Option<JoinHandle<()>>,
}

#[cfg(all(feature = "ctrlc", unix))]
impl UnixHostLifecycleSupervisor {
    /// Whether the process-global adapter is qualified for this target.
    pub const fn is_supported() -> bool {
        cfg!(any(
            target_os = "linux",
            target_os = "android",
            target_os = "macos",
            target_os = "ios",
            target_os = "tvos",
            target_os = "watchos",
            target_os = "visionos",
            target_os = "freebsd",
            target_os = "dragonfly",
            target_os = "netbsd",
            target_os = "openbsd",
            target_os = "solaris",
            target_os = "illumos",
        ))
    }

    /// Install the exclusive process signal owner and its dedicated forwarder.
    /// All four dispositions are installed transactionally or the operation
    /// restores every disposition already changed and fails.
    pub fn install() -> Result<Self, UnixHostLifecycleError> {
        Self::install_signals(&UNIX_HOST_SIGNALS.map(|entry| entry.0))
    }

    fn install_signals(signals: &[libc::c_int]) -> Result<Self, UnixHostLifecycleError> {
        if !Self::is_supported() {
            return Err(UnixHostLifecycleError::UnsupportedPlatform);
        }
        UNIX_HOST_SIGNAL_OWNER_ACTIVE
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .map_err(|_| UnixHostLifecycleError::AlreadyOwned)?;

        let (read_fd, write_fd) = match create_unix_signal_pipe() {
            Ok(fds) => fds,
            Err(source) => {
                UNIX_HOST_SIGNAL_OWNER_ACTIVE.store(false, Ordering::Release);
                return Err(UnixHostLifecycleError::Io {
                    operation: "create host signal self-pipe",
                    source,
                });
            }
        };
        let route = Arc::new(Mutex::new(UnixHostSignalRoute::default()));
        let thread_route = route.clone();
        let forwarder = match std::thread::Builder::new()
            .name("wasmer-host-signals".to_string())
            .spawn(move || unix_host_signal_forwarder(read_fd, thread_route))
        {
            Ok(forwarder) => forwarder,
            Err(source) => {
                unsafe {
                    libc::close(read_fd);
                    libc::close(write_fd);
                }
                UNIX_HOST_SIGNAL_OWNER_ACTIVE.store(false, Ordering::Release);
                return Err(UnixHostLifecycleError::Io {
                    operation: "spawn host signal forwarder",
                    source,
                });
            }
        };

        let mut resources = UnixHostSignalResources {
            read_fd,
            write_fd,
            previous_actions: Vec::with_capacity(signals.len()),
            route,
            forwarder: Some(forwarder),
        };
        UNIX_HOST_SIGNAL_PENDING.store(0, Ordering::Release);
        UNIX_HOST_SIGNAL_WRITE_FD.store(write_fd, Ordering::SeqCst);

        let action = unix_host_signal_action()?;
        for &signal in signals {
            let mut previous = MaybeUninit::<libc::sigaction>::uninit();
            let rc = unsafe { libc::sigaction(signal, &action, previous.as_mut_ptr()) };
            if rc != 0 {
                return Err(UnixHostLifecycleError::Sigaction {
                    operation: "install host lifecycle handler",
                    signal,
                    source: io::Error::last_os_error(),
                });
            }
            resources
                .previous_actions
                .push((signal, unsafe { previous.assume_init() }));
        }

        Ok(Self { resources })
    }

    /// Bind the sole root guest task. Signals captured before this call are
    /// retained and delivered to this task, even if the dedicated reader has
    /// not yet observed its self-pipe wakeup when this call returns.
    pub fn bind_task(&self, task: &TaskJoinHandle) -> Result<(), UnixHostLifecycleError> {
        let controller = task.signal_controller();
        let buffered = {
            let mut route = lock_unix_signal_route(&self.resources.route);
            if route.bound {
                return Err(UnixHostLifecycleError::AlreadyBound);
            }
            route.bound = true;
            route.target = Some(controller.clone());
            std::mem::take(&mut route.buffered)
        };
        deliver_unix_signal_mask(buffered, &controller).map_err(|(signal, source)| {
            UnixHostLifecycleError::BufferedSignalDelivery { signal, source }
        })
    }
}

#[cfg(all(feature = "ctrlc", unix))]
impl Drop for UnixHostSignalResources {
    fn drop(&mut self) {
        let mut restoration_failed = false;
        for (signal, previous) in self.previous_actions.iter().rev() {
            if unsafe { libc::sigaction(*signal, previous, std::ptr::null_mut()) } != 0 {
                restoration_failed = true;
                tracing::error!(
                    host_signal = *signal,
                    error = %io::Error::last_os_error(),
                    "failed to restore previous host signal disposition"
                );
            }
        }
        self.previous_actions.clear();

        if restoration_failed {
            // Never close or recycle a descriptor that an unrestored signal
            // disposition can still reach. Keeping the reader, descriptors,
            // route, and exclusivity token alive is the only fail-closed state
            // available from Drop; the detached reader's Arc retains `route`.
            // This path means the kernel rejected restoration of a disposition
            // that it previously accepted, so leaking these process-scoped
            // resources is intentional and safer than a stale-handler UAF.
            tracing::error!(
                "host signal restoration was incomplete; retaining the supervisor for process lifetime"
            );
            return;
        }

        // The SeqCst protocol closes the stale-handler/reused-fd window:
        //
        // * every handler increments before loading the descriptor;
        // * a handler that loaded the old descriptor is therefore included in
        //   the count observed below and must finish before close;
        // * a handler whose increment is ordered after the zero observation is
        //   also ordered after this -1 store and cannot load the old value.
        UNIX_HOST_SIGNAL_WRITE_FD.store(-1, Ordering::SeqCst);
        while UNIX_HOST_SIGNAL_HANDLERS_IN_FLIGHT.load(Ordering::SeqCst) != 0 {
            std::thread::yield_now();
        }

        // No handler can add work after this point. Ask the sole normal bitset
        // consumer to drain and exit, keeping the target bound until it has
        // joined. A full pipe needs no extra byte: it already contains a wakeup.
        {
            let mut route = lock_unix_signal_route(&self.route);
            route.stopping = true;
        }
        wake_unix_signal_forwarder(self.write_fd);
        if let Some(forwarder) = self.forwarder.take()
            && forwarder.join().is_err()
        {
            tracing::error!("host signal forwarder panicked during shutdown");
        }
        // Recover pending work if the reader exited because of an unexpected
        // pipe failure. Under normal operation it has already drained to zero.
        route_unix_signal_mask(
            UNIX_HOST_SIGNAL_PENDING.swap(0, Ordering::AcqRel),
            &self.route,
        );
        {
            let mut route = lock_unix_signal_route(&self.route);
            route.target = None;
            route.buffered = 0;
        }

        unsafe {
            libc::close(self.read_fd);
            libc::close(self.write_fd);
        }
        UNIX_HOST_SIGNAL_PENDING.store(0, Ordering::Release);
        UNIX_HOST_SIGNAL_OWNER_ACTIVE.store(false, Ordering::Release);
    }
}

#[cfg(all(feature = "ctrlc", unix))]
fn unix_host_signal_action() -> Result<libc::sigaction, UnixHostLifecycleError> {
    let mut action = unsafe { std::mem::zeroed::<libc::sigaction>() };
    action.sa_sigaction = unix_host_lifecycle_signal_handler as *const () as usize;
    action.sa_flags = libc::SA_RESTART;
    if unsafe { libc::sigemptyset(&mut action.sa_mask) } != 0 {
        return Err(UnixHostLifecycleError::Io {
            operation: "initialize host signal mask",
            source: io::Error::last_os_error(),
        });
    }
    for (signal, _, _, _) in UNIX_HOST_SIGNALS {
        if unsafe { libc::sigaddset(&mut action.sa_mask, signal) } != 0 {
            return Err(UnixHostLifecycleError::Sigaction {
                operation: "block nested host lifecycle signal",
                signal,
                source: io::Error::last_os_error(),
            });
        }
    }
    Ok(action)
}

#[cfg(all(feature = "ctrlc", unix))]
extern "C" fn unix_host_lifecycle_signal_handler(signal: libc::c_int) {
    UNIX_HOST_SIGNAL_HANDLERS_IN_FLIGHT.fetch_add(1, Ordering::SeqCst);
    let errno = unsafe { unix_errno_location() };
    let saved_errno = if errno.is_null() {
        0
    } else {
        unsafe { errno.read() }
    };

    if let Some(bit) = unix_host_signal_bit(signal) {
        let write_fd = UNIX_HOST_SIGNAL_WRITE_FD.load(Ordering::SeqCst);
        if write_fd >= 0 {
            UNIX_HOST_SIGNAL_PENDING.fetch_or(bit, Ordering::Release);
            let wake = [1u8];
            loop {
                let written = unsafe {
                    libc::write(write_fd, wake.as_ptr().cast::<libc::c_void>(), wake.len())
                };
                if written >= 0 {
                    break;
                }
                let current_errno = if errno.is_null() {
                    0
                } else {
                    unsafe { errno.read() }
                };
                if current_errno != libc::EINTR {
                    break;
                }
            }
        }
    }

    if !errno.is_null() {
        unsafe { errno.write(saved_errno) };
    }
    UNIX_HOST_SIGNAL_HANDLERS_IN_FLIGHT.fetch_sub(1, Ordering::SeqCst);
}

#[cfg(all(feature = "ctrlc", unix))]
fn unix_host_signal_bit(signal: libc::c_int) -> Option<u32> {
    UNIX_HOST_SIGNALS
        .iter()
        .find_map(|(candidate, bit, _, _)| (*candidate == signal).then_some(*bit))
}

#[cfg(all(feature = "ctrlc", unix))]
fn deliver_unix_signal_mask(
    mask: u32,
    controller: &TaskSignalController,
) -> Result<(), (Signal, TaskSignalError)> {
    for (_, bit, signal, _) in UNIX_HOST_SIGNALS {
        if mask & bit != 0 {
            controller
                .send_signal(signal)
                .map_err(|source| (signal, source))?;
        }
    }
    Ok(())
}

#[cfg(all(feature = "ctrlc", unix))]
fn route_unix_signal_mask(mask: u32, route: &Arc<Mutex<UnixHostSignalRoute>>) {
    if mask == 0 {
        return;
    }
    let target = {
        let mut route = lock_unix_signal_route(route);
        match &route.target {
            Some(target) => Some(target.clone()),
            None => {
                route.buffered |= mask;
                None
            }
        }
    };
    if let Some(target) = target
        && let Err((signal, error)) = deliver_unix_signal_mask(mask, &target)
    {
        tracing::warn!(?signal, %error, "failed to forward host lifecycle signal");
    }
}

#[cfg(all(feature = "ctrlc", unix))]
fn unix_host_signal_forwarder(read_fd: RawFd, route: Arc<Mutex<UnixHostSignalRoute>>) {
    let mut wakeups = [0u8; 64];
    loop {
        let read = unsafe {
            libc::read(
                read_fd,
                wakeups.as_mut_ptr().cast::<libc::c_void>(),
                wakeups.len(),
            )
        };
        if read < 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            tracing::error!(%error, "host signal self-pipe read failed");
            return;
        }
        if read == 0 {
            return;
        }
        route_unix_signal_mask(UNIX_HOST_SIGNAL_PENDING.swap(0, Ordering::AcqRel), &route);
        if lock_unix_signal_route(&route).stopping {
            // The writer is quiescent before `stopping` is set. One final swap
            // closes the small interval between the previous swap and the
            // stopping observation without competing with another consumer.
            route_unix_signal_mask(UNIX_HOST_SIGNAL_PENDING.swap(0, Ordering::AcqRel), &route);
            return;
        }
    }
}

#[cfg(all(feature = "ctrlc", unix))]
fn lock_unix_signal_route(
    route: &Mutex<UnixHostSignalRoute>,
) -> std::sync::MutexGuard<'_, UnixHostSignalRoute> {
    route
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

#[cfg(all(feature = "ctrlc", unix))]
fn wake_unix_signal_forwarder(write_fd: RawFd) {
    let wake = [1u8];
    unsafe {
        libc::write(write_fd, wake.as_ptr().cast::<libc::c_void>(), wake.len());
    }
}

#[cfg(all(feature = "ctrlc", unix))]
fn create_unix_signal_pipe() -> io::Result<(RawFd, RawFd)> {
    let mut fds = [-1; 2];
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let result = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) };
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    let result = unsafe { libc::pipe(fds.as_mut_ptr()) };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }

    let configured = configure_unix_signal_pipe(fds);
    if let Err(error) = configured {
        unsafe {
            libc::close(fds[0]);
            libc::close(fds[1]);
        }
        return Err(error);
    }
    Ok((fds[0], fds[1]))
}

#[cfg(all(feature = "ctrlc", unix))]
fn configure_unix_signal_pipe(fds: [RawFd; 2]) -> io::Result<()> {
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        set_unix_fd_flag(fds[0], libc::F_GETFD, libc::F_SETFD, libc::FD_CLOEXEC)?;
        set_unix_fd_flag(fds[1], libc::F_GETFD, libc::F_SETFD, libc::FD_CLOEXEC)?;
    }
    set_unix_fd_flag(fds[1], libc::F_GETFL, libc::F_SETFL, libc::O_NONBLOCK)
}

#[cfg(all(feature = "ctrlc", unix))]
fn set_unix_fd_flag(
    fd: RawFd,
    get: libc::c_int,
    set: libc::c_int,
    flag: libc::c_int,
) -> io::Result<()> {
    let current = unsafe { libc::fcntl(fd, get) };
    if current < 0 {
        return Err(io::Error::last_os_error());
    }
    if unsafe { libc::fcntl(fd, set, current | flag) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(all(
    feature = "ctrlc",
    unix,
    any(target_os = "linux", target_os = "dragonfly")
))]
unsafe fn unix_errno_location() -> *mut libc::c_int {
    unsafe { libc::__errno_location() }
}

#[cfg(all(feature = "ctrlc", unix, target_os = "android"))]
unsafe fn unix_errno_location() -> *mut libc::c_int {
    unsafe { libc::__errno() }
}

#[cfg(all(
    feature = "ctrlc",
    unix,
    any(
        target_os = "macos",
        target_os = "ios",
        target_os = "tvos",
        target_os = "watchos",
        target_os = "visionos",
        target_os = "freebsd",
    )
))]
unsafe fn unix_errno_location() -> *mut libc::c_int {
    unsafe { libc::__error() }
}

#[cfg(all(
    feature = "ctrlc",
    unix,
    any(target_os = "netbsd", target_os = "openbsd")
))]
unsafe fn unix_errno_location() -> *mut libc::c_int {
    unsafe { libc::__errno() }
}

#[cfg(all(
    feature = "ctrlc",
    unix,
    any(target_os = "solaris", target_os = "illumos")
))]
unsafe fn unix_errno_location() -> *mut libc::c_int {
    unsafe { libc::___errno() }
}

#[cfg(all(
    feature = "ctrlc",
    unix,
    not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios",
        target_os = "tvos",
        target_os = "watchos",
        target_os = "visionos",
        target_os = "freebsd",
        target_os = "dragonfly",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "solaris",
        target_os = "illumos",
    ))
))]
unsafe fn unix_errno_location() -> *mut libc::c_int {
    std::ptr::null_mut()
}

#[cfg(all(feature = "ctrlc", windows))]
const WINDOWS_GUEST_SIGNALS: [(u32, Signal); 4] = [
    (1 << 0, Signal::Sigint),
    (1 << 1, Signal::Sigterm),
    (1 << 2, Signal::Sigquit),
    (1 << 3, Signal::Sighup),
];

#[cfg(all(feature = "ctrlc", windows))]
static WINDOWS_HOST_SIGNAL_OWNER_ACTIVE: AtomicBool = AtomicBool::new(false);
#[cfg(all(feature = "ctrlc", windows))]
static WINDOWS_HOST_SIGNAL_EVENT: AtomicPtr<c_void> = AtomicPtr::new(std::ptr::null_mut());
#[cfg(all(feature = "ctrlc", windows))]
static WINDOWS_HOST_SIGNAL_PENDING: AtomicU32 = AtomicU32::new(0);
#[cfg(all(feature = "ctrlc", windows))]
static WINDOWS_HOST_SIGNAL_HANDLERS_IN_FLIGHT: AtomicUsize = AtomicUsize::new(0);

/// Failure to install or bind the explicit Windows console lifecycle owner.
#[cfg(all(feature = "ctrlc", windows))]
#[derive(thiserror::Error, Debug)]
pub enum WindowsHostLifecycleError {
    #[error("another Windows host lifecycle supervisor already owns this process")]
    AlreadyOwned,
    #[error("this Windows host lifecycle supervisor is already bound to a task")]
    AlreadyBound,
    #[error("{operation} failed: {source}")]
    Io {
        operation: &'static str,
        #[source]
        source: io::Error,
    },
    #[error("buffered {signal:?} could not be delivered when the task was bound: {source}")]
    BufferedSignalDelivery {
        signal: Signal,
        #[source]
        source: TaskSignalError,
    },
}

#[cfg(all(feature = "ctrlc", windows))]
#[derive(Default)]
struct WindowsHostSignalRoute {
    target: Option<TaskSignalController>,
    buffered: u32,
    bound: bool,
    stopping: bool,
}

/// Exclusive process-scoped Windows console lifecycle supervision.
///
/// This adapter is installed only by an explicit process owner. It preserves
/// the previous Windows handler stack by adding and later removing exactly its
/// own callback. Console Ctrl+C maps to WASI `SIGINT`, Ctrl+Break to `SIGQUIT`,
/// close/shutdown to `SIGTERM`, and logoff to `SIGHUP`.
#[cfg(all(feature = "ctrlc", windows))]
pub struct WindowsHostLifecycleSupervisor {
    resources: WindowsHostSignalResources,
}

#[cfg(all(feature = "ctrlc", windows))]
pub type HostLifecycleSupervisor = WindowsHostLifecycleSupervisor;

#[cfg(all(feature = "ctrlc", windows))]
impl std::fmt::Debug for WindowsHostLifecycleSupervisor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WindowsHostLifecycleSupervisor")
            .field("event", &self.resources.event)
            .finish_non_exhaustive()
    }
}

#[cfg(all(feature = "ctrlc", windows))]
struct WindowsHostSignalResources {
    event: usize,
    handler_installed: bool,
    route: Arc<Mutex<WindowsHostSignalRoute>>,
    forwarder: Option<JoinHandle<()>>,
}

#[cfg(all(feature = "ctrlc", windows))]
impl WindowsHostLifecycleSupervisor {
    /// Install one exclusive console-control owner and its dedicated forwarder.
    pub fn install() -> Result<Self, WindowsHostLifecycleError> {
        WINDOWS_HOST_SIGNAL_OWNER_ACTIVE
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .map_err(|_| WindowsHostLifecycleError::AlreadyOwned)?;

        let event = unsafe { CreateEventW(std::ptr::null(), 0, 0, std::ptr::null()) };
        if event.is_null() {
            WINDOWS_HOST_SIGNAL_OWNER_ACTIVE.store(false, Ordering::Release);
            return Err(WindowsHostLifecycleError::Io {
                operation: "create host lifecycle event",
                source: io::Error::last_os_error(),
            });
        }

        let route = Arc::new(Mutex::new(WindowsHostSignalRoute::default()));
        let thread_route = route.clone();
        let event_address = event as usize;
        let forwarder = match std::thread::Builder::new()
            .name("wasmer-host-signals".to_string())
            .spawn(move || windows_host_signal_forwarder(event_address as HANDLE, thread_route))
        {
            Ok(forwarder) => forwarder,
            Err(source) => {
                unsafe { CloseHandle(event) };
                WINDOWS_HOST_SIGNAL_OWNER_ACTIVE.store(false, Ordering::Release);
                return Err(WindowsHostLifecycleError::Io {
                    operation: "spawn host signal forwarder",
                    source,
                });
            }
        };

        let mut resources = WindowsHostSignalResources {
            event: event_address,
            handler_installed: false,
            route,
            forwarder: Some(forwarder),
        };
        WINDOWS_HOST_SIGNAL_PENDING.store(0, Ordering::Release);
        WINDOWS_HOST_SIGNAL_EVENT.store(event, Ordering::SeqCst);

        if unsafe { SetConsoleCtrlHandler(Some(windows_host_lifecycle_handler), 1) } == 0 {
            return Err(WindowsHostLifecycleError::Io {
                operation: "install Windows console-control handler",
                source: io::Error::last_os_error(),
            });
        }
        resources.handler_installed = true;
        Ok(Self { resources })
    }

    /// Bind the sole root guest task. Console events received earlier remain
    /// buffered until the root is available.
    pub fn bind_task(&self, task: &TaskJoinHandle) -> Result<(), WindowsHostLifecycleError> {
        let controller = task.signal_controller();
        let buffered = {
            let mut route = lock_windows_signal_route(&self.resources.route);
            if route.bound {
                return Err(WindowsHostLifecycleError::AlreadyBound);
            }
            route.bound = true;
            route.target = Some(controller.clone());
            std::mem::take(&mut route.buffered)
        };
        deliver_windows_signal_mask(buffered, &controller).map_err(|(signal, source)| {
            WindowsHostLifecycleError::BufferedSignalDelivery { signal, source }
        })
    }
}

#[cfg(all(feature = "ctrlc", windows))]
impl Drop for WindowsHostSignalResources {
    fn drop(&mut self) {
        if self.handler_installed
            && unsafe { SetConsoleCtrlHandler(Some(windows_host_lifecycle_handler), 0) } == 0
        {
            // As on Unix, retaining the callback target and exclusive owner is
            // safer than allowing a stale callback to reach a recycled handle.
            tracing::error!(
                error = %io::Error::last_os_error(),
                "failed to remove Windows console-control handler; retaining supervisor for process lifetime"
            );
            return;
        }

        WINDOWS_HOST_SIGNAL_EVENT.store(std::ptr::null_mut(), Ordering::SeqCst);
        while WINDOWS_HOST_SIGNAL_HANDLERS_IN_FLIGHT.load(Ordering::SeqCst) != 0 {
            std::thread::yield_now();
        }

        {
            let mut route = lock_windows_signal_route(&self.route);
            route.stopping = true;
        }
        wake_windows_signal_forwarder(self.event as HANDLE);
        if let Some(forwarder) = self.forwarder.take()
            && forwarder.join().is_err()
        {
            tracing::error!("Windows host signal forwarder panicked during shutdown");
        }
        route_windows_signal_mask(
            WINDOWS_HOST_SIGNAL_PENDING.swap(0, Ordering::AcqRel),
            &self.route,
        );
        {
            let mut route = lock_windows_signal_route(&self.route);
            route.target = None;
            route.buffered = 0;
        }

        unsafe { CloseHandle(self.event as HANDLE) };
        WINDOWS_HOST_SIGNAL_PENDING.store(0, Ordering::Release);
        WINDOWS_HOST_SIGNAL_OWNER_ACTIVE.store(false, Ordering::Release);
    }
}

#[cfg(all(feature = "ctrlc", windows))]
unsafe extern "system" fn windows_host_lifecycle_handler(control: u32) -> BOOL {
    WINDOWS_HOST_SIGNAL_HANDLERS_IN_FLIGHT.fetch_add(1, Ordering::SeqCst);
    let handled = if let Some(bit) = windows_host_signal_bit(control) {
        let event = WINDOWS_HOST_SIGNAL_EVENT.load(Ordering::SeqCst);
        if event.is_null() {
            false
        } else {
            WINDOWS_HOST_SIGNAL_PENDING.fetch_or(bit, Ordering::Release);
            // Only claim the console event when its forwarder was actually
            // woken. The pending bit intentionally remains set on failure so
            // a later successful wake can still drain it.
            (unsafe { SetEvent(event) }) != 0
        }
    } else {
        false
    };
    WINDOWS_HOST_SIGNAL_HANDLERS_IN_FLIGHT.fetch_sub(1, Ordering::SeqCst);
    if handled { 1 } else { 0 }
}

#[cfg(all(feature = "ctrlc", windows))]
fn windows_host_signal_bit(control: u32) -> Option<u32> {
    match control {
        CTRL_C_EVENT => Some(1 << 0),
        CTRL_CLOSE_EVENT | CTRL_SHUTDOWN_EVENT => Some(1 << 1),
        CTRL_BREAK_EVENT => Some(1 << 2),
        CTRL_LOGOFF_EVENT => Some(1 << 3),
        _ => None,
    }
}

#[cfg(all(feature = "ctrlc", windows))]
fn deliver_windows_signal_mask(
    mask: u32,
    controller: &TaskSignalController,
) -> Result<(), (Signal, TaskSignalError)> {
    for (bit, signal) in WINDOWS_GUEST_SIGNALS {
        if mask & bit != 0 {
            controller
                .send_signal(signal)
                .map_err(|source| (signal, source))?;
        }
    }
    Ok(())
}

#[cfg(all(feature = "ctrlc", windows))]
fn route_windows_signal_mask(mask: u32, route: &Arc<Mutex<WindowsHostSignalRoute>>) {
    if mask == 0 {
        return;
    }
    let target = {
        let mut route = lock_windows_signal_route(route);
        match &route.target {
            Some(target) => Some(target.clone()),
            None => {
                route.buffered |= mask;
                None
            }
        }
    };
    if let Some(target) = target
        && let Err((signal, error)) = deliver_windows_signal_mask(mask, &target)
    {
        tracing::warn!(?signal, %error, "failed to forward Windows host lifecycle event");
    }
}

#[cfg(all(feature = "ctrlc", windows))]
fn windows_host_signal_forwarder(event: HANDLE, route: Arc<Mutex<WindowsHostSignalRoute>>) {
    loop {
        let wait = unsafe { WaitForSingleObject(event, INFINITE) };
        if wait != WAIT_OBJECT_0 {
            tracing::error!(
                error = %io::Error::last_os_error(),
                wait,
                "Windows host lifecycle event wait failed"
            );
            return;
        }
        route_windows_signal_mask(
            WINDOWS_HOST_SIGNAL_PENDING.swap(0, Ordering::AcqRel),
            &route,
        );
        if lock_windows_signal_route(&route).stopping {
            route_windows_signal_mask(
                WINDOWS_HOST_SIGNAL_PENDING.swap(0, Ordering::AcqRel),
                &route,
            );
            return;
        }
    }
}

#[cfg(all(feature = "ctrlc", windows))]
fn wake_windows_signal_forwarder(event: HANDLE) {
    unsafe { SetEvent(event) };
}

#[cfg(all(feature = "ctrlc", windows))]
fn lock_windows_signal_route(
    route: &Mutex<WindowsHostSignalRoute>,
) -> std::sync::MutexGuard<'_, WindowsHostSignalRoute> {
    route
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::os::task::signal::SignalHandlerAbi;
    #[cfg(all(feature = "ctrlc", target_os = "linux", not(target_arch = "wasm32")))]
    use std::time::Instant;
    use std::{sync::mpsc, time::Duration};

    #[derive(Debug)]
    struct RecordingSignalHandler {
        sender: mpsc::Sender<u8>,
    }

    impl SignalHandlerAbi for RecordingSignalHandler {
        fn signal(&self, signal: u8) -> Result<(), SignalDeliveryError> {
            self.sender.send(signal).map_err(|_| SignalDeliveryError)
        }
    }

    fn status_and_signals() -> (OwnedTaskStatus, mpsc::Receiver<u8>, TaskJoinHandle) {
        let (sender, receiver) = mpsc::channel();
        let mut status = OwnedTaskStatus::default();
        status.set_signal_handler(Arc::new(RecordingSignalHandler { sender }));
        let handle = status.handle();
        (status, receiver, handle)
    }

    #[test]
    fn direct_signal_controller_is_platform_neutral_and_rejects_finished_tasks() {
        let (status, recorded, handle) = status_and_signals();
        let controller = handle.signal_controller();
        for signal in [
            Signal::Sigint,
            Signal::Sigterm,
            Signal::Sigquit,
            Signal::Sighup,
        ] {
            controller.send_signal(signal).unwrap();
            assert_eq!(
                recorded.recv_timeout(Duration::from_secs(1)).unwrap(),
                signal.to_native() as u8
            );
        }
        status.set_finished(Ok(Errno::Success.into()));
        assert!(matches!(
            controller.send_signal(Signal::Sigterm),
            Err(TaskSignalError::Terminated)
        ));
    }

    #[cfg(all(feature = "ctrlc", windows))]
    #[test]
    fn windows_console_events_have_explicit_wasi_mappings() {
        assert_eq!(windows_host_signal_bit(CTRL_C_EVENT), Some(1 << 0));
        assert_eq!(windows_host_signal_bit(CTRL_CLOSE_EVENT), Some(1 << 1));
        assert_eq!(windows_host_signal_bit(CTRL_SHUTDOWN_EVENT), Some(1 << 1));
        assert_eq!(windows_host_signal_bit(CTRL_BREAK_EVENT), Some(1 << 2));
        assert_eq!(windows_host_signal_bit(CTRL_LOGOFF_EVENT), Some(1 << 3));
        assert_eq!(windows_host_signal_bit(u32::MAX), None);
    }

    #[cfg(all(feature = "ctrlc", target_os = "linux", not(target_arch = "wasm32")))]
    static PREVIOUS_HUP_COUNT: AtomicUsize = AtomicUsize::new(0);

    #[cfg(all(feature = "ctrlc", target_os = "linux", not(target_arch = "wasm32")))]
    extern "C" fn previous_hup_handler(_: libc::c_int) {
        PREVIOUS_HUP_COUNT.fetch_add(1, Ordering::SeqCst);
    }

    #[cfg(all(feature = "ctrlc", target_os = "linux", not(target_arch = "wasm32")))]
    fn wait_until(description: &str, predicate: impl Fn() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(2);
        while !predicate() {
            assert!(
                Instant::now() < deadline,
                "timed out waiting for {description}"
            );
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    #[cfg(all(feature = "ctrlc", target_os = "linux", not(target_arch = "wasm32")))]
    fn run_unix_supervisor_child() {
        PREVIOUS_HUP_COUNT.store(0, Ordering::SeqCst);
        let mut previous_hup = MaybeUninit::<libc::sigaction>::uninit();
        let mut custom_hup = unsafe { std::mem::zeroed::<libc::sigaction>() };
        custom_hup.sa_sigaction = previous_hup_handler as *const () as usize;
        custom_hup.sa_flags = libc::SA_RESTART;
        assert_eq!(unsafe { libc::sigemptyset(&mut custom_hup.sa_mask) }, 0);
        assert_eq!(
            unsafe { libc::sigaction(libc::SIGHUP, &custom_hup, previous_hup.as_mut_ptr()) },
            0
        );
        let previous_hup = unsafe { previous_hup.assume_init() };
        let mut expected_custom_hup = MaybeUninit::<libc::sigaction>::uninit();
        assert_eq!(
            unsafe {
                libc::sigaction(
                    libc::SIGHUP,
                    std::ptr::null(),
                    expected_custom_hup.as_mut_ptr(),
                )
            },
            0
        );
        let expected_custom_hup = unsafe { expected_custom_hup.assume_init() };

        // Force a failure after one successful sigaction and prove the setup
        // guard restores the first disposition and releases exclusivity.
        assert!(matches!(
            UnixHostLifecycleSupervisor::install_signals(&[libc::SIGHUP, -1]),
            Err(UnixHostLifecycleError::Sigaction { signal: -1, .. })
        ));
        assert!(!UNIX_HOST_SIGNAL_OWNER_ACTIVE.load(Ordering::Acquire));
        assert_eq!(unsafe { libc::kill(libc::getpid(), libc::SIGHUP) }, 0);
        wait_until("partial-install rollback handler", || {
            PREVIOUS_HUP_COUNT.load(Ordering::SeqCst) == 1
        });

        let supervisor = UnixHostLifecycleSupervisor::install().unwrap();
        assert!(matches!(
            UnixHostLifecycleSupervisor::install(),
            Err(UnixHostLifecycleError::AlreadyOwned)
        ));
        let (status, recorded, handle) = status_and_signals();

        // Capture SIGTERM before the root task exists, and require it to be in
        // the supervisor's pre-bind buffer before binding.
        assert_eq!(unsafe { libc::kill(libc::getpid(), libc::SIGTERM) }, 0);
        wait_until("pre-bind SIGTERM buffering", || {
            lock_unix_signal_route(&supervisor.resources.route).buffered & (1 << 1) != 0
        });
        supervisor.bind_task(&handle).unwrap();
        assert!(matches!(
            supervisor.bind_task(&handle),
            Err(UnixHostLifecycleError::AlreadyBound)
        ));
        assert_eq!(
            recorded.recv_timeout(Duration::from_secs(1)).unwrap(),
            Signal::Sigterm.to_native() as u8
        );

        // The host callback must not perturb errno in interrupted code.
        unsafe { unix_errno_location().write(libc::EDOM) };
        unix_host_lifecycle_signal_handler(libc::SIGINT);
        assert_eq!(unsafe { unix_errno_location().read() }, libc::EDOM);
        assert_eq!(
            recorded.recv_timeout(Duration::from_secs(1)).unwrap(),
            Signal::Sigint.to_native() as u8
        );

        for (host, guest) in [
            (libc::SIGQUIT, Signal::Sigquit),
            (libc::SIGHUP, Signal::Sighup),
        ] {
            assert_eq!(unsafe { libc::kill(libc::getpid(), host) }, 0);
            assert_eq!(
                recorded.recv_timeout(Duration::from_secs(1)).unwrap(),
                guest.to_native() as u8
            );
        }
        assert_eq!(PREVIOUS_HUP_COUNT.load(Ordering::SeqCst), 1);

        drop(supervisor);
        assert!(!UNIX_HOST_SIGNAL_OWNER_ACTIVE.load(Ordering::Acquire));
        assert_eq!(unsafe { libc::kill(libc::getpid(), libc::SIGHUP) }, 0);
        wait_until("restored previous SIGHUP disposition", || {
            PREVIOUS_HUP_COUNT.load(Ordering::SeqCst) == 2
        });

        // Repeated ownership cycles must not leak the self-pipe descriptors or
        // leave a forwarder behind. `/proc/self/fd` counts its own directory
        // handle in both measurements, so equality remains deterministic.
        let descriptors_before = std::fs::read_dir("/proc/self/fd").unwrap().count();
        for _ in 0..16 {
            drop(UnixHostLifecycleSupervisor::install().unwrap());
        }
        let descriptors_after = std::fs::read_dir("/proc/self/fd").unwrap().count();
        assert_eq!(descriptors_after, descriptors_before);

        let mut restored_custom_hup = MaybeUninit::<libc::sigaction>::uninit();
        assert_eq!(
            unsafe {
                libc::sigaction(
                    libc::SIGHUP,
                    std::ptr::null(),
                    restored_custom_hup.as_mut_ptr(),
                )
            },
            0
        );
        let restored_custom_hup = unsafe { restored_custom_hup.assume_init() };
        assert_eq!(
            restored_custom_hup.sa_sigaction,
            expected_custom_hup.sa_sigaction
        );
        assert_eq!(restored_custom_hup.sa_flags, expected_custom_hup.sa_flags);
        for signal in [libc::SIGINT, libc::SIGTERM, libc::SIGQUIT, libc::SIGHUP] {
            assert_eq!(
                unsafe { libc::sigismember(&restored_custom_hup.sa_mask, signal) },
                unsafe { libc::sigismember(&expected_custom_hup.sa_mask, signal) }
            );
        }

        assert_eq!(
            unsafe { libc::sigaction(libc::SIGHUP, &previous_hup, std::ptr::null_mut()) },
            0
        );
        drop(status);
    }

    #[cfg(all(feature = "ctrlc", target_os = "linux", not(target_arch = "wasm32")))]
    #[test]
    fn unix_supervisor_real_signals_restore_and_route_exclusively() {
        const CHILD_ENV: &str = "WASMER_SIGNAL_SUPERVISOR_TEST_CHILD";
        if std::env::var_os(CHILD_ENV).is_some() {
            run_unix_supervisor_child();
            return;
        }

        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .arg("os::task::task_join_handle::tests::unix_supervisor_real_signals_restore_and_route_exclusively")
            .arg("--exact")
            .arg("--nocapture")
            .arg("--test-threads=1")
            .env(CHILD_ENV, "1")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "signal supervisor child failed with {}\nstdout:\n{}\nstderr:\n{}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
    }
}
