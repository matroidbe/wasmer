//! OS task management for processes and threads.

pub mod backoff;
pub mod control_plane;
pub mod process;
pub mod signal;
mod task_join_handle;
pub mod thread;

#[allow(unused_imports)]
pub(crate) use process::WasiProcessInner;
pub(crate) use task_join_handle::terminate_and_reap_abandoned_task;
#[cfg(all(feature = "ctrlc", unix))]
pub use task_join_handle::{
    HostLifecycleSupervisor, UnixHostLifecycleError, UnixHostLifecycleSupervisor,
};
#[cfg(all(feature = "ctrlc", windows))]
pub use task_join_handle::{
    HostLifecycleSupervisor, WindowsHostLifecycleError, WindowsHostLifecycleSupervisor,
};
pub use task_join_handle::{
    OwnedTaskStatus, TaskJoinHandle, TaskSignalController, TaskSignalError, TaskStatus,
    TaskTerminatedError, VirtualTaskHandle,
};
