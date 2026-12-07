mod auto_restart;
mod cache_purge;
mod cluster_quota;
mod common;
mod docker_labels;
mod exit_mark;

pub use auto_restart::*;
pub use cache_purge::*;
pub use cluster_quota::*;
pub use common::*;
pub use docker_labels::*;
#[cfg(unix)]
pub use exit_mark::DrainShutdownSignalWatch;
pub use exit_mark::{
    ExitMark, ExitMarkService, Mark, abnormal_exit, install_panic_hook,
    is_shutting_down, remove_on_clean_exit, set_shutdown_drain_delay,
    shutdown_drain_delay,
};
#[cfg(test)]
pub(crate) use exit_mark::{
    SHUTDOWN_STATE_TEST_LOCK, set_shutting_down_for_test,
};
