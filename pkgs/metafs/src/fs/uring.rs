//! Asynchronous syscall layer over `io_uring`.
//!
//! Every thread owns a driver (see [`driver`]); operations are submitted to
//! that thread's ring and completed by the driver's poll task. Syscalls the
//! kernel cannot run through `io_uring` fall back to a blocking tokio task and
//! are marked as such.
//!
//! Operations are `!Send` and pinned to the owning thread. Drive them with
//! [`runtime::Runtime`]: its park hook batches queued submissions and its
//! completion task answers the CQEs.

pub mod driver;
mod op;
pub mod runtime;
pub mod sys;

pub use sys::*;
