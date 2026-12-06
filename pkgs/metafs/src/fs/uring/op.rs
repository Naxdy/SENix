//! A single `io_uring` operation and its completion plumbing.
//!
//! Submission is deferred to the first poll so it happens on whatever thread
//! polls the future (the driver's thread), which keeps the operation `Send`
//! even though the driver itself is an `Rc<RefCell<_>>`.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use io_uring::{cqueue, squeue};

use super::driver::{self, poll_op, remove_op};

/// A completion result, normalized from the kernel's signed return value.
pub struct CqeResult {
    pub result: io::Result<u32>,
}

impl From<cqueue::Entry> for CqeResult {
    fn from(cqe: cqueue::Entry) -> Self {
        let res = cqe.result();
        let result = if res >= 0 {
            Ok(res.unsigned_abs())
        } else {
            Err(io::Error::from_raw_os_error(-res))
        };
        Self { result }
    }
}

/// Stable per-operation data kept alive until the kernel reports completion.
///
/// The driver stores it when the future is dropped before completing, so the
/// kernel cannot write into memory that has already been reclaimed.
pub trait Complete: Send + 'static {
    type Output;

    /// Turn the raw completion into the future's output.
    fn complete(self, cqe: CqeResult) -> Self::Output;
}

/// An operation that has not necessarily reached the ring yet.
pub struct Op<T: Complete> {
    data: Option<T>,
    sqe: Option<squeue::Entry>,
    index: Option<usize>,
}

impl<T: Complete> Op<T> {
    pub(super) const fn new(data: T, sqe: squeue::Entry) -> Self {
        Self {
            data: Some(data),
            sqe: Some(sqe),
            index: None,
        }
    }

    /// Finish the operation without ever reaching the ring.
    fn fail(&mut self, err: io::Error) -> T::Output {
        self.data
            .take()
            .expect("completing an already completed operation")
            .complete(CqeResult { result: Err(err) })
    }

    /// Slab index; only valid once the operation has been submitted.
    pub(super) const fn index(&self) -> usize {
        self.index.expect("operation not submitted")
    }

    pub(super) const fn take_data(&mut self) -> Option<T> {
        self.data.take()
    }
}

impl<T> Future for Op<T>
where
    T: Complete + Unpin,
{
    type Output = T::Output;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();

        let handle = match driver::local() {
            Ok(handle) => handle,
            Err(e) => return Poll::Ready(this.fail(e)),
        };

        if this.index.is_none() {
            let sqe = this
                .sqe
                .take()
                .expect("polling an already submitted operation");
            match handle.submit_op(sqe) {
                Ok(index) => this.index = Some(index),
                Err(e) => return Poll::Ready(this.fail(e)),
            }
        }

        poll_op(&handle, this, cx)
    }
}

impl<T: Complete> Drop for Op<T> {
    fn drop(&mut self) {
        let (Some(index), Some(data)) = (self.index, self.data.take()) else {
            return;
        };
        if let Ok(handle) = driver::local() {
            remove_op(&handle, index, data);
        }
    }
}
