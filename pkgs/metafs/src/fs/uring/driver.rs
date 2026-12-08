//! Thread-local `io_uring` driver: submits operations, tracks their lifecycle,
//! dispatches completions, and cancels whatever is still in flight on drop.
//!
//! Every thread gets its own driver on first use. Operations hold a strong
//! reference so the driver outlives them; polling and completion both run on
//! that thread, so the driver needs only a `RefCell` and no locking.

use std::cell::RefCell;
use std::io;
use std::mem;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, RawFd};
use std::rc::Rc;
use std::task::{Context, Poll, Waker};

use io_uring::opcode::AsyncCancel;
use io_uring::{IoUring, cqueue, squeue};
use slab::Slab;

use super::op::{Complete, CqeResult, Op};

/// `user_data` marker for completion entries produced by `AsyncCancel`.
const CANCEL_TAG: u64 = u64::MAX;

/// Ring size. The daemon has a bounded number of concurrent requests, so a
/// modest ring is enough; the submit path flushes when it fills.
const ENTRIES: u32 = 256;

enum Lifecycle {
    /// Submitted and in flight.
    Submitted,
    /// A future is waiting for the completion.
    Waiting(Waker),
    /// The future is gone; the kernel may still complete (and write into the
    /// operation's data), so the data is kept until the CQE arrives.
    Ignored(Box<dyn std::any::Any + Send>),
    /// The completion arrived before the future was polled.
    Completed(cqueue::Entry),
}

pub struct Driver {
    ring: IoUring,
    lifecycle: Slab<Lifecycle>,
}

/// Per-thread access to a thread-local driver.
///
/// `Rc<RefCell<_>>`: every operation is created, polled, and completed on the
/// thread that owns the driver, so no cross-thread synchronization is needed.
#[derive(Clone)]
pub struct Handle(Rc<RefCell<Driver>>);

impl Driver {
    fn new() -> io::Result<Self> {
        Ok(Self {
            ring: IoUring::new(ENTRIES)?,
            lifecycle: Slab::with_capacity(64),
        })
    }

    /// Flush pending submissions, dispatching completions of already-finished
    /// operations if the submission queue is full (`EBUSY`).
    fn submit(&mut self) -> io::Result<()> {
        loop {
            match self.ring.submit() {
                Ok(_) => {
                    self.ring.submission().sync();
                    return Ok(());
                }
                Err(ref e) if e.raw_os_error() == Some(libc::EBUSY) => self.dispatch(),
                Err(e) if e.raw_os_error() == Some(libc::EINTR) => {}
                Err(e) => return Err(e),
            }
        }
    }

    fn dispatch(&mut self) {
        // `completion` borrows `ring`; `lifecycle` is a disjoint field, so the
        // completion handler can take it without collecting into a `Vec`.
        let mut completion = self.ring.completion();
        completion.sync();
        for cqe in &mut completion {
            if cqe.user_data() == CANCEL_TAG {
                continue;
            }
            complete(
                &mut self.lifecycle,
                usize::try_from(cqe.user_data()).unwrap_or(usize::MAX),
                cqe,
            );
        }
    }

    fn submit_op(&mut self, sqe: squeue::Entry) -> io::Result<usize> {
        let index = self.lifecycle.insert(Lifecycle::Submitted);
        let sqe = sqe.user_data(index as u64);
        while unsafe { self.ring.submission().push(&sqe).is_err() } {
            self.submit()?;
        }
        Ok(index)
    }

    fn cancel(&mut self, index: usize) {
        let sqe = AsyncCancel::new(index as u64).build().user_data(CANCEL_TAG);
        while unsafe { self.ring.submission().push(&sqe) }.is_err() {
            let _ = self.submit();
        }
    }
}

/// Record a CQE in the lifecycle slab, waking a waiting future.
///
/// Takes the slab rather than the driver so it can run while the completion
/// queue borrows the ring.
fn complete(lifecycle: &mut Slab<Lifecycle>, index: usize, cqe: cqueue::Entry) {
    let Some(slot) = lifecycle.get_mut(index) else {
        return;
    };
    match mem::replace(slot, Lifecycle::Submitted) {
        Lifecycle::Waiting(waker) => {
            lifecycle[index] = Lifecycle::Completed(cqe);
            waker.wake();
        }
        Lifecycle::Submitted => {
            lifecycle[index] = Lifecycle::Completed(cqe);
        }
        Lifecycle::Ignored(_) => {
            // Data dropped with the state; nothing awaits this completion.
            lifecycle.remove(index);
        }
        Lifecycle::Completed(_) => {
            // A second CQE for a single-shot op: keep the newest.
            lifecycle[index] = Lifecycle::Completed(cqe);
        }
    }
}

impl Handle {
    fn new() -> io::Result<Self> {
        Ok(Self(Rc::new(RefCell::new(Driver::new()?))))
    }

    pub(crate) fn dispatch(&self) {
        self.0.borrow_mut().dispatch();
    }

    /// Flush queued SQEs to the kernel in one `io_uring_enter`.
    ///
    /// # Errors
    /// Propagates a failed `io_uring_enter`.
    pub fn flush(&self) -> io::Result<()> {
        self.0.borrow_mut().submit()
    }
    pub(super) fn submit_op(&self, sqe: squeue::Entry) -> io::Result<usize> {
        self.0.borrow_mut().submit_op(sqe)
    }
}

impl AsRawFd for Handle {
    fn as_raw_fd(&self) -> RawFd {
        self.0.borrow().ring.as_raw_fd()
    }
}

impl AsFd for Handle {
    fn as_fd(&self) -> BorrowedFd<'_> {
        let raw = self.as_raw_fd();
        // SAFETY: the ring owns the descriptor for as long as the handle lives.
        unsafe { BorrowedFd::borrow_raw(raw) }
    }
}

thread_local! {
    static DRIVER: RefCell<Option<Handle>> = const { RefCell::new(None) };
}

/// The current thread's driver, created on first use.
///
/// # Errors
/// Fails if the ring cannot be created.
///
/// # Panics
/// Panics only if the slot it just filled is empty, which is unreachable.
pub fn local() -> io::Result<Handle> {
    DRIVER.with(|slot| {
        let mut slot = slot.borrow_mut();
        if slot.is_none() {
            *slot = Some(Handle::new()?);
        }
        Ok(slot.as_ref().expect("just initialized").clone())
    })
}

/// Build a lazy operation; it enters the ring on first poll, on the polling
/// thread.
///
/// # Errors
/// Currently infallible; the signature leaves room for eager validation.
pub fn submit<T: Complete>(
    mut data: T,
    make_sqe: impl FnOnce(&mut T) -> squeue::Entry,
) -> io::Result<Op<T>> {
    let sqe = make_sqe(&mut data);
    Ok(Op::new(data, sqe))
}

pub(super) fn poll_op<T: Complete + Unpin>(
    driver: &Handle,
    op: &mut Op<T>,
    cx: &Context<'_>,
) -> Poll<T::Output> {
    let mut driver = driver.0.borrow_mut();
    let state = match driver.lifecycle.get_mut(op.index()) {
        Some(state) => mem::replace(state, Lifecycle::Submitted),
        None => {
            return Poll::Ready(
                op.take_data()
                    .expect("polling a completed operation")
                    .complete(CqeResult {
                        result: Err(io::Error::from_raw_os_error(libc::ECANCELED)),
                    }),
            );
        }
    };

    match state {
        Lifecycle::Submitted => {
            *driver.lifecycle.get_mut(op.index()).expect("just replaced") =
                Lifecycle::Waiting(cx.waker().clone());
            Poll::Pending
        }
        Lifecycle::Waiting(waker) => {
            *driver.lifecycle.get_mut(op.index()).expect("just replaced") =
                if waker.will_wake(cx.waker()) {
                    Lifecycle::Waiting(waker)
                } else {
                    Lifecycle::Waiting(cx.waker().clone())
                };
            Poll::Pending
        }
        Lifecycle::Completed(cqe) => {
            driver.lifecycle.remove(op.index());
            Poll::Ready(
                op.take_data()
                    .expect("completion without operation data")
                    .complete(cqe.into()),
            )
        }
        Lifecycle::Ignored(_) => unreachable!("ignored operation was polled"),
    }
}

pub(super) fn remove_op<T: Complete>(driver: &Handle, index: usize, data: T) {
    let mut driver = driver.0.borrow_mut();
    let Some(state) = driver.lifecycle.get_mut(index) else {
        return;
    };
    let state = mem::replace(state, Lifecycle::Submitted);
    match state {
        Lifecycle::Submitted | Lifecycle::Waiting(_) => {
            *driver.lifecycle.get_mut(index).expect("just replaced") =
                Lifecycle::Ignored(Box::new(data));
            driver.cancel(index);
        }
        Lifecycle::Completed(_) => {
            driver.lifecycle.remove(index);
        }
        Lifecycle::Ignored(_) => unreachable!("removing an ignored operation"),
    }
}

impl Drop for Driver {
    fn drop(&mut self) {
        while !self.ring.submission().is_empty() {
            if self.submit().is_err() {
                return;
            }
        }

        // Mark everything cancelable as ignored, then cancel it.
        let indices: Vec<usize> = self.lifecycle.iter().map(|(index, _)| index).collect();
        for index in indices {
            let state = mem::replace(&mut self.lifecycle[index], Lifecycle::Submitted);
            match state {
                Lifecycle::Completed(..) => {
                    self.lifecycle[index] = state;
                }
                other => {
                    self.lifecycle[index] = Lifecycle::Ignored(match other {
                        Lifecycle::Ignored(data) => data,
                        _ => Box::new(()),
                    });
                    self.cancel(index);
                }
            }
        }

        // Wait for every outstanding operation to complete.
        loop {
            if self.lifecycle.is_empty() {
                break;
            }
            let pending = self
                .lifecycle
                .iter()
                .any(|(_, state)| matches!(state, Lifecycle::Ignored(_)));
            if pending {
                let _ = self.ring.submit_and_wait(1);
                self.dispatch();
            } else {
                let completed: Vec<usize> = self
                    .lifecycle
                    .iter()
                    .filter(|(_, state)| matches!(state, Lifecycle::Completed(_)))
                    .map(|(index, _)| index)
                    .collect();
                for index in completed {
                    self.lifecycle.remove(index);
                }
            }
        }
    }
}

/// Flush the current thread's queued submissions. Used from the runtime's park
/// hook; a missing driver (nothing was ever submitted) is a no-op.
///
/// Completions that are already available are drained immediately, so the
/// executor does not have to take another wake-up round trip to poll them.
pub(crate) fn flush_local_and_dispatch() -> io::Result<()> {
    DRIVER.with(|slot| {
        let slot = slot.borrow();
        let Some(handle) = slot.as_ref() else {
            return Ok(());
        };
        handle.flush()?;
        handle.dispatch();
        Ok(())
    })
}
