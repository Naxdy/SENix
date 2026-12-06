//! Executor pool for the uring layer.
//!
//! Each `Runtime` is a current-thread `LocalRuntime`: operations are `!Send` and
//! pinned to it. SQEs are pushed by the operation futures, and the runtime's
//! park hook flushes the accumulated queue in one `io_uring_enter` whenever the
//! executor runs out of ready work. Submissions therefore batch by scheduler
//! idleness instead of costing one enter each.
//!
//! The pool runs one runtime per available CPU and hands work to whichever
//! worker takes it from a shared queue; each runtime drives its own ring and
//! completion task.

use std::future::Future;
use std::io;
use std::num::NonZero;
use std::pin::Pin;
use std::sync::Arc;
use std::thread::{self, JoinHandle};

use async_channel::{Receiver, Sender};
use dashmap::DashMap;
use fuser::{Errno, RequestId};
use tokio::io::unix::AsyncFd;
use tokio::runtime::{LocalOptions, LocalRuntime};
use tokio::sync::mpsc::{self, UnboundedReceiver, UnboundedSender};
use tokio::sync::oneshot;
use tokio::task::AbortHandle;

use crate::fs::async_fs::{AsyncFs, RequestContext, ResponseInit};

use super::driver::{self, Handle};

pub(crate) type BoxFuture = Pin<Box<dyn Future<Output = ()> + Send>>;

pub(crate) enum Command {
    Task(RequestId, BoxFuture),
}

enum Control {
    Init(
        RequestContext,
        oneshot::Sender<std::result::Result<ResponseInit, Errno>>,
    ),
    Destroy(oneshot::Sender<()>),
}

/// Removes a request from the in-flight map when its task ends, panic
/// included.
struct InFlightGuard {
    in_flight: Arc<DashMap<RequestId, AbortHandle>>,
    id: RequestId,
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        self.in_flight.remove(&self.id);
    }
}

pub struct Runtime {
    runtime: LocalRuntime,
}

impl Runtime {
    /// Create the executor and the driver for the current thread.
    ///
    /// # Errors
    /// Fails if the ring or the runtime cannot be created.
    ///
    /// # Panics
    /// Panics if the ring descriptor cannot be registered with the reactor.
    pub fn new() -> io::Result<Self> {
        let driver = driver::local()?;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .max_blocking_threads(128)
            .thread_stack_size(512 * 1024)
            .on_thread_park(|| {
                // The park hook cannot propagate; a failed flush is retried on
                // the next park (the SQEs stay queued).
                let _ = driver::flush_local();
            })
            .build_local(LocalOptions::default())?;

        let entered = runtime.enter();
        // SAFETY: the `Handle` owns the descriptor for the registration's
        // lifetime.
        let wake = unsafe { AsyncFd::register(driver) }.expect("registering the ring fd");
        runtime.spawn_local(drive_wakes(wake));
        drop(entered);

        Ok(Self { runtime })
    }

    /// Run `future` to completion, driving submissions and completions.
    ///
    /// # Panics
    /// Propagates a panic from `future`.
    pub fn block_on<F: Future>(&self, future: F) -> F::Output {
        self.runtime.block_on(future)
    }
}

/// Wait for completions to become readable and dispatch them.
///
/// The future holds the `Rc` driver handle; making it `Send` would need a lock.
#[allow(clippy::future_not_send)]
async fn drive_wakes(driver: AsyncFd<Handle>) {
    loop {
        let mut guard = driver.readable().await.expect("waiting for ring readiness");
        guard.get_inner().dispatch();
        guard.clear_ready();
    }
}

/// One executor plus its private control channel.
struct Worker {
    control: UnboundedSender<Control>,
    thread: JoinHandle<()>,
}

pub(crate) struct RuntimePool {
    workers: Vec<Worker>,
    work: Sender<Command>,
}

impl RuntimePool {
    /// Start `thread_parallelism` workers around `inner`.
    ///
    /// # Errors
    /// Fails if a runtime or its thread cannot be created.
    ///
    /// # Panics
    /// Panics only if the platform reports zero as its parallelism, which
    /// [`NonZero`] rules out.
    pub fn new<T: AsyncFs + 'static>(inner: &Arc<T>) -> io::Result<Self> {
        let count = thread::available_parallelism().map_or(1usize, NonZero::get);
        let in_flight: Arc<DashMap<RequestId, AbortHandle>> = Arc::default();
        let (work, work_rx) = async_channel::unbounded();
        let mut workers = Vec::with_capacity(count);

        for index in 0..count {
            let (control, control_rx) = mpsc::unbounded_channel();
            let (ready, ready_rx) = oneshot::channel();
            let thread_inner = Arc::clone(inner);
            let thread_in_flight = Arc::clone(&in_flight);
            let thread_work = work_rx.clone();
            let thread = thread::Builder::new()
                .name(format!("metafs-async-{index}"))
                .spawn(move || {
                    worker(
                        control_rx,
                        thread_work,
                        thread_inner,
                        thread_in_flight,
                        ready,
                    );
                })?;
            match ready_rx.blocking_recv() {
                Ok(Ok(())) => {}
                Ok(Err(e)) => return Err(e),
                Err(_) => return Err(io::Error::from_raw_os_error(libc::EIO)),
            }
            workers.push(Worker { control, thread });
        }

        Ok(Self { workers, work })
    }

    /// Forward a command to whichever worker is next to receive.
    ///
    /// # Errors
    /// Fails once every worker has gone away.
    pub(crate) fn send(&self, command: Command) -> io::Result<()> {
        self.work
            .try_send(command)
            .map_err(|_| io::Error::from_raw_os_error(libc::EIO))
    }

    /// Initialize every worker and report the capabilities once.
    ///
    /// # Errors
    /// Fails if any worker cannot be reached or rejects the init.
    pub fn init(&self, context: RequestContext) -> io::Result<ResponseInit> {
        let mut waits = Vec::with_capacity(self.workers.len());
        for worker in &self.workers {
            let (reply, wait) = oneshot::channel();
            worker
                .control
                .send(Control::Init(context, reply))
                .map_err(|_| io::Error::from_raw_os_error(libc::EIO))?;
            waits.push(wait);
        }

        let mut response = None;
        let mut error = None;
        for wait in waits {
            match wait.blocking_recv().unwrap_or(Err(Errno::EIO)) {
                Ok(result) => {
                    response.get_or_insert(result);
                }
                Err(e) => {
                    error.get_or_insert(e);
                }
            }
        }
        error.map_or_else(
            || response.ok_or_else(|| io::Error::from_raw_os_error(libc::EIO)),
            |e| Err(io::Error::from_raw_os_error(e.into())),
        )
    }

    /// Abort the in-flight requests of every worker and stop them.
    pub fn destroy(&mut self) {
        let mut waits = Vec::with_capacity(self.workers.len());
        for worker in &self.workers {
            let (reply, wait) = oneshot::channel();
            if worker.control.send(Control::Destroy(reply)).is_ok() {
                waits.push(wait);
            }
        }
        for wait in waits {
            let _ = wait.blocking_recv();
        }
        for worker in self.workers.drain(..) {
            let _ = worker.thread.join();
        }
    }
}

impl Drop for RuntimePool {
    fn drop(&mut self) {
        if !self.workers.is_empty() {
            self.destroy();
        }
    }
}

/// One executor thread: builds its runtime, then serves commands until
/// destroyed.
fn worker<T: AsyncFs + 'static>(
    mut control: UnboundedReceiver<Control>,
    work: Receiver<Command>,
    inner: Arc<T>,
    in_flight: Arc<DashMap<RequestId, AbortHandle>>,
    ready: oneshot::Sender<io::Result<()>>,
) {
    let runtime = match Runtime::new() {
        Ok(runtime) => runtime,
        Err(e) => {
            let _ = ready.send(Err(e));
            return;
        }
    };
    let _ = ready.send(Ok(()));

    runtime.block_on(async move {
        loop {
            tokio::select! {
                message = control.recv() => match message {
                    Some(Control::Init(context, reply)) => {
                        let _ = reply.send(inner.init(context).await);
                    }
                    Some(Control::Destroy(reply)) => {
                        for entry in in_flight.iter() {
                            entry.abort();
                        }
                        inner.destroy().await;
                        let _ = reply.send(());
                        break;
                    }
                    None => break,
                },
                message = work.recv() => match message {
                    Ok(Command::Task(id, future)) => {
                        let task_in_flight = Arc::clone(&in_flight);
                        // Insert the handle before the task can finish; a late
                        // insert would otherwise race the guard's removal.
                        let handle = tokio::task::spawn_local(async move {
                            let _guard = InFlightGuard {
                                in_flight: task_in_flight,
                                id,
                            };
                            future.await;
                        });
                        in_flight.insert(id, handle.abort_handle());
                    }
                    Err(_) => break,
                },
            }
        }
    });
}
