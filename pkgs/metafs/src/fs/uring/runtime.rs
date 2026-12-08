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
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread::{self, JoinHandle};

use fuser::Errno;
use tokio::io::unix::AsyncFd;
use tokio::runtime::{LocalOptions, LocalRuntime};
use tokio::sync::mpsc::{self, UnboundedReceiver, UnboundedSender};
use tokio::sync::oneshot;

use crate::fs::async_fs::{AsyncFs, RequestContext, ResponseInit};

use super::driver::{self, Handle};

pub(crate) type BoxFuture = Pin<Box<dyn Future<Output = ()> + Send>>;

pub(crate) enum Command {
    Task(BoxFuture),
}

enum Control {
    Init(
        RequestContext,
        oneshot::Sender<std::result::Result<ResponseInit, Errno>>,
    ),
    Destroy(oneshot::Sender<()>),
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
        Self::build(false)
    }

    /// Like [`new`](Self::new), with the time driver enabled for the tests.
    #[doc(hidden)]
    pub fn new_with_timers() -> io::Result<Self> {
        Self::build(true)
    }

    fn build(timers: bool) -> io::Result<Self> {
        let driver = driver::local()?;
        let mut builder = tokio::runtime::Builder::new_current_thread();
        if timers {
            builder.enable_all();
        } else {
            builder.enable_io();
        }
        let runtime = builder
            .max_blocking_threads(128)
            .thread_stack_size(512 * 1024)
            .on_thread_park(|| {
                // It cannot propagate; a failed flush is retried on the next
                // park (the SQEs stay queued).
                let _ = driver::flush_local_and_dispatch();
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
    work: UnboundedSender<Command>,
}

pub(crate) struct RuntimePool {
    workers: Vec<Worker>,
    next: AtomicUsize,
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
        let mut workers = Vec::with_capacity(count);

        for index in 0..count {
            let (control, control_rx) = mpsc::unbounded_channel();
            let (ready, ready_rx) = oneshot::channel();
            let thread_inner = Arc::clone(inner);
            let (work, work_rx) = mpsc::unbounded_channel();
            let thread_work = work_rx;
            let thread = thread::Builder::new()
                .name(format!("metafs-async-{index}"))
                .spawn(move || {
                    worker(control_rx, thread_work, thread_inner, ready);
                })?;
            match ready_rx.blocking_recv() {
                Ok(Ok(())) => {}
                Ok(Err(e)) => return Err(e),
                Err(_) => return Err(io::Error::from_raw_os_error(libc::EIO)),
            }
            workers.push(Worker {
                control,
                work,
                thread,
            });
        }

        Ok(Self {
            workers,
            next: AtomicUsize::new(0),
        })
    }

    /// Forward a command to whichever worker is next to receive.
    ///
    /// # Errors
    /// Fails once every worker has gone away.
    pub(crate) fn send(&self, command: Command) -> io::Result<()> {
        let start = self.next.fetch_add(1, Ordering::Relaxed) % self.workers.len();
        let mut pending = Some(command);
        for offset in 0..self.workers.len() {
            let worker = &self.workers[(start + offset) % self.workers.len()];
            let command = pending.take().expect("command unused");
            match worker.work.send(command) {
                Ok(()) => return Ok(()),
                Err(e) => pending = Some(e.0),
            }
        }
        Err(io::Error::from_raw_os_error(libc::EIO))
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
    mut work: UnboundedReceiver<Command>,
    inner: Arc<T>,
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
                        inner.destroy().await;
                        let _ = reply.send(());
                        break;
                    }
                    None => break,
                },
                message = work.recv() => match message {
                    Some(Command::Task(future)) => {
                        tokio::task::spawn_local(future);
                    }
                    None => break,
                },
            }
        }
    });
}
