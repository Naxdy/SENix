use std::io;
use std::os::fd::{AsFd, AsRawFd};

use io_uring::opcode::{Fallocate, Fsync, Read, Write};
use io_uring::types::{Fd, FsyncFlags};

use super::super::driver;
use super::super::op::{Complete, CqeResult};
use super::Empty;

struct ReadBuf {
    ptr: *mut u8,
    len: u32,
}

// SAFETY: the buffer is borrowed for the whole in-flight period.
unsafe impl Send for ReadBuf {}

impl Complete for ReadBuf {
    type Output = io::Result<usize>;

    fn complete(self, cqe: CqeResult) -> Self::Output {
        cqe.result.map(|n| n as usize)
    }
}

/// `pread(2)` at `offset`, submitted through `io_uring`.
///
/// The buffer must stay alive until the returned future completes.
///
/// # Errors
/// Propagates the syscall failure.
pub async fn read(fd: &(impl AsFd + Sync), buf: &mut [u8], offset: u64) -> io::Result<usize> {
    let fd = fd.as_fd().as_raw_fd();
    let len = u32::try_from(buf.len()).unwrap_or(u32::MAX);
    driver::submit(
        ReadBuf {
            ptr: buf.as_mut_ptr(),
            len,
        },
        move |data| Read::new(Fd(fd), data.ptr, data.len).offset(offset).build(),
    )?
    .await
}

struct WriteBuf {
    ptr: *const u8,
    len: u32,
}

// SAFETY: the buffer is borrowed for the whole in-flight period.
unsafe impl Send for WriteBuf {}

impl Complete for WriteBuf {
    type Output = io::Result<usize>;

    fn complete(self, cqe: CqeResult) -> Self::Output {
        cqe.result.map(|n| n as usize)
    }
}

/// `pwrite(2)` at `offset`, submitted through `io_uring`.
///
/// The buffer must stay alive until the returned future completes.
///
/// # Errors
/// Propagates the syscall failure.
pub async fn write(fd: &(impl AsFd + Sync), buf: &[u8], offset: u64) -> io::Result<usize> {
    let fd = fd.as_fd().as_raw_fd();
    let len = u32::try_from(buf.len()).unwrap_or(u32::MAX);
    driver::submit(
        WriteBuf {
            ptr: buf.as_ptr(),
            len,
        },
        move |data| {
            Write::new(Fd(fd), data.ptr, data.len)
                .offset(offset)
                .build()
        },
    )?
    .await
}

/// Write all of `buf` at `offset`, looping over short writes.
///
/// # Errors
/// Propagates the syscall failure.
pub async fn write_all_at(fd: &(impl AsFd + Sync), buf: &[u8], mut offset: u64) -> io::Result<()> {
    let mut written = 0;
    while written < buf.len() {
        match write(fd, &buf[written..], offset).await {
            Ok(0) => return Err(io::Error::from(io::ErrorKind::WriteZero)),
            Ok(n) => {
                written += n;
                offset += n as u64;
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// `fsync(2)`, submitted through `io_uring`.
///
/// `datasync` selects `fdatasync(2)` semantics.
///
/// # Errors
/// Propagates the syscall failure.
pub async fn fsync(fd: &(impl AsFd + Sync), datasync: bool) -> io::Result<()> {
    let fd = fd.as_fd().as_raw_fd();
    let flags = if datasync {
        FsyncFlags::DATASYNC
    } else {
        FsyncFlags::empty()
    };
    driver::submit(Empty, move |_| Fsync::new(Fd(fd)).flags(flags).build())?.await
}

/// `fallocate(2)`, submitted through `io_uring`.
///
/// # Errors
/// Propagates the syscall failure.
pub async fn fallocate(
    fd: &(impl AsFd + Sync),
    mode: i32,
    offset: u64,
    len: u64,
) -> io::Result<()> {
    let fd = fd.as_fd().as_raw_fd();
    driver::submit(Empty, move |_| {
        Fallocate::new(Fd(fd), len)
            .offset(offset)
            .mode(mode)
            .build()
    })?
    .await
}
