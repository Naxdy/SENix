//! Syscalls the kernel cannot execute through `io_uring` yet. They run on a
//! blocking task; the descriptor stays open because the caller borrows it for
//! the duration of the returned future.
//!
//! Blocking is required even though the calls are cheap: some of them can
//! re-enter metafs through a bind mount (e.g. the Nix daemon's sandbox store
//! bind), so running them inline on the executor would stall the request that
//! has to answer their nested FUSE call.

// These just return `io::Result` and are self-explanatory.
#![allow(clippy::missing_errors_doc)]

use std::ffi::OsString;
use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd};
use std::path::{Path, PathBuf};

use nix::fcntl::AtFlags;
use nix::sys::stat::{FchmodatFlags, Mode, SFlag, UtimensatFlags};
use nix::sys::statvfs::Statvfs;
use nix::sys::time::TimeSpec;
use nix::unistd::{AccessFlags, Gid, Uid};

async fn run<T, F>(body: F) -> io::Result<T>
where
    T: Send + 'static,
    F: FnOnce() -> io::Result<T> + Send + 'static,
{
    tokio::task::spawn_blocking(body).await.unwrap_or_else(|e| {
        log::error!("uring: blocking fallback failed: {e}");
        Err(io::Error::from_raw_os_error(libc::EIO))
    })
}

/// Descriptor rebuilt inside the blocking closure from a raw number.
///
/// # Safety
/// The caller must keep the original descriptor open for the future's lifetime.
const unsafe fn borrowed(raw: i32) -> BorrowedFd<'static> {
    // SAFETY: upheld by the caller.
    unsafe { BorrowedFd::borrow_raw(raw) }
}

fn path(path: &Path) -> PathBuf {
    path.to_path_buf()
}

/// `mknodat(2)`.
pub async fn mknodat(
    dirfd: &(impl AsFd + Sync),
    name: &Path,
    kind: SFlag,
    mode: Mode,
    dev: u64,
) -> io::Result<()> {
    let dirfd = dirfd.as_fd().as_raw_fd();
    let name = path(name);
    run(move || {
        nix::sys::stat::mknodat(unsafe { borrowed(dirfd) }, &name, kind, mode, dev)
            .map_err(Into::into)
    })
    .await
}

/// `mkfifoat(2)`.
pub async fn mkfifoat(dirfd: &(impl AsFd + Sync), name: &Path, mode: Mode) -> io::Result<()> {
    let dirfd = dirfd.as_fd().as_raw_fd();
    let name = path(name);
    run(move || nix::unistd::mkfifoat(unsafe { borrowed(dirfd) }, &name, mode).map_err(Into::into))
        .await
}

/// `readlinkat(2)`.
pub async fn readlinkat(dirfd: &(impl AsFd + Sync), name: &Path) -> io::Result<OsString> {
    let dirfd = dirfd.as_fd().as_raw_fd();
    let name = path(name);
    run(move || nix::fcntl::readlinkat(unsafe { borrowed(dirfd) }, &name).map_err(Into::into)).await
}

/// `fchmodat(2)`.
pub async fn fchmodat(
    dirfd: &(impl AsFd + Sync),
    name: &Path,
    mode: Mode,
    flags: FchmodatFlags,
) -> io::Result<()> {
    let dirfd = dirfd.as_fd().as_raw_fd();
    let name = path(name);
    run(move || {
        nix::sys::stat::fchmodat(unsafe { borrowed(dirfd) }, &name, mode, flags).map_err(Into::into)
    })
    .await
}

/// `fchownat(2)`.
pub async fn fchownat(
    dirfd: &(impl AsFd + Sync),
    name: &Path,
    owner: Option<Uid>,
    group: Option<Gid>,
    flags: AtFlags,
) -> io::Result<()> {
    let dirfd = dirfd.as_fd().as_raw_fd();
    let name = path(name);
    run(move || {
        nix::unistd::fchownat(unsafe { borrowed(dirfd) }, &name, owner, group, flags)
            .map_err(Into::into)
    })
    .await
}

/// `utimensat(2)`.
pub async fn utimensat(
    dirfd: &(impl AsFd + Sync),
    name: &Path,
    atime: TimeSpec,
    mtime: TimeSpec,
    flags: UtimensatFlags,
) -> io::Result<()> {
    let dirfd = dirfd.as_fd().as_raw_fd();
    let name = path(name);
    run(move || {
        nix::sys::stat::utimensat(unsafe { borrowed(dirfd) }, &name, &atime, &mtime, flags)
            .map_err(Into::into)
    })
    .await
}

/// `faccessat(2)`.
pub async fn faccessat(
    dirfd: &(impl AsFd + Sync),
    name: &Path,
    flags: AccessFlags,
    at_flags: AtFlags,
) -> io::Result<()> {
    let dirfd = dirfd.as_fd().as_raw_fd();
    let name = path(name);
    run(move || {
        nix::unistd::faccessat(unsafe { borrowed(dirfd) }, &name, flags, at_flags)
            .map_err(Into::into)
    })
    .await
}

/// `ftruncate(2)`.
pub async fn ftruncate(fd: &(impl AsFd + Sync), len: u64) -> io::Result<()> {
    let raw = fd.as_fd().as_raw_fd();
    let len = libc::off_t::try_from(len).unwrap_or(libc::off_t::MAX);
    run(move || nix::unistd::ftruncate(unsafe { borrowed(raw) }, len).map_err(Into::into)).await
}

/// `fstatvfs(2)`.
pub async fn fstatvfs(fd: &(impl AsFd + Sync)) -> io::Result<Statvfs> {
    let raw = fd.as_fd().as_raw_fd();
    run(move || nix::sys::statvfs::fstatvfs(unsafe { borrowed(raw) }).map_err(Into::into)).await
}

/// `fchdir(2)`.
pub async fn fchdir(fd: &(impl AsFd + Sync)) -> io::Result<()> {
    let raw = fd.as_fd().as_raw_fd();
    run(move || nix::unistd::fchdir(unsafe { borrowed(raw) }).map_err(Into::into)).await
}
