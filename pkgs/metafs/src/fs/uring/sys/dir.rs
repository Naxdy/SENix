use std::ffi::CString;
use std::io;
use std::os::fd::{AsFd, AsRawFd};
use std::path::Path;

use io_uring::opcode::{LinkAt, MkDirAt, RenameAt, SymlinkAt, UnlinkAt};
use io_uring::types::Fd;
use nix::fcntl::AtFlags;
use nix::sys::stat::Mode;
use nix::unistd::UnlinkatFlags;

use super::super::driver;
use super::super::op::{Complete, CqeResult};
use super::cstr;

struct One {
    path: CString,
}

impl Complete for One {
    type Output = io::Result<()>;

    fn complete(self, cqe: CqeResult) -> Self::Output {
        cqe.result.map(|_| ())
    }
}

/// `mkdirat(2)`, submitted through `io_uring`.
///
/// # Errors
/// Propagates the syscall failure.
pub async fn mkdirat(dirfd: &(impl AsFd + Sync), path: &Path, mode: Mode) -> io::Result<()> {
    let dirfd = dirfd.as_fd().as_raw_fd();
    let mode = mode.bits();
    driver::submit(One { path: cstr(path)? }, move |data| {
        MkDirAt::new(Fd(dirfd), data.path.as_ptr())
            .mode(mode)
            .build()
    })?
    .await
}

/// `unlinkat(2)`, submitted through `io_uring`.
///
/// # Errors
/// Propagates the syscall failure.
pub async fn unlinkat(
    dirfd: &(impl AsFd + Sync),
    path: &Path,
    flags: UnlinkatFlags,
) -> io::Result<()> {
    let dirfd = dirfd.as_fd().as_raw_fd();
    let flags = match flags {
        UnlinkatFlags::RemoveDir => AtFlags::AT_REMOVEDIR.bits(),
        UnlinkatFlags::NoRemoveDir => 0,
    };
    driver::submit(One { path: cstr(path)? }, move |data| {
        UnlinkAt::new(Fd(dirfd), data.path.as_ptr())
            .flags(flags)
            .build()
    })?
    .await
}

struct Symlink {
    target: CString,
    link: CString,
}

impl Complete for Symlink {
    type Output = io::Result<()>;

    fn complete(self, cqe: CqeResult) -> Self::Output {
        cqe.result.map(|_| ())
    }
}

/// `symlinkat(2)`, submitted through `io_uring`.
///
/// # Errors
/// Propagates the syscall failure.
pub async fn symlinkat(target: &Path, dirfd: &(impl AsFd + Sync), link: &Path) -> io::Result<()> {
    let dirfd = dirfd.as_fd().as_raw_fd();
    driver::submit(
        Symlink {
            target: cstr(target)?,
            link: cstr(link)?,
        },
        move |data| SymlinkAt::new(Fd(dirfd), data.target.as_ptr(), data.link.as_ptr()).build(),
    )?
    .await
}

struct Link {
    old: CString,
    new: CString,
}

impl Complete for Link {
    type Output = io::Result<()>;

    fn complete(self, cqe: CqeResult) -> Self::Output {
        cqe.result.map(|_| ())
    }
}

/// `linkat(2)`, submitted through `io_uring`.
///
/// # Errors
/// Propagates the syscall failure.
pub async fn linkat(
    olddirfd: &(impl AsFd + Sync),
    oldpath: &Path,
    newdirfd: &(impl AsFd + Sync),
    newpath: &Path,
    flags: AtFlags,
) -> io::Result<()> {
    let olddirfd = olddirfd.as_fd().as_raw_fd();
    let newdirfd = newdirfd.as_fd().as_raw_fd();
    let flags = flags.bits();
    driver::submit(
        Link {
            old: cstr(oldpath)?,
            new: cstr(newpath)?,
        },
        move |data| {
            LinkAt::new(
                Fd(olddirfd),
                data.old.as_ptr(),
                Fd(newdirfd),
                data.new.as_ptr(),
            )
            .flags(flags)
            .build()
        },
    )?
    .await
}

struct Rename {
    old: CString,
    new: CString,
}

impl Complete for Rename {
    type Output = io::Result<()>;

    fn complete(self, cqe: CqeResult) -> Self::Output {
        cqe.result.map(|_| ())
    }
}

/// `renameat(2)`, submitted through `io_uring`.
///
/// # Errors
/// Propagates the syscall failure.
pub async fn renameat(
    olddirfd: &(impl AsFd + Sync),
    oldpath: &Path,
    newdirfd: &(impl AsFd + Sync),
    newpath: &Path,
) -> io::Result<()> {
    let olddirfd = olddirfd.as_fd().as_raw_fd();
    let newdirfd = newdirfd.as_fd().as_raw_fd();
    driver::submit(
        Rename {
            old: cstr(oldpath)?,
            new: cstr(newpath)?,
        },
        move |data| {
            RenameAt::new(
                Fd(olddirfd),
                data.old.as_ptr(),
                Fd(newdirfd),
                data.new.as_ptr(),
            )
            .build()
        },
    )?
    .await
}
