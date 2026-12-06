use std::ffi::CString;
use std::fs::File;
use std::io;
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd};
use std::path::Path;

use io_uring::opcode::OpenAt;
use io_uring::types::Fd;
use nix::fcntl::OFlag;
use nix::sys::stat::Mode;

use super::super::driver;
use super::super::op::{Complete, CqeResult};
use super::cstr;

struct Open {
    path: CString,
}

impl Complete for Open {
    type Output = io::Result<File>;

    fn complete(self, cqe: CqeResult) -> Self::Output {
        let fd = cqe.result?;
        let fd = i32::try_from(fd).map_err(|_| io::Error::from_raw_os_error(libc::EMFILE))?;
        // SAFETY: the kernel just returned an open descriptor we own.
        Ok(File::from(unsafe { OwnedFd::from_raw_fd(fd) }))
    }
}

/// `openat(2)`, submitted through `io_uring`.
///
/// # Errors
/// Propagates the syscall failure.
pub async fn openat(
    dirfd: &(impl AsFd + Sync),
    path: &Path,
    flags: OFlag,
    mode: Mode,
) -> io::Result<File> {
    let path = cstr(path)?;
    let dirfd = dirfd.as_fd().as_raw_fd();
    let flags = flags.bits();
    let mode = mode.bits();
    driver::submit(Open { path }, move |data| {
        OpenAt::new(Fd(dirfd), data.path.as_ptr())
            .flags(flags)
            .mode(mode)
            .build()
    })?
    .await
}
