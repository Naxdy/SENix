use std::ffi::CString;
use std::io;
use std::mem;
use std::os::fd::{AsFd, AsRawFd};
use std::path::Path;

use io_uring::opcode::Statx;
use io_uring::types::Fd;
use nix::fcntl::AtFlags;
use nix::sys::stat::FileStat;

use super::super::driver;
use super::super::op::{Complete, CqeResult};
use super::cstr;

const MASK: u32 = libc::STATX_BASIC_STATS;

struct Stat {
    dirfd: i32,
    path: CString,
    flags: i32,
    out: Box<libc::statx>,
}

impl Complete for Stat {
    type Output = io::Result<FileStat>;

    fn complete(self, cqe: CqeResult) -> Self::Output {
        cqe.result?;
        Ok(convert(&self.out))
    }
}

/// `fstat(2)` through `statx(2)` on the descriptor itself.
///
/// # Errors
/// Propagates the syscall failure.
pub async fn fstat(fd: &(impl AsFd + Sync)) -> io::Result<FileStat> {
    let dirfd = fd.as_fd().as_raw_fd();
    driver::submit(
        Stat {
            dirfd,
            path: CString::default(),
            flags: libc::AT_EMPTY_PATH,
            out: Box::new(unsafe { mem::zeroed() }),
        },
        build,
    )?
    .await
}

/// `fstatat(2)` through `statx(2)`.
///
/// # Errors
/// Propagates the syscall failure.
/// `fstatat(2)` through `statx(2)`.
pub async fn fstatat(
    dirfd: &(impl AsFd + Sync),
    path: &Path,
    flags: AtFlags,
) -> io::Result<FileStat> {
    let dirfd = dirfd.as_fd().as_raw_fd();
    let path = cstr(path)?;
    driver::submit(
        Stat {
            dirfd,
            path,
            flags: flags.bits(),
            out: Box::new(unsafe { mem::zeroed() }),
        },
        build,
    )?
    .await
}

fn build(data: &mut Stat) -> io_uring::squeue::Entry {
    Statx::new(
        Fd(data.dirfd),
        data.path.as_ptr(),
        std::ptr::from_mut(data.out.as_mut()).cast(),
    )
    .flags(data.flags)
    .mask(MASK)
    .build()
}

/// Map a raw `statx` result onto the `libc::stat` shape metafs already uses.
fn convert(st: &libc::statx) -> FileStat {
    let mut out: FileStat = unsafe { mem::zeroed() };
    out.st_dev = libc::makedev(st.stx_dev_major, st.stx_dev_minor);
    out.st_ino = st.stx_ino;
    out.st_mode = st.stx_mode.into();
    out.st_nlink = st.stx_nlink.into();
    out.st_uid = st.stx_uid;
    out.st_gid = st.stx_gid;
    out.st_rdev = libc::makedev(st.stx_rdev_major, st.stx_rdev_minor);
    out.st_size = st.stx_size.try_into().unwrap_or(i64::MAX);
    out.st_blksize = st.stx_blksize.into();
    out.st_blocks = st.stx_blocks.try_into().unwrap_or(i64::MAX);
    out.st_atime = st.stx_atime.tv_sec;
    out.st_atime_nsec = st.stx_atime.tv_nsec.into();
    out.st_mtime = st.stx_mtime.tv_sec;
    out.st_mtime_nsec = st.stx_mtime.tv_nsec.into();
    out.st_ctime = st.stx_ctime.tv_sec;
    out.st_ctime_nsec = st.stx_ctime.tv_nsec.into();
    out
}
