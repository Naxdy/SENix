//! Async variants of the `*at(2)` syscalls metafs uses.
//!
//! Operation data (`CString`s, result buffers) lives inside the operation until
//! the kernel reports completion. Buffers passed by borrow (`read`/`write`)
//! must stay alive until the returned future completes.

mod dir;
mod fallback;
mod open;
mod rw;
mod stat;

pub use dir::*;
pub use fallback::*;
pub use open::*;
pub use rw::*;
pub use stat::*;

use std::ffi::CString;
use std::io;
use std::path::Path;

use super::op::{Complete, CqeResult};

/// Completion that only reports success or failure.
pub(super) struct Empty;

impl Complete for Empty {
    type Output = io::Result<()>;

    fn complete(self, cqe: CqeResult) -> Self::Output {
        cqe.result.map(|_| ())
    }
}

pub(super) fn cstr(path: &Path) -> io::Result<CString> {
    use std::os::unix::ffi::OsStrExt;
    CString::new(path.as_os_str().as_bytes())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))
}
