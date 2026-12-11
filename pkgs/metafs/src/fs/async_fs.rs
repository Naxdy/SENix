#![allow(dead_code)]

use std::ffi::{OsStr, OsString};
use std::future::Future;
use std::io;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use dashmap::DashMap;
use futures::future::{Either, select};
use log::info;
use tokio::sync::Notify;

use super::uring::runtime::{Command, RuntimePool};
use fuser::{
    AccessFlags, BsdFileFlags, CopyFileRangeFlags, Errno, FileAttr, FileHandle, FileType,
    Filesystem, FopenFlags, Generation, INodeNo, InitFlags, IoctlFlags, KernelConfig, LockOwner,
    OpenFlags, PollEvents, PollFlags, PollNotifier, RenameFlags, Request, RequestId, TimeOrNow,
    WriteFlags,
};
use futures::FutureExt;

pub type Result<T, E = Errno> = std::result::Result<T, E>;

#[derive(Clone, Copy, Debug)]
pub struct ResponseAttr {
    ttl: Duration,
    attr: FileAttr,
}

impl ResponseAttr {
    #[must_use]
    pub const fn new(ttl: Duration, attr: FileAttr) -> Self {
        Self { ttl, attr }
    }
}

/// Appends directory entries straight into the reply buffer, with no
/// intermediate collection.
#[derive(Debug)]
pub struct DirEntListBuilder<'a> {
    reply: &'a mut fuser::ReplyDirectory,
}

impl<'a> DirEntListBuilder<'a> {
    #[must_use]
    pub const fn new(reply: &'a mut fuser::ReplyDirectory) -> Self {
        Self { reply }
    }

    /// Add an entry to the directory reply buffer. Returns `true` once the
    /// buffer is full.
    #[must_use]
    pub fn add<T: AsRef<OsStr>>(
        &mut self,
        ino: INodeNo,
        offset: u64,
        kind: FileType,
        name: T,
    ) -> bool {
        self.reply.add(ino, offset, kind, name)
    }
}

/// Appends directory entries with attributes straight into the reply buffer,
/// with no intermediate collection.
#[derive(Debug)]
pub struct DirEntPlusListBuilder<'a> {
    reply: &'a mut fuser::ReplyDirectoryPlus,
}

impl<'a> DirEntPlusListBuilder<'a> {
    #[must_use]
    pub const fn new(reply: &'a mut fuser::ReplyDirectoryPlus) -> Self {
        Self { reply }
    }

    /// Add an entry to the directory reply buffer. Returns `true` once the
    /// buffer is full.
    #[must_use]
    pub fn add<T: AsRef<OsStr>>(
        &mut self,
        ino: INodeNo,
        offset: u64,
        name: T,
        ttl: &Duration,
        attr: &FileAttr,
        generation: Generation,
    ) -> bool {
        self.reply.add(ino, offset, name, ttl, attr, generation)
    }
}

#[derive(Clone, Copy, Debug)]
pub struct ResponseEntry {
    ttl: Duration,
    attr: FileAttr,
    generation: Generation,
}

impl ResponseEntry {
    #[must_use]
    pub const fn new(ttl: Duration, attr: FileAttr, generation: Generation) -> Self {
        Self {
            ttl,
            attr,
            generation,
        }
    }
}

#[derive(Clone, Debug)]
pub struct ResponseData {
    data: Vec<u8>,
}

impl ResponseData {
    #[must_use]
    pub const fn new(data: Vec<u8>) -> Self {
        Self { data }
    }
}

/// A reply carrying no payload.
#[derive(Clone, Copy, Debug)]
pub struct ResponseEmpty;

impl ResponseEmpty {
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

impl Default for ResponseEmpty {
    fn default() -> Self {
        Self
    }
}

#[derive(Debug)]
pub struct ResponseOpen {
    fh: FileHandle,
    /// Open flags. `FOPEN_PASSTHROUGH` is set by the adapter itself when
    /// [`Self::with_backing`] is used, so it must not be set here.
    flags: FopenFlags,
    /// The registered backing, if passthrough was set up.
    backing: Option<Arc<fuser::BackingId>>,
}

impl ResponseOpen {
    #[must_use]
    pub const fn new(fh: FileHandle, flags: FopenFlags) -> Self {
        Self {
            fh,
            flags,
            backing: None,
        }
    }

    #[must_use]
    pub fn with_backing(mut self, backing: Arc<fuser::BackingId>) -> Self {
        self.backing = Some(backing);
        self
    }
}

#[derive(Clone, Copy, Debug)]
pub struct ResponseWrite {
    count: u32,
}

impl ResponseWrite {
    #[must_use]
    pub const fn new(count: u32) -> Self {
        Self { count }
    }
}

#[derive(Clone, Debug)]
pub enum ResponseXattr {
    /// The attribute's length, for a `size == 0` query.
    Size(u32),
    /// The attribute's value.
    Data(Arc<Vec<u8>>),
}

impl ResponseXattr {
    #[must_use]
    pub const fn size(size: u32) -> Self {
        Self::Size(size)
    }

    #[must_use]
    pub const fn data(data: Arc<Vec<u8>>) -> Self {
        Self::Data(data)
    }
}

#[derive(Clone, Copy, Debug)]
pub struct ResponseStatfs {
    blocks: u64,
    bfree: u64,
    bavail: u64,
    files: u64,
    ffree: u64,
    bsize: u32,
    namelen: u32,
    frsize: u32,
}

impl ResponseStatfs {
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub const fn new(
        blocks: u64,
        bfree: u64,
        bavail: u64,
        files: u64,
        ffree: u64,
        bsize: u32,
        namelen: u32,
        frsize: u32,
    ) -> Self {
        Self {
            blocks,
            bfree,
            bavail,
            files,
            ffree,
            bsize,
            namelen,
            frsize,
        }
    }
}

#[derive(Debug)]
pub struct ResponseCreate {
    ttl: Duration,
    attr: FileAttr,
    generation: Generation,
    fh: FileHandle,
    /// Open flags, see [`ResponseOpen`]'s `flags` field.
    flags: FopenFlags,
    /// The registered backing, see [`ResponseOpen::with_backing`].
    backing: Option<Arc<fuser::BackingId>>,
}

impl ResponseCreate {
    #[must_use]
    pub const fn new(
        ttl: Duration,
        attr: FileAttr,
        generation: Generation,
        fh: FileHandle,
        flags: FopenFlags,
    ) -> Self {
        Self {
            ttl,
            attr,
            generation,
            fh,
            flags,
            backing: None,
        }
    }

    #[must_use]
    pub fn with_backing(mut self, backing: Arc<fuser::BackingId>) -> Self {
        self.backing = Some(backing);
        self
    }
}

#[derive(Clone, Copy, Debug)]
pub struct FileLock {
    start: u64,
    end: u64,
    typ: i32,
    pid: u32,
}

impl FileLock {
    #[must_use]
    pub const fn new(start: u64, end: u64, typ: i32, pid: u32) -> Self {
        Self {
            start,
            end,
            typ,
            pid,
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct ResponseLock {
    lock: FileLock,
}

impl ResponseLock {
    #[must_use]
    pub const fn new(lock: FileLock) -> Self {
        Self { lock }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct ResponseBmap {
    block: u64,
}

impl ResponseBmap {
    #[must_use]
    pub const fn new(block: u64) -> Self {
        Self { block }
    }
}

#[derive(Clone, Debug)]
pub struct ResponseIoctl {
    result: i32,
    data: Vec<u8>,
}

impl ResponseIoctl {
    #[must_use]
    pub const fn new(result: i32, data: Vec<u8>) -> Self {
        Self { result, data }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct ResponsePoll {
    events: PollEvents,
}

impl ResponsePoll {
    #[must_use]
    pub const fn new(events: PollEvents) -> Self {
        Self { events }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct ResponseLseek {
    offset: i64,
}

impl ResponseLseek {
    #[must_use]
    pub const fn new(offset: i64) -> Self {
        Self { offset }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct ResponseStatx {
    ttl: Duration,
    attr: fuser::StatxAttr,
}

impl ResponseStatx {
    #[must_use]
    pub const fn new(ttl: Duration, attr: fuser::StatxAttr) -> Self {
        Self { ttl, attr }
    }
}

/// Capabilities and limits requested during [`AsyncFs::init`].
#[derive(Clone, Copy, Debug)]
pub struct ResponseInit {
    capabilities: InitFlags,
    max_stack_depth: u32,
}

impl ResponseInit {
    #[must_use]
    pub const fn new(capabilities: InitFlags, max_stack_depth: u32) -> Self {
        Self {
            capabilities,
            max_stack_depth,
        }
    }
}

impl Default for ResponseInit {
    fn default() -> Self {
        Self::new(InitFlags::empty(), 0)
    }
}

/// One node of a [`AsyncFs::batch_forget`] request.
#[derive(Clone, Copy, Debug)]
pub struct ForgetNode {
    inode: INodeNo,
    nlookup: u64,
}

impl ForgetNode {
    #[must_use]
    pub const fn new(inode: INodeNo, nlookup: u64) -> Self {
        Self { inode, nlookup }
    }

    #[must_use]
    pub const fn ino(&self) -> INodeNo {
        self.inode
    }
}

/// Standard request context for all filesystem operations
#[derive(Clone, Copy, Debug)]
pub struct RequestContext {
    uid: Option<u32>,
    gid: Option<u32>,
    pid: u32,
    request_id: fuser::RequestId,
}

impl RequestContext {
    const fn new(
        uid: Option<u32>,
        gid: Option<u32>,
        pid: u32,
        request_id: fuser::RequestId,
    ) -> Self {
        Self {
            uid,
            gid,
            pid,
            request_id,
        }
    }

    /// The user making the request, or `None` where the kernel withheld it. See
    /// [`Request::uid`] for when that is
    #[must_use]
    pub const fn user_id(&self) -> Option<u32> {
        self.uid
    }

    /// The group the user belongs to, or `None` where the kernel withheld it. See
    /// [`Request::uid`] for when that is
    #[must_use]
    pub const fn group_id(&self) -> Option<u32> {
        self.gid
    }

    /// The process ID of the process that made the request
    #[must_use]
    pub const fn process_id(&self) -> u32 {
        self.pid
    }

    /// The unique ID of the request
    #[must_use]
    pub const fn request_id(&self) -> fuser::RequestId {
        self.request_id
    }
}

impl From<&Request> for RequestContext {
    fn from(req: &Request) -> Self {
        Self::new(req.uid(), req.gid(), req.pid(), req.unique())
    }
}

/// Asynchronous mirror of [`Filesystem`].
#[allow(clippy::too_many_arguments, clippy::needless_pass_by_value)]
pub trait AsyncFs: Send + Sync {
    /// Initialize the filesystem and return the capabilities to request.
    fn init(&self, context: RequestContext) -> impl Future<Output = Result<ResponseInit>> + Send {
        let _ = context;
        async { Ok(ResponseInit::default()) }
    }

    /// Clean up the filesystem.
    fn destroy(&self) -> impl Future<Output = ()> + Send {
        async {}
    }

    fn lookup(
        &self,
        context: RequestContext,
        parent: INodeNo,
        name: OsString,
    ) -> impl Future<Output = Result<ResponseEntry>> + Send {
        let _ = (context, parent, name);
        async { Err(Errno::ENOSYS) }
    }

    /// Forget about an inode.
    fn forget(
        &self,
        context: RequestContext,
        inode: INodeNo,
        nlookup: u64,
    ) -> impl Future<Output = ()> + Send {
        let _ = (context, inode, nlookup);
        async {}
    }

    /// Forget about several inodes at once.
    fn batch_forget(
        &self,
        context: RequestContext,
        nodes: Vec<ForgetNode>,
    ) -> impl Future<Output = ()> + Send {
        let _ = (context, nodes);
        async {}
    }

    fn getattr(
        &self,
        context: RequestContext,
        ino: INodeNo,
        file_handle: Option<FileHandle>,
    ) -> impl Future<Output = Result<ResponseAttr>> + Send {
        let _ = (context, ino, file_handle);
        async { Err(Errno::ENOSYS) }
    }

    /// Attribute cached for `ino`, if the implementation keeps one. The
    /// adapter answers `getattr` from it without leaving the session thread.
    fn cached_attr(&self, ino: INodeNo) -> Option<FileAttr> {
        let _ = ino;
        None
    }

    /// Cached inode and attribute for `name` under `parent`, if known.
    fn cached_lookup(&self, parent: INodeNo, name: &OsStr) -> Option<(INodeNo, FileAttr)> {
        let _ = (parent, name);
        None
    }

    fn setattr(
        &self,
        context: RequestContext,
        ino: INodeNo,
        mode: Option<u32>,
        uid: Option<u32>,
        gid: Option<u32>,
        size: Option<u64>,
        atime: Option<TimeOrNow>,
        mtime: Option<TimeOrNow>,
        change_time: Option<SystemTime>,
        file_handle: Option<FileHandle>,
        create_time: Option<SystemTime>,
        chgtime: Option<SystemTime>,
        bkuptime: Option<SystemTime>,
        flags: Option<BsdFileFlags>,
        kill_suid_gid: bool,
    ) -> impl Future<Output = Result<ResponseAttr>> + Send {
        let _ = (
            context,
            ino,
            mode,
            uid,
            gid,
            size,
            atime,
            mtime,
            change_time,
            file_handle,
            create_time,
            chgtime,
            bkuptime,
            flags,
            kill_suid_gid,
        );
        async { Err(Errno::ENOSYS) }
    }

    fn readlink(
        &self,
        context: RequestContext,
        ino: INodeNo,
    ) -> impl Future<Output = Result<ResponseData>> + Send {
        let _ = (context, ino);
        async { Err(Errno::ENOSYS) }
    }

    fn mknod(
        &self,
        context: RequestContext,
        parent: INodeNo,
        name: OsString,
        mode: u32,
        umask: u32,
        rdev: u32,
        owner: fuser::Owner,
    ) -> impl Future<Output = Result<ResponseEntry>> + Send {
        let _ = (context, parent, name, mode, umask, rdev, owner);
        async { Err(Errno::ENOSYS) }
    }

    fn mkdir(
        &self,
        context: RequestContext,
        parent: INodeNo,
        name: OsString,
        mode: u32,
        umask: u32,
        owner: fuser::Owner,
    ) -> impl Future<Output = Result<ResponseEntry>> + Send {
        let _ = (context, parent, name, mode, umask, owner);
        async { Err(Errno::ENOSYS) }
    }

    fn unlink(
        &self,
        context: RequestContext,
        parent: INodeNo,
        name: OsString,
    ) -> impl Future<Output = Result<ResponseEmpty>> + Send {
        let _ = (context, parent, name);
        async { Err(Errno::ENOSYS) }
    }

    fn rmdir(
        &self,
        context: RequestContext,
        parent: INodeNo,
        name: OsString,
    ) -> impl Future<Output = Result<ResponseEmpty>> + Send {
        let _ = (context, parent, name);
        async { Err(Errno::ENOSYS) }
    }

    fn symlink(
        &self,
        context: RequestContext,
        parent: INodeNo,
        link_name: OsString,
        target: PathBuf,
        owner: fuser::Owner,
    ) -> impl Future<Output = Result<ResponseEntry>> + Send {
        let _ = (context, parent, link_name, target, owner);
        async { Err(Errno::EPERM) }
    }

    fn rename(
        &self,
        context: RequestContext,
        parent: INodeNo,
        name: OsString,
        newparent: INodeNo,
        newname: OsString,
        flags: RenameFlags,
        owner: Option<fuser::Owner>,
    ) -> impl Future<Output = Result<ResponseEmpty>> + Send {
        let _ = (context, parent, name, newparent, newname, flags, owner);
        async { Err(Errno::ENOSYS) }
    }

    fn link(
        &self,
        context: RequestContext,
        ino: INodeNo,
        newparent: INodeNo,
        newname: OsString,
    ) -> impl Future<Output = Result<ResponseEntry>> + Send {
        let _ = (context, ino, newparent, newname);
        async { Err(Errno::EPERM) }
    }

    /// Exchange the names of two entries (macOS only).
    fn exchange(
        &self,
        context: RequestContext,
        parent: INodeNo,
        name: OsString,
        newparent: INodeNo,
        newname: OsString,
        options: u64,
    ) -> impl Future<Output = Result<ResponseEmpty>> + Send {
        let _ = (context, parent, name, newparent, newname, options);
        async { Err(Errno::ENOSYS) }
    }

    /// The filesystem registers passthrough itself via
    /// [`fuser::ReplyOpen::open_backing`] and returns the resulting backing in
    /// [`ResponseOpen::with_backing`].
    fn open(
        &self,
        context: RequestContext,
        ino: INodeNo,
        flags: OpenFlags,
        kill_suid_gid: bool,
        reply: &fuser::ReplyOpen,
    ) -> impl Future<Output = Result<ResponseOpen>> + Send {
        let _ = (context, ino, flags, kill_suid_gid, reply);
        async { Ok(ResponseOpen::new(FileHandle(0), FopenFlags::empty())) }
    }

    fn read(
        &self,
        context: RequestContext,
        ino: INodeNo,
        fh: FileHandle,
        offset: u64,
        size: u32,
        flags: OpenFlags,
        lock_owner: Option<LockOwner>,
    ) -> impl Future<Output = Result<ResponseData>> + Send {
        let _ = (context, ino, fh, offset, size, flags, lock_owner);
        async { Err(Errno::ENOSYS) }
    }

    fn write(
        &self,
        context: RequestContext,
        ino: INodeNo,
        fh: FileHandle,
        offset: u64,
        data: Vec<u8>,
        write_flags: WriteFlags,
        flags: OpenFlags,
        lock_owner: Option<LockOwner>,
    ) -> impl Future<Output = Result<ResponseWrite>> + Send {
        let _ = (
            context,
            ino,
            fh,
            offset,
            data,
            write_flags,
            flags,
            lock_owner,
        );
        async { Err(Errno::ENOSYS) }
    }

    fn flush(
        &self,
        context: RequestContext,
        ino: INodeNo,
        fh: FileHandle,
        lock_owner: LockOwner,
    ) -> impl Future<Output = Result<ResponseEmpty>> + Send {
        let _ = (context, ino, fh, lock_owner);
        async { Err(Errno::ENOSYS) }
    }

    fn release(
        &self,
        context: RequestContext,
        ino: INodeNo,
        fh: FileHandle,
        flags: OpenFlags,
        lock_owner: Option<LockOwner>,
        flush: bool,
    ) -> impl Future<Output = Result<ResponseEmpty>> + Send {
        let _ = (context, ino, fh, flags, lock_owner, flush);
        async { Ok(ResponseEmpty::new()) }
    }

    fn fsync(
        &self,
        context: RequestContext,
        ino: INodeNo,
        fh: FileHandle,
        datasync: bool,
    ) -> impl Future<Output = Result<ResponseEmpty>> + Send {
        let _ = (context, ino, fh, datasync);
        async { Err(Errno::ENOSYS) }
    }

    fn opendir(
        &self,
        context: RequestContext,
        ino: INodeNo,
        flags: OpenFlags,
    ) -> impl Future<Output = Result<ResponseOpen>> + Send {
        let _ = (context, ino, flags);
        async { Ok(ResponseOpen::new(FileHandle(0), FopenFlags::empty())) }
    }

    fn readdir(
        &self,
        context: RequestContext,
        ino: INodeNo,
        fh: FileHandle,
        offset: u64,
        builder: DirEntListBuilder<'_>,
    ) -> impl Future<Output = Result<()>> + Send {
        let _ = (context, ino, fh, offset, builder);
        async { Err(Errno::ENOSYS) }
    }

    fn readdirplus(
        &self,
        context: RequestContext,
        ino: INodeNo,
        fh: FileHandle,
        offset: u64,
        builder: DirEntPlusListBuilder<'_>,
    ) -> impl Future<Output = Result<()>> + Send {
        let _ = (context, ino, fh, offset, builder);
        async { Err(Errno::ENOSYS) }
    }

    /// Serve `readdir` synchronously when every entry's kind is cached.
    fn readdir_cached(
        &self,
        ino: INodeNo,
        offset: u64,
        builder: DirEntListBuilder<'_>,
    ) -> Option<Result<()>> {
        let _ = (ino, offset, builder);
        None
    }

    /// Serve `readdirplus` synchronously when every entry's attribute is cached.
    fn readdirplus_cached(
        &self,
        ino: INodeNo,
        offset: u64,
        builder: DirEntPlusListBuilder<'_>,
    ) -> Option<Result<()>> {
        let _ = (ino, offset, builder);
        None
    }
    fn releasedir(
        &self,
        context: RequestContext,
        ino: INodeNo,
        fh: FileHandle,
        flags: OpenFlags,
    ) -> impl Future<Output = Result<ResponseEmpty>> + Send {
        let _ = (context, ino, fh, flags);
        async { Ok(ResponseEmpty::new()) }
    }

    fn fsyncdir(
        &self,
        context: RequestContext,
        ino: INodeNo,
        fh: FileHandle,
        datasync: bool,
    ) -> impl Future<Output = Result<ResponseEmpty>> + Send {
        let _ = (context, ino, fh, datasync);
        async { Err(Errno::ENOSYS) }
    }

    fn statfs(
        &self,
        context: RequestContext,
        ino: INodeNo,
    ) -> impl Future<Output = Result<ResponseStatfs>> + Send {
        let _ = (context, ino);
        async { Ok(ResponseStatfs::new(0, 0, 0, 0, 0, 512, 255, 0)) }
    }

    fn setxattr(
        &self,
        context: RequestContext,
        ino: INodeNo,
        name: OsString,
        value: Vec<u8>,
        flags: i32,
        position: u32,
    ) -> impl Future<Output = Result<ResponseEmpty>> + Send {
        let _ = (context, ino, name, value, flags, position);
        async { Err(Errno::ENOSYS) }
    }

    fn getxattr(
        &self,
        context: RequestContext,
        ino: INodeNo,
        name: OsString,
        size: u32,
    ) -> impl Future<Output = Result<ResponseXattr>> + Send {
        let _ = (context, ino, name, size);
        async { Err(Errno::ENOSYS) }
    }

    fn listxattr(
        &self,
        context: RequestContext,
        ino: INodeNo,
        size: u32,
    ) -> impl Future<Output = Result<ResponseXattr>> + Send {
        let _ = (context, ino, size);
        async { Err(Errno::ENOSYS) }
    }

    fn removexattr(
        &self,
        context: RequestContext,
        ino: INodeNo,
        name: OsString,
    ) -> impl Future<Output = Result<ResponseEmpty>> + Send {
        let _ = (context, ino, name);
        async { Err(Errno::ENOSYS) }
    }

    fn access(
        &self,
        context: RequestContext,
        ino: INodeNo,
        mask: AccessFlags,
    ) -> impl Future<Output = Result<ResponseEmpty>> + Send {
        let _ = (context, ino, mask);
        async { Err(Errno::ENOSYS) }
    }

    /// The filesystem registers passthrough itself via
    /// [`fuser::ReplyCreate::open_backing`] and returns the resulting backing
    /// in [`ResponseCreate::with_backing`].
    fn create(
        &self,
        context: RequestContext,
        parent: INodeNo,
        name: OsString,
        mode: u32,
        umask: u32,
        flags: i32,
        kill_suid_gid: bool,
        owner: fuser::Owner,
        reply: &fuser::ReplyCreate,
    ) -> impl Future<Output = Result<ResponseCreate>> + Send {
        let _ = (
            context,
            parent,
            name,
            mode,
            umask,
            flags,
            kill_suid_gid,
            owner,
            reply,
        );
        async { Err(Errno::ENOSYS) }
    }

    fn getlk(
        &self,
        context: RequestContext,
        ino: INodeNo,
        fh: FileHandle,
        lock_owner: LockOwner,
        start: u64,
        end: u64,
        typ: i32,
        pid: u32,
    ) -> impl Future<Output = Result<ResponseLock>> + Send {
        let _ = (context, ino, fh, lock_owner, start, end, typ, pid);
        async { Err(Errno::ENOSYS) }
    }

    fn setlk(
        &self,
        context: RequestContext,
        ino: INodeNo,
        fh: FileHandle,
        lock_owner: LockOwner,
        start: u64,
        end: u64,
        typ: i32,
        pid: u32,
        sleep: bool,
    ) -> impl Future<Output = Result<ResponseEmpty>> + Send {
        let _ = (context, ino, fh, lock_owner, start, end, typ, pid, sleep);
        async { Err(Errno::ENOSYS) }
    }

    fn bmap(
        &self,
        context: RequestContext,
        ino: INodeNo,
        blocksize: u32,
        idx: u64,
    ) -> impl Future<Output = Result<ResponseBmap>> + Send {
        let _ = (context, ino, blocksize, idx);
        async { Err(Errno::ENOSYS) }
    }

    fn ioctl(
        &self,
        context: RequestContext,
        ino: INodeNo,
        fh: FileHandle,
        flags: IoctlFlags,
        cmd: u32,
        in_data: Vec<u8>,
        out_size: u32,
    ) -> impl Future<Output = Result<ResponseIoctl>> + Send {
        let _ = (context, ino, fh, flags, cmd, in_data, out_size);
        async { Err(Errno::ENOSYS) }
    }

    fn poll(
        &self,
        context: RequestContext,
        ino: INodeNo,
        fh: FileHandle,
        poll_notifier: PollNotifier,
        events: PollEvents,
        flags: PollFlags,
    ) -> impl Future<Output = Result<ResponsePoll>> + Send {
        let _ = (context, ino, fh, poll_notifier, events, flags);
        async { Err(Errno::ENOSYS) }
    }

    fn fallocate(
        &self,
        context: RequestContext,
        ino: INodeNo,
        fh: FileHandle,
        offset: u64,
        length: u64,
        mode: i32,
    ) -> impl Future<Output = Result<ResponseEmpty>> + Send {
        let _ = (context, ino, fh, offset, length, mode);
        async { Err(Errno::ENOSYS) }
    }

    fn lseek(
        &self,
        context: RequestContext,
        ino: INodeNo,
        fh: FileHandle,
        offset: i64,
        whence: i32,
    ) -> impl Future<Output = Result<ResponseLseek>> + Send {
        let _ = (context, ino, fh, offset, whence);
        async { Err(Errno::ENOSYS) }
    }

    fn copy_file_range(
        &self,
        context: RequestContext,
        ino_in: INodeNo,
        fh_in: FileHandle,
        offset_in: u64,
        ino_out: INodeNo,
        fh_out: FileHandle,
        offset_out: u64,
        len: u64,
        flags: CopyFileRangeFlags,
    ) -> impl Future<Output = Result<ResponseWrite>> + Send {
        let _ = (
            context, ino_in, fh_in, offset_in, ino_out, fh_out, offset_out, len, flags,
        );
        async { Err(Errno::ENOSYS) }
    }

    /// Query extended attributes for `statx(2)`.
    fn statx(
        &self,
        context: RequestContext,
        ino: INodeNo,
        fh: Option<FileHandle>,
        mask: fuser::StatxMask,
    ) -> impl Future<Output = Result<ResponseStatx>> + Send {
        let _ = (context, ino, fh, mask);
        async { Err(Errno::ENOSYS) }
    }

    /// The number of background requests at which the kernel considers the
    /// queue congested. Zero leaves the fuser default in place.
    fn congestion_threshold(&self) -> u16 {
        0
    }

    /// The maximum number of pages per request. Zero leaves the fuser default
    /// in place.
    fn max_pages(&self) -> u16 {
        0
    }
}

/// Wake handle for a request that an interrupt may abort.
struct Cancellation {
    notify: Notify,
}

impl Cancellation {
    const fn new() -> Self {
        Self {
            notify: Notify::const_new(),
        }
    }

    fn cancel(&self) {
        self.notify.notify_one();
    }
}

/// Adapter for running an [`AsyncFs`] over a pool of current-thread executors.
///
/// Each executor owns one `io_uring` driver, which is why the driver can be an
/// `Rc<RefCell<_>>`; commands go on a shared queue that idle workers pull.
/// moved into the spawned task and applied there; a dropped reply falls back to
/// `EIO` inside `fuser`, so a panicking future still answers its request.
pub struct TokioAdapter<T>
where
    T: AsyncFs + 'static,
{
    inner: Arc<T>,
    pool: RuntimePool,
    /// Requests currently passed to a handler, by unique id, so an interrupt can
    /// abort one. A dropped request future drops its reply, which fuser answers
    /// with `EIO` — one reply, as the interrupt contract requires.
    cancels: Arc<DashMap<u64, Arc<Cancellation>>>,
}

impl<T> TokioAdapter<T>
where
    T: AsyncFs + 'static,
{
    /// Start the executor pool around `inner`.
    ///
    /// # Errors
    /// Fails when a runtime or its executor thread cannot be created.
    pub fn new(inner: T) -> io::Result<Self> {
        let inner = Arc::new(inner);
        let pool = RuntimePool::new(&inner)?;
        Ok(Self {
            inner,
            pool,
            cancels: Arc::new(DashMap::new()),
        })
    }

    fn spawn_tracked(&self, id: RequestId, future: impl Future<Output = ()> + Send + 'static) {
        let cancels = Arc::clone(&self.cancels);
        let cancel = Arc::new(Cancellation::new());
        cancels.insert(id.0, Arc::clone(&cancel));
        let task = async move {
            let work = future;
            let notified = cancel.notify.notified();
            // The work future is polled first, so an answer that is already
            // ready wins over a cancel that raced it.
            match select(Box::pin(work), Box::pin(notified)).await {
                Either::Left(_) => {}
                Either::Right(_) => info!("metafs: request {} interrupted", id.0),
            }
            cancels.remove(&id.0);
        };
        // A failed send means every executor is gone and the reply will drop.
        if self.pool.send(Command::Task(Box::pin(task))).is_err() {
            self.cancels.remove(&id.0);
        }
    }
}

fn reply_xattr(reply: fuser::ReplyXattr, result: Result<ResponseXattr>) {
    match result {
        Ok(ResponseXattr::Size(size)) => reply.size(size),
        Ok(ResponseXattr::Data(data)) => reply.data(&data),
        Err(e) => reply.error(e),
    }
}

impl<T> Filesystem for TokioAdapter<T>
where
    T: AsyncFs + 'static,
{
    fn init(&mut self, req: &Request, config: &mut KernelConfig) -> io::Result<()> {
        let context: RequestContext = req.into();
        match self.pool.init(context) {
            Ok(response) => {
                let _ = config.add_capabilities(response.capabilities);
                let _ = config.set_max_stack_depth(response.max_stack_depth);
                Ok(())
            }
            Err(e) => Err(e),
        }
    }

    fn destroy(&self) {
        self.pool.destroy();
    }

    fn interrupt(&self, _req: &Request, unique: RequestId) -> Result<(), Errno> {
        self.cancels
            .get(&unique.0)
            .map_or(Err(Errno::EAGAIN), |cancel| {
                cancel.cancel();
                Ok(())
            })
    }

    // `fuser::ForgetOne` is private, so the trait's default `batch_forget`
    // (which forwards node by node to `forget`) is used.
    fn forget(&self, req: &Request, ino: INodeNo, nlookup: u64) {
        self.inner
            .forget(req.into(), ino, nlookup)
            .now_or_never()
            .expect("forget future is ready");
    }

    fn lookup(&self, req: &Request, parent: INodeNo, name: &OsStr, reply: fuser::ReplyEntry) {
        let context: RequestContext = req.into();
        if let Some((ino, mut attr)) = self.inner.cached_lookup(parent, name) {
            attr.ino = ino;
            reply.entry(&super::TTL, &attr, Generation(0));
            return;
        }
        let inner = self.inner.clone();
        let name = name.to_os_string();
        self.spawn_tracked(req.unique(), async move {
            match inner.lookup(context, parent, name).await {
                Ok(response) => reply.entry(&response.ttl, &response.attr, response.generation),
                Err(e) => reply.error(e),
            }
        });
    }

    fn getattr(
        &self,
        req: &Request,
        ino: INodeNo,
        fh: Option<FileHandle>,
        reply: fuser::ReplyAttr,
    ) {
        if let Some(attr) = self.inner.cached_attr(ino) {
            let mut attr = attr;
            attr.ino = ino;
            reply.attr(&super::TTL, &attr);
            return;
        }
        let context: RequestContext = req.into();
        let inner = self.inner.clone();
        self.spawn_tracked(req.unique(), async move {
            match inner.getattr(context, ino, fh).await {
                Ok(response) => reply.attr(&response.ttl, &response.attr),
                Err(e) => reply.error(e),
            }
        });
    }

    fn setattr(
        &self,
        req: &Request,
        ino: INodeNo,
        mode: Option<u32>,
        uid: Option<u32>,
        gid: Option<u32>,
        size: Option<u64>,
        atime: Option<TimeOrNow>,
        mtime: Option<TimeOrNow>,
        change_time: Option<SystemTime>,
        fh: Option<FileHandle>,
        create_time: Option<SystemTime>,
        chgtime: Option<SystemTime>,
        bkuptime: Option<SystemTime>,
        flags: Option<BsdFileFlags>,
        kill_suid_gid: bool,
        reply: fuser::ReplyAttr,
    ) {
        let context: RequestContext = req.into();
        let inner = self.inner.clone();
        self.spawn_tracked(req.unique(), async move {
            match inner
                .setattr(
                    context,
                    ino,
                    mode,
                    uid,
                    gid,
                    size,
                    atime,
                    mtime,
                    change_time,
                    fh,
                    create_time,
                    chgtime,
                    bkuptime,
                    flags,
                    kill_suid_gid,
                )
                .await
            {
                Ok(response) => reply.attr(&response.ttl, &response.attr),
                Err(e) => reply.error(e),
            }
        });
    }

    fn readlink(&self, req: &Request, ino: INodeNo, reply: fuser::ReplyData) {
        let context: RequestContext = req.into();
        let inner = self.inner.clone();
        self.spawn_tracked(req.unique(), async move {
            match inner.readlink(context, ino).await {
                Ok(response) => reply.data(&response.data),
                Err(e) => reply.error(e),
            }
        });
    }

    fn mknod(
        &self,
        req: &Request,
        parent: INodeNo,
        name: &OsStr,
        mode: u32,
        umask: u32,
        rdev: u32,
        owner: fuser::Owner,
        reply: fuser::ReplyEntry,
    ) {
        let context: RequestContext = req.into();
        let inner = self.inner.clone();
        let name = name.to_os_string();
        self.spawn_tracked(req.unique(), async move {
            match inner
                .mknod(context, parent, name, mode, umask, rdev, owner)
                .await
            {
                Ok(response) => reply.entry(&response.ttl, &response.attr, response.generation),
                Err(e) => reply.error(e),
            }
        });
    }

    fn mkdir(
        &self,
        req: &Request,
        parent: INodeNo,
        name: &OsStr,
        mode: u32,
        umask: u32,
        owner: fuser::Owner,
        reply: fuser::ReplyEntry,
    ) {
        let context: RequestContext = req.into();
        let inner = self.inner.clone();
        let name = name.to_os_string();
        self.spawn_tracked(req.unique(), async move {
            match inner.mkdir(context, parent, name, mode, umask, owner).await {
                Ok(response) => reply.entry(&response.ttl, &response.attr, response.generation),
                Err(e) => reply.error(e),
            }
        });
    }

    fn unlink(&self, req: &Request, parent: INodeNo, name: &OsStr, reply: fuser::ReplyEmpty) {
        let context: RequestContext = req.into();
        let inner = self.inner.clone();
        let name = name.to_os_string();
        self.spawn_tracked(req.unique(), async move {
            match inner.unlink(context, parent, name).await {
                Ok(_) => reply.ok(),
                Err(e) => reply.error(e),
            }
        });
    }

    fn rmdir(&self, req: &Request, parent: INodeNo, name: &OsStr, reply: fuser::ReplyEmpty) {
        let context: RequestContext = req.into();
        let inner = self.inner.clone();
        let name = name.to_os_string();
        self.spawn_tracked(req.unique(), async move {
            match inner.rmdir(context, parent, name).await {
                Ok(_) => reply.ok(),
                Err(e) => reply.error(e),
            }
        });
    }

    fn symlink(
        &self,
        req: &Request,
        parent: INodeNo,
        link_name: &OsStr,
        target: &std::path::Path,
        owner: fuser::Owner,
        reply: fuser::ReplyEntry,
    ) {
        let context: RequestContext = req.into();
        let inner = self.inner.clone();
        let link_name = link_name.to_os_string();
        let target = target.to_path_buf();
        self.spawn_tracked(req.unique(), async move {
            match inner
                .symlink(context, parent, link_name, target, owner)
                .await
            {
                Ok(response) => reply.entry(&response.ttl, &response.attr, response.generation),
                Err(e) => reply.error(e),
            }
        });
    }

    fn rename(
        &self,
        req: &Request,
        parent: INodeNo,
        name: &OsStr,
        newparent: INodeNo,
        newname: &OsStr,
        flags: RenameFlags,
        owner: Option<fuser::Owner>,
        reply: fuser::ReplyEmpty,
    ) {
        let context: RequestContext = req.into();
        let inner = self.inner.clone();
        let name = name.to_os_string();
        let newname = newname.to_os_string();
        self.spawn_tracked(req.unique(), async move {
            match inner
                .rename(context, parent, name, newparent, newname, flags, owner)
                .await
            {
                Ok(_) => reply.ok(),
                Err(e) => reply.error(e),
            }
        });
    }

    fn link(
        &self,
        req: &Request,
        ino: INodeNo,
        newparent: INodeNo,
        newname: &OsStr,
        reply: fuser::ReplyEntry,
    ) {
        let context: RequestContext = req.into();
        let inner = self.inner.clone();
        let newname = newname.to_os_string();
        self.spawn_tracked(req.unique(), async move {
            match inner.link(context, ino, newparent, newname).await {
                Ok(response) => reply.entry(&response.ttl, &response.attr, response.generation),
                Err(e) => reply.error(e),
            }
        });
    }

    #[cfg(target_os = "macos")]
    fn exchange(
        &self,
        req: &Request,
        parent: INodeNo,
        name: &OsStr,
        newparent: INodeNo,
        newname: &OsStr,
        options: u64,
        reply: fuser::ReplyEmpty,
    ) {
        let context: RequestContext = req.into();
        let inner = self.inner.clone();
        let name = name.to_os_string();
        let newname = newname.to_os_string();
        self.spawn_tracked(req.unique(), async move {
            match inner
                .exchange(context, parent, name, newparent, newname, options)
                .await
            {
                Ok(_) => reply.ok(),
                Err(e) => reply.error(e),
            }
        });
    }

    fn open(
        &self,
        req: &Request,
        ino: INodeNo,
        flags: OpenFlags,
        kill_suid_gid: bool,
        reply: fuser::ReplyOpen,
    ) {
        let context: RequestContext = req.into();
        let inner = self.inner.clone();
        self.spawn_tracked(req.unique(), async move {
            match inner.open(context, ino, flags, kill_suid_gid, &reply).await {
                Ok(response) => match &response.backing {
                    Some(backing) => {
                        reply.opened_passthrough(response.fh, response.flags, backing);
                    }
                    None => reply.opened(response.fh, response.flags),
                },
                Err(e) => reply.error(e),
            }
        });
    }

    fn read(
        &self,
        req: &Request,
        ino: INodeNo,
        fh: FileHandle,
        offset: u64,
        size: u32,
        flags: OpenFlags,
        lock_owner: Option<LockOwner>,
        reply: fuser::ReplyData,
    ) {
        let context: RequestContext = req.into();
        let inner = self.inner.clone();
        self.spawn_tracked(req.unique(), async move {
            match inner
                .read(context, ino, fh, offset, size, flags, lock_owner)
                .await
            {
                Ok(response) => reply.data(&response.data),
                Err(e) => reply.error(e),
            }
        });
    }

    fn write(
        &self,
        req: &Request,
        ino: INodeNo,
        fh: FileHandle,
        offset: u64,
        data: &[u8],
        write_flags: WriteFlags,
        flags: OpenFlags,
        lock_owner: Option<LockOwner>,
        reply: fuser::ReplyWrite,
    ) {
        let context: RequestContext = req.into();
        let inner = self.inner.clone();
        let data = data.to_vec();
        self.spawn_tracked(req.unique(), async move {
            match inner
                .write(
                    context,
                    ino,
                    fh,
                    offset,
                    data,
                    write_flags,
                    flags,
                    lock_owner,
                )
                .await
            {
                Ok(response) => reply.written(response.count),
                Err(e) => reply.error(e),
            }
        });
    }

    fn flush(
        &self,
        _req: &Request,
        ino: INodeNo,
        fh: FileHandle,
        lock_owner: LockOwner,
        reply: fuser::ReplyEmpty,
    ) {
        let _ = (ino, fh, lock_owner);
        reply.ok();
    }

    fn release(
        &self,
        _req: &Request,
        ino: INodeNo,
        fh: FileHandle,
        flags: OpenFlags,
        lock_owner: Option<LockOwner>,
        flush: bool,
        reply: fuser::ReplyEmpty,
    ) {
        let _ = (ino, fh, flags, lock_owner, flush);
        reply.ok();
    }

    fn fsync(
        &self,
        _req: &Request,
        ino: INodeNo,
        fh: FileHandle,
        datasync: bool,
        reply: fuser::ReplyEmpty,
    ) {
        let _ = (ino, fh, datasync);
        reply.ok();
    }

    fn opendir(&self, req: &Request, ino: INodeNo, flags: OpenFlags, reply: fuser::ReplyOpen) {
        let context: RequestContext = req.into();
        match self
            .inner
            .opendir(context, ino, flags)
            .now_or_never()
            .expect("opendir future is ready")
        {
            Ok(response) => reply.opened(response.fh, response.flags),
            Err(e) => reply.error(e),
        }
    }

    fn readdir(
        &self,
        req: &Request,
        ino: INodeNo,
        fh: FileHandle,
        offset: u64,
        mut reply: fuser::ReplyDirectory,
    ) {
        {
            let builder = DirEntListBuilder::new(&mut reply);
            if let Some(result) = self.inner.readdir_cached(ino, offset, builder) {
                match result {
                    Ok(()) => reply.ok(),
                    Err(e) => reply.error(e),
                }
                return;
            }
        }
        let context: RequestContext = req.into();
        let inner = self.inner.clone();
        self.spawn_tracked(req.unique(), async move {
            let builder = DirEntListBuilder::new(&mut reply);
            match inner.readdir(context, ino, fh, offset, builder).await {
                Ok(()) => reply.ok(),
                Err(e) => reply.error(e),
            }
        });
    }

    fn readdirplus(
        &self,
        req: &Request,
        ino: INodeNo,
        fh: FileHandle,
        offset: u64,
        mut reply: fuser::ReplyDirectoryPlus,
    ) {
        {
            let builder = DirEntPlusListBuilder::new(&mut reply);
            if let Some(result) = self.inner.readdirplus_cached(ino, offset, builder) {
                match result {
                    Ok(()) => reply.ok(),
                    Err(e) => reply.error(e),
                }
                return;
            }
        }
        let context: RequestContext = req.into();
        let inner = self.inner.clone();
        self.spawn_tracked(req.unique(), async move {
            let builder = DirEntPlusListBuilder::new(&mut reply);
            match inner.readdirplus(context, ino, fh, offset, builder).await {
                Ok(()) => reply.ok(),
                Err(e) => reply.error(e),
            }
        });
    }

    fn releasedir(
        &self,
        _req: &Request,
        ino: INodeNo,
        fh: FileHandle,
        flags: OpenFlags,
        reply: fuser::ReplyEmpty,
    ) {
        let _ = (ino, fh, flags);
        reply.ok();
    }

    fn fsyncdir(
        &self,
        _req: &Request,
        ino: INodeNo,
        fh: FileHandle,
        datasync: bool,
        reply: fuser::ReplyEmpty,
    ) {
        let _ = (ino, fh, datasync);
        reply.ok();
    }

    fn statfs(&self, req: &Request, ino: INodeNo, reply: fuser::ReplyStatfs) {
        let context: RequestContext = req.into();
        let inner = self.inner.clone();
        self.spawn_tracked(req.unique(), async move {
            match inner.statfs(context, ino).await {
                Ok(response) => reply.statfs(
                    response.blocks,
                    response.bfree,
                    response.bavail,
                    response.files,
                    response.ffree,
                    response.bsize,
                    response.namelen,
                    response.frsize,
                ),
                Err(e) => reply.error(e),
            }
        });
    }

    fn setxattr(
        &self,
        req: &Request,
        ino: INodeNo,
        name: &OsStr,
        value: &[u8],
        flags: i32,
        position: u32,
        reply: fuser::ReplyEmpty,
    ) {
        let context: RequestContext = req.into();
        match self
            .inner
            .setxattr(
                context,
                ino,
                name.to_os_string(),
                value.to_vec(),
                flags,
                position,
            )
            .now_or_never()
            .expect("xattr future is ready")
        {
            Ok(_) => reply.ok(),
            Err(e) => reply.error(e),
        }
    }

    fn getxattr(
        &self,
        req: &Request,
        ino: INodeNo,
        name: &OsStr,
        size: u32,
        reply: fuser::ReplyXattr,
    ) {
        let context: RequestContext = req.into();
        let result = self
            .inner
            .getxattr(context, ino, name.to_os_string(), size)
            .now_or_never()
            .expect("xattr future is ready");
        reply_xattr(reply, result);
    }

    fn listxattr(&self, req: &Request, ino: INodeNo, size: u32, reply: fuser::ReplyXattr) {
        let context: RequestContext = req.into();
        let result = self
            .inner
            .listxattr(context, ino, size)
            .now_or_never()
            .expect("xattr future is ready");
        reply_xattr(reply, result);
    }

    fn removexattr(&self, req: &Request, ino: INodeNo, name: &OsStr, reply: fuser::ReplyEmpty) {
        let context: RequestContext = req.into();
        match self
            .inner
            .removexattr(context, ino, name.to_os_string())
            .now_or_never()
            .expect("xattr future is ready")
        {
            Ok(_) => reply.ok(),
            Err(e) => reply.error(e),
        }
    }

    fn access(&self, req: &Request, ino: INodeNo, mask: AccessFlags, reply: fuser::ReplyEmpty) {
        let context: RequestContext = req.into();
        let inner = self.inner.clone();
        self.spawn_tracked(req.unique(), async move {
            match inner.access(context, ino, mask).await {
                Ok(_) => reply.ok(),
                Err(e) => reply.error(e),
            }
        });
    }

    fn create(
        &self,
        req: &Request,
        parent: INodeNo,
        name: &OsStr,
        mode: u32,
        umask: u32,
        flags: i32,
        kill_suid_gid: bool,
        owner: fuser::Owner,
        reply: fuser::ReplyCreate,
    ) {
        let context: RequestContext = req.into();
        let inner = self.inner.clone();
        let name = name.to_os_string();
        self.spawn_tracked(req.unique(), async move {
            match inner
                .create(
                    context,
                    parent,
                    name,
                    mode,
                    umask,
                    flags,
                    kill_suid_gid,
                    owner,
                    &reply,
                )
                .await
            {
                Ok(response) => match &response.backing {
                    Some(backing) => reply.created_passthrough(
                        &response.ttl,
                        &response.attr,
                        response.generation,
                        response.fh,
                        response.flags,
                        backing,
                    ),
                    None => reply.created(
                        &response.ttl,
                        &response.attr,
                        response.generation,
                        response.fh,
                        response.flags,
                    ),
                },
                Err(e) => reply.error(e),
            }
        });
    }

    fn getlk(
        &self,
        req: &Request,
        ino: INodeNo,
        fh: FileHandle,
        lock_owner: LockOwner,
        start: u64,
        end: u64,
        typ: i32,
        pid: u32,
        reply: fuser::ReplyLock,
    ) {
        let context: RequestContext = req.into();
        let inner = self.inner.clone();
        self.spawn_tracked(req.unique(), async move {
            match inner
                .getlk(context, ino, fh, lock_owner, start, end, typ, pid)
                .await
            {
                Ok(response) => {
                    reply.locked(
                        response.lock.start,
                        response.lock.end,
                        response.lock.typ,
                        response.lock.pid,
                    );
                }
                Err(e) => reply.error(e),
            }
        });
    }

    fn setlk(
        &self,
        req: &Request,
        ino: INodeNo,
        fh: FileHandle,
        lock_owner: LockOwner,
        start: u64,
        end: u64,
        typ: i32,
        pid: u32,
        sleep: bool,
        reply: fuser::ReplyEmpty,
    ) {
        let context: RequestContext = req.into();
        let inner = self.inner.clone();
        self.spawn_tracked(req.unique(), async move {
            match inner
                .setlk(context, ino, fh, lock_owner, start, end, typ, pid, sleep)
                .await
            {
                Ok(_) => reply.ok(),
                Err(e) => reply.error(e),
            }
        });
    }

    fn bmap(&self, req: &Request, ino: INodeNo, blocksize: u32, idx: u64, reply: fuser::ReplyBmap) {
        let context: RequestContext = req.into();
        let inner = self.inner.clone();
        self.spawn_tracked(req.unique(), async move {
            match inner.bmap(context, ino, blocksize, idx).await {
                Ok(response) => reply.bmap(response.block),
                Err(e) => reply.error(e),
            }
        });
    }

    fn ioctl(
        &self,
        req: &Request,
        ino: INodeNo,
        fh: FileHandle,
        flags: IoctlFlags,
        cmd: u32,
        in_data: &[u8],
        out_size: u32,
        reply: fuser::ReplyIoctl,
    ) {
        let context: RequestContext = req.into();
        let inner = self.inner.clone();
        let in_data = in_data.to_vec();
        self.spawn_tracked(req.unique(), async move {
            match inner
                .ioctl(context, ino, fh, flags, cmd, in_data, out_size)
                .await
            {
                Ok(response) => reply.ioctl(response.result, &response.data),
                Err(e) => reply.error(e),
            }
        });
    }

    fn poll(
        &self,
        req: &Request,
        ino: INodeNo,
        fh: FileHandle,
        poll_notifier: PollNotifier,
        events: PollEvents,
        flags: PollFlags,
        reply: fuser::ReplyPoll,
    ) {
        let context: RequestContext = req.into();
        let inner = self.inner.clone();
        self.spawn_tracked(req.unique(), async move {
            match inner
                .poll(context, ino, fh, poll_notifier, events, flags)
                .await
            {
                Ok(response) => reply.poll(response.events),
                Err(e) => reply.error(e),
            }
        });
    }

    fn fallocate(
        &self,
        req: &Request,
        ino: INodeNo,
        fh: FileHandle,
        offset: u64,
        length: u64,
        mode: i32,
        reply: fuser::ReplyEmpty,
    ) {
        let context: RequestContext = req.into();
        let inner = self.inner.clone();
        self.spawn_tracked(req.unique(), async move {
            match inner
                .fallocate(context, ino, fh, offset, length, mode)
                .await
            {
                Ok(_) => reply.ok(),
                Err(e) => reply.error(e),
            }
        });
    }

    fn lseek(
        &self,
        req: &Request,
        ino: INodeNo,
        fh: FileHandle,
        offset: i64,
        whence: i32,
        reply: fuser::ReplyLseek,
    ) {
        let context: RequestContext = req.into();
        let inner = self.inner.clone();
        self.spawn_tracked(req.unique(), async move {
            match inner.lseek(context, ino, fh, offset, whence).await {
                Ok(response) => reply.offset(response.offset),
                Err(e) => reply.error(e),
            }
        });
    }

    fn copy_file_range(
        &self,
        req: &Request,
        ino_in: INodeNo,
        fh_in: FileHandle,
        offset_in: u64,
        ino_out: INodeNo,
        fh_out: FileHandle,
        offset_out: u64,
        len: u64,
        flags: CopyFileRangeFlags,
        reply: fuser::ReplyWrite,
    ) {
        let context: RequestContext = req.into();
        let inner = self.inner.clone();
        self.spawn_tracked(req.unique(), async move {
            match inner
                .copy_file_range(
                    context, ino_in, fh_in, offset_in, ino_out, fh_out, offset_out, len, flags,
                )
                .await
            {
                Ok(response) => reply.written(response.count),
                Err(e) => reply.error(e),
            }
        });
    }

    fn statx(
        &self,
        req: &Request,
        ino: INodeNo,
        fh: Option<FileHandle>,
        _flags: u32,
        mask: fuser::StatxMask,
        reply: fuser::ReplyStatx,
    ) {
        let context: RequestContext = req.into();
        let inner = self.inner.clone();
        self.spawn_tracked(req.unique(), async move {
            match inner.statx(context, ino, fh, mask).await {
                Ok(response) => reply.statx(&response.ttl, &response.attr),
                Err(e) => reply.error(e),
            }
        });
    }
}
