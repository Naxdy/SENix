//! A read-only pass-through filesystem over an existing directory.
//!
//! [`MetaFs`] exposes an existing filesystem tree (the *source*) through FUSE as
//! a faithful read-write pass-through overlay:
//!
//! * every operation — reads, writes, and structural mutations such as
//!   `create`, `mkdir`, `unlink`, `rename`, `setattr` — is passed through to
//!   the source exactly like the kernel would use it directly;
//! * read and write *content* I/O is handed to the kernel as FUSE passthrough,
//!   which uses an open descriptor of the backing file directly and never
//!   round-trips through this process;
//! * overlay inode numbers are synthetic and assigned *per path* (never taken
//!   from the backing `st_ino`), so two hard-linked store objects — which
//!   share one backing inode and therefore one on-disk xattr set — still
//!   expose distinct overlay inodes and can carry independent labels;
//! * extended attributes are stored in an in-memory map keyed by overlay inode
//!   number ([`XattrStore`]), so a process such as `SELinux` can label files
//!   without ever writing to the underlying filesystem.
//!
//! Making the filesystem read-only for the outside world is deliberately left
//! to the mount table (`MS_RDONLY`): nothing in this crate forces it, so the
//! Nix daemon can simply remount the store read-write inside its own private
//! mount namespace while every other process still sees a read-only overlay.

use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::{self, ErrorKind};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::FileExt;
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use dashmap::DashMap;
use fuser::{
    AccessFlags, BsdFileFlags, Errno, FileAttr, FileHandle, FileType, Filesystem, FopenFlags,
    Generation, INodeNo, InitFlags, IoctlFlags, KernelConfig, LockOwner, OpenAccMode, OpenFlags,
    RenameFlags, ReplyAttr, ReplyCreate, ReplyData, ReplyDirectory, ReplyDirectoryPlus, ReplyEmpty,
    ReplyEntry, ReplyIoctl, ReplyOpen, ReplyStatfs, ReplyWrite, ReplyXattr, Request, TimeOrNow,
    WriteFlags,
};
use log::{debug, error};
use nix::dir::Dir;
use nix::fcntl::{AtFlags, OFlag, openat, readlinkat, renameat};
use nix::sys::stat::{
    FchmodatFlags, FileStat, Mode, UtimensatFlags, fchmodat, fstat, fstatat, mkdirat, mknodat,
    utimensat,
};
use nix::sys::time::TimeSpec;
use nix::unistd::{Gid, Uid, UnlinkatFlags, faccessat, linkat, mkfifoat, symlinkat, unlinkat};
use std::time::UNIX_EPOCH;

use crate::xattrs::{SetError, XattrStore};

/// How long the kernel may cache lookups and attributes.
const TTL: Duration = Duration::from_secs(1);

/// A single entry of a cached directory listing.
struct ListingEntry {
    name: std::ffi::OsString,
    ino: u64,
    kind: FileType,
    attr: FileAttr,
}

/// Bookkeeping for one inode known to the kernel.
struct Node {
    /// Path of the same object on the underlying filesystem.
    path: PathBuf,
    /// Overlay inode number of the parent directory.
    parent: u64,
}

/// A faithful pass-through filesystem with in-memory extended attributes.
///
/// All fields are interior-mutable and the type is `Send + Sync`, so one
/// instance is shared by every request-handling thread.
pub struct MetaFs {
    /// File descriptor for the backing root directory, opened *before* the
    /// overlay is mounted. The daemon's working directory is switched into it
    /// so that every backing path can be resolved *relative to the descriptor*
    /// (never through the process root). That keeps the backing reachable even
    /// after an initrd root switch detaches the old path tree — exactly like
    /// the open handle itself — and also when the overlay is stacked directly
    /// on top of its own source.
    source_fd: File,
    /// The backing directory as given on the command line, for [`Self::reopen`].
    source: PathBuf,
    /// Count of FUSE requests served (diagnostics: reveals whether the kernel
    /// is still routing requests to us after an initrd root switch).
    requests: Arc<AtomicU64>,
    /// Overlay inode number -> underlying (working-directory-relative) path /
    /// parent overlay inode.
    ///
    /// The reserved root inode (`INodeNo::ROOT`, i.e. 1) is never stored here;
    /// it resolves to the working directory itself (`.`).
    ///
    /// Overlay inode numbers are *synthetic and per path*: they are minted by
    /// `next_ino`, never taken from the backing `st_ino`. Two hard-linked
    /// store objects therefore expose distinct overlay inodes even though they
    /// share one backing inode (and one on-disk xattr set), letting each path
    /// carry its own `SELinux` label in `xattrs`.
    inodes: DashMap<u64, Node>,
    /// Overlay inode allocator; ids start at 2 (1 is reserved for the root)
    /// and are never recycled for the daemon lifetime.
    next_ino: AtomicU64,
    /// Parent overlay inode -> child name -> child overlay inode (the reverse
    /// of `inodes`). Keeps the synthetic id stable across lookup, readdir and
    /// stat so the kernel never sees a path change identity.
    path_inos: DashMap<u64, DashMap<OsString, u64>>,
    /// Overlay inode -> the kernel passthrough backing ID, kept alive for the
    /// lifetime of the process. Only one backing ID may be handed to the
    /// kernel per inode, and it must stay alive for as long as any open
    /// handle exists, so we never drop it.
    backings: DashMap<u64, Arc<fuser::BackingId>>,
    /// Cached, name-sorted directory listings. The cache is invalidated by
    /// every structural mutation (create, unlink, rename, ...), since the
    /// source is now writable.
    listings: DashMap<u64, Arc<Vec<ListingEntry>>>,
    /// The only mutable state: in-memory extended attributes.
    xattrs: XattrStore,
    /// Monotonically increasing source for file handle values.
    next_fh: AtomicU64,
}

/// Building the attributes the kernel is handed from a raw `stat(2)` result.
trait FileAttrExt: Sized {
    fn from_stat(st: &FileStat) -> io::Result<Self>;
}

impl FileAttrExt for FileAttr {
    fn from_stat(st: &FileStat) -> io::Result<Self> {
        let kind = match st.st_mode & libc::S_IFMT {
            libc::S_IFDIR => FileType::Directory,
            libc::S_IFREG => FileType::RegularFile,
            libc::S_IFLNK => FileType::Symlink,
            libc::S_IFCHR => FileType::CharDevice,
            libc::S_IFBLK => FileType::BlockDevice,
            libc::S_IFIFO => FileType::NamedPipe,
            libc::S_IFSOCK => FileType::Socket,
            _ => {
                return Err(io::Error::new(
                    ErrorKind::InvalidData,
                    format!("unknown file type for inode {}", st.st_ino),
                ));
            }
        };
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        Ok(Self {
            ino: INodeNo(st.st_ino),
            size: st.st_size.max(0) as u64,
            blocks: st.st_blocks.max(0) as u64,
            atime: UNIX_EPOCH + Duration::from_secs(st.st_atime.max(0) as u64),
            mtime: UNIX_EPOCH + Duration::from_secs(st.st_mtime.max(0) as u64),
            ctime: UNIX_EPOCH + Duration::from_secs(st.st_ctime.max(0) as u64),
            crtime: UNIX_EPOCH,
            kind,
            perm: (st.st_mode & 0o7777) as u16,
            nlink: st.st_nlink as u32,
            uid: st.st_uid,
            gid: st.st_gid,
            rdev: st.st_rdev as u32,
            flags: 0,
            blksize: 4096,
        })
    }
}

impl MetaFs {
    /// The backing descriptor every `*at(2)` call is resolved against.
    const fn dir(&self) -> &File {
        &self.source_fd
    }

    /// Re-open the backing descriptor in the current mount namespace and
    /// re-anchor the working directory on it.
    ///
    /// A descriptor carries the mounts of the namespace it was resolved in, and
    /// `new` runs before the mount exists. The serving thread leaves that
    /// namespace before it starts (see `main.rs`) so its own resolution cannot
    /// reach the mount; the descriptor has to be taken again afterwards, or it
    /// keeps resolving in the namespace the mount lives in.
    pub fn reopen(&mut self) -> io::Result<()> {
        let source_fd = File::open(&self.source)?;
        nix::unistd::fchdir(&source_fd).map_err(|e| io::Error::from_raw_os_error(e as i32))?;
        debug!("metafs: backing re-anchored at {}", self.source.display());
        self.source_fd = source_fd;
        Ok(())
    }

    /// Create a filesystem backed by `source`.
    ///
    /// `source` must exist and be a directory and may be the same path as the
    /// mountpoint. The daemon's working directory is switched into the backing
    /// directory (via `fchdir` on the opened descriptor), after which all
    /// backing accesses are expressed relative to that directory.
    ///
    /// # Errors
    ///
    /// Returns an error if `source` cannot be opened, is not a directory, or
    /// if `fchdir` fails.
    pub fn new(source: &Path) -> io::Result<Self> {
        let source_fd = File::open(source)?;
        if !source_fd.metadata()?.is_dir() {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                format!("source is not a directory: {}", source.display()),
            ));
        }
        // Anchor the process working directory to the backing directory so
        // that relative paths resolve directly from the descriptor's dentry,
        // independent of the process root (which may no longer resolve after
        // an initrd root switch).
        nix::unistd::fchdir(&source_fd).map_err(|e| io::Error::from_raw_os_error(e as i32))?;
        // SAFETY: `source_fd` is valid and `st` is a valid out-pointer; the
        // magic identifies the backing filesystem in the log (overlayfs is
        // 0x794c7630, a fuse mount 0x65735546).
        let mut st = std::mem::MaybeUninit::<libc::statfs>::uninit();
        let fstype = if unsafe { libc::fstatfs(source_fd.as_raw_fd(), st.as_mut_ptr()) } == 0 {
            format!("{:#x}", unsafe { st.assume_init() }.f_type)
        } else {
            "?".to_string()
        };
        debug!(
            "metafs: backing via dirfd={}, source={}, fstype={fstype}",
            source_fd.as_raw_fd(),
            source.display()
        );
        Ok(Self {
            source_fd,
            source: source.to_path_buf(),
            requests: Arc::new(AtomicU64::new(0)),
            inodes: DashMap::new(),
            next_ino: AtomicU64::new(2),
            path_inos: DashMap::new(),
            backings: DashMap::new(),
            listings: DashMap::new(),
            xattrs: XattrStore::new(),
            next_fh: AtomicU64::new(1),
        })
    }

    /// Resolve an overlay inode number to a working-directory-relative path on
    /// the backing filesystem. The root resolves to `.` (the directory the
    /// daemon is anchored in), every other inode to the stored relative path.
    fn underlying_path(&self, ino: INodeNo) -> Option<PathBuf> {
        if ino == INodeNo::ROOT {
            Some(PathBuf::from("."))
        } else {
            self.inodes.get(&ino.0).map(|node| node.path.clone())
        }
    }

    /// Compose the backing path of a directory entry from its parent's path.
    ///
    /// The root resolves to `.`, and `Path::join` would make that `./name`.
    /// The distinction matters: the mount is attached at the backing root
    /// itself, and a path walk crosses an attached mount only on the `.`
    /// component — a bare `name` lookup goes straight to the backing dentry,
    /// while `./name` re-enters this daemon's own FUSE mount. Every re-entry is
    /// a nested request back to this process (which deadlocks once its serving
    /// threads are used up) and it makes the daemon's own writes obey the
    /// read-only flag the caller's mount carries. Compose without the prefix.
    fn join(parent: &Path, name: &OsStr) -> PathBuf {
        if parent == Path::new(".") {
            PathBuf::from(name)
        } else {
            parent.join(name)
        }
    }

    /// Register the inode -> path mapping after a stat, unless it collides with
    /// the reserved root inode (which never happens in practice on Linux
    /// filesystems, where inode 1 is not assigned to user-visible files).
    fn remember(&self, ino: INodeNo, path: PathBuf, parent: INodeNo) {
        if ino != INodeNo::ROOT {
            self.inodes.entry(ino.0).or_insert(Node {
                path,
                parent: parent.0,
            });
        }
    }

    /// Forget the per-path mappings of `root` and everything beneath it.
    ///
    /// Used when a rename replaces (unlinks) an existing entry: its overlay
    /// inode and those of its descendants no longer correspond to any path.
    fn drop_subtree(&self, root: &Path) {
        let victims: Vec<(u64, PathBuf, u64)> = self
            .inodes
            .iter()
            .filter(|e| e.value().path.starts_with(root))
            .map(|e| (*e.key(), e.value().path.clone(), e.value().parent))
            .collect();
        for (ino, path, parent) in victims {
            if let Some(name) = path.file_name() {
                if let Some(map) = self.path_inos.get(&parent) {
                    map.remove(name);
                }
            }
            self.inodes.remove(&ino);
        }
    }

    /// Drop the per-path overlay-inode mapping for a removed directory entry.
    ///
    /// Overlay inode numbers are minted per path, so a name that is removed and
    /// later created again must receive a *fresh* inode. Reusing the removed
    /// one would carry its in-memory attributes — most importantly an SELinux
    /// label — onto unrelated new content.
    ///
    /// Only the name -> inode mapping is dropped: the inode itself (and its
    /// attributes) is kept, because the kernel may still hold references to it
    /// (e.g. an unlinked-but-open file), and metafs deliberately never frees
    /// inodes on `forget` so that labels are never lost to cache eviction.
    fn forget_path(&self, parent: INodeNo, name: &OsStr) {
        if let Some(children) = self.path_inos.get(&parent.0) {
            children.remove(name);
        }
    }

    /// Stable synthetic overlay inode for the child `name` of overlay inode
    /// `parent`.
    ///
    /// Overlay inodes are assigned *per path*, not per backing inode: two
    /// hard-linked store objects (one backing inode, therefore one on-disk
    /// xattr set) receive distinct overlay inodes so metafs can carry
    /// independent labels for each path. The root (`INodeNo::ROOT`, i.e. 1)
    /// is never minted here; ids are monotonic and never recycled. Concurrent
    /// lookups for the same child race to the same `DashMap` entry, so only
    /// one id is ever handed out for a given path.
    fn ino_for(&self, parent: u64, name: &OsStr) -> u64 {
        let children = self.path_inos.entry(parent).or_default();
        if let Some(ino) = children.get(name) {
            return *ino;
        }
        *children
            .entry(name.to_os_string())
            .or_insert_with(|| self.next_ino.fetch_add(1, Ordering::Relaxed))
    }

    /// Build the `FileAttr` equivalent of `lstat(2)` on `path`, resolved from
    /// the backing descriptor.
    fn build_attr(&self, path: &Path) -> io::Result<FileAttr> {
        let st = fstatat(self.dir(), path, AtFlags::AT_SYMLINK_NOFOLLOW).map_err(|e| {
            if e == nix::errno::Errno::ENOENT {
                debug!("metafs: backing lstat {}: {e}", path.display());
            } else {
                error!("metafs: backing lstat {} failed: {e}", path.display());
            }
            io::Error::from(e)
        })?;
        let attr = FileAttr::from_stat(&st)?;
        if attr.kind == FileType::RegularFile && attr.perm & 0o111 == 0 {
            log::debug!(
                "metafs: non-exec regular {} perm={:#06o} size={}",
                path.display(),
                attr.perm,
                attr.size
            );
        }
        Ok(attr)
    }

    /// Build the `FileAttr` for an overlay inode.
    ///
    /// The root is read through the pre-opened backing descriptor (fstat), so
    /// this yields the real directory attributes even when the overlay is
    /// stacked directly on top of its own source.
    fn build_attr_for(&self, ino: INodeNo) -> io::Result<FileAttr> {
        if ino == INodeNo::ROOT {
            let mut attr = match fstatat(self.dir(), Path::new("."), AtFlags::AT_SYMLINK_NOFOLLOW) {
                Ok(st) => FileAttr::from_stat(&st),
                Err(e) => {
                    error!("metafs: fstat of the backing root failed: {e}");
                    return Err(e.into());
                }
            }?;
            attr.ino = INodeNo::ROOT;
            return Ok(attr);
        }
        let path = self.underlying_path(ino).ok_or_else(|| {
            error!("metafs: no path for inode {ino}");
            io::Error::new(ErrorKind::NotFound, format!("no path for inode {ino}"))
        })?;
        let mut attr = self.build_attr(&path)?;
        // The caller addresses this inode by its *overlay* number; never echo
        // the backing inode (hard-link aliases differ per path, not per inode).
        attr.ino = ino;
        Ok(attr)
    }

    /// Convert a nix errno into an `io::Error` for reply propagation.
    fn errno(e: nix::errno::Errno) -> io::Error {
        io::Error::from_raw_os_error(e as i32)
    }

    /// Apply `atime`/`mtime` to the backing file behind `path`.
    ///
    /// `TimeOrNow::Now` is expressed as `UTIME_NOW` so the kernel can stamp the
    /// current time itself.
    fn set_times(&self, path: &Path, atime: TimeOrNow, mtime: TimeOrNow) -> io::Result<()> {
        fn spec(time: TimeOrNow) -> TimeSpec {
            match time {
                TimeOrNow::SpecificTime(t) => {
                    let d = t.duration_since(UNIX_EPOCH).unwrap_or_default();
                    TimeSpec::new(
                        i64::try_from(d.as_secs()).unwrap_or(i64::MAX),
                        i64::from(d.subsec_nanos()),
                    )
                }
                TimeOrNow::Now => TimeSpec::UTIME_NOW,
            }
        }
        utimensat(
            self.dir(),
            path,
            &spec(atime),
            &spec(mtime),
            UtimensatFlags::FollowSymlink,
        )
        .map_err(Into::into)
    }

    /// Common tail for operations that materialize a new directory entry
    /// (`mkdir`, `symlink`, `link`, `mknod`): drop the parent's cached listing
    /// (it is now stale), register the new inode, and return its attributes.
    ///
    /// Callers must ensure the entry already exists on the backing filesystem.
    fn attr_after_create(
        &self,
        path: PathBuf,
        parent: INodeNo,
        name: &OsStr,
    ) -> io::Result<FileAttr> {
        let mut attr = self.build_attr(&path)?;
        attr.ino = INodeNo(self.ino_for(parent.0, name));
        self.remember(attr.ino, path, parent);
        self.listings.remove(&parent.0);
        Ok(attr)
    }

    /// Give a freshly created directory entry the ownership of the FUSE caller.
    ///
    /// With `default_permissions` the kernel already checked the caller's access,
    /// but the backing operation is performed by this daemon, which runs as root.
    /// Without this, every created entry would be owned by root — un-writable by
    /// any non-root creator such as the Nix build users creating store paths.
    ///
    /// `lchown` is used so that a symlink itself (not its target) is affected.
    fn chown_to_request(&self, req: &Request, path: &Path) -> io::Result<()> {
        nix::unistd::fchownat(
            self.dir(),
            path,
            Some(Uid::from_raw(req.uid())),
            Some(Gid::from_raw(req.gid())),
            AtFlags::AT_SYMLINK_NOFOLLOW,
        )
        .map_err(Into::into)
    }

    /// Return the cached, name-sorted listing for a directory inode, building
    /// and caching it on first use.
    fn dir_listing(&self, ino: INodeNo) -> io::Result<Arc<Vec<ListingEntry>>> {
        if let Some(listing) = self.listings.get(&ino.0) {
            return Ok(Arc::clone(&listing));
        }

        let dir_path = self.underlying_path(ino).ok_or_else(|| {
            io::Error::new(ErrorKind::NotFound, format!("no path for inode {ino}"))
        })?;
        let dir_attr = self.build_attr_for(ino)?;
        // The ".." entry should reference the parent directory. The root's
        // parent is itself (the mount boundary).
        let parent_ino = self.inodes.get(&ino.0).map_or(ino.0, |node| node.parent);

        let mut entries = vec![
            ListingEntry {
                name: ".".into(),
                ino: ino.0,
                kind: FileType::Directory,
                attr: dir_attr,
            },
            ListingEntry {
                name: "..".into(),
                ino: parent_ino,
                kind: FileType::Directory,
                attr: {
                    let mut attr = dir_attr;
                    attr.ino = INodeNo(parent_ino);
                    attr
                },
            },
        ];

        let mut reader = match Dir::openat(
            self.dir(),
            &dir_path,
            OFlag::O_DIRECTORY | OFlag::O_RDONLY | OFlag::O_CLOEXEC,
            Mode::empty(),
        ) {
            Ok(reader) => reader,
            Err(e) => {
                error!(
                    "metafs: read_dir {} for ino {ino} failed: {e}",
                    dir_path.display()
                );
                return Err(e.into());
            }
        };

        for child in reader.iter() {
            let child = match child {
                Ok(child) => child,
                Err(e) => {
                    error!("metafs: read_dir {} entry failed: {e}", dir_path.display());
                    return Err(e.into());
                }
            };
            let name = OsStr::from_bytes(child.file_name().to_bytes()).to_os_string();
            let child_path = Self::join(&dir_path, &name);
            let mut attr = self.build_attr(&child_path)?;
            // Per-path overlay inode, consistent with `lookup`.
            attr.ino = INodeNo(self.ino_for(ino.0, &name));
            self.remember(attr.ino, child_path, ino);
            entries.push(ListingEntry {
                name,
                ino: attr.ino.0,
                kind: attr.kind,
                attr,
            });
        }

        debug!(
            "metafs: listing {ino} via {}: {} real entries",
            dir_path.display(),
            entries.len().saturating_sub(2)
        );
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        let listing = Arc::new(entries);
        self.listings.insert(ino.0, Arc::clone(&listing));
        Ok(listing)
    }
}

impl Filesystem for MetaFs {
    fn init(&mut self, _req: &Request, config: &mut KernelConfig) -> io::Result<()> {
        // Ask the kernel to use READDIRPLUS / directory caching and, most
        // importantly, FUSE passthrough (assumed available). Passthrough does
        // not become active until the connection's `max_stack_depth` is > 0
        // (the kernel refuses the backing-open ioctl with EPERM otherwise);
        // 2 also permits backing files on a stacked filesystem (e.g. the
        // NixOS store overlay). No userspace read proxy is involved.
        let _ = config.add_capabilities(InitFlags::FUSE_DO_READDIRPLUS);
        let _ = config.add_capabilities(InitFlags::FUSE_PASSTHROUGH);
        let _ = config.set_max_stack_depth(2);
        Ok(())
    }

    fn lookup(&self, _req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEntry) {
        self.requests.fetch_add(1, Ordering::Relaxed);
        let Some(parent_path) = self.underlying_path(parent) else {
            error!(
                "metafs: lookup {:?}: no path for parent inode {}",
                name, parent
            );
            reply.error(Errno::ENOENT);
            return;
        };
        let path = Self::join(&parent_path, name);
        match self.build_attr(&path) {
            Ok(mut attr) => {
                // Assign the per-path overlay inode, never the backing ino.
                attr.ino = INodeNo(self.ino_for(parent.0, name));
                self.remember(attr.ino, path, parent);
                reply.entry(&TTL, &attr, Generation(0));
            }
            Err(e) => reply.error(e.into()),
        }
    }

    fn getattr(&self, _req: &Request, ino: INodeNo, _fh: Option<FileHandle>, reply: ReplyAttr) {
        match self.build_attr_for(ino) {
            Ok(attr) => reply.attr(&TTL, &attr),
            Err(e) => reply.error(e.into()),
        }
    }

    fn setattr(
        &self,
        _req: &Request,
        ino: INodeNo,
        mode: Option<u32>,
        uid: Option<u32>,
        gid: Option<u32>,
        size: Option<u64>,
        atime: Option<TimeOrNow>,
        mtime: Option<TimeOrNow>,
        _ctime: Option<std::time::SystemTime>,
        _fh: Option<FileHandle>,
        _crtime: Option<std::time::SystemTime>,
        _chgtime: Option<std::time::SystemTime>,
        _bkuptime: Option<std::time::SystemTime>,
        _flags: Option<BsdFileFlags>,
        reply: ReplyAttr,
    ) {
        let Some(path) = self.underlying_path(ino) else {
            reply.error(Errno::ENOENT);
            return;
        };
        // Apply attribute changes to the backing file; this is a genuine
        // read-write pass-through.
        if let Some(mode) = mode {
            if let Err(e) = fchmodat(
                self.dir(),
                &path,
                Mode::from_bits_truncate(mode & 0o7777),
                FchmodatFlags::FollowSymlink,
            ) {
                error!("metafs: chmod {} failed: {e}", path.display());
                reply.error(Self::errno(e).into());
                return;
            }
        }
        if uid.is_some() || gid.is_some() {
            let owner = uid.map(Uid::from_raw);
            let group = gid.map(Gid::from_raw);
            if let Err(e) = nix::unistd::fchownat(
                self.dir(),
                &path,
                owner,
                group,
                AtFlags::AT_SYMLINK_NOFOLLOW,
            ) {
                error!("metafs: chown {} failed: {e}", path.display());
                reply.error(Self::errno(e).into());
                return;
            }
        }
        if let Some(size) = size {
            match openat(self.dir(), &path, OFlag::O_WRONLY, Mode::empty()).map(File::from) {
                Ok(f) => {
                    if let Err(e) = f.set_len(size) {
                        error!("metafs: truncate {} failed: {e}", path.display());
                        reply.error(e.into());
                        return;
                    }
                }
                Err(e) => {
                    error!("metafs: truncate open {} failed: {e}", path.display());
                    reply.error(Self::errno(e).into());
                    return;
                }
            }
        }
        if (atime.is_some() || mtime.is_some())
            && let Err(e) = self.set_times(
                &path,
                atime.unwrap_or(TimeOrNow::Now),
                mtime.unwrap_or(TimeOrNow::Now),
            )
        {
            error!("metafs: utimens {} failed: {e}", path.display());
            reply.error(e.into());
            return;
        }
        match self.build_attr(&path) {
            Ok(attr) => reply.attr(&TTL, &attr),
            Err(e) => reply.error(e.into()),
        }
    }

    fn readlink(&self, _req: &Request, ino: INodeNo, reply: ReplyData) {
        let Some(path) = self.underlying_path(ino) else {
            reply.error(Errno::ENOENT);
            return;
        };
        match readlinkat(self.dir(), &path) {
            Ok(target) => reply.data(target.as_os_str().as_encoded_bytes()),
            Err(e) => reply.error(Self::errno(e).into()),
        }
    }

    fn mknod(
        &self,
        req: &Request,
        parent: INodeNo,
        name: &OsStr,
        mode: u32,
        umask: u32,
        rdev: u32,
        reply: ReplyEntry,
    ) {
        let Some(parent_path) = self.underlying_path(parent) else {
            reply.error(Errno::ENOENT);
            return;
        };
        let path = Self::join(&parent_path, name);
        let mode = mode & 0o7777 & !umask;
        let kind = mode & libc::S_IFMT;
        let result: io::Result<()> = match kind {
            libc::S_IFREG => openat(
                self.dir(),
                &path,
                OFlag::O_CREAT | OFlag::O_EXCL | OFlag::O_WRONLY,
                Mode::from_bits_truncate(mode),
            )
            .map(drop)
            .map_err(Into::into),
            libc::S_IFIFO => mkfifoat(
                self.dir(),
                &path,
                Mode::from_bits_truncate(mode | libc::S_IFIFO),
            )
            .map_err(Into::into),
            libc::S_IFCHR | libc::S_IFBLK | libc::S_IFSOCK => {
                let flag = match kind {
                    libc::S_IFCHR => nix::sys::stat::SFlag::S_IFCHR,
                    libc::S_IFBLK => nix::sys::stat::SFlag::S_IFBLK,
                    _ => nix::sys::stat::SFlag::S_IFSOCK,
                };
                // FUSE encodes device numbers with the legacy scheme; decode
                // before handing them to mknod.
                let major = ((rdev >> 8) & 0xfff) as libc::c_uint;
                let minor = ((rdev & 0xff) | ((rdev >> 12) & 0xfff00)) as libc::c_uint;
                mknodat(
                    self.dir(),
                    &path,
                    flag,
                    Mode::from_bits_truncate(mode),
                    libc::makedev(major, minor),
                )
                .map_err(Into::into)
            }
            _ => Err(ErrorKind::Unsupported.into()),
        };
        match result.and_then(|()| {
            self.chown_to_request(req, &path)?;
            self.attr_after_create(path, parent, name)
        }) {
            Ok(attr) => reply.entry(&TTL, &attr, Generation(0)),
            Err(e) => {
                if kind == libc::S_IFREG {
                    log::debug!(
                        "metafs: mknod {}: {e}",
                        Self::join(&parent_path, name).display()
                    );
                }
                reply.error(e.into());
            }
        }
    }

    fn mkdir(
        &self,
        req: &Request,
        parent: INodeNo,
        name: &OsStr,
        mode: u32,
        umask: u32,
        reply: ReplyEntry,
    ) {
        let Some(parent_path) = self.underlying_path(parent) else {
            reply.error(Errno::ENOENT);
            return;
        };
        let path = Self::join(&parent_path, name);
        let result = mkdirat(self.dir(), &path, Mode::from_bits_truncate(mode & !umask))
            .map_err(io::Error::from)
            .and_then(|()| {
                self.chown_to_request(req, &path)?;
                self.attr_after_create(path, parent, name)
            });
        match result {
            Ok(attr) => reply.entry(&TTL, &attr, Generation(0)),
            Err(e) => reply.error(e.into()),
        }
    }

    fn unlink(&self, _req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEmpty) {
        let Some(parent_path) = self.underlying_path(parent) else {
            reply.error(Errno::ENOENT);
            return;
        };
        match unlinkat(
            self.dir(),
            &Self::join(&parent_path, name),
            UnlinkatFlags::NoRemoveDir,
        ) {
            Ok(()) => {
                self.listings.remove(&parent.0);
                self.forget_path(parent, name);
                reply.ok();
            }
            Err(e) => {
                debug!(
                    "metafs: unlink {}/{}: {e}",
                    parent_path.display(),
                    name.to_string_lossy()
                );
                reply.error(Self::errno(e).into());
            }
        }
    }

    fn rmdir(&self, _req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEmpty) {
        let Some(parent_path) = self.underlying_path(parent) else {
            reply.error(Errno::ENOENT);
            return;
        };
        match unlinkat(
            self.dir(),
            &Self::join(&parent_path, name),
            UnlinkatFlags::RemoveDir,
        ) {
            Ok(()) => {
                self.listings.remove(&parent.0);
                self.forget_path(parent, name);
                reply.ok();
            }
            Err(e) => {
                debug!(
                    "metafs: rmdir {}/{}: {e}",
                    parent_path.display(),
                    name.to_string_lossy()
                );
                reply.error(Self::errno(e).into());
            }
        }
    }

    fn symlink(
        &self,
        req: &Request,
        parent: INodeNo,
        link_name: &OsStr,
        target: &Path,
        reply: ReplyEntry,
    ) {
        let Some(parent_path) = self.underlying_path(parent) else {
            reply.error(Errno::ENOENT);
            return;
        };
        let path = Self::join(&parent_path, link_name);
        let result = symlinkat(target, self.dir(), &path)
            .map_err(io::Error::from)
            .and_then(|()| {
                self.chown_to_request(req, &path)?;
                self.attr_after_create(path, parent, link_name)
            });
        match result {
            Ok(attr) => reply.entry(&TTL, &attr, Generation(0)),
            Err(e) => reply.error(e.into()),
        }
    }

    fn rename(
        &self,
        _req: &Request,
        parent: INodeNo,
        name: &OsStr,
        newparent: INodeNo,
        newname: &OsStr,
        _flags: RenameFlags,
        reply: ReplyEmpty,
    ) {
        let (Some(parent_path), Some(new_parent_path)) = (
            self.underlying_path(parent),
            self.underlying_path(newparent),
        ) else {
            reply.error(Errno::ENOENT);
            return;
        };
        let from = Self::join(&parent_path, name);
        let to = Self::join(&new_parent_path, newname);
        // The moved object keeps its synthetic overlay inode; claim the new
        // name under the *same* inode so its xattrs (and label) move with it.
        let moved_ino = self
            .path_inos
            .get(&parent.0)
            .and_then(|m| m.get(name).map(|v| *v));
        // An entry being replaced by the rename is unlinked; its mapping (and
        // that of its subtree) must not survive.
        let replaced_ino = self
            .path_inos
            .get(&newparent.0)
            .and_then(|m| m.get(newname).map(|v| *v))
            .filter(|ino| Some(*ino) != moved_ino);
        match renameat(self.dir(), &from, self.dir(), &to) {
            Ok(()) => {
                if let Some(ino) = moved_ino {
                    if let Some(mut node) = self.inodes.get_mut(&ino) {
                        node.path = to.clone();
                        node.parent = newparent.0;
                    }
                    // The overlay inode is shared with every already-remembered
                    // descendant, and each inode is resolved by its recorded
                    // path. Their paths must move with the directory, or a
                    // descendant keeps pointing at the old location — which may
                    // be transient (e.g. Nix's sandbox chroot inside the store)
                    // and become unresolvable once it is gone.
                    //
                    // Only a directory rename can move descendants; skip the
                    // scan for the common case of a file being renamed.
                    if self
                        .build_attr(&to)
                        .map(|attr| attr.kind == FileType::Directory)
                        .unwrap_or(false)
                    {
                        for mut entry in self.inodes.iter_mut() {
                            if *entry.key() == ino {
                                continue;
                            }
                            let suffix = entry
                                .value()
                                .path
                                .strip_prefix(&from)
                                .map(Path::to_path_buf);
                            if let Ok(suffix) = suffix {
                                entry.value_mut().path = to.join(suffix);
                            }
                        }
                    }
                }
                // The old name is now free; a new entry created there must get a
                // fresh overlay inode rather than inheriting the moved one.
                if let Some(map) = self.path_inos.get(&parent.0) {
                    map.remove(name);
                }
                if let Some(ino) = replaced_ino {
                    if let Some(path) = self.inodes.get(&ino).map(|n| n.path.clone()) {
                        self.drop_subtree(&path);
                    }
                }
                if let Some(ino) = moved_ino {
                    self.path_inos
                        .entry(newparent.0)
                        .or_default()
                        .insert(newname.to_os_string(), ino);
                }
                self.listings.remove(&parent.0);
                self.listings.remove(&newparent.0);
                reply.ok();
            }
            Err(e) => {
                error!(
                    "metafs: rename {} -> {} failed: {e}",
                    from.display(),
                    to.display()
                );
                reply.error(Self::errno(e).into());
            }
        }
    }

    fn link(
        &self,
        _req: &Request,
        ino: INodeNo,
        newparent: INodeNo,
        newname: &OsStr,
        reply: ReplyEntry,
    ) {
        let (Some(old_path), Some(new_parent_path)) =
            (self.underlying_path(ino), self.underlying_path(newparent))
        else {
            reply.error(Errno::ENOENT);
            return;
        };
        let path = Self::join(&new_parent_path, newname);
        // A hard link shares *content* with the source object, but gets its
        // own synthetic overlay inode so it can carry an independent label.
        let result = linkat(self.dir(), &old_path, self.dir(), &path, AtFlags::empty())
            .map_err(io::Error::from)
            .and_then(|()| self.attr_after_create(path, newparent, newname));
        match result {
            Ok(attr) => reply.entry(&TTL, &attr, Generation(0)),
            Err(e) => reply.error(e.into()),
        }
    }

    #[cfg(target_os = "macos")]
    fn exchange(
        &self,
        _req: &Request,
        _parent: INodeNo,
        _name: &OsStr,
        _newparent: INodeNo,
        _newname: &OsStr,
        _options: u64,
        reply: ReplyEmpty,
    ) {
        reply.error(Errno::EROFS);
    }

    fn open(&self, _req: &Request, ino: INodeNo, flags: OpenFlags, reply: ReplyOpen) {
        let Some(path) = self.underlying_path(ino) else {
            reply.error(Errno::ENOENT);
            return;
        };
        // Open the backing with the requested access mode so the kernel can
        // forward both reads and writes straight through: passthrough I/O uses
        // this exact descriptor, and a read-only fd cannot serve forwarded
        // writes.
        let write = flags.acc_mode() != OpenAccMode::O_RDONLY;
        let oflag = if write {
            OFlag::O_RDWR
        } else {
            OFlag::O_RDONLY
        };
        let file = match openat(self.dir(), &path, oflag, Mode::empty()).map(File::from) {
            Ok(file) => file,
            Err(e) => {
                error!("metafs: open {} failed: {e}", path.display());
                reply.error(Self::errno(e).into());
                return;
            }
        };
        let fh = self.next_fh.fetch_add(1, Ordering::Relaxed);

        // FUSE passthrough: register the backing file with the kernel so
        // reads are served straight from this fd. The kernel refuses a
        // different backing ID for an inode that already has one, so reuse a
        // single BackingId per inode (kept alive for the process lifetime).
        match reply.open_backing(&file) {
            Ok(backing) => {
                let entry = self
                    .backings
                    .entry(ino.0)
                    .or_insert_with(|| Arc::new(backing));
                reply.opened_passthrough(FileHandle(fh), FopenFlags::empty(), &entry);
            }
            Err(e) => {
                log::warn!(
                    "metafs: passthrough unavailable for {}: {e}",
                    path.display()
                );
                reply.opened(FileHandle(fh), FopenFlags::empty());
            }
        }
    }

    fn write(
        &self,
        _req: &Request,
        ino: INodeNo,
        _fh: FileHandle,
        offset: u64,
        data: &[u8],
        _write_flags: WriteFlags,
        _flags: OpenFlags,
        _lock_owner: Option<LockOwner>,
        reply: ReplyWrite,
    ) {
        // Normally the kernel forwards writes straight to the passthrough
        // backing fd and this handler is never entered. If one does arrive
        // (e.g. an open whose passthrough registration failed), write through
        // to the backing filesystem exactly as the kernel would.
        let Some(path) = self.underlying_path(ino) else {
            reply.error(Errno::ENOENT);
            return;
        };
        let file = match openat(self.dir(), &path, OFlag::O_WRONLY, Mode::empty()).map(File::from) {
            Ok(file) => file,
            Err(e) => {
                error!("metafs: write open {} failed: {e}", path.display());
                reply.error(Self::errno(e).into());
                return;
            }
        };
        match file.write_all_at(data, offset) {
            Ok(()) => {
                let written = u32::try_from(data.len()).unwrap_or(u32::MAX);
                reply.written(written);
            }
            Err(e) => reply.error(e.into()),
        }
    }

    fn flush(
        &self,
        _req: &Request,
        _ino: INodeNo,
        _fh: FileHandle,
        _lock_owner: LockOwner,
        reply: ReplyEmpty,
    ) {
        // Nothing is buffered in userspace; the source is authoritative.
        reply.ok();
    }

    fn release(
        &self,
        _req: &Request,
        _ino: INodeNo,
        _fh: FileHandle,
        _flags: OpenFlags,
        _lock_owner: Option<LockOwner>,
        _flush: bool,
        reply: ReplyEmpty,
    ) {
        // The backing BackingId is intentionally kept alive for the process
        // lifetime; nothing to release in userspace.
        reply.ok();
    }

    fn opendir(&self, _req: &Request, _ino: INodeNo, _flags: OpenFlags, reply: ReplyOpen) {
        // Keep the page-cache flag for file content but not the directory-
        // entry cache: this filesystem is mutable, and `self.listings` (which
        // we invalidate on every structural change) is the only authoritative
        // readdir source.
        reply.opened(FileHandle(0), FopenFlags::FOPEN_KEEP_CACHE);
    }

    fn readdir(
        &self,
        _req: &Request,
        ino: INodeNo,
        _fh: FileHandle,
        offset: u64,
        mut reply: ReplyDirectory,
    ) {
        let listing = match self.dir_listing(ino) {
            Ok(listing) => listing,
            Err(e) => {
                reply.error(e.into());
                return;
            }
        };
        for (i, entry) in listing
            .iter()
            .enumerate()
            .skip(usize::try_from(offset).unwrap_or(usize::MAX))
        {
            if reply.add(INodeNo(entry.ino), (i + 1) as u64, entry.kind, &entry.name) {
                break;
            }
        }
        reply.ok();
    }

    fn readdirplus(
        &self,
        _req: &Request,
        ino: INodeNo,
        _fh: FileHandle,
        offset: u64,
        mut reply: ReplyDirectoryPlus,
    ) {
        let listing = match self.dir_listing(ino) {
            Ok(listing) => listing,
            Err(e) => {
                reply.error(e.into());
                return;
            }
        };
        for (i, entry) in listing
            .iter()
            .enumerate()
            .skip(usize::try_from(offset).unwrap_or(usize::MAX))
        {
            if reply.add(
                INodeNo(entry.ino),
                (i + 1) as u64,
                &entry.name,
                &TTL,
                &entry.attr,
                Generation(0),
            ) {
                break;
            }
        }
        reply.ok();
    }

    fn releasedir(
        &self,
        _req: &Request,
        _ino: INodeNo,
        _fh: FileHandle,
        _flags: OpenFlags,
        reply: ReplyEmpty,
    ) {
        reply.ok();
    }

    fn fsync(
        &self,
        _req: &Request,
        _ino: INodeNo,
        _fh: FileHandle,
        _datasync: bool,
        reply: ReplyEmpty,
    ) {
        reply.ok();
    }

    fn fsyncdir(
        &self,
        _req: &Request,
        _ino: INodeNo,
        _fh: FileHandle,
        _datasync: bool,
        reply: ReplyEmpty,
    ) {
        reply.ok();
    }

    fn statfs(&self, _req: &Request, _ino: INodeNo, reply: ReplyStatfs) {
        #[allow(clippy::cast_possible_truncation)]
        match nix::sys::statvfs::fstatvfs(&self.source_fd) {
            Ok(st) => reply.statfs(
                st.blocks(),
                st.blocks_free(),
                st.blocks_available(),
                st.files(),
                st.files_free(),
                st.fragment_size() as u32,
                st.name_max() as u32,
                st.fragment_size() as u32,
            ),
            Err(_) => reply.error(Errno::EIO),
        }
    }

    fn setxattr(
        &self,
        _req: &Request,
        ino: INodeNo,
        name: &OsStr,
        value: &[u8],
        flags: i32,
        _position: u32,
        reply: ReplyEmpty,
    ) {
        let path = self
            .underlying_path(ino)
            .map_or_else(|| "?".into(), |p| p.display().to_string());
        let value_dbg = if name == OsStr::new("security.selinux") {
            format!("{value:?}")
        } else {
            format!("<{} bytes>", value.len())
        };
        log::debug!(
            "metafs: SETXATTR ino={} {} flags={flags} path={} value={value_dbg}",
            ino.0,
            name.to_string_lossy(),
            path
        );
        match self
            .xattrs
            .set(ino.0, name.to_os_string(), value.to_vec(), flags)
        {
            Ok(()) => reply.ok(),
            Err(SetError::Exists) => reply.error(Errno::EEXIST),
            Err(SetError::NoAttribute) => reply.error(Errno::NO_XATTR),
        }
    }

    fn getxattr(&self, _req: &Request, ino: INodeNo, name: &OsStr, size: u32, reply: ReplyXattr) {
        let Some(value) = self.xattrs.get(ino.0, name) else {
            log::debug!(
                "metafs: GETXATTR ino={} {} size={size} -> ENODATA",
                ino.0,
                name.to_string_lossy()
            );
            reply.error(Errno::NO_XATTR);
            return;
        };
        let len = u32::try_from(value.len()).unwrap_or(u32::MAX);
        log::debug!(
            "metafs: GETXATTR ino={} {} size={size} len={len}",
            ino.0,
            name.to_string_lossy()
        );
        if size == 0 {
            reply.size(len);
        } else if len > size {
            reply.error(Errno::ERANGE);
        } else {
            reply.data(&value);
        }
    }

    fn listxattr(&self, _req: &Request, ino: INodeNo, size: u32, reply: ReplyXattr) {
        let names = self.xattrs.list(ino.0);
        // Each name is NUL-terminated in the wire format.
        let total = u32::try_from(names.iter().map(|n| n.len()).sum::<usize>() + names.len())
            .unwrap_or(u32::MAX);
        if size == 0 {
            reply.size(total);
        } else if total > size {
            reply.error(Errno::ERANGE);
        } else {
            let mut buf = Vec::with_capacity(total as usize);
            for name in &names {
                buf.extend_from_slice(name.as_encoded_bytes());
                buf.push(0);
            }
            reply.data(&buf);
        }
    }

    fn removexattr(&self, _req: &Request, ino: INodeNo, name: &OsStr, reply: ReplyEmpty) {
        if self.xattrs.remove(ino.0, name) {
            reply.ok();
        } else {
            reply.error(Errno::NO_XATTR);
        }
    }

    fn access(&self, _req: &Request, ino: INodeNo, mask: AccessFlags, reply: ReplyEmpty) {
        let Some(path) = self.underlying_path(ino) else {
            reply.error(Errno::ENOENT);
            return;
        };
        let flags = nix::unistd::AccessFlags::from_bits_truncate(mask.bits());
        if let Err(e) = faccessat(self.dir(), &path, flags, AtFlags::empty()) {
            if e == nix::errno::Errno::ENOENT {
                debug!("metafs: access {}: {e}", path.display());
            } else {
                error!(
                    "metafs: access {} mask={} failed: {e}",
                    path.display(),
                    mask
                );
            }
            reply.error(Self::errno(e).into());
        } else {
            reply.ok();
        }
    }

    fn create(
        &self,
        req: &Request,
        parent: INodeNo,
        name: &OsStr,
        mode: u32,
        umask: u32,
        flags: i32,
        reply: ReplyCreate,
    ) {
        let Some(parent_path) = self.underlying_path(parent) else {
            reply.error(Errno::ENOENT);
            return;
        };
        let path = Self::join(&parent_path, name);
        let write = (flags & libc::O_ACCMODE) != libc::O_RDONLY;
        let oflag = if write {
            OFlag::O_RDWR
        } else {
            OFlag::O_RDONLY
        };
        let file = match openat(
            self.dir(),
            &path,
            oflag | OFlag::O_CREAT,
            Mode::from_bits_truncate(mode & !umask),
        )
        .map(File::from)
        {
            Ok(file) => file,
            Err(e) => {
                error!("metafs: create {} failed: {e}", path.display());
                reply.error(Self::errno(e).into());
                return;
            }
        };
        // Honour the requested mode (FUSE passes the caller's umask).
        if let Err(e) = fchmodat(
            self.dir(),
            &path,
            Mode::from_bits_truncate(mode & 0o7777 & !umask),
            FchmodatFlags::FollowSymlink,
        ) {
            debug!("metafs: create chmod {}: {e}", path.display());
        }
        if let Err(e) = self.chown_to_request(req, &path) {
            error!("metafs: create chown {} failed: {e}", path.display());
            reply.error(e.into());
            return;
        }
        let st = match fstat(&file) {
            Ok(st) => st,
            Err(e) => {
                error!("metafs: create stat {} failed: {e}", path.display());
                reply.error(Self::errno(e).into());
                return;
            }
        };
        let mut attr = match FileAttr::from_stat(&st) {
            Ok(attr) => attr,
            Err(e) => {
                error!("metafs: create stat {} failed: {e}", path.display());
                reply.error(e.into());
                return;
            }
        };
        attr.ino = INodeNo(self.ino_for(parent.0, name));
        self.remember(attr.ino, path.clone(), parent);
        self.listings.remove(&parent.0);
        let fh = self.next_fh.fetch_add(1, Ordering::Relaxed);
        match reply.open_backing(&file) {
            Ok(backing) => {
                let entry = self
                    .backings
                    .entry(attr.ino.0)
                    .or_insert_with(|| Arc::new(backing));
                reply.created_passthrough(
                    &TTL,
                    &attr,
                    Generation(0),
                    FileHandle(fh),
                    FopenFlags::empty(),
                    &entry,
                );
            }
            Err(e) => {
                log::warn!(
                    "metafs: passthrough unavailable for {}: {e}",
                    path.display()
                );
                reply.created(
                    &TTL,
                    &attr,
                    Generation(0),
                    FileHandle(fh),
                    FopenFlags::empty(),
                );
            }
        }
    }

    fn fallocate(
        &self,
        _req: &Request,
        ino: INodeNo,
        _fh: FileHandle,
        offset: u64,
        length: u64,
        mode: i32,
        reply: ReplyEmpty,
    ) {
        let Some(path) = self.underlying_path(ino) else {
            reply.error(Errno::ENOENT);
            return;
        };
        let file = match openat(self.dir(), &path, OFlag::O_WRONLY, Mode::empty()).map(File::from) {
            Ok(file) => file,
            Err(e) => {
                error!("metafs: fallocate open {} failed: {e}", path.display());
                reply.error(Self::errno(e).into());
                return;
            }
        };
        let flags = nix::fcntl::FallocateFlags::from_bits_truncate(mode);
        match nix::fcntl::fallocate(
            &file,
            flags,
            libc::off_t::try_from(offset).unwrap_or(libc::off_t::MAX),
            libc::off_t::try_from(length).unwrap_or(libc::off_t::MAX),
        ) {
            Ok(()) => reply.ok(),
            Err(e) => reply.error(Self::errno(e).into()),
        }
    }

    fn ioctl(
        &self,
        _req: &Request,
        _ino: INodeNo,
        _fh: FileHandle,
        _flags: IoctlFlags,
        _cmd: u32,
        in_data: &[u8],
        out_size: u32,
        reply: ReplyIoctl,
    ) {
        if in_data.is_empty() && out_size == 0 {
            // Nothing to shuttle; ack the probe without attempting to fill
            // caller-provided buffers (fuser would reject those later).
            reply.ioctl(0, &[]);
        } else {
            // Unsupported ioctls on regular files. Quietly report ENOSYS so
            // callers fall back to generic handling (this also avoids fuser's
            // per-request "not implemented" warning flooding the console).
            reply.error(Errno::ENOSYS);
        }
    }
}
