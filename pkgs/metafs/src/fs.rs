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

pub mod async_fs;
pub mod uring;

use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::{self, ErrorKind};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use dashmap::DashMap;
use fuser::{
    AccessFlags, BsdFileFlags, Errno, FileAttr, FileHandle, FileType, FopenFlags, Generation,
    INodeNo, InitFlags, IoctlFlags, LockOwner, OpenAccMode, OpenFlags, RenameFlags, TimeOrNow,
    WriteFlags,
};
use futures::StreamExt;
use futures::stream::FuturesUnordered;
use log::{debug, error};
use nix::dir::{Dir, Type};
use nix::fcntl::{AtFlags, OFlag};
use nix::sys::stat::{FchmodatFlags, FileStat, Mode, UtimensatFlags};
use nix::sys::time::TimeSpec;
use nix::unistd::{Gid, Uid, UnlinkatFlags};
use std::ops::Range;
use std::time::UNIX_EPOCH;

use self::async_fs::{
    AsyncFs, DirEntListBuilder, DirEntPlusListBuilder, RequestContext, ResponseAttr,
    ResponseCreate, ResponseData, ResponseEmpty, ResponseEntry, ResponseInit, ResponseIoctl,
    ResponseOpen, ResponseStatfs, ResponseStatx, ResponseWrite, ResponseXattr, Result,
};
use crate::xattrs::{SetError, XattrStore};

/// How long the kernel may cache lookups and attributes.
pub(crate) const TTL: Duration = Duration::from_secs(1);

/// A path with this name delays its lookup, so a test can interrupt one.
#[cfg(feature = "slow-lookup")]
pub const SLOW_LOOKUP_NAME: &str = ".metafs-slow";

/// Entries an attribute chunk resolves before the reply is replayed.
const LISTING_CHUNK: usize = 16;

/// A single entry of a cached directory listing.
///
/// `kind` is filled from `d_type` when the backing filesystem reports it;
/// `attr` and an unknown `kind` are resolved lazily in batches by readdirplus
/// (or by plain readdir for an unknown kind only).
struct ListingEntry {
    name: OsString,
    ino: u64,
    kind: OnceLock<FileType>,
    attr: OnceLock<FileAttr>,
}

/// Bookkeeping for one inode known to the kernel.
struct Node {
    /// Path of the same object on the underlying filesystem.
    path: PathBuf,
    /// Overlay inode number of the parent directory.
    parent: u64,
    /// Last attribute set seen for this inode.
    attr: OnceLock<FileAttr>,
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
    /// Overlay inode -> kernel passthrough backing. The kernel refuses a
    /// different backing for an inode that already has one, so each inode
    /// keeps a single registration for the process lifetime.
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
    ///
    /// # Errors
    /// Propagates a failure to reopen the backing root.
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
                attr: OnceLock::new(),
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
            if let Some(name) = path.file_name()
                && let Some(map) = self.path_inos.get(&parent)
            {
                map.remove(name);
            }
            self.inodes.remove(&ino);
        }
    }

    /// Drop the per-path overlay-inode mapping for a removed directory entry.
    ///
    /// Overlay inode numbers are minted per path, so a name that is removed and
    /// later created again must receive a *fresh* inode. Reusing the removed
    /// one would carry its in-memory attributes — most importantly an `SELinux`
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
    async fn build_attr(&self, path: &Path) -> io::Result<FileAttr> {
        let st = uring::fstatat(self.dir(), path, AtFlags::AT_SYMLINK_NOFOLLOW)
            .await
            .map_err(|e| {
                if e.raw_os_error() == Some(libc::ENOENT) {
                    debug!("metafs: backing lstat {}: {e}", path.display());
                } else {
                    error!("metafs: backing lstat {} failed: {e}", path.display());
                }
                e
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
    async fn build_attr_for(&self, ino: INodeNo) -> io::Result<FileAttr> {
        if ino == INodeNo::ROOT {
            let mut attr = match uring::fstat(self.dir()).await {
                Ok(st) => FileAttr::from_stat(&st),
                Err(e) => {
                    error!("metafs: fstat of the backing root failed: {e}");
                    return Err(e);
                }
            }?;
            attr.ino = INodeNo::ROOT;
            return Ok(attr);
        }
        let path = self.underlying_path(ino).ok_or_else(|| {
            error!("metafs: no path for inode {ino}");
            io::Error::new(ErrorKind::NotFound, format!("no path for inode {ino}"))
        })?;
        let mut attr = self.build_attr(&path).await?;
        // The caller addresses this inode by its *overlay* number; never echo
        // the backing inode (hard-link aliases differ per path, not per inode).
        attr.ino = ino;
        Ok(attr)
    }

    /// Apply `atime`/`mtime` to the backing file behind `path`.
    ///
    /// `TimeOrNow::Now` is expressed as `UTIME_NOW` so the kernel can stamp the
    /// current time itself.
    async fn set_times(&self, path: &Path, atime: TimeOrNow, mtime: TimeOrNow) -> io::Result<()> {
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
        uring::utimensat(
            self.dir(),
            path,
            spec(atime),
            spec(mtime),
            UtimensatFlags::FollowSymlink,
        )
        .await
    }

    /// Common tail for operations that materialize a new directory entry
    /// (`mkdir`, `symlink`, `link`, `mknod`): drop the parent's cached listing
    /// (it is now stale), register the new inode, and return its attributes.
    ///
    /// Callers must ensure the entry already exists on the backing filesystem.
    async fn attr_after_create(
        &self,
        path: PathBuf,
        parent: INodeNo,
        name: &OsStr,
    ) -> io::Result<FileAttr> {
        let mut attr = self.build_attr(&path).await?;
        attr.ino = INodeNo(self.ino_for(parent.0, name));
        self.remember(attr.ino, path, parent);
        if let Some(node) = self.inodes.get_mut(&attr.ino.0) {
            let _ = node.attr.set(attr);
        }
        self.listings.remove(&parent.0);
        Ok(attr)
    }

    /// Give a freshly created directory entry the ownership the kernel named.
    ///
    /// With `default_permissions` the kernel already checked the caller's access,
    /// but the backing operation is performed by this daemon, which runs as root.
    ///
    /// Without this, every created entry would be owned by root — un-writable by
    /// any non-root creator such as the Nix build users creating store paths.
    ///
    /// The kernel passes the owner rather than this reading it off the request:
    /// on an idmapped mount the caller's ids are withheld and the owner is those
    /// ids mapped through the mount.
    ///
    /// `lchown` is used so that a symlink itself (not its target) is affected.
    async fn chown_to_owner(&self, owner: fuser::Owner, path: &Path) -> io::Result<()> {
        uring::fchownat(
            self.dir(),
            path,
            Some(Uid::from_raw(owner.uid)),
            Some(Gid::from_raw(owner.gid)),
            AtFlags::AT_SYMLINK_NOFOLLOW,
        )
        .await
    }

    /// Return the cached, name-sorted listing for a directory inode, building
    /// and caching it on first use.
    const fn file_type(kind: Type) -> FileType {
        match kind {
            Type::Fifo => FileType::NamedPipe,
            Type::CharacterDevice => FileType::CharDevice,
            Type::Directory => FileType::Directory,
            Type::BlockDevice => FileType::BlockDevice,
            Type::File => FileType::RegularFile,
            Type::Symlink => FileType::Symlink,
            Type::Socket => FileType::Socket,
        }
    }

    /// Backing path of a directory and of its parent, for listing entries.
    fn listing_paths(&self, ino: INodeNo) -> Option<(PathBuf, PathBuf, u64)> {
        let dir_path = self.underlying_path(ino)?;
        let parent_ino = self.inodes.get(&ino.0).map_or(ino.0, |node| node.parent);
        let parent_path = if parent_ino == ino.0 {
            dir_path.clone()
        } else {
            self.underlying_path(INodeNo(parent_ino))
                .unwrap_or_else(|| dir_path.clone())
        };
        Some((dir_path, parent_path, parent_ino))
    }

    async fn dir_listing(&self, ino: INodeNo) -> io::Result<Arc<Vec<ListingEntry>>> {
        if let Some(listing) = self.listings.get(&ino.0) {
            return Ok(Arc::clone(&listing));
        }

        let Some((dir_path, _parent_path, parent_ino)) = self.listing_paths(ino) else {
            return Err(io::Error::new(
                ErrorKind::NotFound,
                format!("no path for inode {ino}"),
            ));
        };

        let mut entries = vec![
            ListingEntry {
                name: ".".into(),
                ino: ino.0,
                kind: OnceLock::from(FileType::Directory),
                attr: OnceLock::new(),
            },
            ListingEntry {
                name: "..".into(),
                ino: parent_ino,
                kind: OnceLock::from(FileType::Directory),
                attr: OnceLock::new(),
            },
        ];

        let file = match uring::openat(
            self.dir(),
            &dir_path,
            OFlag::O_DIRECTORY | OFlag::O_RDONLY | OFlag::O_CLOEXEC,
            Mode::empty(),
        )
        .await
        {
            Ok(file) => file,
            Err(e) => {
                error!(
                    "metafs: read_dir {} for ino {ino} failed: {e}",
                    dir_path.display()
                );
                return Err(e);
            }
        };

        // `getdents` has no io_uring opcode; enumerate inline.
        let mut reader = Dir::from_fd(file.into()).map_err(io::Error::from)?;
        let mut raw = Vec::new();
        for child in reader.iter() {
            let child = child.map_err(io::Error::from)?;
            let name = OsStr::from_bytes(child.file_name().to_bytes()).to_os_string();
            raw.push((name, child.file_type().map(Self::file_type)));
        }

        for (name, kind) in raw {
            let child_path = Self::join(&dir_path, &name);
            // Per-path overlay inode, consistent with `lookup`.
            let child_ino = self.ino_for(ino.0, &name);
            self.remember(INodeNo(child_ino), child_path, ino);
            entries.push(ListingEntry {
                name,
                ino: child_ino,
                kind: kind.map_or_else(OnceLock::new, OnceLock::from),
                attr: OnceLock::new(),
            });
        }

        debug!(
            "metafs: listing {ino} via {}: {} real entries",
            dir_path.display(),
            entries.len().saturating_sub(2)
        );
        let listing = Arc::new(entries);
        if listing.len() > 2 {
            // Caching from the initrd pass lets the post-switch relabel reuse
            // the listings instead of reading every directory again.
            self.listings.insert(ino.0, Arc::clone(&listing));
        }
        Ok(listing)
    }

    /// Resolve unknown entry kinds in one bounded chunk.
    async fn resolve_kinds(
        &self,
        ino: INodeNo,
        listing: &[ListingEntry],
        range: Range<usize>,
    ) -> io::Result<()> {
        let Some((dir_path, parent_path, _)) = self.listing_paths(ino) else {
            return Err(io::Error::new(
                ErrorKind::NotFound,
                format!("no path for inode {ino}"),
            ));
        };
        let futures = FuturesUnordered::new();
        for index in range {
            let entry = &listing[index];
            if entry.kind.get().is_some() {
                continue;
            }
            let path = if entry.name.as_os_str() == OsStr::new(".") {
                dir_path.clone()
            } else if entry.name.as_os_str() == OsStr::new("..") {
                parent_path.clone()
            } else {
                Self::join(&dir_path, &entry.name)
            };
            futures.push(async move {
                let st = uring::fstatat(self.dir(), &path, AtFlags::AT_SYMLINK_NOFOLLOW).await?;
                let attr = FileAttr::from_stat(&st)?;
                let _ = entry.kind.set(attr.kind);
                Ok::<(), io::Error>(())
            });
        }
        futures
            .collect::<Vec<_>>()
            .await
            .into_iter()
            .collect::<Result<Vec<_>, _>>()?;
        Ok(())
    }

    /// Resolve missing attributes for one bounded chunk.
    async fn resolve_attrs(
        &self,
        ino: INodeNo,
        listing: &[ListingEntry],
        range: Range<usize>,
    ) -> io::Result<()> {
        let Some((dir_path, parent_path, _)) = self.listing_paths(ino) else {
            return Err(io::Error::new(
                ErrorKind::NotFound,
                format!("no path for inode {ino}"),
            ));
        };
        let futures = FuturesUnordered::new();
        for index in range {
            let entry = &listing[index];
            if entry.attr.get().is_some() {
                continue;
            }
            let path = if entry.name.as_os_str() == OsStr::new(".") {
                dir_path.clone()
            } else if entry.name.as_os_str() == OsStr::new("..") {
                parent_path.clone()
            } else {
                Self::join(&dir_path, &entry.name)
            };
            futures.push(async move {
                let st = uring::fstatat(self.dir(), &path, AtFlags::AT_SYMLINK_NOFOLLOW).await?;
                let mut attr = FileAttr::from_stat(&st)?;
                attr.ino = INodeNo(entry.ino);
                let _ = entry.kind.set(attr.kind);
                let _ = entry.attr.set(attr);
                if let Some(node) = self.inodes.get_mut(&entry.ino) {
                    let _ = node.attr.set(attr);
                }
                Ok::<(), io::Error>(())
            });
        }
        futures
            .collect::<Vec<_>>()
            .await
            .into_iter()
            .collect::<Result<Vec<_>, _>>()?;
        Ok(())
    }
}

#[allow(clippy::too_many_arguments)]
#[allow(clippy::unused_async)]
impl AsyncFs for MetaFs {
    fn init(&self, _context: RequestContext) -> impl Future<Output = Result<ResponseInit>> {
        // Ask the kernel to use READDIRPLUS / directory caching and, most
        // importantly, FUSE passthrough (assumed available). Passthrough does
        // not become active until the connection's `max_stack_depth` is > 0
        // (the kernel refuses the backing-open ioctl with EPERM otherwise);
        // 2 also permits backing files on a stacked filesystem (e.g. the
        // NixOS store overlay). No userspace read proxy is involved.
        std::future::ready(Ok(ResponseInit::new(
            InitFlags::FUSE_DO_READDIRPLUS | InitFlags::FUSE_PASSTHROUGH,
            2,
        )))
    }

    async fn lookup(
        &self,
        _context: RequestContext,
        parent: INodeNo,
        name: OsString,
    ) -> Result<ResponseEntry> {
        self.requests.fetch_add(1, Ordering::Relaxed);

        #[cfg(feature = "slow-lookup")]
        if name.as_os_str() == OsStr::new(SLOW_LOOKUP_NAME) {
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
        let Some(parent_path) = self.underlying_path(parent) else {
            error!(
                "metafs: lookup {}: no path for parent inode {parent}",
                name.display()
            );
            return Err(Errno::ENOENT);
        };
        let path = Self::join(&parent_path, &name);
        let ino = INodeNo(self.ino_for(parent.0, &name));
        if let Some(node) = self.inodes.get(&ino.0)
            && let Some(attr) = node.attr.get().copied()
        {
            let mut attr = attr;
            attr.ino = ino;
            return Ok(ResponseEntry::new(TTL, attr, Generation(0)));
        }
        match self.build_attr(&path).await {
            Ok(mut attr) => {
                // Assign the per-path overlay inode, never the backing ino.
                attr.ino = ino;
                self.remember(attr.ino, path, parent);
                if let Some(node) = self.inodes.get_mut(&ino.0) {
                    let _ = node.attr.set(attr);
                }
                Ok(ResponseEntry::new(TTL, attr, Generation(0)))
            }
            Err(e) => Err(e.into()),
        }
    }

    async fn getattr(
        &self,
        _context: RequestContext,
        ino: INodeNo,
        _fh: Option<FileHandle>,
    ) -> Result<ResponseAttr> {
        self.build_attr_for(ino)
            .await
            .map(|attr| ResponseAttr::new(TTL, attr))
            .map_err(Into::into)
    }

    async fn statx(
        &self,
        _context: RequestContext,
        ino: INodeNo,
        _fh: Option<FileHandle>,
        _mask: fuser::StatxMask,
    ) -> Result<ResponseStatx> {
        let attr = self.build_attr_for(ino).await?;
        Ok(ResponseStatx::new(TTL, fuser::StatxAttr::from(attr)))
    }

    fn cached_attr(&self, ino: INodeNo) -> Option<FileAttr> {
        self.inodes
            .get(&ino.0)
            .and_then(|node| node.attr.get().copied())
    }

    fn cached_lookup(&self, parent: INodeNo, name: &OsStr) -> Option<(INodeNo, FileAttr)> {
        let ino = INodeNo(self.ino_for(parent.0, name));
        self.cached_attr(ino).map(|attr| (ino, attr))
    }

    async fn setattr(
        &self,
        _context: RequestContext,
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
        _kill_suid_gid: bool,
    ) -> Result<ResponseAttr> {
        let Some(path) = self.underlying_path(ino) else {
            return Err(Errno::ENOENT);
        };
        // Apply attribute changes to the backing file; this is a genuine
        // read-write pass-through.
        if let Some(mode) = mode
            && let Err(e) = uring::fchmodat(
                self.dir(),
                &path,
                Mode::from_bits_truncate(mode & 0o7777),
                FchmodatFlags::FollowSymlink,
            )
            .await
        {
            error!("metafs: chmod {} failed: {e}", path.display());
            return Err(e.into());
        }
        if uid.is_some() || gid.is_some() {
            let owner = uid.map(Uid::from_raw);
            let group = gid.map(Gid::from_raw);
            if let Err(e) = uring::fchownat(
                self.dir(),
                &path,
                owner,
                group,
                AtFlags::AT_SYMLINK_NOFOLLOW,
            )
            .await
            {
                error!("metafs: chown {} failed: {e}", path.display());
                return Err(e.into());
            }
        }
        if let Some(size) = size {
            let file = match uring::openat(self.dir(), &path, OFlag::O_WRONLY, Mode::empty()).await
            {
                Ok(file) => file,
                Err(e) => {
                    error!("metafs: truncate open {} failed: {e}", path.display());
                    return Err(e.into());
                }
            };
            if let Err(e) = uring::ftruncate(&file, size).await {
                error!("metafs: truncate {} failed: {e}", path.display());
                return Err(e.into());
            }
        }
        if (atime.is_some() || mtime.is_some())
            && let Err(e) = self
                .set_times(
                    &path,
                    atime.unwrap_or(TimeOrNow::Now),
                    mtime.unwrap_or(TimeOrNow::Now),
                )
                .await
        {
            error!("metafs: utimens {} failed: {e}", path.display());
            return Err(e.into());
        }
        match self.build_attr(&path).await {
            Ok(attr) => {
                if let Some(node) = self.inodes.get_mut(&ino.0) {
                    let _ = node.attr.set(attr);
                }
                Ok(ResponseAttr::new(TTL, attr))
            }
            Err(e) => Err(e.into()),
        }
    }

    async fn readlink(&self, _context: RequestContext, ino: INodeNo) -> Result<ResponseData> {
        let Some(path) = self.underlying_path(ino) else {
            return Err(Errno::ENOENT);
        };
        match uring::readlinkat(self.dir(), &path).await {
            Ok(target) => Ok(ResponseData::new(
                target.as_os_str().as_encoded_bytes().to_vec(),
            )),
            Err(e) => Err(e.into()),
        }
    }

    async fn mknod(
        &self,
        _context: RequestContext,
        parent: INodeNo,
        name: OsString,
        mode: u32,
        umask: u32,
        rdev: u32,
        owner: fuser::Owner,
    ) -> Result<ResponseEntry> {
        let Some(parent_path) = self.underlying_path(parent) else {
            return Err(Errno::ENOENT);
        };
        let path = Self::join(&parent_path, &name);
        let mode = mode & 0o7777 & !umask;
        let kind = mode & libc::S_IFMT;
        let result: io::Result<()> = match kind {
            libc::S_IFREG => uring::openat(
                self.dir(),
                &path,
                OFlag::O_CREAT | OFlag::O_EXCL | OFlag::O_WRONLY,
                Mode::from_bits_truncate(mode),
            )
            .await
            .map(drop),
            libc::S_IFIFO => {
                uring::mkfifoat(
                    self.dir(),
                    &path,
                    Mode::from_bits_truncate(mode | libc::S_IFIFO),
                )
                .await
            }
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
                uring::mknodat(
                    self.dir(),
                    &path,
                    flag,
                    Mode::from_bits_truncate(mode),
                    libc::makedev(major, minor),
                )
                .await
            }
            _ => Err(ErrorKind::Unsupported.into()),
        };
        if let Err(e) = result {
            if kind == libc::S_IFREG {
                log::debug!(
                    "metafs: mknod {}: {e}",
                    Self::join(&parent_path, &name).display()
                );
            }
            return Err(e.into());
        }
        self.chown_to_owner(owner, &path).await?;
        match self.attr_after_create(path, parent, &name).await {
            Ok(attr) => Ok(ResponseEntry::new(TTL, attr, Generation(0))),
            Err(e) => Err(e.into()),
        }
    }

    async fn mkdir(
        &self,
        _context: RequestContext,
        parent: INodeNo,
        name: OsString,
        mode: u32,
        umask: u32,
        owner: fuser::Owner,
    ) -> Result<ResponseEntry> {
        let Some(parent_path) = self.underlying_path(parent) else {
            return Err(Errno::ENOENT);
        };
        let path = Self::join(&parent_path, &name);
        if let Err(e) =
            uring::mkdirat(self.dir(), &path, Mode::from_bits_truncate(mode & !umask)).await
        {
            return Err(e.into());
        }
        self.chown_to_owner(owner, &path).await?;
        match self.attr_after_create(path, parent, &name).await {
            Ok(attr) => Ok(ResponseEntry::new(TTL, attr, Generation(0))),
            Err(e) => Err(e.into()),
        }
    }

    async fn unlink(
        &self,
        _context: RequestContext,
        parent: INodeNo,
        name: OsString,
    ) -> Result<ResponseEmpty> {
        let Some(parent_path) = self.underlying_path(parent) else {
            return Err(Errno::ENOENT);
        };
        match uring::unlinkat(
            self.dir(),
            &Self::join(&parent_path, &name),
            UnlinkatFlags::NoRemoveDir,
        )
        .await
        {
            Ok(()) => {
                self.listings.remove(&parent.0);
                self.forget_path(parent, &name);
                Ok(ResponseEmpty::new())
            }
            Err(e) => {
                debug!(
                    "metafs: unlink {}/{}: {e}",
                    parent_path.display(),
                    name.to_string_lossy()
                );
                Err(e.into())
            }
        }
    }

    async fn rmdir(
        &self,
        _context: RequestContext,
        parent: INodeNo,
        name: OsString,
    ) -> Result<ResponseEmpty> {
        let Some(parent_path) = self.underlying_path(parent) else {
            return Err(Errno::ENOENT);
        };
        match uring::unlinkat(
            self.dir(),
            &Self::join(&parent_path, &name),
            UnlinkatFlags::RemoveDir,
        )
        .await
        {
            Ok(()) => {
                self.listings.remove(&parent.0);
                self.forget_path(parent, &name);
                Ok(ResponseEmpty::new())
            }
            Err(e) => {
                debug!(
                    "metafs: rmdir {}/{}: {e}",
                    parent_path.display(),
                    name.to_string_lossy()
                );
                Err(e.into())
            }
        }
    }

    async fn symlink(
        &self,
        _context: RequestContext,
        parent: INodeNo,
        link_name: OsString,
        target: PathBuf,
        owner: fuser::Owner,
    ) -> Result<ResponseEntry> {
        let Some(parent_path) = self.underlying_path(parent) else {
            return Err(Errno::ENOENT);
        };
        let path = Self::join(&parent_path, &link_name);
        if let Err(e) = uring::symlinkat(&target, self.dir(), &path).await {
            return Err(e.into());
        }
        self.chown_to_owner(owner, &path).await?;
        match self.attr_after_create(path, parent, &link_name).await {
            Ok(attr) => Ok(ResponseEntry::new(TTL, attr, Generation(0))),
            Err(e) => Err(e.into()),
        }
    }

    async fn rename(
        &self,
        _context: RequestContext,
        parent: INodeNo,
        name: OsString,
        newparent: INodeNo,
        newname: OsString,
        _flags: RenameFlags,
        _owner: Option<fuser::Owner>,
    ) -> Result<ResponseEmpty> {
        let (Some(parent_path), Some(new_parent_path)) = (
            self.underlying_path(parent),
            self.underlying_path(newparent),
        ) else {
            return Err(Errno::ENOENT);
        };
        let from = Self::join(&parent_path, &name);
        let to = Self::join(&new_parent_path, &newname);
        // The moved object keeps its synthetic overlay inode; claim the new
        // name under the *same* inode so its xattrs (and label) move with it.
        let moved_ino = self
            .path_inos
            .get(&parent.0)
            .and_then(|m| m.get(&name).map(|v| *v));
        // An entry being replaced by the rename is unlinked; its mapping (and
        // that of its subtree) must not survive.
        let replaced_ino = self
            .path_inos
            .get(&newparent.0)
            .and_then(|m| m.get(&newname).map(|v| *v))
            .filter(|ino| Some(*ino) != moved_ino);
        match uring::renameat(self.dir(), &from, self.dir(), &to).await {
            Ok(()) => {
                if let Some(ino) = moved_ino {
                    if let Some(mut node) = self.inodes.get_mut(&ino) {
                        to.clone_into(&mut node.path);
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
                        .await
                        .is_ok_and(|attr| attr.kind == FileType::Directory)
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
                    map.remove(&name);
                }
                if let Some(ino) = replaced_ino
                    && let Some(path) = self.inodes.get(&ino).map(|n| n.path.clone())
                {
                    self.drop_subtree(&path);
                }
                if let Some(ino) = moved_ino {
                    self.path_inos
                        .entry(newparent.0)
                        .or_default()
                        .insert(newname.clone(), ino);
                }
                self.listings.remove(&parent.0);
                self.listings.remove(&newparent.0);
                Ok(ResponseEmpty::new())
            }
            Err(e) => {
                error!(
                    "metafs: rename {} -> {} failed: {e}",
                    from.display(),
                    to.display()
                );
                Err(e.into())
            }
        }
    }

    async fn link(
        &self,
        _context: RequestContext,
        ino: INodeNo,
        newparent: INodeNo,
        newname: OsString,
    ) -> Result<ResponseEntry> {
        let (Some(old_path), Some(new_parent_path)) =
            (self.underlying_path(ino), self.underlying_path(newparent))
        else {
            return Err(Errno::ENOENT);
        };
        let path = Self::join(&new_parent_path, &newname);
        // A hard link shares *content* with the source object, but gets its
        // own synthetic overlay inode so it can carry an independent label.
        if let Err(e) =
            uring::linkat(self.dir(), &old_path, self.dir(), &path, AtFlags::empty()).await
        {
            return Err(e.into());
        }
        match self.attr_after_create(path, newparent, &newname).await {
            Ok(attr) => Ok(ResponseEntry::new(TTL, attr, Generation(0))),
            Err(e) => Err(e.into()),
        }
    }

    #[cfg(target_os = "macos")]
    async fn exchange(
        &self,
        _context: RequestContext,
        _parent: INodeNo,
        _name: OsString,
        _newparent: INodeNo,
        _newname: OsString,
        _options: u64,
    ) -> Result<ResponseEmpty> {
        Err(Errno::EROFS)
    }

    async fn open(
        &self,
        _context: RequestContext,
        ino: INodeNo,
        flags: OpenFlags,
        _kill_suid_gid: bool,
        reply: &fuser::ReplyOpen,
    ) -> Result<ResponseOpen> {
        let Some(path) = self.underlying_path(ino) else {
            return Err(Errno::ENOENT);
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
        let file = match uring::openat(self.dir(), &path, oflag, Mode::empty()).await {
            Ok(file) => file,
            Err(e) => {
                error!("metafs: open {} failed: {e}", path.display());
                return Err(e.into());
            }
        };
        let fh = self.next_fh.fetch_add(1, Ordering::Relaxed);

        // FUSE passthrough: register the backing file with the kernel so
        // reads are served straight from this fd. The kernel refuses a
        // different backing ID for an inode that already has one, so reuse a
        // single BackingId per inode (kept alive for the process lifetime).
        if let Some(existing) = self.backings.get(&ino.0) {
            let existing = existing.clone();
            return Ok(
                ResponseOpen::new(FileHandle(fh), FopenFlags::empty()).with_backing(existing)
            );
        }
        match reply.open_backing(&file) {
            Ok(backing) => {
                let backing = Arc::new(backing);
                self.backings
                    .entry(ino.0)
                    .or_insert_with(|| Arc::clone(&backing));
                Ok(ResponseOpen::new(FileHandle(fh), FopenFlags::empty()).with_backing(backing))
            }
            Err(e) => {
                log::warn!(
                    "metafs: passthrough unavailable for {}: {e}",
                    path.display()
                );
                Ok(ResponseOpen::new(FileHandle(fh), FopenFlags::empty()))
            }
        }
    }

    async fn read(
        &self,
        _context: RequestContext,
        ino: INodeNo,
        _fh: FileHandle,
        offset: u64,
        size: u32,
        _flags: OpenFlags,
        _lock_owner: Option<LockOwner>,
    ) -> Result<ResponseData> {
        let Some(path) = self.underlying_path(ino) else {
            return Err(Errno::ENOENT);
        };
        let file = match uring::openat(self.dir(), &path, OFlag::O_RDONLY, Mode::empty()).await {
            Ok(file) => file,
            Err(e) => {
                error!("metafs: read open {} failed: {e}", path.display());
                return Err(e.into());
            }
        };
        let mut buf = vec![0u8; size as usize];
        match uring::read(&file, &mut buf, offset).await {
            Ok(n) => {
                buf.truncate(n);
                Ok(ResponseData::new(buf))
            }
            Err(e) => Err(e.into()),
        }
    }

    async fn write(
        &self,
        _context: RequestContext,
        ino: INodeNo,
        _fh: FileHandle,
        offset: u64,
        data: Vec<u8>,
        _write_flags: WriteFlags,
        _flags: OpenFlags,
        _lock_owner: Option<LockOwner>,
    ) -> Result<ResponseWrite> {
        // Normally the kernel forwards writes straight to the passthrough
        // backing fd and this handler is never entered. If one does arrive
        // (e.g. an open whose passthrough registration failed), write through
        // to the backing filesystem exactly as the kernel would.
        let Some(path) = self.underlying_path(ino) else {
            return Err(Errno::ENOENT);
        };
        let file = match uring::openat(self.dir(), &path, OFlag::O_WRONLY, Mode::empty()).await {
            Ok(file) => file,
            Err(e) => {
                error!("metafs: write open {} failed: {e}", path.display());
                return Err(e.into());
            }
        };
        match uring::write_all_at(&file, &data, offset).await {
            Ok(()) => {
                let written = u32::try_from(data.len()).unwrap_or(u32::MAX);
                Ok(ResponseWrite::new(written))
            }
            Err(e) => Err(e.into()),
        }
    }

    fn flush(
        &self,
        _context: RequestContext,
        _ino: INodeNo,
        _fh: FileHandle,
        _lock_owner: LockOwner,
    ) -> impl Future<Output = Result<ResponseEmpty>> {
        // Nothing is buffered in userspace; the source is authoritative.
        std::future::ready(Ok(ResponseEmpty::new()))
    }

    fn release(
        &self,
        _context: RequestContext,
        _ino: INodeNo,
        _fh: FileHandle,
        _flags: OpenFlags,
        _lock_owner: Option<LockOwner>,
        _flush: bool,
    ) -> impl Future<Output = Result<ResponseEmpty>> {
        // The backing BackingId is intentionally kept alive for the process
        // lifetime; nothing to release in userspace.
        std::future::ready(Ok(ResponseEmpty::new()))
    }

    fn opendir(
        &self,
        _context: RequestContext,
        _ino: INodeNo,
        _flags: OpenFlags,
    ) -> impl Future<Output = Result<ResponseOpen>> {
        // Keep the page-cache flag for file content but not the directory-
        // entry cache: this filesystem is mutable, and `self.listings` (which
        // we invalidate on every structural change) is the only authoritative
        // readdir source.
        std::future::ready(Ok(ResponseOpen::new(
            FileHandle(0),
            FopenFlags::FOPEN_KEEP_CACHE,
        )))
    }

    async fn readdir(
        &self,
        _context: RequestContext,
        ino: INodeNo,
        _fh: FileHandle,
        offset: u64,
        mut builder: DirEntListBuilder<'_>,
    ) -> Result<()> {
        let listing = self.dir_listing(ino).await?;
        let entries = &listing[..];
        let mut index = usize::try_from(offset).unwrap_or(usize::MAX);
        'outer: while index < entries.len() {
            let end = usize::min(index + LISTING_CHUNK, entries.len());
            self.resolve_kinds(ino, entries, index..end).await?;
            for (offset, entry) in entries[index..end].iter().enumerate() {
                let position = index + offset;
                let kind = entry.kind.get().copied().expect("kind resolved for reply");
                if builder.add(INodeNo(entry.ino), (position + 1) as u64, kind, &entry.name) {
                    break 'outer;
                }
            }
            index = end;
        }
        Ok(())
    }
    async fn readdirplus(
        &self,
        _context: RequestContext,
        ino: INodeNo,
        _fh: FileHandle,
        offset: u64,
        mut builder: DirEntPlusListBuilder<'_>,
    ) -> Result<()> {
        let listing = self.dir_listing(ino).await?;
        let entries = &listing[..];
        let mut index = usize::try_from(offset).unwrap_or(usize::MAX);
        'outer: while index < entries.len() {
            let end = usize::min(index + LISTING_CHUNK, entries.len());
            self.resolve_attrs(ino, entries, index..end).await?;
            for (offset, entry) in entries[index..end].iter().enumerate() {
                let position = index + offset;
                let attr = entry.attr.get().expect("attribute resolved for reply");
                if builder.add(
                    INodeNo(entry.ino),
                    (position + 1) as u64,
                    &entry.name,
                    &TTL,
                    attr,
                    Generation(0),
                ) {
                    break 'outer;
                }
            }
            index = end;
        }
        Ok(())
    }

    fn readdir_cached(
        &self,
        ino: INodeNo,
        offset: u64,
        mut builder: DirEntListBuilder<'_>,
    ) -> Option<Result<()>> {
        let listing = Arc::clone(&*self.listings.get(&ino.0)?);
        let entries = &listing[..];
        let mut index = usize::try_from(offset).unwrap_or(usize::MAX);
        let mut served = false;
        while index < entries.len() {
            let entry = &entries[index];
            let Some(kind) = entry.kind.get() else {
                if served {
                    break;
                }
                return None;
            };
            served = true;
            if builder.add(INodeNo(entry.ino), (index + 1) as u64, *kind, &entry.name) {
                break;
            }
            index += 1;
        }
        Some(Ok(()))
    }

    fn readdirplus_cached(
        &self,
        ino: INodeNo,
        offset: u64,
        mut builder: DirEntPlusListBuilder<'_>,
    ) -> Option<Result<()>> {
        let listing = Arc::clone(&*self.listings.get(&ino.0)?);
        let entries = &listing[..];
        let mut index = usize::try_from(offset).unwrap_or(usize::MAX);
        let mut served = false;
        while index < entries.len() {
            let entry = &entries[index];
            let Some(attr) = entry.attr.get() else {
                if served {
                    break;
                }
                return None;
            };
            served = true;
            if builder.add(
                INodeNo(entry.ino),
                (index + 1) as u64,
                &entry.name,
                &TTL,
                attr,
                Generation(0),
            ) {
                break;
            }
            index += 1;
        }
        Some(Ok(()))
    }
    fn releasedir(
        &self,
        _context: RequestContext,
        _ino: INodeNo,
        _fh: FileHandle,
        _flags: OpenFlags,
    ) -> impl Future<Output = Result<ResponseEmpty>> {
        std::future::ready(Ok(ResponseEmpty::new()))
    }

    fn fsync(
        &self,
        _context: RequestContext,
        _ino: INodeNo,
        _fh: FileHandle,
        _datasync: bool,
    ) -> impl Future<Output = Result<ResponseEmpty>> {
        std::future::ready(Ok(ResponseEmpty::new()))
    }

    fn fsyncdir(
        &self,
        _context: RequestContext,
        _ino: INodeNo,
        _fh: FileHandle,
        _datasync: bool,
    ) -> impl Future<Output = Result<ResponseEmpty>> {
        std::future::ready(Ok(ResponseEmpty::new()))
    }

    async fn statfs(&self, _context: RequestContext, _ino: INodeNo) -> Result<ResponseStatfs> {
        #[allow(clippy::cast_possible_truncation)]
        uring::fstatvfs(self.dir())
            .await
            .map_or(Err(Errno::EIO), |st| {
                Ok(ResponseStatfs::new(
                    st.blocks(),
                    st.blocks_free(),
                    st.blocks_available(),
                    st.files(),
                    st.files_free(),
                    st.fragment_size() as u32,
                    st.name_max() as u32,
                    st.fragment_size() as u32,
                ))
            })
    }

    fn setxattr(
        &self,
        _context: RequestContext,
        ino: INodeNo,
        name: OsString,
        value: Vec<u8>,
        flags: i32,
        _position: u32,
    ) -> impl Future<Output = Result<ResponseEmpty>> {
        let value_dbg = if name == OsStr::new("security.selinux") {
            format!("{value:?}")
        } else {
            format!("<{} bytes>", value.len())
        };
        log::debug!(
            "metafs: SETXATTR ino={} {} flags={flags} value={value_dbg}",
            ino.0,
            name.to_string_lossy(),
        );
        std::future::ready(match self.xattrs.set(ino.0, name, value, flags) {
            Ok(()) => Ok(ResponseEmpty::new()),
            Err(SetError::Exists) => Err(Errno::EEXIST),
            Err(SetError::NoAttribute) => Err(Errno::NO_XATTR),
        })
    }

    fn getxattr(
        &self,
        _context: RequestContext,
        ino: INodeNo,
        name: OsString,
        size: u32,
    ) -> impl Future<Output = Result<ResponseXattr>> {
        let Some(value) = self.xattrs.get(ino.0, &name) else {
            log::debug!(
                "metafs: GETXATTR ino={} {} size={size} -> ENODATA",
                ino.0,
                name.to_string_lossy()
            );
            return std::future::ready(Err(Errno::NO_XATTR));
        };
        let len = u32::try_from(value.len()).unwrap_or(u32::MAX);
        log::debug!(
            "metafs: GETXATTR ino={} {} size={size} len={len}",
            ino.0,
            name.to_string_lossy()
        );
        std::future::ready(if size == 0 {
            Ok(ResponseXattr::size(len))
        } else if len > size {
            Err(Errno::ERANGE)
        } else {
            Ok(ResponseXattr::data(value))
        })
    }

    fn listxattr(
        &self,
        _context: RequestContext,
        ino: INodeNo,
        size: u32,
    ) -> impl Future<Output = Result<ResponseXattr>> {
        // Each name is NUL-terminated in the wire format.
        let (count, bytes) = self
            .xattrs
            .list(ino.0)
            .fold((0usize, 0usize), |(count, bytes), name| {
                (count + 1, bytes + name.len())
            });
        let total = u32::try_from(bytes + count).unwrap_or(u32::MAX);
        std::future::ready(if size == 0 {
            Ok(ResponseXattr::size(total))
        } else if total > size {
            Err(Errno::ERANGE)
        } else {
            let mut buf = Vec::with_capacity(total as usize);
            for name in self.xattrs.list(ino.0) {
                buf.extend_from_slice(name.as_encoded_bytes());
                buf.push(0);
            }
            Ok(ResponseXattr::data(Arc::new(buf)))
        })
    }

    fn removexattr(
        &self,
        _context: RequestContext,
        ino: INodeNo,
        name: OsString,
    ) -> impl Future<Output = Result<ResponseEmpty>> {
        std::future::ready(if self.xattrs.remove(ino.0, &name) {
            Ok(ResponseEmpty::new())
        } else {
            Err(Errno::NO_XATTR)
        })
    }

    async fn access(
        &self,
        _context: RequestContext,
        ino: INodeNo,
        mask: AccessFlags,
    ) -> Result<ResponseEmpty> {
        let Some(path) = self.underlying_path(ino) else {
            return Err(Errno::ENOENT);
        };
        let flags = nix::unistd::AccessFlags::from_bits_truncate(mask.bits());
        if let Err(e) = uring::faccessat(self.dir(), &path, flags, AtFlags::empty()).await {
            if e.raw_os_error() == Some(libc::ENOENT) {
                debug!("metafs: access {}: {e}", path.display());
            } else {
                error!(
                    "metafs: access {} mask={} failed: {e}",
                    path.display(),
                    mask
                );
            }
            Err(e.into())
        } else {
            Ok(ResponseEmpty::new())
        }
    }

    async fn create(
        &self,
        _context: RequestContext,
        parent: INodeNo,
        name: OsString,
        mode: u32,
        umask: u32,
        flags: i32,
        _kill_suid_gid: bool,
        owner: fuser::Owner,
        reply: &fuser::ReplyCreate,
    ) -> Result<ResponseCreate> {
        let Some(parent_path) = self.underlying_path(parent) else {
            return Err(Errno::ENOENT);
        };
        let path = Self::join(&parent_path, &name);
        let write = (flags & libc::O_ACCMODE) != libc::O_RDONLY;
        let oflag = if write {
            OFlag::O_RDWR
        } else {
            OFlag::O_RDONLY
        };
        let file = match uring::openat(
            self.dir(),
            &path,
            oflag | OFlag::O_CREAT,
            Mode::from_bits_truncate(mode & !umask),
        )
        .await
        {
            Ok(file) => file,
            Err(e) => {
                error!("metafs: create {} failed: {e}", path.display());
                return Err(e.into());
            }
        };
        // Honour the requested mode (FUSE passes the caller's umask).
        if let Err(e) = uring::fchmodat(
            self.dir(),
            &path,
            Mode::from_bits_truncate(mode & 0o7777 & !umask),
            FchmodatFlags::FollowSymlink,
        )
        .await
        {
            debug!("metafs: create chmod {}: {e}", path.display());
        }
        if let Err(e) = self.chown_to_owner(owner, &path).await {
            error!("metafs: create chown {} failed: {e}", path.display());
            return Err(e.into());
        }
        let st = match uring::fstat(&file).await {
            Ok(st) => st,
            Err(e) => {
                error!("metafs: create stat {} failed: {e}", path.display());
                return Err(e.into());
            }
        };
        let mut attr = match FileAttr::from_stat(&st) {
            Ok(attr) => attr,
            Err(e) => {
                error!("metafs: create stat {} failed: {e}", path.display());
                return Err(e.into());
            }
        };
        attr.ino = INodeNo(self.ino_for(parent.0, &name));
        self.remember(attr.ino, path.clone(), parent);
        self.listings.remove(&parent.0);
        let fh = self.next_fh.fetch_add(1, Ordering::Relaxed);
        match reply.open_backing(&file) {
            Ok(backing) => {
                let backing = Arc::new(backing);
                self.backings
                    .entry(attr.ino.0)
                    .or_insert_with(|| Arc::clone(&backing));
                Ok(ResponseCreate::new(
                    TTL,
                    attr,
                    Generation(0),
                    FileHandle(fh),
                    FopenFlags::empty(),
                )
                .with_backing(backing))
            }
            Err(e) => {
                log::warn!(
                    "metafs: passthrough unavailable for {}: {e}",
                    path.display()
                );
                Ok(ResponseCreate::new(
                    TTL,
                    attr,
                    Generation(0),
                    FileHandle(fh),
                    FopenFlags::empty(),
                ))
            }
        }
    }

    async fn fallocate(
        &self,
        _context: RequestContext,
        ino: INodeNo,
        _fh: FileHandle,
        offset: u64,
        length: u64,
        mode: i32,
    ) -> Result<ResponseEmpty> {
        let Some(path) = self.underlying_path(ino) else {
            return Err(Errno::ENOENT);
        };
        let file = match uring::openat(self.dir(), &path, OFlag::O_WRONLY, Mode::empty()).await {
            Ok(file) => file,
            Err(e) => {
                error!("metafs: fallocate open {} failed: {e}", path.display());
                return Err(e.into());
            }
        };
        match uring::fallocate(&file, mode, offset, length).await {
            Ok(()) => Ok(ResponseEmpty::new()),
            Err(e) => Err(e.into()),
        }
    }

    fn ioctl(
        &self,
        _context: RequestContext,
        _ino: INodeNo,
        _fh: FileHandle,
        _flags: IoctlFlags,
        _cmd: u32,
        in_data: Vec<u8>,
        out_size: u32,
    ) -> impl Future<Output = Result<ResponseIoctl>> {
        std::future::ready(if in_data.is_empty() && out_size == 0 {
            // Nothing to shuttle; ack the probe without attempting to fill
            // caller-provided buffers (fuser would reject those later).
            Ok(ResponseIoctl::new(0, Vec::new()))
        } else {
            // Unsupported ioctls on regular files. Quietly report ENOSYS so
            // callers fall back to generic handling (this also avoids fuser's
            // per-request "not implemented" warning flooding the console).
            Err(Errno::ENOSYS)
        })
    }

    fn forget(
        &self,
        _context: RequestContext,
        _inode: INodeNo,
        _nlookup: u64,
    ) -> impl Future<Output = ()> + Send {
        std::future::ready(())
    }

    fn batch_forget(
        &self,
        _context: RequestContext,
        _nodes: Vec<async_fs::ForgetNode>,
    ) -> impl Future<Output = ()> + Send {
        std::future::ready(())
    }
}
