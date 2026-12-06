//! Command-line entry point: mount the pass-through filesystem.
//!
//! `metafs` is both the FUSE daemon and the `mount(8)` helper for the
//! `fuse.metafs` filesystem type (the package installs a `mount.fuse.metafs`
//! alias for this binary). It therefore understands the arguments mount(8)
//! forwards to mount helpers in addition to its own flags. Mounting through
//! `mount(8)` — e.g. from `/etc/fstab` — is the primary, supported way of
//! using this filesystem.

use std::ffi::OsString;
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::mpsc;

use clap::Parser;
use fuser::{Config, MountOption, Session, SessionACL};
use log::{Metadata, Record, debug};
use metafs::fs::MetaFs;
use metafs::fs::async_fs::TokioAdapter;
use nix::sys::socket::{
    AddressFamily, MsgFlags, SockFlag, SockType, UnixAddr, connect, send, socket as open_socket,
};

// Avoid musl's default allocator due to lackluster performance
// https://nickb.dev/blog/default-musl-allocator-considered-harmful-to-performance
#[cfg(target_env = "musl")]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

/// A `log` backend that writes every record to `/dev/kmsg` through the held
/// descriptor, so daemon and fuser diagnostics remain visible on the console
/// even after journald stops at the initrd root switch.
struct KmsgLogger;

impl log::Log for KmsgLogger {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        metadata.level() <= log::max_level()
    }

    fn log(&self, record: &Record<'_>) {
        if self.enabled(record.metadata()) {
            write_kmsg(&format!("metafs[{}]: {}", record.level(), record.args()));
        }
    }

    fn flush(&self) {}
}

static KMSG_LOGGER: KmsgLogger = KmsgLogger;

/// Report panics (e.g. a stuck request worker) to the kernel log; the default
/// panic hook would only reach stderr, which is detached/invisible here.
fn install_panic_hook() {
    let default = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        write_kmsg(&format!("metafs: worker panicked: {info}"));
        default(info);
    }));
}

/// Mount an existing directory as a strictly read-only FUSE overlay.
///
/// Every mutation returns `EROFS`, while extended attributes are kept in an
/// in-memory map so the backing filesystem is never written to. The source
/// directory may be the same path as the mountpoint.
///
/// When invoked by `mount(8)` as the `mount.fuse.metafs` helper, the hidden
/// `-t`, `-o`, `-n`, `-r` and `-w` options are accepted for compatibility.
#[derive(Parser)]
#[command(name = "metafs", version, about)]
// The extra booleans exist solely to tolerate flags that mount(8) forwards to
// mount helpers; folding them into a single flags value would obscure the CLI.
#[allow(clippy::struct_excessive_bools)]
struct Cli {
    /// Directory on an already-mounted filesystem to expose.
    source: PathBuf,

    /// Directory onto which the read-only overlay is mounted.
    mountpoint: PathBuf,

    /// Stay in the foreground instead of forking into the background.
    ///
    /// Use this when running under a supervisor such as systemd so the
    /// daemon's standard streams stay attached, or to see mount errors
    /// directly. Without it the process detaches and `mount(8)` returns as
    /// soon as the filesystem is attached.
    #[arg(short = 'f', long)]
    foreground: bool,

    /// Mount options (from `/etc/fstab` or the `mount(8)` command line).
    ///
    /// Recognized options are honored (e.g. `default_permissions`,
    /// `allow_other`, `nodev`, `nosuid`); unknown ones are ignored.
    #[arg(short = 'o', value_name = "OPTS")]
    options: Vec<String>,

    /// Enable debug logging.
    #[arg(short = 'v', long = "verbose")]
    verbose: bool,

    /// Mark the mount as an `SELinux` label source (`seclabel`).
    ///
    /// `SELinux` routes `security.selinux` xattr operations to the filesystem
    /// only when the superblock is marked label-bearing (`SBLABEL_MNT`);
    /// without it `selinux_inode_setxattr` short-circuits with `EOPNOTSUPP`
    /// before a request ever reaches the daemon. Only meaningful on systems
    /// where the `SELinux` `LSM` is active (the kernel rejects the option on
    /// others), so it is opt-in.
    #[arg(long)]
    seclabel: bool,

    /// Accepted for compatibility with mount(8) helpers; the filesystem type
    /// is implied by the helper name.
    #[arg(short = 't', value_name = "TYPE", hide = true)]
    fstype: Option<String>,

    /// Accepted for compatibility with mount(8) helpers; /etc/mtab is managed
    /// by mount(8) itself.
    #[arg(short = 'n', hide = true)]
    no_mtab: bool,

    /// Read-only mount (equivalent to the `ro` mount option).
    #[arg(short = 'r', hide = true)]
    read_only: bool,

    /// Read-write mount (equivalent to the `rw` mount option).
    #[arg(short = 'w', hide = true)]
    read_write: bool,
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();

    open_kmsg();
    install_panic_hook();
    // Log through /dev/kmsg using a held descriptor: journald stops at the
    // initrd root switch, so stderr-based logging would be invisible in a
    // frozen or hung boot, whereas kernel messages always reach the console.
    log::set_logger(&KMSG_LOGGER).expect("logger set");
    log::set_max_level(if cli.verbose {
        log::LevelFilter::Trace
    } else {
        log::LevelFilter::Info
    });
    if let Some(fstype) = &cli.fstype {
        debug!("mount(8) forwarded filesystem type {fstype:?}");
    }
    if cli.no_mtab {
        debug!("mount(8) forwarded -n (no /etc/mtab update)");
    }

    let source = strip_type_prefix(&cli.source);
    let config = session_config(&cli.options, cli.read_only, cli.read_write, cli.seclabel);

    let result = if cli.foreground {
        mount_foreground(&source, &cli.mountpoint, &config, cli.seclabel)
    } else {
        mount_daemonized(&source, &cli.mountpoint, &config, cli.seclabel)
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("metafs: {e}");
            ExitCode::FAILURE
        }
    }
}

/// Strip a leading `metafs#` prefix from a fstab-style source.
///
/// The `mount.fuse` helper splits `type#source` itself only when no `-t` was
/// given; with `-t fuse.metafs` the raw value reaches the daemon untouched.
fn strip_type_prefix(source: &Path) -> PathBuf {
    const PREFIX: &[u8] = b"metafs#";
    let bytes = source.as_os_str().as_bytes();
    if bytes.starts_with(PREFIX) {
        PathBuf::from(OsString::from_vec(bytes[PREFIX.len()..].to_vec()))
    } else {
        source.to_path_buf()
    }
}

/// Build the session configuration, honoring mount options plus the read-only
/// / read-write switch.
#[allow(clippy::too_many_lines)]
fn session_config(
    forwarded: &[String],
    read_only: bool,
    read_write: bool,
    seclabel: bool,
) -> Config {
    let mut config = Config::default();
    config
        .mount_options
        .push(MountOption::FSName("metafs".to_string()));
    config
        .mount_options
        .push(MountOption::Subtype("metafs".to_string()));
    // Let the kernel enforce permissions itself from the (faithful) modes we
    // report; the backing filesystem is immutable, so its permission bits are
    // exactly what should govern access. This also avoids every `access(2)`
    // round-tripping to the daemon.
    config.mount_options.push(MountOption::DefaultPermissions);
    // The kernel's `fuse_permission` denies access with EACCES to processes
    // that are neither the mount owner nor covered by `allow_other`/`allow_root`
    // (see `fuse_allow_current_process()`). The overlay serves the whole system
    // as its store, so every process — including services running under
    // dedicated users such as dbus or systemd-network — must be able to read
    // and execute the underlying files. Default to allow_other; the `-o`
    // options can still request `allow_root` explicitly.
    config.acl = SessionACL::All;

    let threads = std::thread::available_parallelism()
        .map_or(4, std::num::NonZeroUsize::get)
        .min(16);
    config.n_threads = Some(threads);
    #[cfg(target_os = "linux")]
    {
        config.clone_fd = false;
    }

    if read_only {
        config.mount_options.push(MountOption::RO);
    }
    if read_write {
        config.mount_options.push(MountOption::RW);
    }

    for options in forwarded {
        for option in options.split(',') {
            translate_mount_option(&mut config, option);
        }
    }

    if seclabel {
        // SELinux routes `security.selinux` xattr operations to the backing
        // filesystem only when the superblock is labeled (`SBLABEL_MNT`); the
        // `seclabel` mount flag sets it and the kernel rejects the option on
        // non-SELinux systems, so it is only added on request.
        config
            .mount_options
            .push(MountOption::CUSTOM("seclabel".to_string()));
    }

    config
}

/// Translate one comma-separated mount option into the session configuration.
fn translate_mount_option(config: &mut Config, option: &str) {
    match option {
        "default_permissions" => config.mount_options.push(MountOption::DefaultPermissions),
        "dev" => config.mount_options.push(MountOption::Dev),
        "nodev" => config.mount_options.push(MountOption::NoDev),
        "suid" => config.mount_options.push(MountOption::Suid),
        "nosuid" => config.mount_options.push(MountOption::NoSuid),
        "ro" => config.mount_options.push(MountOption::RO),
        "rw" => config.mount_options.push(MountOption::RW),
        "allow_other" => config.acl = SessionACL::All,
        "allow_root" => config.acl = SessionACL::RootAndOwner,
        // SELinux label source flag; see `session_config`.
        "seclabel" => config
            .mount_options
            .push(MountOption::CUSTOM("seclabel".to_string())),
        // SELinux mount-context options are meaningful (e.g. as the boot-time
        // store's superblock context) and must reach the kernel verbatim.
        // `fscontext=`/`context=` only set labels; they do not turn off xattr
        // labeling (which `fs_use_xattr fuse` supplies), so forwarding is safe.
        o if o.starts_with("context=")
            || o.starts_with("fscontext=")
            || o.starts_with("defcontext=")
            || o.starts_with("rootcontext=") =>
        {
            config
                .mount_options
                .push(MountOption::CUSTOM(o.to_string()));
        }
        _ => debug!("ignoring unrecognized mount option {option:?}"),
    }
}

/// Send `READY=1` to the systemd notify socket, if there is one.
///
/// The unit runs with `Type=notify`, so its start job only completes once the
/// daemon reports ready — here, after `mount(2)` has attached the filesystem.
/// A daemon that dies during mount therefore fails the unit instead of being
/// considered started just because it was exec'd. Best effort: mount(8) and
/// manual runs have no `NOTIFY_SOCKET`.
fn notify_ready() {
    let Some(socket) = std::env::var_os("NOTIFY_SOCKET") else {
        return;
    };
    // Abstract sockets are passed with a leading '@'; `UnixAddr` adds the
    // leading NUL itself.
    let address = match socket.as_bytes() {
        [b'@', name @ ..] => UnixAddr::new_abstract(name),
        _ => UnixAddr::new(socket.as_os_str()),
    };
    let Ok(address) = address else {
        return;
    };
    let Ok(fd) = open_socket(
        AddressFamily::Unix,
        SockType::Datagram,
        SockFlag::SOCK_CLOEXEC,
        None,
    ) else {
        return;
    };
    if connect(fd.as_raw_fd(), &address).is_ok() {
        let _ = send(fd.as_raw_fd(), b"READY=1", MsgFlags::empty());
    }
    // `OwnedFd` closes the descriptor on drop.
}

/// Mount and serve in the calling process (blocking until unmount).
fn mount_foreground(
    source: &Path,
    mountpoint: &Path,
    config: &Config,
    seclabel: bool,
) -> io::Result<()> {
    let fs = MetaFs::new(source)?;
    write_kmsg(&format!("metafs: mounting {}", mountpoint.display()));
    let result = serve_filesystem(fs, mountpoint, config, seclabel, || {
        notify_ready();
        Ok(())
    });
    write_kmsg(&format!(
        "metafs: {}",
        if result.is_ok() {
            "session ended"
        } else {
            "session ended with error"
        }
    ));
    result
}

// `FUSE_DEV_IOC_SYNC_INIT` (`_IO(229, 3)`, Linux 6.18+). Marks the device
// descriptor as expecting a synchronous INIT: a read that starts before
// `mount(2)` has attached the descriptor then *waits* for the mount instead
// of failing with `EPERM`, which is what a plain read on an unattached
// `/dev/fuse` returns.
nix::ioctl_none!(
    /// Send `FUSE_DEV_IOC_SYNC_INIT` on a `/dev/fuse` descriptor.
    fuse_dev_ioc_sync_init,
    229,
    3
);

/// Namespace the daemon was started in, kept so the mount can be taken down in
/// it again when the session ends.
///
/// The mount has to live in that namespace so everyone else sees it, but the
/// serving thread must not stay there: the store root it resolves from is the
/// mountpoint, so any path that descends traverses the mount and comes back as a
/// request to this same daemon. Stepping into a private copy with the mount left
/// out (taken before the mount is made) gives the view the store had *before*
/// mounting, i.e. the plain backing.
struct StartNamespace(File);

impl StartNamespace {
    fn open() -> io::Result<Self> {
        Ok(Self(File::open("/proc/self/ns/mnt")?))
    }

    /// Slave copy of the namespace in the calling thread, with the backing bound
    /// onto `/nix/store`.
    ///
    /// Slave rather than private: mounts made in the start namespace afterwards
    /// have to reach us. One of them is the mount itself (detached from this
    /// copy as soon as it is there, see [`Self::drop_own_mount`]), but a sandbox
    /// build also binds the store into its chroot in the *caller's* namespace
    /// and Nix canonicalises build output through `<drv>.chroot/root/nix/store`,
    /// so those binds have to arrive too.
    ///
    /// The copy keeps the root it was taken from — in the initrd that is the
    /// initrd root, where `/nix/store` is the initrd's own store and the backing
    /// sits at `/sysroot/nix/store`. Symlink targets in the store are absolute
    /// (`manifest.nix -> /nix/store/…`), so `/nix/store` has to lead to the
    /// backing in here as well, or following them fails with `ENOENT`. Our own
    /// busy mount being a slave keeps the bind local.
    fn isolate(backing: &Path) -> io::Result<()> {
        nix::sched::unshare(nix::sched::CloneFlags::CLONE_NEWNS).map_err(errno)?;
        nix::mount::mount(
            None::<&str>,
            "/",
            None::<&str>,
            nix::mount::MsFlags::MS_REC | nix::mount::MsFlags::MS_SLAVE,
            None::<&str>,
        )
        .map_err(errno)?;
        if backing != Path::new("/nix/store")
            && let Err(e) = nix::mount::mount(
                Some(backing),
                "/nix/store",
                None::<&str>,
                nix::mount::MsFlags::MS_BIND,
                None::<&str>,
            )
        {
            log::warn!("metafs: binding the backing onto /nix/store failed: {e}");
        }
        Ok(())
    }

    /// Drop this copy's view of the mount, once it has arrived by propagation.
    /// The start namespace keeps it; only the view goes, so the superblock and
    /// the connection stay alive.
    fn drop_own_mount(mountpoint: &Path) {
        if let Err(e) = nix::mount::umount2(mountpoint, nix::mount::MntFlags::MNT_DETACH) {
            log::warn!("metafs: detaching the own mount failed: {e}");
        }
    }

    fn reenter(&self) -> io::Result<()> {
        nix::sched::setns(&self.0, nix::sched::CloneFlags::CLONE_NEWNS).map_err(errno)
    }
}

/// Detach `mountpoint` in the start namespace, tolerating the initrd path move.
fn detach(mountpoint: &Path) {
    if nix::mount::umount2(mountpoint, nix::mount::MntFlags::MNT_DETACH).is_ok() {
        return;
    }
    if let Ok(host_path) = mountpoint.strip_prefix("/sysroot") {
        let _ = nix::mount::umount2(host_path, nix::mount::MntFlags::MNT_DETACH);
    }
}

/// Create a session and serve until unmounted.
///
/// The `SELinux` policy declares fuse `fs_use_xattr`, so the kernel probes
/// `security.selinux` on the root inode synchronously inside `mount(2)`
/// (`sb_check_xattr_support`). That probe must be answered by the daemon, but a
/// daemon blocked inside its own `mount()` can never answer it. The request loop
/// therefore runs in a helper thread (via [`Session::from_fd`], which never
/// mounts) while the calling thread performs `mount(2)`.
///
/// The helper thread also leaves the mount namespace first: the mount has to
/// live in the namespace the daemon was started in so everybody else sees it,
/// but the daemon itself must not, because the store root it resolves from is
/// the mountpoint — a path that descends traverses the mount and comes back as a
/// request to this very daemon. Working in a private copy lets the mount be made
/// in the start namespace afterwards, while the descriptor is re-opened inside
/// the copy (`MetaFs::reopen`), so the resolution only ever reaches the backing.
/// The thread signals once that is done, and the caller mounts then. On the way
/// out the thread returns to the start namespace to detach the mount there.
/// `before_serve` (e.g. the daemonized readiness handshake) runs once the
/// filesystem is attached.
fn serve_filesystem(
    fs: MetaFs,
    mountpoint: &Path,
    config: &Config,
    seclabel: bool,
    before_serve: impl FnOnce() -> io::Result<()>,
) -> io::Result<()> {
    let fuse = std::fs::File::options()
        .read(true)
        .write(true)
        .open("/dev/fuse")
        .map_err(|e| io::Error::new(e.kind(), format!("open /dev/fuse: {e}")))?;
    // The session thread reads INIT immediately after being spawned, so it can
    // win the race against `mount(2)`. Without sync-init that read fails with
    // EPERM, closes the descriptor, and the ensuing `mount(2)` dies with EBADF.
    // The ioctl makes the read block until the connection is attached, removing
    // the race. Best effort: kernels before 6.18 lack it and keep the previous
    // (flaky) behavior.
    // SAFETY: `fuse` is a freshly opened /dev/fuse descriptor and the ioctl
    // takes no argument.
    let _ = unsafe { fuse_dev_ioc_sync_init(fuse.as_raw_fd()) };
    let data = fuse_mount_data(
        fuse.as_raw_fd(),
        mountpoint,
        if seclabel { "seclabel" } else { "" },
    )?;
    let target = mountpoint.to_path_buf();
    let config = config.clone();
    let start = Arc::new(StartNamespace::open()?);
    let thread_start = Arc::clone(&start);
    let (ready_tx, ready_rx) = mpsc::channel::<io::Result<()>>();
    let (mounted_tx, mounted_rx) = mpsc::channel::<()>();

    let handle = std::thread::spawn(move || -> io::Result<()> {
        if let Err(e) = StartNamespace::isolate(&target) {
            let _ = ready_tx.send(Err(io::Error::new(e.kind(), e.to_string())));
            return Err(e);
        }
        let mut fs = fs;
        if let Err(e) = fs.reopen() {
            let _ = ready_tx.send(Err(io::Error::new(e.kind(), e.to_string())));
            return Err(e);
        }
        let fs = match TokioAdapter::new(fs) {
            Ok(fs) => fs,
            Err(e) => {
                let _ = ready_tx.send(Err(io::Error::new(e.kind(), e.to_string())));
                return Err(e);
            }
        };
        let _ = ready_tx.send(Ok(()));

        let session = Session::from_fd(fs, fuse.into(), config.acl, config.clone())?;
        // The mount must stay attached until the mount-time probe has been
        // served, so a helper waits for it and then drops this copy: from then
        // on the backing resolution walks the plain filesystem instead of this
        // daemon's own mount. In the brief window before that, requests the probe
        // re-enters are answered by the executor while the mount is still up.
        let detacher = {
            let target = target.clone();
            std::thread::spawn(move || {
                if mounted_rx.recv().is_ok() {
                    StartNamespace::drop_own_mount(&target);
                }
            })
        };
        let result = session.run();
        // `from_fd` does not unmount on drop; detach in the start namespace so
        // the mount never leaks (best effort — the caller may have unmounted).
        if thread_start.reenter().is_ok() {
            detach(&target);
        }
        let _ = detacher.join();
        result
    });

    match ready_rx.recv() {
        Ok(Ok(())) => {}
        Ok(Err(e)) => return Err(e),
        Err(_) => return Err(io::Error::other("mount setup thread lost")),
    }

    let flags = nix::mount::MsFlags::MS_NOSUID | nix::mount::MsFlags::MS_NODEV;
    nix::mount::mount(
        Some("metafs"),
        mountpoint,
        Some("fuse"),
        flags,
        Some(data.as_str()),
    )
    .map_err(errno)?;
    log::info!("metafs: mounted {} data={data}", mountpoint.display());
    let _ = mounted_tx.send(());

    before_serve()?;
    handle.join().unwrap_or(Ok(()))
}

/// Build the mount(2) data for a FUSE mount: the device descriptor and
/// `rootmode` plus the access/label options. `extra` is appended verbatim so
/// the caller can request `SELinux` labeling.
fn fuse_mount_data(
    fd: std::os::unix::io::RawFd,
    mountpoint: &Path,
    extra: &str,
) -> io::Result<String> {
    use std::os::unix::fs::PermissionsExt;
    let rootmode = std::fs::metadata(mountpoint)?.permissions().mode() & libc::S_IFMT;
    Ok(format!(
        "fd={fd},rootmode={rootmode:o},user_id=0,group_id=0,default_permissions,allow_other,{extra}"
    ))
}

fn mount_daemonized(
    source: &Path,
    mountpoint: &Path,
    config: &Config,
    seclabel: bool,
) -> io::Result<()> {
    let (read, write) = nix::unistd::pipe().map_err(errno)?;
    // SAFETY: `fork` is safe to call as long as the program does not rely on
    // atfork handlers for correctness, which none of our dependencies do.
    let fork = unsafe { nix::unistd::fork() }.map_err(errno)?;
    match fork {
        nix::unistd::ForkResult::Parent { .. } => {
            drop(write);
            let mut reader = File::from(read);
            let mut message = String::new();
            // Blocks until the child closes the pipe, i.e. once the mount is
            // attached or has failed.
            reader.read_to_string(&mut message)?;
            if message.trim().is_empty() {
                Ok(())
            } else {
                Err(io::Error::other(message.trim().to_string()))
            }
        }
        nix::unistd::ForkResult::Child => {
            drop(read);
            let _ = nix::unistd::setsid();
            // Single ownership of the readiness pipe write end; `take()` moves
            // it out exactly once on whichever path runs, so the parent always
            // sees EOF (success) or the error text. A stray held-open write
            // end would block `mount(8)` forever.
            let mut ready: Option<File> = Some(File::from(write));

            let result = MetaFs::new(source).and_then(|fs| {
                // Mount attached: report success to the parent, detach from the
                // caller's streams, then serve requests.
                let signal_ready = || {
                    drop(ready.take());
                    notify_ready();
                    detach_stdio();
                    Ok(())
                };
                serve_filesystem(fs, mountpoint, config, seclabel, signal_ready)
            });
            match result {
                Ok(()) => std::process::exit(0),
                Err(e) => {
                    if let Some(mut r) = ready.take() {
                        let _ = writeln!(r, "{e}");
                    }
                    std::process::exit(1);
                }
            }
        }
    }
}

/// Redirect the daemon's standard streams to `/dev/null`.
fn detach_stdio() {
    if let Ok(null) = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/null")
    {
        let fd = null.as_raw_fd();
        // SAFETY: `fd` refers to a valid, open descriptor of `/dev/null`; the
        // returned descriptor numbers 0..=2 are legal targets for `dup2`.
        unsafe {
            libc::dup2(fd, 0);
            libc::dup2(fd, 1);
            libc::dup2(fd, 2);
        }
    }
}

fn errno(e: nix::errno::Errno) -> io::Error {
    io::Error::from_raw_os_error(e as i32)
}

/// File descriptor for `/dev/kmsg`, opened once at startup and reused by every
/// later write, so a diagnostic never has to open a descriptor itself.
static KMSG_FD: AtomicI32 = AtomicI32::new(-1);

/// Write a message to the kernel log.
///
/// Kernel messages are forwarded to the consoles, so they reach the captured
/// serial boot log even after journald stops at the initrd root switch. Used
/// for diagnostics of the switch-root transition.
fn write_kmsg(msg: &str) {
    let fd = KMSG_FD.load(Ordering::Relaxed);
    if fd < 0 {
        return;
    }
    // Include the syslog-info level prefix "<6>" and a trailing newline; the
    // kernel timestamp/prefixing is done by the kmsg device itself.
    let mut buf = String::with_capacity(msg.len() + 8);
    buf.push_str("<6>");
    buf.push_str(msg);
    buf.push('\n');
    // SAFETY: `fd` is an open writable descriptor; the buffer is valid for the
    // length given. `write(2)` is async-signal-safe.
    unsafe {
        libc::write(fd, buf.as_ptr().cast(), buf.len());
    }
}

/// Open `/dev/kmsg` once so later diagnostics cannot fail on descriptor
/// exhaustion.
fn open_kmsg() {
    // SAFETY: constant arguments, path is NUL-terminated.
    let fd = unsafe { libc::open(c"/dev/kmsg".as_ptr(), libc::O_WRONLY | libc::O_CLOEXEC) };
    KMSG_FD.store(fd, Ordering::Relaxed);
}
