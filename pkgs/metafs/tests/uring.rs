//! End-to-end smoke test of the async syscall layer. Requires `io_uring`; skipped
//! silently where the kernel does not provide it.

#![allow(clippy::unwrap_used)]

use std::fs::File;
use std::path::Path;
use std::time::Duration;

use metafs::fs::uring::{
    faccessat, fallocate, fchmodat, fstat, fstatat, ftruncate, linkat, mkdirat, openat, read,
    readlinkat, renameat, symlinkat, unlinkat, write_all_at,
};
use nix::fcntl::{AtFlags, OFlag};
use nix::sys::stat::Mode;
use nix::unistd::{AccessFlags, UnlinkatFlags};
use tempfile::TempDir;

async fn uring_available() -> bool {
    fstat(&File::open("/").unwrap()).await.is_ok()
}

#[test]
fn syscalls_round_trip() {
    let runtime = metafs::fs::uring::runtime::Runtime::new_with_timers().unwrap();
    runtime.block_on(async {
        if !uring_available().await {
            eprintln!("skipping: io_uring unavailable");
            return;
        }

        let dir = TempDir::new().unwrap();
        let root = File::open(dir.path()).unwrap();
        let file = openat(
            &root,
            Path::new("file"),
            OFlag::O_CREAT | OFlag::O_RDWR,
            Mode::from_bits_truncate(0o644),
        )
        .await
        .unwrap();

        let payload = b"hello from io_uring";
        write_all_at(&file, payload, 0).await.unwrap();
        metafs::fs::uring::fsync(&file, false).await.unwrap();

        let mut buf = vec![0u8; payload.len()];
        let n = read(&file, &mut buf, 0).await.unwrap();
        assert_eq!(&buf[..n], payload);

        let st = fstat(&file).await.unwrap();
        assert_eq!(
            usize::try_from(st.st_size).unwrap_or(usize::MAX),
            payload.len()
        );
        assert_eq!(
            fstatat(&root, Path::new("file"), AtFlags::empty())
                .await
                .unwrap()
                .st_ino,
            st.st_ino
        );

        fchmodat(
            &root,
            Path::new("file"),
            Mode::from_bits_truncate(0o600),
            nix::sys::stat::FchmodatFlags::FollowSymlink,
        )
        .await
        .unwrap();
        assert_eq!(fstat(&file).await.unwrap().st_mode & 0o777, 0o600);

        ftruncate(&file, 4).await.unwrap();
        assert_eq!(fstat(&file).await.unwrap().st_size, 4);

        fallocate(&file, 0, 0, 1 << 16).await.unwrap();
        assert_eq!(fstat(&file).await.unwrap().st_blocks * 512, 1 << 16);

        assert!(
            faccessat(
                &root,
                Path::new("file"),
                AccessFlags::R_OK,
                AtFlags::empty()
            )
            .await
            .is_ok()
        );
        tokio::time::sleep(Duration::from_millis(1)).await;

        drop(file);

        mkdirat(&root, Path::new("sub"), Mode::from_bits_truncate(0o755))
            .await
            .unwrap();
        assert!(dir.path().join("sub").is_dir());

        renameat(&root, Path::new("file"), &root, Path::new("sub/moved"))
            .await
            .unwrap();
        assert!(dir.path().join("sub/moved").is_file());

        linkat(
            &root,
            Path::new("sub/moved"),
            &root,
            Path::new("hard"),
            AtFlags::empty(),
        )
        .await
        .unwrap();
        assert!(dir.path().join("hard").is_file());

        symlinkat(Path::new("sub/moved"), &root, Path::new("link"))
            .await
            .unwrap();
        let target = readlinkat(&root, Path::new("link")).await.unwrap();
        assert_eq!(target, "sub/moved");

        unlinkat(&root, Path::new("link"), UnlinkatFlags::NoRemoveDir)
            .await
            .unwrap();
        unlinkat(&root, Path::new("hard"), UnlinkatFlags::NoRemoveDir)
            .await
            .unwrap();
        unlinkat(&root, Path::new("sub/moved"), UnlinkatFlags::NoRemoveDir)
            .await
            .unwrap();
        unlinkat(&root, Path::new("sub"), UnlinkatFlags::RemoveDir)
            .await
            .unwrap();
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
    });
}
