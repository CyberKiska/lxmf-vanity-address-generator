//! The Unix write primitives of [`crate::AnchoredDir`]; no `unsafe`.
//!
//! They are ports of the `os.Root` operations that `output.go` and `dir.go` use, on
//! `openat`, `linkat` and `unlinkat` relative to the directory handle.

use super::Dir;
use crate::{DirSyncError, FileId};
use rustix::fs::{AtFlags, Mode, OFlags, fchmod, linkat, openat, unlinkat};
use rustix::io::Errno;
use std::ffi::OsStr;
use std::fs::File;
use std::io;
use std::path::Path;

/// Go's `linkUnsupported` for Unix: `errors.ErrUnsupported` (which `syscall.Errno.Is` matches
/// for `ENOSYS`, `ENOTSUP` and `EOPNOTSUPP`) plus `ENOTSUP`, `ENOSYS` and `EXDEV`. `EPERM` is
/// not in the set: a filesystem that refuses hard links with `EPERM` fails the preflight.
fn link_unsupported(err: Errno) -> bool {
    // A list, not a pattern: Linux gives ENOTSUP and EOPNOTSUPP one value (macOS does not), so a
    // `matches!` pattern has an unreachable arm there.
    [Errno::NOSYS, Errno::NOTSUP, Errno::OPNOTSUPP, Errno::XDEV].contains(&err)
}

/// Go's `errDirSyncUnsupported` condition in `syncDirectory`: `EINVAL` or `ENOTSUP`.
fn sync_unsupported(err: &io::Error) -> bool {
    let code = err.raw_os_error();
    code == Some(Errno::INVAL.raw_os_error()) || code == Some(Errno::NOTSUP.raw_os_error())
}

impl Dir {
    pub(crate) fn open_rw_nofollow(&self, name: &OsStr) -> io::Result<File> {
        // Port of safeReadFlags | os.O_RDWR: O_NONBLOCK keeps a substituted FIFO from hanging
        // the open.
        let fd = openat(
            &self.0,
            name,
            OFlags::RDWR | OFlags::NONBLOCK | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )?;
        Ok(File::from(fd))
    }

    pub(crate) fn create_exclusive(&self, name: &OsStr) -> io::Result<File> {
        // Port of OpenFile(O_WRONLY|O_CREATE|O_EXCL, 0600). O_EXCL with O_CREAT fails with
        // EEXIST for a dangling symlink too, whatever O_NOFOLLOW says.
        let fd = openat(
            &self.0,
            name,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::RUSR | Mode::WUSR,
        )?;
        Ok(File::from(fd))
    }

    pub(crate) fn link_noreplace(&self, existing: &OsStr, new: &OsStr) -> io::Result<()> {
        // linkat never replaces an existing name (EEXIST, which std maps to AlreadyExists).
        match linkat(&self.0, existing, &self.0, new, AtFlags::empty()) {
            Ok(()) => Ok(()),
            Err(err) if link_unsupported(err) => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                io::Error::from(err),
            )),
            Err(err) => Err(err.into()),
        }
    }

    pub(crate) fn remove(&self, name: &OsStr) -> io::Result<()> {
        Ok(unlinkat(&self.0, name, AtFlags::empty())?)
    }

    pub(crate) fn sync_dir(&self) -> Result<(), DirSyncError> {
        // Port of syncDirectory: open "." read-only relative to the handle, then fsync it
        // (`File::sync_all` is F_FULLFSYNC on macOS, like Go's `File.Sync`).
        let fd = openat(
            &self.0,
            ".",
            OFlags::RDONLY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|err| DirSyncError::Open(err.into()))?;
        File::from(fd).sync_all().map_err(|err| {
            DirSyncError::Sync(if sync_unsupported(&err) {
                io::Error::new(io::ErrorKind::Unsupported, err)
            } else {
                err
            })
        })
    }

    pub(crate) fn current_path_identity(&self, path: &Path) -> io::Result<FileId> {
        // Port of checkLocation: the terminal dot requires a directory even if the path was
        // replaced by something else.
        super::file_meta(&File::open(path.join("."))?).map(|meta| meta.id)
    }
}

pub(crate) fn set_private_mode(file: &File) -> io::Result<()> {
    Ok(fchmod(file, Mode::RUSR | Mode::WUSR)?)
}

pub(crate) fn sync_file(file: &File) -> io::Result<()> {
    file.sync_all()
}

#[cfg(test)]
mod tests {
    use crate::{AnchoredDir, DirSyncError, FileKind, file_meta, set_private_mode, sync_file};
    use std::ffi::OsStr;
    use std::io::{ErrorKind, Read, Write};
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::path::PathBuf;

    struct Scratch(PathBuf);

    impl Scratch {
        fn new(tag: &str) -> Scratch {
            let path = std::env::temp_dir()
                .join(format!("lxmf-platform-write-{tag}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&path);
            std::fs::create_dir(&path).unwrap();
            Scratch(path)
        }
        fn dir(&self) -> AnchoredDir {
            AnchoredDir::open(&self.0).unwrap()
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn name(s: &str) -> &OsStr {
        OsStr::new(s)
    }

    #[test]
    fn create_exclusive_makes_an_empty_private_file_and_refuses_any_existing_name() {
        let scratch = Scratch::new("create");
        let dir = scratch.dir();
        let file = dir.create_exclusive(name("a")).unwrap();
        let meta = file_meta(&file).unwrap();
        assert_eq!((meta.kind, meta.size), (FileKind::Regular, 0));
        // The mode is 0600 before any umask (the umask can only clear bits).
        assert_eq!(meta.mode & !0o600, 0);
        let err = dir.create_exclusive(name("a")).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::AlreadyExists);
        symlink("missing-target", scratch.0.join("dangling")).unwrap();
        let err = dir.create_exclusive(name("dangling")).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::AlreadyExists);
        assert!(!scratch.0.join("missing-target").exists());
    }

    #[test]
    fn link_noreplace_shares_the_inode_and_refuses_an_existing_name() {
        let scratch = Scratch::new("link");
        let dir = scratch.dir();
        let file = dir.create_exclusive(name("a")).unwrap();
        dir.link_noreplace(name("a"), name("b")).unwrap();
        assert_eq!(
            dir.lstat(name("a")).unwrap().id,
            dir.lstat(name("b")).unwrap().id
        );
        assert_eq!(
            file_meta(&file).unwrap().id,
            dir.lstat(name("b")).unwrap().id
        );
        let err = dir.link_noreplace(name("a"), name("b")).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::AlreadyExists);
        let err = dir.link_noreplace(name("missing"), name("c")).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NotFound);
    }

    #[test]
    fn link_errors_follow_gos_unsupported_set() {
        use super::link_unsupported;
        use rustix::io::Errno;
        for yes in [Errno::NOSYS, Errno::NOTSUP, Errno::OPNOTSUPP, Errno::XDEV] {
            assert!(link_unsupported(yes), "{yes:?}");
        }
        // Go fails the preflight on a filesystem that answers EPERM, and so must Rust.
        for no in [
            Errno::PERM,
            Errno::EXIST,
            Errno::IO,
            Errno::NOSPC,
            Errno::ACCESS,
        ] {
            assert!(!link_unsupported(no), "{no:?}");
        }
    }

    #[test]
    fn remove_unlinks_the_entry_itself_and_never_a_symlink_target() {
        let scratch = Scratch::new("remove");
        let dir = scratch.dir();
        drop(dir.create_exclusive(name("a")).unwrap());
        symlink("a", scratch.0.join("s")).unwrap();
        dir.remove(name("s")).unwrap();
        assert!(scratch.0.join("a").exists());
        dir.remove(name("a")).unwrap();
        assert_eq!(
            dir.remove(name("a")).unwrap_err().kind(),
            ErrorKind::NotFound
        );
    }

    #[test]
    fn open_rw_nofollow_reads_back_and_refuses_a_symlink() {
        let scratch = Scratch::new("rw");
        let dir = scratch.dir();
        dir.create_exclusive(name("a"))
            .unwrap()
            .write_all(b"xyz")
            .unwrap();
        let mut text = String::new();
        dir.open_rw_nofollow(name("a"))
            .unwrap()
            .read_to_string(&mut text)
            .unwrap();
        assert_eq!(text, "xyz");
        symlink("a", scratch.0.join("s")).unwrap();
        assert!(dir.open_rw_nofollow(name("s")).is_err());
    }

    #[test]
    fn set_private_mode_sets_0600_and_sync_file_succeeds() {
        let scratch = Scratch::new("mode");
        let dir = scratch.dir();
        let file = dir.create_exclusive(name("a")).unwrap();
        file.set_permissions(std::fs::Permissions::from_mode(0o666))
            .unwrap();
        set_private_mode(&file).unwrap();
        assert_eq!(file_meta(&file).unwrap().mode, 0o600);
        sync_file(&file).unwrap();
    }

    #[test]
    fn sync_dir_succeeds_or_reports_unsupported() {
        let scratch = Scratch::new("syncdir");
        match scratch.dir().sync_dir() {
            Ok(()) => {}
            Err(DirSyncError::Sync(err)) => assert_eq!(err.kind(), ErrorKind::Unsupported),
            Err(DirSyncError::Open(err)) => panic!("the directory could not be opened: {err}"),
        }
    }

    #[test]
    fn current_path_identity_tracks_the_path_not_the_handle() {
        let scratch = Scratch::new("identity");
        let dir = scratch.dir();
        let handle = dir.stat_self().unwrap().id;
        assert_eq!(dir.current_path_identity().unwrap(), handle);
        // Move the directory away and put a new one at the old path.
        let moved = scratch.0.with_extension("moved");
        std::fs::rename(&scratch.0, &moved).unwrap();
        std::fs::create_dir(&scratch.0).unwrap();
        assert_ne!(dir.current_path_identity().unwrap(), handle);
        // A file in the place of the directory is refused by the terminal dot.
        std::fs::remove_dir(&scratch.0).unwrap();
        std::fs::write(&scratch.0, b"").unwrap();
        assert!(dir.current_path_identity().is_err());
        std::fs::remove_file(&scratch.0).unwrap();
        std::fs::rename(&moved, &scratch.0).unwrap();
    }
}
