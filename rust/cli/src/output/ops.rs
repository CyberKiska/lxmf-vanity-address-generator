//! The anchored directory and file operations the output code goes through.
//!
//! Port of `dir.go` (`dirOps`, `fileOps`, `rootDir`): production code reaches the file system
//! only through these two traits, so the fault-injection tests can fail or shorten any
//! operation. The real implementation is on [`AnchoredDir`] and its write primitives.
//!
//! Every error carries Go's text. `os.Root` names its failed system call and the entry
//! (`openat name: file exists`), and a descriptor operation names the full path
//! (`write /dir/name: no space left on device`).

use std::ffi::OsStr;
use std::fs::File;
use std::io::{self, Read, Write};
use std::path::Path;

use lxmf_vanity_platform::{
    AnchoredDir, DirSyncError, FileId, FileMeta, file_meta, set_private_mode, sync_file,
};

use super::OutputError;
use crate::target_path::{PathOs, clean, path_bytes};

/// An open file. Port of `fileOps`.
pub(crate) trait FileOps {
    /// `Stat` of the open descriptor.
    fn stat(&mut self) -> Result<FileMeta, OutputError>;
    /// Go's `Chmod(0600)`.
    fn set_private_mode(&mut self) -> Result<(), OutputError>;
    /// Reads at most `buf.len()` bytes; `Ok(0)` is the end of the file.
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, OutputError>;
    /// Writes all of `data` or stops at the first error; returns the bytes written and the error,
    /// like `os.File.Write`.
    fn write(&mut self, data: &[u8]) -> (usize, Option<OutputError>);
    fn sync(&mut self) -> Result<(), OutputError>;
    /// Closes the file. The real implementation cannot observe a failing `close(2)`: the standard
    /// library offers no safe way to close a descriptor and see its result. Data is synced before.
    fn close(self: Box<Self>) -> Result<(), OutputError>;
}

/// Why a directory flush failed. Go's `syncDirectory` reports a failing open of `.` and a failing
/// sync differently.
#[derive(Clone, Debug)]
pub(crate) enum DirSyncFailure {
    /// `OpenFile(".")` failed.
    Open(OutputError),
    /// The sync failed. The kind is `Unsupported` for `EINVAL` and `ENOTSUP`, and on Windows.
    Sync(OutputError),
}

/// The output directory, opened once. Port of `dirOps`.
pub(crate) trait DirOps {
    /// `OpenFile(name, O_WRONLY|O_CREATE|O_EXCL, 0600)`.
    fn create_exclusive(&self, name: &OsStr) -> Result<Box<dyn FileOps>, OutputError>;
    /// `OpenFile(name, safeReadFlags [| O_RDWR], 0)`: no symlink, no blocking on a FIFO.
    fn open_readback(
        &self,
        name: &OsStr,
        read_write: bool,
    ) -> Result<Box<dyn FileOps>, OutputError>;
    /// `Link`: never replaces `new`.
    fn link(&self, existing: &OsStr, new: &OsStr) -> Result<(), OutputError>;
    fn remove(&self, name: &OsStr) -> Result<(), OutputError>;
    /// `Lstat(name)`: a symlink is not followed.
    fn lstat(&self, name: &OsStr) -> Result<FileMeta, OutputError>;
    /// `Stat(".")`: the directory itself.
    fn stat_dir(&self) -> Result<FileMeta, OutputError>;
    /// `Name()`: the cleaned absolute path the directory was opened with. For messages and for
    /// the location check only.
    fn name(&self) -> &Path;
    /// Flushes the directory: opens `.` and syncs it. A close failure of that handle is not
    /// observable (as for files), so Go's test that an unsupported sync keeps a close failure
    /// (`TestUnsupportedDirectorySyncRetainsCloseFailure`) has no counterpart.
    fn sync_dir(&self) -> Result<(), DirSyncFailure>;
    /// Identity of what the directory's path resolves to now (the check of `checkLocation`).
    fn current_path_identity(&self) -> Result<FileId, OutputError>;
}

/// The production [`DirOps`]. Port of `rootDir`.
pub(crate) struct RealDir {
    dir: AnchoredDir,
}

impl RealDir {
    pub(crate) fn new(dir: AnchoredDir) -> RealDir {
        RealDir { dir }
    }

    /// Go's `joinPath(root.Name(), name)`, the name a file opened in the root reports.
    fn display(&self, name: &OsStr) -> Vec<u8> {
        let mut out = path_bytes(self.dir.path().as_os_str()).into_owned();
        if out.last().is_none_or(|c| !is_separator(*c)) {
            out.push(if cfg!(windows) { b'\\' } else { b'/' });
        }
        out.extend_from_slice(&path_bytes(name));
        out
    }

    fn open(
        &self,
        op: &'static str,
        name: &OsStr,
        open: impl FnOnce(&AnchoredDir, &OsStr) -> io::Result<File>,
    ) -> Result<Box<dyn FileOps>, OutputError> {
        match open(&self.dir, name) {
            Ok(file) => Ok(Box::new(RealFile {
                file,
                name: self.display(name),
            })),
            Err(e) => Err(OutputError::path(op, &path_bytes(name), &e)),
        }
    }
}

fn is_separator(c: u8) -> bool {
    c == b'/' || (cfg!(windows) && c == b'\\')
}

impl DirOps for RealDir {
    fn create_exclusive(&self, name: &OsStr) -> Result<Box<dyn FileOps>, OutputError> {
        self.open("openat", name, AnchoredDir::create_exclusive)
    }

    fn open_readback(
        &self,
        name: &OsStr,
        read_write: bool,
    ) -> Result<Box<dyn FileOps>, OutputError> {
        if read_write {
            self.open("openat", name, AnchoredDir::open_rw_nofollow)
        } else {
            self.open("openat", name, AnchoredDir::open_read_nofollow)
        }
    }

    fn link(&self, existing: &OsStr, new: &OsStr) -> Result<(), OutputError> {
        self.dir.link_noreplace(existing, new).map_err(|e| {
            // Go: *LinkError{"linkat", old, new, err}
            let mut text = b"linkat ".to_vec();
            text.extend_from_slice(&path_bytes(existing));
            text.push(b' ');
            text.extend_from_slice(&path_bytes(new));
            OutputError::from_io(&e).wrap(&text)
        })
    }

    fn remove(&self, name: &OsStr) -> Result<(), OutputError> {
        self.dir
            .remove(name)
            .map_err(|e| OutputError::path("removeat", &path_bytes(name), &e))
    }

    fn lstat(&self, name: &OsStr) -> Result<FileMeta, OutputError> {
        self.dir
            .lstat(name)
            .map_err(|e| OutputError::path("statat", &path_bytes(name), &e))
    }

    fn stat_dir(&self) -> Result<FileMeta, OutputError> {
        self.dir
            .stat_self()
            .map_err(|e| OutputError::path("statat", b".", &e))
    }

    fn name(&self) -> &Path {
        self.dir.path()
    }

    fn sync_dir(&self) -> Result<(), DirSyncFailure> {
        self.dir.sync_dir().map_err(|e| match e {
            DirSyncError::Open(e) => DirSyncFailure::Open(OutputError::path("openat", b".", &e)),
            // Go names the descriptor of the root's `.`: `<dir>/.`
            DirSyncError::Sync(e) => DirSyncFailure::Sync(OutputError::path(
                "sync",
                &self.display(OsStr::new(".")),
                &e,
            )),
        })
    }

    fn current_path_identity(&self) -> Result<FileId, OutputError> {
        self.dir.current_path_identity().map_err(|e| {
            // Go names the path it reopened: `<dir>` + `os.PathSeparator` + `.`
            let mut path = path_bytes(self.dir.path().as_os_str()).into_owned();
            path.extend_from_slice(if cfg!(windows) { br"\." } else { b"/." });
            OutputError::path("open", &path, &e)
        })
    }
}

/// The production [`FileOps`].
struct RealFile {
    file: File,
    /// The path Go reports in descriptor errors.
    name: Vec<u8>,
}

impl FileOps for RealFile {
    fn stat(&mut self) -> Result<FileMeta, OutputError> {
        file_meta(&self.file).map_err(|e| OutputError::path("stat", &self.name, &e))
    }

    fn set_private_mode(&mut self) -> Result<(), OutputError> {
        set_private_mode(&self.file).map_err(|e| OutputError::path("chmod", &self.name, &e))
    }

    fn read(&mut self, buf: &mut [u8]) -> Result<usize, OutputError> {
        loop {
            match self.file.read(buf) {
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                result => {
                    return result.map_err(|e| OutputError::path("read", &self.name, &e));
                }
            }
        }
    }

    fn write(&mut self, data: &[u8]) -> (usize, Option<OutputError>) {
        let mut written = 0;
        while written < data.len() {
            match self.file.write(&data[written..]) {
                Ok(0) => {
                    // Go's poll.FD.Write: no progress and no error is io.ErrUnexpectedEOF.
                    let error = OutputError::msg("unexpected EOF")
                        .wrap([b"write ", self.name.as_slice()].concat());
                    return (written, Some(error));
                }
                Ok(n) => written += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return (written, Some(OutputError::path("write", &self.name, &e))),
            }
        }
        (written, None)
    }

    fn sync(&mut self) -> Result<(), OutputError> {
        sync_file(&self.file).map_err(|e| OutputError::path("sync", &self.name, &e))
    }

    fn close(self: Box<Self>) -> Result<(), OutputError> {
        drop(self.file);
        Ok(())
    }
}

/// Go's `filepath.Join(dir, name)` on bytes.
pub(crate) fn join_path(dir: &Path, name: &OsStr) -> Vec<u8> {
    let mut joined = path_bytes(dir.as_os_str()).into_owned();
    joined.push(if cfg!(windows) { b'\\' } else { b'/' });
    joined.extend_from_slice(&path_bytes(name));
    clean(PathOs::HOST, &joined)
}
