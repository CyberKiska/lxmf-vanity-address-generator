//! Fault injection and test helpers for the output code. Port of `output_fault_test.go`
//! (`faultDir`, `faultRule`, `faultFile`).
//!
//! A rule can fail an operation before or after it took effect, or shorten a read or write. The
//! wrappers sit between [`OutputTarget`](super::OutputTarget) and the real operations; the test
//! keeps a [`Faults`] handle to add rules and to count calls.

use std::cell::RefCell;
use std::collections::HashMap;
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use lxmf_vanity_core::entropy::{EntropyError, EntropySource};
use lxmf_vanity_platform::{FileId, FileMeta};

use super::{
    DirOps, DirSyncFailure, FileOps, OutputError, OutputTarget, RealDir, open_output_target,
};
use crate::target_path;

/// Port of `faultRule`. `nth` 0 matches every call of the operation.
#[derive(Clone)]
pub(crate) struct FaultRule {
    pub(crate) op: &'static str,
    pub(crate) nth: usize,
    /// The operation takes effect first, then reports `err`.
    pub(crate) after: bool,
    /// A read or write transfers only this many bytes before reporting `err`.
    pub(crate) short: usize,
    pub(crate) err: Option<OutputError>,
    /// Time the matching call is held back, to run it past a deadline.
    pub(crate) delay: Duration,
}

impl FaultRule {
    pub(crate) fn new(op: &'static str, nth: usize, err: OutputError) -> FaultRule {
        FaultRule {
            op,
            nth,
            after: false,
            short: 0,
            err: Some(err),
            delay: Duration::ZERO,
        }
    }

    /// A rule that reports no error (a short read or write has none of its own).
    pub(crate) fn silent(op: &'static str, nth: usize) -> FaultRule {
        FaultRule {
            op,
            nth,
            after: false,
            short: 0,
            err: None,
            delay: Duration::ZERO,
        }
    }

    pub(crate) fn delayed(mut self, delay: Duration) -> FaultRule {
        self.delay = delay;
        self
    }

    pub(crate) fn after(mut self) -> FaultRule {
        self.after = true;
        self
    }

    pub(crate) fn short(mut self, bytes: usize) -> FaultRule {
        self.short = bytes;
        self
    }
}

type LinkFn = Box<dyn Fn(&OsStr, &OsStr) -> Result<(), OutputError>>;

#[derive(Default)]
struct State {
    rules: Vec<FaultRule>,
    calls: HashMap<&'static str, usize>,
    link: Option<LinkFn>,
}

/// The test's handle on the injected faults.
#[derive(Clone, Default)]
pub(crate) struct Faults(Rc<RefCell<State>>);

impl Faults {
    pub(crate) fn rule(&self, rule: FaultRule) -> Faults {
        self.0.borrow_mut().rules.push(rule);
        self.clone()
    }

    /// Replaces the real `link` (Go's `faultDir.link`).
    pub(crate) fn link_with(
        &self,
        link: impl Fn(&OsStr, &OsStr) -> Result<(), OutputError> + 'static,
    ) -> Faults {
        self.0.borrow_mut().link = Some(Box::new(link));
        self.clone()
    }

    /// How often `op` was called, matching or not.
    pub(crate) fn calls(&self, op: &str) -> usize {
        self.0.borrow().calls.get(op).copied().unwrap_or(0)
    }

    /// Port of `faultDir.rule`: counts the call and returns the first matching rule.
    fn hit(&self, op: &'static str) -> Option<FaultRule> {
        let mut state = self.0.borrow_mut();
        let count = {
            let calls = state.calls.entry(op).or_insert(0);
            *calls += 1;
            *calls
        };
        let rule = state
            .rules
            .iter()
            .find(|r| r.op == op && (r.nth == 0 || r.nth == count))
            .cloned();
        drop(state);
        if let Some(rule) = &rule {
            std::thread::sleep(rule.delay);
        }
        rule
    }

    /// Port of `faultDir.operation`.
    fn operation(
        &self,
        op: &'static str,
        run: impl FnOnce() -> Result<(), OutputError>,
    ) -> Result<(), OutputError> {
        let rule = self.hit(op);
        if let Some(r) = rule.as_ref().filter(|r| !r.after) {
            return r.err.clone().map_or(Ok(()), Err);
        }
        let result = run();
        match rule {
            Some(r) => r.err.map_or(Ok(()), Err),
            None => result,
        }
    }
}

/// Port of `faultDir`.
pub(crate) struct FaultDir {
    inner: Box<dyn DirOps>,
    faults: Faults,
}

impl FaultDir {
    pub(crate) fn new(inner: Box<dyn DirOps>, faults: &Faults) -> FaultDir {
        FaultDir {
            inner,
            faults: faults.clone(),
        }
    }

    fn open(
        &self,
        open: impl FnOnce() -> Result<Box<dyn FileOps>, OutputError>,
    ) -> Result<Box<dyn FileOps>, OutputError> {
        let rule = self.faults.hit("open");
        if let Some(error) = rule
            .as_ref()
            .filter(|r| !r.after)
            .and_then(|r| r.err.clone())
        {
            return Err(error);
        }
        let file = open()?;
        if let Some(error) = rule.and_then(|r| r.err) {
            // The open took effect; its descriptor must not leak.
            let _ = file.close();
            return Err(error);
        }
        Ok(Box::new(FaultFile {
            inner: file,
            faults: self.faults.clone(),
        }))
    }
}

impl DirOps for FaultDir {
    fn create_exclusive(&self, name: &OsStr) -> Result<Box<dyn FileOps>, OutputError> {
        self.open(|| self.inner.create_exclusive(name))
    }

    fn open_readback(
        &self,
        name: &OsStr,
        read_write: bool,
    ) -> Result<Box<dyn FileOps>, OutputError> {
        self.open(|| self.inner.open_readback(name, read_write))
    }

    fn link(&self, existing: &OsStr, new: &OsStr) -> Result<(), OutputError> {
        self.faults.operation("link", || {
            let custom = self.faults.0.borrow();
            match &custom.link {
                Some(link) => link(existing, new),
                None => {
                    drop(custom);
                    self.inner.link(existing, new)
                }
            }
        })
    }

    fn remove(&self, name: &OsStr) -> Result<(), OutputError> {
        self.faults.operation("remove", || self.inner.remove(name))
    }

    fn lstat(&self, name: &OsStr) -> Result<FileMeta, OutputError> {
        match self.faults.hit("lstat").and_then(|r| r.err) {
            Some(error) => Err(error),
            None => self.inner.lstat(name),
        }
    }

    fn stat_dir(&self) -> Result<FileMeta, OutputError> {
        match self.faults.hit("stat").and_then(|r| r.err) {
            Some(error) => Err(error),
            None => self.inner.stat_dir(),
        }
    }

    fn name(&self) -> &Path {
        self.inner.name()
    }

    fn sync_dir(&self) -> Result<(), DirSyncFailure> {
        // Go opens "." and syncs it, so the "open" and "sync" rules apply to it too.
        if let Some(error) = self.faults.hit("open").and_then(|r| r.err) {
            return Err(DirSyncFailure::Open(error));
        }
        // A sync rule replaces the whole call's result; a real failure keeps its step.
        let mut real = None;
        let injected = self
            .faults
            .operation("sync", || match self.inner.sync_dir() {
                Ok(()) => Ok(()),
                Err(failure) => {
                    real = Some(failure);
                    Ok(())
                }
            });
        match (injected, real) {
            (Err(error), _) => Err(DirSyncFailure::Sync(error)),
            (Ok(()), Some(failure)) => Err(failure),
            (Ok(()), None) => Ok(()),
        }
    }

    fn current_path_identity(&self) -> Result<FileId, OutputError> {
        self.inner.current_path_identity()
    }
}

/// Port of `faultFile`.
struct FaultFile {
    inner: Box<dyn FileOps>,
    faults: Faults,
}

impl FileOps for FaultFile {
    fn stat(&mut self) -> Result<FileMeta, OutputError> {
        match self.faults.hit("fstat").and_then(|r| r.err) {
            Some(error) => Err(error),
            None => self.inner.stat(),
        }
    }

    fn set_private_mode(&mut self) -> Result<(), OutputError> {
        let inner = &mut self.inner;
        self.faults.operation("chmod", || inner.set_private_mode())
    }

    fn read(&mut self, buf: &mut [u8]) -> Result<usize, OutputError> {
        let rule = self.faults.hit("read");
        if let Some(r) = rule.as_ref().filter(|r| !r.after) {
            let end = if r.short > 0 {
                r.short.min(buf.len())
            } else {
                0
            };
            if end > 0 || r.err.is_some() {
                // A short read hands over what the real file gave; an error is reported with it
                // in Go, which here can only be the error.
                let read = if end > 0 {
                    self.inner.read(&mut buf[..end])
                } else {
                    Ok(0)
                };
                return match (&r.err, read) {
                    (Some(error), _) => Err(error.clone()),
                    (None, read) => read,
                };
            }
        }
        let read = self.inner.read(buf)?;
        match rule.and_then(|r| r.err) {
            Some(error) => Err(error),
            None => Ok(read),
        }
    }

    fn write(&mut self, data: &[u8]) -> (usize, Option<OutputError>) {
        let rule = self.faults.hit("write");
        if let Some(r) = rule.as_ref().filter(|r| !r.after) {
            if r.short > 0 {
                let (n, _) = self.inner.write(&data[..r.short.min(data.len())]);
                return (n, r.err.clone());
            }
            return (0, r.err.clone());
        }
        let (n, error) = self.inner.write(data);
        match rule {
            Some(r) => (n, r.err),
            None => (n, error),
        }
    }

    fn sync(&mut self) -> Result<(), OutputError> {
        let inner = &mut self.inner;
        self.faults.operation("sync", || inner.sync())
    }

    fn close(self: Box<Self>) -> Result<(), OutputError> {
        // A close error must not leave the test's descriptors open: close first.
        let rule = self.faults.hit("close");
        let result = self.inner.close();
        match rule {
            Some(r) => r.err.map_or(Ok(()), Err),
            None => result,
        }
    }
}

/// A directory under the system temporary directory that is removed on drop.
pub(crate) struct TempDir(PathBuf);

impl TempDir {
    pub(crate) fn new(tag: &str) -> TempDir {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("lxmf-output-{tag}-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir(&path).unwrap();
        // Directories made by the test are private, whatever the umask says.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        TempDir(path)
    }

    pub(crate) fn path(&self) -> &Path {
        &self.0
    }

    /// The names in the directory, sorted.
    pub(crate) fn entries(&self) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(&self.0)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// `mklink /J` needs no privilege.
#[cfg(windows)]
pub(crate) fn make_junction(link: &Path, target: &Path) {
    let status = std::process::Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(link)
        .arg(target)
        .output()
        .unwrap();
    assert!(status.status.success(), "mklink /J failed: {status:?}");
}

/// `remove_dir` removes the junction itself, never what it points to.
#[cfg(windows)]
pub(crate) fn remove_junction(link: &Path) {
    std::fs::remove_dir(link).unwrap();
}

/// Port of `testOutput`: a real target for `path`; Windows has no verifiable protection yet.
pub(crate) fn test_output(path: &Path) -> OutputTarget {
    let mut target = open_output_target(path.as_os_str()).unwrap();
    target.allow_weak = cfg!(windows);
    target
}

/// A real target for `path` with the fault wrapper under it, and the handle on the faults.
pub(crate) fn faulty(path: &Path) -> (OutputTarget, Faults) {
    let mut target = test_output(path);
    let faults = Faults::default();
    let real = target_path::open_output_target(path.as_os_str()).unwrap();
    target.root = Box::new(FaultDir::new(Box::new(RealDir::new(real.dir)), &faults));
    (target, faults)
}

/// An entropy source that always returns the same byte, to provoke temporary-name collisions.
pub(crate) struct ConstantEntropy(pub(crate) u8);

impl EntropySource for ConstantEntropy {
    fn fill(&self, buf: &mut [u8]) -> Result<(), EntropyError> {
        buf.fill(self.0);
        Ok(())
    }
}

/// An entropy source that always fails.
pub(crate) struct BrokenEntropy;

impl EntropySource for BrokenEntropy {
    fn fill(&self, _: &mut [u8]) -> Result<(), EntropyError> {
        Err(EntropyError::new("no randomness here"))
    }
}
