//! The output target: every file operation before and after the search stays anchored to the
//! directory that was opened first. Port of `output.go`, `dir.go`, the sidecar writer of
//! `sidecar.go`, and `targetsOverlap` from `config.go`.
//!
//! Design reference: the example rewrite's output module. The code follows Go: its message texts,
//! its order of checks and its fallback rules (`EPERM` is not "no hard links").
//!
//! The submodules:
//! - `ops`: the directory and file operation traits and their real implementation;
//! - `policy`: the protection policy of directories and files;
//! - `preflight`: the checks that run before the search;
//! - `persist`: publication without replacing, retained files, read-back of what was published;
//! - `save`: the save gate, the identity, directory flushes, the sidecar and the result;
//! - `fault` (tests): fault injection through the operation traits.

use std::ffi::{OsStr, OsString};
use std::fmt;
use std::io;
use std::path::PathBuf;
use std::time::Instant;

use lxmf_vanity_core::entropy::EntropySource;
use lxmf_vanity_platform::{FileKind, FileMeta};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::goquote;
use crate::os_entropy::OsEntropy;
use crate::target_path::{self, TargetError, io_error_text, path_bytes};

#[cfg(test)]
pub(crate) mod fault;
mod ops;
mod persist;
mod policy;
mod preflight;
mod save;

pub(crate) use ops::{DirOps, DirSyncFailure, FileOps, RealDir, join_path};
pub(crate) use policy::{
    validate_platform_output_security, weak_output_allowed, windows_acknowledged,
};
pub(crate) use preflight::targets_overlap;
pub(crate) use save::SaveResult;

/// Go's `identityPrivateKeySize`.
const IDENTITY_PRIVATE_KEY_SIZE: usize = 64;

/// An error with Go's text. `kinds` records what `errors.Is` would find in the chain, so that the
/// checks Go makes (`ErrExist`, `ErrNotExist`, `linkUnsupported`) work on wrapped and joined
/// errors. Texts are bytes because paths are.
#[derive(Clone, Debug)]
pub(crate) struct OutputError {
    text: Vec<u8>,
    kinds: Vec<io::ErrorKind>,
}

impl OutputError {
    /// An error made with `errors.New` or `fmt.Errorf` without `%w`.
    pub(crate) fn msg(text: impl Into<Vec<u8>>) -> OutputError {
        OutputError {
            text: text.into(),
            kinds: Vec::new(),
        }
    }

    pub(crate) fn from_io(err: &io::Error) -> OutputError {
        OutputError {
            text: io_error_text(err).into_bytes(),
            kinds: vec![err.kind()],
        }
    }

    /// Go's `*PathError`: `<op> <path>: <err>`.
    pub(crate) fn path(op: &str, path: &[u8], err: &io::Error) -> OutputError {
        let mut context = op.as_bytes().to_vec();
        context.push(b' ');
        context.extend_from_slice(path);
        OutputError::from_io(err).wrap(context)
    }

    /// `fmt.Errorf("<context>: %w", self)`.
    pub(crate) fn wrap(self, context: impl AsRef<[u8]>) -> OutputError {
        let mut before = context.as_ref().to_vec();
        before.extend_from_slice(b": ");
        self.wrap_around(before, b"")
    }

    /// `fmt.Errorf("<before>%w<after>", self)`.
    pub(crate) fn wrap_around(
        self,
        before: impl AsRef<[u8]>,
        after: impl AsRef<[u8]>,
    ) -> OutputError {
        let mut text = before.as_ref().to_vec();
        text.extend_from_slice(&self.text);
        text.extend_from_slice(after.as_ref());
        OutputError {
            text,
            kinds: self.kinds,
        }
    }

    /// `errors.Join(self, other)`.
    fn and(mut self, other: OutputError) -> OutputError {
        self.text.push(b'\n');
        self.text.extend_from_slice(&other.text);
        self.kinds.extend(other.kinds);
        self
    }

    /// `errors.Join`: the non-nil errors, one per line. `None` if all are nil.
    pub(crate) fn join(
        errors: impl IntoIterator<Item = Option<OutputError>>,
    ) -> Option<OutputError> {
        errors
            .into_iter()
            .flatten()
            .fold(None, |sum, error| match sum {
                None => Some(error),
                Some(sum) => Some(sum.and(error)),
            })
    }

    /// Adds `other` to `result` like `err = errors.Join(err, other)`.
    pub(crate) fn add(result: &mut Option<OutputError>, other: Option<OutputError>) {
        *result = OutputError::join([result.take(), other]);
    }

    /// The error text, as Go prints it.
    pub(crate) fn message(&self) -> &[u8] {
        &self.text
    }

    /// `errors.Is(err, os.ErrExist)`.
    pub(crate) fn is_exist(&self) -> bool {
        self.kinds.contains(&io::ErrorKind::AlreadyExists)
    }

    /// `errors.Is(err, os.ErrNotExist)`.
    pub(crate) fn is_not_exist(&self) -> bool {
        self.kinds.contains(&io::ErrorKind::NotFound)
    }

    /// Port of `linkUnsupported`. The platform layer already maps Go's errno set (`ENOSYS`,
    /// `ENOTSUP`, `EOPNOTSUPP`, `EXDEV`; never `EPERM`) to `Unsupported`.
    pub(crate) fn link_unsupported(&self) -> bool {
        self.kinds.iter().any(|k| {
            matches!(
                k,
                io::ErrorKind::Unsupported | io::ErrorKind::CrossesDevices
            )
        })
    }
}

impl fmt::Display for OutputError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&String::from_utf8_lossy(&self.text))
    }
}

impl std::error::Error for OutputError {}

/// Go's `io.EOF`, `io.ErrUnexpectedEOF` and `io.ErrShortWrite` texts.
const EOF: &str = "EOF";
const UNEXPECTED_EOF: &str = "unexpected EOF";
const SHORT_WRITE: &str = "short write";

/// A file this process created, by name and identity. Port of `ownedFile`.
#[derive(Clone, Debug)]
pub(crate) struct OwnedFile {
    pub(crate) name: OsString,
    /// `None` when the identity could not be read.
    pub(crate) info: Option<FileMeta>,
    pub(crate) complete: bool,
}

/// Port of `appendUnique`.
pub(crate) fn append_unique<T: PartialEq>(values: &mut Vec<T>, value: T) {
    if !values.contains(&value) {
        values.push(value);
    }
}

/// Port of `outputTarget`: all mutations and reads stay anchored to the directory opened first.
pub(crate) struct OutputTarget {
    pub(crate) root: Box<dyn DirOps>,
    /// The cleaned absolute path of the file.
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "as in Go, only tests read it back")
    )]
    pub(crate) path: PathBuf,
    pub(crate) name: OsString,
    /// Set when the filesystem cannot hard-link: publication then writes the final name directly.
    pub(crate) exclusive: bool,
    pub(crate) allow_weak: bool,
    /// Unique, in order of appearance.
    pub(crate) notices: Vec<Vec<u8>>,
    pub(crate) retained: Vec<OwnedFile>,
    pub(crate) deviations: Vec<Vec<u8>>,
    pub(crate) recovery_deadline: Option<Instant>,
    /// Temporary names come from here; they are not secrets.
    entropy: Box<dyn EntropySource>,
}

/// Port of `openOutputTarget`.
pub(crate) fn open_output_target(path: &OsStr) -> Result<OutputTarget, TargetError> {
    let opened = target_path::open_output_target(path)?;
    let file = opened.dir.path().join(&opened.name);
    Ok(OutputTarget::new(
        Box::new(RealDir::new(opened.dir)),
        file,
        opened.name,
        Box::new(OsEntropy),
    ))
}

impl OutputTarget {
    pub(crate) fn new(
        root: Box<dyn DirOps>,
        path: PathBuf,
        name: OsString,
        entropy: Box<dyn EntropySource>,
    ) -> OutputTarget {
        OutputTarget {
            root,
            path,
            name,
            exclusive: false,
            allow_weak: false,
            notices: Vec::new(),
            retained: Vec::new(),
            deviations: Vec::new(),
            recovery_deadline: None,
            entropy,
        }
    }

    /// Port of `note`: records a deviation once.
    pub(crate) fn note(&mut self, error: Option<OutputError>) {
        if let Some(error) = error {
            append_unique(&mut self.deviations, error.text);
        }
    }

    /// Port of `fullPath`: `filepath.Join(root.Name(), name)`.
    pub(crate) fn full_path(&self, name: &OsStr) -> Vec<u8> {
        join_path(self.root.name(), name)
    }

    /// Port of `operationAllowed`.
    pub(crate) fn operation_allowed(&self) -> Result<(), OutputError> {
        if self.recovery_deadline.is_some_and(|d| Instant::now() >= d) {
            return Err(OutputError::msg(
                "save recovery deadline reached between file operations",
            ));
        }
        Ok(())
    }

    /// `base + ".tmp-" + rand.Text()`: 26 characters of the base32 alphabet, each chosen from a
    /// random byte (256 is a multiple of 32, so there is no bias).
    fn temp_name(&self, base: &OsStr) -> Result<OsString, OutputError> {
        const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
        let mut random = [0u8; 26];
        // Not secret, but still only the OS source. Go's `rand.Text` ends the process on failure;
        // here it is an error (`DEV-entropy-failure`).
        self.entropy
            .fill(&mut random)
            .map_err(|e| OutputError::msg(format!("secure random source failed: {e}")))?;
        let mut name = base.to_os_string();
        name.push(".tmp-");
        name.push(
            random
                .iter()
                .map(|b| char::from(ALPHABET[usize::from(b % 32)]))
                .collect::<String>(),
        );
        Ok(name)
    }

    /// Port of `createTemp`: an exclusive file named `<base>.tmp-<26 base32 characters>`.
    pub(crate) fn create_temp(
        &self,
        base: &OsStr,
    ) -> Result<(Box<dyn FileOps>, OsString), OutputError> {
        self.operation_allowed()?;
        for _ in 0..10 {
            let name = self.temp_name(base)?;
            match self.root.create_exclusive(&name) {
                Err(e) if e.is_exist() => {}
                result => return result.map(|file| (file, name)),
            }
        }
        Err(OutputError::msg(
            "could not allocate an exclusive temporary file",
        ))
    }

    /// Port of `ensureDoesNotExist`: `lstat`, so a dangling symlink counts as existing.
    pub(crate) fn ensure_does_not_exist(&self, name: &OsStr) -> Result<(), OutputError> {
        match self.root.lstat(name) {
            Ok(_) => {
                let mut text = self.full_path(name);
                text.extend_from_slice(b" already exists; refusing to overwrite");
                Err(OutputError::msg(text))
            }
            Err(e) if e.is_not_exist() => Ok(()),
            Err(e) => Err(e),
        }
    }

    /// Port of `checkLocation`: the opened directory must still be what the path names.
    pub(crate) fn check_location(&self) -> Result<(), OutputError> {
        let original = self
            .root
            .stat_dir()
            .map_err(|e| e.wrap("inspect opened output directory"))?;
        // Go opens `<path>/.` and stats the handle; the terminal dot requires a directory even if
        // the path was replaced. The platform layer does both in one call, so a failing `fstat`
        // reads as the reopen error here.
        let current = self
            .root
            .current_path_identity()
            .map_err(|e| e.wrap("reopen output directory to verify its location"))?;
        if original.id != current {
            let mut quoted = Vec::new();
            goquote::quote_into(&mut quoted, &path_bytes(self.root.name().as_os_str()));
            let mut text = b"output directory ".to_vec();
            text.extend_from_slice(&quoted);
            text.extend_from_slice(
                b" moved or was replaced; files are inside the originally opened directory, which is no longer at the requested path",
            );
            return Err(OutputError::msg(text));
        }
        Ok(())
    }

    /// Port of `removeOwned`: removes the entry only if it is still the file this process made.
    pub(crate) fn remove_owned(&self, file: &OwnedFile) -> Result<(), OutputError> {
        let current = match self.root.lstat(&file.name) {
            Err(e) if e.is_not_exist() => return Ok(()),
            Err(e) => {
                let mut context = b"check cleanup ".to_vec();
                context.extend_from_slice(&self.full_path(&file.name));
                return Err(e.wrap(context));
            }
            Ok(current) => current,
        };
        if file.info.map(|i| i.id) != Some(current.id) {
            let mut text = b"refusing cleanup of replaced or unverified entry ".to_vec();
            text.extend_from_slice(&self.full_path(&file.name));
            return Err(OutputError::msg(text));
        }
        self.root.remove(&file.name).map_err(|e| {
            let mut context = b"remove ".to_vec();
            context.extend_from_slice(&self.full_path(&file.name));
            e.wrap(context)
        })
    }

    /// Port of `writeOpened`: records the identity, makes the file private, rechecks the
    /// protection on the descriptor before any byte is written, then writes, syncs and closes.
    /// The record is returned even on failure, so the caller can clean up.
    pub(crate) fn write_opened(
        &mut self,
        mut file: Box<dyn FileOps>,
        name: OsString,
        data: &[u8],
    ) -> (OwnedFile, Option<OutputError>) {
        let mut record = OwnedFile {
            name,
            info: None,
            complete: false,
        };
        let (info, stat_error) = split(file.stat());
        record.info = info;
        let chmod_error = file.set_private_mode().err();
        // Protection is rechecked on the descriptor before any secret byte is written.
        let (protected, mut protection_error) = split(file.stat());
        if let Some(meta) = &protected {
            protection_error = if meta.kind == FileKind::Regular {
                self.protection(policy::file_protection(meta)).err()
            } else {
                Some(OutputError::msg("output is not a regular file"))
            };
        }
        let mut failure = OutputError::join([stat_error, chmod_error, protection_error]);
        if failure.is_some() {
            OutputError::add(&mut failure, file.close().err());
            return (record, failure);
        }
        if let Err(error) = self.operation_allowed() {
            let mut failure = Some(error);
            OutputError::add(&mut failure, file.close().err());
            return (record, failure);
        }
        let (written, write_error) = file.write(data);
        record.complete = written == data.len();
        let write_error =
            write_error.or_else(|| (!record.complete).then(|| OutputError::msg(SHORT_WRITE)));
        let mut sync_error = None;
        if record.complete {
            sync_error = match self.operation_allowed() {
                Err(error) => Some(error),
                Ok(()) => file.sync().err(),
            };
        }
        let close_error = file.close().err();
        (
            record,
            OutputError::join([write_error, sync_error, close_error]),
        )
    }

    /// Port of `verifyOwned`: the entry must still be this process's regular file, with the
    /// expected bytes, read back through a new descriptor; with `sync_file`, that descriptor is
    /// synced too.
    pub(crate) fn verify_owned(
        &mut self,
        record: &OwnedFile,
        data: &[u8],
        sync_file: bool,
    ) -> Result<(), OutputError> {
        self.operation_allowed()?;
        let entry = self.root.lstat(&record.name)?;
        if entry.kind != FileKind::Regular || record.info.map(|i| i.id) != Some(entry.id) {
            let mut text = b"verification: ".to_vec();
            text.extend_from_slice(&self.full_path(&record.name));
            text.extend_from_slice(b" was replaced or is not regular");
            return Err(OutputError::msg(text));
        }
        self.operation_allowed()?;
        let mut file = self.root.open_readback(&record.name, sync_file)?;
        // Go's deferred `err = errors.Join(err, f.Close())`.
        let mut result = self.verify_open(&mut *file, record, data, sync_file).err();
        OutputError::add(&mut result, file.close().err());
        result.map_or(Ok(()), Err)
    }

    fn verify_open(
        &mut self,
        file: &mut dyn FileOps,
        record: &OwnedFile,
        data: &[u8],
        sync_file: bool,
    ) -> Result<(), OutputError> {
        let info = file.stat()?;
        let size_matches = u64::try_from(data.len()).is_ok_and(|n| n == info.size);
        if info.kind != FileKind::Regular
            || record.info.map(|i| i.id) != Some(info.id)
            || !size_matches
        {
            let mut text = b"verification: unexpected file identity/type/size at ".to_vec();
            text.extend_from_slice(&self.full_path(&record.name));
            return Err(OutputError::msg(text));
        }
        self.protection(policy::file_protection(&info))
            .map_err(|e| e.wrap("verification"))?;
        // One byte more than the data, so that a file that grew is noticed.
        let mut buf = Zeroizing::new(vec![0u8; data.len().saturating_add(1)]);
        self.operation_allowed()?;
        let (n, end) = read_full(file, &mut buf);
        let ends_ok = matches!(end, ReadEnd::Eof | ReadEnd::UnexpectedEof);
        // Both operands have the same length here, so the comparison cannot leak a length.
        let equal = n == data.len() && bool::from(buf[..n].ct_eq(data));
        if n != data.len() || !ends_ok || !equal {
            let first = match end {
                ReadEnd::None => None,
                ReadEnd::Eof => Some(OutputError::msg(EOF)),
                ReadEnd::UnexpectedEof => Some(OutputError::msg(UNEXPECTED_EOF)),
                ReadEnd::Failed(e) => Some(e),
            };
            // Go: errors.Join(readErr, io.ErrUnexpectedEOF)
            let last = OutputError::msg(UNEXPECTED_EOF);
            let joined = match first {
                Some(first) => first.and(last),
                None => last,
            };
            let mut context = b"verification: read-back differs at ".to_vec();
            context.extend_from_slice(&self.full_path(&record.name));
            return Err(joined.wrap(context));
        }
        if sync_file {
            self.operation_allowed()?;
            file.sync().map_err(|e| {
                let mut context = b"sync ".to_vec();
                context.extend_from_slice(&self.full_path(&record.name));
                e.wrap(context)
            })?;
        }
        Ok(())
    }
}

/// How Go's `io.ReadFull` ended.
enum ReadEnd {
    /// The buffer was filled.
    None,
    Eof,
    UnexpectedEof,
    Failed(OutputError),
}

/// Port of `io.ReadFull(f, buf)`.
fn read_full(file: &mut dyn FileOps, buf: &mut [u8]) -> (usize, ReadEnd) {
    let mut n = 0;
    let mut end = ReadEnd::None;
    while n < buf.len() {
        match file.read(&mut buf[n..]) {
            Ok(0) => {
                end = ReadEnd::Eof;
                break;
            }
            Ok(read) => n += read,
            Err(e) => {
                end = ReadEnd::Failed(e);
                break;
            }
        }
    }
    if n >= buf.len() {
        end = ReadEnd::None;
    } else if n > 0 && matches!(end, ReadEnd::Eof) {
        end = ReadEnd::UnexpectedEof;
    }
    (n, end)
}

fn split<T>(result: Result<T, OutputError>) -> (Option<T>, Option<OutputError>) {
    match result {
        Ok(value) => (Some(value), None),
        Err(error) => (None, Some(error)),
    }
}

#[cfg(test)]
mod tests {
    use super::fault::{FaultRule, TempDir, faulty, test_output};
    use super::*;
    use std::path::Path;

    fn injected(what: &str) -> OutputError {
        OutputError::msg(format!("injected {what}"))
    }

    fn text(error: &OutputError) -> String {
        error.to_string()
    }

    /// A private file made through the target, written with `data`.
    fn written(out: &mut OutputTarget, data: &[u8]) -> OwnedFile {
        let (file, name) = out.create_temp(OsStr::new("probe")).unwrap();
        let (record, error) = out.write_opened(file, name, data);
        assert!(error.is_none(), "{error:?}");
        assert!(record.complete);
        record
    }

    fn path_of(out: &OutputTarget, record: &OwnedFile) -> PathBuf {
        PathBuf::from(String::from_utf8(out.full_path(&record.name)).unwrap())
    }

    /// Puts a different file at `path`. It is made while the original still exists, so it cannot
    /// get the original's inode number (ext4 reuses a freed one at once).
    fn replace(dir: &TempDir, path: &Path, data: &[u8]) {
        let other = dir.path().join("replacement");
        std::fs::write(&other, data).unwrap();
        std::fs::rename(&other, path).unwrap();
    }

    // ---- errors --------------------------------------------------------------------------

    #[test]
    fn join_keeps_the_non_nil_errors_one_per_line() {
        assert!(OutputError::join([None, None]).is_none());
        let joined = OutputError::join([Some(injected("a")), None, Some(injected("b"))]);
        assert_eq!(text(&joined.unwrap()), "injected a\ninjected b");
        let mut result = None;
        OutputError::add(&mut result, None);
        assert!(result.is_none());
        OutputError::add(&mut result, Some(injected("a")));
        OutputError::add(&mut result, Some(injected("b")));
        OutputError::add(&mut result, Some(injected("c")));
        assert_eq!(text(&result.unwrap()), "injected a\ninjected b\ninjected c");
    }

    #[test]
    fn wrapping_and_joining_keep_what_errors_is_would_find() {
        let missing = OutputError::from_io(&io::ErrorKind::NotFound.into());
        let exists = OutputError::from_io(&io::ErrorKind::AlreadyExists.into());
        assert!(missing.is_not_exist() && !missing.is_exist());
        assert!(exists.is_exist() && !exists.is_not_exist());
        let wrapped = missing.clone().wrap("context");
        assert!(wrapped.is_not_exist());
        assert!(text(&wrapped).starts_with("context: "));
        let joined = OutputError::join([Some(injected("x")), Some(exists)]).unwrap();
        assert!(joined.is_exist() && !joined.is_not_exist());
        assert!(!injected("x").is_exist());
    }

    #[test]
    fn path_errors_read_like_go_path_errors() {
        let error = OutputError::path(
            "openat",
            b"name",
            &io::Error::from_raw_os_error(2), // ENOENT on every Unix
        );
        if cfg!(unix) {
            assert_eq!(text(&error), "openat name: no such file or directory");
        }
        assert!(error.is_not_exist());
    }

    #[test]
    fn real_operations_name_the_call_and_the_entry_like_os_root() {
        let dir = TempDir::new("messages");
        let out = test_output(&dir.path().join("saved"));
        // The text after the call and the entry is the system's own, as in Go, so it is only
        // known here on Unix.
        let check = |error: &OutputError, call: &str, unix: &str| {
            if cfg!(unix) {
                assert_eq!(text(error), format!("{call}: {unix}"));
            } else {
                assert!(text(error).starts_with(&format!("{call}: ")), "{error}");
            }
        };
        let missing = "no such file or directory";
        let err = out.root.lstat(OsStr::new("nope")).unwrap_err();
        check(&err, "statat nope", missing);
        assert!(err.is_not_exist());
        let err = out.root.remove(OsStr::new("nope")).unwrap_err();
        check(&err, "removeat nope", missing);
        assert!(err.is_not_exist());
        let err = out.root.link(OsStr::new("a"), OsStr::new("b")).unwrap_err();
        check(&err, "linkat a b", missing);
        assert!(err.is_not_exist());
        drop(out.root.create_exclusive(OsStr::new("a")).unwrap());
        let err = out.root.create_exclusive(OsStr::new("a")).err().unwrap();
        check(&err, "openat a", "file exists");
        assert!(err.is_exist());
        let err = out.root.link(OsStr::new("a"), OsStr::new("a")).unwrap_err();
        check(&err, "linkat a a", "file exists");
        assert!(err.is_exist() && !err.link_unsupported());
    }

    // ---- names and paths -----------------------------------------------------------------

    #[test]
    fn full_path_is_the_cleaned_directory_joined_with_the_name() {
        let dir = TempDir::new("fullpath");
        let out = test_output(&dir.path().join("saved"));
        let want = dir.path().join("x.txt").to_string_lossy().into_owned();
        assert_eq!(
            String::from_utf8(out.full_path(OsStr::new("x.txt"))).unwrap(),
            want
        );
        assert_eq!(out.path, dir.path().join("saved"));
        #[cfg(unix)]
        assert_eq!(join_path(Path::new("/"), OsStr::new("x")), b"/x");
    }

    #[test]
    fn temporary_names_use_the_whole_base32_alphabet_and_differ() {
        let dir = TempDir::new("tempnames");
        let out = test_output(&dir.path().join("saved"));
        let mut seen = std::collections::HashSet::new();
        for _ in 0..64 {
            let name = out.temp_name(OsStr::new("saved")).unwrap();
            let name = name.to_str().unwrap().to_owned();
            let suffix = name.strip_prefix("saved.tmp-").unwrap();
            assert_eq!(suffix.len(), 26);
            assert!(
                suffix
                    .bytes()
                    .all(|c| matches!(c, b'A'..=b'Z' | b'2'..=b'7'))
            );
            assert!(seen.insert(name), "repeated temporary name");
        }
    }

    #[test]
    fn create_temp_makes_an_empty_exclusive_file() {
        let dir = TempDir::new("createtemp");
        let out = test_output(&dir.path().join("saved"));
        let (file, name) = out.create_temp(OsStr::new("saved")).unwrap();
        drop(file);
        assert_eq!(dir.entries(), [name.to_str().unwrap()]);
        assert_eq!(std::fs::metadata(dir.path().join(&name)).unwrap().len(), 0);
    }

    #[test]
    fn note_records_each_deviation_once_and_nil_is_ignored() {
        let dir = TempDir::new("note");
        let mut out = test_output(&dir.path().join("saved"));
        assert!(out.deviations.is_empty() && out.retained.is_empty());
        out.note(None);
        out.note(Some(injected("a")));
        out.note(Some(injected("a")));
        out.note(Some(injected("b")));
        assert_eq!(
            out.deviations,
            [b"injected a".to_vec(), b"injected b".to_vec()]
        );
    }

    // ---- write_opened --------------------------------------------------------------------

    #[test]
    fn write_opened_writes_the_data_to_a_private_file_and_records_its_identity() {
        let dir = TempDir::new("write");
        let mut out = test_output(&dir.path().join("saved"));
        let record = written(&mut out, &[7u8; 64]);
        let path = path_of(&out, &record);
        assert_eq!(std::fs::read(&path).unwrap(), [7u8; 64]);
        let info = record.info.unwrap();
        assert_eq!(info.kind, FileKind::Regular);
        assert_eq!(out.root.lstat(&record.name).unwrap().id, info.id);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
    }

    // Go: TestProtectionIsRecheckedBeforeSecretWrite
    #[test]
    fn a_failing_chmod_stops_the_write_before_any_byte() {
        let dir = TempDir::new("chmod");
        let (mut out, faults) = faulty(&dir.path().join("saved"));
        faults.rule(FaultRule::new("chmod", 1, injected("permission denied")));
        let (file, name) = out.create_temp(OsStr::new("saved")).unwrap();
        let (record, error) = out.write_opened(file, name, &[9u8; 64]);
        assert_eq!(text(&error.unwrap()), "injected permission denied");
        assert!(!record.complete);
        assert_eq!(faults.calls("write"), 0);
        assert_eq!(std::fs::metadata(path_of(&out, &record)).unwrap().len(), 0);
    }

    #[test]
    fn write_opened_joins_the_stat_chmod_and_close_errors() {
        let dir = TempDir::new("joinerrors");
        let (mut out, faults) = faulty(&dir.path().join("saved"));
        faults.rule(FaultRule::new("fstat", 1, injected("stat 1")));
        faults.rule(FaultRule::new("chmod", 1, injected("chmod")));
        faults.rule(FaultRule::new("close", 1, injected("close")));
        let (file, name) = out.create_temp(OsStr::new("saved")).unwrap();
        let (record, error) = out.write_opened(file, name, &[1u8; 64]);
        assert_eq!(
            text(&error.unwrap()),
            "injected stat 1\ninjected chmod\ninjected close"
        );
        assert!(record.info.is_none(), "the first stat failed");
        assert_eq!(faults.calls("write"), 0);
    }

    #[test]
    fn a_short_write_is_incomplete_and_reported() {
        let dir = TempDir::new("short");
        let (mut out, faults) = faulty(&dir.path().join("saved"));
        faults.rule(FaultRule::silent("write", 1).short(16));
        let (file, name) = out.create_temp(OsStr::new("saved")).unwrap();
        let (record, error) = out.write_opened(file, name, &[5u8; 64]);
        assert_eq!(text(&error.unwrap()), "short write");
        assert!(!record.complete);
        assert_eq!(std::fs::metadata(path_of(&out, &record)).unwrap().len(), 16);
        // A complete write that then fails is still complete: its data is on disk.
        let (mut out, faults) = faulty(&dir.path().join("saved2"));
        faults.rule(FaultRule::new("write", 1, injected("ENOSPC")).after());
        let (file, name) = out.create_temp(OsStr::new("saved2")).unwrap();
        let (record, error) = out.write_opened(file, name, &[5u8; 64]);
        assert_eq!(text(&error.unwrap()), "injected ENOSPC");
        assert!(record.complete);
        assert_eq!(faults.calls("sync"), 1);
    }

    #[test]
    fn a_sync_error_leaves_the_record_complete() {
        let dir = TempDir::new("syncerr");
        let (mut out, faults) = faulty(&dir.path().join("saved"));
        faults.rule(FaultRule::new("sync", 1, injected("EIO")));
        let (file, name) = out.create_temp(OsStr::new("saved")).unwrap();
        let (record, error) = out.write_opened(file, name, &[5u8; 64]);
        assert_eq!(text(&error.unwrap()), "injected EIO");
        assert!(record.complete, "the full write is retained for recovery");
    }

    #[test]
    fn an_expired_deadline_stops_write_opened_after_the_create() {
        let dir = TempDir::new("deadline-write");
        let (mut out, faults) = faulty(&dir.path().join("saved"));
        let (file, name) = out.create_temp(OsStr::new("saved")).unwrap();
        out.recovery_deadline = Some(Instant::now());
        let (record, error) = out.write_opened(file, name, &[5u8; 64]);
        assert_eq!(
            text(&error.unwrap()),
            "save recovery deadline reached between file operations"
        );
        assert!(!record.complete);
        assert_eq!(faults.calls("write"), 0);
        assert_eq!(faults.calls("close"), 1, "the descriptor is still closed");
    }

    // ---- verify_owned --------------------------------------------------------------------

    #[test]
    fn verify_owned_accepts_the_data_it_wrote() {
        let dir = TempDir::new("verify");
        let mut out = test_output(&dir.path().join("saved"));
        let record = written(&mut out, &[3u8; 64]);
        out.verify_owned(&record, &[3u8; 64], false).unwrap();
        out.verify_owned(&record, &[3u8; 64], true).unwrap();
    }

    #[test]
    fn verify_owned_with_sync_syncs_the_readback_descriptor() {
        let dir = TempDir::new("verify-sync");
        let (mut out, faults) = faulty(&dir.path().join("saved"));
        let record = written(&mut out, &[3u8; 64]);
        let before = faults.calls("sync");
        out.verify_owned(&record, &[3u8; 64], false).unwrap();
        assert_eq!(faults.calls("sync"), before);
        out.verify_owned(&record, &[3u8; 64], true).unwrap();
        assert_eq!(faults.calls("sync"), before + 1);
        faults.rule(FaultRule::new("sync", 0, injected("EIO")));
        let err = out.verify_owned(&record, &[3u8; 64], true).unwrap_err();
        let want = format!("sync {}: injected EIO", path_of(&out, &record).display());
        assert_eq!(text(&err), want);
    }

    #[test]
    fn verify_owned_names_a_content_mismatch_with_gos_joined_error() {
        let dir = TempDir::new("verify-differs");
        let mut out = test_output(&dir.path().join("saved"));
        let record = written(&mut out, &[3u8; 64]);
        let err = out.verify_owned(&record, &[4u8; 64], false).unwrap_err();
        assert_eq!(
            text(&err),
            format!(
                "verification: read-back differs at {}: unexpected EOF\nunexpected EOF",
                path_of(&out, &record).display()
            )
        );
    }

    #[test]
    fn verify_owned_refuses_a_wrong_size() {
        let dir = TempDir::new("verify-size");
        let mut out = test_output(&dir.path().join("saved"));
        let record = written(&mut out, &[3u8; 64]);
        let want = format!(
            "verification: unexpected file identity/type/size at {}",
            path_of(&out, &record).display()
        );
        for expected in [&[3u8; 63][..], &[3u8; 65][..], &[][..]] {
            let err = out.verify_owned(&record, expected, false).unwrap_err();
            assert_eq!(text(&err), want);
        }
    }

    #[test]
    fn verify_owned_refuses_a_replaced_entry() {
        let dir = TempDir::new("verify-replaced");
        let mut out = test_output(&dir.path().join("saved"));
        let record = written(&mut out, &[3u8; 64]);
        let path = path_of(&out, &record);
        let want = format!(
            "verification: {} was replaced or is not regular",
            path.display()
        );
        // A new file with the same bytes is not the file this process wrote.
        replace(&dir, &path, &[3u8; 64]);
        assert_eq!(
            text(&out.verify_owned(&record, &[3u8; 64], false).unwrap_err()),
            want
        );
        #[cfg(unix)]
        {
            std::fs::remove_file(&path).unwrap();
            std::os::unix::fs::symlink("elsewhere", &path).unwrap();
            assert_eq!(
                text(&out.verify_owned(&record, &[3u8; 64], false).unwrap_err()),
                want
            );
        }
        std::fs::remove_file(&path).unwrap();
        let err = out.verify_owned(&record, &[3u8; 64], false).unwrap_err();
        assert!(err.is_not_exist(), "{err}");
    }

    #[test]
    fn verify_owned_without_a_recorded_identity_refuses() {
        let dir = TempDir::new("verify-noinfo");
        let mut out = test_output(&dir.path().join("saved"));
        let mut record = written(&mut out, &[3u8; 64]);
        record.info = None;
        assert!(out.verify_owned(&record, &[3u8; 64], false).is_err());
    }

    #[test]
    fn verify_owned_reports_a_read_error_with_the_trailing_unexpected_eof() {
        let dir = TempDir::new("verify-read");
        let (mut out, faults) = faulty(&dir.path().join("saved"));
        let record = written(&mut out, &[3u8; 64]);
        faults.rule(FaultRule::new("read", 1, injected("EIO")));
        let err = out.verify_owned(&record, &[3u8; 64], false).unwrap_err();
        assert_eq!(
            text(&err),
            format!(
                "verification: read-back differs at {}: injected EIO\nunexpected EOF",
                path_of(&out, &record).display()
            )
        );
    }

    #[test]
    fn verify_owned_joins_a_close_error_into_the_result() {
        let dir = TempDir::new("verify-close");
        let (mut out, faults) = faulty(&dir.path().join("saved"));
        let record = written(&mut out, &[3u8; 64]);
        faults.rule(FaultRule::new("close", 0, injected("close")));
        let err = out.verify_owned(&record, &[3u8; 64], false).unwrap_err();
        assert_eq!(text(&err), "injected close");
    }

    #[test]
    fn verify_owned_checks_the_deadline_before_each_step() {
        let dir = TempDir::new("verify-deadline");
        let (mut out, faults) = faulty(&dir.path().join("saved"));
        let record = written(&mut out, &[3u8; 64]);
        let opens = faults.calls("open");
        out.recovery_deadline = Some(Instant::now());
        let err = out.verify_owned(&record, &[3u8; 64], false).unwrap_err();
        assert_eq!(
            text(&err),
            "save recovery deadline reached between file operations"
        );
        assert_eq!(faults.calls("open"), opens);
    }

    // ---- remove_owned --------------------------------------------------------------------

    #[test]
    fn remove_owned_removes_only_the_file_this_process_made() {
        let dir = TempDir::new("remove");
        let mut out = test_output(&dir.path().join("saved"));
        let record = written(&mut out, &[3u8; 64]);
        out.remove_owned(&record).unwrap();
        assert!(dir.entries().is_empty());
        // Already gone is fine.
        out.remove_owned(&record).unwrap();
        // A replacement is left alone and reported.
        let record = written(&mut out, &[3u8; 64]);
        let path = path_of(&out, &record);
        replace(&dir, &path, b"theirs");
        let err = out.remove_owned(&record).unwrap_err();
        assert_eq!(
            text(&err),
            format!(
                "refusing cleanup of replaced or unverified entry {}",
                path.display()
            )
        );
        assert_eq!(std::fs::read(&path).unwrap(), b"theirs");
        // So is any entry whose identity was never recorded.
        let unverified = OwnedFile {
            info: None,
            ..record
        };
        assert!(out.remove_owned(&unverified).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"theirs");
    }

    #[test]
    fn remove_owned_wraps_lstat_and_remove_errors_like_go() {
        let dir = TempDir::new("remove-errors");
        let (mut out, faults) = faulty(&dir.path().join("saved"));
        let record = written(&mut out, &[3u8; 64]);
        let path = path_of(&out, &record);
        faults.rule(FaultRule::new("remove", 1, injected("EPERM")));
        let err = out.remove_owned(&record).unwrap_err();
        assert_eq!(
            text(&err),
            format!("remove {}: injected EPERM", path.display())
        );
        assert_eq!(dir.entries().len(), 1, "a failed remove leaves the file");
        faults.rule(FaultRule::new("lstat", 0, injected("EIO")));
        let err = out.remove_owned(&record).unwrap_err();
        assert_eq!(
            text(&err),
            format!("check cleanup {}: injected EIO", path.display())
        );
    }

    // ---- seams ---------------------------------------------------------------------------

    #[test]
    fn directory_sync_is_available_through_the_seam_or_unsupported() {
        let dir = TempDir::new("syncdir");
        let (out, faults) = faulty(&dir.path().join("saved"));
        match out.root.sync_dir() {
            Ok(()) => {}
            Err(DirSyncFailure::Sync(error)) => assert!(error.link_unsupported(), "{error}"),
            Err(DirSyncFailure::Open(error)) => panic!("{error}"),
        }
        faults.rule(FaultRule::new("sync", 2, injected("EIO")));
        match out.root.sync_dir() {
            Err(DirSyncFailure::Sync(error)) => assert_eq!(text(&error), "injected EIO"),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn fault_rules_match_the_nth_call_only() {
        let dir = TempDir::new("nth");
        let (out, faults) = faulty(&dir.path().join("saved"));
        faults.rule(FaultRule::new("lstat", 2, injected("second")));
        assert!(out.root.lstat(OsStr::new("x")).unwrap_err().is_not_exist());
        assert_eq!(
            text(&out.root.lstat(OsStr::new("x")).unwrap_err()),
            "injected second"
        );
        assert!(out.root.lstat(OsStr::new("x")).unwrap_err().is_not_exist());
        assert_eq!(faults.calls("lstat"), 3);
    }

    #[test]
    fn the_target_does_not_open_anything_until_asked() {
        // `open_output_target` opens the directory only; the file system is not changed.
        let dir = TempDir::new("noop");
        let _out = open_output_target(dir.path().join("saved").as_os_str()).unwrap();
        assert!(dir.entries().is_empty());
        assert!(
            open_output_target(dir.path().join("missing").join("saved").as_os_str())
                .err()
                .unwrap()
                .to_string()
                .starts_with("open output directory: open ")
        );
        assert!(Path::new(&dir.path().join("saved")).parent().is_some());
    }
}
