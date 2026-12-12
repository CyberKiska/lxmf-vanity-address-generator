//! What happens to the output location before the search starts. Port of `preflight` from
//! `output.go`, and `targetsOverlap` from `config.go`.
//!
//! The preflight proves, with 64 zero bytes in a probe file, that the same steps a winner will
//! take work here: exclusive create, private mode, write, sync, hard-link publication (or the
//! exclusive-create fallback where links are unsupported) and read-back. It never touches the
//! requested names and removes the probes it made.

use std::ffi::{OsStr, OsString};

use super::{IDENTITY_PRIVATE_KEY_SIZE, OutputError, OutputTarget, OwnedFile, append_unique};

/// Names are compared without regard to case where the file system usually is insensitive.
const CASE_INSENSITIVE_NAMES: bool = cfg!(any(windows, target_os = "macos"));

/// Port of `targetsOverlap`: whether the two targets could name the same files. Anything that
/// cannot be inspected counts as overlapping.
pub(crate) fn targets_overlap(a: &OutputTarget, b: &OutputTarget) -> bool {
    targets_overlap_with(a, b, CASE_INSENSITIVE_NAMES)
}

fn targets_overlap_with(a: &OutputTarget, b: &OutputTarget, fold: bool) -> bool {
    let (Ok(a_dir), Ok(b_dir)) = (a.root.stat_dir(), b.root.stat_dir()) else {
        return true;
    };
    if a_dir.id != b_dir.id {
        return false;
    }
    let with_txt = |name: &OsStr| {
        let mut txt = name.to_os_string();
        txt.push(".txt");
        txt
    };
    for left in [a.name.clone(), with_txt(&a.name)] {
        for right in [b.name.clone(), with_txt(&b.name)] {
            if left == right || (fold && equal_fold(&bytes(&left), &bytes(&right))) {
                return true;
            }
        }
    }
    false
}

fn bytes(name: &OsString) -> Vec<u8> {
    crate::target_path::path_bytes(name).into_owned()
}

/// Port of `strings.EqualFold`: equal under simple Unicode case folding, rune by rune. Invalid
/// UTF-8 decodes to U+FFFD one byte at a time, as in Go, so any two invalid bytes are equal.
pub(crate) fn equal_fold(mut s: &[u8], mut t: &[u8]) -> bool {
    while !s.is_empty() && !t.is_empty() {
        let ((a, a_len), (b, b_len)) = (decode_rune(s), decode_rune(t));
        if a != b && fold_key(a) != fold_key(b) {
            return false;
        }
        s = &s[a_len..];
        t = &t[b_len..];
    }
    s.is_empty() && t.is_empty()
}

/// Go's `utf8.DecodeRune`: an invalid sequence is U+FFFD with width 1.
fn decode_rune(bytes: &[u8]) -> (char, usize) {
    let head = &bytes[..bytes.len().min(4)];
    let valid = match std::str::from_utf8(head) {
        Ok(text) => text,
        Err(e) => std::str::from_utf8(&head[..e.valid_up_to()]).unwrap_or(""),
    };
    valid
        .chars()
        .next()
        .map_or(('\u{FFFD}', 1), |c| (c, c.len_utf8()))
}

/// Letters and their partners whose case pairing Rust's tables know and Go 1.27.4's do not (the
/// reference toolchain has Unicode 17.0.0). Go folds none of them.
const UNPAIRED_IN_GO: [u32; 40] = [
    0x277, 0x27C, 0xA7DD, 0xA7E2, 0xAB4B, 0xAB4C, 0xAB6C, 0xAB6D, 0x1DF40, 0x1DF41, 0x1DF48,
    0x1DF49, 0x1DF4A, 0x1DF4B, 0x1DF4D, 0x1DF4E, 0x1DF51, 0x1DF52, 0x1DF68, 0x1DF69, 0x1DF6A,
    0x1DF6B, 0x1DF6C, 0x1DF6D, 0x1DF6E, 0x1DF6F, 0x1DF72, 0x1DF73, 0x1DF74, 0x1DF75, 0x1DF76,
    0x1DF77, 0x1DF78, 0x1DF79, 0x1DF7A, 0x1DF7B, 0x1DF7C, 0x1DF7D, 0x1DF7E, 0x1DF7F,
];

/// A representative of the character's simple-fold orbit (Go's `unicode.SimpleFold`): upper
/// case, then lower case, each only where it maps to a single character (full mappings such as
/// U+00DF to "SS" are not simple). Checked against `unicode.SimpleFold` of Go 1.27.4 for every
/// Unicode scalar value; the exceptions below are the differences that check found.
fn fold_key(c: char) -> char {
    fn single(mut mapped: impl Iterator<Item = char>) -> Option<char> {
        match (mapped.next(), mapped.next()) {
            (Some(only), None) => Some(only),
            _ => None,
        }
    }
    match u32::from(c) {
        // Dotless i has the upper case I, but I folds to i, not to dotless i.
        0x131 => return c,
        // Pairs that Go folds although neither has a simple case mapping.
        0xFB06 => return '\u{FB05}',
        0x1FD3 => return '\u{390}',
        0x1FE3 => return '\u{3B0}',
        n if UNPAIRED_IN_GO.contains(&n) => return c,
        _ => {}
    }
    let upper = single(c.to_uppercase()).unwrap_or(c);
    single(upper.to_lowercase()).unwrap_or(upper)
}

impl OutputTarget {
    /// Port of `preflight`. Cleanup errors are joined into the result even when the checks
    /// passed, like Go's deferred cleanup.
    pub(crate) fn preflight(&mut self) -> Result<(), OutputError> {
        self.check_directory_protection()?;
        // Advisory Git notice uses only directory entries, never Git commands or hooks.
        if self.root.lstat(OsStr::new(".git")).is_ok() {
            append_unique(
                &mut self.notices,
                b"Output directory is a Git checkout; prefer a private directory outside source control."
                    .to_vec(),
            );
        }
        let mut txt = self.name.clone();
        txt.push(".txt");
        for name in [self.name.clone(), txt] {
            self.ensure_does_not_exist(&name)?;
        }
        let mut probes = Vec::new();
        let mut result = self.probe(&mut probes).err();
        for probe in &probes {
            OutputError::add(&mut result, self.remove_owned(probe).err());
        }
        result.map_or(Ok(()), Err)
    }

    /// The part of `preflight` after the existence checks. Every probe it creates, or may have
    /// created, is recorded in `probes` before the call that could fail.
    fn probe(&mut self, probes: &mut Vec<OwnedFile>) -> Result<(), OutputError> {
        let mut base = self.name.clone();
        base.push(".txt");
        let (file, name) = self
            .create_temp(&base)
            .map_err(|e| e.wrap("preflight create probe"))?;
        let zeros = [0u8; IDENTITY_PRIVATE_KEY_SIZE];
        let (first, written) = self.write_opened(file, name, &zeros);
        probes.push(first.clone());
        if let Some(error) = written {
            return Err(error.wrap("preflight write/sync/close"));
        }
        let mut second: Option<OwnedFile> = None;
        for _ in 0..10 {
            let probe_name = self.temp_name(&base)?;
            match self.root.link(&first.name, &probe_name) {
                Err(e) if e.is_exist() => continue,
                Ok(()) => {
                    let linked = OwnedFile {
                        name: probe_name,
                        info: first.info,
                        complete: true,
                    };
                    probes.push(linked.clone());
                    second = Some(linked);
                    break;
                }
                Err(e) if !e.link_unsupported() => {
                    // A filesystem can report failure after creating the link: clean up our own
                    // inode if it is there.
                    if let (Ok(entry), Some(info)) = (self.root.lstat(&probe_name), first.info)
                        && entry.id == info.id
                    {
                        probes.push(OwnedFile {
                            name: probe_name.clone(),
                            info: first.info,
                            complete: true,
                        });
                    }
                    let mut context = b"preflight link ".to_vec();
                    context.extend_from_slice(&self.full_path(&probe_name));
                    return Err(e.wrap(context));
                }
                Err(_) => {}
            }
            // No hard links here: publication writes the final name directly.
            self.exclusive = true;
            let file = match self.root.create_exclusive(&probe_name) {
                Err(e) if e.is_exist() => continue,
                Err(e) => return Err(e.wrap("preflight fallback create")),
                Ok(file) => file,
            };
            let (record, written) = self.write_opened(file, probe_name, &zeros);
            probes.push(record.clone());
            second = Some(record);
            if let Some(error) = written {
                return Err(error.wrap("preflight fallback write/sync/close"));
            }
            break;
        }
        let Some(second) = second else {
            return Err(OutputError::msg("preflight probe publication exhausted"));
        };
        self.verify_owned(&second, &zeros, false)
            .map_err(|e| e.wrap("preflight read-back"))?;
        self.check_location()
    }
}

#[cfg(test)]
mod tests {
    use super::super::fault::{
        BrokenEntropy, ConstantEntropy, FaultRule, TempDir, faulty, test_output,
    };
    #[cfg(windows)]
    use super::super::fault::{make_junction, remove_junction};
    use super::super::{OutputError, open_output_target};
    use super::*;
    use std::cell::RefCell;
    use std::io;
    #[cfg(windows)]
    use std::path::PathBuf;
    use std::rc::Rc;
    use std::time::{Duration, Instant};

    fn injected(what: &str) -> OutputError {
        OutputError::msg(format!("injected {what}"))
    }

    fn text(error: &OutputError) -> String {
        error.to_string()
    }

    // Go: TestPreflightExercisesPublicationOperations (the injected-operation half)
    #[test]
    fn preflight_fails_cleanly_when_any_publication_operation_fails() {
        for op in ["open", "chmod", "write", "sync", "close", "read", "remove"] {
            let dir = TempDir::new("ops");
            let (mut out, faults) = faulty(&dir.path().join("saved"));
            faults.rule(FaultRule::new(op, 1, injected(op)));
            let err = out.preflight().expect_err(op);
            let entries = dir.entries();
            if op == "remove" {
                // The probe that could not be removed is reported by name.
                assert_eq!(entries.len(), 1, "{op}: {entries:?}");
                assert!(text(&err).contains(&entries[0]), "{op}: {err}");
            } else {
                assert!(entries.is_empty(), "probes left after {op}: {entries:?}");
            }
        }
    }

    // Go: TestPreflightExercisesPublicationOperations (the fallback half)
    #[test]
    fn an_unsupported_link_selects_the_exclusive_fallback() {
        for fail_fallback in [false, true] {
            let dir = TempDir::new("fallback");
            let (mut out, faults) = faulty(&dir.path().join("saved"));
            faults.link_with(|_, _| Err(OutputError::from_io(&io::ErrorKind::Unsupported.into())));
            if fail_fallback {
                faults.rule(FaultRule::new("write", 2, injected("ENOSPC")));
            }
            let result = out.preflight();
            assert_eq!(result.is_err(), fail_fallback, "{result:?}");
            assert!(out.exclusive);
            assert!(dir.entries().is_empty(), "{:?}", dir.entries());
        }
    }

    // Go: TestUnsupportedLinkFallsBackToExclusiveCreate (the classification half)
    #[test]
    fn only_unsupported_link_errors_select_the_fallback() {
        let kind = |k: io::ErrorKind| OutputError::from_io(&k.into());
        assert!(kind(io::ErrorKind::Unsupported).link_unsupported());
        assert!(kind(io::ErrorKind::CrossesDevices).link_unsupported());
        for no in [
            io::ErrorKind::PermissionDenied,
            io::ErrorKind::AlreadyExists,
            io::ErrorKind::StorageFull,
            io::ErrorKind::NotFound,
        ] {
            assert!(!kind(no).link_unsupported(), "{no:?}");
        }
        // Wrapping keeps the classification, like `%w`.
        assert!(
            kind(io::ErrorKind::Unsupported)
                .wrap("link")
                .link_unsupported()
        );
    }

    // Go: TestPreflightCleansLinkThatReportedErrorAfterPublication
    #[test]
    fn a_link_that_reported_an_error_after_taking_effect_is_cleaned_up() {
        let dir = TempDir::new("after");
        let (mut out, faults) = faulty(&dir.path().join("saved"));
        faults.rule(FaultRule::new("link", 1, injected("EIO")).after());
        let err = out.preflight().unwrap_err();
        assert!(text(&err).starts_with("preflight link "), "{err}");
        assert!(text(&err).ends_with(": injected EIO"), "{err}");
        assert!(dir.entries().is_empty(), "{:?}", dir.entries());
    }

    #[test]
    fn a_failing_link_without_effect_leaves_only_the_first_probe_to_clean() {
        let dir = TempDir::new("noeffect");
        let (mut out, faults) = faulty(&dir.path().join("saved"));
        faults.rule(FaultRule::new("link", 1, injected("EIO")));
        assert!(out.preflight().is_err());
        assert!(dir.entries().is_empty());
    }

    #[test]
    fn a_successful_preflight_leaves_the_directory_empty() {
        let dir = TempDir::new("clean");
        let mut out = test_output(&dir.path().join("saved"));
        out.preflight().unwrap();
        assert!(dir.entries().is_empty(), "{:?}", dir.entries());
        assert!(!out.exclusive);
    }

    #[test]
    fn probes_are_named_after_the_sidecar_with_26_base32_characters() {
        let dir = TempDir::new("names");
        let (mut out, faults) = faulty(&dir.path().join("saved"));
        let seen = Rc::new(RefCell::new(Vec::new()));
        let log = Rc::clone(&seen);
        faults.link_with(move |from, to| {
            log.borrow_mut().push((from.to_owned(), to.to_owned()));
            Ok(())
        });
        // The recording link does nothing, so the read-back of the second probe fails; the
        // names are what is checked.
        let _ = out.preflight();
        let seen = seen.borrow();
        assert_eq!(seen.len(), 1);
        for name in [&seen[0].0, &seen[0].1] {
            let name = name.to_str().unwrap();
            let suffix = name.strip_prefix("saved.txt.tmp-").unwrap();
            assert_eq!(suffix.len(), 26, "{name}");
            assert!(
                suffix
                    .bytes()
                    .all(|c| matches!(c, b'A'..=b'Z' | b'2'..=b'7')),
                "{name}"
            );
        }
        assert_ne!(seen[0].0, seen[0].1);
    }

    #[test]
    fn existing_target_or_sidecar_is_refused_before_any_probe_is_created() {
        for existing in ["saved", "saved.txt"] {
            let dir = TempDir::new("exists");
            std::fs::write(dir.path().join(existing), b"mine").unwrap();
            let mut out = test_output(&dir.path().join("saved"));
            let err = out.preflight().unwrap_err();
            let want = format!(
                "{} already exists; refusing to overwrite",
                dir.path().join(existing).display()
            );
            assert_eq!(text(&err), want);
            assert_eq!(dir.entries(), [existing]);
            assert_eq!(std::fs::read(dir.path().join(existing)).unwrap(), b"mine");
        }
    }

    // Go: TestValidateOutputTargetRejectsExistingOutputBeforeSearch
    #[test]
    fn an_existing_output_file_fails_the_preflight() {
        let dir = TempDir::new("existing-file");
        std::fs::write(dir.path().join("identity"), b"existing").unwrap();
        assert!(
            test_output(&dir.path().join("identity"))
                .preflight()
                .is_err()
        );
    }

    // Go: TestEnsureDoesNotExistRejectsDanglingSymlink
    #[cfg(unix)]
    #[test]
    fn a_dangling_symlink_counts_as_existing() {
        let dir = TempDir::new("dangling");
        std::os::unix::fs::symlink(dir.path().join("missing"), dir.path().join("identity"))
            .unwrap();
        let out = test_output(&dir.path().join("identity"));
        let err = out
            .ensure_does_not_exist(OsStr::new("identity"))
            .unwrap_err();
        assert!(text(&err).ends_with("identity already exists; refusing to overwrite"));
        assert!(out.ensure_does_not_exist(OsStr::new("other")).is_ok());
        // The sidecar name too.
        std::os::unix::fs::symlink("missing", dir.path().join("identity.txt")).unwrap();
        std::fs::remove_file(dir.path().join("identity")).unwrap();
        let mut out = test_output(&dir.path().join("identity"));
        assert!(out.preflight().is_err());
    }

    #[test]
    fn an_unexpected_lstat_error_is_returned_as_it_is() {
        let dir = TempDir::new("lstat");
        let (out, faults) = faulty(&dir.path().join("saved"));
        faults.rule(FaultRule::new("lstat", 1, injected("EIO")));
        let err = out.ensure_does_not_exist(OsStr::new("saved")).unwrap_err();
        assert_eq!(text(&err), "injected EIO");
    }

    #[test]
    fn a_git_checkout_gets_the_advisory_notice_once() {
        let dir = TempDir::new("git");
        std::fs::create_dir(dir.path().join(".git")).unwrap();
        let mut out = test_output(&dir.path().join("saved"));
        out.preflight().unwrap();
        out.preflight().unwrap();
        let notices: Vec<_> = out
            .notices
            .iter()
            .map(|n| String::from_utf8_lossy(n))
            .collect();
        assert!(
            notices.iter().any(|n| n == "Output directory is a Git checkout; prefer a private directory outside source control."),
            "{notices:?}"
        );
        assert_eq!(
            notices
                .iter()
                .filter(|n| n.contains("Git checkout"))
                .count(),
            1
        );
    }

    // Go: TestOutputPathSeparators
    #[test]
    fn directory_syntax_and_empty_paths_are_not_output_files() {
        let dir = TempDir::new("separators");
        let base = dir.path().join("missing");
        for suffix in ["/", "/.", "/child/.."] {
            let mut path = base.clone().into_os_string();
            path.push(suffix);
            assert!(open_output_target(&path).is_err(), "{path:?}");
        }
        assert!(open_output_target(OsStr::new("")).is_err());
        #[cfg(unix)]
        {
            // A backslash is an ordinary character in a Unix file name.
            let mut path = dir.path().join("file").into_os_string();
            path.push("\\");
            assert!(open_output_target(&path).is_ok());
        }
    }

    #[test]
    fn a_relative_path_is_anchored_at_the_current_directory_lexically() {
        let target = open_output_target(OsStr::new("./some/../relative-name")).unwrap();
        assert_eq!(target.name, "relative-name");
        assert!(target.path.is_absolute());
        assert!(target.path.ends_with("relative-name"));
        assert!(!target.path.to_string_lossy().contains(".."));
        assert_eq!(target.root.name().join("relative-name"), target.path);
    }

    #[test]
    fn temporary_name_collisions_are_bounded() {
        let dir = TempDir::new("collide");
        // The constant source makes every name "…tmp-AAAAAAAAAAAAAAAAAAAAAAAAAA".
        let taken = format!("saved.txt.tmp-{}", "A".repeat(26));
        std::fs::write(dir.path().join(&taken), b"theirs").unwrap();
        let mut out = test_output(&dir.path().join("saved"));
        out.entropy = Box::new(ConstantEntropy(0));
        let err = out.preflight().unwrap_err();
        assert_eq!(
            text(&err),
            "preflight create probe: could not allocate an exclusive temporary file"
        );
        // Their file is untouched.
        assert_eq!(dir.entries(), [taken.as_str()]);
    }

    #[test]
    fn publication_gives_up_after_ten_name_collisions_and_cleans_up() {
        let dir = TempDir::new("exhausted");
        let mut out = test_output(&dir.path().join("saved"));
        // The first probe takes the only name the source can make, so every link name exists.
        out.entropy = Box::new(ConstantEntropy(7));
        let err = out.preflight().unwrap_err();
        assert_eq!(text(&err), "preflight probe publication exhausted");
        assert!(dir.entries().is_empty(), "{:?}", dir.entries());
    }

    #[test]
    fn a_failing_entropy_source_is_an_error_and_creates_nothing() {
        let dir = TempDir::new("entropy");
        let mut out = test_output(&dir.path().join("saved"));
        out.entropy = Box::new(BrokenEntropy);
        let err = out.preflight().unwrap_err();
        assert_eq!(
            text(&err),
            "preflight create probe: secure random source failed: no randomness here"
        );
        assert!(dir.entries().is_empty());
    }

    // Go: TestRecoveryDeadlinePreventsFurtherFileOperations (the part that precedes a save)
    #[test]
    fn an_expired_recovery_deadline_stops_the_preflight_before_any_open() {
        let dir = TempDir::new("deadline");
        let (mut out, faults) = faulty(&dir.path().join("saved"));
        out.recovery_deadline = Some(Instant::now());
        let err = out.preflight().unwrap_err();
        assert_eq!(
            text(&err),
            "preflight create probe: save recovery deadline reached between file operations"
        );
        assert_eq!(faults.calls("open"), 0);
        assert!(dir.entries().is_empty());
    }

    #[test]
    fn an_unexpired_deadline_allows_operations() {
        let dir = TempDir::new("deadline-ok");
        let mut out = test_output(&dir.path().join("saved"));
        out.recovery_deadline = Some(Instant::now() + Duration::from_secs(3600));
        out.preflight().unwrap();
    }

    // Windows refuses to rename a directory that is open (no FILE_SHARE_DELETE, as in Go), so
    // there the requested path changes through a junction instead (below).
    #[cfg(unix)]
    #[test]
    fn the_location_check_names_a_moved_directory() {
        let dir = TempDir::new("moved");
        let inner = dir.path().join("out");
        std::fs::create_dir(&inner).unwrap();
        let out = test_output(&inner.join("saved"));
        out.check_location().unwrap();
        std::fs::rename(&inner, dir.path().join("elsewhere")).unwrap();
        std::fs::create_dir(&inner).unwrap();
        let err = out.check_location().unwrap_err();
        assert_eq!(
            text(&err),
            format!(
                "output directory {:?} moved or was replaced; files are inside the originally opened directory, which is no longer at the requested path",
                inner.to_string_lossy()
            )
        );
        // A path that is gone altogether is the reopen error.
        std::fs::remove_dir(&inner).unwrap();
        let err = out.check_location().unwrap_err();
        assert!(
            text(&err).starts_with("reopen output directory to verify its location: open "),
            "{err}"
        );
        assert!(
            text(&err).ends_with("/.: no such file or directory"),
            "{err}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn the_preflight_reports_a_directory_replaced_during_it() {
        let dir = TempDir::new("replaced");
        let inner = dir.path().join("out");
        std::fs::create_dir(&inner).unwrap();
        let (mut out, faults) = faulty(&inner.join("saved"));
        // Swap the directory when the second probe is linked.
        let (moved, path) = (dir.path().join("moved"), inner.clone());
        faults.link_with(move |_, _| {
            std::fs::rename(&path, &moved).unwrap();
            std::fs::create_dir(&path).unwrap();
            Err(OutputError::from_io(&io::ErrorKind::Unsupported.into()))
        });
        let err = out.preflight().unwrap_err();
        assert!(text(&err).contains("moved or was replaced"), "{err}");
        // The probes were in the original directory and were removed from it.
        assert!(
            std::fs::read_dir(dir.path().join("moved"))
                .unwrap()
                .next()
                .is_none(),
            "probes left in the original directory"
        );
    }

    /// Two directories and a junction to the first one.
    #[cfg(windows)]
    fn junction_to_a(tag: &str) -> (TempDir, PathBuf, PathBuf, PathBuf) {
        let dir = TempDir::new(tag);
        let (a, b, link) = (
            dir.path().join("a"),
            dir.path().join("b"),
            dir.path().join("link"),
        );
        std::fs::create_dir(&a).unwrap();
        std::fs::create_dir(&b).unwrap();
        make_junction(&link, &a);
        (dir, a, b, link)
    }

    #[cfg(windows)]
    #[test]
    fn the_location_check_names_a_retargeted_junction() {
        let (_dir, _a, b, link) = junction_to_a("junction");
        let out = test_output(&link.join("saved"));
        out.check_location().unwrap();
        remove_junction(&link);
        make_junction(&link, &b);
        let err = out.check_location().unwrap_err();
        assert_eq!(
            text(&err),
            format!(
                "output directory {:?} moved or was replaced; files are inside the originally opened directory, which is no longer at the requested path",
                link.to_string_lossy()
            )
        );
        // A path that is gone altogether is the reopen error.
        remove_junction(&link);
        let err = out.check_location().unwrap_err();
        let prefix = format!(
            r"reopen output directory to verify its location: open {}\.: ",
            link.display()
        );
        assert!(text(&err).starts_with(&prefix), "{err}");
    }

    #[cfg(windows)]
    #[test]
    fn the_preflight_reports_a_junction_retargeted_during_it() {
        let (_dir, a, b, link) = junction_to_a("junction-preflight");
        let (mut out, faults) = faulty(&link.join("saved"));
        let (path, other) = (link.clone(), b.clone());
        faults.link_with(move |_, _| {
            remove_junction(&path);
            make_junction(&path, &other);
            Err(OutputError::from_io(&io::ErrorKind::Unsupported.into()))
        });
        let err = out.preflight().unwrap_err();
        assert!(text(&err).contains("moved or was replaced"), "{err}");
        // The probes were made and removed in the originally opened directory only.
        for directory in [a, b] {
            assert!(
                std::fs::read_dir(&directory).unwrap().next().is_none(),
                "probes left in {}",
                directory.display()
            );
        }
    }

    // ---- overlap -------------------------------------------------------------------------

    fn overlap(dir_a: &TempDir, a: &str, dir_b: &TempDir, b: &str, fold: bool) -> bool {
        let a = test_output(&dir_a.path().join(a));
        let b = test_output(&dir_b.path().join(b));
        targets_overlap_with(&a, &b, fold)
    }

    #[test]
    fn targets_overlap_when_they_share_a_directory_and_a_name_or_sidecar() {
        let d = TempDir::new("overlap");
        assert!(overlap(&d, "a", &d, "a", false));
        assert!(overlap(&d, "a", &d, "a.txt", false), "a's sidecar is a.txt");
        assert!(overlap(&d, "a.txt", &d, "a", false));
        assert!(overlap(&d, "a.txt", &d, "a.txt", false));
        assert!(!overlap(&d, "a", &d, "b", false));
        assert!(!overlap(&d, "a", &d, "b.txt", false));
        assert!(!overlap(&d, "a.txt", &d, "a.txt.txt.txt", false));
    }

    #[test]
    fn targets_in_different_directories_never_overlap() {
        let (d1, d2) = (TempDir::new("overlap1"), TempDir::new("overlap2"));
        assert!(!overlap(&d1, "a", &d2, "a", false));
        assert!(!overlap(&d1, "a", &d2, "a", true));
    }

    #[test]
    fn the_same_directory_by_a_different_path_still_overlaps() {
        let d = TempDir::new("overlap-alias");
        let sub = d.path().join("sub");
        std::fs::create_dir(&sub).unwrap();
        let a = test_output(&sub.join("x"));
        let b = test_output(&sub.join("..").join("sub").join("x"));
        assert!(targets_overlap_with(&a, &b, false));
        #[cfg(unix)]
        {
            let link = d.path().join("link");
            std::os::unix::fs::symlink(&sub, &link).unwrap();
            assert!(targets_overlap_with(
                &a,
                &test_output(&link.join("x")),
                false
            ));
        }
    }

    #[test]
    fn names_differing_only_in_case_overlap_only_where_names_are_folded() {
        let d = TempDir::new("overlap-case");
        assert!(!overlap(&d, "Identity", &d, "identity", false));
        assert!(overlap(&d, "Identity", &d, "identity", true));
        assert!(overlap(&d, "Identity", &d, "IDENTITY.TXT", true));
        assert!(!overlap(&d, "Identity", &d, "other", true));
    }

    #[test]
    fn a_target_that_cannot_be_inspected_counts_as_overlapping() {
        let d = TempDir::new("overlap-error");
        let (a, faults) = faulty(&d.path().join("a"));
        let b = test_output(&d.path().join("b"));
        faults.rule(FaultRule::new("stat", 1, injected("EIO")));
        assert!(targets_overlap_with(&a, &b, false));
        // Either side failing is enough, and the rule has been spent only once.
        faults.rule(FaultRule::new("stat", 0, injected("EIO")));
        assert!(targets_overlap_with(&b, &a, false));
    }

    #[test]
    fn the_platform_default_folds_names_on_macos_and_windows_only() {
        let d = TempDir::new("overlap-platform");
        let folded = cfg!(any(windows, target_os = "macos"));
        let a = test_output(&d.path().join("Name"));
        let b = test_output(&d.path().join("name"));
        assert_eq!(targets_overlap(&a, &b), folded);
    }

    // Go: strings.EqualFold
    #[test]
    fn equal_fold_follows_simple_unicode_folding() {
        let same = [
            ("", ""),
            ("abc", "ABC"),
            ("Identity.TXT", "identity.txt"),
            ("k", "\u{212A}"), // Kelvin sign
            ("K", "\u{212A}"),
            ("s", "\u{17F}"),       // long s
            ("\u{3C3}", "\u{3C2}"), // sigma, final sigma
            ("\u{3A3}", "\u{3C2}"),
            ("\u{1C5}", "\u{1C6}"), // titlecase dz with caron
            ("\u{1C4}", "\u{1C5}"),
            ("\u{DF}", "\u{1E9E}"),   // sharp s, capital sharp s
            ("\u{3B2}", "\u{3D0}"),   // beta, beta symbol
            ("\u{13A0}", "\u{AB70}"), // Cherokee
            ("\u{E9}", "\u{C9}"),
            ("\u{FB05}", "\u{FB06}"), // pairs Go folds without a simple case mapping
            ("\u{390}", "\u{1FD3}"),
            ("\u{3B0}", "\u{1FE3}"),
        ];
        for (a, b) in same {
            assert!(equal_fold(a.as_bytes(), b.as_bytes()), "{a:?} {b:?}");
            assert!(equal_fold(b.as_bytes(), a.as_bytes()), "{b:?} {a:?}");
        }
        let different = [
            ("a", "b"),
            ("a", "aa"),
            ("aa", "a"),
            ("\u{DF}", "SS"), // a full mapping, not a simple one
            ("\u{130}", "i"), // dotted capital I has no simple lower case
            ("\u{131}", "I"), // dotless i
            ("a", "\u{FF41}x"),
        ];
        for (a, b) in different {
            assert!(!equal_fold(a.as_bytes(), b.as_bytes()), "{a:?} {b:?}");
        }
    }

    #[test]
    fn equal_fold_decodes_invalid_utf8_like_go() {
        // Every invalid byte is U+FFFD, and so is a real U+FFFD.
        assert!(equal_fold(b"a\xFFb", b"A\xFEB"));
        assert!(equal_fold(b"\xFF", "\u{FFFD}".as_bytes()));
        assert!(!equal_fold(b"\xFF", b"\xFF\xFF"));
        assert!(
            !equal_fold(b"\xE2\x82", b"\xE2"),
            "two invalid bytes are not one"
        );
    }
}
