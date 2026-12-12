//! Saving a winner: the save gate, the identity file, the directory flushes, the sidecar and the
//! report. Port of `saveIdentity`, `syncDirectory`, `recordDirectorySync` and `saveResult` from
//! `output.go`, and of `writeIdentityInfo` from `sidecar.go`.
//!
//! Nothing here holds a secret beyond the call that needs it: the 64-byte file content and the
//! sidecar buffer are wiped on every path, and no error or deviation text names key material.

use std::ffi::OsString;
use std::io;
use std::path::PathBuf;

use lxmf_vanity_core::identity::{ConsistencyError, Identity};
use lxmf_vanity_core::matcher::Matcher;
use zeroize::Zeroizing;

use super::persist::{WriteFileError, cat};
use super::{DirSyncFailure, IDENTITY_PRIVATE_KEY_SIZE, OutputError, OutputTarget, append_unique};
use crate::sidecar::{SidecarBuf, sidecar_bytes};
use crate::target_path::path_bytes;

/// Go's `errDirSyncUnsupported`: a known platform or filesystem limit, reported as a notice
/// rather than a per-save deviation.
pub(crate) const DIR_SYNC_UNSUPPORTED: &str =
    "directory sync unsupported on this filesystem; power-loss durability is not verified";

/// Port of `saveResult`. Paths and texts only: no secret bytes. Texts are bytes because they may
/// carry a path that is not UTF-8. A file is not called saved until a protected read-back and a
/// file sync have succeeded.
#[derive(Debug, Default)]
pub(crate) struct SaveResult {
    pub verified: Vec<PathBuf>,
    pub unverified: Vec<PathBuf>,
    pub deviations: Vec<Vec<u8>>,
    /// Known platform limits; not deviations.
    pub notices: Vec<Vec<u8>>,
    pub location_changed: bool,
    pub internal: bool,
    /// Go's `cause`; `None` is a nil error.
    pub cause: Option<Vec<u8>>,
}

impl SaveResult {
    /// Port of `saved`.
    pub(crate) fn saved(&self) -> bool {
        !self.verified.is_empty()
    }
}

/// How a directory flush ended (Go: `syncDirectory`'s error, with `errDirSyncUnsupported` as a
/// sentinel).
enum DirSync {
    Done,
    Unsupported,
    Failed(OutputError),
}

impl OutputTarget {
    /// Port of `syncDirectory`. A failing open of `.` is "directory durability unavailable"; a
    /// failing sync is "directory sync/close", or the notice for `EINVAL` and `ENOTSUP`. A
    /// failing close of the directory handle is not observable, as for files, so Go's
    /// `TestUnsupportedDirectorySyncRetainsCloseFailure` has no counterpart here.
    fn sync_directory(&self) -> DirSync {
        if cfg!(windows) {
            // Go opens directories for reading only; FlushFileBuffers requires a writable handle.
            return DirSync::Unsupported;
        }
        match self.root.sync_dir() {
            Ok(()) => DirSync::Done,
            Err(DirSyncFailure::Open(e)) => {
                DirSync::Failed(e.wrap("directory durability unavailable"))
            }
            // Only EINVAL and ENOTSUP: the platform layer maps exactly those to `Unsupported`.
            Err(DirSyncFailure::Sync(e)) if e.kinds.contains(&io::ErrorKind::Unsupported) => {
                DirSync::Unsupported
            }
            Err(DirSyncFailure::Sync(e)) => DirSync::Failed(e.wrap("directory sync/close")),
        }
    }

    /// Port of `recordDirectorySync`.
    fn record_directory_sync(&mut self, result: &mut SaveResult) {
        match self.sync_directory() {
            DirSync::Done => {}
            DirSync::Unsupported => {
                append_unique(
                    &mut result.notices,
                    DIR_SYNC_UNSUPPORTED.as_bytes().to_vec(),
                );
            }
            DirSync::Failed(error) => self.note(Some(error)),
        }
    }

    /// Port of `writeIdentityInfo`: the sidecar is `<name>.txt`, written after the identity.
    fn write_identity_info(
        &mut self,
        identity: &Identity,
        private_exports: bool,
    ) -> Result<(), WriteFileError> {
        // The buffer wipes itself, including its unused capacity, when it is dropped.
        let mut info = SidecarBuf::new();
        sidecar_bytes(
            &mut info,
            &identity.public(),
            &path_bytes(&self.name),
            private_exports.then_some(identity),
        );
        let mut sidecar = self.name.clone();
        sidecar.push(".txt");
        self.write_file(&sidecar, info.as_bytes(), false)
    }

    /// Port of `saveIdentity`. The gate comes first: the fields must be consistent with the
    /// private halves, and the address must match the pattern. Either failure is `internal` and
    /// writes nothing.
    pub(crate) fn save_identity(
        &mut self,
        identity: &Identity,
        matcher: &Matcher,
        private_exports: bool,
    ) -> SaveResult {
        self.save_checked(
            identity,
            matcher,
            private_exports,
            &Identity::verify_consistency,
        )
    }

    /// `save_identity` with the consistency check passed in: the core crate offers no way to
    /// build an inconsistent identity, so a test substitutes a failing check.
    fn save_checked(
        &mut self,
        identity: &Identity,
        matcher: &Matcher,
        private_exports: bool,
        consistency: &dyn Fn(&Identity) -> Result<(), ConsistencyError>,
    ) -> SaveResult {
        let mut result = SaveResult::default();
        if let Err(error) = consistency(identity) {
            result.internal = true;
            result.cause = Some(error.to_string().into_bytes());
            return result;
        }
        if !matcher.matches(identity.address()) {
            result.internal = true;
            result.cause = Some(b"save gate: winner does not match requested pattern".to_vec());
            return result;
        }
        let mut data = Zeroizing::new([0u8; IDENTITY_PRIVATE_KEY_SIZE]);
        identity.private_file_bytes(&mut data);
        // Go passes `&o.retained`; `persist` never reads it through `self`, so it is moved out
        // for the call and put back.
        let name = self.name.clone();
        let mut state = std::mem::take(&mut self.retained);
        let persisted = self.persist(&name, &data[..], &mut state);
        self.retained = state;
        let saved: Option<OsString> = match persisted {
            Ok(saved) => Some(saved),
            Err(error) => {
                result.cause = Some(error.message().to_vec());
                self.note(Some(error));
                None
            }
        };
        if let Some(saved) = &saved {
            result.verified.push(self.root.name().join(saved));
            self.record_directory_sync(&mut result);
            if *saved == name {
                if let Err(error) = self.write_identity_info(identity, private_exports) {
                    let context = b"identity was saved; metadata could not be saved";
                    self.note(Some(error.into_output_error().wrap(context)));
                }
                self.record_directory_sync(&mut result);
            } else {
                let text = cat(&[
                    b"requested name unavailable; identity saved as verified recovery file ",
                    &self.full_path(saved),
                    b" without a sidecar; use --inspect on it",
                ]);
                self.note(Some(OutputError::msg(text)));
            }
        }
        self.collect_retained(&data[..], saved.as_deref(), &mut result);
        if let Err(location) = self.check_location() {
            result.location_changed = true;
            self.note(Some(location));
        }
        result.deviations = self.deviations.clone();
        result
    }
}

/// What the tests of this module and of `persist` share.
#[cfg(test)]
pub(super) mod fixtures {
    use std::path::Path;
    use std::time::{Duration, Instant};

    use lxmf_vanity_core::identity::{CandidateInput, Identity};
    use lxmf_vanity_core::matcher::Matcher;

    use super::super::fault::{TempDir, test_output};
    use super::super::{OutputTarget, RealDir};
    use super::SaveResult;
    use crate::target_path;

    /// The public golden vector: `x25519_private || ed25519_seed`.
    pub(crate) fn golden_bytes() -> [u8; 64] {
        let mut b = [0u8; 64];
        for i in 0..32u8 {
            b[usize::from(i)] = i;
            b[usize::from(32 + i)] = 0x20 + i;
        }
        b[31] = 0x5f;
        b
    }

    pub(crate) fn golden_identity() -> Identity {
        let mut input = CandidateInput::zeroed();
        input.as_mut_bytes().copy_from_slice(&golden_bytes());
        Identity::derive(&input)
    }

    /// The golden address is `fae321c4...`: this matches it.
    pub(crate) fn golden_matcher() -> Matcher {
        Matcher::new(b"f", b"").unwrap()
    }

    pub(crate) fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// A target for `saved` in a fresh directory.
    pub(crate) fn target(dir: &TempDir) -> OutputTarget {
        test_output(&dir.path().join("saved"))
    }

    /// Takes the fault wrapper off a target: the directory is reopened as it is.
    pub(crate) fn without_faults(out: &mut OutputTarget, path: &Path) {
        let real = target_path::open_output_target(path.as_os_str()).unwrap();
        out.root = Box::new(RealDir::new(real.dir));
    }

    pub(crate) fn expired() -> Option<Instant> {
        let now = Instant::now();
        Some(now.checked_sub(Duration::from_secs(1)).unwrap_or(now))
    }

    /// Every entry of the directory is one the result reports, or `saved` or its sidecar.
    pub(crate) fn assert_no_strays(dir: &TempDir, result: &SaveResult) {
        let reported: Vec<String> = result
            .verified
            .iter()
            .chain(&result.unverified)
            .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
            .collect();
        for entry in dir.entries() {
            assert!(
                entry == "saved" || entry == "saved.txt" || reported.contains(&entry),
                "stray file {entry}; reported {reported:?}"
            );
        }
    }

    /// No text of the result names key material, in any of the encodings the tool writes.
    pub(crate) fn assert_no_secret(result: &SaveResult) {
        let secret = golden_bytes();
        let mut forbidden = vec![hex(&secret), hex(&secret[..32]), hex(&secret[32..])];
        let mut b64 = Vec::new();
        crate::encode::base64url_into(&mut b64, &secret);
        let mut b32 = Vec::new();
        crate::encode::base32_into(&mut b32, &secret);
        forbidden.push(String::from_utf8(b64).unwrap());
        forbidden.push(String::from_utf8(b32).unwrap());
        let texts = result
            .deviations
            .iter()
            .chain(&result.notices)
            .chain(result.cause.iter());
        for text in texts {
            let text = String::from_utf8_lossy(text);
            for secret in &forbidden {
                assert!(!text.contains(secret.as_str()), "secret in a text: {text}");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::OsStr;
    use std::io;

    use super::fixtures::*;
    use super::*;
    use crate::output::fault::{FaultRule, TempDir, faulty, test_output};

    fn injected(what: &str) -> OutputError {
        OutputError::msg(format!("injected {what}"))
    }

    fn unsupported() -> OutputError {
        OutputError::from_io(&io::ErrorKind::Unsupported.into())
    }

    fn joined(texts: &[Vec<u8>]) -> String {
        String::from_utf8_lossy(&texts.join(&b'\n')).into_owned()
    }

    fn read(dir: &TempDir, name: &str) -> Vec<u8> {
        std::fs::read(dir.path().join(name)).unwrap()
    }

    // ---- the gate ------------------------------------------------------------------------

    // Go: TestSaveRejectsConsistentNonmatchingCandidate
    #[test]
    fn a_consistent_candidate_that_does_not_match_is_refused_before_any_write() {
        let dir = TempDir::new("gate-match");
        let mut out = target(&dir);
        let matcher = Matcher::new(b"0", b"").unwrap();
        let result = out.save_identity(&golden_identity(), &matcher, false);
        assert!(result.internal && !result.saved());
        assert_eq!(
            result.cause.as_deref(),
            Some(&b"save gate: winner does not match requested pattern"[..])
        );
        assert!(dir.entries().is_empty(), "the gate wrote files");
    }

    // Go: TestSaveIdentityRejectsInconsistentDerivedFields. The core crate cannot build an
    // inconsistent identity, so the check is substituted; the real check has its own tests.
    #[test]
    fn an_inconsistent_identity_is_refused_before_any_write() {
        let dir = TempDir::new("gate-consistency");
        let (mut out, faults) = faulty(&dir.path().join("saved"));
        let result = out.save_checked(&golden_identity(), &golden_matcher(), false, &|_| {
            Err(ConsistencyError)
        });
        assert!(result.internal && !result.saved());
        assert_eq!(
            result.cause.as_deref(),
            Some(
                &b"identity fields are inconsistent with the private key material; refusing to save"
                    [..]
            )
        );
        assert!(dir.entries().is_empty());
        assert_eq!(faults.calls("open"), 0);
        assert!(out.deviations.is_empty() && out.retained.is_empty());
    }

    #[test]
    fn a_real_golden_identity_passes_the_real_consistency_check() {
        assert!(golden_identity().verify_consistency().is_ok());
    }

    // ---- a normal save -------------------------------------------------------------------

    // Go: TestSaveIdentityDefaultMetadataContainsNoPrivateExports
    #[test]
    fn a_save_writes_the_identity_and_a_public_only_sidecar() {
        let dir = TempDir::new("save-default");
        let mut out = target(&dir);
        let result = out.save_identity(&golden_identity(), &golden_matcher(), false);
        assert!(result.saved(), "{:?}", result.cause);
        assert_eq!(result.verified, [dir.path().join("saved")]);
        assert!(result.unverified.is_empty() && result.deviations.is_empty());
        assert!(!result.internal && !result.location_changed && result.cause.is_none());
        assert_eq!(dir.entries(), ["saved", "saved.txt"]);
        assert_eq!(read(&dir, "saved"), golden_bytes());
        let sidecar = String::from_utf8(read(&dir, "saved.txt")).unwrap();
        assert!(sidecar.contains("This metadata file contains public information only."));
        assert!(sidecar.contains(
            "<lxmf.delivery.aca31af0441d81dbec71e82da0b4b5f5:fae321c442e3c9bdcd7a3e79d850e03c>"
        ));
        assert!(sidecar.contains("Private identity file: \"saved\"\n"));
        assert!(!sidecar.contains("WARNING"));
        let mut b64 = Vec::new();
        crate::encode::base64url_into(&mut b64, &golden_bytes());
        let mut b32 = Vec::new();
        crate::encode::base32_into(&mut b32, &golden_bytes());
        assert!(!sidecar.contains(&String::from_utf8(b64).unwrap()));
        assert!(!sidecar.contains(&String::from_utf8(b32).unwrap()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for name in ["saved", "saved.txt"] {
                let mode = std::fs::metadata(dir.path().join(name))
                    .unwrap()
                    .permissions()
                    .mode();
                assert_eq!(mode & 0o777, 0o600, "{name}");
            }
        }
        assert_no_secret(&result);
        // The state is kept for a retry that never comes; its files are gone.
        assert!(out.retained.iter().all(|f| f.name != "saved"));
    }

    // Go: TestSaveIdentityPrivateExportsRequireExplicitOptIn
    #[test]
    fn private_exports_appear_only_with_the_explicit_option() {
        let dir = TempDir::new("save-private");
        let mut out = target(&dir);
        let result = out.save_identity(&golden_identity(), &golden_matcher(), true);
        assert!(result.saved(), "{:?}", result.cause);
        let sidecar = String::from_utf8(read(&dir, "saved.txt")).unwrap();
        assert!(sidecar.contains("WARNING: Reversible private identity exports follow."));
        assert!(!sidecar.contains("contains public information only"));
        let mut b64 = Vec::new();
        crate::encode::base64url_into(&mut b64, &golden_bytes());
        let mut b32 = Vec::new();
        crate::encode::base32_into(&mut b32, &golden_bytes());
        assert!(sidecar.contains(&String::from_utf8(b64).unwrap()));
        assert!(sidecar.contains(&String::from_utf8(b32).unwrap()));
        assert_eq!(dir.entries(), ["saved", "saved.txt"]);
        assert_no_secret(&result);
    }

    // Go: TestSidecarOmitsAbsolutePrivateLocation
    #[test]
    fn the_sidecar_names_the_file_but_not_its_directory() {
        let dir = TempDir::new("save-privacy");
        let mut out = test_output(&dir.path().join("public-name"));
        let result = out.save_identity(&golden_identity(), &golden_matcher(), false);
        assert!(result.saved(), "{:?}", result.cause);
        let sidecar = String::from_utf8(read(&dir, "public-name.txt")).unwrap();
        assert!(!sidecar.contains(&*dir.path().to_string_lossy()));
        assert!(sidecar.contains("Private identity file: \"public-name\""));
    }

    // ---- failures that keep the copy -----------------------------------------------------

    // Go: TestSaveRetainsFullWriteAfterSyncOrCloseFailure
    #[test]
    fn a_sync_or_close_failure_after_a_full_write_keeps_the_complete_copy() {
        for op in ["sync", "close"] {
            let dir = TempDir::new("retain");
            let path = dir.path().join("saved");
            let (mut out, faults) = faulty(&path);
            faults.rule(FaultRule::new(op, 0, injected(op)));
            let identity = golden_identity();
            let result = out.save_identity(&identity, &golden_matcher(), false);
            assert!(!result.saved(), "{op}: {result:?}");
            assert_eq!(result.unverified.len(), 1, "{op}: complete file lost");
            assert_eq!(
                std::fs::read(&result.unverified[0]).unwrap(),
                golden_bytes()
            );
            assert_eq!(dir.entries().len(), 1, "{op}: {:?}", dir.entries());
            assert!(result.cause.is_some());
            assert_no_strays(&dir, &result);
            assert_no_secret(&result);
            without_faults(&mut out, &path);
            let result = out.save_identity(&identity, &golden_matcher(), false);
            assert!(result.saved(), "{op}: retry failed: {result:?}");
            assert_eq!(read(&dir, "saved"), golden_bytes());
            assert_eq!(dir.entries(), ["saved", "saved.txt"], "{op}");
        }
    }

    // Go: TestRecoveryReusesCapacityAfterRetainedFilesDisappear
    #[test]
    fn retained_capacity_is_reused_after_the_retained_files_disappear() {
        let dir = TempDir::new("capacity");
        let path = dir.path().join("saved");
        let (mut out, faults) = faulty(&path);
        faults.rule(FaultRule::new("sync", 0, injected("EIO")));
        let identity = golden_identity();
        let mut last = SaveResult::default();
        for _ in 0..2 {
            last = out.save_identity(&identity, &golden_matcher(), false);
        }
        assert_eq!(
            out.retained.len(),
            2,
            "two retained copies after sync errors"
        );
        assert_eq!(last.unverified.len(), 2);
        // Deviations are unique, in order of appearance, across both rounds.
        let mut seen = std::collections::HashSet::new();
        assert!(last.deviations.iter().all(|d| seen.insert(d.clone())));
        for f in std::mem::take(&mut out.retained) {
            out.root.remove(&f.name).unwrap();
            out.retained.push(f);
        }
        without_faults(&mut out, &path);
        let result = out.save_identity(&identity, &golden_matcher(), false);
        assert!(
            result.saved(),
            "missing entries blocked recovery: {:?}",
            result.cause
        );
        assert_eq!(dir.entries(), ["saved", "saved.txt"]);
    }

    // Go: TestSaveFaultStatesAreBoundedAndTruthful
    #[test]
    fn every_fault_state_is_bounded_and_every_verified_copy_is_the_identity() {
        let rules = [
            ("open", FaultRule::new("open", 1, injected("ENOSPC"))),
            ("chmod", FaultRule::new("chmod", 1, injected("EPERM"))),
            ("short-write", FaultRule::silent("write", 1).short(16)),
            (
                "write-after",
                FaultRule::new("write", 1, injected("ENOSPC")).after(),
            ),
            ("read", FaultRule::new("read", 1, injected("EIO"))),
            ("sync", FaultRule::new("sync", 0, injected("EIO"))),
            ("remove", FaultRule::new("remove", 1, injected("EPERM"))),
        ];
        for (label, rule) in rules {
            let dir = TempDir::new("bounded");
            let (mut out, faults) = faulty(&dir.path().join("saved"));
            faults.rule(rule);
            let identity = golden_identity();
            for round in 0..4 {
                let result = out.save_identity(&identity, &golden_matcher(), false);
                let entries = dir.entries();
                assert!(
                    entries.len() <= 3,
                    "{label}: unbounded retained files {entries:?}"
                );
                assert_no_strays(&dir, &result);
                assert_no_secret(&result);
                for path in &result.verified {
                    assert_eq!(std::fs::read(path).unwrap(), golden_bytes(), "{label}");
                }
                // A copy that was completely written is never deleted: after a write that
                // reached the disk, some file holds the identity until a save succeeds.
                if matches!(label, "write-after" | "sync" | "read" | "remove") && round == 0 {
                    assert!(
                        entries.iter().any(|e| read(&dir, e) == golden_bytes()),
                        "{label}: the complete copy is gone: {entries:?}"
                    );
                }
                if result.saved() {
                    break;
                }
            }
        }
    }

    #[test]
    fn a_short_write_is_removed_and_the_retry_saves() {
        let dir = TempDir::new("short-save");
        let (mut out, faults) = faulty(&dir.path().join("saved"));
        faults.rule(FaultRule::silent("write", 1).short(16));
        let identity = golden_identity();
        let result = out.save_identity(&identity, &golden_matcher(), false);
        assert!(!result.saved());
        assert!(dir.entries().is_empty(), "an incomplete file is not kept");
        assert!(out.retained.is_empty());
        assert!(joined(&result.deviations).contains("short write"));
        let result = out.save_identity(&identity, &golden_matcher(), false);
        assert!(result.saved(), "{:?}", result.cause);
        assert_eq!(dir.entries(), ["saved", "saved.txt"]);
    }

    // ---- publication ---------------------------------------------------------------------

    // Go: TestSaveVerifiesLinkThatReportedFailureAfterPublication
    #[test]
    fn a_link_that_reported_failure_after_publication_is_verified_and_accepted() {
        let dir = TempDir::new("link-after");
        let (mut out, faults) = faulty(&dir.path().join("saved"));
        faults.rule(FaultRule::new("link", 1, injected("EIO")).after());
        let result = out.save_identity(&golden_identity(), &golden_matcher(), false);
        assert_eq!(result.verified, [dir.path().join("saved")]);
        let deviations = joined(&result.deviations);
        assert!(
            deviations.contains("reported an error after publication: injected EIO"),
            "{deviations}"
        );
        assert_eq!(dir.entries(), ["saved", "saved.txt"]);
        assert_eq!(read(&dir, "saved"), golden_bytes());
    }

    // Go: TestSaveReadbackDetectsReplacementAndHardLinkCorruption
    #[test]
    fn read_back_detects_a_replaced_entry_and_a_corrupted_shared_inode() {
        for in_place in [false, true] {
            let dir = TempDir::new("corrupt");
            let (mut out, faults) = faulty(&dir.path().join("saved"));
            let base = dir.path().to_path_buf();
            faults.link_with(move |from, to| {
                std::fs::hard_link(base.join(from), base.join(to)).unwrap();
                if !in_place {
                    std::fs::remove_file(base.join(to)).unwrap();
                }
                // In place, this truncates the shared inode; otherwise it is a new file.
                std::fs::write(base.join(to), [0u8; 64]).unwrap();
                Ok(())
            });
            let result = out.save_identity(&golden_identity(), &golden_matcher(), false);
            assert_eq!(result.verified.len(), 1, "{in_place}: {result:?}");
            assert!(
                joined(&result.deviations).contains("verification"),
                "{in_place}"
            );
            assert_eq!(
                std::fs::read(&result.verified[0]).unwrap(),
                golden_bytes(),
                "{in_place}"
            );
            assert_ne!(result.verified[0], dir.path().join("saved"), "{in_place}");
            if in_place {
                // The first temporary shares the corrupted inode: reported, not trusted.
                assert_eq!(result.unverified.len(), 1);
                assert_eq!(std::fs::read(&result.unverified[0]).unwrap(), [0u8; 64]);
            }
            assert_no_secret(&result);
        }
    }

    #[test]
    fn a_corrupted_shared_inode_with_no_room_to_rebuild_is_an_error_not_a_claim() {
        let dir = TempDir::new("corrupt-full");
        let (mut out, faults) = faulty(&dir.path().join("saved"));
        let base = dir.path().to_path_buf();
        faults.link_with(move |from, to| {
            std::fs::hard_link(base.join(from), base.join(to)).unwrap();
            std::fs::write(base.join(to), [0u8; 64]).unwrap();
            Ok(())
        });
        // A retained copy that no longer verifies uses the second slot.
        let (file, temp) = out.create_temp(OsStr::new("saved")).unwrap();
        let (record, error) = out.write_opened(file, temp, &[9u8; 64]);
        assert!(error.is_none());
        out.retained.push(record);
        let result = out.save_identity(&golden_identity(), &golden_matcher(), false);
        assert!(!result.saved(), "{result:?}");
        assert_eq!(
            result.cause.as_deref(),
            Some(&b"publication verification failed; retained files are unverified"[..])
        );
        assert_eq!(result.unverified.len(), 2);
        assert_eq!(
            dir.entries().len(),
            3,
            "both retained files and the alias are kept"
        );
    }

    // Go: TestUnsupportedLinkFallsBackToExclusiveCreate (the save half)
    #[test]
    fn an_unsupported_link_falls_back_to_exclusive_create_for_the_save() {
        let dir = TempDir::new("fallback-save");
        let (mut out, faults) = faulty(&dir.path().join("saved"));
        faults.link_with(|_, _| Err(unsupported().wrap("link")));
        out.preflight().unwrap();
        assert!(out.exclusive);
        let result = out.save_identity(&golden_identity(), &golden_matcher(), false);
        assert_eq!(result.verified, [dir.path().join("saved")], "{result:?}");
        assert_eq!(dir.entries(), ["saved", "saved.txt"]);
        assert_eq!(read(&dir, "saved"), golden_bytes());
        assert!(result.deviations.is_empty(), "{:?}", result.deviations);
    }

    // Go: TestSaveIdentityPreservesWinnerAfterLateCollision
    #[test]
    fn a_late_collision_preserves_the_winner_and_the_existing_file() {
        for suffix in ["", ".txt"] {
            let dir = TempDir::new("late");
            let path = dir.path().join("saved");
            test_output(&path).preflight().unwrap();
            std::fs::write(dir.path().join(format!("saved{suffix}")), b"existing").unwrap();
            let mut out = test_output(&path);
            let result = out.save_identity(&golden_identity(), &golden_matcher(), false);
            assert!(
                result.saved() && !result.deviations.is_empty(),
                "{result:?}"
            );
            assert_eq!(
                std::fs::read(&result.verified[0]).unwrap(),
                golden_bytes(),
                "{suffix}"
            );
            assert_eq!(read(&dir, &format!("saved{suffix}")), b"existing");
            assert_no_strays(&dir, &result);
            assert_no_secret(&result);
        }
    }

    // Go: TestSidecarCollisionDoesNotReportDeletedRecoveryFile
    #[test]
    fn a_sidecar_collision_does_not_report_a_deleted_recovery_file() {
        let dir = TempDir::new("sidecar-collision");
        let mut out = target(&dir);
        out.preflight().unwrap();
        std::fs::write(dir.path().join("saved.txt"), b"other").unwrap();
        let result = out.save_identity(&golden_identity(), &golden_matcher(), false);
        assert_eq!(result.verified, [dir.path().join("saved")], "{result:?}");
        let deviations = joined(&result.deviations);
        assert!(!deviations.contains("recovery file"), "{deviations}");
        assert!(
            deviations.contains("metadata could not be saved"),
            "{deviations}"
        );
        assert_eq!(dir.entries(), ["saved", "saved.txt"]);
        assert_eq!(read(&dir, "saved.txt"), b"other");
    }

    // Go: TestIdentityCollisionNamesExistingRecoveryFile
    #[test]
    fn an_identity_collision_names_the_existing_recovery_file() {
        let dir = TempDir::new("identity-collision");
        let mut out = target(&dir);
        out.preflight().unwrap();
        std::fs::write(dir.path().join("saved"), b"other").unwrap();
        let result = out.save_identity(&golden_identity(), &golden_matcher(), false);
        assert!(result.saved(), "{result:?}");
        let recovery = result.verified[0].to_string_lossy().into_owned();
        let deviations = joined(&result.deviations);
        assert!(
            deviations.contains(&format!(
                "requested name unavailable; identity saved as verified recovery file {recovery} without a sidecar; use --inspect on it"
            )),
            "{deviations}"
        );
        assert_eq!(std::fs::read(&recovery).unwrap(), golden_bytes());
        // No sidecar for a recovery name; nothing else is left over.
        assert_eq!(dir.entries().len(), 2, "{:?}", dir.entries());
        assert_eq!(read(&dir, "saved"), b"other");
    }

    // ---- the deadline, protection and location -------------------------------------------

    // Go: TestRecoveryDeadlinePreventsFurtherFileOperations
    #[test]
    fn an_expired_recovery_deadline_stops_every_file_operation() {
        let dir = TempDir::new("deadline");
        let (mut out, faults) = faulty(&dir.path().join("saved"));
        out.recovery_deadline = expired();
        let result = out.save_identity(&golden_identity(), &golden_matcher(), false);
        assert!(!result.saved());
        assert_eq!(
            faults.calls("open"),
            0,
            "the deadline permitted a secret file open"
        );
        assert!(dir.entries().is_empty());
        let cause = String::from_utf8_lossy(result.cause.as_deref().unwrap()).into_owned();
        assert!(
            cause.ends_with("save recovery deadline reached between file operations"),
            "{cause}"
        );
    }

    // Go: TestProtectionIsRecheckedBeforeSecretWrite
    #[test]
    fn protection_is_rechecked_on_the_descriptor_before_any_secret_byte() {
        let dir = TempDir::new("protection-recheck");
        let (mut out, faults) = faulty(&dir.path().join("saved"));
        out.preflight().unwrap();
        // Calls are counted from the start, preflight included: this is the save's first chmod.
        let first = faults.calls("chmod") + 1;
        let writes = faults.calls("write");
        faults.rule(FaultRule::new(
            "chmod",
            first,
            injected("permission denied"),
        ));
        let result = out.save_identity(&golden_identity(), &golden_matcher(), false);
        assert!(!result.saved());
        assert_eq!(
            faults.calls("write"),
            writes,
            "a secret was written before protection passed"
        );
        assert!(dir.entries().is_empty(), "{:?}", dir.entries());
    }

    // Go: TestSaveRechecksDirectoryAfterLongSearch
    #[cfg(unix)]
    #[test]
    fn a_directory_that_became_unsafe_during_the_search_gets_no_secret() {
        use std::os::unix::fs::PermissionsExt;
        let dir = TempDir::new("long-search");
        let mut out = target(&dir);
        out.preflight().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o770)).unwrap();
        let identity = golden_identity();
        let result = out.save_identity(&identity, &golden_matcher(), true);
        assert!(!result.saved() && result.cause.is_some());
        assert!(
            dir.entries().is_empty(),
            "a private write reached an unsafe directory"
        );
        let cause = String::from_utf8_lossy(result.cause.as_deref().unwrap()).into_owned();
        assert!(cause.starts_with("output protection refused: "), "{cause}");
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let result = out.save_identity(&identity, &golden_matcher(), true);
        assert!(
            result.saved(),
            "retry in a secured directory: {:?}",
            result.cause
        );
    }

    // Go: TestOutputDirectoryReplacementCannotRedirectIdentity (the save half)
    #[cfg(unix)]
    #[test]
    fn a_moved_directory_keeps_the_save_in_the_original_and_is_reported() {
        let parent = TempDir::new("moved-save");
        let original = parent.path().join("output");
        std::fs::create_dir(&original).unwrap();
        let mut out = test_output(&original.join("saved"));
        out.preflight().unwrap();
        let moved = parent.path().join("moved");
        std::fs::rename(&original, &moved).unwrap();
        std::fs::create_dir(&original).unwrap();
        let result = out.save_identity(&golden_identity(), &golden_matcher(), false);
        assert!(result.saved(), "{:?}", result.cause);
        assert!(result.location_changed);
        assert!(joined(&result.deviations).contains("moved or was replaced"));
        assert_eq!(std::fs::read(moved.join("saved")).unwrap(), golden_bytes());
        assert!(moved.join("saved.txt").exists());
        assert!(
            std::fs::read_dir(&original).unwrap().next().is_none(),
            "the replacement directory was modified"
        );
        // The reported path is the requested one.
        assert_eq!(result.verified, [original.join("saved")]);
    }

    // ---- directory sync ------------------------------------------------------------------

    // Go: TestUnsupportedDirectorySyncIsNoticeNotDeviation
    #[cfg(unix)]
    #[test]
    fn an_unsupported_directory_sync_is_a_notice_not_a_deviation() {
        let dir = TempDir::new("dirsync-notice");
        let (mut out, faults) = faulty(&dir.path().join("saved"));
        // Sync 1 is the identity temporary; 2 is the directory flush.
        faults.rule(FaultRule::new("sync", 2, unsupported()));
        let result = out.save_identity(&golden_identity(), &golden_matcher(), false);
        assert!(result.saved() && result.deviations.is_empty(), "{result:?}");
        assert!(result.unverified.is_empty());
        assert_eq!(result.notices, [DIR_SYNC_UNSUPPORTED.as_bytes()]);
        assert_eq!(
            DIR_SYNC_UNSUPPORTED,
            "directory sync unsupported on this filesystem; power-loss durability is not verified"
        );
    }

    // Go: TestDirectorySyncIOErrorRemainsDeviation
    #[cfg(unix)]
    #[test]
    fn a_real_directory_sync_failure_stays_a_deviation_after_each_entry() {
        // The directory is flushed after the identity (sync 2) and after the sidecar (sync 4).
        for nth in [2, 4] {
            let dir = TempDir::new("dirsync-eio");
            let (mut out, faults) = faulty(&dir.path().join("saved"));
            faults.rule(FaultRule::new("sync", nth, injected("EIO")));
            let result = out.save_identity(&golden_identity(), &golden_matcher(), false);
            assert!(result.saved(), "{nth}: {result:?}");
            assert!(result.notices.is_empty(), "{nth}: {:?}", result.notices);
            assert_eq!(
                joined(&result.deviations),
                "directory sync/close: injected EIO",
                "{nth}"
            );
        }
    }

    // Go: syncDirectory, a failing open of "."
    #[cfg(unix)]
    #[test]
    fn a_directory_that_cannot_be_opened_for_the_flush_is_a_deviation_with_its_own_text() {
        // Opens: identity temporary 1, its two read-backs 2 and 3, then the flush of the identity
        // (4); the sidecar repeats the sequence (5 to 8).
        for nth in [4, 8] {
            let dir = TempDir::new("dirsync-open");
            let (mut out, faults) = faulty(&dir.path().join("saved"));
            faults.rule(FaultRule::new("open", nth, injected("EMFILE")));
            let result = out.save_identity(&golden_identity(), &golden_matcher(), false);
            assert!(result.saved(), "{nth}: {result:?}");
            assert!(result.notices.is_empty(), "{nth}: {:?}", result.notices);
            assert_eq!(
                joined(&result.deviations),
                "directory durability unavailable: injected EMFILE",
                "{nth}"
            );
            assert_eq!(dir.entries(), ["saved", "saved.txt"], "{nth}");
        }
    }

    // ---- results -------------------------------------------------------------------------

    #[test]
    fn retained_result_reports_what_is_left_without_writing() {
        let dir = TempDir::new("retained-result");
        let path = dir.path().join("saved");
        let (mut out, faults) = faulty(&path);
        faults.rule(FaultRule::new("sync", 0, injected("EIO")));
        let identity = golden_identity();
        let first = out.save_identity(&identity, &golden_matcher(), false);
        assert!(!first.saved());
        let temp = first.unverified[0].clone();
        without_faults(&mut out, &path);
        let before = dir.entries();
        let result = out.retained_result(&identity);
        // The copy verifies now: a verified recovery file, with a deviation that says why it is
        // not the requested name. Go's `retainedResult` copies no deviations into the result.
        assert_eq!(result.verified, std::slice::from_ref(&temp));
        assert!(result.unverified.is_empty() && result.deviations.is_empty());
        assert!(!result.internal && result.cause.is_none());
        assert!(
            joined(&out.deviations).contains(&format!(
                "verified recovery file {} has no sidecar",
                temp.display()
            )),
            "{:?}",
            out.deviations
        );
        assert_eq!(
            dir.entries(),
            before,
            "retained_result wrote or removed a file"
        );
        // With nothing retained there is nothing to report.
        let dir = TempDir::new("retained-none");
        let mut out = target(&dir);
        let result = out.retained_result(&identity);
        assert!(result.verified.is_empty() && result.unverified.is_empty());
    }

    #[test]
    fn a_retained_file_of_a_wrong_content_is_unverified_and_one_that_is_gone_is_not_listed() {
        let dir = TempDir::new("retained-states");
        let mut out = target(&dir);
        let identity = golden_identity();
        let mut paths = Vec::new();
        for data in [[1u8; 64], [2u8; 64]] {
            let (file, temp) = out.create_temp(OsStr::new("saved")).unwrap();
            let (record, error) = out.write_opened(file, temp, &data);
            assert!(error.is_none());
            paths.push(dir.path().join(&record.name));
            out.retained.push(record);
        }
        out.root.remove(&out.retained[0].name.clone()).unwrap();
        let result = out.retained_result(&identity);
        assert!(result.verified.is_empty());
        assert_eq!(result.unverified, [paths[1].clone()]);
    }

    #[test]
    fn deviations_accumulate_across_saves_without_repeats() {
        let dir = TempDir::new("accumulate");
        let (mut out, faults) = faulty(&dir.path().join("saved"));
        faults.rule(FaultRule::new("open", 0, injected("ENOSPC")));
        let identity = golden_identity();
        let first = out.save_identity(&identity, &golden_matcher(), false);
        let second = out.save_identity(&identity, &golden_matcher(), false);
        assert_eq!(
            first.deviations, second.deviations,
            "the same failure twice is one text"
        );
        assert_eq!(first.deviations.len(), 1);
    }

    #[test]
    fn a_save_result_is_saved_only_with_a_verified_path() {
        let mut result = SaveResult::default();
        assert!(!result.saved() && result.notices.is_empty() && result.cause.is_none());
        result.unverified.push(PathBuf::from("a"));
        assert!(!result.saved());
        result.verified.push(PathBuf::from("b"));
        assert!(result.saved());
    }

    #[test]
    fn the_sidecar_is_written_under_the_identity_name_and_never_overwritten() {
        let dir = TempDir::new("sidecar-write");
        let mut out = target(&dir);
        out.write_identity_info(&golden_identity(), false).unwrap();
        assert_eq!(dir.entries(), ["saved.txt"]);
        assert!(read(&dir, "saved.txt").starts_with(b"LXMF Vanity Address Identity"));
        out.write_identity_info(&golden_identity(), true)
            .unwrap_err();
        assert!(!String::from_utf8_lossy(&read(&dir, "saved.txt")).contains("WARNING"));
        assert_eq!(dir.entries(), ["saved.txt"]);
    }
}
