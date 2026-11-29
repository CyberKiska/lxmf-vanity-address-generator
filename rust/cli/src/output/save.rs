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
use super::{IDENTITY_PRIVATE_KEY_SIZE, OutputError, OutputTarget, append_unique};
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
    /// Port of `syncDirectory`. Go distinguishes a failing open of `.` ("directory durability
    /// unavailable") from a failing sync or close ("directory sync/close"); the seam reports one
    /// error for the three steps, so every failure reads as the latter. A failing close of the
    /// directory handle is not observable either, as for files.
    fn sync_directory(&self) -> DirSync {
        if cfg!(windows) {
            // Go opens directories for reading only; FlushFileBuffers requires a writable handle.
            return DirSync::Unsupported;
        }
        match self.root.sync_dir() {
            Ok(()) => DirSync::Done,
            // Only EINVAL and ENOTSUP: the platform layer maps exactly those to `Unsupported`.
            Err(e) if e.kinds.contains(&io::ErrorKind::Unsupported) => DirSync::Unsupported,
            Err(e) => DirSync::Failed(e.wrap("directory sync/close")),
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
    use std::time::{Duration, Instant};

    use lxmf_vanity_core::identity::{CandidateInput, Identity};
    use lxmf_vanity_core::matcher::Matcher;

    use super::super::OutputTarget;
    use super::super::fault::{TempDir, test_output};
    use super::SaveResult;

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

    use super::fixtures::*;
    use super::*;
    use crate::output::fault::{TempDir, test_output};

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

    // ---- publication ---------------------------------------------------------------------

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

    // ---- results -------------------------------------------------------------------------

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
