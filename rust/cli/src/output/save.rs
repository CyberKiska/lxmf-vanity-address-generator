//! Saving a winner: the save gate, the identity file, the directory flushes, the sidecar and the
//! report. Port of `saveIdentity`, `syncDirectory`, `recordDirectorySync` and `saveResult` from
//! `output.go`, and of `writeIdentityInfo` from `sidecar.go`.
//!
//! Nothing here holds a secret beyond the call that needs it: the 64-byte file content and the
//! sidecar buffer are wiped on every path, and no error or deviation text names key material.

use std::path::PathBuf;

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

/// What the tests of this module and of `persist` share.
#[cfg(test)]
pub(super) mod fixtures {
    use std::time::{Duration, Instant};

    use lxmf_vanity_core::identity::{CandidateInput, Identity};

    use super::super::OutputTarget;
    use super::super::fault::{TempDir, test_output};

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

    /// A target for `saved` in a fresh directory.
    pub(crate) fn target(dir: &TempDir) -> OutputTarget {
        test_output(&dir.path().join("saved"))
    }

    pub(crate) fn expired() -> Option<Instant> {
        let now = Instant::now();
        Some(now.checked_sub(Duration::from_secs(1)).unwrap_or(now))
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::OsStr;

    use super::fixtures::*;
    use super::*;
    use crate::output::fault::TempDir;

    #[test]
    fn a_real_golden_identity_passes_the_real_consistency_check() {
        assert!(golden_identity().verify_consistency().is_ok());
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
}
