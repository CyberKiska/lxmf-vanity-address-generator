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

#[cfg(test)]
mod tests {
    use super::*;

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
