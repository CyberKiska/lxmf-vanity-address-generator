//! Output protection policy. Port of `trust_unix.go` and `trust_other.go`, and of
//! `(*outputTarget).protection` and `checkDirectoryProtection` from `output.go`.

use lxmf_vanity_platform::{FileKind, FileMeta};

use super::{OutputError, OutputTarget, append_unique};
use crate::args::TargetOs;

/// Go's `unixDirectoryPolicy`: `Ok(Some(notice))` is a warning, not a refusal.
#[cfg(unix)]
pub(crate) fn unix_directory_policy(
    uid: u32,
    mode: u32,
    euid: u32,
) -> Result<Option<&'static str>, OutputError> {
    if uid != euid && uid != 0 {
        return Err(OutputError::msg(
            "directory owner is neither the effective user nor root",
        ));
    }
    // `Perm()` is the lower nine bits; the sticky bit is `ModeSticky`.
    if mode & 0o022 != 0 {
        if mode & 0o1000 == 0 {
            return Err(OutputError::msg(
                "directory is group/other writable without sticky-entry protection",
            ));
        }
        return Ok(Some(
            "sticky shared directory: its owner can alter entries; use a private directory",
        ));
    }
    Ok(None)
}

/// Port of `directoryProtection`.
#[cfg(unix)]
pub(crate) fn directory_protection(meta: &FileMeta) -> Result<Option<&'static str>, OutputError> {
    let (Some(uid), Some(euid)) = (meta.uid, lxmf_vanity_platform::effective_uid()) else {
        return Err(OutputError::msg("directory ownership is unavailable"));
    };
    unix_directory_policy(uid, meta.mode, euid)
}

/// Port of `fileProtection`: owned by the effective user, a regular file, permission bits
/// exactly 0600. Like Go's `Perm()`, the set-id and sticky bits are not part of the comparison.
#[cfg(unix)]
pub(crate) fn file_protection(meta: &FileMeta) -> Result<(), OutputError> {
    let (Some(uid), Some(euid)) = (meta.uid, lxmf_vanity_platform::effective_uid()) else {
        return Err(OutputError::msg("file ownership is unavailable"));
    };
    if uid != euid {
        return Err(OutputError::msg(
            "private file is not owned by the effective user",
        ));
    }
    if meta.kind != FileKind::Regular || meta.mode & 0o777 != 0o600 {
        return Err(OutputError::msg(
            "private file must be regular with mode 0600",
        ));
    }
    Ok(())
}

/// Port of `directoryProtection` from `trust_other.go`. Windows access-control verification
/// belongs to the Windows policy work; until then this refuses, exactly as Go does.
#[cfg(not(unix))]
pub(crate) fn directory_protection(_: &FileMeta) -> Result<Option<&'static str>, OutputError> {
    Err(OutputError::msg(
        "access-control verification is unavailable; inherited Windows ACLs must already be restricted",
    ))
}

/// Port of `fileProtection` from `trust_other.go`.
#[cfg(not(unix))]
pub(crate) fn file_protection(meta: &FileMeta) -> Result<(), OutputError> {
    if meta.kind != FileKind::Regular {
        return Err(OutputError::msg("private output is not a regular file"));
    }
    Err(OutputError::msg(
        "private-file ACL verification is unavailable",
    ))
}

/// Port of `validatePlatformOutputSecurity` (config.go). Go reports this before it opens any
/// output, so a refused run has created nothing. `acknowledged` is [`windows_acknowledged`].
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "the save path (P3-05) calls it before opening the output"
    )
)]
pub(crate) fn validate_platform_output_security(
    target: TargetOs,
    writes_output: bool,
    acknowledged: bool,
) -> Result<(), &'static str> {
    if target != TargetOs::Windows {
        if acknowledged {
            return Err("--allow-inherited-windows-acl is only valid on Windows");
        }
        return Ok(());
    }
    if writes_output && !acknowledged {
        return Err(
            "refusing to write a private identity with an unverified inherited Windows ACL; secure the output directory, then explicitly pass --allow-inherited-windows-acl",
        );
    }
    Ok(())
}

/// The argument Go passes to `validatePlatformOutputSecurity`:
/// `GOOS == "windows" && (allowInheritedWinACL || allowWeakOutput)`.
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "the save path (P3-05) calls it before opening the output"
    )
)]
pub(crate) fn windows_acknowledged(target: TargetOs, inherited: bool, weak: bool) -> bool {
    target == TargetOs::Windows && (inherited || weak)
}

/// Go's `output.allowWeak`: `allowWeakOutput || (GOOS == "windows" && allowInheritedWinACL)`.
/// On Windows the inherited-ACL flag therefore also turns the two protection refusals into
/// notices.
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "the save path (P3-05) sets `allow_weak` on each target"
    )
)]
pub(crate) fn weak_output_allowed(target: TargetOs, inherited: bool, weak: bool) -> bool {
    weak || (target == TargetOs::Windows && inherited)
}

impl OutputTarget {
    /// Port of `protection`: a refusal, or, with `--allow-weak-output-protection`, a notice.
    pub(crate) fn protection(&mut self, check: Result<(), OutputError>) -> Result<(), OutputError> {
        let Err(error) = check else {
            return Ok(());
        };
        if !self.allow_weak {
            return Err(error.wrap_around(
                "output protection refused: ",
                "; use --allow-weak-output-protection only for an intentionally trusted location",
            ));
        }
        let mut notice = b"Weak output protection explicitly accepted: ".to_vec();
        notice.extend_from_slice(error.message());
        append_unique(&mut self.notices, notice);
        Ok(())
    }

    /// Port of `checkDirectoryProtection`.
    pub(crate) fn check_directory_protection(&mut self) -> Result<(), OutputError> {
        let directory = self
            .root
            .stat_dir()
            .map_err(|e| e.wrap("inspect opened output directory"))?;
        let (notice, check) = match directory_protection(&directory) {
            Ok(notice) => (notice, Ok(())),
            Err(error) => (None, Err(error)),
        };
        self.protection(check)?;
        if let Some(notice) = notice {
            append_unique(&mut self.notices, notice.as_bytes().to_vec());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::super::fault::{FaultRule, TempDir, faulty, test_output};
    use super::*;
    use std::ffi::OsStr;

    fn text(error: &OutputError) -> String {
        error.to_string()
    }

    /// The metadata of a real regular file, for tests to adjust.
    fn real_meta() -> FileMeta {
        let dir = TempDir::new("meta");
        let out = test_output(&dir.path().join("saved"));
        drop(out.root.create_exclusive(OsStr::new("f")).unwrap());
        out.root.lstat(OsStr::new("f")).unwrap()
    }

    // Go: TestUnixDirectoryOwnershipAndModes (the policy table)
    #[cfg(unix)]
    #[test]
    fn directory_policy_checks_owner_and_write_bits() {
        let sticky =
            "sticky shared directory: its owner can alter entries; use a private directory";
        let other = "directory owner is neither the effective user nor root";
        let writable = "directory is group/other writable without sticky-entry protection";
        // (uid, mode, expected error, expected notice)
        let table: [(u32, u32, Option<&str>, Option<&str>); 9] = [
            (1000, 0o700, None, None),
            (0, 0o700, None, None),
            (1001, 0o700, Some(other), None),
            (1000, 0o770, Some(writable), None),
            (1000, 0o777, Some(writable), None),
            (1000, 0o720, Some(writable), None),
            (1000, 0o702, Some(writable), None),
            (0, 0o777 | 0o1000, None, Some(sticky)),
            // The owner is checked first.
            (1001, 0o777, Some(other), None),
        ];
        for (uid, mode, error, notice) in table {
            let got = unix_directory_policy(uid, mode, 1000);
            match (got, error) {
                (Ok(got), None) => assert_eq!(got, notice, "{uid} {mode:o}"),
                (Err(got), Some(want)) => assert_eq!(text(&got), want, "{uid} {mode:o}"),
                (got, want) => panic!("{uid} {mode:o}: {got:?} but expected {want:?}"),
            }
        }
        // Group/other read and execute are fine, and so are set-id bits on their own.
        assert_eq!(unix_directory_policy(1000, 0o755, 1000).unwrap(), None);
        assert_eq!(unix_directory_policy(1000, 0o2700, 1000).unwrap(), None);
    }

    // Go: TestUnixDirectoryOwnershipAndModes (the directory half)
    #[cfg(unix)]
    #[test]
    fn a_group_writable_directory_is_refused_unless_weak_protection_is_allowed() {
        use std::os::unix::fs::PermissionsExt;
        let dir = TempDir::new("weak");
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o770)).unwrap();
        let mut out = test_output(&dir.path().join("saved"));
        let refused = "output protection refused: directory is group/other writable without \
                       sticky-entry protection; use --allow-weak-output-protection only for an \
                       intentionally trusted location";
        assert_eq!(text(&out.preflight().unwrap_err()), refused);
        assert!(dir.entries().is_empty());
        out.allow_weak = true;
        out.preflight().unwrap();
        let notices: Vec<_> = out
            .notices
            .iter()
            .map(|n| String::from_utf8_lossy(n))
            .collect();
        assert_eq!(
            notices,
            [
                "Weak output protection explicitly accepted: directory is group/other writable \
              without sticky-entry protection"
            ]
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_sticky_shared_directory_passes_with_a_notice() {
        use std::os::unix::fs::PermissionsExt;
        let dir = TempDir::new("sticky");
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o1777)).unwrap();
        let mut out = test_output(&dir.path().join("saved"));
        out.preflight().unwrap();
        out.check_directory_protection().unwrap();
        assert_eq!(
            out.notices,
            [
                b"sticky shared directory: its owner can alter entries; use a private directory"
                    .to_vec()
            ]
        );
    }

    // Go: TestSaveRechecksDirectoryAfterLongSearch (the recheck itself)
    #[cfg(unix)]
    #[test]
    fn the_directory_policy_is_rechecked_on_every_call() {
        use std::os::unix::fs::PermissionsExt;
        let dir = TempDir::new("recheck");
        let mut out = test_output(&dir.path().join("saved"));
        out.check_directory_protection().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o770)).unwrap();
        assert!(out.check_directory_protection().is_err());
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        out.check_directory_protection().unwrap();
    }

    #[test]
    fn a_failing_directory_stat_is_reported_with_gos_prefix() {
        let dir = TempDir::new("dirstat");
        let (mut out, faults) = faulty(&dir.path().join("saved"));
        faults.rule(FaultRule::new("stat", 1, OutputError::msg("injected EIO")));
        let err = out.check_directory_protection().unwrap_err();
        assert_eq!(text(&err), "inspect opened output directory: injected EIO");
    }

    #[cfg(unix)]
    #[test]
    fn file_policy_wants_the_effective_owner_a_regular_file_and_mode_0600() {
        let meta = real_meta();
        assert_eq!(meta.uid, lxmf_vanity_platform::effective_uid());
        // A file made by the platform layer is private.
        assert!(
            file_protection(&FileMeta {
                mode: 0o600,
                ..meta
            })
            .is_ok()
        );
        let mode = "private file must be regular with mode 0600";
        for bad in [0o644, 0o640, 0o660, 0o700, 0o400, 0o000, 0o666] {
            let got = file_protection(&FileMeta { mode: bad, ..meta }).unwrap_err();
            assert_eq!(text(&got), mode, "{bad:o}");
        }
        // Go compares `Mode().Perm()` only: the set-id and sticky bits are not looked at.
        assert!(
            file_protection(&FileMeta {
                mode: 0o4600,
                ..meta
            })
            .is_ok()
        );
        let directory = FileMeta {
            kind: FileKind::Directory,
            mode: 0o600,
            ..meta
        };
        assert_eq!(text(&file_protection(&directory).unwrap_err()), mode);
        let other = FileMeta {
            uid: meta.uid.map(|u| u.wrapping_add(1)),
            mode: 0o600,
            ..meta
        };
        assert_eq!(
            text(&file_protection(&other).unwrap_err()),
            "private file is not owned by the effective user"
        );
        let unknown = FileMeta { uid: None, ..meta };
        assert_eq!(
            text(&file_protection(&unknown).unwrap_err()),
            "file ownership is unavailable"
        );
        assert_eq!(
            text(&directory_protection(&unknown).unwrap_err()),
            "directory ownership is unavailable"
        );
    }

    #[test]
    fn protection_turns_a_refusal_into_a_notice_only_when_weak_output_is_allowed() {
        let dir = TempDir::new("protection");
        let mut out = test_output(&dir.path().join("saved"));
        out.allow_weak = false;
        assert!(out.protection(Ok(())).is_ok());
        assert!(out.notices.is_empty());
        let err = out.protection(Err(OutputError::msg("why"))).unwrap_err();
        assert_eq!(
            text(&err),
            "output protection refused: why; use --allow-weak-output-protection only for an intentionally trusted location"
        );
        out.allow_weak = true;
        assert!(out.protection(Err(OutputError::msg("why"))).is_ok());
        assert!(out.protection(Err(OutputError::msg("why"))).is_ok());
        assert_eq!(
            out.notices,
            [b"Weak output protection explicitly accepted: why".to_vec()]
        );
    }

    // Go: TestPlatformOutputSecurityFailsClosedOnWindows
    #[test]
    fn windows_refuses_a_write_without_acknowledgement_and_other_systems_refuse_the_flag() {
        let refusal = "refusing to write a private identity with an unverified inherited Windows ACL; secure the output directory, then explicitly pass --allow-inherited-windows-acl";
        let check = validate_platform_output_security;
        assert_eq!(check(TargetOs::Windows, true, false), Err(refusal));
        assert_eq!(check(TargetOs::Windows, true, true), Ok(()));
        // A mode that writes nothing needs no acknowledgement.
        assert_eq!(check(TargetOs::Windows, false, false), Ok(()));
        assert_eq!(
            check(TargetOs::Other, true, true),
            Err("--allow-inherited-windows-acl is only valid on Windows")
        );
        assert_eq!(check(TargetOs::Other, true, false), Ok(()));
    }

    #[test]
    fn either_windows_flag_acknowledges_but_only_the_inherited_one_allows_weak_protection() {
        use TargetOs::{Other, Windows};
        // (target, inherited flag, weak flag, acknowledged, allow_weak) as main.go computes them.
        let table = [
            (Windows, false, false, false, false),
            (Windows, true, false, true, true),
            (Windows, false, true, true, true),
            (Windows, true, true, true, true),
            (Other, false, false, false, false),
            (Other, false, true, false, true),
            // Rejected earlier by argument validation; shown for the formula only.
            (Other, true, false, false, false),
        ];
        for (target, inherited, weak, acknowledged, allow_weak) in table {
            assert_eq!(windows_acknowledged(target, inherited, weak), acknowledged);
            assert_eq!(weak_output_allowed(target, inherited, weak), allow_weak);
        }
    }

    #[cfg(not(unix))]
    #[test]
    fn without_unix_permissions_the_policy_refuses_as_go_does() {
        let meta = real_meta();
        assert_eq!(
            text(&directory_protection(&meta).unwrap_err()),
            "access-control verification is unavailable; inherited Windows ACLs must already be restricted"
        );
        assert_eq!(
            text(&file_protection(&meta).unwrap_err()),
            "private-file ACL verification is unavailable"
        );
        let directory = FileMeta {
            kind: FileKind::Directory,
            ..meta
        };
        assert_eq!(
            text(&file_protection(&directory).unwrap_err()),
            "private output is not a regular file"
        );
    }
}
