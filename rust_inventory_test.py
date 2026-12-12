"""Check the third-party inventory on synthetic cargo metadata, then on the real workspace."""

import datetime
from pathlib import Path
import tempfile
import unittest

from scripts.check_rust_deps import TARGETS
from scripts.rust_inventory import (ROOT_PACKAGE, check_exceptions, collect, generate,
                                    generate_workspace, license_allowed, lock_checksums, stale)

REGISTRY = "registry+https://github.com/rust-lang/crates.io-index"
TARGET = TARGETS[0]
REVIEW = {"builder 1.0.0": ("Build script: emits a flag.", "pending", "pending"),
          "macro 1.0.0": ("Procedural macro: rewrites tokens.", "pending", "pending")}
ALLOWLIST = {"builder 1.0.0": {"build_time_code_reviewed": True}}


class InventoryTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)

    def package(self, name, kinds=("lib",), license="MIT", files=("LICENSE",)):
        directory = self.root / name
        directory.mkdir(exist_ok=True)
        for old in directory.iterdir():
            old.unlink()
        for file in files:
            (directory / file).write_text(f"{file} of {name}\r\n", encoding="utf-8")
        return {"id": name, "name": name, "version": "1.0.0", "source": REGISTRY, "license": license,
                "manifest_path": str(directory / "Cargo.toml"), "targets": [{"kind": [k]} for k in kinds],
                "dependencies": []}

    def metadata(self, **overrides):
        """cli -> lib (normal), builder (build only), macro (proc macro) -> helper, tester (dev)."""
        edges = {ROOT_PACKAGE: [("lib", None), ("macro", None), ("tester", "dev")],
                 "lib": [("builder", "build")], "macro": [("helper", None)]}
        packages = {name: self.package(name) for name in ("lib", "helper", "tester")}
        packages["builder"] = self.package("builder", kinds=("lib", "custom-build"), files=())
        packages["macro"] = self.package("macro", kinds=("proc-macro",))
        packages.update({name: self.package(name, **options) for name, options in overrides.items()})
        packages[ROOT_PACKAGE] = self.package(ROOT_PACKAGE, kinds=("bin",), files=())
        return {"packages": list(packages.values()), "workspace_members": [ROOT_PACKAGE],
                "resolve": {"nodes": [{"id": name, "features": ["std"], "deps": [
                    {"pkg": pkg, "dep_kinds": [{"kind": kind}]} for pkg, kind in edges.get(name, [])]}
                    for name in packages]}}

    def generate(self, metadata, review=REVIEW):
        checksums = {f"{p['name']} {p['version']}": "0" * 64 for p in metadata["packages"]}
        return generate({TARGET: metadata}, checksums, ALLOWLIST, review)

    def test_only_normal_dependencies_outside_proc_macros_are_linked(self):
        packages = collect({TARGET: self.metadata()})
        self.assertEqual({k.split()[0] for k, p in packages.items() if p["linked"]}, {"lib"})
        self.assertEqual({k.split()[0] for k, p in packages.items() if not p["linked"]},
                         {"builder", "helper", "macro", "tester"})

    def test_notices_hold_linked_packages_only_with_unix_newlines(self):
        texts, problems = self.generate(self.metadata())
        self.assertEqual(problems, [])
        self.assertIn("LICENSE of lib\n", texts["notices"])
        self.assertNotIn("\r", texts["notices"])
        for absent in ("builder", "helper", "macro", "tester"):
            self.assertNotIn(absent, texts["notices"])
        self.assertIn("| builder | 1.0.0 | MIT | build only | build-script (reviewed) | linux-amd64 | std |",
                      texts["inventory"])

    def test_linked_package_without_a_license_file_fails(self):
        for files in ((), ("NOTICE",)):
            with self.subTest(files=files):
                _, problems = self.generate(self.metadata(lib={"files": files}))
                self.assertIn("lib 1.0.0 is linked into the binary but has no license file", problems)

    def test_disallowed_or_missing_license_fails_even_for_build_only_packages(self):
        for license, shown in (("GPL-2.0-only", "GPL-2.0-only"), (None, "missing")):
            with self.subTest(license=license):
                _, problems = self.generate(self.metadata(helper={"license": license}))
                self.assertIn(f"helper 1.0.0: license {shown} is not allowed", problems)

    def test_license_expressions(self):
        for expression in ("MIT", "MIT/Apache-2.0", "(MIT OR Apache-2.0) AND Unicode-3.0",
                           "Apache-2.0 WITH LLVM-exception OR MIT", "MIT OR LGPL-2.1-or-later"):
            self.assertTrue(license_allowed(expression), expression)
        for expression in (None, "", "GPL-2.0-only", "MIT AND SSPL-1.0", "Apache-2.0 WITH LLVM-exception",
                           "(MIT OR Apache-2.0) AND OpenSSL", "MIT OR", "MIT Apache-2.0", "(MIT", "Apache-2.0+"):
            self.assertFalse(license_allowed(expression), expression)

    def test_build_time_code_needs_a_review_entry_for_that_version(self):
        _, problems = self.generate(self.metadata(), {"builder 0.9.0": ("old", "p", "p")})
        self.assertIn("builder 1.0.0 has build-script but no entry in BUILD_TIME_REVIEW", problems)
        self.assertIn("BUILD_TIME_REVIEW entry builder 0.9.0 matches no package", problems)

    def test_stale_or_missing_output_is_detected(self):
        path = self.root / "THIRD_PARTY.md"
        self.assertTrue(stale({path: "new\n"}))
        path.write_bytes(b"new\r\n")
        self.assertEqual(stale({path: "new\n"}), [])
        self.assertTrue(stale({path: "newer\n"}))

    def test_advisory_exceptions_need_approver_and_unexpired_date(self):
        today = datetime.date(2027, 1, 10)

        def problems(entry):
            return check_exceptions({"advisories": {"ignore": [entry]}}, today)

        good = {"id": "RUSTSEC-2000-0001", "reason": "not built; approved by Owner", "expiry": "2027-01-10"}
        self.assertEqual(problems(good), [])
        self.assertIn("expired", problems({**good, "expiry": "2027-01-09"})[0])
        for broken in ("RUSTSEC-2000-0001", {**good, "id": ""}, {**good, "reason": "not built"},
                       {**good, "reason": "; approved by Owner"}, {**good, "expiry": ""},
                       {**good, "expiry": "20270201"}, {**good, "expiry": "2027-02-30"}):
            self.assertTrue(problems(broken), broken)

    def test_lock_checksums_are_keyed_by_name_and_version(self):
        text = ('[[package]]\nname = "a"\nversion = "1.0.0"\nchecksum = "ab"\n'
                '[[package]]\nname = "local"\nversion = "2.0.0"\n')
        self.assertEqual(lock_checksums(text), {"a 1.0.0": "ab"})


class RealWorkspaceTests(unittest.TestCase):
    def test_output_is_stable_across_two_runs(self):
        # Hosts without the pinned toolchain and fetched crates skip; CI runs --check after fetching.
        try:
            first = generate_workspace()
        except (OSError, RuntimeError) as error:
            self.skipTest(f"cargo metadata is unavailable: {error}")
        self.assertEqual(first, generate_workspace())
        self.assertEqual(first[1], [])


if __name__ == "__main__":
    unittest.main()
