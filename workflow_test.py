"""Parse workflows and execute gating logic with disposable command stubs."""

import contextlib
import fnmatch
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import tomllib
import unittest
from unittest import mock
import zipfile

from scripts.check_rust_deps import TARGETS as RELEASE_TARGETS


def workflow_bash():
    if os.name == "nt":
        # Use Git for Windows' native MSYS Bash. An unqualified bash.exe can
        # launch the System32 WSL shim with a different filesystem and PATH.
        git = shutil.which("git")
        if git:
            result = subprocess.run([git, "--exec-path"], check=True, capture_output=True, text=True)
            for parent in Path(result.stdout.strip()).parents:
                bash = parent / "usr/bin/bash.exe"
                if bash.is_file():
                    return str(bash)
        return None
    return shutil.which("bash")


BASH = workflow_bash()
RELEASE_BUILD = "Build the release binary offline from the vendored sources"
BUNDLES = ("linux-amd64", "linux-arm64", "darwin-arm64", "windows-amd64", "windows-arm64")


def inline_python(step):
    return step["run"].split("<<'PY'\n", 1)[1].rsplit("\nPY", 1)[0]


def execute_step(step, directory, environment, fake):
    """Run a step's inline Python here, with `fake` in place of subprocess.run.

    Returns the exit message: None when the step succeeded."""
    out = io.TextIOWrapper(io.BytesIO(), encoding="utf-8")
    environment = {"HOME": str(directory), "USERPROFILE": str(directory)} | environment
    with mock.patch.dict(os.environ, environment, clear=True), mock.patch("subprocess.run", fake), \
            contextlib.chdir(directory), contextlib.redirect_stdout(out):
        try:
            exec(compile(inline_python(step), step["name"], "exec"), {})
        except SystemExit as exit:
            return str(exit.code)
    return None


@unittest.skipUnless(shutil.which("ruby") and BASH, "workflow parsing requires Ruby's standard YAML library and Bash")
class WorkflowPolicyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.workflows = {}
        for name in ("build-binaries", "reference-compat", "reference-notify", "rust"):
            path = Path(__file__).parent / ".github/workflows" / (name + ".yml")
            result = subprocess.run(["ruby", "-rjson", "-ryaml", "-e",
                                     "puts JSON.generate(YAML.load_file(ARGV[0]))", str(path)],
                                    check=True, capture_output=True, text=True, encoding="utf-8")
            cls.workflows[name] = json.loads(result.stdout)

    def test_privileged_jobs_do_not_execute_project_or_reference_code(self):
        jobs = self.workflows["build-binaries"]["jobs"]
        self.assertEqual(jobs["build"]["permissions"], {"contents": "read"})
        self.assertTrue({"smoke", "compatibility"} <= set(jobs["attest"]["needs"]))
        self.assertIn("attest", jobs["release"]["needs"])
        # A release-candidate tag is attested but not published.
        self.assertIn("!contains(github.ref, '-rc.')", jobs["release"]["if"])
        self.assertNotIn("-rc.", jobs["attest"]["if"])
        for name in ("attest", "release"):
            job = jobs[name]
            self.assertIn("github.event_name == 'push'", job["if"])
            for step in job["steps"]:
                self.assertNotIn("checkout", step.get("uses", ""))
                self.assertNotIn("go run", step.get("run", ""))
                self.assertNotIn("python", step.get("run", ""))
        issue = self.workflows["reference-notify"]["jobs"]["notify-failure"]
        self.assertEqual(issue["permissions"], {"issues": "write", "actions": "read"})
        self.assertIn("github.event.workflow_run.event == 'schedule'", issue["if"])
        self.assertIn("head_repository.full_name == github.repository", issue["if"])

    def test_every_release_binary_is_built_uploaded_executed_and_attested(self):
        jobs = self.workflows["build-binaries"]["jobs"]
        targets = [f"{p['goos']}/{p['goarch']}" for p in jobs["rust-build"]["strategy"]["matrix"]["platform"]]
        native = jobs["smoke"]["strategy"]["matrix"]["include"]
        self.assertCountEqual(targets, [f"{m['goos']}/{m['goarch']}" for m in native])
        self.assertEqual([m["goarch"] for m in native if m["goos"] == "darwin"], ["arm64"])
        bundles = ["lxmf-vanity-" + t.replace("/", "-") for t in targets]
        files = [b + (".exe" if b.startswith("lxmf-vanity-windows-") else "") for b in bundles]
        attestation = next(s for s in jobs["attest"]["steps"] if s.get("uses", "").startswith("actions/attest@"))
        self.assertCountEqual([*(f"artifacts/{b}/{f}" for b, f in zip(bundles, files)), "release/lxmf-vanity-*.zip"],
                              attestation["with"]["subject-path"].split())

    def test_main_never_builds_or_releases_go_binaries(self):
        # Go v1 binaries are built, attested and released only from the release/v1 branch.
        workflow = self.workflows["build-binaries"]
        text = (Path(__file__).parent / ".github/workflows/build-binaries.yml").read_text(encoding="utf-8")
        for forbidden in ("upload-binary", "build-all", "make build", "go build", "go version -m",
                          "govulncheck", "rust-candidate", "setup-go", "go test", "make ", "GOTOOLCHAIN"):
            self.assertNotIn(forbidden, text)
        self.assertFalse((Path(__file__).parent / ".github/actions/upload-binary").exists())
        uploads = [s for s in workflow["jobs"]["build"]["steps"] if "upload-artifact" in s.get("uses", "")]
        self.assertEqual([s["with"]["name"] for s in uploads], ["release-notes"])
        for name in ("attest", "release"):
            self.assertNotIn("setup-go", json.dumps(workflow["jobs"][name]))

    def test_rust_workflow_is_read_only_pinned_and_runs_on_every_native_runner(self):
        workflow = self.workflows["rust"]
        job = workflow["jobs"]["check"]
        self.assertEqual(workflow["permissions"], {"contents": "read"})
        # Ruby's YAML reads the key `on` as the boolean true.
        triggers = workflow.get("on") or workflow["true"]
        self.assertEqual(set(triggers), {"push", "pull_request", "workflow_dispatch"})
        # A branch push with an open pull request would otherwise run every job twice.
        self.assertEqual(triggers["push"], {"branches": ["main"]})
        self.assertEqual(set(workflow["jobs"]), {"check", "fallback-backends", "supply-chain"})
        native = {m["runner"] for m in self.workflows["build-binaries"]["jobs"]["smoke"]["strategy"]["matrix"]["include"]}
        self.assertEqual(set(job["strategy"]["matrix"]["runner"]), native)
        for step in job["steps"]:
            self.assertRegex(step.get("uses", "x/y@" + "0" * 40), r"^[\w.-]+/[\w.-]+@[0-9a-f]{40}$")
            self.assertNotIn("cache", step.get("uses", "") + str(step.get("with", {})))
        self.assertNotIn("secrets.", (Path(__file__).parent / ".github/workflows/rust.yml").read_text())
        channel = tomllib.loads((Path(__file__).parent / "rust/rust-toolchain.toml").read_text())["toolchain"]["channel"]
        self.assertEqual(workflow["env"]["RUSTUP_TOOLCHAIN"], channel)
        commands = "\n".join(step.get("run", "") for step in job["steps"])
        for required in ("rustup toolchain install", "cargo fmt --all --check",
                         "cargo clippy --workspace --all-targets --locked -- -D warnings",
                         "cargo test --workspace --locked", "scripts/check_rust_deps.py",
                         "-m unittest check_rust_deps_test"):
            self.assertIn(required, commands)

    def test_supply_chain_job_is_read_only_pinned_and_secretless(self):
        workflow = self.workflows["rust"]
        job = workflow["jobs"]["supply-chain"]
        self.assertEqual(job["permissions"], {"contents": "read"})
        self.assertNotIn("if", job)
        for forbidden in ("secrets.", "token", "actions/cache", "pull_request_target", "cargo install"):
            self.assertNotIn(forbidden, json.dumps(job))
        # Only actions that the other Rust jobs already pin.
        reviewed = {s["uses"] for s in workflow["jobs"]["check"]["steps"] if "uses" in s}
        for step in job["steps"]:
            self.assertNotIn("if", step)
            self.assertNotIn("continue-on-error", step)
            if "uses" in step:
                self.assertIn(step["uses"], reviewed)
                self.assertNotIn("cache", str(step.get("with", {})))
        self.assertIs(job["steps"][0]["with"]["persist-credentials"], False)
        names = [s.get("name", "") for s in job["steps"]]
        order = [next(i for i, name in enumerate(names) if name.startswith(prefix))
                 for prefix in ("Fetch the locked", "Test the third-party", "Check the inventory",
                                "Download the pinned cargo-deny", "Check RustSec")]
        self.assertEqual(order, sorted(order))
        runs = [job["steps"][i]["run"] for i in order]
        self.assertEqual(runs[0], "cargo fetch --locked")
        self.assertEqual(runs[1], "python -m unittest rust_inventory_test")
        self.assertEqual(runs[2], "python scripts/rust_inventory.py --check")
        self.assertIn('"$RUNNER_TEMP/cargo-deny/cargo-deny" --locked check -D index-failure '
                      '-D index-cache-load-failure advisories || status=$?', runs[4])
        self.assertIn('exit "$status"', runs[4])
        # The workflow runs the release that rust/deny.toml records.
        record = (Path(__file__).parent / "rust/deny.toml").read_text(encoding="utf-8")
        env = job["env"]
        self.assertIn(f"{env['CARGO_DENY_SHA256']}  cargo-deny-{env['CARGO_DENY_VERSION']}"
                      "-x86_64-unknown-linux-musl.tar.gz", record)
        self.assertEqual(env["CARGO_DENY_URL"], "https://github.com/EmbarkStudios/cargo-deny/releases/download")

    def test_fallback_backend_job_is_read_only_pinned_secretless_and_the_only_override(self):
        workflow = self.workflows["rust"]
        job = workflow["jobs"]["fallback-backends"]
        self.assertEqual(job["permissions"], {"contents": "read"})
        self.assertNotIn("if", job)
        for forbidden in ("secrets.", "token", "actions/cache", "pull_request_target", "cargo install"):
            self.assertNotIn(forbidden, json.dumps(job))
        reviewed = {s["uses"] for s in workflow["jobs"]["check"]["steps"] if "uses" in s}
        for step in job["steps"]:
            self.assertNotIn("if", step)
            self.assertNotIn("continue-on-error", step)
            self.assertNotIn("env", step)
            if "uses" in step:
                self.assertIn(step["uses"], reviewed)
                self.assertNotIn("cache", str(step.get("with", {})))
        self.assertIs(job["steps"][0]["with"]["persist-credentials"], False)
        self.assertEqual(job["env"], {
            "RUSTFLAGS": '--cfg curve25519_dalek_backend="serial" --cfg sha2_backend="soft"',
            "LXMF_VANITY_ALLOW_BACKEND_OVERRIDE": "1"})
        commands = [s.get("run", "") for s in job["steps"]]
        self.assertIn("cargo test --workspace --locked --no-fail-fast", commands)
        self.assertIn("python scripts/check_rust_deps.py", commands)
        # No other job, in any workflow, may override a backend or pass the variable.
        # The release build names the variable only to refuse it, and sets its own RUSTFLAGS;
        # test_release_build_refuses_the_override_and_adds_only_the_allowed_flags executes that step.
        for name, other in self.workflows.items():
            rest = {k: v for k, v in other.items() if k != "jobs"}
            rest["jobs"] = {k: v for k, v in other["jobs"].items() if (name, k) != ("rust", "fallback-backends")}
            if name == "build-binaries":
                build = rest["jobs"]["rust-build"]
                steps = [s for s in build["steps"] if s.get("name") != RELEASE_BUILD]
                self.assertEqual(len(steps), len(build["steps"]) - 1)
                rest["jobs"]["rust-build"] = build | {"steps": steps}
            for forbidden in ("LXMF_VANITY_ALLOW_BACKEND_OVERRIDE", "RUSTFLAGS"):
                self.assertNotIn(forbidden, json.dumps(rest), name)

    def test_cargo_deny_is_unpacked_only_when_its_sha256_matches(self):
        job = self.workflows["rust"]["jobs"]["supply-chain"]
        step = next(s for s in job["steps"] if s.get("name", "").startswith("Download the pinned cargo-deny"))
        for tool in ("curl", "sha256sum", "tar"):
            if subprocess.run([BASH, "-c", f"command -v {tool}"], capture_output=True).returncode:
                self.skipTest(f"requires {tool}")
        name = "cargo-deny-9.9.9-x86_64-unknown-linux-musl"
        with tempfile.TemporaryDirectory() as directory:
            release = Path(directory, "releases/9.9.9")
            release.mkdir(parents=True)
            with tarfile.open(release / f"{name}.tar.gz", "w:gz") as archive:
                member = tarfile.TarInfo(f"{name}/cargo-deny")
                member.size, member.mode = 4, 0o755
                archive.addfile(member, io.BytesIO(b"stub"))
            good = hashlib.sha256((release / f"{name}.tar.gz").read_bytes()).hexdigest()
            for attempt, (digest, passes) in enumerate(((good, True), ("0" * 64, False), ("", False))):
                with self.subTest(digest=digest):
                    temp = Path(directory, f"runner{attempt}")
                    temp.mkdir()
                    env = dict(os.environ, RUNNER_TEMP=temp.as_posix(), CARGO_DENY_VERSION="9.9.9",
                               CARGO_DENY_SHA256=digest, CARGO_DENY_URL=release.parent.as_uri())
                    result = subprocess.run([BASH, "-c", step["run"]], cwd=directory, env=env,
                                            capture_output=True, text=True, timeout=60)
                    self.assertEqual(result.returncode == 0, passes, result.stderr)
                    self.assertEqual((temp / "cargo-deny/cargo-deny").is_file(), passes)

    def test_main_accepts_only_v2_or_later_release_tags(self):
        # A v0 or v1 tag on a main commit must fail before anything is built: Go v1 releases come
        # only from release/v1, whose own workflow builds the Go binaries.
        step = next(s for s in self.workflows["build-binaries"]["jobs"]["build"]["steps"] if s.get("id") == "version")
        for ref_type, name, expected in (
                ("tag", "v2.0.0", "v2.0.0"), ("tag", "v2.0.0-rc.1", "v2.0.0-rc.1"), ("tag", "v2.10.3", "v2.10.3"),
                ("tag", "v10.0.0", "v10.0.0"), ("tag", "v1.0.1", None), ("tag", "v1.2.0-rc.1", None),
                ("tag", "v0.9.0", None), ("tag", "v02.0.0", None), ("tag", "v2.0", None), ("tag", "v2.0.0-beta", None),
                ("branch", "main", "main-0123456789ab")):
            with self.subTest(name=name), tempfile.TemporaryDirectory() as directory:
                output = Path(directory, "output")
                result = self.run_script(step["run"], directory, REF_TYPE=ref_type, REF_NAME=name,
                                         COMMIT="0123456789abcdef", GITHUB_OUTPUT=str(output))
                self.assertEqual(result.returncode == 0, expected is not None, result.stdout)
                self.assertEqual(output.read_text() if output.exists() else None,
                                 expected and f"version={expected}\n")

    def test_release_publishes_only_the_archives_their_checksums_and_the_signature(self):
        jobs = self.workflows["build-binaries"]["jobs"]
        notes = next(s for s in jobs["build"]["steps"] if s.get("with", {}).get("name") == "release-notes")
        self.assertEqual((notes["with"]["path"], notes["with"]["if-no-files-found"]),
                         ("release-notes/RELEASE_NOTES.md", "error"))
        job = jobs["release"]
        self.assertEqual(job["permissions"], {"contents": "write"})
        self.assertEqual(job["needs"], ["build", "attest"])
        self.assertEqual(job["steps"][0]["with"], {"name": "release-files", "path": "release"})
        self.assertEqual(job["steps"][1]["with"], {"name": "release-notes", "path": "notes"})
        step = job["steps"][-1]
        self.assertEqual(step["working-directory"], "release")
        if subprocess.run([BASH, "-c", "command -v sha256sum && command -v find"], capture_output=True).returncode:
            self.skipTest("requires sha256sum and find")
        archives = [f"lxmf-vanity-v9.9.9-{n}.zip" for n in BUNDLES]
        for broken, passes in ((None, True), ("digest", False), ("signature", False), ("extra", False),
                               ("notes", False)):
            with self.subTest(broken=broken), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                (root / "release").mkdir()
                (root / "notes").mkdir()
                (root / "notes/RELEASE_NOTES.md").write_text("" if broken == "notes" else "## Changed\n")
                lines = []
                for index, name in enumerate(archives):
                    (root / "release" / name).write_bytes(name.encode())
                    digest = "0" * 64 if broken == "digest" and index == 0 else hashlib.sha256(name.encode()).hexdigest()
                    lines.append(f"{digest}  {name}\n")
                (root / "release/SHA256SUMS").write_text("".join(lines))
                if broken != "signature":
                    (root / "release/SHA256SUMS.sigstore.json").write_text("{}")
                if broken == "extra":
                    (root / "release/lxmf-vanity-linux-amd64.LICENSE").write_text("license")
                (root / "bin").mkdir()
                (root / "bin/gh").write_text('#!/bin/sh\nprintf "%s\\n" "$*" >> "$CALLS"\n', newline="\n")
                (root / "bin/gh").chmod(0o700)
                result = self.run_script('export PATH="$BIN:$PATH"\n' + step["run"], root / "release",
                                         BIN=str(root / "bin"), CALLS=str(root / "calls"), RELEASE_TAG="v9.9.9",
                                         RELEASE_COMMIT="0123abc")
                self.assertEqual(result.returncode == 0, passes, result.stdout + result.stderr)
                if not passes:
                    self.assertFalse((root / "calls").exists())
                    continue
                call, = (root / "calls").read_text().splitlines()
                prefix = ("release create v9.9.9 --verify-tag --target 0123abc --title v9.9.9 "
                          "--notes-file ../notes/RELEASE_NOTES.md --latest ")
                self.assertTrue(call.startswith(prefix), call)
                self.assertEqual(sorted(call.removeprefix(prefix).split()),
                                 sorted(f"./{n}" for n in (*archives, "SHA256SUMS", "SHA256SUMS.sigstore.json")))

    def test_release_notes_are_the_versions_changelog_section_and_how_to_verify(self):
        step = next(s for s in self.workflows["build-binaries"]["jobs"]["build"]["steps"]
                    if s.get("name") == "Write the release notes")
        changelog = "# Changelog\n\n## Unreleased\n\n- next\n\n## v9.9.9\n\n### Fixed\n\n- this one\n\n## v9.9.8\n\n- old\n"
        for version, text, expected in (
                ("v9.9.9", changelog, "- this one"), ("v9.9.9-rc.1", changelog, "- this one"),
                ("v9.9.10-rc.1", changelog, "- next"), ("main-0123456789ab", changelog, "- next"),
                ("v9.9.10", changelog, None), ("v9.9.9", changelog.replace("### Fixed\n\n- this one", ""), None)):
            with self.subTest(version=version), tempfile.TemporaryDirectory() as directory:
                Path(directory, "CHANGELOG.md").write_text(text)
                failure = execute_step(step, Path(directory), {"VERSION": version, "REPOSITORY": "owner/repo"},
                                       subprocess.run)
                self.assertEqual(failure is None, expected is not None, failure)
                if expected is None:
                    continue
                notes = Path(directory, "release-notes/RELEASE_NOTES.md").read_text()
                self.assertIn(expected, notes.split("## Verify the download")[0])
                self.assertNotIn("- old", notes)
                for fact in ("gh attestation verify SHA256SUMS --bundle SHA256SUMS.sigstore.json --repo owner/repo "
                             f"--source-ref refs/tags/{version}", "sha256sum --ignore-missing -c SHA256SUMS",
                             f"gh release verify {version} --repo owner/repo",
                             f"https://github.com/owner/repo/blob/{version}/rust/DEVIATIONS.md"):
                    self.assertIn(fact, notes)
                self.assertNotIn("\n ", notes)

    def test_python_tooling_tests_run_on_linux_macos_and_windows(self):
        job = self.workflows["build-binaries"]["jobs"]["smoke"]
        tooling = [m["goos"] for m in job["strategy"]["matrix"]["include"] if m.get("platform_tests")]
        self.assertCountEqual(tooling, ["linux", "darwin", "windows"])
        step = next(s for s in job["steps"] if s.get("name") == "Python tooling tests")
        self.assertEqual(step["if"], "matrix.platform_tests")
        self.assertIn("python -m unittest discover -p '*_test.py'", step["run"])
        self.assertNotIn("continue-on-error", step)

    def test_smoke_compares_with_the_pinned_bytes_and_every_action_is_pinned(self):
        workflow = self.workflows["build-binaries"]
        smoke = workflow["jobs"]["smoke"]
        # Differential mode checks the reference against every case too, so no job runs it alone.
        self.assertNotIn("pinned-reference", workflow["jobs"])
        self.assertEqual(smoke["permissions"], {"contents": "read"})
        for forbidden in ("secrets.", "token", "actions/cache", "go run", "pull_request_target"):
            self.assertNotIn(forbidden, json.dumps(smoke))
        self.assertEqual(smoke["env"]["RELEASE_URL"], "https://github.com/${{ github.repository }}/releases/download")
        for name in workflow["jobs"].keys() - {"compatibility"}:
            for step in workflow["jobs"][name]["steps"]:
                uses = step.get("uses", "./")
                self.assertTrue(uses.startswith("./") or re.fullmatch(r"[\w./-]+@[0-9a-f]{40}", uses), uses)
        download = self.pinned_step("Download the pinned")
        self.assertEqual(download["id"], "download")
        self.assertEqual(download["if"], "${{ !cancelled() }}")

    def release_step(self, job, name):
        return next(s for s in self.workflows["build-binaries"]["jobs"][job]["steps"]
                    if s.get("name", "").startswith(name))

    def test_rust_release_jobs_are_read_only_pinned_and_secretless(self):
        jobs = self.workflows["build-binaries"]["jobs"]
        channel = tomllib.loads((Path(__file__).parent / "rust/rust-toolchain.toml").read_text())["toolchain"]
        self.assertCountEqual(channel["targets"], RELEASE_TARGETS)
        for name in ("advisories", "rust-build", "rust-reproduce", "smoke"):
            job = jobs[name]
            with self.subTest(job=name):
                self.assertEqual(job["permissions"], {"contents": "read"})
                # Every push, which is all that attestation runs on, executes each of these jobs.
                self.assertIn(job.get("if", "github.event_name == 'push'"), ["github.event_name == 'push'"])
                for forbidden in ("secrets.", "token", "actions/cache", "pull_request_target", "cargo install",
                                  "continue-on-error", "go run"):
                    self.assertNotIn(forbidden, json.dumps(job))
                for step in job["steps"]:
                    self.assertRegex(step.get("uses", "x/y@" + "0" * 40), r"^[\w.-]+/[\w.-]+@[0-9a-f]{40}$")
                    self.assertNotIn("cache", step.get("uses", "") + str(step.get("with", {})))
                    if step.get("uses", "").startswith("actions/checkout@"):
                        self.assertIs(step["with"]["persist-credentials"], False)
                if "RUSTUP_TOOLCHAIN" in job.get("env", {}):
                    self.assertEqual(job["env"]["RUSTUP_TOOLCHAIN"], channel["channel"])
        for name in ("advisories", "rust-build"):
            self.assertEqual(jobs[name]["env"]["RUSTUP_TOOLCHAIN"], channel["channel"])

    def test_every_rust_target_is_built_twice_executed_and_inspected_on_its_native_runner(self):
        jobs = self.workflows["build-binaries"]["jobs"]
        matrix = jobs["rust-build"]["strategy"]["matrix"]
        self.assertEqual(matrix["copy"], ["release", "rebuild"])
        platforms = matrix["platform"]
        self.assertCountEqual([m["target"] for m in platforms], RELEASE_TARGETS)
        # Only pull requests leave a build out: the macOS rebuild. The entry must equal its platform.
        condition, excluded, otherwise = re.fullmatch(
            r"\$\{\{ fromJSON\((.+) && '(.+)' \|\| '(.+)'\) \}\}", matrix["exclude"]).groups()
        self.assertEqual((condition, json.loads(otherwise)), ("github.event_name == 'pull_request'", []))
        self.assertEqual(json.loads(excluded), [{"copy": "rebuild", "platform": next(
            m for m in platforms if m["goos"] == "darwin")}])
        native = [(m["goos"], m["goarch"], m["runner"]) for m in jobs["smoke"]["strategy"]["matrix"]["include"]]
        self.assertEqual([(m["goos"], m["goarch"], m["runner"]) for m in platforms], native)
        smoke = jobs["smoke"]["strategy"]["matrix"]["include"]
        self.assertEqual([{k: v for k, v in m.items() if k != "platform_tests"} for m in smoke], platforms)
        names = [s.get("name", "") for s in jobs["rust-build"]["steps"]]
        order = [next(i for i, name in enumerate(names) if name.startswith(prefix)) for prefix in
                 ("Vendor the locked", "Check the vendored", "Check the third-party", RELEASE_BUILD, "Assemble")]
        self.assertEqual(order, sorted(order))
        self.assertIn("cargo vendor --locked", jobs["rust-build"]["steps"][order[0]]["run"])
        inventory = jobs["rust-build"]["steps"][order[2]]
        self.assertEqual(inventory["run"], "python ../scripts/rust_inventory.py --check")
        upload = jobs["rust-build"]["steps"][-1]
        self.assertTrue(upload["uses"].startswith("actions/upload-artifact@"))
        self.assertEqual((upload["with"]["path"], upload["with"]["if-no-files-found"]), ("bundle", "error"))
        # The release copy carries the standard bundle name; the rebuild never matches "lxmf-vanity-*".
        self.assertEqual(upload["with"]["name"],
                         "${{ matrix.copy == 'release' && 'lxmf-vanity' || 'rebuild-lxmf-vanity' }}"
                         "-${{ matrix.platform.goos }}-${{ matrix.platform.goarch }}")

        steps = jobs["smoke"]["steps"]
        download = next(s for s in steps if s.get("uses", "").startswith("actions/download-artifact@"))
        self.assertEqual(download["with"]["name"], "lxmf-vanity-${{ matrix.goos }}-${{ matrix.goarch }}")
        verify = next(i for i, s in enumerate(steps) if s.get("id") == "verify")
        self.assertEqual(steps[verify]["run"], "python scripts/smoke_artifact.py --directory artifact")
        inspection = self.release_step("smoke", "Inspect the linkage")
        self.assertIn('scripts/inspect_binary.py --target "$TRIPLE" "artifact/', inspection["run"])
        reference = self.release_step("smoke", "Download the pinned release asset")
        self.assertEqual(reference["run"], self.pinned_step("Download the pinned")["run"])
        conformance = [s for s in steps if "conformance/run.py" in s.get("run", "")]
        self.assertEqual(len(conformance), 4)
        for step, differential, tag in zip(conformance, (False, False, True, True),
                                           ("--exclude-tag slow", "--tag slow") * 2, strict=True):
            self.assertGreater(steps.index(step), verify)
            self.assertIn("steps.verify.outcome == 'success'", step["if"])
            self.assertIn('--binary "artifact/lxmf-vanity-$TARGET_OS-$TARGET_ARCH$suffix"', step["run"])
            self.assertIn(tag, step["run"])
            self.assertEqual('--reference "pinned/lxmf-vanity-' in step["run"], differential)
            self.assertEqual("steps.download.outcome == 'success'" in step["if"], differential)
        for step in steps:
            if step.get("name") != "Python tooling tests":
                self.assertNotIn("matrix", step.get("if", ""))
            self.assertNotIn("cargo", step.get("run", ""))
        self.assertTrue(steps[-1]["with"]["name"].startswith("conformance-"))
        self.assertEqual(steps[-1]["with"]["path"], "conformance-rust-*.json")

    def test_release_build_refuses_the_override_and_adds_only_the_allowed_flags(self):
        step = self.release_step("rust-build", RELEASE_BUILD)
        calls = []

        def cargo(command, env=None, **options):
            if command == ["rustc", "--print", "sysroot"]:
                return subprocess.CompletedProcess(command, 0, "/sysroot\n")
            calls.append((command, env))
            return subprocess.CompletedProcess(command, 0, b'"linker" "-o" "lxmf-vanity"\n')

        objects = Path("/sysroot/lib/rustlib/aarch64-unknown-linux-musl/lib/self-contained")
        # Static PIE for arm64 musl, as rustc links x86-64 musl by itself.
        arm64_musl = ["-Clinker=rust-lld", "-Clink-self-contained=no", f"-Lnative={objects}"] + [
            f"-Clink-arg={argument}" for argument in (
                "--fix-cortex-a53-843419", "-pie", "--no-dynamic-linker", "-ztext", objects / "rcrt1.o",
                objects / "crti.o", objects / "crtbeginS.o", objects / "crtendS.o", objects / "crtn.o")]
        extra = {"x86_64-unknown-linux-musl": ["-Clinker=rust-lld"],
                 "aarch64-unknown-linux-musl": arm64_musl,
                 "aarch64-apple-darwin": [],
                 "x86_64-pc-windows-msvc": ["-Ctarget-feature=+crt-static", "-Clink-arg=/Brepro"],
                 "aarch64-pc-windows-msvc": ["-Ctarget-feature=+crt-static", "-Clink-arg=/Brepro"]}
        for triple in RELEASE_TARGETS:
            with self.subTest(triple=triple), tempfile.TemporaryDirectory() as directory:
                root = Path(directory).resolve() / "rust"
                root.mkdir()
                environment = {"TRIPLE": triple, "VERSION": "v9.9.9-rc.1", "CARGO_HOME": "/home/cargo",
                               "RUSTUP_HOME": "/home/rustup", "RUSTFLAGS": "-Ctarget-cpu=native"}
                # An empty value counts as set: nothing may reach the build script.
                for value in ("1", ""):
                    calls.clear()
                    failure = execute_step(step, root, environment | {"LXMF_VANITY_ALLOW_BACKEND_OVERRIDE": value},
                                           cargo)
                    self.assertIn("must be unset", failure)
                    self.assertEqual(calls, [])
                self.assertIsNone(execute_step(step, root, environment, cargo))
                (command, passed), = calls
                self.assertEqual(command, ["cargo", "build", "--release", "--locked", "--offline", "--target", triple,
                                           "-p", "lxmf-vanity-cli"])
                # CARGO_ENCODED_RUSTFLAGS replaces every other source of flags.
                self.assertEqual(passed["CARGO_ENCODED_RUSTFLAGS"].split("\x1f"),
                                 [f"--remap-path-prefix={root.parent}=/src", "--remap-path-prefix=/home/cargo=/cargo",
                                  "--remap-path-prefix=/home/rustup=/rustup", *extra[triple], "--print=link-args"])
                self.assertEqual(passed["LXMF_VANITY_VERSION"], "v9.9.9-rc.1")
                self.assertEqual(passed.get("MACOSX_DEPLOYMENT_TARGET"),
                                 "13.0" if triple == "aarch64-apple-darwin" else None)
                self.assertIn(b'"linker"', (root / "link-args.txt").read_bytes())
        with tempfile.TemporaryDirectory() as directory:
            self.assertIn("VERSION is empty", execute_step(step, directory, {"TRIPLE": RELEASE_TARGETS[0]}, cargo))

    def test_vendored_sources_must_match_cargo_lock(self):
        step = self.release_step("rust-build", "Check the vendored sources")
        content = b"fn main() {}\n"

        def build(root, package="aa", recorded=None, extra=None, directory="demo-1.0.0"):
            (root / "Cargo.lock").write_text('[[package]]\nname = "local"\nversion = "1"\n\n'
                                             '[[package]]\nname = "demo"\nversion = "1.0.0"\nchecksum = "aa"\n')
            crate = root / "vendor" / directory / "src"
            crate.mkdir(parents=True)
            (crate / "lib.rs").write_bytes(content)
            if extra:
                (crate / extra).write_bytes(content)
            files = {"src/lib.rs": recorded or hashlib.sha256(content).hexdigest()}
            (crate.parent / ".cargo-checksum.json").write_text(json.dumps({"package": package, "files": files}))

        for change, passes in (({}, True), ({"package": "bb"}, False), ({"recorded": "0" * 64}, False),
                               ({"extra": "added.rs"}, False), ({"directory": "other-1.0.0"}, False)):
            with self.subTest(change=change), tempfile.TemporaryDirectory() as directory:
                build(Path(directory), **change)
                failure = execute_step(step, directory, {}, None)
                self.assertEqual(failure is None, passes, failure)

    def test_rust_bundle_has_the_binary_its_digest_and_every_license_notice(self):
        step = self.release_step("rust-build", "Assemble the bundle")
        quoted = ("Copyright &#169; 2005-2020 Rich Felker, et al.\n\nThe musl libc COPYRIGHT file also includes a "
                  "notice: licensed under\nextremely permissive terms.\n")
        for target_os, triple, musl_page, passes in (
                ("linux", "x86_64-unknown-linux-musl", quoted, True),
                ("linux", "x86_64-unknown-linux-musl", "no notice here", False),
                ("windows", "x86_64-pc-windows-msvc", "", True)):
            with self.subTest(target_os=target_os, passes=passes), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                rust, suffix = root / "rust", ".exe" if target_os == "windows" else ""
                documents = root / "sysroot/share/doc/rust"
                (documents / "licenses").mkdir(parents=True)
                (documents / "COPYRIGHT-library.html").write_bytes(b"std notices\n")
                (documents / "COPYRIGHT.html").write_text(musl_page, encoding="utf-8")
                for license in ("Apache-2.0", "LLVM-exception", "Unicode-3.0", "BSD-2-Clause"):
                    (documents / f"licenses/{license}.txt").write_text(f"{license} terms\n")
                (documents / "licenses/MIT.txt").write_text("MIT License\n\nCopyright (c) <year>\n\n"
                                                            "Permission is hereby granted, free of charge.\n")
                objects = root / "sysroot/lib/rustlib" / triple / "lib/self-contained"
                objects.mkdir(parents=True)
                (objects / "libc.a").write_bytes(b"musl")
                built = rust / "target" / triple / "release"
                built.mkdir(parents=True)
                (built / f"lxmf-vanity{suffix}").write_bytes(b"binary bytes")
                # A Windows checkout: the bundle and the recorded hashes use LF.
                (root / "LICENSE").write_bytes(b"license\r\n")
                (rust / "THIRD_PARTY_LICENSES.txt").write_bytes(b"third party\r\n")
                (rust / "THIRD_PARTY.md").write_bytes(b"inventory\r\n")
                (rust / "Cargo.toml").write_text('[profile.release]\npanic = "abort"\n')
                (rust / "Cargo.lock").write_bytes(b"lock\r\n")
                (rust / "rustflags.txt").write_text("--flag-used\n")
                (rust / "link-args.txt").write_text('"the-linker"\n')

                def tool(command, **options):
                    if command[:3] == ("rustc", "--print", "sysroot"):
                        output = str(root / "sysroot")
                    elif command[:2] == ("rustc", "-vV"):
                        output = "rustc 1.0\nhost: host-triple"
                    else:
                        output = "output of " + " ".join(command[1:])
                    return subprocess.CompletedProcess(command, 0, output, "")

                environment = {"TRIPLE": triple, "TARGET_OS": target_os, "TARGET_ARCH": "amd64",
                               "VERSION": "v9.9.9", "GITHUB_SHA": "0123abc"}
                failure = execute_step(step, rust, environment, tool)
                self.assertEqual(failure is None, passes, failure)
                if not passes:
                    continue
                name = f"lxmf-vanity-{target_os}-amd64{suffix}"
                bundle = root / "bundle"
                # Every file starts with the binary's name, so bundles unpacked together never collide.
                expected = {name, *(f"{name}.{file}" for file in (
                    "sha256", "build-info.txt", "LICENSE", "THIRD_PARTY_LICENSES.txt", "RUST_STD_COPYRIGHT.html",
                    "RUST_STD_LICENSES.txt"))}
                stem = f"lxmf-vanity-v9.9.9-{target_os}-amd64"
                expected.add(f"{stem}.zip")
                if target_os == "linux":
                    expected.add(f"{name}.MUSL_NOTICE.txt")
                    notice = (bundle / f"{name}.MUSL_NOTICE.txt").read_text(encoding="utf-8")
                    for text in ("Copyright © 2005-2020 Rich Felker, et al.", "Permission is hereby granted",
                                 "extremely permissive terms."):
                        self.assertIn(text, notice)
                    self.assertNotIn("<year>", notice)
                self.assertEqual({p.name for p in bundle.iterdir()}, expected)
                digest = hashlib.sha256(b"binary bytes").hexdigest()
                self.assertEqual((bundle / f"{name}.sha256").read_bytes(), f"{digest}  {name}\n".encode())
                self.assertEqual((bundle / f"{name}.LICENSE").read_bytes(), b"license\n")
                self.assertEqual((bundle / f"{name}.THIRD_PARTY_LICENSES.txt").read_bytes(), b"third party\n")
                self.assertEqual((bundle / f"{name}.RUST_STD_COPYRIGHT.html").read_bytes(), b"std notices\n")
                self.assertIn("LLVM-exception terms", (bundle / f"{name}.RUST_STD_LICENSES.txt").read_text())
                information = (bundle / f"{name}.build-info.txt").read_text(encoding="utf-8")
                for fact in (digest, "0123abc", "v9.9.9", "rustc 1.0", triple, "--flag-used", '"the-linker"',
                             "Cargo.lock sha256: " + hashlib.sha256(b"lock\n").hexdigest(),
                             "rust/THIRD_PARTY.md sha256: " + hashlib.sha256(b"inventory\n").hexdigest(),
                             "output of ../scripts/inspect_binary.py --target " + triple):
                    self.assertIn(fact, information)
                with zipfile.ZipFile(bundle / f"{stem}.zip") as packed:
                    members = {i.filename: i for i in packed.infolist()}
                    command = f"{stem}/lxmf-vanity{suffix}"
                    self.assertEqual(set(members), {command} | {
                        f"{stem}/{p.name.removeprefix(name + '.')}" for p in bundle.iterdir()
                        if p.name not in (name, f"{name}.sha256", f"{stem}.zip")})
                    self.assertEqual(packed.read(command), b"binary bytes")
                    self.assertEqual(members[command].external_attr >> 16, 0o100755)
                    self.assertEqual(packed.read(f"{stem}/LICENSE"), b"license\n")
                    for info in members.values():
                        self.assertEqual(info.date_time, (1980, 1, 1, 0, 0, 0))
                        if info.filename != command:
                            self.assertEqual(info.external_attr >> 16, 0o100644)
                first = (bundle / f"{stem}.zip").read_bytes()
                shutil.rmtree(bundle)
                self.assertIsNone(execute_step(step, rust, environment, tool))
                self.assertEqual((bundle / f"{stem}.zip").read_bytes(), first, "the archive is not reproducible")

    def bundles(self, root, copy, content=b"same"):
        for name in BUNDLES:
            file = f"lxmf-vanity-{name}" + (".exe" if name.startswith("windows") else "")
            bundle = Path(root, copy, ("rebuild-" if copy == "rebuild" else "") + f"lxmf-vanity-{name}")
            bundle.mkdir(parents=True, exist_ok=True)
            (bundle / file).write_bytes(content)

    def run_script(self, script, root, **env):
        return subprocess.run([BASH, "-c", script], cwd=root, env=dict(os.environ, **env), capture_output=True,
                              text=True, timeout=60)

    def test_reproducibility_fails_only_for_linux_x86_64_and_records_every_target(self):
        job = self.workflows["build-binaries"]["jobs"]["rust-reproduce"]
        self.assertEqual(job["needs"], "rust-build")
        for step in job["steps"]:
            self.assertNotIn("checkout", step.get("uses", ""))
            self.assertNotIn("python", step.get("run", ""))
        self.assertEqual([(s["with"]["pattern"], s["with"]["path"]) for s in job["steps"][:2]],
                         [("lxmf-vanity-*", "release"), ("rebuild-lxmf-vanity-*", "rebuild")])
        script = job["steps"][-1]["run"]
        if subprocess.run([BASH, "-c", "command -v sha256sum && command -v cmp"], capture_output=True).returncode:
            self.skipTest("requires sha256sum and cmp")
        for changed, passes in ((None, True), ("linux-amd64", False), ("linux-arm64", True),
                                ("windows-arm64.exe", True)):
            with self.subTest(changed=changed), tempfile.TemporaryDirectory() as directory:
                self.bundles(directory, "release")
                self.bundles(directory, "rebuild")
                if changed:
                    bundle = changed.removesuffix(".exe")
                    Path(directory, f"rebuild/rebuild-lxmf-vanity-{bundle}/lxmf-vanity-{changed}").write_bytes(b"x")
                result = self.run_script(script, directory, GITHUB_STEP_SUMMARY="summary", GITHUB_EVENT_NAME="push")
                self.assertEqual(result.returncode == 0, passes, result.stdout + result.stderr)
                summary = Path(directory, "summary").read_text()
                self.assertEqual(summary.count("\n"), 5)
                self.assertEqual(summary.count("NOT reproducible"), 1 if changed else 0)
        # A missing rebuild fails, except the macOS one that pull requests do not make.
        for missing, event, passes in (("darwin-arm64", "pull_request", True), ("darwin-arm64", "push", False),
                                       ("linux-arm64", "pull_request", False)):
            with self.subTest(missing=missing, event=event), tempfile.TemporaryDirectory() as directory:
                self.bundles(directory, "release")
                self.bundles(directory, "rebuild")
                shutil.rmtree(Path(directory, f"rebuild/rebuild-lxmf-vanity-{missing}"))
                result = self.run_script(script, directory, GITHUB_STEP_SUMMARY="summary", GITHUB_EVENT_NAME=event)
                self.assertEqual(result.returncode == 0, passes, result.stdout + result.stderr)

    def test_attestation_waits_for_every_check_and_the_advisories_of_the_commit(self):
        jobs = self.workflows["build-binaries"]["jobs"]
        supply = self.workflows["rust"]["jobs"]["supply-chain"]
        advisories = jobs["advisories"]
        # Pull requests get the same scan from rust.yml's supply-chain job.
        self.assertEqual(advisories["if"], "github.event_name == 'push'")
        for key in ("CARGO_DENY_VERSION", "CARGO_DENY_SHA256", "CARGO_DENY_URL"):
            self.assertEqual(advisories["env"][key], supply["env"][key])
        # Byte for byte the steps of the supply-chain job, which the tests above check.
        for prefix in ("Fetch the locked", "Download the pinned cargo-deny", "Check RustSec"):
            expected = next(s for s in supply["steps"] if s.get("name", "").startswith(prefix))
            self.assertEqual(self.release_step("advisories", prefix), expected)
        self.assertNotIn("ref", advisories["steps"][0]["with"])
        self.assertIn("attest", jobs["release"]["needs"])

        job = jobs["attest"]
        self.assertCountEqual(job["needs"], ["rust-build", "rust-reproduce", "smoke", "compatibility", "advisories"])
        self.assertEqual(job["if"], "github.event_name == 'push' && (github.ref == 'refs/heads/main' || "
                                    "startsWith(github.ref, 'refs/tags/v'))")
        self.assertEqual(job["permissions"], {"contents": "read", "id-token": "write", "attestations": "write"})
        for step in job["steps"]:
            for forbidden in ("checkout", "python", "cargo", "go "):
                self.assertNotIn(forbidden, step.get("uses", "") + step.get("run", ""))
        self.assertEqual(job["steps"][0]["with"], {"pattern": "lxmf-vanity-*", "path": "artifacts"})
        attestation, checksums = (s for s in job["steps"] if s.get("uses", "").startswith("actions/attest@"))
        files = [f"lxmf-vanity-{n}" + (".exe" if n.startswith("windows") else "") for n in BUNDLES]
        self.assertEqual(attestation["with"]["subject-path"].split(),
                         [*(f"artifacts/lxmf-vanity-{n}/{f}" for n, f in zip(BUNDLES, files)),
                          "release/lxmf-vanity-*.zip"])
        # The published signature is the Sigstore bundle of an attestation of SHA256SUMS alone.
        self.assertEqual((checksums["id"], checksums["with"]["subject-path"]), ("checksums", "release/SHA256SUMS"))
        signature, upload = job["steps"][-2:]
        self.assertEqual(signature["env"]["BUNDLE"], "${{ steps.checksums.outputs.bundle-path }}")
        self.assertEqual(signature["run"], 'cp "$BUNDLE" release/SHA256SUMS.sigstore.json')
        self.assertEqual((upload["with"]["name"], upload["with"]["path"]), ("release-files", "release"))
        # Attestation and release download exactly the five release bundles: never a rebuild, a
        # report, the release notes or the reference provenance.
        others = ["release-notes", "reference-provenance", "reference-provenance-go",
                  *(f"{prefix}-{n}" for n in BUNDLES for prefix in (
                      "rebuild-lxmf-vanity", "conformance-rust", "conformance-pinned"))]
        pattern = job["steps"][0]["with"]["pattern"]
        self.assertTrue(all(fnmatch.fnmatch(f"lxmf-vanity-{n}", pattern) for n in BUNDLES))
        self.assertFalse(any(fnmatch.fnmatch(other, pattern) for other in [*others, "release-files"]))

        script = job["steps"][1]["run"]
        if subprocess.run([BASH, "-c", "command -v sha256sum && command -v find && command -v unzip"], capture_output=True).returncode:
            self.skipTest("requires sha256sum, find and unzip")
        for broken, passes in ((None, True), ("digest", False), ("missing", False), ("archive", False),
                               ("no archive", False)):
            with self.subTest(broken=broken), tempfile.TemporaryDirectory() as directory:
                artifacts = Path(directory, "artifacts")
                for index, (name, file) in enumerate(zip(BUNDLES, files)):
                    bundle = artifacts / f"lxmf-vanity-{name}"
                    bundle.mkdir(parents=True)
                    (bundle / file).write_bytes(file.encode())
                    digest = hashlib.sha256(file.encode()).hexdigest()
                    if broken == "digest" and index == 0:
                        digest = "0" * 64
                    if not (broken == "missing" and index == 4):
                        (bundle / f"{file}.sha256").write_bytes(f"{digest}  {file}\n".encode())
                    if broken == "no archive" and index == 2:
                        continue
                    stem = f"lxmf-vanity-v9.9.9-{name}"
                    command = "lxmf-vanity.exe" if file.endswith(".exe") else "lxmf-vanity"
                    with zipfile.ZipFile(bundle / f"{stem}.zip", "w") as packed:
                        packed.writestr(f"{stem}/{command}", b"other" if broken == "archive" and index == 3
                                        else file.encode())
                result = self.run_script(script, artifacts)
                self.assertEqual(result.returncode == 0, passes, result.stdout + result.stderr)
                if passes:
                    listed = Path(directory, "release/SHA256SUMS").read_text().splitlines()
                    self.assertEqual(sorted(line.split()[1] for line in listed),
                                     sorted(f"lxmf-vanity-v9.9.9-{n}.zip" for n in BUNDLES))
                    self.assertEqual(len(list(Path(directory, "release").iterdir())), 6)

    def pinned_step(self, name):
        return next(s for s in self.workflows["build-binaries"]["jobs"]["smoke"]["steps"]
                    if s.get("name", "").startswith(name))

    def run_pinned(self, step, root, **env):
        shim = Path(root, "bin")
        shim.mkdir(exist_ok=True)
        (shim / "python").write_text(f'#!/bin/sh\nexec "{Path(sys.executable).as_posix()}" "$@"\n', newline="\n")
        (shim / "python").chmod(0o700)
        env = dict(os.environ, **env)
        return subprocess.run([BASH, "-c", 'export PATH="$PWD/bin:$PATH"\n' + step["run"]], cwd=root, env=env,
                              capture_output=True, text=True, timeout=60)

    def test_pinned_download_accepts_only_the_recorded_bytes_and_names(self):
        step = self.pinned_step("Download the pinned")
        data = b"pinned release bytes"
        good = hashlib.sha256(data).hexdigest()
        cases = (  # (target os, tag, file, sha256, passes)
            ("linux", "v1.0.0", "lxmf-vanity-linux-amd64", good, True),
            ("windows", "v1.0.0", "lxmf-vanity-windows-amd64.exe", good, True),
            ("linux", "v1.0.0", "lxmf-vanity-linux-amd64", hashlib.sha256(b"other").hexdigest(), False),
            ("linux", "v1.0.0", "lxmf-vanity-linux-amd64", good.upper(), False),
            ("linux", "v1.0.0", "lxmf-vanity-linux-arm64", good, False),
            ("linux", "v1.0.0", "../lxmf-vanity-linux-amd64", good, False),
            ("linux", "v1.0.0/../x", "lxmf-vanity-linux-amd64", good, False),
            ("windows", "v1.0.0", "lxmf-vanity-windows-amd64", good, False),
        )
        for target_os, tag, name, digest, passes in cases:
            with self.subTest(target_os=target_os, tag=tag, name=name, passes=passes), \
                    tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                (root / "conformance").mkdir()
                (root / "releases/v1.0.0").mkdir(parents=True)
                suffix = ".exe" if target_os == "windows" else ""
                (root / f"releases/v1.0.0/lxmf-vanity-{target_os}-amd64{suffix}").write_bytes(data)
                record = {"tag": tag, "artifacts": {f"{target_os}-amd64": {"file": name, "sha256": digest}}}
                (root / "conformance/reference.json").write_text(json.dumps(record))
                result = self.run_pinned(step, root, TARGET_OS=target_os, TARGET_ARCH="amd64",
                                         RELEASE_URL=(root / "releases").as_uri())
                saved = root / "pinned" / f"lxmf-vanity-{target_os}-amd64{suffix}"
                self.assertEqual(result.returncode == 0, passes, result.stderr)
                self.assertEqual(saved.is_file(), passes)
                if passes:
                    self.assertEqual(saved.read_bytes(), data)

    def compat_step(self, name):
        return next(s for s in self.workflows["reference-compat"]["jobs"]["reference"]["steps"]
                    if s.get("name", "").startswith(name))

    def test_reference_checks_are_read_only_pinned_secretless_and_rust_only(self):
        workflow = self.workflows["reference-compat"]
        self.assertEqual(workflow["permissions"], {"contents": "read"})
        self.assertEqual(set(workflow["jobs"]), {"reference"})
        job = workflow["jobs"]["reference"]
        self.assertNotIn("permissions", job)
        self.assertNotIn("if", job)
        for forbidden in ("secrets.", "token", "actions/cache", "pull_request_target", "continue-on-error"):
            self.assertNotIn(forbidden, json.dumps(workflow))
        for step in job["steps"]:
            self.assertRegex(step.get("uses", "x/y@" + "0" * 40), r"^[\w.-]+/[\w.-]+@[0-9a-f]{40}$")
        self.assertIs(job["steps"][0]["with"]["persist-credentials"], False)
        # Go v1 is checked on the release/v1 branch; main has no Go sources to build.
        on = workflow.get("on") or workflow["true"]
        self.assertEqual(set(on["workflow_call"]["inputs"]), {"use_release_binary"})
        self.assertNotIn("strategy", job)
        self.assertEqual(job.get("env", {}).get("BINARY"), "lxmf-vanity-rust")
        text = (Path(__file__).parent / ".github/workflows/reference-compat.yml").read_text(encoding="utf-8")
        for forbidden in ("setup-go", "GOTOOLCHAIN", "make ", "matrix.", "candidate =="):
            self.assertNotIn(forbidden, text)
        jobs = self.workflows["build-binaries"]["jobs"]
        self.assertEqual(jobs["compatibility"], {"needs": "rust-build", "uses": "./.github/workflows/reference-compat.yml",
                                                 "with": {"use_release_binary": True},
                                                 "permissions": {"contents": "read"}})
        self.assertIn("compatibility", jobs["attest"]["needs"])
        downloads = [s for s in job["steps"] if s.get("uses", "").startswith("actions/download-artifact@")]
        self.assertEqual(len(downloads), 1)
        # The Rust candidate is the called run's bundle, or is built here, before upstream code is installed.
        build = self.compat_step("Build the Rust candidate")
        channel = tomllib.loads((Path(__file__).parent / "rust/rust-toolchain.toml").read_text())["toolchain"]
        self.assertEqual(build["env"], {"RUSTUP_TOOLCHAIN": channel["channel"]})
        self.assertIn("cargo build --release --locked -p lxmf-vanity-cli", build["run"])
        self.assertEqual(build["if"], "${{ !inputs.use_release_binary }}")
        download, = downloads
        self.assertEqual(download["with"], {"name": "lxmf-vanity-linux-amd64", "path": "artifact"})
        verify = self.compat_step("Verify the Rust candidate's digest")
        self.assertEqual(download["if"], verify["if"])
        self.assertEqual(verify["if"], "inputs.use_release_binary")
        install = self.compat_step("Install exact selected wheels")
        order = [job["steps"].index(s) for s in (build, download, verify, install,
                                                 self.compat_step("Rust candidate, every check"))]
        self.assertEqual(order, sorted(order))
        self.assertIn('"./$BINARY" --prefix', self.compat_step("Verify an identity")["run"])
        self.assertNotIn("if", self.compat_step("Verify an identity"))

    def test_rust_candidate_is_used_only_when_its_digest_matches(self):
        step = self.compat_step("Verify the Rust candidate's digest")
        env = self.workflows["reference-compat"]["jobs"]["reference"]["env"]
        if subprocess.run([BASH, "-c", "command -v sha256sum"], capture_output=True).returncode:
            self.skipTest("requires sha256sum")
        name, data = "lxmf-vanity-linux-amd64", b"candidate bytes"
        good = hashlib.sha256(data).hexdigest()
        for record, passes in ((f"{good}  {name}\n", True), (f"{'0' * 64}  {name}\n", False),
                               (f"{good}  other\n", False), ("", False)):
            with self.subTest(record=record), tempfile.TemporaryDirectory() as directory:
                bundle = Path(directory, "artifact")
                bundle.mkdir()
                (bundle / name).write_bytes(data)
                (bundle / f"{name}.sha256").write_bytes(record.encode())
                result = self.run_script(step["run"], directory, **env)
                self.assertEqual(result.returncode == 0, passes, result.stderr)
                self.assertEqual(Path(directory, "lxmf-vanity-rust").is_file(), passes)

    def test_rust_candidate_checks_run_everything_with_both_providers_and_fail_closed(self):
        step = self.compat_step("Rust candidate, every check")
        self.assertNotIn("if", step)
        if subprocess.run([BASH, "-c", "command -v sha256sum"], capture_output=True).returncode:
            self.skipTest("requires sha256sum")
        for failing, code in ((None, 0), ("pyca", 1), ("pyca", 3), ("internal", 1), ("internal", 3)):
            with self.subTest(failing=failing, code=code), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                (root / ".venv/bin").mkdir(parents=True)
                reference = root / ".venv/bin/python"
                reference.write_text('#!/bin/sh\nprintf "%s\\n" "$*" >> calls\n'
                                     'case "$*" in *"--provider $FAILING") exit "$CODE";; esac\n', newline="\n")
                reference.chmod(0o700)
                (root / "candidate").write_bytes(b"bytes")
                result = self.run_script(step["run"], root, BINARY="candidate", FAILING=failing or "none",
                                         CODE=str(code))
                self.assertEqual(result.returncode == 0, failing is None, result.stderr)
                calls = (root / "calls").read_text().splitlines()
                expected = ("scripts/rns_compatibility_oracle.py --check testdata/rns-identity-vectors.json "
                            "--binary candidate --checks all --lxmf required --provider ")
                providers = ("pyca",) if failing == "pyca" else ("pyca", "internal")
                self.assertEqual(calls, [expected + provider for provider in providers])
                self.assertIn(hashlib.sha256(b"bytes").hexdigest(), (root / "reference-checks.log").read_text())

    def test_issue_failure_notification_is_deduplicated(self):
        job = self.workflows["reference-notify"]["jobs"]["notify-failure"]
        script = job["steps"][0]["run"]
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            gh = root / "gh"
            gh.write_text("#!/bin/sh\ncase \"$1 $2\" in\n"
                          "'issue list') if [ -f created ]; then printf '1\\n'; else printf '0\\n'; fi;;\n"
                          "'run download') exit 1;;\n'label create') exit 0;;\n'issue create') printf 'created\\n' >> created;;\n"
                          "*) exit 91;;\nesac\n", newline="\n")
            gh.chmod(0o700)
            env = dict(os.environ, RUN_LINK="https://example.invalid/run", REFERENCE_RUN_ID="123")
            for _ in range(2):
                subprocess.run([BASH, "-c", 'export PATH="$PWD:$PATH"\n' + script], cwd=root, env=env, check=True,
                               capture_output=True, timeout=10)
            self.assertEqual((root / "created").read_text(), "created\n")

    def test_all_inline_bash_is_syntactically_valid(self):
        for workflow in self.workflows.values():
            for job in workflow["jobs"].values():
                for step in job.get("steps", []):
                    if "run" in step and (step.get("shell") == "bash" or job.get("runs-on") == "ubuntu-latest"):
                        subprocess.run([BASH, "-n"], input=step["run"].encode("utf-8"),
                                       check=True, capture_output=True)
