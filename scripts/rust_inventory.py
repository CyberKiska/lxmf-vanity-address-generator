#!/usr/bin/env python3
"""Generate the Rust third-party inventory and license notices, and check them.

Without arguments, writes rust/THIRD_PARTY.md and rust/THIRD_PARTY_LICENSES.txt from
`cargo metadata --locked --offline` for each release target (run `cargo fetch --locked` first).
`--check` writes nothing and fails when either file is stale. Both modes fail on a license that
is not allowed, a linked package without a license file, build-time code without a review entry,
or an advisory exception in rust/deny.toml that is incomplete or expired. Standard library only.
"""

import argparse
import datetime
import json
from pathlib import Path
import re
import subprocess
import sys
import tomllib

sys.path.insert(0, str(Path(__file__).resolve().parent))
from check_rust_deps import ALLOWLIST, RUST, TARGETS, cargo_command, snapshot  # noqa: E402

INVENTORY = RUST / "THIRD_PARTY.md"
NOTICES = RUST / "THIRD_PARTY_LICENSES.txt"
# The shipped binary. Other workspace members that it does not depend on are not shipped.
ROOT_PACKAGE = "lxmf-vanity-cli"
SHORT_TARGETS = dict(zip(TARGETS, ("linux-amd64", "linux-arm64", "darwin-arm64",
                                   "windows-amd64", "windows-arm64"), strict=True))
# Licenses that may be combined into a GPL-3.0-only program.
ALLOWED_LICENSES = {"MIT", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "ISC", "Unicode-3.0", "Zlib"}

# One entry per package version with a build script or procedural macro:
# (what it does, reviewer, review date). A new version needs a new entry.
BUILD_TIME_REVIEW = {
    "cpufeatures 0.3.2": (
        "Build script: runs the configured `rustc --print target-features` for the target "
        "architecture and writes one generated macro file into `OUT_DIR`, so that feature names "
        "rustc does not know fall back to runtime detection.", "none (owner decision 2026-12-02)", "-"),
    "curve25519-dalek 5.1.0": (
        "Build script: reads Cargo's target settings and the rustc version (through `rustc_version`) "
        "and emits cfg flags that select the field size and the curve backend. It selects AVX-512 "
        "when the target features `avx512ifma` and `avx512vl` are on.", "none (owner decision 2026-12-02)", "-"),
    "curve25519-dalek-derive 0.1.1": (
        "Procedural macro: rewrites annotated items into `#[target_feature]` functions and safe "
        "wrappers for the SIMD backends. It only transforms tokens.", "none (owner decision 2026-12-02)", "-"),
    "getrandom 0.4.4": (
        "Build script: sets one cfg flag when the memory sanitizer is on.", "none (owner decision 2026-12-02)", "-"),
    "libc 0.2.191": (
        "Build script: runs `rustc --version` and emits cfg flags from the target settings. It runs "
        "`freebsd-version` or `emcc` only for FreeBSD CI or Emscripten, which are not release "
        "targets.", "none (owner decision 2026-12-02)", "-"),
    "proc-macro2 1.0.107": (
        "Build script: runs `rustc --version` and compiles its own probe files into `OUT_DIR`, then "
        "deletes them, to emit cfg flags.", "none (owner decision 2026-12-02)", "-"),
    "quote 1.0.47": (
        "Build script: runs `rustc --version` and emits cfg flags.", "none (owner decision 2026-12-02)", "-"),
    "rustix 1.1.6": (
        "Build script: compiles small probe snippets with rustc into `OUT_DIR`, then deletes the "
        "output, and emits cfg flags that select the Linux system-call or libc backend.",
        "none (owner decision 2026-12-02)", "-"),
    "signal-hook 0.4.6": (
        "Build script: empty with the enabled features. It compiles a C file only with "
        "`extended-siginfo-raw`, which is off.", "none (owner decision 2026-12-02)", "-"),
}


def license_allowed(expression):
    """True when an SPDX expression has a choice that uses only allowed licenses.

    `/` is the old spelling of OR. A `WITH` exception, an unknown identifier or an expression
    that does not parse counts as not allowed.
    """
    tokens = re.findall(r"[()]|[^\s()]+", (expression or "").replace("/", " OR "))

    def either():
        results = [both()]
        while tokens[:1] == ["OR"]:
            del tokens[0]
            results.append(both())
        return any(results)

    def both():
        results = [one()]
        while tokens[:1] == ["AND"]:
            del tokens[0]
            results.append(one())
        return all(results)

    def one():
        token = tokens.pop(0)
        if token == "(":
            value = either()
            if tokens.pop(0) != ")":
                raise ValueError(expression)
            return value
        if token in (")", "AND", "OR", "WITH"):
            raise ValueError(expression)
        if tokens[:1] == ["WITH"]:
            del tokens[:2]
            return False
        return token in ALLOWED_LICENSES

    try:
        value = either()
    except (IndexError, ValueError):
        return False
    return value and not tokens


def linked_ids(metadata):
    """Package ids compiled into the binary: normal dependencies, not entering procedural macros."""
    by_id = {package["id"]: package for package in metadata["packages"]}
    nodes = {node["id"]: node for node in metadata["resolve"]["nodes"]}
    pending = [i for i in metadata["workspace_members"] if by_id[i]["name"] == ROOT_PACKAGE]
    if not pending:
        raise ValueError(f"workspace member {ROOT_PACKAGE} is missing")
    seen = set()
    while pending:
        identifier = pending.pop()
        proc_macro = any("proc-macro" in target["kind"] for target in by_id[identifier]["targets"])
        if identifier in seen or proc_macro:
            continue
        seen.add(identifier)
        pending += [dep["pkg"] for dep in nodes[identifier]["deps"]
                    if any(kind["kind"] is None for kind in dep["dep_kinds"])]
    return seen


def collect(metadata_by_target):
    """Merge {target: cargo metadata} into {"name version": package facts}."""
    packages = {}
    for target, metadata in metadata_by_target.items():
        by_key = {f"{p['name']} {p['version']}": p for p in metadata["packages"]}
        linked = linked_ids(metadata)
        for key, facts in snapshot(metadata)[1].items():
            package = by_key[key]
            entry = packages.setdefault(key, {
                "name": package["name"], "version": package["version"], "license": package["license"],
                "source": facts["source"], "build_time": facts["build_time"], "features": set(),
                "directory": Path(package["manifest_path"]).parent, "targets": [], "linked": False})
            entry["features"].update(facts["features"])
            entry["targets"].append(target)
            entry["linked"] = entry["linked"] or package["id"] in linked
    return dict(sorted(packages.items(), key=lambda item: (item[1]["name"], item[1]["version"])))


def license_files(directory):
    return sorted((path for path in directory.iterdir()
                   if path.is_file() and re.match(r"(?i)(license|copying|notice)", path.name)),
                  key=lambda path: path.name.lower())


def render_notices(packages):
    """Return the notices text and the linked packages that have no license file."""
    parts = ["Third-party license notices for lxmf-vanity.\n\n"
             "lxmf-vanity itself is licensed under GPL-3.0-only (see LICENSE). The binaries also\n"
             "contain the packages below. Each license file is copied from the package as published\n"
             "on crates.io. Generated by scripts/rust_inventory.py; do not edit.\n"]
    problems = []
    for key, package in packages.items():
        if not package["linked"]:
            continue
        files = license_files(package["directory"])
        # A NOTICE file alone does not state the terms.
        if all(path.name.lower().startswith("notice") for path in files):
            problems.append(f"{key} is linked into the binary but has no license file")
        for path in files:
            text = path.read_text(encoding="utf-8").strip("\n")
            parts.append(f"\n{'=' * 80}\n{key}\nLicense: {package['license']}\n"
                         f"Source: https://crates.io/crates/{package['name']}/{package['version']}\n"
                         f"File: {path.name}\n{'-' * 80}\n\n{text}\n")
    return "".join(parts), problems


def table(header, rows):
    lines = [header, ["---"] * len(header), *rows]
    return "".join("| " + " | ".join(cells) + " |\n" for cells in lines)


def render_inventory(packages, checksums, allowlist, review):
    """Return the Markdown inventory and any problems with checksums or review entries."""
    problems, main_rows, source_rows, review_rows = [], [], [], []
    for key, package in packages.items():
        name, version = package["name"], package["version"]
        checksum = checksums.get(key)
        if checksum is None:
            problems.append(f"{key} has no checksum in Cargo.lock")
        build_time = "none"
        if package["build_time"]:
            kinds = " and ".join(package["build_time"])
            reviewed = allowlist.get(key, {}).get("build_time_code_reviewed") is True
            build_time = f"{kinds} ({'reviewed' if reviewed else 'NOT reviewed'})"
            if key not in review:
                problems.append(f"{key} has {kinds} but no entry in BUILD_TIME_REVIEW")
            description, reviewer, date = review.get(key, ("missing", "pending", "pending"))
            review_rows.append([name, version, description, reviewer, date])
        targets = package["targets"]
        shown = "all" if len(targets) == len(TARGETS) else ", ".join(SHORT_TARGETS[t] for t in targets)
        main_rows.append([name, version, package["license"] or "missing",
                          "linked" if package["linked"] else "build only", build_time, shown,
                          ", ".join(sorted(package["features"])) or "none"])
        source_rows.append([name, version, package["source"] or "path", checksum or "missing"])
    used = {key for key, package in packages.items() if package["build_time"]}
    problems += [f"BUILD_TIME_REVIEW entry {key} matches no package" for key in sorted(set(review) - used)]
    linked = sum(package["linked"] for package in packages.values())
    text = (
        "# Third-party inventory of the Rust build\n\n"
        "Generated by `scripts/rust_inventory.py` from `cargo metadata --locked` for the five release\n"
        "targets. Do not edit; `--check` fails when this file is stale. The license texts of the\n"
        "linked packages are in [THIRD_PARTY_LICENSES.txt](THIRD_PARTY_LICENSES.txt).\n\n"
        f"{len(packages)} packages: {linked} linked into the binary, {len(packages) - linked} used "
        "only while building.\n\n"
        "## License compatibility\n\n"
        "The project is GPL-3.0-only. Every package below must offer a choice that uses only these\n"
        f"licenses: {', '.join(sorted(ALLOWED_LICENSES))}. The script fails otherwise.\n\n"
        "The Rust standard library and the C runtime that the toolchain links are not Cargo\n"
        "packages and are not listed here. Each release bundle carries the standard library's\n"
        "notices from the pinned toolchain (`<binary>.RUST_STD_COPYRIGHT.html`,\n"
        "`<binary>.RUST_STD_LICENSES.txt`), and the Linux bundles also `<binary>.MUSL_NOTICE.txt`\n"
        "for the statically linked musl libc; `<binary>` is the bundle's executable name. No\n"
        "separate notice is included for the Microsoft C runtime in the Windows binaries.\n\n"
        "## Packages\n\n"
        "Cargo reports each package's features once for the whole graph, so a list can be a\n"
        "superset of what one target compiles. \"reviewed\" is the flag in\n"
        "`dependency-allowlist.json`.\n\n"
        + table(["Package", "Version", "License", "Use", "Build-time code", "Targets", "Features"], main_rows)
        + "\n## Sources and checksums\n\n"
        + table(["Package", "Version", "Source", "Cargo.lock SHA-256"], source_rows)
        + "\n## Build-time code review\n\n"
        "These packages run code on the build machine. Reviewer and date are filled in by editing\n"
        "`BUILD_TIME_REVIEW` in the script.\n\n"
        + table(["Package", "Version", "What it does", "Reviewer", "Reviewed on"], review_rows))
    return text, problems


def generate(metadata_by_target, checksums, allowlist, review):
    """Return ({"inventory": text, "notices": text}, problems)."""
    packages = collect(metadata_by_target)
    problems = [f"{key}: license {package['license'] or 'missing'} is not allowed"
                for key, package in packages.items() if not license_allowed(package["license"])]
    inventory, inventory_problems = render_inventory(packages, checksums, allowlist, review)
    notices, notice_problems = render_notices(packages)
    return {"inventory": inventory, "notices": notices}, problems + inventory_problems + notice_problems


def check_exceptions(config, today):
    """Every advisory exception needs an id, a reason naming the approver, and a future expiry."""
    problems = []
    for entry in config.get("advisories", {}).get("ignore", []):
        if not isinstance(entry, dict) or not entry.get("id"):
            problems.append(f"advisory exception {entry!r} must be a table with an advisory id")
            continue
        name = entry["id"]
        if not re.search(r"\S.*; approved by \S", entry.get("reason", "")):
            problems.append(f"{name}: reason must be '<rationale>; approved by <name>'")
        expiry = entry.get("expiry", "")
        try:
            if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", expiry):
                raise ValueError(expiry)
            if datetime.date.fromisoformat(expiry) < today:
                problems.append(f"{name}: exception expired on {expiry}")
        except ValueError:
            problems.append(f"{name}: expiry must be a date, YYYY-MM-DD")
    return problems


def stale(outputs):
    """outputs: {path: expected text}. Universal newlines, so a CRLF checkout still compares."""
    return [f"{path.name} is stale; run scripts/rust_inventory.py" for path, text in outputs.items()
            if not path.is_file() or path.read_text(encoding="utf-8") != text]


def run_metadata(target):
    command = cargo_command() + ["metadata", "--locked", "--offline", "--format-version", "1",
                                 "--manifest-path", str(RUST / "Cargo.toml"), "--filter-platform", target]
    result = subprocess.run(command, capture_output=True, text=True, encoding="utf-8", timeout=300)
    if result.returncode != 0:
        raise RuntimeError(f"cargo metadata failed for {target}:\n{result.stderr.strip()}")
    return json.loads(result.stdout)


def lock_checksums(text):
    return {f"{p['name']} {p['version']}": p["checksum"]
            for p in tomllib.loads(text)["package"] if "checksum" in p}


def generate_workspace():
    return generate({target: run_metadata(target) for target in TARGETS},
                    lock_checksums((RUST / "Cargo.lock").read_text(encoding="utf-8")),
                    json.loads(ALLOWLIST.read_text(encoding="utf-8"))["build_time_code"], BUILD_TIME_REVIEW)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--check", action="store_true", help="fail when a generated file is stale")
    args = parser.parse_args(argv)
    texts, problems = generate_workspace()
    problems += check_exceptions(tomllib.loads((RUST / "deny.toml").read_text(encoding="utf-8")),
                                 datetime.datetime.now(datetime.timezone.utc).date())
    outputs = {INVENTORY: texts["inventory"], NOTICES: texts["notices"]}
    if args.check:
        problems += stale(outputs)
    for problem in problems:
        print(problem, file=sys.stderr)
    if problems:
        print("third-party check failed", file=sys.stderr)
        return 1
    if not args.check:
        for path, text in outputs.items():
            path.write_text(text, encoding="utf-8", newline="\n")
    print("third-party check passed" if args.check else f"wrote {INVENTORY} and {NOTICES}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
