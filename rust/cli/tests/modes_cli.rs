#![expect(clippy::expect_used, reason = "test code")]
//! Process-level tests of the modes that write no file: `--dry-run`, `--benchmark`, and a search
//! that ends at `--max-attempts` or `--timeout`.
//!
//! Each test runs the built binary. No file is read or written; a found identity is only checked
//! through its public fields.

use std::process::{Command, Output, Stdio};

const BIN: &str = env!("CARGO_BIN_EXE_lxmf-vanity");

/// An address that can not match by chance (16^-12 per attempt).
const IMPOSSIBLE: &str = "ffffffffffff";

fn run(args: &[&str], stderr: Stdio) -> Output {
    Command::new(BIN)
        .args(args)
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(stderr)
        .spawn()
        .expect("start the binary")
        .wait_with_output()
        .expect("wait for the binary")
}

fn output(args: &[&str]) -> (i32, String, String) {
    let out = run(args, Stdio::piped());
    (
        out.status.code().expect("exit code"),
        String::from_utf8(out.stdout).expect("utf-8 stdout"),
        String::from_utf8(out.stderr).expect("utf-8 stderr"),
    )
}

/// The raw text of a top-level JSON field (string values keep their quotes).
fn field<'a>(json: &'a str, key: &str) -> &'a str {
    let start = json
        .find(&format!("\"{key}\":"))
        .expect("the field is present")
        + key.len()
        + 3;
    let rest = &json[start..];
    let end = if let Some(quoted) = rest.strip_prefix('"') {
        quoted.find('"').expect("closing quote") + 2
    } else if rest.starts_with('[') {
        rest.find(']').expect("closing bracket") + 1
    } else {
        rest.find([',', '}']).expect("end of value")
    };
    &rest[..end]
}

fn stderr_lines(stderr: &str) -> Vec<&str> {
    stderr.lines().collect()
}

fn search_lines(prefix: &str, postfix: &str, workers: usize, generator: &str) -> Vec<String> {
    vec![
        format!("LXMF vanity search: prefix=\"{prefix}\" postfix=\"{postfix}\" workers={workers}"),
        format!(
            "Expected attempts: {} (geometric expectation; not a deadline)",
            16u128.pow(u32::try_from(prefix.len() + postfix.len()).expect("short"))
        ),
        "Warning: --dry-run discards the matching private identity.".to_owned(),
        format!("Generator: {generator}"),
        "search started".to_owned(),
    ]
}

#[test]
fn dry_run_finds_patterns_of_each_parity_in_both_generators() {
    // (prefix, postfix): odd and even totals, one and two characters, upper case is lowercased.
    for (prefix, postfix) in [
        ("0", ""),
        ("AB", ""),
        ("", "7"),
        ("", "CD"),
        ("a", "b"),
        ("AB", "c"),
    ] {
        for generator in ["segmented", "independent"] {
            let mut args = vec!["--dry-run", "--workers", "2", "--generator", generator];
            if !prefix.is_empty() {
                args.extend(["--prefix", prefix]);
            }
            if !postfix.is_empty() {
                args.extend(["--postfix", postfix]);
            }
            let (code, stdout, stderr) = output(&args);
            let (prefix, postfix) = (prefix.to_lowercase(), postfix.to_lowercase());
            assert_eq!(code, 0, "{prefix}/{postfix} {generator}: {stderr}");
            assert_eq!(
                stderr_lines(&stderr),
                search_lines(&prefix, &postfix, 2, generator),
                "{prefix}/{postfix} {generator}"
            );
            let address = stdout
                .strip_prefix("Found matching address: ")
                .and_then(|rest| rest.get(..32))
                .expect("the address");
            assert!(address.starts_with(&prefix) && address.ends_with(&postfix));
            assert!(
                stdout[24 + 32..].starts_with("\n  Total attempts: "),
                "{stdout}"
            );
            assert!(
                stdout.ends_with('\n') && stdout.lines().count() == 2,
                "{stdout}"
            );
        }
    }
}

#[test]
fn dry_run_json_has_the_identity_fields_and_the_final_count() {
    let (code, stdout, _) = output(&["--dry-run", "--prefix", "a", "--workers", "1", "--json"]);
    assert_eq!(code, 0);
    assert_eq!(field(&stdout, "status"), "\"dry-run\"");
    assert!(field(&stdout, "address").starts_with("\"a"));
    assert_eq!(field(&stdout, "public_key").len(), 130);
    assert_eq!(field(&stdout, "verified_files"), "[]");
    assert_eq!(field(&stdout, "deviations"), "[]");
    assert_eq!(field(&stdout, "generator"), "\"segmented\"");
    assert!(field(&stdout, "attempts").parse::<u64>().expect("a count") >= 1);
    assert!(!stdout.contains("\"error\""));
    assert!(stdout.ends_with("}\n") && stdout.matches('\n').count() == 1);
}

#[test]
fn an_empty_generator_runs_segmented_and_is_echoed() {
    let (code, stdout, stderr) = output(&[
        "--dry-run",
        "--prefix",
        "a",
        "--workers",
        "1",
        "--generator",
        "",
        "--json",
    ]);
    assert_eq!(code, 0, "{stderr}");
    assert_eq!(field(&stdout, "generator"), "\"\"");
    assert!(
        stderr.contains("\nGenerator: \nsearch started\n"),
        "{stderr:?}"
    );
}

#[test]
fn benchmark_text_is_one_summary_line_and_no_expected_attempts() {
    let (code, stdout, stderr) = output(&["--benchmark", "50ms", "--workers", "2"]);
    assert_eq!(code, 0, "{stderr}");
    assert_eq!(
        stderr_lines(&stderr),
        [
            "LXMF vanity search: prefix=\"\" postfix=\"\" workers=2",
            "Generator: segmented",
            "search started"
        ]
    );
    assert!(stdout.starts_with("Benchmark complete: "), "{stdout}");
    assert!(stdout.contains(" attempts in "), "{stdout}");
    assert!(
        stdout.contains("/s average), generator=segmented\n"),
        "{stdout}"
    );
    assert_eq!(stdout.matches('\n').count(), 1);
}

#[test]
fn benchmark_json_reports_the_status_the_count_and_at_least_the_duration() {
    for generator in ["segmented", "independent"] {
        let (code, stdout, _) = output(&[
            "--benchmark",
            "50ms",
            "--workers",
            "1",
            "--generator",
            generator,
            "--json",
        ]);
        assert_eq!(code, 0);
        assert_eq!(field(&stdout, "status"), "\"benchmark\"");
        assert!(!stdout.contains("\"address\"") && !stdout.contains("\"error\""));
        assert!(field(&stdout, "attempts").parse::<u64>().expect("a count") >= 1);
        let elapsed: f64 = field(&stdout, "elapsed_seconds").parse().expect("seconds");
        assert!(elapsed >= 0.05, "elapsed {elapsed}");
        assert_eq!(field(&stdout, "generator"), format!("\"{generator}\""));
    }
}

#[test]
fn each_attempt_limit_stops_with_exactly_that_many_attempts() {
    for generator in ["segmented", "independent"] {
        for n in [1u64, 3, 7, 64, 65, 1031] {
            for workers in [1, 2, 7] {
                let (n_text, w_text) = (n.to_string(), workers.to_string());
                let (code, stdout, stderr) = output(&[
                    "--prefix",
                    IMPOSSIBLE,
                    "--dry-run",
                    "--max-attempts",
                    &n_text,
                    "--workers",
                    &w_text,
                    "--generator",
                    generator,
                    "--json",
                ]);
                let case = format!("{generator} n={n} w={workers}");
                assert_eq!(code, 4, "{case}: {stderr}");
                assert_eq!(field(&stdout, "status"), "\"limited\"", "{case}");
                assert_eq!(field(&stdout, "attempts"), n_text, "{case}");
                assert_eq!(
                    field(&stdout, "error"),
                    "\"search attempt limit reached\"",
                    "{case}"
                );
                assert_eq!(
                    stderr_lines(&stderr),
                    search_lines(IMPOSSIBLE, "", workers, generator),
                    "{case}"
                );
            }
        }
    }
}

#[test]
fn the_attempt_limit_in_text_mode_prints_the_failure() {
    let (code, stdout, _) = output(&[
        "--prefix",
        IMPOSSIBLE,
        "--dry-run",
        "--max-attempts",
        "5",
        "--workers",
        "1",
    ]);
    assert_eq!(code, 4);
    assert_eq!(stdout, "Search failed: search attempt limit reached\n");
}

#[test]
fn a_timeout_is_limited_with_the_context_deadline_text() {
    let (code, stdout, _) = output(&[
        "--prefix",
        IMPOSSIBLE,
        "--dry-run",
        "--timeout",
        "100ms",
        "--workers",
        "2",
        "--json",
    ]);
    assert_eq!(code, 4);
    assert_eq!(field(&stdout, "status"), "\"limited\"");
    assert_eq!(field(&stdout, "error"), "\"context deadline exceeded\"");
    assert!(field(&stdout, "attempts").parse::<u64>().expect("a count") > 0);
    let elapsed: f64 = field(&stdout, "elapsed_seconds").parse().expect("seconds");
    assert!(elapsed >= 0.1, "elapsed {elapsed}");

    let (code, stdout, _) = output(&[
        "--prefix",
        IMPOSSIBLE,
        "--dry-run",
        "--timeout",
        "50ms",
        "--workers",
        "1",
    ]);
    assert_eq!(code, 4);
    assert_eq!(stdout, "Search failed: context deadline exceeded\n");
}

#[test]
fn a_search_that_would_save_still_stops_as_not_implemented() {
    let (code, stdout, stderr) = output(&["--prefix", "a", "--json"]);
    assert_eq!(code, 1);
    assert_eq!(field(&stdout, "status"), "\"failed\"");
    assert!(
        stderr.starts_with("Error: this build does not implement"),
        "{stderr}"
    );
    assert!(!stderr.contains("search started"));
}

#[cfg(unix)]
#[test]
fn a_character_device_on_stderr_does_not_change_the_result() {
    // Stderr on /dev/null takes the one-second, carriage-return path of the progress thread.
    let null = std::fs::File::options()
        .write(true)
        .open("/dev/null")
        .expect("open /dev/null");
    let out = run(
        &["--dry-run", "--prefix", "ab", "--workers", "1"],
        Stdio::from(null),
    );
    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8(out.stdout).expect("utf-8");
    assert!(stdout.starts_with("Found matching address: ab"), "{stdout}");
}

#[cfg(unix)]
#[test]
fn a_progress_line_goes_out_once_a_second_on_a_character_device_only() {
    // Observed through stderr on a pipe: the interval is a minute, so a 1.2 s run writes no
    // progress line. The one-second path is covered by the unit tests of `progress.rs`.
    let (code, _, stderr) = output(&[
        "--prefix",
        IMPOSSIBLE,
        "--dry-run",
        "--timeout",
        "1200ms",
        "--workers",
        "1",
    ]);
    assert_eq!(code, 4);
    assert!(!stderr.contains('\r'), "{stderr:?}");
    assert_eq!(stderr_lines(&stderr).len(), 5, "{stderr}");
}
