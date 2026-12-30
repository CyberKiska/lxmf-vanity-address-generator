//! Statistical timing check in the style of dudect (Reparaz, Balasch and Verbauwhede, 2017).
//!
//! Each operation is timed many times on two classes of secret input, a fixed one (all zeros) and
//! random ones, in random order. Welch's t statistic then asks whether the two classes have the same
//! mean duration; `|t| > 10` is a failure to investigate. The statistic is also computed after
//! cropping the slowest measurements at several percentiles, which removes interrupts and other
//! noise, and the largest `|t|` decides. A positive control, a comparison that returns early, must
//! be detected, otherwise the run proves nothing.
//!
//! It cannot show that code is constant time: it only fails to find a difference on one machine for
//! these two classes. See `rust/SECURITY-REVIEW.md` for how to run and record it.
//!
//! It depends on `subtle` directly, so it times the CLI's barrier even when built alone.
//! ```text
//! cargo run --release --locked -p lxmf-vanity-ct-timing [-- SAMPLES]
//! ```
//!
//! This program handles no real secret: every input is thrown away.
#![forbid(unsafe_code)]

// The export encoders live in the command-line binary, which has no library target. This compiles
// the same source file with the same profile.
#[path = "../../../cli/src/encode.rs"]
mod encode;

use std::hint::black_box;
use std::io::{self, Write};
use std::process::ExitCode;
use std::time::Instant;

use ed25519_dalek::SigningKey;
use lxmf_vanity_core::generator::{SEED_BATCH, batch_publics};
use x25519_dalek::{PublicKey, StaticSecret};

/// Measurements per operation, split about evenly between the two classes.
const DEFAULT_SAMPLES: usize = 1_000_000;
const THRESHOLD: f64 = 10.0;
/// Cheap operations are repeated within one measurement, because the clock is coarse
/// (about 42 ns on Apple silicon).
const REPEAT: usize = 16;
/// Percentiles of all measurements above which a measurement is dropped.
const CROPS: [usize; 6] = [100, 99, 95, 90, 75, 50];

/// Running mean and variance (Welford).
#[derive(Default)]
struct Moments {
    count: f64,
    mean: f64,
    sum_squares: f64,
}

impl Moments {
    fn push(&mut self, value: f64) {
        self.count += 1.0;
        let delta = value - self.mean;
        self.mean += delta / self.count;
        self.sum_squares += delta * (value - self.mean);
    }

    /// Variance of the mean, `s^2 / n`.
    fn squared_error(&self) -> f64 {
        self.sum_squares / (self.count - 1.0) / self.count
    }
}

/// Welch's t statistic; 0 when it is undefined.
fn welch_t(a: &Moments, b: &Moments) -> f64 {
    if a.count < 2.0 || b.count < 2.0 {
        return 0.0;
    }
    let error = (a.squared_error() + b.squared_error()).sqrt();
    if error > 0.0 {
        (a.mean - b.mean) / error
    } else {
        0.0
    }
}

/// `|t|` for every crop in [`CROPS`], plus the two uncropped means in nanoseconds.
fn statistics(classes: &[bool], times: &[u64]) -> ([f64; CROPS.len()], f64, f64) {
    let mut sorted = times.to_vec();
    sorted.sort_unstable();
    let mut t = [0.0; CROPS.len()];
    let (mut fixed_mean, mut random_mean) = (0.0, 0.0);
    for (result, percent) in t.iter_mut().zip(CROPS) {
        let index =
            (sorted.len().saturating_mul(percent) / 100).min(sorted.len().saturating_sub(1));
        let limit = sorted.get(index).copied().unwrap_or(u64::MAX);
        let (mut fixed, mut random) = (Moments::default(), Moments::default());
        for (&is_fixed, &time) in classes.iter().zip(times) {
            if time <= limit {
                let class = if is_fixed { &mut fixed } else { &mut random };
                class.push(time as f64);
            }
        }
        *result = welch_t(&fixed, &random).abs();
        if percent == 100 {
            (fixed_mean, random_mean) = (fixed.mean, random.mean);
        }
    }
    (t, fixed_mean, random_mean)
}

/// Prepares the inputs of both classes in one array, then times `operation` on each. Which class an
/// input belongs to is decided before any timing starts.
fn measure<const N: usize>(
    samples: usize,
    mut operation: impl FnMut(&[u8; N]),
) -> Result<(Vec<bool>, Vec<u64>), getrandom::Error> {
    let mut choice = vec![0u8; samples];
    getrandom::fill(&mut choice)?;
    let classes: Vec<bool> = choice.iter().map(|byte| byte & 1 == 0).collect();
    let mut inputs = vec![[0u8; N]; samples];
    getrandom::fill(inputs.as_flattened_mut())?;
    for (input, &is_fixed) in inputs.iter_mut().zip(&classes) {
        if is_fixed {
            *input = [0; N];
        }
    }
    for input in inputs.iter().take(1000) {
        operation(black_box(input));
    }
    let times = inputs
        .iter()
        .map(|input| {
            let start = Instant::now();
            operation(black_box(input));
            u64::try_from(start.elapsed().as_nanos()).unwrap_or(u64::MAX)
        })
        .collect();
    Ok((classes, times))
}

/// The positive control: stops at the first non-zero byte, so the all-zero class takes longer.
fn leaky_is_zero(input: &[u8; 64]) -> bool {
    for &byte in input {
        if black_box(byte) != 0 {
            return false;
        }
    }
    true
}

enum Failure {
    Entropy(getrandom::Error),
    Output(io::Error),
}

impl From<getrandom::Error> for Failure {
    fn from(error: getrandom::Error) -> Self {
        Failure::Entropy(error)
    }
}

impl From<io::Error> for Failure {
    fn from(error: io::Error) -> Self {
        Failure::Output(error)
    }
}

/// Reports one operation and returns the largest `|t|`.
fn report(
    out: &mut impl Write,
    name: &str,
    (classes, times): (Vec<bool>, Vec<u64>),
) -> io::Result<f64> {
    let (t, fixed_mean, random_mean) = statistics(&classes, &times);
    let largest = t.iter().copied().fold(0.0, f64::max);
    write!(
        out,
        "{name}: mean ns fixed {fixed_mean:.1} random {random_mean:.1}; |t| at crop"
    )?;
    for (percent, value) in CROPS.iter().zip(t) {
        write!(out, " {percent}%={value:.2}")?;
    }
    writeln!(out, "; max |t| {largest:.2}")?;
    Ok(largest)
}

fn run(out: &mut impl Write, samples: usize) -> Result<bool, Failure> {
    writeln!(
        out,
        "samples per operation: {samples}; threshold |t| > {THRESHOLD}"
    )?;
    let mut passed = true;

    let control = measure(samples, |input: &[u8; 64]| {
        for _ in 0..REPEAT {
            black_box(leaky_is_zero(black_box(input)));
        }
    })?;
    if report(out, "control (leaks on purpose)", control)? <= THRESHOLD {
        writeln!(
            out,
            "FAIL: the control leak was not detected; the run is void"
        )?;
        passed = false;
    }

    let x25519 = measure(samples, |input: &[u8; 32]| {
        black_box(PublicKey::from(&StaticSecret::from(*input)));
    })?;
    let ed25519 = measure(samples, |input: &[u8; 32]| {
        black_box(SigningKey::from_bytes(input).verifying_key());
    })?;
    // The search's batched derivation. One sample holds SEED_BATCH keys, so fewer samples give
    // about the same sensitivity to a per-key difference.
    let mut seeds = [[0u8; 32]; SEED_BATCH];
    let batched = measure(
        samples.div_ceil(SEED_BATCH),
        |input: &[u8; 32 * SEED_BATCH]| {
            seeds.as_flattened_mut().copy_from_slice(input);
            black_box(batch_publics(black_box(&seeds), SEED_BATCH));
        },
    )?;
    // 64 bytes as an identity file; the capacity is reserved once, as the sidecar does.
    let mut text = Vec::with_capacity(512);
    let encoders = measure(samples, |input: &[u8; 64]| {
        for _ in 0..REPEAT {
            text.clear();
            encode::base64url_into(&mut text, black_box(input));
            encode::base32_into(&mut text, black_box(input));
            encode::hex_into(&mut text, black_box(input));
            black_box(text.as_slice());
        }
    })?;
    for (name, measured) in [
        ("x25519 base multiplication", x25519),
        ("ed25519 key generation", ed25519),
        ("ed25519 batched key generation", batched),
        ("export encoders (base64url, base32, hex)", encoders),
    ] {
        if report(out, name, measured)? > THRESHOLD {
            writeln!(out, "FAIL: {name} depends on its input; investigate")?;
            passed = false;
        }
    }
    writeln!(out, "{}", if passed { "PASS" } else { "FAIL" })?;
    Ok(passed)
}

fn main() -> ExitCode {
    let mut out = io::stdout().lock();
    let mut errors = io::stderr().lock();
    let samples = match std::env::args().nth(1).map(|text| text.parse::<usize>()) {
        None => DEFAULT_SAMPLES,
        Some(Ok(samples)) if (1000..=10_000_000).contains(&samples) => samples,
        Some(_) => {
            // Nothing useful can be done if even this write fails.
            let _ = writeln!(errors, "usage: ct_timing [SAMPLES from 1000 to 10000000]");
            return ExitCode::from(2);
        }
    };
    let message = match run(&mut out, samples) {
        Ok(true) => return ExitCode::SUCCESS,
        Ok(false) => return ExitCode::FAILURE,
        Err(Failure::Entropy(error)) => format!("secure random source failed: {error}"),
        Err(Failure::Output(error)) => format!("cannot write the report: {error}"),
    };
    let _ = writeln!(errors, "Error: {message}");
    ExitCode::FAILURE
}

#[cfg(test)]
mod tests {
    use super::*;

    fn moments(values: &[f64]) -> Moments {
        let mut result = Moments::default();
        values.iter().for_each(|&v| result.push(v));
        result
    }

    #[test]
    fn welch_t_matches_a_hand_computed_value() {
        // Means 3 and 6, sample variances 2.5 and 10, five values each:
        // t = -3 / sqrt(0.5 + 2.0).
        let a = moments(&[1.0, 2.0, 3.0, 4.0, 5.0]);
        let b = moments(&[2.0, 4.0, 6.0, 8.0, 10.0]);
        assert!((welch_t(&a, &b) + 3.0 / 2.5f64.sqrt()).abs() < 1e-12);
    }

    #[test]
    fn welch_t_is_zero_when_undefined() {
        let constant = moments(&[5.0, 5.0, 5.0]);
        assert_eq!(welch_t(&constant, &constant), 0.0);
        assert_eq!(welch_t(&moments(&[1.0]), &constant), 0.0);
    }

    #[test]
    fn cropping_removes_outliers_that_hide_a_difference() {
        // Fixed takes about 100, random about 110; one huge outlier swamps the uncropped mean.
        let classes: Vec<bool> = (0..2000).map(|i| i % 2 == 0).collect();
        let mut times: Vec<u64> = classes
            .iter()
            .enumerate()
            .map(|(i, &fixed)| if fixed { 100 } else { 110 } + (i as u64 / 2) % 3)
            .collect();
        times[0] = 1_000_000_000;
        let (t, _, _) = statistics(&classes, &times);
        assert!(t[0] < THRESHOLD, "uncropped {}", t[0]);
        assert!(t[1] > THRESHOLD, "cropped at 99% {}", t[1]);
    }
}
