//! Entropy consumption, failure handling and differential checks for the
//! candidate generator. Every source here is deterministic public test data.

#![expect(
    clippy::unwrap_used,
    reason = "test helpers outside #[test] functions; clippy.toml exempts only the latter"
)]

use std::sync::Mutex;

use lxmf_vanity_core::entropy::{EntropyError, EntropySource};
use lxmf_vanity_core::generator::{CandidateGenerator, Mode, SEED_BATCH};
use lxmf_vanity_core::identity::{CandidateInput, Identity, PublicIdentity};
use lxmf_vanity_core::matcher::Matcher;

const VECTORS: &str = include_str!("data/rns-identity-vectors.txt");

/// What a test source does when it is told to fail.
struct Failure {
    /// 1-based call that fails.
    on_call: u64,
    /// Bytes written into the buffer before the error.
    partial: usize,
}

#[derive(Default)]
struct State {
    served: u64,
    calls: u64,
}

/// One continuous byte stream, independent of read boundaries (Go's
/// `streamReader`). `served` counts only fully served bytes, like Go's
/// `countingReader` counts only what a successful read returned.
struct Stream {
    state: Mutex<State>,
    failure: Option<Failure>,
}

fn stream_byte(offset: u64) -> u8 {
    // SplitMix64 of the 8-byte word, so no two candidates repeat.
    let mut z = (offset >> 3).wrapping_add(0x9e37_79b9_7f4a_7c15);
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^= z >> 31;
    z.to_le_bytes()[(offset & 7) as usize]
}

impl Stream {
    fn new() -> Self {
        Self {
            state: Mutex::new(State::default()),
            failure: None,
        }
    }

    fn failing(on_call: u64, partial: usize) -> Self {
        Self {
            failure: Some(Failure { on_call, partial }),
            ..Self::new()
        }
    }

    fn served(&self) -> u64 {
        self.state.lock().unwrap().served
    }
}

impl EntropySource for Stream {
    fn fill(&self, buf: &mut [u8]) -> Result<(), EntropyError> {
        let mut state = self.state.lock().unwrap();
        state.calls += 1;
        let base = state.served;
        let fail = self.failure.as_ref().filter(|f| f.on_call == state.calls);
        let n = fail.map_or(buf.len(), |f| f.partial.min(buf.len()));
        for (i, byte) in buf[..n].iter_mut().enumerate() {
            *byte = stream_byte(base + i as u64);
        }
        if fail.is_some() {
            return Err(EntropyError::new("injected random failure"));
        }
        state.served += buf.len() as u64;
        Ok(())
    }
}

/// A source that always fails, writing nothing.
struct Broken;

impl EntropySource for Broken {
    fn fill(&self, _: &mut [u8]) -> Result<(), EntropyError> {
        Err(EntropyError::new("injected random failure"))
    }
}

/// The input of candidate `index` (0-based) of the stream, with the same
/// bookkeeping as Go's `segmentStream`: a segment start replaces all 64 bytes,
/// the others only the seed.
struct Replay {
    segment: u64,
    offset: u64,
    input: [u8; 64],
}

impl Replay {
    fn new(segment: u64) -> Self {
        Self {
            segment,
            offset: 0,
            input: [0; 64],
        }
    }

    fn input_of(&mut self, index: u64) -> [u8; 64] {
        let start = if index.is_multiple_of(self.segment) {
            0
        } else {
            32
        };
        for byte in &mut self.input[start..] {
            *byte = stream_byte(self.offset);
            self.offset += 1;
        }
        self.input
    }
}

fn public_of(input: &[u8; 64]) -> PublicIdentity {
    let mut candidate = CandidateInput::zeroed();
    *candidate.as_mut_bytes() = *input;
    Identity::derive(&candidate).public()
}

fn hex(bytes: &[u8]) -> Vec<u8> {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    bytes
        .iter()
        .flat_map(|b| [DIGITS[usize::from(b >> 4)], DIGITS[usize::from(b & 15)]])
        .collect()
}

fn segmented(length: u32) -> CandidateGenerator {
    CandidateGenerator::new(Mode::Segmented { length }).unwrap()
}

// Go: TestSegmentedEntropyAccounting
#[test]
fn small_segments_consume_32_bytes_per_candidate_plus_32_per_segment_start() {
    for segment in [1u32, 4, 1000] {
        let n = 17u64;
        let source = Stream::new();
        let mut generator = segmented(segment);
        let mut replay = Replay::new(u64::from(segment));
        for index in 0..n {
            let got = generator.next(&source).unwrap().public();
            assert_eq!(got, public_of(&replay.input_of(index)), "segment {segment}");
        }
        let starts = n.div_ceil(u64::from(segment));
        assert_eq!(source.served(), 32 * n + 32 * starts, "segment {segment}");
    }
}

// Go: TestSegmentedEntropyAccounting, TestEachCandidateConsumesExactly64FreshReaderBytes
// (production length, one pass with checkpoints)
#[test]
fn production_segment_consumes_64_then_32_per_candidate_then_64_again() {
    let source = Stream::new();
    let mut generator = segmented(65_536);
    let mut candidates = 0u64;
    let mut run_to = |target: u64, generator: &mut CandidateGenerator| {
        while candidates < target {
            assert!(generator.next(&source).is_ok());
            candidates += 1;
        }
        source.served()
    };
    assert_eq!(run_to(1, &mut generator), 64);
    assert_eq!(run_to(65_536, &mut generator), 64 + 65_535 * 32);
    assert_eq!(run_to(65_537, &mut generator), 64 + 65_535 * 32 + 64);
    assert_eq!(run_to(131_073, &mut generator), 2 * (64 + 65_535 * 32) + 64);
}

// Go: TestEachCandidateConsumesExactly64FreshReaderBytes,
// TestIndependentEntropyAccountingAndPartialFailures
#[test]
fn independent_mode_consumes_64_bytes_per_candidate() {
    let source = Stream::new();
    let mut generator = CandidateGenerator::new(Mode::Independent).unwrap();
    let mut replay = Replay::new(1);
    for index in 0..9u64 {
        let got = generator.next(&source).unwrap().public();
        assert_eq!(got, public_of(&replay.input_of(index)));
        assert_eq!(source.served(), 64 * (index + 1));
    }
}

#[test]
fn segment_length_one_equals_independent_mode() {
    let (a, b) = (Stream::new(), Stream::new());
    let mut independent = CandidateGenerator::new(Mode::Independent).unwrap();
    let mut one = segmented(1);
    for _ in 0..5 {
        let x = independent.next(&a).unwrap().public();
        let y = one.next(&b).unwrap().public();
        assert_eq!(x, y);
    }
    assert_eq!(a.served(), b.served());
}

/// Reading ahead must change only the size of the reads: the same candidate
/// gets the same bytes, and a caller that asks for exactly `wanted` candidates
/// consumes exactly what it would one seed at a time.
#[test]
fn reading_ahead_gives_the_same_candidates_and_consumes_the_same_bytes() {
    let batch = SEED_BATCH as u64;
    for segment in [1u32, 2, 3, 8, 9, 10, 63, 64, 65, 66, 200] {
        for total in [1u64, 2, 8, 9, 10, 63, 64, 65, 66, 130, 401] {
            let source = Stream::new();
            let mut generator = segmented(segment);
            let mut replay = Replay::new(u64::from(segment));
            for index in 0..total {
                let got = generator.next_of(&source, total - index).unwrap().public();
                assert_eq!(
                    got,
                    public_of(&replay.input_of(index)),
                    "segment {segment} total {total} index {index}"
                );
            }
            let starts = total.div_ceil(u64::from(segment));
            assert_eq!(
                source.served(),
                32 * total + 32 * starts,
                "segment {segment} total {total}"
            );
        }
    }
    // An unbounded caller reads whole batches, but never past the segment:
    // (candidates asked for, bytes consumed by then).
    let source = Stream::new();
    let mut generator = segmented(200);
    let mut candidates = 0u64;
    for (upto, bytes) in [
        (1u64, 64),
        (2, 64 + 32 * batch),
        (1 + batch, 64 + 32 * batch),
        (2 + batch, 64 + 32 * 2 * batch),
        (200, 64 + 32 * 199),
        (201, 64 + 32 * 199 + 64),
    ] {
        while candidates < upto {
            assert!(generator.next_of(&source, u64::MAX).is_ok());
            candidates += 1;
        }
        assert_eq!(source.served(), bytes, "after {upto}");
    }
}

// Go: TestSearcherPropagatesRandomSourceFailure
#[test]
fn a_failing_source_returns_the_wrapped_error_and_never_panics() {
    for mode in [Mode::Independent, Mode::Segmented { length: 4 }] {
        let mut generator = CandidateGenerator::new(mode).unwrap();
        for _ in 0..3 {
            let error = generator.next(&Broken).err().unwrap();
            assert_eq!(
                error.to_string(),
                "secure random source failed: injected random failure"
            );
            assert_eq!(error.entropy().message(), "injected random failure");
        }
    }
}

/// Fails the `fail_call`-th read after `partial` bytes, then expects the
/// generator to start a fresh segment with 64 bytes.
fn check_recovery(length: u32, fail_call: u64, partial: usize) {
    let source = Stream::failing(fail_call, partial);
    let mut generator = segmented(length);
    let mut replay = Replay::new(u64::from(length));
    // Calls before the failing one succeed.
    for index in 0..fail_call - 1 {
        let got = generator.next(&source).unwrap().public();
        assert_eq!(got, public_of(&replay.input_of(index)));
    }
    let served_before = source.served();
    let error = generator.next(&source).err().unwrap();
    assert_eq!(
        error.to_string(),
        "secure random source failed: injected random failure"
    );
    assert_eq!(
        source.served(),
        served_before,
        "a failed read is not counted"
    );
    // Recovery: a fresh segment, so 64 bytes, and a full derivation of them.
    let mut restart = Replay::new(u64::from(length));
    restart.offset = served_before;
    let expected = public_of(&restart.input_of(0));
    let got = generator.next(&source).unwrap().public();
    assert_eq!(
        got, expected,
        "length {length} fail {fail_call} partial {partial}"
    );
    assert_eq!(source.served(), served_before + 64);
    // The segment then continues normally from the new start.
    let got = generator.next(&source).unwrap().public();
    let expected_next = if length > 1 {
        public_of(&restart.input_of(1))
    } else {
        public_of(&restart.input_of(0))
    };
    assert_eq!(got, expected_next);
}

// Go: TestIndependentEntropyAccountingAndPartialFailures
#[test]
fn failure_at_the_segment_start_mid_segment_and_rollover_recovers_with_64_bytes() {
    for partial in [0, 1, 31, 32, 63] {
        // Segment length 4: call 1 is a start, 3 is mid-segment, 5 is the rollover.
        for fail_call in [1, 2, 3, 4, 5, 6] {
            check_recovery(4, fail_call, partial);
        }
        check_recovery(1, 3, partial);
    }
}

#[test]
fn a_partial_fill_is_never_used_as_a_candidate() {
    // The partial bytes would give a different identity than the full read.
    let source = Stream::failing(1, 63);
    let mut generator = CandidateGenerator::new(Mode::Independent).unwrap();
    assert!(generator.next(&source).is_err());
    let mut replay = Replay::new(1);
    assert_eq!(
        generator.next(&source).unwrap().public(),
        public_of(&replay.input_of(0))
    );
}

// Go: TestSegmentedDifferentialCorpus
#[test]
fn rederived_signing_half_equals_a_full_derivation_for_all_131_vectors() {
    let mut count = 0;
    for line in VECTORS.lines().skip(2) {
        let raw = line.split(' ').next().unwrap();
        let mut input = CandidateInput::zeroed();
        for (byte, pair) in input
            .as_mut_bytes()
            .iter_mut()
            .zip(raw.as_bytes().chunks(2))
        {
            *byte = u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap();
        }
        let mut actual = Identity::derive(&input);
        for byte in &mut input.as_mut_bytes()[32..] {
            *byte ^= 0xa5;
        }
        let seed: [u8; 32] = input.as_bytes()[32..].try_into().unwrap();
        actual.rederive_signing_half(&seed);
        let expected = Identity::derive(&input);
        assert_eq!(actual.public(), expected.public());
        let (mut a, mut e) = ([0; 64], [0; 64]);
        actual.private_file_bytes(&mut a);
        expected.private_file_bytes(&mut e);
        assert_eq!(a, e);
        assert!(actual.verify_consistency().is_ok());
        count += 1;
    }
    assert_eq!(count, 131);
}

#[test]
fn derive_into_equals_derive_for_all_131_vectors_into_a_used_slot() {
    // One slot, reused for every vector, starts from an unrelated identity.
    let mut slot = Identity::derive(&CandidateInput::zeroed());
    let mut count = 0;
    for line in VECTORS.lines().skip(2) {
        let raw = line.split(' ').next().unwrap();
        let mut input = CandidateInput::zeroed();
        for (byte, pair) in input
            .as_mut_bytes()
            .iter_mut()
            .zip(raw.as_bytes().chunks(2))
        {
            *byte = u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap();
        }
        slot.derive_into(&input);
        let fresh = Identity::derive(&input);
        assert_eq!(slot.public(), fresh.public());
        let (mut a, mut f) = ([0; 64], [0; 64]);
        slot.private_file_bytes(&mut a);
        fresh.private_file_bytes(&mut f);
        assert_eq!(a, f);
        assert!(slot.verify_consistency().is_ok());
        count += 1;
    }
    assert_eq!(count, 131);
}

// Go: TestSegmentedDifferentialCorpus (through the generator)
#[test]
fn generator_second_candidate_equals_a_full_derivation_of_the_xored_input() {
    for line in VECTORS.lines().skip(2) {
        let raw = line.split(' ').next().unwrap();
        let mut bytes = [0u8; 64];
        for (byte, pair) in bytes.iter_mut().zip(raw.as_bytes().chunks(2)) {
            *byte = u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap();
        }
        let mut stream = bytes.to_vec();
        let mut modified = bytes;
        for byte in &mut modified[32..] {
            *byte ^= 0xa5;
        }
        stream.extend_from_slice(&modified[32..]);
        let source = Scripted::new(stream);
        let mut generator = segmented(2);
        assert_eq!(generator.next(&source).unwrap().public(), public_of(&bytes));
        let second = generator.next(&source).unwrap();
        assert_eq!(second.public(), public_of(&modified));
        assert!(second.verify_consistency().is_ok());
    }
}

/// Serves a fixed byte stream; fails when it runs out (Go's `streamReader`).
struct Scripted {
    state: Mutex<(Vec<u8>, usize)>,
}

impl Scripted {
    fn new(stream: Vec<u8>) -> Self {
        Self {
            state: Mutex::new((stream, 0)),
        }
    }
}

impl EntropySource for Scripted {
    fn fill(&self, buf: &mut [u8]) -> Result<(), EntropyError> {
        let mut state = self.state.lock().unwrap();
        let (stream, offset) = &mut *state;
        let end = offset.checked_add(buf.len()).filter(|e| *e <= stream.len());
        let end = end.ok_or_else(|| EntropyError::new("unexpected EOF"))?;
        buf.copy_from_slice(&stream[*offset..end]);
        *offset = end;
        Ok(())
    }
}

// Go: TestSegmentedLaterWinnerAndBoundary
#[test]
fn a_matching_candidate_is_returned_at_exactly_its_position() {
    for segment in [1u64, 3, 1000] {
        for n in [1u64, 2, 3, 4, 7] {
            let mut replay = Replay::new(segment);
            let mut expected = public_of(&replay.input_of(0));
            for index in 1..n {
                expected = public_of(&replay.input_of(index));
            }
            let matcher = Matcher::new(&hex(&expected.address), b"").unwrap();
            let source = Stream::new();
            let mut generator = segmented(u32::try_from(segment).unwrap());
            let mut found = 0u64;
            for attempt in 1..=n {
                let candidate = generator.next(&source).unwrap();
                if matcher.matches(candidate.address()) {
                    found = attempt;
                    break;
                }
            }
            assert_eq!(found, n, "segment {segment}");
            let winner = generator.take_winner();
            assert_eq!(winner.public(), expected);
            assert!(winner.verify_consistency().is_ok());
            let consumed = 32 * n + 32 * n.div_ceil(segment);
            assert_eq!(source.served(), consumed, "segment {segment} n {n}");
        }
    }
}

// Go: TestSegmentedLaterWinnerAndBoundary (production boundary)
#[test]
fn winners_at_candidates_65536_and_65537_are_found_exactly_there() {
    let mut replay = Replay::new(65_536);
    let mut addresses = Vec::new();
    for index in 0..65_537u64 {
        let input = replay.input_of(index);
        if index >= 65_535 {
            addresses.push(public_of(&input));
        }
    }
    let matchers = [addresses[0], addresses[1]]
        .map(|public| (Matcher::new(&hex(&public.address), b"").unwrap(), public));
    let source = Stream::new();
    let mut generator = segmented(65_536);
    let mut hits = [0u64; 2];
    for attempt in 1..=65_537u64 {
        let candidate = generator.next(&source).unwrap();
        for (slot, (matcher, public)) in hits.iter_mut().zip(&matchers) {
            if matcher.matches(candidate.address()) {
                assert_eq!(*slot, 0, "a candidate matched twice");
                assert_eq!(candidate.public(), *public);
                *slot = attempt;
            }
        }
    }
    assert_eq!(hits, [65_536, 65_537]);
    // After 65,537 candidates the stream is at the second segment start.
    assert_eq!(source.served(), 64 + 65_535 * 32 + 64);
}
