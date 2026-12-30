//! The candidate generator: one worker's source of identities.
//!
//! Port of the entropy handling in `search.go` `(*searcher).worker`. A
//! generator is a pure state machine over an [`EntropySource`]:
//!
//! * the first candidate of a segment takes 64 fresh bytes and derives the
//!   whole identity (`deriveCandidate`);
//! * every further candidate of that segment takes 32 fresh bytes, which
//!   replace the Ed25519 seed (`rederiveSigningHalf`), so the X25519 half is
//!   shared inside a segment;
//! * after `length` candidates the next one starts a new segment.
//!
//! Independent mode is a segment length of 1, so every candidate takes 64
//! bytes. The bytes drawn for a candidate are exactly Go's.
//!
//! A caller that knows how many more candidates it will ask for may let the
//! generator read their seeds in one call ([`CandidateGenerator::next_of`]).
//! Which bytes a candidate gets does not change: the read never passes the end
//! of the segment, and the seeds are used in stream order.
//!
//! The generator owns one identity slot, one input buffer and one seed
//! buffer, so a candidate allocates nothing. Everything secret is wiped on
//! error and on drop.
//!
//! ```compile_fail,E0277
//! fn needs<T: Clone>() {}
//! needs::<lxmf_vanity_core::generator::CandidateGenerator>();
//! ```
//!
//! ```compile_fail,E0277
//! fn needs<T: std::fmt::Debug>() {}
//! needs::<lxmf_vanity_core::generator::CandidateGenerator>();
//! ```

use core::fmt;

use curve25519_dalek::edwards::EdwardsPoint;
use ed25519_dalek::hazmat::ExpandedSecretKey;
use zeroize::Zeroize;

use crate::entropy::{EntropyError, EntropySource};
use crate::identity::{CandidateInput, Identity};

/// Go's `defaultSegmentLength` (`1 << 16`).
pub const DEFAULT_SEGMENT_LENGTH: u32 = 1 << 16;

/// Bound on seeds waiting in memory, and the batch size for Ed25519 public
/// keys. On macOS 8 and 64 measured the same before keys were batched
/// (rust/BENCHMARKS.md); 64 is now about 4% faster there in isolation, and 8
/// still keeps fewer secrets waiting.
pub const SEED_BATCH: usize = if cfg!(target_os = "macos") { 8 } else { 64 };

/// How candidates share entropy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// Every candidate draws 64 fresh bytes (segment length 1).
    Independent,
    /// `length` candidates share one X25519 half. The production length is
    /// [`DEFAULT_SEGMENT_LENGTH`]; zero is rejected.
    Segmented { length: u32 },
}

/// A segment length of zero. The text is Go's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidSegmentLength;

impl fmt::Display for InvalidSegmentLength {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("segment length must be positive")
    }
}

impl std::error::Error for InvalidSegmentLength {}

impl Mode {
    /// The number of candidates per segment, at least 1.
    pub fn segment_length(self) -> Result<u32, InvalidSegmentLength> {
        match self {
            Mode::Independent => Ok(1),
            Mode::Segmented { length: 0 } => Err(InvalidSegmentLength),
            Mode::Segmented { length } => Ok(length),
        }
    }
}

/// The entropy source failed. Go wraps the reader's error the same way.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GenerateError(EntropyError);

impl GenerateError {
    /// The source's own error.
    #[must_use]
    pub fn entropy(&self) -> &EntropyError {
        &self.0
    }
}

impl fmt::Display for GenerateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "secure random source failed: {}", self.0)
    }
}

impl std::error::Error for GenerateError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.0)
    }
}

/// One worker's candidate source. Holds secrets: no `Debug`, `Clone` or
/// serialization, and everything is wiped when it is dropped.
pub struct CandidateGenerator {
    segment_length: u32,
    /// Candidates still to come from the current segment. 0 means the next
    /// candidate starts a new one.
    left: u32,
    /// Receives the 64 bytes of a segment start; wiped right after use.
    input: CandidateInput,
    /// Receive the 32 bytes of later candidates. `seeds[used..filled]` are
    /// still waiting; each is wiped right after use, the rest are zero.
    seeds: [[u8; 32]; SEED_BATCH],
    /// Ed25519 public keys of `seeds[..filled]`, computed together at refill.
    publics: [[u8; 32]; SEED_BATCH],
    used: usize,
    filled: usize,
    /// The current candidate. Before the first one, and after a wipe, it is
    /// the identity of an all-zero input, which holds no secret.
    slot: Identity,
}

impl CandidateGenerator {
    /// Fails only for `Segmented { length: 0 }`.
    pub fn new(mode: Mode) -> Result<Self, InvalidSegmentLength> {
        Ok(Self {
            segment_length: mode.segment_length()?,
            left: 0,
            input: CandidateInput::zeroed(),
            seeds: [[0; 32]; SEED_BATCH],
            publics: [[0; 32]; SEED_BATCH],
            used: 0,
            filled: 0,
            slot: Self::blank(),
        })
    }

    fn blank() -> Identity {
        Identity::derive(&CandidateInput::zeroed())
    }

    /// Produces the next candidate and returns it, borrowed from the slot, so
    /// it is valid until the next call. Does not allocate.
    ///
    /// On an entropy error everything that was partly filled is wiped, the
    /// generator forgets its segment (the next call draws 64 fresh bytes) and
    /// the error is returned. Nothing is counted as a candidate.
    pub fn next(&mut self, source: &dyn EntropySource) -> Result<&Identity, GenerateError> {
        self.next_of(source, 1)
    }

    /// Like [`CandidateGenerator::next`], for a caller that will ask for
    /// `wanted` candidates, this one included: the seeds of up to
    /// [`SEED_BATCH`] of them, within the segment, are read in one call. A
    /// caller that stops sooner only loses the unused seeds, which are wiped
    /// with the generator.
    pub fn next_of(
        &mut self,
        source: &dyn EntropySource,
        wanted: u64,
    ) -> Result<&Identity, GenerateError> {
        match self.left.checked_sub(1) {
            None => {
                if let Err(error) = source.fill(self.input.as_mut_bytes()) {
                    return Err(self.fail(error));
                }
                // In place: no by-value copy of the secrets on the stack.
                self.slot.derive_into(&self.input);
                self.input.as_mut_bytes().zeroize();
                self.left = self.segment_length.saturating_sub(1);
            }
            Some(rest) => {
                if self.used == self.filled {
                    // Never past this segment: the 64 bytes of the next start
                    // follow these seeds in the stream.
                    let count = wanted
                        .min(u64::from(rest).saturating_add(1))
                        .clamp(1, SEED_BATCH as u64);
                    // At most `SEED_BATCH`, so the cast is exact.
                    let count = count as usize;
                    if let Err(error) = source.fill(self.seeds[..count].as_flattened_mut()) {
                        return Err(self.fail(error));
                    }
                    self.publics = batch_publics(&self.seeds, count);
                    self.used = 0;
                    self.filled = count;
                }
                // Go reads the seed straight into the identity; the seed
                // buffer is the one extra copy, wiped right after.
                let seed = &mut self.seeds[self.used];
                self.slot
                    .install_signing_half(seed, &self.publics[self.used]);
                seed.zeroize();
                self.used = self.used.saturating_add(1);
                self.left = rest;
            }
        }
        Ok(&self.slot)
    }

    /// Moves the current candidate out to the caller, who owns and must wipe
    /// it, and wipes the slot. The next call starts a new segment, because
    /// the slot no longer holds the segment's X25519 half.
    #[must_use]
    pub fn take_winner(&mut self) -> Identity {
        self.forget_segment();
        core::mem::replace(&mut self.slot, Self::blank())
    }

    fn fail(&mut self, error: EntropyError) -> GenerateError {
        self.wipe();
        GenerateError(error)
    }

    /// The next candidate starts a new segment; seeds read for this one are
    /// wiped unused.
    fn forget_segment(&mut self) {
        self.left = 0;
        self.used = 0;
        self.filled = 0;
        self.seeds.as_flattened_mut().zeroize();
        self.publics.as_flattened_mut().zeroize();
    }

    /// Wipes every buffer and forgets the segment.
    fn wipe(&mut self) {
        self.forget_segment();
        self.input.as_mut_bytes().zeroize();
        // Drop wipes the previous identity before the slot is reused.
        self.slot = Self::blank();
    }
}

/// The Ed25519 public keys of the first `count` seeds, sharing one constant-time
/// field inversion (Montgomery's trick in `compress_batch`). Each key keeps its
/// own seed and scalar. Unused slots hold the identity point and are not read.
/// Does not allocate. Public for the timing check in `tools/ct_timing`.
pub fn batch_publics(seeds: &[[u8; 32]; SEED_BATCH], count: usize) -> [[u8; 32]; SEED_BATCH] {
    let mut points = [EdwardsPoint::default(); SEED_BATCH];
    for (point, seed) in points.iter_mut().zip(seeds.iter().take(count)) {
        // Same table multiplication as `SigningKey::from_bytes`. The expanded
        // key zeroizes itself when dropped.
        *point = EdwardsPoint::mul_base(&ExpandedSecretKey::from(seed).scalar);
    }
    let publics = EdwardsPoint::compress_batch(&points).map(|p| p.to_bytes());
    points.zeroize();
    publics
}

impl Drop for CandidateGenerator {
    fn drop(&mut self) {
        // CandidateInput and Identity wipe themselves on drop. Only the
        // seed buffer needs our help. No replacement key pair is needed.
        self.forget_segment();
    }
}

#[cfg(test)]
mod tests {
    use core::sync::atomic::{AtomicBool, Ordering};

    use super::*;

    /// Fills with `fill` bytes, or fails after writing a prefix.
    struct Source {
        fill: u8,
        fail: AtomicBool,
        partial: usize,
    }

    impl Source {
        fn new(fill: u8) -> Self {
            Self {
                fill,
                fail: AtomicBool::new(false),
                partial: 0,
            }
        }
    }

    impl EntropySource for Source {
        fn fill(&self, buf: &mut [u8]) -> Result<(), EntropyError> {
            if self.fail.load(Ordering::Relaxed) {
                let n = self.partial.min(buf.len());
                buf[..n].fill(self.fill);
                return Err(EntropyError::new("injected random failure"));
            }
            buf.fill(self.fill);
            Ok(())
        }
    }

    fn blank_file() -> [u8; 64] {
        let mut file = [0; 64];
        Generator::blank().private_file_bytes(&mut file);
        file
    }

    type Generator = CandidateGenerator;

    const NO_SEEDS: [[u8; 32]; SEED_BATCH] = [[0; 32]; SEED_BATCH];

    /// A segmented generator one candidate into its segment, with a batch of
    /// seeds read and one of them used.
    fn mid_batch() -> Generator {
        let mut generator = Generator::new(Mode::Segmented { length: 1000 }).unwrap();
        let source = Source::new(0x33);
        assert!(generator.next_of(&source, 100).is_ok());
        assert!(generator.next_of(&source, 99).is_ok());
        assert_eq!((generator.used, generator.filled), (1, SEED_BATCH));
        generator
    }

    /// Distinct bytes for every position in the stream.
    #[derive(Default)]
    struct Counter(core::sync::atomic::AtomicU64);

    impl EntropySource for Counter {
        fn fill(&self, buf: &mut [u8]) -> Result<(), EntropyError> {
            for b in buf {
                let n = self.0.fetch_add(1, Ordering::Relaxed);
                *b = (n.wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 56) as u8;
            }
            Ok(())
        }
    }

    #[test]
    fn batched_public_keys_match_a_fresh_derivation() {
        // Partial batches, segment boundaries and full batches.
        let source = Counter::default();
        let mut generator = Generator::new(Mode::Segmented { length: 150 }).unwrap();
        for left in (1..=400_u64).rev() {
            let candidate = generator.next_of(&source, left % 70 + 1).unwrap();
            assert!(candidate.verify_consistency().is_ok());
        }
    }

    #[test]
    fn a_used_seed_is_wiped_at_once_and_the_waiting_ones_are_kept() {
        let generator = mid_batch();
        assert_eq!(generator.seeds[0], [0; 32]);
        assert!(generator.seeds[1..].iter().all(|seed| *seed == [0x33; 32]));
    }

    #[test]
    fn forgetting_a_segment_and_taking_a_winner_wipe_waiting_seeds() {
        // Drop forgets the segment before the other fields drop.
        let mut generator = mid_batch();
        generator.forget_segment();
        assert_eq!(generator.seeds, NO_SEEDS);
        assert_eq!((generator.used, generator.filled), (0, 0));
        let mut generator = mid_batch();
        let _winner = generator.take_winner();
        assert_eq!(generator.seeds, NO_SEEDS);
        assert_eq!((generator.used, generator.filled), (0, 0));
    }

    #[test]
    fn a_partial_batch_is_wiped_on_failure() {
        let mut generator = Generator::new(Mode::Segmented { length: 1000 }).unwrap();
        let mut source = Source::new(0xee);
        assert!(generator.next(&source).is_ok());
        source.partial = SEED_BATCH * 32 - 1;
        source.fail.store(true, Ordering::Relaxed);
        assert!(generator.next_of(&source, u64::MAX).is_err());
        assert_eq!(generator.seeds, NO_SEEDS);
        assert_eq!(
            (generator.used, generator.filled, generator.left),
            (0, 0, 0)
        );
    }

    #[test]
    fn zero_segment_length_is_rejected_with_gos_text() {
        let error = Generator::new(Mode::Segmented { length: 0 }).err();
        assert_eq!(error, Some(InvalidSegmentLength));
        assert_eq!(
            InvalidSegmentLength.to_string(),
            "segment length must be positive"
        );
        assert_eq!(Mode::Independent.segment_length(), Ok(1));
        assert_eq!(
            Mode::Segmented { length: 65_536 }.segment_length(),
            Ok(DEFAULT_SEGMENT_LENGTH)
        );
    }

    #[test]
    fn error_text_wraps_the_source_error_like_go() {
        let error = GenerateError(EntropyError::new("injected random failure"));
        assert_eq!(
            error.to_string(),
            "secure random source failed: injected random failure"
        );
    }

    // Go: TestIndependentEntropyAccountingAndPartialFailures
    #[test]
    fn partial_fill_is_wiped_on_failure_at_a_segment_start() {
        for partial in [0, 1, 31, 63] {
            let mut generator = Generator::new(Mode::Segmented { length: 4 }).unwrap();
            let mut source = Source::new(0xee);
            source.partial = partial;
            source.fail.store(true, Ordering::Relaxed);
            assert!(generator.next(&source).is_err());
            assert_eq!(generator.input.as_bytes(), &[0; 64], "partial {partial}");
            assert_eq!(generator.left, 0);
        }
    }

    #[test]
    fn partial_seed_is_wiped_and_the_segment_forgotten_on_failure() {
        for partial in [0, 1, 31] {
            let mut generator = Generator::new(Mode::Segmented { length: 4 }).unwrap();
            let mut source = Source::new(0xee);
            assert!(generator.next(&source).is_ok());
            assert_eq!(generator.left, 3);
            source.partial = partial;
            source.fail.store(true, Ordering::Relaxed);
            assert!(generator.next(&source).is_err());
            assert_eq!(generator.seeds, NO_SEEDS, "partial {partial}");
            assert_eq!(generator.left, 0);
            let mut file = [0; 64];
            generator.slot.private_file_bytes(&mut file);
            assert_eq!(file, blank_file(), "the stale candidate is gone");
        }
    }

    #[test]
    fn input_and_seed_are_clear_after_every_successful_candidate() {
        let mut generator = Generator::new(Mode::Segmented { length: 3 }).unwrap();
        let source = Source::new(0x5a);
        for _ in 0..7 {
            assert!(generator.next(&source).is_ok());
            assert_eq!(generator.input.as_bytes(), &[0; 64]);
            assert_eq!(generator.seeds, NO_SEEDS);
        }
    }

    #[test]
    fn wipe_leaves_no_secret_in_any_buffer_or_the_slot() {
        let mut generator = Generator::new(Mode::Independent).unwrap();
        let source = Source::new(0x77);
        assert!(generator.next(&source).is_ok());
        let mut file = [0; 64];
        generator.slot.private_file_bytes(&mut file);
        assert_ne!(file, blank_file(), "the candidate was in the slot");
        generator.wipe();
        generator.slot.private_file_bytes(&mut file);
        assert_eq!(file, blank_file());
        assert_eq!(generator.input.as_bytes(), &[0; 64]);
        assert_eq!(generator.seeds, NO_SEEDS);
        assert_eq!(generator.left, 0);
    }

    #[test]
    fn take_winner_wipes_the_slot_and_starts_a_new_segment() {
        let mut generator = Generator::new(Mode::Segmented { length: 4 }).unwrap();
        let source = Source::new(0x21);
        let expected = generator.next(&source).map(Identity::public).unwrap();
        let winner = generator.take_winner();
        assert_eq!(winner.public(), expected);
        let mut file = [0; 64];
        generator.slot.private_file_bytes(&mut file);
        assert_eq!(file, blank_file());
        assert_eq!(generator.left, 0);
    }
}
