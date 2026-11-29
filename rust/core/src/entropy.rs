//! The source of candidate bytes, as an interface.
//!
//! Port of the `io.Reader` that Go's `searcher` reads. The core contains no
//! randomness: production code supplies an operating-system source (the
//! command-line crate), tests supply deterministic ones.

use core::fmt;

/// Longest message an [`EntropyError`] keeps, in bytes. Longer text is cut at
/// a character boundary.
const MESSAGE_CAPACITY: usize = 100;

/// A source of bytes that may be shared by all workers, like Go's shared
/// `io.Reader`.
pub trait EntropySource: Sync {
    /// Fill `buf` completely or return an error. A partial fill is an error:
    /// the caller wipes whatever was written and never uses it.
    fn fill(&self, buf: &mut [u8]) -> Result<(), EntropyError>;
}

/// Why a source could not fill a buffer. Its `Display` is the text that
/// callers wrap as `secure random source failed: <inner>`.
///
/// The text lives inline, so creating one never allocates. It is not secret.
#[derive(Clone, PartialEq, Eq)]
pub struct EntropyError {
    len: u8,
    text: [u8; MESSAGE_CAPACITY],
}

/// Appends text to an [`EntropyError`], dropping what does not fit.
struct Truncating<'a>(&'a mut EntropyError);

impl fmt::Write for Truncating<'_> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let used = usize::from(self.0.len);
        let room = MESSAGE_CAPACITY.saturating_sub(used);
        let take = s.floor_char_boundary(room);
        self.0.text[used..used.saturating_add(take)].copy_from_slice(&s.as_bytes()[..take]);
        // `used + take <= MESSAGE_CAPACITY`, which is below 256.
        self.0.len = u8::try_from(used.saturating_add(take)).unwrap_or(u8::MAX);
        Ok(())
    }
}

impl EntropyError {
    /// Keeps the `Display` text of `message` (cut at 100 bytes).
    #[must_use]
    pub fn new(message: impl fmt::Display) -> Self {
        use fmt::Write;
        let mut error = Self {
            len: 0,
            text: [0; MESSAGE_CAPACITY],
        };
        // Our writer never fails; a `Display` that does leaves a shorter text.
        let _ = write!(Truncating(&mut error), "{message}");
        error
    }

    #[must_use]
    pub fn message(&self) -> &str {
        let text = &self.text[..usize::from(self.len).min(MESSAGE_CAPACITY)];
        core::str::from_utf8(text).unwrap_or("")
    }
}

impl fmt::Display for EntropyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}

impl fmt::Debug for EntropyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("EntropyError")
            .field(&self.message())
            .finish()
    }
}

impl std::error::Error for EntropyError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn message_round_trips_through_display() {
        let error = EntropyError::new("injected random failure");
        assert_eq!(error.to_string(), "injected random failure");
        assert_eq!(error.message(), "injected random failure");
    }

    #[test]
    fn long_text_is_cut_on_a_character_boundary() {
        // 3-byte characters: 100 is not a multiple of 3, so the cut must back up.
        let long = "€".repeat(50);
        let error = EntropyError::new(&long);
        assert_eq!(error.message().len(), 99);
        assert!(long.starts_with(error.message()));
        let exact = "a".repeat(MESSAGE_CAPACITY);
        assert_eq!(EntropyError::new(&exact).message(), exact);
    }

    #[test]
    fn empty_message_is_empty() {
        assert_eq!(EntropyError::new("").message(), "");
    }
}
