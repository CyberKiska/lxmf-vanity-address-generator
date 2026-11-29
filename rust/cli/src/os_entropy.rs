//! The production entropy source: the operating system's random generator,
//! reached only through `getrandom`.
//!
//! There is no userspace generator and no fallback of any kind. Go 1.24 and
//! later terminate the process when the OS generator fails (`crypto/rand`);
//! here the failure is returned as an error, with the OS error text kept
//! (register entry `DEV-entropy-failure`).

use lxmf_vanity_core::entropy::{EntropyError, EntropySource};

/// Fills buffers straight from the OS. Holds no state, so one value serves
/// every worker.
pub struct OsEntropy;

impl EntropySource for OsEntropy {
    fn fill(&self, buf: &mut [u8]) -> Result<(), EntropyError> {
        // `getrandom::fill` either fills the whole buffer or fails.
        getrandom::fill(buf).map_err(EntropyError::new)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn os_entropy_fills_independent_buffers() {
        let (mut a, mut b) = ([0u8; 64], [0u8; 64]);
        assert!(OsEntropy.fill(&mut a).is_ok());
        assert!(OsEntropy.fill(&mut b).is_ok());
        // 2^-512 chance of a false failure.
        assert_ne!(a, [0; 64]);
        assert_ne!(a, b);
    }

    #[test]
    fn os_entropy_accepts_an_empty_buffer() {
        assert!(OsEntropy.fill(&mut []).is_ok());
    }

    #[test]
    fn getrandom_error_text_is_kept() {
        // The mapping keeps the text of the underlying error.
        let error = getrandom::Error::UNSUPPORTED;
        let expected = error.to_string();
        assert_eq!(EntropyError::new(error).message(), expected);
        assert!(!expected.is_empty());
    }
}
