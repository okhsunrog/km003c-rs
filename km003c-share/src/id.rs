//! Capture ids and delete tokens.
//!
//! An id is 64 random bits written as 13 lowercase base32 characters
//! (`a`-`z`, `2`-`7`), so links cannot be guessed or counted through. A
//! delete token is 160 random bits in the same alphabet; the database keeps
//! only its SHA-256 hash, and tokens are compared by hash in constant time.

use std::fmt;

use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";

/// Characters in a capture id.
pub const ID_LENGTH: usize = 13;

/// The public id of an uploaded capture.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CaptureId(String);

impl CaptureId {
    /// A new random id.
    pub fn random() -> Self {
        Self(encode_bits(u128::from(rand::random::<u64>()), ID_LENGTH))
    }

    /// The id in `text`, if it has the shape of one. Says nothing about
    /// whether such a capture exists.
    pub fn parse(text: &str) -> Option<Self> {
        let valid = text.len() == ID_LENGTH && text.bytes().all(|byte| ALPHABET.contains(&byte));
        // 13 characters hold 65 bits; an id never sets the top one.
        (valid && text.as_bytes()[0] <= b'p').then(|| Self(text.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for CaptureId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A secret that lets the uploader delete a capture.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeleteToken(String);

impl DeleteToken {
    /// A new random token.
    pub fn random() -> Self {
        let bits: [u8; 20] = rand::random();
        let mut text = String::with_capacity(32);
        for half in bits.chunks(10) {
            let mut value = 0u128;
            for &byte in half {
                value = (value << 8) | u128::from(byte);
            }
            text.push_str(&encode_bits(value, 16));
        }
        Self(text)
    }

    pub fn from_text(text: &str) -> Self {
        Self(text.trim().to_string())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The SHA-256 hash the database stores.
    pub fn hash(&self) -> Vec<u8> {
        Sha256::digest(self.0.as_bytes()).to_vec()
    }

    /// Whether this token hashes to `stored`, compared in constant time.
    pub fn matches(&self, stored: &[u8]) -> bool {
        self.hash().ct_eq(stored).into()
    }
}

/// The lowest `5 * length` bits of `value` in base32, most significant first.
fn encode_bits(value: u128, length: usize) -> String {
    (0..length)
        .rev()
        .map(|position| char::from(ALPHABET[((value >> (position * 5)) & 31) as usize]))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_round_trip_and_differ() {
        let first = CaptureId::random();
        let second = CaptureId::random();
        assert_ne!(first, second);
        assert_eq!(first.as_str().len(), ID_LENGTH);
        assert_eq!(CaptureId::parse(first.as_str()), Some(first));
    }

    #[test]
    fn parse_rejects_other_shapes() {
        for text in [
            "",
            "abc",
            "ABCDEFGHIJKLM",
            "abcdefghijk1m",
            "zzzzzzzzzzzzz",
            "abcdefghijklmn",
        ] {
            assert_eq!(CaptureId::parse(text), None, "{text}");
        }
        assert!(CaptureId::parse("aaaaaaaaaaaaa").is_some());
        assert!(CaptureId::parse("p777777777777").is_some());
        assert!(CaptureId::parse("q777777777777").is_none());
    }

    #[test]
    fn tokens_match_only_their_hash() {
        let token = DeleteToken::random();
        assert_eq!(token.as_str().len(), 32);
        let stored = token.hash();
        assert!(token.matches(&stored));
        assert!(DeleteToken::from_text(&format!(" {} ", token.as_str())).matches(&stored));
        assert!(!DeleteToken::random().matches(&stored));
        assert!(!token.matches(&stored[..16]));
    }
}
