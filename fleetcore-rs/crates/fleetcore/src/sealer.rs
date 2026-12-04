//! Seals secrets before they are stored: AES-256-GCM with a random 96-bit nonce.

use aes_gcm::aead::{Aead, KeyInit, OsRng, Payload};
use aes_gcm::{AeadCore, Aes256Gcm, Key, Nonce};
use fc_app::ports::{SealError, Sealer};

/// Format of a sealed value: `version (1 byte) || nonce (12 bytes) || ciphertext || tag (16 bytes)`.
/// The version byte is also authenticated, so it cannot be changed without detection.
const VERSION: u8 = 1;
const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;

pub struct AesGcmSealer {
    cipher: Aes256Gcm,
}

impl AesGcmSealer {
    pub fn new(key: &[u8; 32]) -> Self {
        Self { cipher: Aes256Gcm::new(&Key::<Aes256Gcm>::from(*key)) }
    }

    /// A new random master key.
    pub fn generate_key() -> [u8; 32] {
        Aes256Gcm::generate_key(OsRng).into()
    }
}

impl Sealer for AesGcmSealer {
    fn seal(&self, plain: &[u8]) -> Vec<u8> {
        let nonce = Aes256Gcm::generate_nonce(&mut OsRng);
        let ct = self
            .cipher
            .encrypt(&nonce, Payload { msg: plain, aad: &[VERSION] })
            .expect("AES-GCM encrypts anything smaller than 64 GiB");
        let mut out = Vec::with_capacity(1 + NONCE_LEN + ct.len());
        out.push(VERSION);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ct);
        out
    }

    fn open(&self, sealed: &[u8]) -> Result<Vec<u8>, SealError> {
        if sealed.len() < 1 + NONCE_LEN + TAG_LEN || sealed[0] != VERSION {
            return Err(SealError);
        }
        let (nonce, ct) = sealed[1..].split_at(NONCE_LEN);
        let nonce: [u8; NONCE_LEN] = nonce.try_into().map_err(|_| SealError)?;
        self.cipher.decrypt(&Nonce::from(nonce), Payload { msg: ct, aad: &[VERSION] }).map_err(|_| SealError)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sealer(b: u8) -> AesGcmSealer {
        AesGcmSealer::new(&[b; 32])
    }

    #[test]
    fn seals_and_opens() {
        let s = sealer(7);
        let big = [0u8; 5000];
        let plains: [&[u8]; 4] = [b"", b"x", b"-----BEGIN PRIVATE KEY-----\nabc", &big];
        for plain in plains {
            let sealed = s.seal(plain);
            assert_eq!(sealed[0], VERSION);
            assert_eq!(sealed.len(), 1 + NONCE_LEN + plain.len() + TAG_LEN);
            assert_eq!(s.open(&sealed).unwrap(), plain);
        }
    }

    #[test]
    fn every_seal_uses_a_fresh_nonce() {
        let s = sealer(7);
        assert_ne!(s.seal(b"same"), s.seal(b"same"));
    }

    #[test]
    fn tampering_is_detected_anywhere() {
        let s = sealer(7);
        let sealed = s.seal(b"a secret");
        for i in 0..sealed.len() {
            let mut bad = sealed.clone();
            bad[i] ^= 1;
            assert!(s.open(&bad).is_err(), "flipping byte {i} went unnoticed");
        }
        assert!(s.open(&sealed[..sealed.len() - 1]).is_err());
        let mut longer = sealed.clone();
        longer.push(0);
        assert!(s.open(&longer).is_err());
    }

    #[test]
    fn a_wrong_key_or_garbage_fails() {
        let sealed = sealer(7).seal(b"a secret");
        assert!(sealer(8).open(&sealed).is_err());
        assert!(sealer(7).open(&[]).is_err());
        assert!(sealer(7).open(&[1; 10]).is_err());
    }

    #[test]
    fn generated_keys_differ() {
        assert_ne!(AesGcmSealer::generate_key(), AesGcmSealer::generate_key());
    }
}
