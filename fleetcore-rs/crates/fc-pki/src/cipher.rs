//! CMS content-encryption algorithms (CBC mode, PKCS#7 padding).

use crate::algs::*;
use cbc::cipher::{block_padding::Pkcs7, BlockDecryptMut, BlockEncryptMut, KeyIvInit};
use der::asn1::ObjectIdentifier as Oid;

/// The content cipher of an EnvelopedData.
///
/// `Des` (single DES, 56-bit) is read because the Go SCEP client the reference server is tested against writes it
/// by default; it is never written. A reply to a `Des` request uses `Des3`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContentCipher {
    Des,
    Des3,
    Aes128,
    Aes192,
    Aes256,
}

impl ContentCipher {
    pub(crate) fn from_oid(o: Oid) -> Option<Self> {
        Some(if o == DES_CBC {
            Self::Des
        } else if o == DES_EDE3_CBC {
            Self::Des3
        } else if o == AES128_CBC {
            Self::Aes128
        } else if o == AES192_CBC {
            Self::Aes192
        } else if o == AES256_CBC {
            Self::Aes256
        } else {
            return None;
        })
    }

    pub(crate) fn oid(self) -> Oid {
        match self {
            Self::Des => DES_CBC,
            Self::Des3 => DES_EDE3_CBC,
            Self::Aes128 => AES128_CBC,
            Self::Aes192 => AES192_CBC,
            Self::Aes256 => AES256_CBC,
        }
    }

    pub(crate) fn key_len(self) -> usize {
        match self {
            Self::Des => 8,
            Self::Des3 | Self::Aes192 => 24,
            Self::Aes128 => 16,
            Self::Aes256 => 32,
        }
    }

    pub(crate) fn iv_len(self) -> usize {
        match self {
            Self::Des | Self::Des3 => 8,
            _ => 16,
        }
    }

    /// The cipher a reply to a request that used `self` is written with: the same, except that single DES is
    /// answered with triple DES.
    pub fn reply_cipher(self) -> Self {
        match self {
            Self::Des => Self::Des3,
            c => c,
        }
    }

    pub(crate) fn encrypt(self, key: &[u8], iv: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, String> {
        let bad = |_| "bad key or IV length".to_string();
        Ok(match self {
            Self::Des => return Err("single DES is not written".into()),
            Self::Des3 => cbc::Encryptor::<des::TdesEde3>::new_from_slices(key, iv).map_err(bad)?.encrypt_padded_vec_mut::<Pkcs7>(plaintext),
            Self::Aes128 => cbc::Encryptor::<aes::Aes128>::new_from_slices(key, iv).map_err(bad)?.encrypt_padded_vec_mut::<Pkcs7>(plaintext),
            Self::Aes192 => cbc::Encryptor::<aes::Aes192>::new_from_slices(key, iv).map_err(bad)?.encrypt_padded_vec_mut::<Pkcs7>(plaintext),
            Self::Aes256 => cbc::Encryptor::<aes::Aes256>::new_from_slices(key, iv).map_err(bad)?.encrypt_padded_vec_mut::<Pkcs7>(plaintext),
        })
    }

    pub(crate) fn decrypt(self, key: &[u8], iv: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, ()> {
        match self {
            Self::Des => cbc::Decryptor::<des::Des>::new_from_slices(key, iv).map_err(|_| ())?.decrypt_padded_vec_mut::<Pkcs7>(ciphertext).map_err(|_| ()),
            Self::Des3 => cbc::Decryptor::<des::TdesEde3>::new_from_slices(key, iv).map_err(|_| ())?.decrypt_padded_vec_mut::<Pkcs7>(ciphertext).map_err(|_| ()),
            Self::Aes128 => cbc::Decryptor::<aes::Aes128>::new_from_slices(key, iv).map_err(|_| ())?.decrypt_padded_vec_mut::<Pkcs7>(ciphertext).map_err(|_| ()),
            Self::Aes192 => cbc::Decryptor::<aes::Aes192>::new_from_slices(key, iv).map_err(|_| ())?.decrypt_padded_vec_mut::<Pkcs7>(ciphertext).map_err(|_| ()),
            Self::Aes256 => cbc::Decryptor::<aes::Aes256>::new_from_slices(key, iv).map_err(|_| ())?.decrypt_padded_vec_mut::<Pkcs7>(ciphertext).map_err(|_| ()),
        }
    }
}
