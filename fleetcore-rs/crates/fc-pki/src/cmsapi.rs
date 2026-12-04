//! The CMS functions other parts of the system call directly: signing enrollment profiles, opening the Apple
//! Business server token.

use crate::cipher::ContentCipher;
use crate::cmsio::{self, SignRequest};
use crate::error::CmsError;
use crate::x509util::{parse_cert, unix_secs_of};
use base64::alphabet;
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
use base64::Engine;
use rsa::pkcs1::DecodeRsaPrivateKey;
use rsa::pkcs8::DecodePrivateKey;
use rsa::RsaPrivateKey;
use time::OffsetDateTime;

fn load_key(der: &[u8]) -> Result<RsaPrivateKey, CmsError> {
    RsaPrivateKey::from_pkcs8_der(der)
        .or_else(|_| RsaPrivateKey::from_pkcs1_der(der))
        .map_err(|_| CmsError::Key("not an RSA private key in PKCS#8 or PKCS#1 DER".into()))
}

fn load_cert(der: &[u8]) -> Result<x509_cert::Certificate, CmsError> {
    parse_cert(der).map_err(CmsError::Key)
}

/// Signs `content` as CMS SignedData: SHA-256, RSA PKCS#1 v1.5, signed attributes (contentType, messageDigest).
/// The signer's certificate and `extra_certs` (intermediates) ride in the message. With `detached` the content is
/// not included and the reader supplies it. The signer's key must be RSA (PKCS#8 or PKCS#1 DER). There is no
/// signingTime attribute; [`cms_sign_at`] adds one.
pub fn cms_sign(signer_cert_der: &[u8], signer_key_pkcs8_der: &[u8], extra_certs: &[Vec<u8>], content: &[u8], detached: bool) -> Result<Vec<u8>, CmsError> {
    cms_sign_at(signer_cert_der, signer_key_pkcs8_der, extra_certs, content, detached, None)
}

/// [`cms_sign`] with a signingTime attribute.
pub fn cms_sign_at(
    signer_cert_der: &[u8],
    signer_key_pkcs8_der: &[u8],
    extra_certs: &[Vec<u8>],
    content: &[u8],
    detached: bool,
    signing_time: Option<OffsetDateTime>,
) -> Result<Vec<u8>, CmsError> {
    let key = load_key(signer_key_pkcs8_der)?;
    let signer = load_cert(signer_cert_der)?;
    let extras = extra_certs.iter().map(|c| load_cert(c)).collect::<Result<Vec<_>, _>>()?;
    let mut certs = vec![&signer];
    certs.extend(extras.iter().filter(|c| **c != signer));
    cmsio::sign(SignRequest { signer: &signer, key: &key, certs, content, attach: !detached, extra_attrs: Vec::new(), signing_time: signing_time.map(unix_secs_of) })
}

/// The result of [`cms_verify`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verified {
    /// The certificate that signed, as carried in the message.
    pub signer_cert_der: Vec<u8>,
    /// The signed content (the message's own, or the detached content that was supplied).
    pub content: Option<Vec<u8>>,
}

/// Verifies a single-signer SignedData (RSA or ECDSA P-256; SHA-1, 256, 384, 512) against the certificate inside
/// it. This proves who holds the key, not that the certificate is trusted: pair it with [`crate::issued_by`].
pub fn cms_verify(message: &[u8], detached_content: Option<&[u8]>) -> Result<Verified, CmsError> {
    use der::Encode;
    let parts = cmsio::verify_signed(message, detached_content)?;
    Ok(Verified { signer_cert_der: parts.signer.to_der().map_err(|e| CmsError::Malformed(e.to_string()))?, content: parts.content })
}

/// Decrypts CMS EnvelopedData (a ContentInfo, DER or BER) addressed to the recipient certificate: RSA PKCS#1 v1.5
/// key transport; AES-128, 192 or 256, 3DES or single DES in CBC mode. The key is RSA, PKCS#8 or PKCS#1 DER.
pub fn cms_decrypt(recipient_cert_der: &[u8], recipient_key_pkcs8_der: &[u8], enveloped: &[u8]) -> Result<Vec<u8>, CmsError> {
    let key = load_key(recipient_key_pkcs8_der)?;
    let cert = load_cert(recipient_cert_der)?;
    cmsio::decrypt_enveloped(&cert, &key, enveloped).map(|(pt, _)| pt)
}

/// Encrypts `content` to the recipient certificate's RSA key (PKCS#1 v1.5 key transport, CBC content cipher).
/// Single DES is refused.
pub fn cms_encrypt(recipient_cert_der: &[u8], content: &[u8], cipher: ContentCipher) -> Result<Vec<u8>, CmsError> {
    cmsio::encrypt_enveloped(&load_cert(recipient_cert_der)?, content, cipher)
}

/// Takes the base64 body out of an S/MIME envelope, the way Apple wraps the server token it lets you download
/// from Apple Business (`.p7m`): MIME headers, a blank line, base64. Text with no header block is taken as bare
/// base64. PEM armor lines are ignored.
pub fn smime_unwrap(text: &str) -> Result<Vec<u8>, CmsError> {
    let text = text.trim_start_matches('\u{feff}');
    let lines: Vec<&str> = text.lines().collect();
    // A header block is "Name: value" lines up to the first blank line.
    let first = lines.iter().position(|l| !l.trim().is_empty()).unwrap_or(lines.len());
    let has_headers = lines.get(first).is_some_and(|l| l.contains(':') && !l.trim_start().starts_with("-----") && l.split(':').next().is_some_and(|n| !n.contains(' ') && !n.contains('=')));
    let body_start = if has_headers { lines.iter().skip(first).position(|l| l.trim().is_empty()).map(|p| first + p + 1).ok_or_else(|| CmsError::Smime("no blank line after the headers".into()))? } else { first };
    let mut b64 = String::new();
    for l in &lines[body_start.min(lines.len())..] {
        let l = l.trim();
        if l.starts_with("-----") {
            continue;
        }
        b64.extend(l.chars().filter(|c| !c.is_whitespace()));
    }
    if b64.is_empty() {
        return Err(CmsError::Smime("no body".into()));
    }
    const LENIENT: GeneralPurpose = GeneralPurpose::new(&alphabet::STANDARD, GeneralPurposeConfig::new().with_decode_padding_mode(DecodePaddingMode::Indifferent));
    LENIENT.decode(b64).map_err(|e| CmsError::Smime(e.to_string()))
}

/// Takes the JSON out of what the Apple Business token decrypts to (an S/MIME-like wrapper: header lines, then
/// the JSON between `-----BEGIN MESSAGE-----` and `-----END MESSAGE-----`), as nanodep's `UnwrapTokenJSON` does.
pub fn unwrap_token_json(wrapped: &[u8]) -> Result<Vec<u8>, CmsError> {
    let text = std::str::from_utf8(wrapped).map_err(|_| CmsError::Smime("not text".into()))?;
    let mut lines = text.lines();
    // Skip the MIME headers: everything up to and including the first blank line.
    let mut seen_blank = false;
    let mut out = String::new();
    for l in lines.by_ref() {
        if !seen_blank {
            if l.trim().is_empty() {
                seen_blank = true;
            }
            continue;
        }
        out.push_str(l.trim_start_matches("-----BEGIN MESSAGE-----").trim_start_matches("-----END MESSAGE-----"));
    }
    if !seen_blank {
        return Err(CmsError::Smime("no blank line after the headers".into()));
    }
    Ok(out.into_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn smime_with_headers_and_wrapped_lines() {
        let text = "Content-Disposition: attachment; filename=\"smime.p7m\"\r\nContent-Type: application/pkcs7-mime; smime-type=enveloped-data; name=\"smime.p7m\"\r\nContent-Transfer-Encoding: base64\r\n\r\naGVsbG8g\r\nd29ybGQ=\r\n";
        assert_eq!(smime_unwrap(text).unwrap(), b"hello world");
    }

    #[test]
    fn bare_base64_and_pem_armor() {
        assert_eq!(smime_unwrap("aGVsbG8gd29ybGQ=\n").unwrap(), b"hello world");
        assert_eq!(smime_unwrap("-----BEGIN PKCS7-----\naGVsbG8gd29ybGQ=\n-----END PKCS7-----\n").unwrap(), b"hello world");
    }

    #[test]
    fn smime_errors() {
        assert!(smime_unwrap("").is_err());
        assert!(smime_unwrap("Content-Type: x\nContent-Transfer-Encoding: base64\n").is_err());
        assert!(smime_unwrap("Content-Type: x\n\n!!!notbase64!!!\n").is_err());
    }

    #[test]
    fn token_json_is_taken_from_between_the_markers() {
        let w = b"Content-Type: text/plain\r\n\r\n-----BEGIN MESSAGE-----\r\n{\"a\":\r\n1}\r\n-----END MESSAGE-----\r\n";
        assert_eq!(unwrap_token_json(w).unwrap(), b"{\"a\":1}");
        assert!(unwrap_token_json(b"{}").is_err());
    }
}
