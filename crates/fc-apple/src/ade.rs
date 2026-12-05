//! The Automated Device Enrollment profile request: what a device in Setup Assistant posts to the `url` of its DEP
//! profile. The body is a CMS SignedData that carries its content (not detached): the "machine info" property list,
//! signed by the device with a certificate that chains to Apple's device CA (Apple, "Implementing the profile
//! request").
//!
//! [`decode_ade_request`] verifies the signature with the certificate inside the message and returns the request and
//! that certificate. It does not decide whether the certificate is Apple's: pass it to
//! [`verify_chain_to`](crate::verify_chain_to) with Apple's roots. Without that check anyone can sign a request for
//! any serial number.

use crate::ber;
use crate::error::SignatureError;
use crate::signature::{parse_signed_data, verify_signed_data};
use der::asn1::OctetString;
use der::Encode;
use fc_domain::AdeRequest;
use serde::Deserialize;

#[derive(Debug, thiserror::Error)]
pub enum AdeError {
    #[error("empty body")]
    Empty,
    /// Malformed CMS, a signature that does not verify, or an unsupported algorithm.
    #[error("{0}")]
    Signature(#[from] SignatureError),
    #[error("the message does not carry its content: it is a detached signature")]
    NoContent,
    #[error("the signed content is not a valid property list: {0}")]
    Plist(#[from] plist::Error),
    #[error("{0} is missing")]
    MissingField(&'static str),
}

/// A verified ADE request, with everything in the message a caller needs to check who signed it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdeMessage {
    pub request: AdeRequest,
    /// The signer's certificate, DER.
    pub signer_der: Vec<u8>,
    /// Every certificate the message carries (the signer's and the intermediates), DER.
    pub certificates_der: Vec<Vec<u8>>,
}

#[derive(Deserialize)]
struct Wire {
    #[serde(rename = "SERIAL")]
    serial: Option<String>,
    #[serde(rename = "UDID")]
    udid: Option<String>,
    #[serde(rename = "PRODUCT")]
    product: Option<String>,
    #[serde(rename = "VERSION")]
    version: Option<String>,
    #[serde(rename = "IMEI")]
    imei: Option<String>,
    #[serde(rename = "MEID")]
    meid: Option<String>,
    #[serde(rename = "LANGUAGE")]
    language: Option<String>,
    #[serde(rename = "SUPPORTED_LANGUAGES")]
    supported_languages: Option<Vec<String>>,
}

/// Verifies an ADE request and returns it with the signer's certificate (DER). The chain is not checked here.
///
/// The message may be DER or BER (a device's encoder may write indefinite lengths). Exactly one signer is required.
pub fn decode_ade_request(body: &[u8]) -> Result<(AdeRequest, Vec<u8>), AdeError> {
    let m = decode_ade_message(body)?;
    Ok((m.request, m.signer_der))
}

/// [`decode_ade_request`], also returning the certificates the message carries, which a chain check needs.
pub fn decode_ade_message(body: &[u8]) -> Result<AdeMessage, AdeError> {
    if body.is_empty() {
        return Err(AdeError::Empty);
    }
    let sd = match parse_signed_data(body) {
        Ok(sd) => sd,
        // Not DER: try again as BER. If that is no better, report the first error, which is about the original bytes.
        Err(first) => match ber::to_der(body).map(|d| parse_signed_data(&d)) {
            Some(Ok(sd)) => sd,
            _ => return Err(first.into()),
        },
    };
    let content = sd.encap_content_info.econtent.as_ref().ok_or(AdeError::NoContent)?;
    let content = content.decode_as::<OctetString>().map_err(|e| SignatureError::Malformed(e.to_string()))?;
    let content = content.as_bytes();

    let signer = verify_signed_data(&sd, content)?;
    let signer_der = signer.to_der().map_err(|e| SignatureError::Malformed(e.to_string()))?;

    let mut certificates_der = Vec::new();
    for choice in sd.certificates.iter().flat_map(|set| set.0.iter()) {
        if let cms::cert::CertificateChoices::Certificate(c) = choice {
            certificates_der.push(c.to_der().map_err(|e| SignatureError::Malformed(e.to_string()))?);
        }
    }

    let w: Wire = plist::from_bytes(content)?;
    let serial = w.serial.filter(|s| !s.is_empty()).ok_or(AdeError::MissingField("SERIAL"))?;
    let request = AdeRequest {
        serial,
        udid: w.udid,
        product: w.product,
        version: w.version,
        imei: w.imei,
        meid: w.meid,
        language: w.language,
        supported_languages: w.supported_languages.unwrap_or_default(),
    };
    Ok(AdeMessage { request, signer_der, certificates_der })
}

/// What a device says when it asks an account-driven enrollment endpoint for its profile (Apple, "Implementing the simple
/// authentication account-driven enrollment flow", step 4): the language, the product type and the OS build.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AccountRequest {
    pub language: Option<String>,
    pub product: Option<String>,
    pub version: Option<String>,
}

#[derive(Deserialize)]
struct AccountWire {
    #[serde(rename = "LANGUAGE")]
    language: Option<String>,
    #[serde(rename = "PRODUCT")]
    product: Option<String>,
    #[serde(rename = "VERSION")]
    version: Option<String>,
}

/// Reads the body of an account-driven enrollment request. Apple says it is "a cryptographically signed property list"
/// signed with the device's built-in identity certificate, and its example shows the property list itself, so both are
/// accepted: a CMS SignedData is verified with the certificate inside it (the signer is not checked against Apple's roots:
/// the body holds nothing that decides anything, the access token does); a bare property list is read as it is.
pub fn decode_account_request(body: &[u8]) -> Result<AccountRequest, AdeError> {
    if body.is_empty() {
        return Err(AdeError::Empty);
    }
    let looks_like_plist = body.trim_ascii_start().starts_with(b"<") || body.starts_with(b"bplist");
    let content: Vec<u8> = if looks_like_plist {
        body.to_vec()
    } else {
        let sd = match parse_signed_data(body) {
            Ok(sd) => sd,
            Err(first) => match ber::to_der(body).map(|d| parse_signed_data(&d)) {
                Some(Ok(sd)) => sd,
                _ => return Err(first.into()),
            },
        };
        let content = sd.encap_content_info.econtent.as_ref().ok_or(AdeError::NoContent)?;
        let content = content.decode_as::<OctetString>().map_err(|e| SignatureError::Malformed(e.to_string()))?.as_bytes().to_vec();
        verify_signed_data(&sd, &content)?;
        content
    };
    let w: AccountWire = plist::from_bytes(&content)?;
    Ok(AccountRequest { language: w.language, product: w.product, version: w.version })
}

#[cfg(test)]
mod account_tests {
    use super::*;

    #[test]
    fn a_bare_property_list_is_read() {
        let body = br#"<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>LANGUAGE</key><string>en-US</string><key>PRODUCT</key><string>iPhone17,2</string><key>VERSION</key><string>19A240</string></dict></plist>"#;
        let r = decode_account_request(body).unwrap();
        assert_eq!((r.language.as_deref(), r.product.as_deref(), r.version.as_deref()), (Some("en-US"), Some("iPhone17,2"), Some("19A240")));
    }

    #[test]
    fn nothing_and_nonsense_are_refused() {
        assert!(matches!(decode_account_request(b""), Err(AdeError::Empty)));
        assert!(decode_account_request(b"\x00\x01 not cms").is_err());
        assert!(decode_account_request(b"<not a plist").is_err());
    }
}
