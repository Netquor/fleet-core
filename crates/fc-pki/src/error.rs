//! Error types. None of them carries key material: messages name what failed, never the bytes involved.

use thiserror::Error;

#[derive(Debug, Error)]
pub enum CaError {
    #[error("invalid CA key: {0}")]
    Key(String),
    #[error("the CA key does not belong to the CA certificate")]
    KeyMismatch,
    #[error("the CA key is {bits} bits; an authority needs at least {required}")]
    WeakKey { bits: usize, required: usize },
    #[error("invalid CA certificate: {0}")]
    Certificate(String),
    #[error("could not build the certificate: {0}")]
    Encode(String),
    #[error("{0}")]
    Params(String),
}

#[derive(Debug, Error)]
pub enum IssueError {
    #[error("malformed certificate request: {0}")]
    BadCsr(String),
    #[error("the certificate request's signature does not verify")]
    BadCsrSignature,
    #[error("unsupported key or algorithm in the certificate request: {0}")]
    UnsupportedKey(String),
    #[error("{0}")]
    Params(String),
    #[error("could not build the certificate: {0}")]
    Encode(String),
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum TrustError {
    #[error("malformed certificate: {0}")]
    Parse(String),
    #[error("the certificate was not issued by this authority")]
    WrongIssuer,
    #[error("the certificate's signature does not verify with the authority's key")]
    BadSignature,
    #[error("the certificate is not valid yet")]
    NotYetValid,
    #[error("the certificate has expired")]
    Expired,
    #[error("the authority's certificate is not valid at this time")]
    CaNotValid,
    #[error("the authority's certificate is not a CA certificate")]
    NotACa,
    #[error("unsupported algorithm: {0}")]
    Unsupported(String),
}

#[derive(Debug, Error)]
pub enum CmsError {
    #[error("malformed message: {0}")]
    Malformed(String),
    #[error("not a CMS SignedData message")]
    NotSignedData,
    #[error("not a CMS EnvelopedData message")]
    NotEnvelopedData,
    #[error("expected exactly one signer, found {0}")]
    SignerCount(usize),
    #[error("the signer's certificate is not in the message")]
    SignerNotFound,
    #[error("the signature does not verify")]
    BadSignature,
    #[error("the content does not match its signed digest")]
    DigestMismatch,
    #[error("missing signed attribute: {0}")]
    MissingAttribute(&'static str),
    #[error("unsupported: {0}")]
    Unsupported(String),
    #[error("the message is not addressed to this certificate")]
    NotForRecipient,
    #[error("the message could not be decrypted")]
    Decrypt,
    #[error("invalid key or certificate: {0}")]
    Key(String),
    #[error("could not build the message: {0}")]
    Encode(String),
    #[error("malformed S/MIME text: {0}")]
    Smime(String),
}

/// The SCEP failInfo values (RFC 8894 section 3.2.1.4.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailInfo {
    BadAlg,
    BadMessageCheck,
    BadRequest,
    BadTime,
    BadCertId,
}

impl FailInfo {
    /// The value written in the failInfo attribute.
    pub fn code(self) -> &'static str {
        match self {
            Self::BadAlg => "0",
            Self::BadMessageCheck => "1",
            Self::BadRequest => "2",
            Self::BadTime => "3",
            Self::BadCertId => "4",
        }
    }
}

#[derive(Debug, Error)]
pub enum ScepError {
    #[error("malformed SCEP message: {0}")]
    Malformed(String),
    #[error("the message's signature does not verify with the certificate it carries")]
    BadSignature,
    #[error("the message content does not match its signed digest")]
    DigestMismatch,
    #[error("missing SCEP attribute: {0}")]
    MissingAttribute(&'static str),
    #[error("unsupported SCEP message type {0}")]
    UnsupportedMessageType(String),
    #[error("unsupported algorithm: {0}")]
    Unsupported(String),
    #[error("the request is not encrypted to this certificate authority")]
    NotForThisCa,
    #[error("the request could not be decrypted")]
    Decrypt,
    #[error("malformed certificate request: {0}")]
    BadCsr(String),
    #[error("the certificate request's signature does not verify")]
    BadCsrSignature,
    #[error("could not build the reply: {0}")]
    Reply(String),
}

impl ScepError {
    /// The failInfo a CertRep for this error should carry.
    pub fn fail_info(&self) -> FailInfo {
        match self {
            Self::BadSignature | Self::DigestMismatch | Self::BadCsrSignature => FailInfo::BadMessageCheck,
            Self::Unsupported(_) => FailInfo::BadAlg,
            Self::NotForThisCa => FailInfo::BadCertId,
            _ => FailInfo::BadRequest,
        }
    }
}

impl From<CmsError> for ScepError {
    fn from(e: CmsError) -> Self {
        match e {
            CmsError::BadSignature => Self::BadSignature,
            CmsError::DigestMismatch => Self::DigestMismatch,
            CmsError::MissingAttribute(a) => Self::MissingAttribute(a),
            CmsError::Unsupported(s) => Self::Unsupported(s),
            CmsError::NotForRecipient => Self::NotForThisCa,
            CmsError::Decrypt => Self::Decrypt,
            CmsError::Encode(s) | CmsError::Key(s) => Self::Reply(s),
            other => Self::Malformed(other.to_string()),
        }
    }
}
