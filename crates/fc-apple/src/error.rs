/// A plist from a device or caller could not be turned into a domain value.
#[derive(Debug, thiserror::Error)]
pub enum DecodeError {
    #[error("empty body")]
    Empty,
    #[error("not a valid property list: {0}")]
    Plist(#[from] plist::Error),
    /// The `MessageType` is not one of Apple's check-in messages. Distinct so a server can answer it differently.
    #[error("unrecognized MessageType {0:?}")]
    UnknownMessageType(String),
    #[error("{0} is missing")]
    MissingField(&'static str),
    #[error("unrecognized Status {0:?}")]
    InvalidStatus(String),
}

/// The `Mdm-Signature` header did not prove that the body was signed by the certificate it carries.
#[derive(Debug, thiserror::Error)]
pub enum SignatureError {
    #[error("header is not base64: {0}")]
    Base64(#[from] base64::DecodeError),
    #[error("malformed CMS message: {0}")]
    Malformed(String),
    #[error("the CMS message is not SignedData")]
    NotSignedData,
    #[error("expected exactly one signer, found {0}")]
    SignerCount(usize),
    #[error("the signer's certificate is not in the message")]
    SignerNotFound,
    #[error("signed attributes lack a message digest")]
    MissingDigestAttribute,
    #[error("signed attributes disagree with the content: {0}")]
    AttributeMismatch(&'static str),
    #[error("message digest does not match the body")]
    DigestMismatch,
    #[error("unsupported algorithm: {0}")]
    Unsupported(String),
    #[error("signer's public key is unusable: {0}")]
    BadKey(String),
    #[error("signature does not verify")]
    BadSignature,
}

#[derive(Debug, thiserror::Error)]
pub enum CertError {
    #[error("empty certificate header")]
    Empty,
    #[error("bad certificate encoding: {0}")]
    Encoding(String),
    #[error("not a valid X.509 certificate: {0}")]
    Parse(String),
    #[error("certificate has no APNs topic (subject UID)")]
    NoTopic,
    #[error("invalid APNs topic {0:?}")]
    InvalidTopic(String),
    #[error("certificate expiry is out of range")]
    BadDate,
    #[error("unusable private key: {0}")]
    BadKey(String),
    #[error("certificate does not hold an RSA public key")]
    NotRsa,
    #[error("private key does not match the certificate")]
    KeyMismatch,
}
