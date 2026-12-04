//! SCEP (RFC 8894) for the server side: opening a PKIOperation request, building the CertRep.
//!
//! These are pure functions around the use-case layer's own checks (challenge, one device per serial, ...):
//! `scep_open` proves the request is well formed and who signed it, the caller decides whether to enroll, and
//! `scep_success` or `scep_failure` writes the answer.
//!
//! Reference behavior is the Go depot (micromdm/scep with smallstep/scep): the PKIOperation message is SignedData
//! whose content is an EnvelopedData holding the PKCS#10 request; the CertRep is SignedData signed by the CA
//! certificate whose content is an EnvelopedData (to the requester's signing certificate) holding a certs-only
//! SignedData with the issued certificate alone. The outer SignedData also carries the issued certificate beside the
//! CA's own, as the Go server's does.

use crate::algs::*;
use crate::ca::CertificateAuthority;
use crate::cipher::ContentCipher;
use crate::cmsio::*;
use crate::csr::{self, CsrInfo};
use crate::error::{CmsError, FailInfo, IssueError, ScepError};
use crate::issue::IssuedCert;
use crate::x509util::*;
use der::Encode;
use rand_core::{OsRng, RngCore};
use std::fmt;
use x509_cert::certificate::Certificate;

/// The Content-Type of a PKIOperation response.
pub const PKI_MESSAGE_CONTENT_TYPE: &str = "application/x-pki-message";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageType {
    /// 19: a first enrollment.
    PkcsReq,
    /// 17: a renewal, signed with the certificate being renewed (RFC 8894 section 3.3.1.1).
    RenewalReq,
}

/// A request that has been parsed, whose signature has been verified, and that has been decrypted.
///
/// What is verified: the SignedData signature with the certificate inside the message, the messageDigest, the
/// SCEP attributes, the RSA key transport to this CA, and the CSR's own signature. What is not: that the signer's
/// certificate is trusted (for a PkcsReq it is a throwaway self-signed certificate; for a RenewalReq the caller
/// should check it with [`crate::issued_by`]) and the challenge.
#[derive(Clone)]
pub struct ScepRequest {
    pub message_type: MessageType,
    pub transaction_id: String,
    pub sender_nonce: Vec<u8>,
    /// The challengePassword in the CSR. A secret: not shown by `Debug`.
    pub challenge: Option<String>,
    pub csr: CsrInfo,
    /// The PKCS#10 request, ready for [`crate::issue_from_csr`].
    pub csr_der: Vec<u8>,
    /// The certificate that signed the message, DER.
    pub signer_cert_der: Vec<u8>,
    /// The signer certificate names itself as its issuer (a first enrollment's throwaway certificate).
    pub signer_is_self_issued: bool,
    /// The signer certificate holds the same public key as the CSR (always so for a first enrollment).
    pub signer_key_matches_csr: bool,
    /// The content cipher the request used; the reply uses [`ContentCipher::reply_cipher`] of it.
    pub cipher: ContentCipher,
}

impl fmt::Debug for ScepRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScepRequest")
            .field("message_type", &self.message_type)
            .field("transaction_id", &self.transaction_id)
            .field("challenge", &self.challenge.as_ref().map(|_| "[redacted]"))
            .field("csr", &self.csr)
            .field("cipher", &self.cipher)
            .finish_non_exhaustive()
    }
}

fn text_attr(attrs: &[x509_cert::attr::Attribute], oid: der::asn1::ObjectIdentifier, name: &'static str) -> Result<String, ScepError> {
    attr_text(attrs, oid).filter(|s| !s.is_empty()).ok_or(ScepError::MissingAttribute(name))
}

/// Opens a PKIOperation message (the body of a POST, or the decoded `message` of a GET).
pub fn scep_open(ca: &CertificateAuthority, message: &[u8]) -> Result<ScepRequest, ScepError> {
    let parts = verify_signed(message, None)?;
    let attrs = &parts.attrs;
    let message_type = match text_attr(attrs, SCEP_MESSAGE_TYPE, "messageType")?.as_str() {
        "19" => MessageType::PkcsReq,
        "17" => MessageType::RenewalReq,
        other => return Err(ScepError::UnsupportedMessageType(other.chars().take(8).collect())),
    };
    let transaction_id = text_attr(attrs, SCEP_TRANSACTION_ID, "transactionID")?;
    if transaction_id.len() > 256 {
        return Err(ScepError::Malformed("the transactionID is too long".into()));
    }
    let sender_nonce = attr_octets(attrs, SCEP_SENDER_NONCE).filter(|n| !n.is_empty()).ok_or(ScepError::MissingAttribute("senderNonce"))?;
    let content = parts.content.ok_or_else(|| ScepError::Malformed("the message carries no content".into()))?;
    let (csr_der, cipher) = decrypt_enveloped(&ca.cert, &ca.key, &content)?;
    let parsed = csr::parse(&csr_der).map_err(|e| match e {
        IssueError::BadCsrSignature => ScepError::BadCsrSignature,
        IssueError::UnsupportedKey(s) => ScepError::Unsupported(s),
        other => ScepError::BadCsr(other.to_string()),
    })?;
    let signer_cert_der = parts.signer.to_der().map_err(|e| ScepError::Malformed(e.to_string()))?;
    let tbs = &parts.signer.tbs_certificate;
    Ok(ScepRequest {
        message_type,
        transaction_id,
        sender_nonce,
        challenge: parsed.challenge,
        signer_is_self_issued: tbs.issuer == tbs.subject,
        signer_key_matches_csr: tbs.subject_public_key_info.subject_public_key.raw_bytes() == parsed.spki.subject_public_key.raw_bytes(),
        csr: parsed.info,
        csr_der,
        signer_cert_der,
        cipher,
    })
}

fn pki_attrs(transaction_id: &str, status: &str, fail: Option<FailInfo>, recipient_nonce: &[u8]) -> Result<Vec<x509_cert::attr::Attribute>, CmsError> {
    let mut nonce = [0u8; 16];
    OsRng.fill_bytes(&mut nonce);
    let mut v = vec![
        make_attr(SCEP_MESSAGE_TYPE, any_text("3")?)?,
        make_attr(SCEP_PKI_STATUS, any_text(status)?)?,
        make_attr(SCEP_TRANSACTION_ID, any_text(transaction_id)?)?,
        make_attr(SCEP_SENDER_NONCE, any_octets(&nonce)?)?,
        make_attr(SCEP_RECIPIENT_NONCE, any_octets(recipient_nonce)?)?,
    ];
    if let Some(f) = fail {
        v.push(make_attr(SCEP_FAIL_INFO, any_text(f.code())?)?);
    }
    Ok(v)
}

/// `leading` certificates ride in the message beside the CA's own.
fn sign_reply(ca: &CertificateAuthority, leading: &[&Certificate], content: &[u8], attach: bool, attrs: Vec<x509_cert::attr::Attribute>) -> Result<Vec<u8>, ScepError> {
    let mut certs = leading.to_vec();
    certs.push(&ca.cert);
    sign(SignRequest { signer: &ca.cert, key: &ca.key, certs, content, attach, extra_attrs: attrs, signing_time: None }).map_err(|e| ScepError::Reply(e.to_string()))
}

/// The CertRep with pkiStatus SUCCESS: the issued certificate, in a certs-only SignedData, enveloped to the
/// requester's signing certificate, wrapped in SignedData signed by the CA with SHA-256 and the SCEP attributes
/// (messageType CertRep, pkiStatus 0, transactionID, recipientNonce = the request's senderNonce, a fresh
/// senderNonce). The envelope uses the request's cipher, except that single DES is answered with 3DES.
pub fn scep_success(ca: &CertificateAuthority, req: &ScepRequest, issued: &IssuedCert) -> Result<Vec<u8>, ScepError> {
    let reply = |e: String| ScepError::Reply(e);
    let leaf: Certificate = parse_cert(&issued.cert_der).map_err(reply)?;
    let requester: Certificate = parse_cert(&req.signer_cert_der).map_err(reply)?;
    let degenerate = degenerate(&[&leaf]).map_err(|e| ScepError::Reply(e.to_string()))?;
    let enveloped = encrypt_enveloped(&requester, &degenerate, req.cipher.reply_cipher()).map_err(|e| match e {
        CmsError::Unsupported(s) => ScepError::Unsupported(s),
        other => ScepError::Reply(other.to_string()),
    })?;
    let attrs = pki_attrs(&req.transaction_id, "0", None, &req.sender_nonce).map_err(|e| ScepError::Reply(e.to_string()))?;
    // The Go server's reply carries the issued certificate and the CA's in the outer SignedData: the same two here.
    // DER sorts a SET OF by encoding, so the order they appear in is not ours to choose; readers match the signer by
    // issuer and serial number (RFC 5652).
    sign_reply(ca, &[&leaf], &enveloped, true, attrs)
}

/// The CertRep with pkiStatus FAILURE and the given failInfo. It has no content.
pub fn scep_failure(ca: &CertificateAuthority, req: &ScepRequest, fail: FailInfo) -> Result<Vec<u8>, ScepError> {
    scep_failure_parts(ca, &req.transaction_id, &req.sender_nonce, fail)
}

/// A failure reply for a message `scep_open` refused: it reads the transactionID and senderNonce from the
/// message without verifying anything, so even a message that failed verification gets an answer a client can
/// match to its transaction. Returns an error only when those two attributes cannot be read at all (answer with
/// HTTP 400 then).
pub fn scep_failure_for_message(ca: &CertificateAuthority, message: &[u8], fail: FailInfo) -> Result<Vec<u8>, ScepError> {
    let attrs = peek_attrs(message)?;
    let tid = text_attr(&attrs, SCEP_TRANSACTION_ID, "transactionID")?;
    let nonce = attr_octets(&attrs, SCEP_SENDER_NONCE).filter(|n| !n.is_empty()).ok_or(ScepError::MissingAttribute("senderNonce"))?;
    scep_failure_parts(ca, &tid, &nonce, fail)
}

fn scep_failure_parts(ca: &CertificateAuthority, tid: &str, nonce: &[u8], fail: FailInfo) -> Result<Vec<u8>, ScepError> {
    let attrs = pki_attrs(tid, "2", Some(fail), nonce).map_err(|e| ScepError::Reply(e.to_string()))?;
    sign_reply(ca, &[], &[], false, attrs)
}

/// The GetCACaps answer: what this implementation does.
///
/// `POSTPKIOperation` (requests by POST), `SHA-1` and `SHA-256` (it verifies requests signed with either and
/// signs replies with SHA-256), `AES` and `DES3` (it reads AES-128/192/256 and triple-DES envelopes, and answers
/// with the cipher the request used), `Renewal` (RenewalReq, message type 17), `SCEPStandard`. The same list the
/// Go depot's server gives.
pub fn ca_caps() -> &'static str {
    "POSTPKIOperation\nSHA-256\nSHA-1\nAES\nDES3\nRenewal\nSCEPStandard"
}

/// The GetCACert answer for a single CA: its Content-Type and the certificate in DER.
pub fn ca_cert_response(ca: &CertificateAuthority) -> (&'static str, Vec<u8>) {
    ("application/x-x509-ca-cert", ca.cert_der.clone())
}
