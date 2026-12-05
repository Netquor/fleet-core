//! The public-key work of fleetcore's own certificate authority.
//!
//! Pure: no network, no database, no clock (callers pass `now`), no async. Keys and certificates cross the API as
//! DER bytes and plain structs. Private keys are zeroized when dropped (`CaIdentity`, content keys; the RSA key
//! type zeroizes itself) and never appear in `Debug` output or error messages.
//!
//! * [`generate_ca`], [`CertificateAuthority`]: a self-signed RSA CA that is also the SCEP recipient.
//! * [`issue_from_csr`]: a device identity certificate from a PKCS#10 request.
//! * [`scep_open`], [`scep_success`], [`scep_failure`], [`ca_caps`], [`ca_cert_response`]: SCEP, RFC 8894.
//! * [`parse_jws`], [`verify_attestation`]: ACME's request signatures and Apple's `device-attest-01` evidence.
//! * [`issued_by`], [`fingerprint_sha256`]: is this certificate one of ours.
//! * [`cms_sign`], [`cms_verify`], [`cms_decrypt`], [`cms_encrypt`], [`smime_unwrap`]: CMS for profiles and the
//!   Apple Business server token.

mod algs;
mod attest;
mod ber;
mod ca;
mod cipher;
mod cmsapi;
mod cmsio;
mod csr;
mod error;
mod issue;
mod jws;
mod scep;
#[cfg(feature = "test-util")]
mod testauth;
mod trust;
mod x509util;

pub use attest::{apple_attestation_roots, pem_certificates, verify_attestation, AttestError, Attested, APPLE_ENTERPRISE_ATTESTATION_ROOT_PEM};
pub use jws::{parse_jws, Jwk, Jws, JwsAlg, JwsError, MAX_JWS_BYTES};
#[cfg(feature = "test-util")]
pub use testauth::{freshness_for, p256_spki_of, DeviceFacts, TestAttestationAuthority};
pub use ca::{generate_ca, generate_escrow_identity, CaIdentity, CertificateAuthority, CA_KEY_BITS, ESCROW_KEY_BITS};
#[cfg(feature = "test-util")]
pub use ca::generate_ca_with_bits;
pub use cipher::ContentCipher;
pub use cmsapi::{cms_decrypt, cms_encrypt, cms_sign, cms_sign_at, cms_verify, smime_unwrap, unwrap_token_json, Verified};
pub use csr::{inspect_csr, CsrInfo, KeyAlgorithm, MIN_RSA_BITS};
pub use error::{CaError, CmsError, FailInfo, IssueError, ScepError, TrustError};
pub use issue::{issue_from_csr, IssueParams, IssuedCert};
pub use scep::{ca_caps, ca_cert_response, scep_failure, scep_failure_for_message, scep_open, scep_success, MessageType, ScepRequest, PKI_MESSAGE_CONTENT_TYPE};
pub use trust::{fingerprint_sha256, fingerprint_sha256_hex, issued_by};
pub use x509util::SubjectName;
