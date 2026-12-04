//! CMS SignedData and EnvelopedData, built and read with the `cms` types.

use crate::algs::*;
use crate::ber;
use crate::cipher::ContentCipher;
use crate::error::CmsError;
use crate::x509util::*;
use cms::cert::{CertificateChoices, IssuerAndSerialNumber};
use cms::content_info::{CmsVersion, ContentInfo};
use cms::enveloped_data::{EncryptedContentInfo, EnvelopedData, KeyTransRecipientInfo, RecipientIdentifier, RecipientInfo, RecipientInfos};
use cms::signed_data::{CertificateSet, EncapsulatedContentInfo, SignedData, SignerIdentifier, SignerInfo, SignerInfos};
use der::asn1::{ObjectIdentifier as Oid, OctetString, SetOfVec};
use der::{Any, Decode, Encode, Tag, Tagged};
use rand_core::{OsRng, RngCore};
use rsa::{Pkcs1v15Encrypt, RsaPrivateKey};
use x509_cert::attr::Attribute;
use x509_cert::certificate::Certificate;
use zeroize::Zeroizing;

fn mal(e: impl ToString) -> CmsError {
    CmsError::Malformed(e.to_string())
}

fn enc(e: impl ToString) -> CmsError {
    CmsError::Encode(e.to_string())
}

pub(crate) fn make_attr(oid: Oid, value: Any) -> Result<Attribute, CmsError> {
    Ok(Attribute { oid, values: SetOfVec::try_from(vec![value]).map_err(enc)? })
}

pub(crate) fn any_octets(b: &[u8]) -> Result<Any, CmsError> {
    Any::encode_from(&OctetString::new(b.to_vec()).map_err(enc)?).map_err(enc)
}

/// PrintableString when the text allows it (SCEP's attributes are PrintableStrings), UTF8String otherwise.
pub(crate) fn any_text(s: &str) -> Result<Any, CmsError> {
    let printable = s.bytes().all(|b| b.is_ascii_alphanumeric() || b" '()+,-./:=?".contains(&b));
    Any::new(if printable { Tag::PrintableString } else { Tag::Utf8String }, s.as_bytes().to_vec()).map_err(enc)
}

pub(crate) fn find_attr(attrs: &[Attribute], oid: Oid) -> Option<&Any> {
    attrs.iter().find(|a| a.oid == oid).and_then(|a| a.values.iter().next())
}

pub(crate) fn attr_text(attrs: &[Attribute], oid: Oid) -> Option<String> {
    find_attr(attrs, oid).and_then(string_value)
}

pub(crate) fn attr_octets(attrs: &[Attribute], oid: Oid) -> Option<Vec<u8>> {
    find_attr(attrs, oid).filter(|v| v.tag() == Tag::OctetString).map(|v| v.value().to_vec())
}

fn wrap(content_type: Oid, body: &(impl Tagged + der::EncodeValue)) -> Result<Vec<u8>, CmsError> {
    ContentInfo { content_type, content: Any::encode_from(body).map_err(enc)? }.to_der().map_err(enc)
}

fn cert_set(certs: &[&Certificate]) -> Result<CertificateSet, CmsError> {
    let mut set = SetOfVec::new();
    for c in certs {
        set.insert(CertificateChoices::Certificate((*c).clone())).map_err(enc)?;
    }
    Ok(CertificateSet(set))
}

pub(crate) struct SignRequest<'a> {
    pub signer: &'a Certificate,
    pub key: &'a RsaPrivateKey,
    /// Every certificate to embed (the signer's first for readers that take the first).
    pub certs: Vec<&'a Certificate>,
    /// The content messageDigest covers.
    pub content: &'a [u8],
    /// Whether the content is carried in the message (false: detached).
    pub attach: bool,
    pub extra_attrs: Vec<Attribute>,
    pub signing_time: Option<i64>,
}

/// SignedData with one signer: SHA-256, RSA PKCS#1 v1.5 (`rsaEncryption`, as OpenSSL writes it), signed
/// attributes contentType, messageDigest, optional signingTime, and the extras.
pub(crate) fn sign(req: SignRequest<'_>) -> Result<Vec<u8>, CmsError> {
    let digest = Hash::Sha256.digest(req.content);
    let mut attrs: SetOfVec<Attribute> = SetOfVec::new();
    let mut put = |a: Attribute| attrs.insert(a).map_err(enc);
    put(make_attr(ATTR_CONTENT_TYPE, Any::encode_from(&ID_DATA).map_err(enc)?)?)?;
    put(make_attr(ATTR_MESSAGE_DIGEST, any_octets(&digest)?)?)?;
    if let Some(t) = req.signing_time {
        put(make_attr(ATTR_SIGNING_TIME, Any::encode_from(&time_from_unix(t).map_err(enc)?).map_err(enc)?)?)?;
    }
    for a in req.extra_attrs {
        put(a)?;
    }
    // RFC 5652 5.4: the signature covers the DER encoding of the attributes as a SET.
    let signed_input = attrs.to_der().map_err(enc)?;
    let sig = sign_rsa_sha256(req.key, &signed_input).map_err(CmsError::Encode)?;
    let tbs = &req.signer.tbs_certificate;
    let si = SignerInfo {
        version: CmsVersion::V1,
        sid: SignerIdentifier::IssuerAndSerialNumber(IssuerAndSerialNumber { issuer: tbs.issuer.clone(), serial_number: tbs.serial_number.clone() }),
        digest_alg: alg(Hash::Sha256.oid()),
        signed_attrs: Some(attrs),
        signature_algorithm: rsa_alg_null(),
        signature: OctetString::new(sig).map_err(enc)?,
        unsigned_attrs: None,
    };
    let econtent = if req.attach { Some(any_octets(req.content)?) } else { None };
    let sd = SignedData {
        version: CmsVersion::V1,
        digest_algorithms: SetOfVec::try_from(vec![alg(Hash::Sha256.oid())]).map_err(enc)?,
        encap_content_info: EncapsulatedContentInfo { econtent_type: ID_DATA, econtent },
        certificates: Some(cert_set(&req.certs)?),
        crls: None,
        signer_infos: SignerInfos(SetOfVec::try_from(vec![si]).map_err(enc)?),
    };
    wrap(ID_SIGNED_DATA, &sd)
}

/// A certs-only SignedData (what SCEP calls a degenerate PKCS#7).
pub(crate) fn degenerate(certs: &[&Certificate]) -> Result<Vec<u8>, CmsError> {
    let sd = SignedData {
        version: CmsVersion::V1,
        digest_algorithms: SetOfVec::new(),
        encap_content_info: EncapsulatedContentInfo { econtent_type: ID_DATA, econtent: None },
        certificates: Some(cert_set(certs)?),
        crls: None,
        signer_infos: SignerInfos(SetOfVec::new()),
    };
    wrap(ID_SIGNED_DATA, &sd)
}

pub(crate) struct SignedParts {
    pub signer: Certificate,
    pub content: Option<Vec<u8>>,
    pub attrs: Vec<Attribute>,
}

fn parse_signed(msg: &[u8]) -> Result<SignedData, CmsError> {
    let der = ber::to_der(msg).map_err(mal)?;
    let ci = ContentInfo::from_der(&der).map_err(mal)?;
    if ci.content_type != ID_SIGNED_DATA {
        return Err(CmsError::NotSignedData);
    }
    ci.content.decode_as().map_err(mal)
}

fn one_signer(sd: &SignedData) -> Result<&SignerInfo, CmsError> {
    let mut it = sd.signer_infos.0.iter();
    let si = it.next().ok_or(CmsError::SignerCount(0))?;
    match it.count() {
        0 => Ok(si),
        n => Err(CmsError::SignerCount(n + 1)),
    }
}

fn ski_of(cert: &Certificate) -> Option<Vec<u8>> {
    let ext = cert.tbs_certificate.extensions.as_deref()?.iter().find(|e| e.extn_id == OID_SUBJECT_KEY_ID)?;
    OctetString::from_der(ext.extn_value.as_bytes()).ok().map(|o| o.as_bytes().to_vec())
}

fn find_signer<'a>(sd: &'a SignedData, si: &SignerInfo) -> Option<&'a Certificate> {
    sd.certificates.as_ref()?.0.iter().find_map(|choice| {
        let CertificateChoices::Certificate(c) = choice else { return None };
        let hit = match &si.sid {
            SignerIdentifier::IssuerAndSerialNumber(is) => is.serial_number == c.tbs_certificate.serial_number && is.issuer == c.tbs_certificate.issuer,
            SignerIdentifier::SubjectKeyIdentifier(ski) => ski_of(c).as_deref() == Some(ski.0.as_bytes()),
        };
        hit.then_some(c)
    })
}

/// The signed attributes of a message, with no verification at all. Only for naming a failure reply.
pub(crate) fn peek_attrs(msg: &[u8]) -> Result<Vec<Attribute>, CmsError> {
    let sd = parse_signed(msg)?;
    Ok(one_signer(&sd)?.signed_attrs.as_ref().map(|a| a.iter().cloned().collect()).unwrap_or_default())
}

/// Parses SignedData and verifies its single signature with the certificate inside it. That proves the sender
/// holds the key of that certificate, not that the certificate is trusted: the caller decides that.
pub(crate) fn verify_signed(msg: &[u8], detached: Option<&[u8]>) -> Result<SignedParts, CmsError> {
    let sd = parse_signed(msg)?;
    let si = one_signer(&sd)?;
    let signer = find_signer(&sd, si).ok_or(CmsError::SignerNotFound)?;
    let digest_hash = Hash::from_oid(si.digest_alg.oid).ok_or_else(|| CmsError::Unsupported(format!("digest algorithm {}", si.digest_alg.oid)))?;
    let (family, hash) =
        resolve_sig_alg(si.signature_algorithm.oid, Some(digest_hash)).ok_or_else(|| CmsError::Unsupported(format!("signature algorithm {}", si.signature_algorithm.oid)))?;
    if hash != digest_hash {
        return Err(CmsError::Unsupported("the signature algorithm and the digest algorithm name different hashes".into()));
    }
    let content: Option<Vec<u8>> = match (&sd.encap_content_info.econtent, detached) {
        (Some(any), _) => Some(any.decode_as::<OctetString>().map_err(mal)?.into_bytes()),
        (None, Some(d)) => Some(d.to_vec()),
        (None, None) => None,
    };
    let content_bytes = content.as_deref().unwrap_or_default();
    let mut attrs = Vec::new();
    let signed_input = match &si.signed_attrs {
        None => content_bytes.to_vec(),
        Some(set) => {
            attrs = set.iter().cloned().collect();
            let md = find_attr(&attrs, ATTR_MESSAGE_DIGEST).filter(|v| v.tag() == Tag::OctetString).ok_or(CmsError::MissingAttribute("messageDigest"))?;
            if md.value() != hash.digest(content_bytes).as_slice() {
                return Err(CmsError::DigestMismatch);
            }
            if let Some(ct) = find_attr(&attrs, ATTR_CONTENT_TYPE) {
                if ct.decode_as::<Oid>().ok() != Some(sd.encap_content_info.econtent_type) {
                    return Err(CmsError::Malformed("the contentType attribute differs from the content type".into()));
                }
            }
            set.to_der().map_err(mal)?
        }
    };
    match verify_signature(&signer.tbs_certificate.subject_public_key_info, family, hash, &signed_input, si.signature.as_bytes()) {
        Ok(()) => {}
        Err(SigFail::Bad) => return Err(CmsError::BadSignature),
        Err(SigFail::Unsupported(s)) => return Err(CmsError::Unsupported(s)),
    }
    Ok(SignedParts { signer: signer.clone(), content, attrs })
}

fn rid_matches(rid: &RecipientIdentifier, cert: &Certificate) -> bool {
    match rid {
        RecipientIdentifier::IssuerAndSerialNumber(is) => is.serial_number == cert.tbs_certificate.serial_number && is.issuer == cert.tbs_certificate.issuer,
        RecipientIdentifier::SubjectKeyIdentifier(ski) => ski_of(cert).as_deref() == Some(ski.0.as_bytes()),
    }
}

fn random_bytes(n: usize) -> Zeroizing<Vec<u8>> {
    let mut v = Zeroizing::new(vec![0u8; n]);
    OsRng.fill_bytes(&mut v);
    v
}

/// Decrypts an EnvelopedData (a ContentInfo, BER or DER) addressed to `cert`, with RSA PKCS#1 v1.5 key transport.
///
/// If the key unwrap fails, a random key is used and the failure surfaces as the same `Decrypt` error as bad
/// padding, so a sender cannot tell the two apart (Bleichenbacher).
pub(crate) fn decrypt_enveloped(cert: &Certificate, key: &RsaPrivateKey, data: &[u8]) -> Result<(Vec<u8>, ContentCipher), CmsError> {
    let der = ber::to_der(data).map_err(mal)?;
    let ci = ContentInfo::from_der(&der).map_err(mal)?;
    if ci.content_type != ID_ENVELOPED_DATA {
        return Err(CmsError::NotEnvelopedData);
    }
    let ed: EnvelopedData = ci.content.decode_as().map_err(mal)?;
    let eci = &ed.encrypted_content;
    let cipher = ContentCipher::from_oid(eci.content_enc_alg.oid).ok_or_else(|| CmsError::Unsupported(format!("content encryption algorithm {}", eci.content_enc_alg.oid)))?;
    let iv = eci.content_enc_alg.parameters.as_ref().and_then(|p| p.decode_as::<OctetString>().ok()).ok_or_else(|| mal("the content cipher has no IV"))?;
    if iv.as_bytes().len() != cipher.iv_len() {
        return Err(mal("the IV has the wrong length"));
    }
    let ct = eci.encrypted_content.as_ref().ok_or_else(|| mal("no encrypted content"))?;
    let ktri = ed
        .recip_infos
        .0
        .iter()
        .find_map(|ri| match ri {
            RecipientInfo::Ktri(k) if rid_matches(&k.rid, cert) => Some(k),
            _ => None,
        })
        .ok_or(CmsError::NotForRecipient)?;
    if ktri.key_enc_alg.oid != RSA_ENCRYPTION {
        return Err(CmsError::Unsupported(format!("key transport algorithm {}", ktri.key_enc_alg.oid)));
    }
    let cek = match key.decrypt_blinded(&mut OsRng, Pkcs1v15Encrypt, ktri.enc_key.as_bytes()) {
        Ok(k) if k.len() == cipher.key_len() => Zeroizing::new(k),
        _ => random_bytes(cipher.key_len()),
    };
    let pt = cipher.decrypt(&cek, iv.as_bytes(), ct.as_bytes()).map_err(|_| CmsError::Decrypt)?;
    Ok((pt, cipher))
}

/// EnvelopedData (as a ContentInfo, DER) for one recipient, RSA PKCS#1 v1.5 key transport, a fresh key and IV.
pub(crate) fn encrypt_enveloped(recipient: &Certificate, plaintext: &[u8], cipher: ContentCipher) -> Result<Vec<u8>, CmsError> {
    let pubkey = rsa_public_key(&recipient.tbs_certificate.subject_public_key_info).ok_or_else(|| CmsError::Unsupported("the recipient's key is not RSA".into()))?;
    let cek = random_bytes(cipher.key_len());
    let mut iv = vec![0u8; cipher.iv_len()];
    OsRng.fill_bytes(&mut iv);
    let ct = cipher.encrypt(&cek, &iv, plaintext).map_err(CmsError::Encode)?;
    let wrapped = pubkey.encrypt(&mut OsRng, Pkcs1v15Encrypt, &cek).map_err(enc)?;
    let tbs = &recipient.tbs_certificate;
    let ktri = KeyTransRecipientInfo {
        version: CmsVersion::V0,
        rid: RecipientIdentifier::IssuerAndSerialNumber(IssuerAndSerialNumber { issuer: tbs.issuer.clone(), serial_number: tbs.serial_number.clone() }),
        key_enc_alg: rsa_alg_null(),
        enc_key: OctetString::new(wrapped).map_err(enc)?,
    };
    let ed = EnvelopedData {
        version: CmsVersion::V0,
        originator_info: None,
        recip_infos: RecipientInfos(SetOfVec::try_from(vec![RecipientInfo::Ktri(ktri)]).map_err(enc)?),
        encrypted_content: EncryptedContentInfo {
            content_type: ID_DATA,
            content_enc_alg: spki::AlgorithmIdentifierOwned { oid: cipher.oid(), parameters: Some(any_octets(&iv)?) },
            encrypted_content: Some(OctetString::new(ct).map_err(enc)?),
        },
        unprotected_attrs: None,
    };
    wrap(ID_ENVELOPED_DATA, &ed)
}
