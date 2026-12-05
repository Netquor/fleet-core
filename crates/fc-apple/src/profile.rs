//! The enrollment profile (`.mobileconfig`) a device installs to enroll: a Configuration payload that holds an
//! identity payload (SCEP, or ACME with attestation) and the `com.apple.mdm` payload that points at it.
//!
//! The output is byte-for-byte stable: dictionary keys are written in a fixed order and the payload UUIDs are derived
//! from the profile identifier (UUID version 5), so the same profile always yields the same bytes. The one-use SCEP
//! challenge is part of the input, so a profile with a fresh challenge differs only in that value.

use fc_domain::{DomainError, EnrollmentProfile, IdentitySource};
use serde::Serialize;
use serde_bytes::Bytes;
use sha1::{Digest, Sha1};

/// The `Content-Type` a server answers a profile request with.
pub const MOBILECONFIG_CONTENT_TYPE: &str = "application/x-apple-aspen-config";

/// Namespace of the UUIDs derived by [`payload_uuid`]. Fixed forever: changing it changes every profile's UUIDs.
const NAMESPACE: [u8; 16] = [0x7c, 0x1d, 0x5a, 0x0e, 0x4b, 0x6f, 0x5e, 0x21, 0x9a, 0x3c, 0x0d, 0x84, 0x2f, 0x61, 0xb7, 0x15];

/// UUID version 5 (RFC 4122): SHA-1 of the namespace and the name, with the version and variant bits set.
pub(crate) fn uuid_v5(namespace: &[u8; 16], name: &[u8]) -> [u8; 16] {
    let mut h = Sha1::new();
    h.update(namespace);
    h.update(name);
    let digest = h.finalize();
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest[..16]);
    out[6] = (out[6] & 0x0f) | 0x50;
    out[8] = (out[8] & 0x3f) | 0x80;
    out
}

/// Uppercase hyphenated text, the form Apple's own profiles use.
fn format_uuid(b: &[u8; 16]) -> String {
    let mut s = String::with_capacity(36);
    for (i, byte) in b.iter().enumerate() {
        if matches!(i, 4 | 6 | 8 | 10) {
            s.push('-');
        }
        s.push_str(&format!("{byte:02X}"));
    }
    s
}

/// The deterministic UUID of one part of a profile (`role` is `configuration`, `identity`, `mdm` or `client`).
/// The same identifier and role always give the same UUID.
pub fn payload_uuid(identifier: &str, role: &str) -> String {
    format_uuid(&uuid_v5(&NAMESPACE, format!("{identifier}#{role}").as_bytes()))
}

// Field order is the order the keys are written in (alphabetical, as the Go profile's sorted map).

#[derive(Serialize)]
struct Root<'a> {
    #[serde(rename = "PayloadContent")]
    content: Vec<Payload<'a>>,
    #[serde(rename = "PayloadDescription")]
    description: String,
    #[serde(rename = "PayloadDisplayName")]
    display_name: String,
    #[serde(rename = "PayloadIdentifier")]
    identifier: &'a str,
    #[serde(rename = "PayloadOrganization")]
    organization: &'a str,
    #[serde(rename = "PayloadRemovalDisallowed", skip_serializing_if = "Option::is_none")]
    removal_disallowed: Option<bool>,
    #[serde(rename = "PayloadType")]
    payload_type: &'static str,
    #[serde(rename = "PayloadUUID")]
    uuid: String,
    #[serde(rename = "PayloadVersion")]
    version: u32,
}

#[derive(Serialize)]
#[serde(untagged)]
enum Payload<'a> {
    Scep(ScepPayload<'a>),
    Acme(AcmePayload<'a>),
    Mdm(MdmPayload<'a>),
}

#[derive(Serialize)]
struct ScepPayload<'a> {
    #[serde(rename = "PayloadContent")]
    content: ScepContent<'a>,
    #[serde(rename = "PayloadDisplayName")]
    display_name: &'static str,
    #[serde(rename = "PayloadIdentifier")]
    identifier: String,
    #[serde(rename = "PayloadType")]
    payload_type: &'static str,
    #[serde(rename = "PayloadUUID")]
    uuid: String,
    #[serde(rename = "PayloadVersion")]
    version: u32,
}

#[derive(Serialize)]
struct ScepContent<'a> {
    #[serde(rename = "CAFingerprint", skip_serializing_if = "Option::is_none")]
    ca_fingerprint: Option<&'a Bytes>,
    #[serde(rename = "Challenge")]
    challenge: &'a str,
    #[serde(rename = "Key Type")]
    key_type: &'static str,
    #[serde(rename = "Key Usage")]
    key_usage: u32,
    #[serde(rename = "Keysize")]
    key_size: u32,
    #[serde(rename = "Name")]
    name: &'a str,
    #[serde(rename = "Retries")]
    retries: u32,
    #[serde(rename = "RetryDelay")]
    retry_delay: u32,
    #[serde(rename = "Subject")]
    subject: Vec<Vec<[&'a str; 2]>>,
    #[serde(rename = "URL")]
    url: &'a str,
}

#[derive(Serialize)]
struct AcmePayload<'a> {
    #[serde(rename = "Attest")]
    attest: bool,
    #[serde(rename = "ClientIdentifier")]
    client_identifier: String,
    #[serde(rename = "DirectoryURL")]
    directory_url: &'a str,
    #[serde(rename = "HardwareBound")]
    hardware_bound: bool,
    #[serde(rename = "KeySize")]
    key_size: u32,
    #[serde(rename = "KeyType")]
    key_type: &'static str,
    #[serde(rename = "PayloadDisplayName")]
    display_name: &'static str,
    #[serde(rename = "PayloadIdentifier")]
    identifier: String,
    #[serde(rename = "PayloadType")]
    payload_type: &'static str,
    #[serde(rename = "PayloadUUID")]
    uuid: String,
    #[serde(rename = "PayloadVersion")]
    version: u32,
    #[serde(rename = "Subject")]
    subject: Vec<Vec<[&'a str; 2]>>,
    #[serde(rename = "UsageFlags")]
    usage_flags: u32,
}

#[derive(Serialize)]
struct MdmPayload<'a> {
    #[serde(rename = "AccessRights", skip_serializing_if = "Option::is_none")]
    access_rights: Option<u32>,
    #[serde(rename = "AssignedManagedAppleID", skip_serializing_if = "Option::is_none")]
    assigned_managed_apple_id: Option<&'a str>,
    #[serde(rename = "CheckInURL", skip_serializing_if = "Option::is_none")]
    check_in_url: Option<&'a str>,
    #[serde(rename = "CheckOutWhenRemoved")]
    check_out_when_removed: bool,
    #[serde(rename = "EnrollmentMode", skip_serializing_if = "Option::is_none")]
    enrollment_mode: Option<&'static str>,
    #[serde(rename = "IdentityCertificateUUID")]
    identity_certificate_uuid: String,
    #[serde(rename = "PayloadDisplayName")]
    display_name: &'static str,
    #[serde(rename = "PayloadIdentifier")]
    identifier: String,
    #[serde(rename = "PayloadType")]
    payload_type: &'static str,
    #[serde(rename = "PayloadUUID")]
    uuid: String,
    #[serde(rename = "PayloadVersion")]
    version: u32,
    #[serde(rename = "ServerCapabilities")]
    server_capabilities: &'a [String],
    #[serde(rename = "ServerURL")]
    server_url: &'a str,
    #[serde(rename = "SignMessage")]
    sign_message: bool,
    #[serde(rename = "Topic")]
    topic: &'a str,
}

/// The `Subject` of an identity payload: an array of RDNs, each an array of `[type, value]` pairs.
fn subject<'a>(organization: &'a str, common_name: &'a str) -> Vec<Vec<[&'a str; 2]>> {
    let mut s = Vec::with_capacity(2);
    if !organization.is_empty() {
        s.push(vec![["O", organization]]);
    }
    s.push(vec![["CN", common_name]]);
    s
}

/// Encodes an enrollment profile as an XML property list. Does not validate: see [`build_enrollment_profile`].
///
/// Payload UUIDs come from [`payload_uuid`] with the profile identifier, so equal input gives equal bytes.
/// Keys follow the Go profile (`enroll.Build`) and Apple's `com.apple.mdm` and `com.apple.security.scep` payloads.
pub fn encode_enrollment_profile(p: &EnrollmentProfile) -> Vec<u8> {
    let id = p.identifier.as_str();
    let identity_uuid = payload_uuid(id, "identity");
    let organization = p.organization();

    let identity = match &p.identity {
        IdentitySource::Scep(s) => Payload::Scep(ScepPayload {
            content: ScepContent {
                ca_fingerprint: s.ca_fingerprint.as_deref().map(Bytes::new),
                challenge: &s.challenge,
                key_type: "RSA",
                key_usage: s.key_usage,
                key_size: s.key_size,
                name: &s.name,
                retries: s.retries,
                retry_delay: s.retry_delay,
                subject: subject(&s.subject_organization, &s.subject_common_name),
                url: &s.url,
            },
            display_name: "Device identity",
            identifier: format!("{id}.scep"),
            payload_type: "com.apple.security.scep",
            uuid: identity_uuid.clone(),
            version: 1,
        }),
        IdentitySource::Acme(a) => Payload::Acme(AcmePayload {
            attest: a.attest,
            client_identifier: a.client_identifier.clone().unwrap_or_else(|| payload_uuid(id, "client")),
            directory_url: &a.directory_url,
            hardware_bound: a.hardware_bound,
            key_size: a.key_size,
            key_type: "ECSECPrimeRandom",
            display_name: "Device identity",
            identifier: format!("{id}.acme"),
            payload_type: "com.apple.security.acme",
            uuid: identity_uuid.clone(),
            version: 1,
            subject: subject(&a.subject_organization, &a.subject_common_name),
            usage_flags: a.usage_flags,
        }),
    };

    let mdm = Payload::Mdm(MdmPayload {
        access_rights: p.effective_access_rights(),
        assigned_managed_apple_id: p.mode.managed_apple_id(),
        check_in_url: p.check_in_url.as_deref().filter(|u| !u.is_empty()),
        check_out_when_removed: p.check_out_when_removed,
        enrollment_mode: p.mode.wire_value(),
        identity_certificate_uuid: identity_uuid,
        display_name: "Device management",
        identifier: format!("{id}.mdm"),
        payload_type: "com.apple.mdm",
        uuid: payload_uuid(id, "mdm"),
        version: 1,
        server_capabilities: &p.server_capabilities,
        server_url: &p.server_url,
        sign_message: p.sign_message,
        topic: &p.topic,
    });

    let root = Root {
        content: vec![identity, mdm],
        description: p.description(),
        display_name: p.display_name(),
        identifier: id,
        organization,
        removal_disallowed: p.removal_disallowed.then_some(true),
        payload_type: "Configuration",
        uuid: payload_uuid(id, "configuration"),
        version: 1,
    };

    let mut out = Vec::with_capacity(2048);
    // Only strings, numbers, booleans and data go in, which XML carries; a failure would leave an empty body that a
    // caller's validation (or the device) rejects rather than a half-written profile.
    if plist::to_writer_xml(&mut out, &root).is_err() {
        out.clear();
    }
    out
}

/// [`encode_enrollment_profile`] after the checks of [`EnrollmentProfile::validate`].
pub fn build_enrollment_profile(p: &EnrollmentProfile) -> Result<Vec<u8>, DomainError> {
    p.validate()?;
    Ok(encode_enrollment_profile(p))
}

#[cfg(test)]
mod tests {
    use super::*;
    use fc_domain::{AcmeSettings, EnrollmentMode, ScepSettings};
    use plist::{Dictionary, Value};

    fn base() -> EnrollmentProfile {
        let mut scep = ScepSettings::new("https://mdm.example.com/scep", "one-use-secret");
        scep.ca_fingerprint = Some(vec![0xde, 0xad, 0xbe, 0xef]);
        let mut p = EnrollmentProfile::new_scep("com.example.enroll", "Example", "com.apple.mgmt.External.0a1b", "https://mdm.example.com/mdm", scep);
        p.check_in_url = Some("https://mdm.example.com/checkin".into());
        p.sign_message = true;
        p
    }

    fn parse(bytes: &[u8]) -> Dictionary {
        Value::from_reader_xml(bytes).unwrap().into_dictionary().unwrap()
    }

    fn payloads(root: &Dictionary) -> (Dictionary, Dictionary) {
        let content = root.get("PayloadContent").and_then(Value::as_array).unwrap();
        assert_eq!(content.len(), 2);
        (content[0].as_dictionary().unwrap().clone(), content[1].as_dictionary().unwrap().clone())
    }

    fn s<'a>(d: &'a Dictionary, k: &str) -> &'a str {
        d.get(k).and_then(Value::as_string).unwrap_or_else(|| panic!("{k} missing"))
    }

    fn int(d: &Dictionary, k: &str) -> u64 {
        d.get(k).and_then(Value::as_unsigned_integer).unwrap_or_else(|| panic!("{k} missing"))
    }

    fn flag(d: &Dictionary, k: &str) -> bool {
        d.get(k).and_then(Value::as_boolean).unwrap_or_else(|| panic!("{k} missing"))
    }

    fn keys(d: &Dictionary) -> Vec<&str> {
        d.keys().map(String::as_str).collect()
    }

    #[test]
    fn uuid_v5_matches_the_rfc_vector() {
        // uuid5(NAMESPACE_DNS, "www.example.com")
        let dns = [0x6b, 0xa7, 0xb8, 0x10, 0x9d, 0xad, 0x11, 0xd1, 0x80, 0xb4, 0x00, 0xc0, 0x4f, 0xd4, 0x30, 0xc8];
        assert_eq!(format_uuid(&uuid_v5(&dns, b"www.example.com")).to_lowercase(), "2ed6657d-e927-568b-95e1-2665a8aea6a2");
    }

    #[test]
    fn payload_uuids_are_stable_distinct_and_well_formed() {
        let a = payload_uuid("com.example.enroll", "mdm");
        assert_eq!(a, payload_uuid("com.example.enroll", "mdm"));
        assert_ne!(a, payload_uuid("com.example.enroll", "identity"));
        assert_ne!(a, payload_uuid("com.example.other", "mdm"));
        assert_eq!(a.len(), 36);
        assert_eq!(a.as_bytes()[14], b'5', "version 5");
        assert!(matches!(a.as_bytes()[19], b'8' | b'9' | b'A' | b'B'), "RFC 4122 variant");
        assert_eq!(a, a.to_uppercase());
    }

    #[test]
    fn the_same_profile_is_the_same_bytes() {
        let p = base();
        assert_eq!(encode_enrollment_profile(&p), encode_enrollment_profile(&p.clone()));
        let mut other = p.clone();
        if let IdentitySource::Scep(s) = &mut other.identity {
            s.challenge = "another".into();
        }
        assert_ne!(encode_enrollment_profile(&p), encode_enrollment_profile(&other));
    }

    #[test]
    fn device_enrollment_every_key() {
        let p = base();
        let root = parse(&encode_enrollment_profile(&p));
        assert_eq!(keys(&root), ["PayloadContent", "PayloadDescription", "PayloadDisplayName", "PayloadIdentifier", "PayloadOrganization", "PayloadType", "PayloadUUID", "PayloadVersion"]);
        assert_eq!(s(&root, "PayloadType"), "Configuration");
        assert_eq!(int(&root, "PayloadVersion"), 1);
        assert_eq!(s(&root, "PayloadIdentifier"), "com.example.enroll");
        assert_eq!(s(&root, "PayloadUUID"), payload_uuid("com.example.enroll", "configuration"));
        assert_eq!(s(&root, "PayloadOrganization"), "Example");
        assert_eq!(s(&root, "PayloadDisplayName"), "Example Device Management");
        assert_eq!(s(&root, "PayloadDescription"), "Enrolls this device in Example device management.");

        let (scep, mdm) = payloads(&root);
        assert_eq!(keys(&scep), ["PayloadContent", "PayloadDisplayName", "PayloadIdentifier", "PayloadType", "PayloadUUID", "PayloadVersion"]);
        assert_eq!(s(&scep, "PayloadType"), "com.apple.security.scep");
        assert_eq!(s(&scep, "PayloadIdentifier"), "com.example.enroll.scep");
        assert_eq!(s(&scep, "PayloadDisplayName"), "Device identity");
        assert_eq!(int(&scep, "PayloadVersion"), 1);
        let c = scep.get("PayloadContent").and_then(Value::as_dictionary).unwrap();
        assert_eq!(keys(c), ["CAFingerprint", "Challenge", "Key Type", "Key Usage", "Keysize", "Name", "Retries", "RetryDelay", "Subject", "URL"]);
        assert_eq!(s(c, "URL"), "https://mdm.example.com/scep");
        assert_eq!(s(c, "Name"), "Device Management Identity");
        assert_eq!(s(c, "Challenge"), "one-use-secret");
        assert_eq!(s(c, "Key Type"), "RSA");
        assert_eq!(int(c, "Keysize"), 2048);
        assert_eq!(int(c, "Key Usage"), 5);
        assert_eq!(int(c, "Retries"), 3);
        assert_eq!(int(c, "RetryDelay"), 10);
        assert_eq!(c.get("CAFingerprint").and_then(Value::as_data), Some(&[0xde, 0xad, 0xbe, 0xef][..]));
        let subject: Vec<Vec<Vec<&str>>> = c
            .get("Subject")
            .and_then(Value::as_array)
            .unwrap()
            .iter()
            .map(|rdn| rdn.as_array().unwrap().iter().map(|pair| pair.as_array().unwrap().iter().map(|v| v.as_string().unwrap()).collect()).collect())
            .collect();
        assert_eq!(subject, vec![vec![vec!["O", "Example"]], vec![vec!["CN", "%HardwareUUID%"]]]);

        assert_eq!(keys(&mdm), [
            "AccessRights", "CheckInURL", "CheckOutWhenRemoved", "IdentityCertificateUUID", "PayloadDisplayName", "PayloadIdentifier", "PayloadType", "PayloadUUID", "PayloadVersion", "ServerCapabilities",
            "ServerURL", "SignMessage", "Topic"
        ]);
        assert_eq!(s(&mdm, "PayloadType"), "com.apple.mdm");
        assert_eq!(s(&mdm, "PayloadIdentifier"), "com.example.enroll.mdm");
        assert_eq!(s(&mdm, "PayloadDisplayName"), "Device management");
        assert_eq!(int(&mdm, "PayloadVersion"), 1);
        assert_eq!(int(&mdm, "AccessRights"), 8191);
        assert!(flag(&mdm, "CheckOutWhenRemoved"));
        assert!(flag(&mdm, "SignMessage"));
        assert_eq!(s(&mdm, "ServerURL"), "https://mdm.example.com/mdm");
        assert_eq!(s(&mdm, "CheckInURL"), "https://mdm.example.com/checkin");
        assert_eq!(s(&mdm, "Topic"), "com.apple.mgmt.External.0a1b");
        let caps: Vec<&str> = mdm.get("ServerCapabilities").and_then(Value::as_array).unwrap().iter().map(|v| v.as_string().unwrap()).collect();
        assert_eq!(caps, ["com.apple.mdm.per-user-connections", "com.apple.mdm.bootstraptoken", "com.apple.mdm.token"]);
        assert_eq!(s(&mdm, "IdentityCertificateUUID"), s(&scep, "PayloadUUID"));
        let uuids = [s(&root, "PayloadUUID"), s(&scep, "PayloadUUID"), s(&mdm, "PayloadUUID")];
        assert!(uuids[0] != uuids[1] && uuids[1] != uuids[2] && uuids[0] != uuids[2]);
    }

    #[test]
    fn optional_keys_are_left_out() {
        let mut p = base();
        p.check_in_url = None;
        if let IdentitySource::Scep(s) = &mut p.identity {
            s.ca_fingerprint = None;
            s.subject_organization.clear();
        }
        p.sign_message = false;
        let root = parse(&encode_enrollment_profile(&p));
        let (scep, mdm) = payloads(&root);
        assert!(mdm.get("CheckInURL").is_none());
        assert!(!flag(&mdm, "SignMessage"), "SignMessage is always written, as the Go profile does");
        let c = scep.get("PayloadContent").and_then(Value::as_dictionary).unwrap();
        assert!(c.get("CAFingerprint").is_none());
        assert_eq!(c.get("Subject").and_then(Value::as_array).unwrap().len(), 1);
        assert!(root.get("PayloadRemovalDisallowed").is_none());
        p.removal_disallowed = true;
        assert_eq!(parse(&encode_enrollment_profile(&p)).get("PayloadRemovalDisallowed").and_then(Value::as_boolean), Some(true));
    }

    #[test]
    fn user_enrollment_has_no_access_rights_and_names_the_person() {
        let mut p = base();
        p.mode = EnrollmentMode::UserEnrollment { managed_apple_id: "alice@example.com".into() };
        if let IdentitySource::Scep(s) = &mut p.identity {
            s.subject_common_name = "ue-123".into();
        }
        let (scep, mdm) = payloads(&parse(&encode_enrollment_profile(&p)));
        assert!(mdm.get("AccessRights").is_none());
        assert_eq!(s(&mdm, "EnrollmentMode"), "BYOD");
        assert_eq!(s(&mdm, "AssignedManagedAppleID"), "alice@example.com");
        let c = scep.get("PayloadContent").and_then(Value::as_dictionary).unwrap();
        let cn = c.get("Subject").and_then(Value::as_array).unwrap()[1].as_array().unwrap()[0].as_array().unwrap()[1].as_string().unwrap();
        assert_eq!(cn, "ue-123");
    }

    #[test]
    fn account_driven_device_enrollment_keeps_access_rights() {
        let mut p = base();
        p.mode = EnrollmentMode::AccountDrivenDevice { managed_apple_id: "alice@example.com".into() };
        let (_, mdm) = payloads(&parse(&encode_enrollment_profile(&p)));
        assert_eq!(int(&mdm, "AccessRights"), 8191);
        assert_eq!(s(&mdm, "EnrollmentMode"), "ADDE");
        assert_eq!(s(&mdm, "AssignedManagedAppleID"), "alice@example.com");
    }

    #[test]
    fn acme_replaces_scep() {
        let mut p = base();
        p.identity = IdentitySource::Acme({
            let mut a = AcmeSettings::new("https://mdm.example.com/acme/directory");
            a.subject_organization = "Example".into();
            a
        });
        let bytes = encode_enrollment_profile(&p);
        assert!(!String::from_utf8_lossy(&bytes).contains("com.apple.security.scep"));
        let (acme, mdm) = payloads(&parse(&bytes));
        assert_eq!(s(&acme, "PayloadType"), "com.apple.security.acme");
        assert_eq!(s(&acme, "PayloadIdentifier"), "com.example.enroll.acme");
        assert_eq!(s(&acme, "DirectoryURL"), "https://mdm.example.com/acme/directory");
        assert_eq!(s(&acme, "KeyType"), "ECSECPrimeRandom");
        assert_eq!(int(&acme, "KeySize"), 384);
        assert!(flag(&acme, "HardwareBound") && flag(&acme, "Attest"));
        assert_eq!(int(&acme, "UsageFlags"), 1);
        assert_eq!(s(&acme, "ClientIdentifier"), payload_uuid("com.example.enroll", "client"));
        assert_eq!(s(&mdm, "IdentityCertificateUUID"), s(&acme, "PayloadUUID"));
    }

    #[test]
    fn build_validates() {
        assert!(build_enrollment_profile(&base()).is_ok());
        let mut p = base();
        p.topic.clear();
        assert!(build_enrollment_profile(&p).is_err());
    }

    /// The profile as `enroll.Build` writes it for these options, derived by reading the Go predecessor's `enroll/profile.go` and
    /// written by hand with the UUIDs this crate derives. Compared as property lists, not text, because the Go
    /// encoder's whitespace differs from this one's.
    #[test]
    fn golden_profile_from_the_go_code() {
        let mut scep = ScepSettings::new("https://mdm.example.com/scep", "CHALLENGE");
        scep.subject_organization = "Example".into();
        let mut p = EnrollmentProfile::new_scep("com.example.enroll", "Example", "com.apple.mgmt.External.0a1b", "https://mdm.example.com/mdm", scep);
        p.sign_message = true;
        let want = include_str!("../tests/fixtures/enroll_golden.mobileconfig")
            .replace("@CONFIG_UUID@", &payload_uuid("com.example.enroll", "configuration"))
            .replace("@SCEP_UUID@", &payload_uuid("com.example.enroll", "identity"))
            .replace("@MDM_UUID@", &payload_uuid("com.example.enroll", "mdm"));
        let want = Value::from_reader_xml(want.as_bytes()).unwrap();
        let got = Value::from_reader_xml(&encode_enrollment_profile(&p)[..]).unwrap();
        assert_eq!(got, want);
    }
}
