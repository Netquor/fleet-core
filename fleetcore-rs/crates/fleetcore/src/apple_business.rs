//! Apple Business behind `fc-app`'s ports: `fc-dep` is the HTTP client to Apple, `fc-pki` makes the key pair a server token
//! is encrypted to and opens the file Apple Business hands out.
//!
//! Like `authority.rs` and `pusher.rs`, this is glue in the binary crate: `fc-dep` depends on no other fleetcore crate,
//! and `fc-app` must not depend on an HTTP client.

use async_trait::async_trait;
use fc_app::ports::{AbAccount, AbAssignOutcome, AbOptions, AbProfileDefinition, AppleBusiness, AppleBusinessFactory, NewTokenKeys, TokenFacts};
use fc_dep::{DepClient, DepConfig, DepError, Device, DeviceResult, OpType, Profile, RateLimit, ServerToken};
use fc_domain::ade::{AbError, AdeDevice, AdeOp, AdePage, AssignResult};
use std::sync::Arc;
use std::time::Duration;
use time::OffsetDateTime;
use zeroize::Zeroizing;

/// How long the certificate uploaded to Apple Business is valid. Tokens last a year and are renewed against the same
/// certificate, so it outlives many of them.
const KEY_VALIDITY_YEARS: u32 = 10;

/// Builds the real adapter. `key_bits` is for tests (a small key); `None` is production's 4096.
#[derive(Default)]
pub struct DepFactory {
    key_bits: Option<usize>,
}

impl DepFactory {
    /// Test builds only (the crate's `test-util` feature): a smaller RSA key, so a test does not wait seconds for one.
    #[cfg(feature = "test-util")]
    pub fn with_key_bits(bits: usize) -> Self {
        Self { key_bits: Some(bits) }
    }
}

fn nonempty(s: &str) -> Option<String> {
    Some(s.trim()).filter(|s| !s.is_empty()).map(str::to_owned)
}

impl AppleBusinessFactory for DepFactory {
    fn generate_keys(&self, common_name: &str, now: OffsetDateTime) -> Result<NewTokenKeys, String> {
        #[cfg(feature = "test-util")]
        if let Some(bits) = self.key_bits {
            let id = fc_pki::generate_ca_with_bits(common_name, "fleetcore", KEY_VALIDITY_YEARS, now, bits).map_err(|e| e.to_string())?;
            return Ok(NewTokenKeys { cert_der: id.cert_der.clone(), key_der: id.key_pkcs8_der.clone() });
        }
        let _ = self.key_bits;
        let id = fc_pki::generate_ca(common_name, "fleetcore", KEY_VALIDITY_YEARS, now).map_err(|e| e.to_string())?;
        Ok(NewTokenKeys { cert_der: id.cert_der.clone(), key_der: id.key_pkcs8_der.clone() })
    }

    fn decrypt_token(&self, cert_der: &[u8], key_der: &[u8], file: &[u8]) -> Result<Zeroizing<Vec<u8>>, String> {
        // The file Apple Business offers is S/MIME text (headers, a blank line, base64); a DER file is accepted too.
        let der = if file.first() == Some(&0x30) {
            file.to_vec()
        } else {
            let text = std::str::from_utf8(file).map_err(|_| "the file is neither S/MIME text nor DER".to_owned())?;
            fc_pki::smime_unwrap(text).map_err(|e| e.to_string())?
        };
        fc_pki::cms_decrypt(cert_der, key_der, &der).map(Zeroizing::new).map_err(|e| e.to_string())
    }

    fn inspect_token(&self, decrypted: &[u8]) -> Result<TokenFacts, String> {
        let t = ServerToken::parse(decrypted).map_err(|e| e.to_string())?;
        Ok(TokenFacts { expires_at: t.access_token_expiry })
    }

    fn open(&self, decrypted: &[u8], opts: &AbOptions) -> Result<Arc<dyn AppleBusiness>, AbError> {
        let token = ServerToken::parse(decrypted).map_err(|e| AbError::Other(e.to_string()))?;
        let rps = opts.requests_per_second.max(1);
        let cfg = DepConfig {
            base_url: opts.base_url.clone(),
            // A burst of five, then the configured rate: Apple documents no limit (see fc-dep's APPLE-API.md).
            rate_limit: RateLimit { burst: rps.max(5), interval: Duration::from_secs_f64(1.0 / f64::from(rps)) },
            ..DepConfig::default()
        };
        let client = DepClient::new(cfg, token).map_err(ab)?;
        Ok(Arc::new(DepAdapter { client }))
    }
}

/// What a failed call to Apple means to the use cases.
fn ab(e: DepError) -> AbError {
    if e.is_outcome_unknown() {
        return AbError::OutcomeUnknown(e.to_string());
    }
    if e.is_transient() {
        return AbError::Transient(e.to_string());
    }
    match e.root() {
        DepError::ExpiredCursor => AbError::ExpiredCursor,
        DepError::ExhaustedCursor => AbError::ExhaustedCursor,
        DepError::InvalidCursor => AbError::InvalidCursor,
        DepError::Unauthorized => AbError::TokenRejected,
        DepError::TermsNotSigned => AbError::TermsNotSigned,
        DepError::AccessDenied => AbError::AccessDenied,
        DepError::Http { status, code, body } => AbError::Refused { code: code.clone(), message: format!("HTTP {status}{}", if body.is_empty() { String::new() } else { format!(": {body}") }) },
        DepError::InvalidArgument(m) => AbError::Refused { code: None, message: m.clone() },
        other => AbError::Other(other.to_string()),
    }
}

fn device(d: &Device, from_sync: bool) -> AdeDevice {
    let op = d.op_type.as_ref().map(|o| match o {
        OpType::Added => AdeOp::Added,
        OpType::Deleted => AdeOp::Deleted,
        // A value Apple adds later is a change to the device.
        OpType::Modified | OpType::Other(_) => AdeOp::Modified,
    });
    AdeDevice {
        serial: d.serial_number.clone(),
        model: d.model.clone(),
        description: d.description.clone(),
        color: d.color.clone(),
        asset_tag: d.asset_tag.clone(),
        device_family: d.device_family.as_ref().map(|f| f.as_str().to_owned()),
        os: d.os.as_ref().map(|o| o.as_str().to_owned()),
        profile_status: d.profile_status.as_ref().map(|s| s.as_str().to_owned()),
        profile_uuid: d.profile_uuid.clone(),
        profile_assign_time: d.profile_assign_time,
        profile_push_time: d.profile_push_time,
        device_assigned_date: d.device_assigned_date,
        device_assigned_by: d.device_assigned_by.clone(),
        op: if from_sync { op.or(Some(AdeOp::Modified)) } else { None },
        op_date: d.op_date,
    }
}

fn outcome(r: fc_dep::ProfileResult) -> AbAssignOutcome {
    AbAssignOutcome {
        results: r
            .devices
            .into_iter()
            .map(|(serial, res)| {
                let res = match res {
                    DeviceResult::Success => AssignResult::Success,
                    DeviceResult::Failed => AssignResult::Failed,
                    DeviceResult::NotAccessible => AssignResult::NotAccessible,
                    DeviceResult::Throttled => AssignResult::Throttled,
                    DeviceResult::Other(s) => AssignResult::Other(s),
                };
                (serial, res)
            })
            .collect(),
        retry_after_seconds: r.retry_after_seconds,
    }
}

struct DepAdapter {
    client: DepClient,
}

#[async_trait]
impl AppleBusiness for DepAdapter {
    async fn account(&self) -> Result<AbAccount, AbError> {
        let a = self.client.account_detail().await.map_err(ab)?;
        Ok(AbAccount {
            server_name: a.server_name,
            server_uuid: a.server_uuid,
            admin_id: a.admin_id,
            org_name: a.org_name,
            org_email: a.org_email,
            org_phone: a.org_phone,
            org_address: a.org_address,
            org_id: a.org_id,
            org_type: a.org_type,
        })
    }

    async fn fetch(&self, cursor: Option<&str>, limit: u32) -> Result<AdePage, AbError> {
        let p = self.client.fetch_devices(cursor, Some(limit)).await.map_err(ab)?;
        Ok(AdePage { cursor: p.cursor, devices: p.devices.iter().map(|d| device(d, false)).collect(), more_to_follow: p.more_to_follow, skipped_records: p.skipped_records, degraded_records: p.degraded_records })
    }

    async fn sync(&self, cursor: &str, limit: u32) -> Result<AdePage, AbError> {
        let p = self.client.sync_devices(cursor, Some(limit)).await.map_err(ab)?;
        Ok(AdePage { cursor: p.cursor, devices: p.devices.iter().map(|d| device(d, true)).collect(), more_to_follow: p.more_to_follow, skipped_records: p.skipped_records, degraded_records: p.degraded_records })
    }

    async fn define_profile(&self, p: &AbProfileDefinition<'_>) -> Result<String, AbError> {
        let s = p.settings;
        let profile = Profile {
            allow_pairing: s.allow_pairing,
            is_supervised: s.is_supervised,
            is_multi_user: s.is_multi_user,
            is_mandatory: s.is_mandatory,
            await_device_configured: s.await_device_configured,
            is_mdm_removable: s.is_mdm_removable,
            is_return_to_service: s.is_return_to_service,
            do_not_use_profile_from_backup: s.do_not_use_profile_from_backup,
            support_phone_number: s.support_phone_number.as_deref().and_then(nonempty),
            support_email_address: s.support_email_address.as_deref().and_then(nonempty),
            org_magic: s.org_magic.as_deref().and_then(nonempty),
            department: s.department.as_deref().and_then(nonempty),
            language: s.language.as_deref().and_then(nonempty),
            region: s.region.as_deref().and_then(nonempty),
            configuration_web_url: s.configuration_web_url.as_deref().and_then(nonempty),
            auto_advance_setup: s.auto_advance_setup,
            skip_setup_items: s.skip_setup_items.clone(),
            anchor_certs: s.anchor_certs.clone(),
            supervising_host_certs: s.supervising_host_certs.clone(),
            ..Profile::new(p.name, p.url)
        };
        let r = self.client.define_profile(&profile).await.map_err(ab)?;
        r.profile_uuid.filter(|u| !u.is_empty()).ok_or_else(|| AbError::Other("Apple's answer to the profile definition holds no profile uuid".into()))
    }

    async fn assign(&self, profile_uuid: &str, serials: &[String]) -> Result<AbAssignOutcome, AbError> {
        Ok(outcome(self.client.assign_profile(profile_uuid, serials).await.map_err(ab)?))
    }

    async fn remove(&self, serials: &[String]) -> Result<AbAssignOutcome, AbError> {
        Ok(outcome(self.client.remove_profile(serials).await.map_err(ab)?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn errors_keep_the_cases_a_sync_must_tell_apart() {
        assert_eq!(ab(DepError::TermsNotSigned), AbError::TermsNotSigned);
        assert_eq!(ab(DepError::Unauthorized), AbError::TokenRejected);
        assert_eq!(ab(DepError::AccessDenied), AbError::AccessDenied);
        assert_eq!(ab(DepError::ExpiredCursor), AbError::ExpiredCursor);
        assert!(matches!(ab(DepError::Timeout), AbError::Transient(_)));
        let gave_up = DepError::RetriesExhausted { last: Box::new(DepError::Server { status: 503, body: String::new() }), attempts: 5, waited: Duration::from_secs(1) };
        assert!(matches!(ab(gave_up), AbError::Transient(_)));
        assert!(matches!(ab(DepError::OutcomeUnknown { cause: Box::new(DepError::Timeout) }), AbError::OutcomeUnknown(_)));
        assert!(matches!(ab(DepError::Http { status: 400, code: Some("CONFIG_NAME_INVALID".into()), body: String::new() }), AbError::Refused { code: Some(c), .. } if c == "CONFIG_NAME_INVALID"));
        let unauthorized_after_retries = DepError::DeadlineExceeded { last: Box::new(DepError::Unauthorized), attempts: 1, waited: Duration::ZERO };
        assert_eq!(ab(unauthorized_after_retries), AbError::TokenRejected);
    }

    #[test]
    fn a_fetched_device_has_no_operation_and_a_synced_one_always_has() {
        let d = Device { serial_number: "C02X".into(), ..Device::default() };
        assert_eq!(device(&d, false).op, None);
        assert_eq!(device(&d, true).op, Some(AdeOp::Modified));
        let d = Device { serial_number: "C02X".into(), op_type: Some(OpType::Deleted), ..Device::default() };
        assert_eq!(device(&d, true).op, Some(AdeOp::Deleted));
    }
}
