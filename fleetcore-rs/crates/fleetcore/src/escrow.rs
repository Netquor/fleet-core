//! The one-time keys of FileVault rotation behind `fc-app`'s port: `fc-pki` makes the key pair and opens the CMS message a Mac
//! encrypts its new recovery key to. Glue in the binary crate.

use fc_app::ports::{EscrowCrypto, ReplyKey};
use time::OffsetDateTime;
use zeroize::Zeroizing;

pub struct PkiEscrow;

impl EscrowCrypto for PkiEscrow {
    fn new_reply_key(&self, now: OffsetDateTime) -> Result<ReplyKey, String> {
        let id = fc_pki::generate_escrow_identity("fleetcore FileVault escrow", now).map_err(|e| e.to_string())?;
        Ok(ReplyKey { cert_der: id.cert_der.clone(), key_der: id.key_pkcs8_der.clone() })
    }

    fn open_reply(&self, cert_der: &[u8], key_der: &[u8], message: &[u8]) -> Result<Zeroizing<Vec<u8>>, String> {
        fc_pki::cms_decrypt(cert_der, key_der, message).map(Zeroizing::new).map_err(|e| e.to_string())
    }
}
