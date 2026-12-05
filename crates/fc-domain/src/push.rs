//! What it takes to wake one enrollment through APNs.

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PushInfo {
    pub topic: String,
    pub token: Vec<u8>,
    pub push_magic: String,
}

impl PushInfo {
    /// The device token as APNs wants it in the URL.
    pub fn token_hex(&self) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut s = String::with_capacity(self.token.len() * 2);
        for b in &self.token {
            s.push(HEX[(b >> 4) as usize] as char);
            s.push(HEX[(b & 15) as usize] as char);
        }
        s
    }

    /// The APNs payload of an MDM wake-up.
    pub fn payload(&self) -> String {
        serde_json::json!({ "mdm": self.push_magic }).to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_and_payload() {
        let p = PushInfo { topic: "t".into(), token: vec![0x0a, 0xff], push_magic: "M".into() };
        assert_eq!(p.token_hex(), "0aff");
        assert_eq!(p.payload(), r#"{"mdm":"M"}"#);
    }
}
