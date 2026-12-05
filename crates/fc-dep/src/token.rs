//! The server token Apple Business Manager and Apple School Manager hand out for an MDM server.
//!
//! The portal's `.p7m` file is CMS-encrypted to the public key the operator uploaded. Decrypting it is another crate's
//! job; this module takes the decrypted bytes.

use std::fmt;

use serde::Deserialize;
use time::OffsetDateTime;
use zeroize::{Zeroize, Zeroizing};

/// The four OAuth 1.0a secrets of one DEP account and the day they stop working.
///
/// Nothing here is ever printed: `Debug` shows only the expiry, and no error carries a value from the token. The four
/// strings are overwritten with zeros when the token is dropped (each clone separately). That is best effort: the text
/// also passed through the JSON parser and, in the client, through request headers, whose own buffers are outside this
/// crate's reach.
#[derive(Clone)]
pub struct ServerToken {
    pub consumer_key: String,
    pub consumer_secret: String,
    pub access_token: String,
    pub access_secret: String,
    /// Apple's tokens last a year. `None` when the file carried no date.
    pub access_token_expiry: Option<OffsetDateTime>,
}

#[derive(Deserialize, Default)]
struct Wire {
    consumer_key: String,
    consumer_secret: String,
    access_token: String,
    access_secret: String,
    #[serde(default, with = "time::serde::rfc3339::option")]
    access_token_expiry: Option<OffsetDateTime>,
}

impl Drop for Wire {
    fn drop(&mut self) {
        self.consumer_key.zeroize();
        self.consumer_secret.zeroize();
        self.access_token.zeroize();
        self.access_secret.zeroize();
    }
}

/// Why a token could not be read. Messages never contain token text (serde's own messages can quote values).
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum TokenError {
    #[error("the token holds no JSON object")]
    NoJson,
    #[error("the token JSON is malformed ({0})")]
    Malformed(&'static str),
    #[error("the token is missing a required field or it has the wrong type")]
    BadField,
    #[error("the token has an empty {0}")]
    Empty(&'static str),
}

impl ServerToken {
    /// Reads the decrypted token. Apple wraps the JSON in a MIME-like envelope (headers, a blank line, then the JSON); here
    /// the object between the first `{` and the last `}` is used, which handles the envelope and bare JSON alike.
    ///
    /// Apple's own sample of a decrypted token (see `APPLE-API.md`) has line breaks inside the string values, which JSON
    /// forbids. They are removed before parsing: no token field can contain a line break, so nothing legitimate is lost.
    pub fn parse(decrypted: &[u8]) -> Result<Self, TokenError> {
        let start = decrypted.iter().position(|&b| b == b'{').ok_or(TokenError::NoJson)?;
        let end = decrypted.iter().rposition(|&b| b == b'}').ok_or(TokenError::NoJson)?;
        if end < start {
            return Err(TokenError::NoJson);
        }
        let json: Zeroizing<Vec<u8>> = Zeroizing::new(decrypted[start..=end].iter().copied().filter(|b| !matches!(b, b'\r' | b'\n')).collect());
        let mut w: Wire = serde_json::from_slice(&json).map_err(|e| match e.classify() {
            serde_json::error::Category::Data => TokenError::BadField,
            serde_json::error::Category::Syntax => TokenError::Malformed("syntax"),
            serde_json::error::Category::Eof => TokenError::Malformed("truncated"),
            serde_json::error::Category::Io => TokenError::Malformed("unreadable"),
        })?;
        for (name, v) in [
            ("consumer_key", &w.consumer_key),
            ("consumer_secret", &w.consumer_secret),
            ("access_token", &w.access_token),
            ("access_secret", &w.access_secret),
        ] {
            if v.is_empty() {
                return Err(TokenError::Empty(name));
            }
        }
        Ok(Self {
            consumer_key: std::mem::take(&mut w.consumer_key),
            consumer_secret: std::mem::take(&mut w.consumer_secret),
            access_token: std::mem::take(&mut w.access_token),
            access_secret: std::mem::take(&mut w.access_secret),
            access_token_expiry: w.access_token_expiry,
        })
    }

    /// True when the token's expiry date is known and not after `now`. Apple answers 401 once it passes.
    pub fn is_expired(&self, now: OffsetDateTime) -> bool {
        self.access_token_expiry.is_some_and(|e| e <= now)
    }

    pub(crate) fn credentials(&self) -> crate::oauth1::Credentials<'_> {
        crate::oauth1::Credentials {
            consumer_key: &self.consumer_key,
            consumer_secret: &self.consumer_secret,
            token: &self.access_token,
            token_secret: &self.access_secret,
        }
    }
}

impl ServerToken {
    /// Overwrites the four secrets with zeros and empties them.
    fn wipe(&mut self) {
        self.consumer_key.zeroize();
        self.consumer_secret.zeroize();
        self.access_token.zeroize();
        self.access_secret.zeroize();
    }
}

impl Drop for ServerToken {
    fn drop(&mut self) {
        self.wipe();
    }
}

impl fmt::Debug for ServerToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerToken").field("access_token_expiry", &self.access_token_expiry).finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const JSON: &str = r#"{"consumer_key":"CK-secret","consumer_secret":"CS-secret","access_token":"AT-secret","access_secret":"AS-secret","access_token_expiry":"2027-12-04T10:20:30Z"}"#;

    fn leaks(s: &str) -> bool {
        ["CK-secret", "CS-secret", "AT-secret", "AS-secret"].iter().any(|x| s.contains(x))
    }

    #[test]
    fn parses_bare_json() {
        let t = ServerToken::parse(JSON.as_bytes()).unwrap();
        assert_eq!(t.consumer_key, "CK-secret");
        assert_eq!(t.access_secret, "AS-secret");
        assert_eq!(t.access_token_expiry.unwrap().year(), 2027);
    }

    #[test]
    fn parses_the_mime_envelope_apple_uses() {
        let wrapped = format!("Content-Type: application/json;charset=UTF-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n-----BEGIN MESSAGE-----\r\n{JSON}\r\n-----END MESSAGE-----\r\n");
        assert_eq!(ServerToken::parse(wrapped.as_bytes()).unwrap().access_token, "AT-secret");
    }

    #[test]
    fn expiry_is_optional_and_checked() {
        let t = ServerToken::parse(JSON.as_bytes()).unwrap();
        assert!(!t.is_expired(OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap()));
        assert!(t.is_expired(OffsetDateTime::from_unix_timestamp(1_900_000_000).unwrap()));
        let none = ServerToken::parse(br#"{"consumer_key":"a","consumer_secret":"b","access_token":"c","access_secret":"d"}"#).unwrap();
        assert!(none.access_token_expiry.is_none());
        assert!(!none.is_expired(OffsetDateTime::now_utc()));
    }

    #[test]
    fn rejects_bad_input_without_quoting_it() {
        let cases: [&[u8]; 6] = [
            b"",
            b"no json here CK-secret",
            br#"{"consumer_key":"CK-secret","consumer_secret":"CS-secret""#,
            br#"{"consumer_key":12,"consumer_secret":"CS-secret","access_token":"AT-secret","access_secret":"AS-secret"}"#,
            br#"{"consumer_key":"CK-secret","consumer_secret":"CS-secret","access_token":"AT-secret","access_secret":""}"#,
            br#"{"consumer_key":"CK-secret","consumer_secret":"CS-secret","access_token":"AT-secret","access_secret":"AS-secret","access_token_expiry":"CS-secret"}"#,
        ];
        for c in cases {
            let e = ServerToken::parse(c).unwrap_err();
            assert!(!leaks(&e.to_string()) && !leaks(&format!("{e:?}")), "{e:?}");
        }
        assert_eq!(ServerToken::parse(cases[4]).unwrap_err(), TokenError::Empty("access_secret"));
    }

    /// Apple's sample (examining-server-tokens) breaks its lines inside the string values.
    #[test]
    fn parses_apples_own_sample_with_its_line_breaks() {
        let sample = include_bytes!("../tests/fixtures/apple-docs/server_token_decrypted.txt");
        let t = ServerToken::parse(sample).unwrap();
        assert!(t.consumer_key.starts_with("CK_9dcd8190") && t.consumer_key.ends_with("b1e482ef22093c7d54b23252f3bdb4d19b4d49"));
        assert!(!t.consumer_key.contains('\n') && !t.access_secret.contains('\n'));
        assert_eq!(t.consumer_secret, "CS_27c083df1ab7271e129cb23325dabaf0de95d087");
        assert_eq!(t.access_secret, "AS_8c3313de9a3462014c6c96f39dd7c3d4342b8cea");
        assert_eq!(t.access_token_expiry.unwrap().year(), 2015);
    }

    #[test]
    fn dropping_wipes_all_four_secrets() {
        let mut t = ServerToken::parse(JSON.as_bytes()).unwrap();
        let before = t.clone();
        t.wipe();
        assert!(t.consumer_key.is_empty() && t.consumer_secret.is_empty() && t.access_token.is_empty() && t.access_secret.is_empty());
        assert_eq!(before.access_secret, "AS-secret", "a clone is a separate copy");
    }

    #[test]
    fn debug_hides_secrets() {
        let t = ServerToken::parse(JSON.as_bytes()).unwrap();
        assert!(!leaks(&format!("{t:?}")));
    }
}
