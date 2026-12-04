//! The server token Apple Business Manager and Apple School Manager hand out for an MDM server.
//!
//! The portal's `.p7m` file is CMS-encrypted to the public key the operator uploaded. Decrypting it is another crate's
//! job; this module takes the decrypted bytes.

use std::fmt;

use serde::Deserialize;
use time::OffsetDateTime;

/// The four OAuth 1.0a secrets of one DEP account and the day they stop working.
///
/// Nothing here is ever printed: `Debug` shows only the expiry, and no error carries a value from the token.
#[derive(Clone)]
pub struct ServerToken {
    pub consumer_key: String,
    pub consumer_secret: String,
    pub access_token: String,
    pub access_secret: String,
    /// Apple's tokens last a year. `None` when the file carried no date.
    pub access_token_expiry: Option<OffsetDateTime>,
}

#[derive(Deserialize)]
struct Wire {
    consumer_key: String,
    consumer_secret: String,
    access_token: String,
    access_secret: String,
    #[serde(default, with = "time::serde::rfc3339::option")]
    access_token_expiry: Option<OffsetDateTime>,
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
    /// Reads the decrypted token. Apple wraps the JSON in a MIME-like envelope (headers, a blank line, then the JSON
    /// between `-----BEGIN MESSAGE-----` markers); NanoDEP strips it before parsing. Here the object between the first
    /// `{` and the last `}` is used, which handles the envelope and bare JSON alike.
    pub fn parse(decrypted: &[u8]) -> Result<Self, TokenError> {
        let start = decrypted.iter().position(|&b| b == b'{').ok_or(TokenError::NoJson)?;
        let end = decrypted.iter().rposition(|&b| b == b'}').ok_or(TokenError::NoJson)?;
        if end < start {
            return Err(TokenError::NoJson);
        }
        let w: Wire = serde_json::from_slice(&decrypted[start..=end]).map_err(|e| match e.classify() {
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
            consumer_key: w.consumer_key,
            consumer_secret: w.consumer_secret,
            access_token: w.access_token,
            access_secret: w.access_secret,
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

    #[test]
    fn debug_hides_secrets() {
        let t = ServerToken::parse(JSON.as_bytes()).unwrap();
        assert!(!leaks(&format!("{t:?}")));
    }
}
