//! OAuth 1.0a request signing (RFC 5849) as Apple's `/session` endpoint expects it: HMAC-SHA1, no body parameters.
//!
//! Apple's page "Authenticating for Automated Device Enrollment" shows the request: an `Authorization: OAuth realm="ADM"`
//! header carrying `oauth_consumer_key`, `oauth_token`, `oauth_signature_method="HMAC-SHA1"`, `oauth_signature`,
//! `oauth_timestamp` (seconds since the epoch), `oauth_nonce` (unique per timestamp) and `oauth_version="1.0"`. The
//! consumer key is `oauth_consumer_key`, the access token is `oauth_token`, and the signing key is
//! `enc(consumer_secret)&enc(access_secret)`. The realm is not part of the signature (RFC 5849 section 3.4.1.3.1).

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use hmac::{Hmac, Mac};
use sha1::Sha1;
use zeroize::Zeroizing;

/// The realm in Apple's documented example request.
pub const REALM: &str = "ADM";

/// The four secrets of a DEP server token, borrowed.
pub struct Credentials<'a> {
    pub consumer_key: &'a str,
    pub consumer_secret: &'a str,
    pub token: &'a str,
    pub token_secret: &'a str,
}

/// RFC 5849 section 3.6: everything except ALPHA, DIGIT, `-`, `.`, `_` and `~` is escaped, with uppercase hex.
pub fn percent_encode(s: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(s.len() + 8);
    for &b in s.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 15) as usize] as char);
        }
    }
    out
}

/// RFC 5849 section 3.4.1.2: scheme and host in lowercase, the port only when it is not the scheme's default, no query.
pub fn base_url(url: &reqwest::Url) -> String {
    let mut out = String::new();
    out.push_str(&url.scheme().to_ascii_lowercase());
    out.push_str("://");
    out.push_str(&url.host_str().unwrap_or("").to_ascii_lowercase());
    // `Url::port` is already `None` for the scheme's default port.
    if let Some(p) = url.port() {
        out.push(':');
        out.push_str(&p.to_string());
    }
    out.push_str(url.path());
    out
}

/// RFC 5849 section 3.4.1: `METHOD&enc(base url)&enc(sorted, encoded parameters)`.
/// `params` are the decoded query and `oauth_*` parameters; each name and value is encoded once here and the joined
/// string is encoded again, which is the double encoding the RFC prescribes.
pub fn signature_base_string(method: &str, base_url: &str, params: &[(String, String)]) -> String {
    let mut enc: Vec<(String, String)> = params.iter().map(|(k, v)| (percent_encode(k), percent_encode(v))).collect();
    enc.sort();
    let joined = enc.iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join("&");
    format!("{}&{}&{}", percent_encode(&method.to_ascii_uppercase()), percent_encode(base_url), percent_encode(&joined))
}

/// HMAC-SHA1 over the base string, base64 encoded (section 3.4.2).
pub fn hmac_sha1_signature(base_string: &str, consumer_secret: &str, token_secret: &str) -> String {
    let key = Zeroizing::new(format!("{}&{}", percent_encode(consumer_secret), percent_encode(token_secret)));
    let mut mac = <Hmac<Sha1> as Mac>::new_from_slice(key.as_bytes()).expect("HMAC accepts any key length");
    mac.update(base_string.as_bytes());
    STANDARD.encode(mac.finalize().into_bytes())
}

/// The `Authorization` header value for a request without a body: the realm Apple's example shows, then the parameters in
/// alphabetical order (which is also the order the base string uses for the `oauth_*` set).
pub fn authorization_header(creds: &Credentials<'_>, method: &str, url: &reqwest::Url, nonce: &str, timestamp: u64) -> String {
    let ts = timestamp.to_string();
    let mut params: Vec<(String, String)> = url.query_pairs().map(|(k, v)| (k.into_owned(), v.into_owned())).collect();
    let oauth = [
        ("oauth_consumer_key", creds.consumer_key),
        ("oauth_nonce", nonce),
        ("oauth_signature_method", "HMAC-SHA1"),
        ("oauth_timestamp", ts.as_str()),
        ("oauth_token", creds.token),
        ("oauth_version", "1.0"),
    ];
    params.extend(oauth.iter().map(|(k, v)| ((*k).to_owned(), (*v).to_owned())));
    let base = signature_base_string(method, &base_url(url), &params);
    let sig = hmac_sha1_signature(&base, creds.consumer_secret, creds.token_secret);
    let mut h = format!("OAuth realm=\"{REALM}\", ");
    for (i, (k, v)) in [
        ("oauth_consumer_key", creds.consumer_key),
        ("oauth_nonce", nonce),
        ("oauth_signature", sig.as_str()),
        ("oauth_signature_method", "HMAC-SHA1"),
        ("oauth_timestamp", ts.as_str()),
        ("oauth_token", creds.token),
        ("oauth_version", "1.0"),
    ]
    .iter()
    .enumerate()
    {
        if i > 0 {
            h.push_str(", ");
        }
        h.push_str(k);
        h.push_str("=\"");
        h.push_str(&percent_encode(v));
        h.push('"');
    }
    h
}

/// A nonce nobody has used: 128 random bits as hex. Apple asks for a cryptographically random value, unique for all
/// requests made with a given timestamp.
pub fn new_nonce() -> String {
    uuid::Uuid::new_v4().simple().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(k: &str, v: &str) -> (String, String) {
        (k.to_owned(), v.to_owned())
    }

    #[test]
    fn percent_encoding_follows_rfc_3986_unreserved() {
        assert_eq!(percent_encode("AZaz09-._~"), "AZaz09-._~");
        assert_eq!(percent_encode(" "), "%20");
        assert_eq!(percent_encode("+/=&%"), "%2B%2F%3D%26%25");
        assert_eq!(percent_encode("é"), "%C3%A9");
        assert_eq!(percent_encode("!*'()"), "%21%2A%27%28%29");
    }

    /// RFC 5849 section 3.4.1.1 worked example: the base string, character for character.
    #[test]
    fn rfc5849_base_string_example() {
        let params = vec![
            p("b5", "=%3D"),
            p("a3", "a"),
            p("c@", ""),
            p("a2", "r b"),
            p("oauth_consumer_key", "9djdj82h48djs9d2"),
            p("oauth_token", "kkk9d7dh3k39sjv7"),
            p("oauth_signature_method", "HMAC-SHA1"),
            p("oauth_timestamp", "137131201"),
            p("oauth_nonce", "7d8f3e4a"),
            p("c2", ""),
            p("a3", "2 q"),
        ];
        let got = signature_base_string("POST", "http://example.com/request", &params);
        let want = "POST&http%3A%2F%2Fexample.com%2Frequest&a2%3Dr%2520b%26a3%3D2%2520q%26a3%3Da%26b5%3D%253D%25253D%26c%2540%3D%26c2%3D%26oauth_consumer_key%3D9djdj82h48djs9d2%26oauth_nonce%3D7d8f3e4a%26oauth_signature_method%3DHMAC-SHA1%26oauth_timestamp%3D137131201%26oauth_token%3Dkkk9d7dh3k39sjv7";
        assert_eq!(got, want);
    }

    #[test]
    fn rfc5849_base_url_normalization() {
        let u = reqwest::Url::parse("HTTP://EXAMPLE.com:80/r%20v/X?id=123").unwrap();
        assert_eq!(base_url(&u), "http://example.com/r%20v/X");
        let u = reqwest::Url::parse("https://www.example.net:8080/?q=1").unwrap();
        assert_eq!(base_url(&u), "https://www.example.net:8080/");
        let u = reqwest::Url::parse("https://mdmenrollment.apple.com:443/session").unwrap();
        assert_eq!(base_url(&u), "https://mdmenrollment.apple.com/session");
    }

    /// A widely published HMAC-SHA1 vector (Twitter's "Creating a signature" documentation).
    #[test]
    fn published_hmac_sha1_vector() {
        let params = vec![
            p("status", "Hello Ladies + Gentlemen, a signed OAuth request!"),
            p("include_entities", "true"),
            p("oauth_consumer_key", "xvz1evFS4wEEPTGEFPHBog"),
            p("oauth_nonce", "kYjzVBB8Y0ZFabxSWbWovY3uYSQ2pTgmZeNu2VS4cg"),
            p("oauth_signature_method", "HMAC-SHA1"),
            p("oauth_timestamp", "1318622958"),
            p("oauth_token", "370773112-GmHxMAgYyLbNEtIKZeRNFsMKPR9EyMZeS9weJAEb"),
            p("oauth_version", "1.0"),
        ];
        let base = signature_base_string("post", "https://api.twitter.com/1.1/statuses/update.json", &params);
        assert_eq!(
            base,
            "POST&https%3A%2F%2Fapi.twitter.com%2F1.1%2Fstatuses%2Fupdate.json&include_entities%3Dtrue%26oauth_consumer_key%3Dxvz1evFS4wEEPTGEFPHBog%26oauth_nonce%3DkYjzVBB8Y0ZFabxSWbWovY3uYSQ2pTgmZeNu2VS4cg%26oauth_signature_method%3DHMAC-SHA1%26oauth_timestamp%3D1318622958%26oauth_token%3D370773112-GmHxMAgYyLbNEtIKZeRNFsMKPR9EyMZeS9weJAEb%26oauth_version%3D1.0%26status%3DHello%2520Ladies%2520%252B%2520Gentlemen%252C%2520a%2520signed%2520OAuth%2520request%2521"
        );
        let sig = hmac_sha1_signature(&base, "kAcSOqF21Fu85e7zjz7ZN2U4ZRhfV3WpwPAoE3Z7kBw", "LswwdoUaIvS8ltyTt5jkRh4J50vUPVVHtR2YPi5kE");
        assert_eq!(sig, "hCtSmYh+iHYCEqBWrE7C7hYmtUk=");
    }

    /// Signatures computed with an independent OAuth 1.0a implementation (a Go library) for the same credentials, URL,
    /// nonce and timestamp; the realm is not signed, so it does not change them. The secrets include characters that
    /// need escaping on purpose.
    #[test]
    fn matches_an_independent_implementation() {
        let creds = Credentials { consumer_key: "CK_abc123", consumer_secret: "cs/secret+1=", token: "AT_xyz 789", token_secret: "as&secret~2" };
        let url = reqwest::Url::parse("https://mdmenrollment.apple.com/session").unwrap();
        assert_eq!(
            authorization_header(&creds, "GET", &url, "93ade547b35e4601", 1796385032),
            r#"OAuth realm="ADM", oauth_consumer_key="CK_abc123", oauth_nonce="93ade547b35e4601", oauth_signature="OHN80HWCKsorsigeyuUcA0hBnzE%3D", oauth_signature_method="HMAC-SHA1", oauth_timestamp="1796385032", oauth_token="AT_xyz%20789", oauth_version="1.0""#
        );
        assert_eq!(
            authorization_header(&creds, "GET", &url, "93ade547b35e4602", 1796385032),
            r#"OAuth realm="ADM", oauth_consumer_key="CK_abc123", oauth_nonce="93ade547b35e4602", oauth_signature="VZ5mW2oDf2Ko4qbOCybnq%2FR5l%2FE%3D", oauth_signature_method="HMAC-SHA1", oauth_timestamp="1796385032", oauth_token="AT_xyz%20789", oauth_version="1.0""#
        );
    }

    #[test]
    fn nonces_are_unique() {
        assert_ne!(new_nonce(), new_nonce());
        assert_eq!(new_nonce().len(), 32);
    }
}
