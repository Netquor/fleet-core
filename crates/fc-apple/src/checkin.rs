use crate::error::DecodeError;
use crate::wire::Wire;
use fc_domain::{CheckIn, CommandReport, Identity, ReportStatus, TokenUpdate};
use serde::Serialize;

fn parse(body: &[u8]) -> Result<Wire, DecodeError> {
    if body.is_empty() {
        return Err(DecodeError::Empty);
    }
    // Detects XML or binary by the header; one pass, straight into the typed struct.
    Ok(plist::from_bytes(body)?)
}

fn bytes(v: Option<serde_bytes::ByteBuf>) -> Vec<u8> {
    v.map(serde_bytes::ByteBuf::into_vec).unwrap_or_default()
}

fn need<T>(v: Option<T>, name: &'static str) -> Result<T, DecodeError> {
    v.ok_or(DecodeError::MissingField(name))
}

/// Decodes a check-in message (XML or binary plist) into the sender's identity and the message.
pub fn decode_checkin(body: &[u8]) -> Result<(Identity, CheckIn), DecodeError> {
    let mut w = parse(body)?;
    let identity = w.take_identity();
    let mt = need(w.message_type.take(), "MessageType")?;
    let checkin = match mt.as_str() {
        "Authenticate" => CheckIn::Authenticate {
            topic: need(w.topic, "Topic")?,
            serial_number: w.serial_number,
            model: w.model,
            os_version: w.os_version,
            device_name: w.device_name,
        },
        "TokenUpdate" => CheckIn::TokenUpdate(TokenUpdate {
            topic: need(w.topic, "Topic")?,
            token: need(w.token, "Token")?.into_vec(),
            push_magic: need(w.push_magic, "PushMagic")?,
            unlock_token: w.unlock_token.map(serde_bytes::ByteBuf::into_vec),
            awaiting_configuration: w.awaiting_configuration.unwrap_or(false),
            not_on_console: w.not_on_console.unwrap_or(false),
        }),
        "CheckOut" => CheckIn::CheckOut,
        // An empty or absent token is how a device clears its bootstrap token.
        "SetBootstrapToken" => CheckIn::SetBootstrapToken { token: bytes(w.bootstrap_token) },
        "GetBootstrapToken" => CheckIn::GetBootstrapToken,
        "UserAuthenticate" => CheckIn::UserAuthenticate { digest_response: w.digest_response },
        "DeclarativeManagement" => CheckIn::DeclarativeManagement { endpoint: need(w.endpoint, "Endpoint")?, data: bytes(w.data) },
        "GetToken" => {
            let service_type = need(w.token_service_type, "TokenServiceType").and_then(|s| {
                if s.is_empty() {
                    Err(DecodeError::MissingField("TokenServiceType"))
                } else {
                    Ok(s)
                }
            })?;
            // Apple: the watch pairing service needs its parameters. They are passed on as a plist of their own.
            if service_type == "com.apple.watch.pairing" && w.token_parameters.is_none() {
                return Err(DecodeError::MissingField("TokenParameters"));
            }
            let parameters = match &w.token_parameters {
                Some(p) => {
                    let mut out = Vec::new();
                    plist::to_writer_xml(&mut out, p)?;
                    out
                }
                None => Vec::new(),
            };
            CheckIn::GetToken { service_type, parameters }
        }
        _ => return Err(DecodeError::UnknownMessageType(mt)),
    };
    Ok((identity, checkin))
}

/// Decodes what a device posts to the command endpoint. The body is kept whole in `raw`.
pub fn decode_report(body: &[u8]) -> Result<(Identity, CommandReport), DecodeError> {
    let mut w = parse(body)?;
    let identity = w.take_identity();
    let status = need(w.status.take(), "Status")?;
    let status = ReportStatus::parse(&status).ok_or(DecodeError::InvalidStatus(status))?;
    // Only an Idle report has no command to name.
    let command_uuid = match (status, w.command_uuid) {
        (ReportStatus::Idle, u) => u.filter(|s| !s.is_empty()),
        (_, Some(u)) if !u.is_empty() => Some(u),
        _ => return Err(DecodeError::MissingField("CommandUUID")),
    };
    Ok((identity, CommandReport { status, command_uuid, raw: body.to_vec() }))
}

#[derive(Serialize)]
struct BootstrapTokenResponse<'a> {
    #[serde(rename = "BootstrapToken", with = "serde_bytes")]
    token: &'a [u8],
}

#[derive(Serialize)]
struct GetTokenResponse<'a> {
    #[serde(rename = "TokenData", with = "serde_bytes")]
    token_data: &'a [u8],
}

fn xml<T: Serialize>(v: &T) -> Vec<u8> {
    let mut out = Vec::with_capacity(256);
    // These structs hold only strings and data, which an XML plist can always carry.
    plist::to_writer_xml(&mut out, v).expect("a string key and a data value always encode");
    out
}

/// The body that answers a GetBootstrapToken check-in.
pub fn bootstrap_token_response(token: &[u8]) -> Vec<u8> {
    xml(&BootstrapTokenResponse { token })
}

/// The body that answers a GetToken check-in.
pub fn get_token_response(token_data: &[u8]) -> Vec<u8> {
    xml(&GetTokenResponse { token_data })
}

#[cfg(test)]
mod tests {
    use super::*;
    use fc_domain::EnrollmentKind;
    use plist::{Dictionary, Value};

    fn dict(pairs: &[(&str, Value)]) -> Dictionary {
        let mut d = Dictionary::new();
        for (k, v) in pairs {
            d.insert((*k).to_owned(), v.clone());
        }
        d
    }

    fn s(v: &str) -> Value {
        Value::String(v.into())
    }

    fn d(v: &[u8]) -> Value {
        Value::Data(v.to_vec())
    }

    /// The same dictionary as an XML plist and as a binary plist.
    fn both(dict: Dictionary) -> [Vec<u8>; 2] {
        let v = Value::Dictionary(dict);
        let mut xml = Vec::new();
        v.to_writer_xml(&mut xml).unwrap();
        let mut bin = Vec::new();
        v.to_writer_binary(&mut bin).unwrap();
        assert!(bin.starts_with(b"bplist00"));
        [xml, bin]
    }

    fn each(pairs: &[(&str, Value)], check: impl Fn(Identity, CheckIn)) {
        for body in both(dict(pairs)) {
            let (i, c) = decode_checkin(&body).unwrap();
            check(i, c);
        }
    }

    #[test]
    fn authenticate() {
        let pairs = [
            ("MessageType", s("Authenticate")),
            ("UDID", s("U1")),
            ("Topic", s("com.apple.mgmt.External.x")),
            ("SerialNumber", s("C02")),
            ("Model", s("Mac14,2")),
            ("OSVersion", s("14.5")),
            ("DeviceName", s("Ada's Mac")),
            ("BuildVersion", s("23F79")),
            ("IMEI", s("ignored")),
        ];
        each(&pairs, |i, c| {
            assert_eq!(i.udid.as_deref(), Some("U1"));
            assert_eq!(
                c,
                CheckIn::Authenticate {
                    topic: "com.apple.mgmt.External.x".into(),
                    serial_number: Some("C02".into()),
                    model: Some("Mac14,2".into()),
                    os_version: Some("14.5".into()),
                    device_name: Some("Ada's Mac".into()),
                }
            );
        });
    }

    #[test]
    fn authenticate_needs_a_topic() {
        for body in both(dict(&[("MessageType", s("Authenticate")), ("UDID", s("U1"))])) {
            assert!(matches!(decode_checkin(&body), Err(DecodeError::MissingField("Topic"))));
        }
    }

    #[test]
    fn token_update_with_every_key() {
        let pairs = [
            ("MessageType", s("TokenUpdate")),
            ("UDID", s("U1")),
            ("Topic", s("t")),
            ("Token", d(&[1, 2, 3, 255])),
            ("PushMagic", s("PM")),
            ("UnlockToken", d(&[9, 8])),
            ("AwaitingConfiguration", Value::Boolean(true)),
            ("NotOnConsole", Value::Boolean(true)),
        ];
        each(&pairs, |_, c| {
            assert_eq!(
                c,
                CheckIn::TokenUpdate(TokenUpdate {
                    topic: "t".into(),
                    token: vec![1, 2, 3, 255],
                    push_magic: "PM".into(),
                    unlock_token: Some(vec![9, 8]),
                    awaiting_configuration: true,
                    not_on_console: true,
                })
            );
        });
    }

    #[test]
    fn token_update_defaults_and_requirements() {
        let pairs = [("MessageType", s("TokenUpdate")), ("UDID", s("U1")), ("Topic", s("t")), ("Token", d(&[1])), ("PushMagic", s("PM"))];
        each(&pairs, |_, c| {
            let CheckIn::TokenUpdate(t) = c else { panic!() };
            assert!(t.unlock_token.is_none() && !t.awaiting_configuration && !t.not_on_console);
        });
        for missing in ["Topic", "Token", "PushMagic"] {
            let kept: Vec<_> = pairs.iter().filter(|(k, _)| *k != missing).cloned().collect();
            for body in both(dict(&kept)) {
                assert!(matches!(decode_checkin(&body), Err(DecodeError::MissingField(m)) if m == missing), "{missing}");
            }
        }
    }

    #[test]
    fn simple_messages() {
        each(&[("MessageType", s("CheckOut")), ("UDID", s("U1")), ("Topic", s("t"))], |_, c| assert_eq!(c, CheckIn::CheckOut));
        each(&[("MessageType", s("GetBootstrapToken")), ("UDID", s("U1"))], |_, c| assert_eq!(c, CheckIn::GetBootstrapToken));
        each(&[("MessageType", s("SetBootstrapToken")), ("UDID", s("U1")), ("BootstrapToken", d(&[7, 7]))], |_, c| {
            assert_eq!(c, CheckIn::SetBootstrapToken { token: vec![7, 7] })
        });
        each(&[("MessageType", s("SetBootstrapToken")), ("UDID", s("U1"))], |_, c| {
            assert_eq!(c, CheckIn::SetBootstrapToken { token: vec![] })
        });
    }

    #[test]
    fn user_authenticate_and_user_channel_identity() {
        let pairs = [
            ("MessageType", s("UserAuthenticate")),
            ("UDID", s("U1")),
            ("UserID", s("USER")),
            ("UserShortName", s("ada")),
            ("UserLongName", s("Ada Lovelace")),
            ("DigestResponse", s("abc")),
        ];
        each(&pairs, |i, c| {
            assert_eq!(c, CheckIn::UserAuthenticate { digest_response: Some("abc".into()) });
            assert_eq!(i.user_short_name.as_deref(), Some("ada"));
            assert_eq!(i.user_long_name.as_deref(), Some("Ada Lovelace"));
            let r = i.resolve().unwrap();
            assert_eq!((r.id.as_str(), r.kind), ("U1:USER", EnrollmentKind::User));
        });
        each(&[("MessageType", s("UserAuthenticate")), ("UDID", s("U1"))], |_, c| {
            assert_eq!(c, CheckIn::UserAuthenticate { digest_response: None })
        });
    }

    #[test]
    fn user_enrollment_identity() {
        let pairs = [("MessageType", s("CheckOut")), ("EnrollmentID", s("E1")), ("EnrollmentUserID", s("EU")), ("Topic", s("t"))];
        each(&pairs, |i, _| {
            assert_eq!((i.enrollment_id.as_deref(), i.enrollment_user_id.as_deref()), (Some("E1"), Some("EU")));
            assert_eq!(i.resolve().unwrap().kind, EnrollmentKind::UserEnrollment);
        });
    }

    #[test]
    fn declarative_management() {
        let pairs = [("MessageType", s("DeclarativeManagement")), ("UDID", s("U1")), ("Endpoint", s("status")), ("Data", d(b"{\"a\":1}"))];
        each(&pairs, |_, c| assert_eq!(c, CheckIn::DeclarativeManagement { endpoint: "status".into(), data: b"{\"a\":1}".to_vec() }));
        // Tokens and declaration-items requests carry no Data.
        each(&[("MessageType", s("DeclarativeManagement")), ("UDID", s("U1")), ("Endpoint", s("tokens"))], |_, c| {
            assert_eq!(c, CheckIn::DeclarativeManagement { endpoint: "tokens".into(), data: vec![] })
        });
        for body in both(dict(&[("MessageType", s("DeclarativeManagement")), ("UDID", s("U1"))])) {
            assert!(matches!(decode_checkin(&body), Err(DecodeError::MissingField("Endpoint"))));
        }
    }

    #[test]
    fn get_token() {
        let params = Value::Dictionary(dict(&[("PhoneUDID", s("P")), ("SecurityToken", s("T")), ("WatchUDID", s("W"))]));
        let pairs = [("MessageType", s("GetToken")), ("UDID", s("U1")), ("TokenServiceType", s("com.apple.watch.pairing")), ("TokenParameters", params)];
        each(&pairs, |_, c| {
            let CheckIn::GetToken { service_type, parameters } = c else { panic!() };
            assert_eq!(service_type, "com.apple.watch.pairing");
            let back: Dictionary = plist::from_bytes(&parameters).unwrap();
            assert_eq!(back.get("WatchUDID").and_then(Value::as_string), Some("W"));
            assert_eq!(back.get("PhoneUDID").and_then(Value::as_string), Some("P"));
        });
        each(&[("MessageType", s("GetToken")), ("UDID", s("U1")), ("TokenServiceType", s("com.apple.maps.tileKey"))], |_, c| {
            assert_eq!(c, CheckIn::GetToken { service_type: "com.apple.maps.tileKey".into(), parameters: vec![] })
        });
        // The watch service cannot work without its parameters, and every GetToken names a service.
        for body in both(dict(&[("MessageType", s("GetToken")), ("UDID", s("U1")), ("TokenServiceType", s("com.apple.watch.pairing"))])) {
            assert!(matches!(decode_checkin(&body), Err(DecodeError::MissingField("TokenParameters"))));
        }
        for body in both(dict(&[("MessageType", s("GetToken")), ("UDID", s("U1")), ("TokenServiceType", s(""))])) {
            assert!(matches!(decode_checkin(&body), Err(DecodeError::MissingField("TokenServiceType"))));
        }
    }

    #[test]
    fn bad_check_ins() {
        for body in both(dict(&[("MessageType", s("Frobnicate")), ("UDID", s("U1"))])) {
            assert!(matches!(decode_checkin(&body), Err(DecodeError::UnknownMessageType(t)) if t == "Frobnicate"));
        }
        for body in both(dict(&[("UDID", s("U1"))])) {
            assert!(matches!(decode_checkin(&body), Err(DecodeError::MissingField("MessageType"))));
        }
        assert!(matches!(decode_checkin(b""), Err(DecodeError::Empty)));
        assert!(matches!(decode_checkin(b"not a plist"), Err(DecodeError::Plist(_))));
        assert!(matches!(decode_checkin(b"<?xml version=\"1.0\"?><plist><array/></plist>"), Err(DecodeError::Plist(_))));
        assert!(matches!(decode_checkin(b"bplist00\x00\x01"), Err(DecodeError::Plist(_))));
        // A key of the wrong type is a malformed message, not a missing one.
        for body in both(dict(&[("MessageType", s("CheckOut")), ("UDID", Value::Integer(5.into()))])) {
            assert!(matches!(decode_checkin(&body), Err(DecodeError::Plist(_))));
        }
    }

    #[test]
    fn a_check_in_with_no_device_decodes_but_does_not_resolve() {
        for body in both(dict(&[("MessageType", s("CheckOut")), ("Topic", s("t"))])) {
            let (i, _) = decode_checkin(&body).unwrap();
            assert!(i.resolve().is_err());
        }
    }

    #[test]
    fn xml_with_a_doctype_and_dates_and_nested_values_decodes() {
        let xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>MessageType</key><string>CheckOut</string>
<key>UDID</key><string>U1</string>
<key>Topic</key><string>t</string>
<key>When</key><date>2024-01-02T03:04:05Z</date>
<key>Nested</key><dict><key>A</key><array><integer>1</integer><real>2.5</real><true/></array></dict>
</dict></plist>"#;
        let (i, c) = decode_checkin(xml).unwrap();
        assert_eq!((i.udid.as_deref(), c), (Some("U1"), CheckIn::CheckOut));
    }

    #[test]
    fn reports() {
        let id = [("UDID", s("U1")), ("UserID", s("USER"))];
        for (status, want) in [
            ("Acknowledged", ReportStatus::Acknowledged),
            ("Error", ReportStatus::Error),
            ("CommandFormatError", ReportStatus::CommandFormatError),
            ("NotNow", ReportStatus::NotNow),
        ] {
            let mut pairs = vec![("Status", s(status)), ("CommandUUID", s("C1")), ("ErrorChain", Value::Array(vec![]))];
            pairs.extend(id.iter().cloned());
            for body in both(dict(&pairs)) {
                let (i, r) = decode_report(&body).unwrap();
                assert_eq!(i.user_id.as_deref(), Some("USER"));
                assert_eq!((r.status, r.command_uuid.as_deref()), (want, Some("C1")));
                assert_eq!(r.raw, body, "raw bytes are kept as sent");
            }
        }
        let idle = [("Status", s("Idle")), ("UDID", s("U1"))];
        for body in both(dict(&idle)) {
            let (_, r) = decode_report(&body).unwrap();
            assert_eq!((r.status, r.command_uuid), (ReportStatus::Idle, None));
        }
    }

    #[test]
    fn bad_reports() {
        for body in both(dict(&[("UDID", s("U1"))])) {
            assert!(matches!(decode_report(&body), Err(DecodeError::MissingField("Status"))));
        }
        for body in both(dict(&[("UDID", s("U1")), ("Status", s("Maybe")), ("CommandUUID", s("C"))])) {
            assert!(matches!(decode_report(&body), Err(DecodeError::InvalidStatus(t)) if t == "Maybe"));
        }
        for status in ["Acknowledged", "Error", "NotNow"] {
            for body in both(dict(&[("UDID", s("U1")), ("Status", s(status))])) {
                assert!(matches!(decode_report(&body), Err(DecodeError::MissingField("CommandUUID"))));
            }
        }
        assert!(matches!(decode_report(b""), Err(DecodeError::Empty)));
        assert!(matches!(decode_report(b"nope"), Err(DecodeError::Plist(_))));
    }

    #[test]
    fn responses() {
        let b: Dictionary = plist::from_bytes(&bootstrap_token_response(&[1, 2, 3])).unwrap();
        assert_eq!(b.get("BootstrapToken"), Some(&Value::Data(vec![1, 2, 3])));
        assert_eq!(b.len(), 1);
        let t: Dictionary = plist::from_bytes(&get_token_response(b"tok")).unwrap();
        assert_eq!(t.get("TokenData"), Some(&Value::Data(b"tok".to_vec())));
        assert!(bootstrap_token_response(&[]).starts_with(b"<?xml"));
    }
}
