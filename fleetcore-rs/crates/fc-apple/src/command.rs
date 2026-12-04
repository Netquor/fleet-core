use crate::error::DecodeError;
use serde::Deserialize;

#[derive(Deserialize)]
struct Meta {
    #[serde(rename = "CommandUUID")]
    uuid: Option<String>,
    #[serde(rename = "Command")]
    command: Option<Inner>,
}

#[derive(Deserialize)]
struct Inner {
    #[serde(rename = "RequestType")]
    request_type: Option<String>,
    /// `DeviceInformation`: the names of what is asked.
    #[serde(rename = "Queries")]
    queries: Option<Vec<String>>,
}

/// What a command plist says that the server acts on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandInfo {
    pub uuid: String,
    pub request_type: String,
    /// `DeviceInformation`'s `Queries`; empty for any other command.
    pub queries: Vec<String>,
}

/// [`command_meta`], and the `Queries` of a `DeviceInformation` command, which a restricted enrollment is checked
/// against.
pub fn command_info(payload: &[u8]) -> Result<CommandInfo, DecodeError> {
    if payload.is_empty() {
        return Err(DecodeError::Empty);
    }
    let m: Meta = plist::from_bytes(payload)?;
    let uuid = m.uuid.filter(|s| !s.is_empty()).ok_or(DecodeError::MissingField("CommandUUID"))?;
    let inner = m.command.ok_or(DecodeError::MissingField("Command.RequestType"))?;
    let request_type = inner.request_type.filter(|s| !s.is_empty()).ok_or(DecodeError::MissingField("Command.RequestType"))?;
    let queries = if request_type == "DeviceInformation" { inner.queries.unwrap_or_default() } else { Vec::new() };
    Ok(CommandInfo { uuid, request_type, queries })
}

/// Checks that a command plist (XML or binary) a caller wants to queue names a `CommandUUID` and a
/// `Command.RequestType`, and returns them.
pub fn command_meta(payload: &[u8]) -> Result<(String, String), DecodeError> {
    if payload.is_empty() {
        return Err(DecodeError::Empty);
    }
    let m: Meta = plist::from_bytes(payload)?;
    let uuid = m.uuid.filter(|s| !s.is_empty()).ok_or(DecodeError::MissingField("CommandUUID"))?;
    let rt = m.command.and_then(|c| c.request_type).filter(|s| !s.is_empty()).ok_or(DecodeError::MissingField("Command.RequestType"))?;
    Ok((uuid, rt))
}

/// Builds the XML plist for a command: `CommandUUID` and a `Command` dictionary that holds `RequestType` followed by
/// the entries of `extra`. An `extra` entry named `RequestType` is ignored.
pub fn build_command(request_type: &str, uuid: &str, extra: plist::Dictionary) -> Vec<u8> {
    let mut command = plist::Dictionary::new();
    command.insert("RequestType".into(), request_type.into());
    for (k, v) in extra {
        if k != "RequestType" {
            command.insert(k, v);
        }
    }
    let mut root = plist::Dictionary::new();
    root.insert("CommandUUID".into(), uuid.into());
    root.insert("Command".into(), plist::Value::Dictionary(command));
    let mut out = Vec::with_capacity(512);
    // Fails only for values XML cannot carry (a UID); the result is then empty and `command_meta` rejects it.
    if plist::Value::Dictionary(root).to_writer_xml(&mut out).is_err() {
        out.clear();
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use plist::Value;

    #[test]
    fn built_commands_round_trip_through_command_meta() {
        let mut extra = plist::Dictionary::new();
        extra.insert("Identifier".into(), "com.example.app".into());
        extra.insert("RequestType".into(), "Sneaky".into());
        let bytes = build_command("InstallApplication", "UUID-1", extra);
        assert!(bytes.starts_with(b"<?xml"));
        assert_eq!(command_meta(&bytes).unwrap(), ("UUID-1".to_owned(), "InstallApplication".to_owned()));
        let v: plist::Dictionary = plist::from_bytes(&bytes).unwrap();
        let cmd = v.get("Command").and_then(Value::as_dictionary).unwrap();
        assert_eq!(cmd.get("Identifier").and_then(Value::as_string), Some("com.example.app"));
        assert_eq!(cmd.len(), 2);
    }

    #[test]
    fn device_information_queries_are_read() {
        let p = br#"<?xml version="1.0"?><plist version="1.0"><dict><key>CommandUUID</key><string>U</string><key>Command</key><dict><key>RequestType</key><string>DeviceInformation</string><key>Queries</key><array><string>OSVersion</string><string>SerialNumber</string></array></dict></dict></plist>"#;
        let i = command_info(p).unwrap();
        assert_eq!((i.uuid.as_str(), i.request_type.as_str(), i.queries.as_slice()), ("U", "DeviceInformation", ["OSVersion".to_owned(), "SerialNumber".to_owned()].as_slice()));
        // Other commands carry no queries here, whatever else they hold.
        let other = build_command("InstallProfile", "V", plist::Dictionary::new());
        assert!(command_info(&other).unwrap().queries.is_empty());
        assert!(command_info(b"").is_err());
    }

    #[test]
    fn binary_commands_are_accepted() {
        let mut inner = plist::Dictionary::new();
        inner.insert("RequestType".into(), "DeviceInformation".into());
        let mut outer = plist::Dictionary::new();
        outer.insert("CommandUUID".into(), "U".into());
        outer.insert("Command".into(), Value::Dictionary(inner));
        let mut bin = Vec::new();
        Value::Dictionary(outer).to_writer_binary(&mut bin).unwrap();
        assert_eq!(command_meta(&bin).unwrap(), ("U".into(), "DeviceInformation".into()));
    }

    #[test]
    fn invalid_commands() {
        assert!(matches!(command_meta(b""), Err(DecodeError::Empty)));
        assert!(matches!(command_meta(b"x"), Err(DecodeError::Plist(_))));
        let no_uuid = build_command("X", "", plist::Dictionary::new());
        assert!(matches!(command_meta(&no_uuid), Err(DecodeError::MissingField("CommandUUID"))));
        let no_type = build_command("", "U", plist::Dictionary::new());
        assert!(matches!(command_meta(&no_type), Err(DecodeError::MissingField("Command.RequestType"))));
        let flat = br#"<?xml version="1.0"?><plist version="1.0"><dict><key>CommandUUID</key><string>U</string></dict></plist>"#;
        assert!(matches!(command_meta(flat), Err(DecodeError::MissingField("Command.RequestType"))));
    }
}
