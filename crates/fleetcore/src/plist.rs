//! Property lists behind `fc-app`'s port: `fc-apple` writes Apple's XML plist. Glue in the binary crate, like the others.

use fc_app::ports::PlistEncoder;
use fc_domain::plist_value::Value;

/// Writes profiles and commands as XML property lists.
pub struct XmlPlists;

impl PlistEncoder for XmlPlists {
    fn encode(&self, v: &Value) -> Result<Vec<u8>, String> {
        fc_apple::encode_xml(v)
    }

    fn decode(&self, bytes: &[u8]) -> Result<Value, String> {
        fc_apple::decode_tree(bytes).map_err(|e| e.to_string())
    }
}
