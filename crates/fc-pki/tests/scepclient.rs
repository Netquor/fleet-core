//! The acceptance test against the real reference client. It needs Go, network access to fetch scepclient, and
//! sudo for apt, so it is ignored by default:
//!
//!   scripts/remote.sh pki cargo test -p fc-pki --test scepclient -- --ignored --nocapture
//!
//! (or run `tests/interop/scepclient.sh` directly, which is what this does).

use std::path::Path;
use std::process::Command;

#[test]
#[ignore = "needs Go, network and sudo; installs scepclient v2.3.0"]
fn the_reference_scep_client_enrolls_and_renews() {
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/interop/scepclient.sh");
    let out = Command::new("bash").arg(script).output().expect("run the interop script");
    let text = String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success() && text.contains("INTEROP OK"), "{text}");
}
