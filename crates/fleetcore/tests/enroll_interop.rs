//! The acceptance test of the whole enrollment path against the built binary with the reference SCEP client. It needs
//! Go's `scepclient` (installed by fc-pki's interop script), `openssl`, `psql` and a PostgreSQL superuser, so it is
//! ignored by default:
//!
//!   scripts/remote.sh enroll cargo test -p fleetcore --test enroll_interop -- --ignored --nocapture
//!
//! (or run `tests/interop/enroll.sh` directly, which is what this does).

use std::path::Path;
use std::process::Command;

#[test]
#[ignore = "needs scepclient, openssl and psql; starts the binary on a scratch database"]
fn the_reference_scep_client_enrolls_against_the_real_binary() {
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/interop/enroll.sh");
    let out = Command::new("bash").arg(script).output().expect("run the interop script");
    let text = String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success() && text.contains("INTEROP OK"), "{text}");
}
