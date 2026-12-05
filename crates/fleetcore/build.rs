//! Compiles the build's identity into the binary: the git commit it was made from and the time it was made.
//!
//! The environment wins (`FLEETCORE_BUILD_COMMIT`, `FLEETCORE_BUILD_TIME`), because a build in a container or on a
//! machine with a copy of the sources has no `.git`: `scripts/remote.sh` and the Dockerfile pass them in. Without them
//! the commit comes from `git` (a short hash, plus `-dirty` when the tree has uncommitted changes) and the time is now.
//! When neither works the value is `unknown`.

use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

fn env_nonempty(name: &str) -> Option<String> {
    println!("cargo:rerun-if-env-changed={name}");
    std::env::var(name).ok().map(|v| v.trim().to_owned()).filter(|v| !v.is_empty())
}

fn git(args: &[&str]) -> Option<String> {
    let out = Command::new("git").args(args).output().ok()?;
    out.status.success().then(|| String::from_utf8_lossy(&out.stdout).trim().to_owned())
}

fn commit_from_git() -> Option<String> {
    let hash = git(&["rev-parse", "--short", "HEAD"]).filter(|h| !h.is_empty())?;
    let dirty = git(&["status", "--porcelain"]).is_some_and(|s| !s.is_empty());
    Some(if dirty { format!("{hash}-dirty") } else { hash })
}

/// RFC 3339, UTC, seconds: the days since 1970 turned into a calendar date (Howard Hinnant's civil-from-days).
fn rfc3339_now() -> String {
    let secs = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
    let (days, rem) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z", rem / 3600, rem % 3600 / 60, rem % 60)
}

fn main() {
    let commit = env_nonempty("FLEETCORE_BUILD_COMMIT").or_else(commit_from_git).unwrap_or_else(|| "unknown".into());
    let built = env_nonempty("FLEETCORE_BUILD_TIME").unwrap_or_else(rfc3339_now);
    println!("cargo:rustc-env=FLEETCORE_BUILD_COMMIT={commit}");
    println!("cargo:rustc-env=FLEETCORE_BUILD_TIME={built}");
    // A new commit rebuilds the identity (the dirty flag follows only when something else makes this run again).
    if let Some(head) = git(&["rev-parse", "--git-path", "HEAD"]) {
        println!("cargo:rerun-if-changed={head}");
    }
    println!("cargo:rerun-if-changed=build.rs");
}
