use fleetcore::config::{DbSettings, Settings};
use fleetcore::sealer::AesGcmSealer;
use std::process::ExitCode;

const USAGE: &str = "fleetcore: an Apple MDM server

usage: fleetcore [serve | migrate | migrate-from <file> | keygen]

  serve               run the server (the default); migrates the database first
  migrate             run database migrations and exit
  migrate-from FILE   load what another fleetcore exported (JSON Lines: see README, \"Migrating from the Go fleetcore\") so
                      enrolled devices keep working without enrolling again; needs DATABASE_URL and FLEETCORE_MASTER_KEY.
                      --dry-run checks the file and writes nothing; --batch N sets rows per transaction (default 5000);
                      --no-wake does not queue wake-ups for devices that have pending commands
  keygen              print a new random master key (FLEETCORE_MASTER_KEY)

Only what the process needs before it can reach the database is configured by environment variables:
  DATABASE_URL                    PostgreSQL connection string (required); a direct or session-mode connection,
                                  not PgBouncer in transaction mode (the server uses LISTEN)
  FLEETCORE_API_KEY               management API key, at least 32 characters (required)
  FLEETCORE_MASTER_KEY            base64 of 32 bytes, seals stored secrets (required; see keygen)
  FLEETCORE_LISTEN                address to listen on (default 0.0.0.0:9000)
  FLEETCORE_DB_MAX_CONNECTIONS    connections for requests and workers (default 20); one more is opened for LISTEN
  RUST_LOG                        log level and filters (default info)

Everything else is a setting stored in the database: list and change them with SettingsService.
";

fn fail(msg: impl std::fmt::Display) -> ExitCode {
    eprintln!("fleetcore: {msg}");
    ExitCode::from(2)
}

/// `fleetcore migrate-from <file> [--dry-run] [--batch N] [--no-wake]`
async fn migrate_from(args: &[String]) -> ExitCode {
    let mut opts = fleetcore::migrate_from::Options::default();
    let mut file = None;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--dry-run" => opts.dry_run = true,
            "--no-wake" => opts.wake = false,
            "--batch" => match it.next().and_then(|n| n.parse::<usize>().ok()).filter(|n| (100..=100_000).contains(n)) {
                Some(n) => opts.batch = n,
                None => return fail("--batch takes a number of rows from 100 to 100000"),
            },
            flag if flag.starts_with('-') => return fail(format!("unknown option {flag:?}\n\n{USAGE}")),
            path if file.is_none() => file = Some(std::path::PathBuf::from(path)),
            _ => return fail(format!("one file at a time\n\n{USAGE}")),
        }
    }
    let Some(file) = file else { return fail(format!("migrate-from needs the file to load\n\n{USAGE}")) };
    let (db, key) = match fleetcore::config::db_and_master_key(&|k| std::env::var(k).ok()) {
        Ok(v) => v,
        Err(e) => return fail(format!("the configuration is not usable:\n{e}")),
    };
    let _logging = fleetcore::logging::init();
    let run = async {
        let pool = fleetcore::connect(&db).await?;
        fleetcore::migrate(&pool).await?;
        let sealer = AesGcmSealer::new(&key);
        fleetcore::migrate_from::run(&pool, &sealer, &file, &opts).await
    };
    match run.await {
        Ok(report) => {
            print!("{}", report.text());
            ExitCode::SUCCESS
        }
        Err(e) => fail(format!("{e:#}")),
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        None | Some("serve") => {
            let settings = match Settings::from_env() {
                Ok(s) => s,
                Err(e) => return fail(format!("the configuration is not usable:\n{e}")),
            };
            let logging = fleetcore::logging::init();
            match fleetcore::serve(settings, &logging).await {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    tracing::error!("{e:#}");
                    ExitCode::FAILURE
                }
            }
        }
        Some("migrate") => {
            let db = match DbSettings::from_lookup(&|k| std::env::var(k).ok()) {
                Ok(d) => d,
                Err(e) => return fail(format!("the configuration is not usable:\n{e}")),
            };
            let _logging = fleetcore::logging::init();
            let run = async {
                let pool = fleetcore::connect(&db).await?;
                fleetcore::migrate(&pool).await
            };
            match run.await {
                Ok(()) => {
                    println!("migrations are up to date");
                    ExitCode::SUCCESS
                }
                Err(e) => fail(format!("{e:#}")),
            }
        }
        Some("migrate-from") => migrate_from(&args[1..]).await,
        Some("keygen") => {
            use base64::Engine;
            println!("{}", base64::engine::general_purpose::STANDARD.encode(AesGcmSealer::generate_key()));
            ExitCode::SUCCESS
        }
        Some("-h" | "--help" | "help") => {
            print!("{USAGE}");
            ExitCode::SUCCESS
        }
        Some("-V" | "--version") => {
            let b = fleetcore::build_info();
            println!("fleetcore {} (commit {}, built {})", b.version, b.commit, b.built);
            ExitCode::SUCCESS
        }
        Some(other) => fail(format!("unknown command {other:?}\n\n{USAGE}")),
    }
}
