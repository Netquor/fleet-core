use fleetcore::config::{DbSettings, LogFormat, Settings};
use fleetcore::sealer::AesGcmSealer;
use std::process::ExitCode;

const USAGE: &str = "fleetcore: an Apple MDM server

usage: fleetcore [serve | migrate | keygen]

  serve     run the server (the default); migrates the database first
  migrate   run database migrations and exit
  keygen    print a new random master key (FLEETCORE_MASTER_KEY)

Configuration is by environment variables:
  DATABASE_URL                    PostgreSQL connection string (required)
  FLEETCORE_API_KEY               management API key, at least 32 characters (required)
  FLEETCORE_MASTER_KEY            base64 of 32 bytes, seals stored secrets (required; see keygen)
  FLEETCORE_LISTEN                address to listen on (default 0.0.0.0:9000)
  FLEETCORE_DB_MAX_CONNECTIONS    connection pool size (default 20)
  FLEETCORE_CERT_SOURCE           signature (default) or header:<Header-Name>
  FLEETCORE_APNS_URL              APNs base URL (default production), or `disabled`
  FLEETCORE_LOG                   text (default) or json
  FLEETCORE_EVENT_RETENTION_DAYS  days of events kept (default 7)
";

fn init_tracing(format: LogFormat) {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    let b = tracing_subscriber::fmt().with_env_filter(filter);
    match format {
        LogFormat::Json => b.json().init(),
        LogFormat::Text => b.init(),
    }
}

fn fail(msg: impl std::fmt::Display) -> ExitCode {
    eprintln!("fleetcore: {msg}");
    ExitCode::from(2)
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
            init_tracing(settings.log);
            match fleetcore::serve(settings).await {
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
            init_tracing(LogFormat::Text);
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
            println!("fleetcore {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        Some(other) => fail(format!("unknown command {other:?}\n\n{USAGE}")),
    }
}
