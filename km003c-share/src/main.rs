//! `km003c-share`: run the capture sharing service, or administer its
//! captures directly in the database and the storage directory.

use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use chrono::{DateTime, NaiveDate, Utc};
use clap::{Args, Parser, Subcommand};
use km003c_share::captures::{CaptureFilter, CaptureRecord, CaptureStore};
use km003c_share::config::{DEFAULT_WEB_APP_URL, ShareConfig};
use km003c_share::id::CaptureId;
use km003c_share::server::{AppState, router};
use km003c_share::storage::Storage;
use km003c_share::summary::{ANALYZER_VERSION, format_duration};
use tracing_subscriber::EnvFilter;

type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;

#[derive(Debug, Parser)]
#[command(version, about = "Store .km003c captures and serve them by unguessable link")]
struct Cli {
    /// Postgres connection string.
    #[arg(long, global = true, env = "DATABASE_URL", hide_env_values = true)]
    database_url: Option<String>,
    /// Directory holding the capture files.
    #[arg(long, global = true, env = "KM003C_SHARE_STORAGE", default_value = "data")]
    storage: PathBuf,
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Run the HTTP server.
    Serve(Box<ServeArgs>),
    /// Bring the database schema up to date and exit (`serve` does it too).
    Migrate,
    /// Inspect and manage stored captures.
    Admin {
        #[command(subcommand)]
        command: AdminCommand,
    },
}

#[derive(Debug, Args)]
struct ServeArgs {
    /// Address and port to listen on, such as a WireGuard address.
    #[arg(long, env = "KM003C_SHARE_LISTEN", default_value = "127.0.0.1:8080")]
    listen: SocketAddr,
    /// Public address of the service, used in returned links; defaults to
    /// `http://` and the listen address.
    #[arg(long, env = "KM003C_SHARE_BASE_URL")]
    base_url: Option<String>,
    /// The web app that link pages send visitors to, with `?share=<id>`.
    #[arg(long, env = "KM003C_SHARE_WEB_APP_URL", default_value = DEFAULT_WEB_APP_URL)]
    web_app_url: String,
    /// Salt for the stored hashes of uploader addresses; keep it secret and
    /// keep it the same across restarts.
    #[arg(long, env = "KM003C_SHARE_IP_SALT", hide_env_values = true)]
    ip_salt: String,
    /// Proxy addresses whose X-Forwarded-For header is believed; comma
    /// separated in the environment variable.
    #[arg(long = "trusted-proxy", env = "KM003C_SHARE_TRUSTED_PROXIES", value_delimiter = ',')]
    trusted_proxies: Vec<IpAddr>,
    /// Largest accepted upload, in bytes.
    #[arg(long, env = "KM003C_SHARE_MAX_UPLOAD_BYTES", default_value_t = 10 * 1024 * 1024)]
    max_upload_bytes: usize,
    /// Longest accepted capture, in seconds.
    #[arg(long, env = "KM003C_SHARE_MAX_DURATION_SECS", default_value_t = 600)]
    max_duration_secs: u64,
    /// Refuse uploads while the storage filesystem has less free space, in bytes.
    #[arg(long, env = "KM003C_SHARE_MIN_FREE_BYTES", default_value_t = 1024 * 1024 * 1024)]
    min_free_bytes: u64,
    /// Upload attempts allowed per client address per 24 hours.
    #[arg(long, env = "KM003C_SHARE_UPLOADS_PER_DAY", default_value_t = 30)]
    uploads_per_day: u32,
    /// The terms version uploads must accept.
    #[arg(long, env = "KM003C_SHARE_TERMS_VERSION", default_value = "1")]
    terms_version: String,
    /// Where the terms can be read, reported by /api/v1/info.
    #[arg(long, env = "KM003C_SHARE_TERMS_URL")]
    terms_url: Option<String>,
    /// Requests running longer are answered with 408, in seconds.
    #[arg(long, env = "KM003C_SHARE_REQUEST_TIMEOUT_SECS", default_value_t = 60)]
    request_timeout_secs: u64,
    /// Uploads parsed at the same time.
    #[arg(long, env = "KM003C_SHARE_MAX_CONCURRENT_ANALYSES", default_value_t = 2)]
    max_concurrent_analyses: usize,
}

impl ServeArgs {
    fn config(&self) -> ShareConfig {
        let base_url = self
            .base_url
            .clone()
            .unwrap_or_else(|| format!("http://{}", self.listen));
        ShareConfig {
            web_app_url: self.web_app_url.clone(),
            max_upload_bytes: self.max_upload_bytes,
            max_duration: Duration::from_secs(self.max_duration_secs),
            min_free_bytes: self.min_free_bytes,
            uploads_per_day: self.uploads_per_day,
            trusted_proxies: self.trusted_proxies.iter().map(IpAddr::to_canonical).collect(),
            terms_version: self.terms_version.clone(),
            terms_url: self.terms_url.clone(),
            request_timeout: Duration::from_secs(self.request_timeout_secs),
            max_concurrent_analyses: self.max_concurrent_analyses,
            ..ShareConfig::new(base_url, &self.ip_salt)
        }
    }
}

#[derive(Debug, Subcommand)]
enum AdminCommand {
    /// List captures, newest first.
    List(ListArgs),
    /// Print everything stored about a capture.
    Show { id: String },
    /// Delete captures, and their files when no other upload shares them.
    Delete {
        #[arg(required = true)]
        ids: Vec<String>,
    },
    /// Recompute summaries computed by an older analyzer version.
    Reanalyze {
        /// Recompute every summary, not only outdated ones.
        #[arg(long)]
        all: bool,
    },
}

#[derive(Debug, Args)]
struct ListArgs {
    /// Uploaded on or after this date or time (`2026-12-01` or RFC 3339).
    #[arg(long, value_parser = parse_time)]
    since: Option<DateTime<Utc>>,
    /// Uploaded before this date or time.
    #[arg(long, value_parser = parse_time)]
    until: Option<DateTime<Utc>>,
    /// Text to find in the id, hash, name, uploader hash or summary, such
    /// as `Reject`, `0x29CF` or a firmware version.
    #[arg(long)]
    search: Option<String>,
    /// Most captures to list.
    #[arg(long, default_value_t = 50)]
    limit: i64,
    /// Print JSON instead of a table.
    #[arg(long)]
    json: bool,
}

fn parse_time(text: &str) -> std::result::Result<DateTime<Utc>, String> {
    if let Ok(time) = DateTime::parse_from_rfc3339(text) {
        return Ok(time.with_timezone(&Utc));
    }
    NaiveDate::parse_from_str(text, "%Y-%m-%d")
        .map(|date| date.and_hms_opt(0, 0, 0).unwrap_or_default().and_utc())
        .map_err(|_| format!("{text:?} is neither a date like 2026-12-01 nor an RFC 3339 time"))
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")))
        .init();
    match run(cli).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::FAILURE
        }
    }
}

async fn run(cli: Cli) -> Result {
    let database_url = cli
        .database_url
        .ok_or("no database: set DATABASE_URL or pass --database-url")?;
    let storage = Storage::open(&cli.storage)
        .map_err(|error| format!("cannot open the storage directory {}: {error}", cli.storage.display()))?;
    let store = CaptureStore::connect(&database_url, storage).await?;
    match cli.command {
        Command::Serve(args) => serve(store, &args).await,
        Command::Migrate => {
            println!("The database schema is up to date.");
            Ok(())
        }
        Command::Admin { command } => admin(&store, command).await,
    }
}

async fn serve(store: CaptureStore, args: &ServeArgs) -> Result {
    let config = args.config();
    let listener = tokio::net::TcpListener::bind(args.listen).await?;
    tracing::info!(
        listen = %args.listen,
        base_url = %config.base_url,
        storage = %store.storage().root().display(),
        "serving"
    );
    let app = router(AppState::new(store, config));
    axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>())
        .with_graceful_shutdown(shutdown_signal())
        .await?;
    Ok(())
}

/// Resolves on Ctrl+C, or on SIGTERM where there is one.
async fn shutdown_signal() {
    let interrupt = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut signal) => {
                signal.recv().await;
            }
            Err(_) => std::future::pending().await,
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        () = interrupt => {}
        () = terminate => {}
    }
    tracing::info!("shutting down");
}

async fn admin(store: &CaptureStore, command: AdminCommand) -> Result {
    match command {
        AdminCommand::List(args) => list(store, &args).await,
        AdminCommand::Show { id } => {
            let id = parse_id(&id)?;
            let record = store.find(&id).await?.ok_or_else(|| format!("no capture {id}"))?;
            println!("{}", serde_json::to_string_pretty(&record_json(&record))?);
            Ok(())
        }
        AdminCommand::Delete { ids } => {
            let ids = ids.iter().map(|id| parse_id(id)).collect::<Result<Vec<_>>>()?;
            let mut missing = 0;
            for id in ids {
                if store.delete(&id).await? {
                    println!("Deleted {id}");
                } else {
                    println!("No capture {id}");
                    missing += 1;
                }
            }
            if missing > 0 {
                return Err(format!("{missing} of the captures did not exist").into());
            }
            Ok(())
        }
        AdminCommand::Reanalyze { all } => {
            let report = store.reanalyze(all).await?;
            println!(
                "Updated {} summaries to analyzer version {ANALYZER_VERSION}.",
                report.updated
            );
            for (id, reason) in &report.failed {
                println!("Failed {id}: {reason}");
            }
            if report.failed.is_empty() {
                Ok(())
            } else {
                Err(format!("{} captures could not be analyzed", report.failed.len()).into())
            }
        }
    }
}

fn parse_id(text: &str) -> Result<CaptureId> {
    CaptureId::parse(text).ok_or_else(|| format!("{text:?} is not a capture id").into())
}

async fn list(store: &CaptureStore, args: &ListArgs) -> Result {
    let records = store
        .search(&CaptureFilter {
            uploaded_after: args.since,
            uploaded_before: args.until,
            text: args.search.clone(),
            limit: args.limit,
        })
        .await?;
    if args.json {
        let records: Vec<_> = records.iter().map(record_json).collect();
        println!("{}", serde_json::to_string_pretty(&records)?);
        return Ok(());
    }
    println!(
        "{:<13}  {:<20}  {:>9}  {:>9}  title",
        "id", "uploaded (UTC)", "KiB", "duration"
    );
    let mut total_bytes = 0;
    for record in &records {
        total_bytes += record.size_bytes;
        let summary = record.summary();
        let duration = summary
            .as_ref()
            .map_or_else(|| "?".to_string(), |summary| format_duration(summary.duration_ms));
        let title = summary.as_ref().map_or_else(
            || record.name.clone().unwrap_or_default(),
            |summary| summary.headline(record.name.as_deref()),
        );
        println!(
            "{:<13}  {:<20}  {:>9.1}  {:>9}  {title}",
            record.id,
            record.uploaded_at.format("%Y-%m-%d %H:%M:%S"),
            record.size_bytes as f64 / 1024.0,
            duration,
        );
    }
    println!("{} captures, {:.1} KiB", records.len(), total_bytes as f64 / 1024.0);
    Ok(())
}

/// Everything about a capture but its delete token hash.
fn record_json(record: &CaptureRecord) -> serde_json::Value {
    serde_json::json!({
        "id": record.id,
        "sha256": record.sha256,
        "size_bytes": record.size_bytes,
        "uploaded_at": record.uploaded_at,
        "terms_version": record.terms_version,
        "name": record.name,
        "analyzer_version": record.analyzer_version,
        "uploader_ip_hash": record.uploader_ip_hash,
        "last_opened_at": record.last_opened_at,
        "summary": record.summary,
    })
}
