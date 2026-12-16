use std::path::PathBuf;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use ferryman::{config::FileConfig, crypto::MasterKey, db, environments, keys, server};
use tracing_subscriber::EnvFilter;

#[derive(Parser)]
#[command(version, about = "GitHub & git gateway for AI agents")]
struct Cli {
    /// Path to a TOML config file. `FERRYMAN_*` env vars override it.
    #[arg(long, short, env = "FERRYMAN_CONFIG", global = true)]
    config: Option<PathBuf>,
    #[command(subcommand)]
    cmd: Option<Cmd>,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run the server (default).
    Serve,
    /// Print a fresh base64 master key for FERRYMAN_MASTER_KEY.
    GenMasterKey,
    /// Write a consistent copy of the database to PATH (VACUUM INTO).
    Backup { path: PathBuf },
    /// Manage environments.
    #[command(subcommand)]
    Env(EnvCmd),
    /// Manage environment keys.
    #[command(subcommand)]
    Key(KeyCmd),
}

#[derive(Subcommand)]
enum EnvCmd {
    /// Create an environment (read-only preset until a policy is set).
    Create { name: String },
    /// List environments.
    List,
    /// Block all requests from an environment.
    Freeze { name: String },
    /// Unblock an environment.
    Unfreeze { name: String },
}

#[derive(Subcommand)]
enum KeyCmd {
    /// Create a key and print it once.
    Create {
        env: String,
        #[arg(long, default_value = "")]
        label: String,
        /// Expiry in days from now.
        #[arg(long)]
        expires_in_days: Option<u32>,
    },
    /// Revoke a key by its id.
    Revoke { id: i64 },
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let file_cfg = FileConfig::load(cli.config.as_deref())?;
    init_tracing(file_cfg.json_logs);

    match cli.cmd.unwrap_or(Cmd::Serve) {
        Cmd::Serve => server::serve(file_cfg.validate()?).await,
        Cmd::GenMasterKey => {
            println!("{}", MasterKey::generate_base64());
            Ok(())
        }
        Cmd::Backup { path } => {
            let pool = db::connect(&file_cfg.db_path).await?;
            db::backup(&pool, &path).await?;
            eprintln!("backup written to {}", path.display());
            Ok(())
        }
        Cmd::Env(c) => {
            let pool = db::connect(&file_cfg.db_path).await?;
            match c {
                EnvCmd::Create { name } => {
                    let id = environments::create(&pool, &name).await?;
                    println!("created environment {name} (id {id})");
                }
                EnvCmd::List => {
                    for e in environments::list(&pool).await? {
                        let frozen = if e.frozen { " [frozen]" } else { "" };
                        println!("{:>4}  {}  {}{}", e.id, e.name, e.preset, frozen);
                    }
                }
                EnvCmd::Freeze { name } => set_frozen(&pool, &name, true).await?,
                EnvCmd::Unfreeze { name } => set_frozen(&pool, &name, false).await?,
            }
            Ok(())
        }
        Cmd::Key(c) => {
            let pool = db::connect(&file_cfg.db_path).await?;
            match c {
                KeyCmd::Create {
                    env,
                    label,
                    expires_in_days,
                } => {
                    let id = environments::id_by_name(&pool, &env)
                        .await?
                        .with_context(|| format!("no environment named {env}"))?;
                    let expires = expires_in_days.map(|d| db::now_s() + i64::from(d) * 86_400);
                    let k = keys::create(&pool, id, &label, expires).await?;
                    eprintln!("key id {} (prefix {}) — shown once:", k.id, k.prefix);
                    println!("{}", k.plaintext);
                }
                KeyCmd::Revoke { id } => {
                    anyhow::ensure!(keys::revoke(&pool, id).await?, "no active key {id}");
                    eprintln!("revoked key {id}");
                }
            }
            Ok(())
        }
    }
}

async fn set_frozen(pool: &sqlx::SqlitePool, name: &str, frozen: bool) -> Result<()> {
    let id = environments::id_by_name(pool, name)
        .await?
        .with_context(|| format!("no environment named {name}"))?;
    environments::set_frozen(pool, id, frozen).await?;
    eprintln!("{name}: frozen = {frozen}");
    Ok(())
}

fn init_tracing(json: bool) {
    let filter = EnvFilter::try_from_env("FERRYMAN_LOG")
        .unwrap_or_else(|_| EnvFilter::new("info,tower_http=info,sqlx=warn"));
    let b = tracing_subscriber::fmt().with_env_filter(filter);
    if json {
        b.json().init();
    } else {
        b.init();
    }
}
