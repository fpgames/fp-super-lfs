use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use git_lfs_oss::auth::AuthService;
use git_lfs_oss::config::{env_opt, OssConfig, ServerConfig};
use git_lfs_oss::lfs::{build_router, AppState};
use git_lfs_oss::migrate::{run_migrate, MigrateOptions};
use git_lfs_oss::oss::OssClient;
use git_lfs_oss::rotate::RepoTokenRotator;
use git_lfs_oss::ssh::{run_ssh_server, GitHubSshResolver, SshServerState};
use git_lfs_oss::token::TokenSigner;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tracing::{info, warn};
use tracing_subscriber::EnvFilter;

#[derive(Debug, Parser)]
#[command(
    name = "git-lfs-oss",
    version,
    about = "High-performance Git LFS Batch API server & migrator backed by Alibaba Cloud OSS"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Start the HTTP Git LFS Batch API server
    Serve,

    /// Concurrently migrate local Git LFS objects (.git/lfs/objects) into OSS
    Migrate {
        /// Repository owner / GitHub organization (e.g. my-org)
        #[arg(long)]
        owner: String,

        /// Repository name (e.g. my-repo)
        #[arg(long)]
        repo: String,

        /// Path to local .git/lfs/objects directory
        #[arg(long)]
        objects_dir: PathBuf,

        /// Max concurrent uploads
        #[arg(long, default_value_t = 32)]
        concurrency: usize,

        /// Skip SHA-256 verification before upload (faster if objects are already trusted)
        #[arg(long, default_value_t = false)]
        skip_verify: bool,

        /// Only scan and report deduplication stats without uploading
        #[arg(long, default_value_t = false)]
        dry_run: bool,

        /// Retry attempts per object
        #[arg(long, default_value_t = 4)]
        retries: usize,

        /// Use OSS_INTERNAL_ENDPOINT for uploads (set when running inside same Alibaba Cloud VPC)
        #[arg(long, default_value_t = false)]
        use_internal_endpoint: bool,
    },

    /// Verify OSS V4 presigning, ListObjectsV2, and optional PUT/HEAD/GET round-trip
    VerifyOss {
        /// Also perform a tiny test PUT/HEAD/GET under `<prefix>/_selftest/`
        #[arg(long, default_value_t = false)]
        write_test: bool,

        /// Use OSS_INTERNAL_ENDPOINT instead of public OSS_ENDPOINT
        #[arg(long, default_value_t = false)]
        use_internal_endpoint: bool,
    },

    /// Lightweight built-in container healthcheck against /healthz
    Healthcheck {
        /// Healthcheck URL (defaults to http://127.0.0.1:<port>/healthz derived from LFS_BIND)
        #[arg(long)]
        url: Option<String>,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Healthcheck { url } => {
            run_healthcheck(url).await?;
            return Ok(());
        }
        Commands::Serve => {
            let config = ServerConfig::from_env()?;
            init_tracing(&config.log_format, &config.log_level);
            run_server(config).await?;
        }
        Commands::Migrate {
            owner,
            repo,
            objects_dir,
            concurrency,
            skip_verify,
            dry_run,
            retries,
            use_internal_endpoint,
        } => {
            let log_format = env_opt("LFS_LOG_FORMAT").unwrap_or_else(|| "pretty".to_string());
            let log_level = env_opt("LFS_LOG_LEVEL").unwrap_or_else(|| "info".to_string());
            init_tracing(&log_format, &log_level);

            let oss_cfg = OssConfig::from_env()?;
            let oss = OssClient::new(oss_cfg, use_internal_endpoint)?;
            run_migrate(
                oss,
                MigrateOptions {
                    owner,
                    repo,
                    objects_dir,
                    concurrency,
                    verify_sha256: !skip_verify,
                    dry_run,
                    retries,
                },
            )
            .await?;
        }
        Commands::VerifyOss {
            write_test,
            use_internal_endpoint,
        } => {
            init_tracing("pretty", "info");
            let oss_cfg = OssConfig::from_env()?;
            let oss = OssClient::new(oss_cfg, use_internal_endpoint)?;
            run_verify_oss(&oss, write_test).await?;
        }
    }

    Ok(())
}

async fn run_server(config: ServerConfig) -> Result<()> {
    if config.auth.allowed_orgs.is_empty() && config.auth.allowed_repos.is_empty() {
        warn!("neither ALLOWED_ORGS nor ALLOWED_REPOS is set; any GitHub repo accessible by caller's token will be accepted");
    }

    let bind_addr = config.bind;
    let oss = OssClient::new(config.oss.clone(), true)?;
    let token_signer = TokenSigner::new(config.token_secret.as_deref());
    let auth = AuthService::new(config.auth.clone(), token_signer.clone())?;
    let ssh_cfg_opt = config.ssh.clone();
    let auto_rotate_opt = config.auto_rotate.clone();
    let public_url_opt = config.public_url.clone();

    // Seed persisted auto-rotated tokens BEFORE accepting any HTTP traffic
    let rotator_opt = match auto_rotate_opt {
        Some(rot_cfg) => {
            let public_url = public_url_opt
                .clone()
                .context("LFS_PUBLIC_URL must be configured when AUTO_ROTATE_REPOS is enabled")?;
            let mut bootstrap_tokens = BTreeMap::new();
            for entry in &config.auth.repo_path_tokens {
                if entry.allow_upload {
                    bootstrap_tokens
                        .entry(entry.repo_key.clone())
                        .or_insert_with(|| entry.token.clone());
                }
            }
            Some(Arc::new(RepoTokenRotator::new(
                config.auth.github_api_base_url.clone(),
                public_url,
                rot_cfg,
                bootstrap_tokens,
                auth.clone(),
            )?))
        }
        None => None,
    };

    let auto_rotate_count = config
        .auto_rotate
        .as_ref()
        .map(|c| c.repos.len())
        .unwrap_or(0);

    let state = AppState {
        config: Arc::new(config),
        auth: auth.clone(),
        oss,
    };

    let app = build_router(state.clone());
    let listener = TcpListener::bind(bind_addr)
        .await
        .with_context(|| format!("failed to bind {bind_addr}"))?;

    info!(
        bind = %bind_addr,
        bucket = %state.config.oss.bucket,
        region = %state.config.oss.region,
        internal_ops = state.config.oss.internal_endpoint.is_some(),
        download_check_exists = state.config.download_check_exists,
        ssh_enabled = ssh_cfg_opt.is_some(),
        repo_path_tokens = state.config.auth.repo_path_tokens.len(),
        auto_rotate_repos = auto_rotate_count,
        allowed_orgs = ?state.config.auth.allowed_orgs,
        "git-lfs-oss server listening"
    );

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    tokio::spawn(async move {
        shutdown_signal().await;
        let _ = shutdown_tx.send(true);
    });

    if let Some(rotator) = rotator_opt {
        rotator.spawn_background_loop(shutdown_rx.clone());
    }

    let mut http_rx = shutdown_rx.clone();
    let http_fut = async move {
        axum::serve(listener, app)
            .with_graceful_shutdown(async move {
                let _ = http_rx.changed().await;
            })
            .await
            .context("HTTP server error")
    };

    if let Some(ssh_cfg) = ssh_cfg_opt {
        let public_url = public_url_opt
            .context("LFS_PUBLIC_URL must be configured when LFS_SSH_BIND is enabled")?;
        let resolver = Arc::new(GitHubSshResolver::new(
            state.config.auth.github_api_base_url.clone(),
            ssh_cfg.github_resolver_token.clone(),
            state.config.auth.allowed_orgs.clone(),
            state.config.auth.allowed_repos.clone(),
            ssh_cfg.extra_users.clone(),
            state.config.auth.cache_ttl_secs,
            ssh_cfg.key_sync_interval_secs,
        )?);
        resolver.spawn_background_sync();

        let ssh_state = SshServerState {
            public_url,
            fallback_https: ssh_cfg.fallback_https,
            token_ttl_secs: ssh_cfg.token_ttl_secs,
            auth_service: auth,
            token_signer,
            resolver,
        };

        let mut ssh_rx = shutdown_rx;
        let ssh_fut = run_ssh_server(ssh_cfg, ssh_state, async move {
            let _ = ssh_rx.changed().await;
        });

        tokio::try_join!(http_fut, ssh_fut)?;
    } else {
        http_fut.await?;
    }

    info!("git-lfs-oss server shut down cleanly");
    Ok(())
}

async fn run_verify_oss(oss: &OssClient, write_test: bool) -> Result<()> {
    let prefix = if oss.config().key_prefix.is_empty() {
        String::new()
    } else {
        format!("{}/", oss.config().key_prefix)
    };
    let page = oss.list_objects_v2(&prefix, None).await?;
    info!(
        bucket = %oss.config().bucket,
        region = %oss.config().region,
        listed_in_first_page = page.objects.len(),
        "OSS ListObjectsV2 succeeded"
    );

    if write_test {
        let payload = b"git-lfs-oss self-test payload".to_vec();
        let oid = hex::encode(Sha256::digest(&payload));
        let key = if oss.config().key_prefix.is_empty() {
            format!("_selftest/{oid}")
        } else {
            format!("{}/_selftest/{oid}", oss.config().key_prefix)
        };

        oss.put_bytes(&key, payload.clone()).await?;
        info!(key = %key, "OSS V4 presigned PUT succeeded");

        let meta = oss
            .head_object(&key)
            .await?
            .context("HEAD returned 404 immediately after PUT")?;
        if meta.size != payload.len() as u64 {
            bail!(
                "HEAD size mismatch: expected {}, got {}",
                payload.len(),
                meta.size
            );
        }
        info!(size = meta.size, "OSS V4 presigned HEAD succeeded");

        let got = oss.get_bytes(&key).await?;
        if got != payload {
            bail!("GET payload mismatch after PUT");
        }
        info!("OSS V4 presigned GET round-trip verified successfully");
    }

    Ok(())
}

async fn run_healthcheck(url_override: Option<String>) -> Result<()> {
    let url = match url_override {
        Some(u) => u,
        None => {
            let bind = env_opt("LFS_BIND").unwrap_or_else(|| "0.0.0.0:8080".to_string());
            let port = bind.rsplit(':').next().unwrap_or("8080");
            format!("http://127.0.0.1:{port}/healthz")
        }
    };

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(3))
        .build()?;
    let resp = client.get(&url).send().await?;
    if !resp.status().is_success() {
        bail!("healthcheck failed: status {}", resp.status());
    }
    Ok(())
}

fn init_tracing(format: &str, level: &str) {
    let filter = EnvFilter::try_from_default_env()
        .or_else(|_| EnvFilter::try_new(level))
        .unwrap_or_else(|_| EnvFilter::new("info"));

    if format.eq_ignore_ascii_case("json") {
        tracing_subscriber::fmt()
            .with_env_filter(filter)
            .json()
            .with_target(false)
            .init();
    } else {
        tracing_subscriber::fmt()
            .with_env_filter(filter)
            .with_target(false)
            .init();
    }
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}
