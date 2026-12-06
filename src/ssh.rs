use crate::auth::{AuthService, Operation, RepoAccess};
use crate::config::SshConfig;
use crate::token::TokenSigner;
use anyhow::{bail, Context, Result};
use futures::stream::{self, StreamExt};
use moka::future::Cache;
use reqwest::{Client, StatusCode};
use russh::keys::ssh_key::{self, HashAlg, LineEnding};
use russh::keys::{Algorithm, PrivateKey, PublicKey};
use russh::server::{Auth, Handler, Msg, Response, Server as RusshServer, Session};
use russh::{Channel, ChannelId, CryptoVec, MethodKind, MethodSet};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::TcpListener;
use tokio::sync::{Mutex, RwLock};
use tracing::{debug, info, warn};

#[derive(Clone)]
pub struct GitHubSshResolver {
    api_base: String,
    resolver_token: String,
    allowed_orgs: HashSet<String>,
    allowed_repos: HashSet<String>,
    extra_users: Vec<String>,
    http: Client,
    key_index: Arc<RwLock<KeyIndex>>,
    refresh_lock: Arc<Mutex<()>>,
    perm_cache: Cache<String, RepoAccess>,
    sync_interval: Duration,
}

#[derive(Default)]
struct KeyIndex {
    /// `SHA256:<fingerprint>` -> list of GitHub logins owning that public key
    by_fingerprint: HashMap<String, Vec<String>>,
    last_refreshed: Option<Instant>,
    user_count: usize,
    key_count: usize,
}

#[derive(Debug, Deserialize)]
struct GitHubUser {
    login: String,
}

#[derive(Debug, Deserialize)]
struct GitHubSshKey {
    key: String,
}

#[derive(Debug, Deserialize)]
struct GitHubCollaboratorPermission {
    permission: String,
}

#[derive(Debug, Serialize)]
struct LfsAuthenticateResponse {
    href: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    header: Option<HashMap<String, String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    expires_in: Option<u64>,
}

impl GitHubSshResolver {
    pub fn new(
        api_base: String,
        resolver_token: String,
        allowed_orgs: HashSet<String>,
        allowed_repos: HashSet<String>,
        extra_users: Vec<String>,
        cache_ttl_secs: u64,
        sync_interval_secs: u64,
    ) -> Result<Self> {
        let http = Client::builder()
            .pool_max_idle_per_host(32)
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(15))
            .user_agent(concat!("git-lfs-oss/", env!("CARGO_PKG_VERSION")))
            .build()
            .context("failed to build GitHub SSH resolver HTTP client")?;

        let perm_cache = Cache::builder()
            .max_capacity(10_000)
            .time_to_live(Duration::from_secs(cache_ttl_secs.max(1)))
            .build();

        Ok(Self {
            api_base,
            resolver_token,
            allowed_orgs,
            allowed_repos,
            extra_users,
            http,
            key_index: Arc::new(RwLock::new(KeyIndex::default())),
            refresh_lock: Arc::new(Mutex::new(())),
            perm_cache,
            sync_interval: Duration::from_secs(sync_interval_secs.max(60)),
        })
    }

    pub fn spawn_background_sync(self: &Arc<Self>) {
        let resolver = Arc::clone(self);
        tokio::spawn(async move {
            if let Err(e) = resolver.refresh_keys().await {
                warn!(error = %e, "initial GitHub SSH key sync failed");
            }
            let mut ticker = tokio::time::interval(resolver.sync_interval);
            ticker.tick().await;
            loop {
                ticker.tick().await;
                if let Err(e) = resolver.refresh_keys().await {
                    warn!(error = %e, "periodic GitHub SSH key sync failed");
                }
            }
        });
    }

    pub async fn lookup_key(&self, public_key: &PublicKey) -> Option<Vec<String>> {
        let fp = public_key.fingerprint(HashAlg::Sha256).to_string();

        {
            let guard = self.key_index.read().await;
            if let Some(logins) = guard.by_fingerprint.get(&fp) {
                return Some(logins.clone());
            }
            let recently_refreshed = guard
                .last_refreshed
                .map(|t| t.elapsed() < Duration::from_secs(60))
                .unwrap_or(false);
            if recently_refreshed {
                return None;
            }
        }

        // Key not found and cache is older than 60s: trigger a throttled refresh once
        if let Err(e) = self.refresh_keys().await {
            warn!(error = %e, "on-demand GitHub SSH key refresh failed");
            return None;
        }

        let guard = self.key_index.read().await;
        guard.by_fingerprint.get(&fp).cloned()
    }

    pub async fn refresh_keys(&self) -> Result<()> {
        let _lock = self.refresh_lock.lock().await;

        let mut usernames: HashSet<String> = HashSet::new();
        for u in &self.extra_users {
            if !u.is_empty() {
                usernames.insert(u.clone());
            }
        }

        for org in &self.allowed_orgs {
            match self.fetch_org_members(org).await {
                Ok(members) => {
                    for m in members {
                        usernames.insert(m);
                    }
                }
                Err(e) => warn!(error = %e, org = %org, "failed to list GitHub org members"),
            }
        }

        for full_repo in &self.allowed_repos {
            if let Some((owner, repo)) = full_repo.split_once('/') {
                match self.fetch_repo_collaborators(owner, repo).await {
                    Ok(collabs) => {
                        for c in collabs {
                            usernames.insert(c);
                        }
                    }
                    Err(e) => {
                        warn!(error = %e, repo = %full_repo, "failed to list GitHub collaborators");
                    }
                }
            }
        }

        let user_list: Vec<String> = usernames.into_iter().collect();
        let fetched: Vec<(String, Vec<String>)> = stream::iter(user_list.clone())
            .map(|login| async move {
                let fps = self.fetch_user_key_fingerprints(&login).await;
                (login, fps)
            })
            .buffer_unordered(12)
            .collect()
            .await;

        let mut by_fp: HashMap<String, Vec<String>> = HashMap::new();
        let mut key_count = 0usize;
        for (login, fps) in fetched {
            for fp in fps {
                key_count += 1;
                let entry = by_fp.entry(fp).or_default();
                if !entry.contains(&login) {
                    entry.push(login.clone());
                }
            }
        }

        let mut guard = self.key_index.write().await;
        guard.by_fingerprint = by_fp;
        guard.last_refreshed = Some(Instant::now());
        guard.user_count = user_list.len();
        guard.key_count = key_count;

        info!(
            users = guard.user_count,
            ssh_keys = guard.key_count,
            "synchronized GitHub SSH public keys"
        );
        Ok(())
    }

    async fn fetch_org_members(&self, org: &str) -> Result<Vec<String>> {
        let mut all = Vec::new();
        for page in 1..=20 {
            let url = format!(
                "{}/orgs/{org}/members?per_page=100&page={page}",
                self.api_base
            );
            let users = self.fetch_user_list(&url).await?;
            let count = users.len();
            all.extend(users);
            if count < 100 {
                break;
            }
        }
        Ok(all)
    }

    async fn fetch_repo_collaborators(&self, owner: &str, repo: &str) -> Result<Vec<String>> {
        let mut all = Vec::new();
        for page in 1..=20 {
            let url = format!(
                "{}/repos/{owner}/{repo}/collaborators?affiliation=all&per_page=100&page={page}",
                self.api_base
            );
            let users = self.fetch_user_list(&url).await?;
            let count = users.len();
            all.extend(users);
            if count < 100 {
                break;
            }
        }
        Ok(all)
    }

    async fn fetch_user_list(&self, url: &str) -> Result<Vec<String>> {
        let resp = self
            .http
            .get(url)
            .header(reqwest::header::ACCEPT, "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2022-11-28")
            .bearer_auth(&self.resolver_token)
            .send()
            .await?;

        if !resp.status().is_success() {
            bail!("GitHub API {url} returned {}", resp.status());
        }
        let users: Vec<GitHubUser> = resp.json().await?;
        Ok(users.into_iter().map(|u| u.login).collect())
    }

    async fn fetch_user_key_fingerprints(&self, login: &str) -> Vec<String> {
        let url = format!("{}/users/{login}/keys?per_page=100", self.api_base);
        let resp = match self
            .http
            .get(&url)
            .header(reqwest::header::ACCEPT, "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2022-11-28")
            .bearer_auth(&self.resolver_token)
            .send()
            .await
        {
            Ok(r) => r,
            Err(e) => {
                warn!(error = %e, user = %login, "failed fetching user SSH keys");
                return Vec::new();
            }
        };

        if !resp.status().is_success() {
            warn!(status = %resp.status(), user = %login, "GitHub user keys endpoint failed");
            return Vec::new();
        }

        let keys: Vec<GitHubSshKey> = match resp.json().await {
            Ok(k) => k,
            Err(e) => {
                warn!(error = %e, user = %login, "failed parsing user SSH keys JSON");
                return Vec::new();
            }
        };

        let mut out = Vec::with_capacity(keys.len());
        for k in keys {
            match PublicKey::from_openssh(&k.key) {
                Ok(pk) => out.push(pk.fingerprint(HashAlg::Sha256).to_string()),
                Err(e) => debug!(error = %e, user = %login, "skipping unsupported SSH key format"),
            }
        }
        out
    }

    pub async fn check_user_repo_access(
        &self,
        login: &str,
        owner: &str,
        repo: &str,
    ) -> Result<RepoAccess> {
        let cache_key = format!(
            "{}:{}/{}",
            login.to_ascii_lowercase(),
            owner.to_ascii_lowercase(),
            repo.to_ascii_lowercase()
        );
        self.perm_cache
            .try_get_with(cache_key, async {
                self.query_collaborator_permission(login, owner, repo).await
            })
            .await
            .map_err(|e| anyhow::anyhow!("{e}"))
    }

    async fn query_collaborator_permission(
        &self,
        login: &str,
        owner: &str,
        repo: &str,
    ) -> Result<RepoAccess> {
        let url = format!(
            "{}/repos/{owner}/{repo}/collaborators/{login}/permission",
            self.api_base
        );
        let resp = self
            .http
            .get(&url)
            .header(reqwest::header::ACCEPT, "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2022-11-28")
            .bearer_auth(&self.resolver_token)
            .send()
            .await?;

        match resp.status() {
            StatusCode::OK => {
                let body: GitHubCollaboratorPermission = resp.json().await?;
                let access = match body.permission.as_str() {
                    "admin" | "maintain" | "write" => RepoAccess {
                        can_pull: true,
                        can_push: true,
                    },
                    "read" => RepoAccess {
                        can_pull: true,
                        can_push: false,
                    },
                    _ => RepoAccess {
                        can_pull: false,
                        can_push: false,
                    },
                };
                Ok(access)
            }
            StatusCode::NOT_FOUND | StatusCode::FORBIDDEN => Ok(RepoAccess {
                can_pull: false,
                can_push: false,
            }),
            status => bail!("GitHub permission check returned unexpected status {status}"),
        }
    }
}

#[derive(Clone)]
pub struct SshServerState {
    pub public_url: String,
    pub fallback_https: bool,
    pub token_ttl_secs: u64,
    pub auth_service: AuthService,
    pub token_signer: TokenSigner,
    pub resolver: Arc<GitHubSshResolver>,
}

struct LfsSshServer {
    state: SshServerState,
}

#[derive(Debug, Clone)]
enum ConnAuthState {
    Unauthenticated,
    /// Authenticated via GitHub SSH public key; holds candidate GitHub login(s)
    GitHubUser(Vec<String>),
    /// No matching SSH key; allowed only to receive an unauthenticated HTTPS redirect URL
    FallbackHttps,
}

struct LfsSshHandler {
    state: SshServerState,
    peer: Option<SocketAddr>,
    auth_state: ConnAuthState,
    session_opened: bool,
}

impl RusshServer for LfsSshServer {
    type Handler = LfsSshHandler;

    fn new_client(&mut self, peer_addr: Option<SocketAddr>) -> Self::Handler {
        LfsSshHandler {
            state: self.state.clone(),
            peer: peer_addr,
            auth_state: ConnAuthState::Unauthenticated,
            session_opened: false,
        }
    }

    fn handle_session_error(&mut self, error: <Self::Handler as Handler>::Error) {
        debug!(error = %error, "SSH session closed with error");
    }
}

impl LfsSshHandler {
    fn offered_methods(&self) -> MethodSet {
        if self.state.fallback_https {
            MethodSet::from(&[MethodKind::PublicKey, MethodKind::KeyboardInteractive][..])
        } else {
            MethodSet::from(&[MethodKind::PublicKey][..])
        }
    }
}

impl Handler for LfsSshHandler {
    type Error = russh::Error;

    async fn auth_none(&mut self, _user: &str) -> Result<Auth, Self::Error> {
        // Always reject `none` so OpenSSH proceeds to try all local SSH public keys first.
        Ok(Auth::Reject {
            proceed_with_methods: Some(self.offered_methods()),
            partial_success: false,
        })
    }

    async fn auth_publickey_offered(
        &mut self,
        _user: &str,
        public_key: &PublicKey,
    ) -> Result<Auth, Self::Error> {
        if self.state.resolver.lookup_key(public_key).await.is_some() {
            Ok(Auth::Accept)
        } else {
            Ok(Auth::Reject {
                proceed_with_methods: Some(self.offered_methods()),
                partial_success: false,
            })
        }
    }

    async fn auth_publickey(
        &mut self,
        _user: &str,
        public_key: &PublicKey,
    ) -> Result<Auth, Self::Error> {
        // `russh` only invokes `auth_publickey` after cryptographically verifying the client's
        // signature over the SSH session exchange hash with the corresponding private key.
        if let Some(logins) = self.state.resolver.lookup_key(public_key).await {
            debug!(
                peer = ?self.peer,
                logins = ?logins,
                "SSH public key authenticated"
            );
            self.auth_state = ConnAuthState::GitHubUser(logins);
            Ok(Auth::Accept)
        } else {
            Ok(Auth::Reject {
                proceed_with_methods: Some(self.offered_methods()),
                partial_success: false,
            })
        }
    }

    async fn auth_keyboard_interactive<'a>(
        &'a mut self,
        _user: &str,
        _submethods: &str,
        _response: Option<Response<'a>>,
    ) -> Result<Auth, Self::Error> {
        // Reached only after OpenSSH has tried (and failed/skipped) all local SSH public keys.
        // Accept silently with zero prompts into an unprivileged fallback-only session that
        // emits an unauthenticated HTTPS href so git-lfs triggers standard HTTPS login.
        if self.state.fallback_https {
            debug!(
                peer = ?self.peer,
                "no matching SSH key; entering unprivileged HTTPS fallback session"
            );
            self.auth_state = ConnAuthState::FallbackHttps;
            Ok(Auth::Accept)
        } else {
            Ok(Auth::reject())
        }
    }

    async fn channel_open_session(
        &mut self,
        _channel: Channel<Msg>,
        _session: &mut Session,
    ) -> Result<bool, Self::Error> {
        if self.session_opened {
            return Ok(false);
        }
        self.session_opened = true;
        Ok(true)
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let cmd = String::from_utf8_lossy(data);
        session.channel_success(channel)?;

        let (owner, repo, op) = match parse_lfs_authenticate_command(&cmd) {
            Ok(parsed) => parsed,
            Err(msg) => {
                send_stderr_and_close(session, channel, &format!("{msg}\n"), 1)?;
                return Ok(());
            }
        };

        if let Err(e) = self.state.auth_service.check_repo_allowed(&owner, &repo) {
            send_stderr_and_close(session, channel, &format!("{e}\n"), 1)?;
            return Ok(());
        }

        let href = format!("{}/{owner}/{repo}", self.state.public_url);

        match &self.auth_state {
            ConnAuthState::GitHubUser(logins) => {
                let mut granted_login: Option<String> = None;
                for login in logins {
                    match self
                        .state
                        .resolver
                        .check_user_repo_access(login, &owner, &repo)
                        .await
                    {
                        Ok(access) => {
                            let ok = match op {
                                Operation::Download => access.can_pull,
                                Operation::Upload => access.can_push,
                            };
                            if ok {
                                granted_login = Some(login.clone());
                                break;
                            }
                        }
                        Err(e) => {
                            warn!(error = %e, user = %login, owner = %owner, repo = %repo, "SSH permission check failed");
                        }
                    }
                }

                if let Some(login) = granted_login {
                    let token = self.state.token_signer.issue(
                        &login,
                        &owner,
                        &repo,
                        op,
                        self.state.token_ttl_secs,
                    );
                    let mut hdr = HashMap::new();
                    hdr.insert("Authorization".to_string(), format!("Bearer {token}"));
                    let resp = LfsAuthenticateResponse {
                        href,
                        header: Some(hdr),
                        expires_in: Some(self.state.token_ttl_secs),
                    };
                    let json = serde_json::to_string(&resp).unwrap_or_default() + "\n";
                    info!(
                        user = %login,
                        owner = %owner,
                        repo = %repo,
                        op = ?op,
                        mode = "ssh_key",
                        "issued short-lived LFS session token via SSH"
                    );
                    session.data(channel, CryptoVec::from_slice(json.as_bytes()))?;
                    session.exit_status_request(channel, 0)?;
                    session.eof(channel)?;
                    session.close(channel)?;
                } else {
                    let need = match op {
                        Operation::Download => "read (pull)",
                        Operation::Upload => "write (push)",
                    };
                    let msg = format!(
                        "Permission denied: GitHub user {:?} lacks {need} permission on {owner}/{repo}\n",
                        logins
                    );
                    send_stderr_and_close(session, channel, &msg, 1)?;
                }
            }
            ConnAuthState::FallbackHttps => {
                // Return bare HTTPS href with no Authorization header:
                // git-lfs will contact the HTTPS Batch API, receive 401 + WWW-Authenticate,
                // and prompt via the native Git Credential Manager for a GitHub PAT.
                let resp = LfsAuthenticateResponse {
                    href,
                    header: None,
                    expires_in: None,
                };
                let json = serde_json::to_string(&resp).unwrap_or_default() + "\n";
                info!(
                    owner = %owner,
                    repo = %repo,
                    op = ?op,
                    mode = "fallback_https",
                    "no matching SSH key; redirecting git-lfs to HTTPS authentication"
                );
                session.data(channel, CryptoVec::from_slice(json.as_bytes()))?;
                session.exit_status_request(channel, 0)?;
                session.eof(channel)?;
                session.close(channel)?;
            }
            ConnAuthState::Unauthenticated => {
                send_stderr_and_close(session, channel, "Authentication required\n", 1)?;
            }
        }

        Ok(())
    }
}

fn send_stderr_and_close(
    session: &mut Session,
    channel: ChannelId,
    msg: &str,
    code: u32,
) -> Result<(), russh::Error> {
    // RFC 4254 SSH_EXTENDED_DATA_STDERR = 1
    session.extended_data(channel, 1, CryptoVec::from_slice(msg.as_bytes()))?;
    session.exit_status_request(channel, code)?;
    session.eof(channel)?;
    session.close(channel)?;
    Ok(())
}

/// Parse `git-lfs-authenticate <owner/repo[.git]> <download|upload>`.
/// Handles optional leading `/`, trailing `.git`, and single/double shell quotes.
pub fn parse_lfs_authenticate_command(raw: &str) -> Result<(String, String, Operation), String> {
    let tokens = split_simple_shell_words(raw.trim());
    if tokens.len() != 3 || tokens[0] != "git-lfs-authenticate" {
        return Err(
            "Only 'git-lfs-authenticate <owner>/<repo> <download|upload>' is supported on this SSH endpoint."
                .to_string(),
        );
    }

    let path = tokens[1].trim_matches('/');
    let (owner, raw_repo) = path.split_once('/').ok_or_else(|| {
        format!(
            "Invalid repository path '{}'; expected owner/repo",
            tokens[1]
        )
    })?;
    let repo = raw_repo.strip_suffix(".git").unwrap_or(raw_repo);
    if owner.is_empty() || repo.is_empty() || repo.contains('/') {
        return Err(format!(
            "Invalid repository path '{}'; expected owner/repo",
            tokens[1]
        ));
    }

    let op = match tokens[2].as_str() {
        "download" => Operation::Download,
        "upload" => Operation::Upload,
        other => {
            return Err(format!(
                "Unsupported LFS operation '{other}'; expected download or upload"
            ))
        }
    };

    Ok((owner.to_string(), repo.to_string(), op))
}

fn split_simple_shell_words(input: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut current = String::new();
    let mut quote: Option<char> = None;

    for ch in input.chars() {
        match quote {
            Some(q) if ch == q => quote = None,
            Some(_) => current.push(ch),
            None if ch == '\'' || ch == '"' => quote = Some(ch),
            None if ch.is_whitespace() => {
                if !current.is_empty() {
                    words.push(std::mem::take(&mut current));
                }
            }
            None => current.push(ch),
        }
    }
    if !current.is_empty() {
        words.push(current);
    }
    words
}

/// Load a persistent Ed25519 SSH host key from disk, or generate and save one on first boot.
pub fn load_or_create_host_key(path: &Path) -> Result<PrivateKey> {
    if path.exists() {
        let key = russh::keys::load_secret_key(path, None)
            .with_context(|| format!("failed to load SSH host key from {}", path.display()))?;
        return Ok(key);
    }

    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).with_context(|| {
                format!(
                    "failed to create directory for SSH host key: {}",
                    parent.display()
                )
            })?;
        }
    }

    let key = PrivateKey::random(&mut ssh_key::rand_core::OsRng, Algorithm::Ed25519)
        .context("failed to generate Ed25519 SSH host key")?;
    let pem = key
        .to_openssh(LineEnding::LF)
        .context("failed to encode Ed25519 SSH host key")?;
    std::fs::write(path, pem.as_bytes())
        .with_context(|| format!("failed to write SSH host key to {}", path.display()))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }

    info!(path = %path.display(), "generated and persisted new Ed25519 SSH host key");
    Ok(key)
}

pub async fn run_ssh_server(
    ssh_cfg: SshConfig,
    state: SshServerState,
    shutdown: impl std::future::Future<Output = ()>,
) -> Result<()> {
    let host_key = load_or_create_host_key(&ssh_cfg.host_key_path)?;
    let fp = host_key.public_key().fingerprint(HashAlg::Sha256);

    let methods = if ssh_cfg.fallback_https {
        MethodSet::from(&[MethodKind::PublicKey, MethodKind::KeyboardInteractive][..])
    } else {
        MethodSet::from(&[MethodKind::PublicKey][..])
    };

    let config = Arc::new(russh::server::Config {
        methods,
        auth_rejection_time: Duration::from_millis(50),
        auth_rejection_time_initial: Some(Duration::from_millis(0)),
        max_auth_attempts: 20,
        inactivity_timeout: Some(Duration::from_secs(30)),
        nodelay: true,
        keys: vec![host_key],
        ..Default::default()
    });

    let listener = TcpListener::bind(ssh_cfg.bind)
        .await
        .with_context(|| format!("failed to bind SSH listener on {}", ssh_cfg.bind))?;

    info!(
        bind = %ssh_cfg.bind,
        host_key_fingerprint = %fp,
        fallback_https = ssh_cfg.fallback_https,
        public_url = %state.public_url,
        "git-lfs-oss SSH authenticator listening"
    );

    let mut server = LfsSshServer { state };
    let running = server.run_on_socket(config, &listener);
    let handle = running.handle();

    tokio::select! {
        res = running => {
            res.context("SSH server exited unexpectedly")?;
        }
        _ = shutdown => {
            handle.shutdown("server shutting down".to_string());
        }
    }

    info!("git-lfs-oss SSH authenticator shut down cleanly");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_standard_and_quoted_git_lfs_authenticate_commands() {
        let (o, r, op) =
            parse_lfs_authenticate_command("git-lfs-authenticate /example-org/demo download")
                .unwrap();
        assert_eq!(o, "example-org");
        assert_eq!(r, "demo");
        assert_eq!(op, Operation::Download);

        let (o2, r2, op2) =
            parse_lfs_authenticate_command("git-lfs-authenticate '/example-org/demo.git' upload")
                .unwrap();
        assert_eq!(o2, "example-org");
        assert_eq!(r2, "demo");
        assert_eq!(op2, Operation::Upload);

        assert!(parse_lfs_authenticate_command("ls -la").is_err());
        assert!(parse_lfs_authenticate_command("git-lfs-authenticate /a/b/c download").is_err());
        assert!(parse_lfs_authenticate_command("git-lfs-authenticate /a/b delete").is_err());
    }
}
