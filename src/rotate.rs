use crate::auth::AuthService;
use crate::config::AutoRotateConfig;
use anyhow::{bail, Context, Result};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use chrono::Utc;
use rand::rngs::OsRng;
use rand::RngCore;
use reqwest::{Client, StatusCode};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{watch, Mutex};
use tracing::{debug, info, warn};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RotationStateFile {
    pub repos: BTreeMap<String, RepoRotationState>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RepoRotationState {
    pub active_token: String,
    pub members: BTreeSet<String>,
    pub last_checked_unix: i64,
    #[serde(default)]
    pub last_rotated_unix: Option<i64>,
    #[serde(default)]
    pub pending_sync: bool,
}

#[derive(Debug, Deserialize)]
struct GitHubUser {
    login: String,
}

#[derive(Debug, Deserialize)]
struct GitHubBranch {
    name: String,
}

#[derive(Debug, Deserialize)]
struct GitHubContentFile {
    sha: String,
    content: Option<String>,
    encoding: Option<String>,
}

#[derive(Debug, Serialize)]
struct UpdateContentRequest<'a> {
    message: &'a str,
    content: String,
    branch: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    sha: Option<&'a str>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct MembershipDiff {
    pub removed: Vec<String>,
    pub added: Vec<String>,
}

pub struct RepoTokenRotator {
    api_base: String,
    public_url: String,
    config: AutoRotateConfig,
    bootstrap_tokens: BTreeMap<String, String>,
    auth: AuthService,
    http: Client,
    state: Mutex<RotationStateFile>,
}

impl RepoTokenRotator {
    pub fn new(
        api_base: String,
        public_url: String,
        config: AutoRotateConfig,
        bootstrap_tokens: BTreeMap<String, String>,
        auth: AuthService,
    ) -> Result<Self> {
        let http = Client::builder()
            .pool_max_idle_per_host(16)
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(20))
            .user_agent(concat!("git-lfs-oss/", env!("CARGO_PKG_VERSION")))
            .build()
            .context("failed to build auto-rotation HTTP client")?;

        let state = load_state_file(&config.state_path)?;

        // Seed AuthService BEFORE HTTP server starts accepting requests so rotated tokens
        // survive restarts seamlessly and bootstrap tokens work during initial baseline fetch.
        for (owner, repo) in &config.repos {
            let repo_key = canonical_repo_key(owner, repo);
            if let Some(saved) = state.repos.get(&repo_key) {
                let grace = None;
                auth.set_dynamic_path_token(&repo_key, saved.active_token.clone(), grace);
            } else if let Some(bootstrap) = bootstrap_tokens.get(&repo_key) {
                auth.set_dynamic_path_token(&repo_key, bootstrap.clone(), None);
            }
        }

        Ok(Self {
            api_base: api_base.trim_end_matches('/').to_string(),
            public_url: public_url.trim_end_matches('/').to_string(),
            config,
            bootstrap_tokens,
            auth,
            http,
            state: Mutex::new(state),
        })
    }

    pub fn spawn_background_loop(self: &Arc<Self>, mut shutdown_rx: watch::Receiver<bool>) {
        let rotator = Arc::clone(self);
        let interval = Duration::from_secs(rotator.config.interval_secs.max(60));
        tokio::spawn(async move {
            rotator.reconcile_all().await;

            let mut ticker = tokio::time::interval(interval);
            ticker.tick().await;
            loop {
                tokio::select! {
                    _ = ticker.tick() => {
                        rotator.reconcile_all().await;
                    }
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            debug!("auto-rotation background task shutting down");
                            break;
                        }
                    }
                }
            }
        });
    }

    pub async fn reconcile_all(&self) {
        for (owner, repo) in &self.config.repos {
            if let Err(e) = self.reconcile_repo(owner, repo).await {
                warn!(
                    owner = %owner,
                    repo = %repo,
                    error = %e,
                    "auto-rotation check failed; will retry on next interval"
                );
            }
        }
    }

    async fn reconcile_repo(&self, owner: &str, repo: &str) -> Result<()> {
        let repo_key = canonical_repo_key(owner, repo);
        let current_members = self.fetch_repo_collaborators(owner, repo).await?;
        if current_members.is_empty() {
            bail!(
                "refusing to evaluate rotation for {repo_key}: GitHub returned 0 collaborators (possible API/permission issue)"
            );
        }

        let now = Utc::now().timestamp();
        let mut guard = self.state.lock().await;

        if let Some(existing) = guard.repos.get(&repo_key).cloned() {
            let diff = diff_membership(&existing.members, &current_members);

            if !diff.removed.is_empty() {
                info!(
                    owner = %owner,
                    repo = %repo,
                    removed = ?diff.removed,
                    remaining = current_members.len(),
                    "collaborator removal detected; rotating repository LFS path token"
                );

                let old_token = existing.active_token;
                let new_token = generate_random_hex_token();

                // Activate new token immediately while keeping old token alive during branch sync
                self.auth.set_dynamic_path_token(
                    &repo_key,
                    new_token.clone(),
                    Some((old_token.clone(), None)),
                );

                let mut next_state = RepoRotationState {
                    active_token: new_token.clone(),
                    members: current_members,
                    last_checked_unix: now,
                    last_rotated_unix: Some(now),
                    pending_sync: true,
                };
                guard.repos.insert(repo_key.clone(), next_state.clone());
                save_state_atomic(&self.config.state_path, &guard)?;

                match self
                    .sync_lfsconfig_all_branches(owner, repo, &new_token)
                    .await
                {
                    Ok(stats) => {
                        next_state.pending_sync = false;
                        guard.repos.insert(repo_key.clone(), next_state);
                        save_state_atomic(&self.config.state_path, &guard)?;

                        let grace = if self.config.grace_secs > 0 {
                            Some((
                                old_token,
                                Some(Instant::now() + Duration::from_secs(self.config.grace_secs)),
                            ))
                        } else {
                            None
                        };
                        self.auth
                            .set_dynamic_path_token(&repo_key, new_token, grace);

                        info!(
                            owner = %owner,
                            repo = %repo,
                            updated_branches = stats.updated,
                            skipped_branches = stats.skipped,
                            grace_secs = self.config.grace_secs,
                            "automatic LFS path token rotation synced across all branches"
                        );
                    }
                    Err(e) => {
                        warn!(
                            owner = %owner,
                            repo = %repo,
                            error = %e,
                            "branch .lfsconfig sync incomplete after token rotation; keeping previous token until retry succeeds"
                        );
                    }
                }
                return Ok(());
            }

            if existing.pending_sync {
                info!(
                    owner = %owner,
                    repo = %repo,
                    "retrying pending .lfsconfig sync across all branches"
                );
                let mut next_state = existing.clone();
                if !diff.added.is_empty() {
                    next_state.members = current_members;
                }
                next_state.last_checked_unix = now;

                match self
                    .sync_lfsconfig_all_branches(owner, repo, &next_state.active_token)
                    .await
                {
                    Ok(stats) => {
                        next_state.pending_sync = false;
                        let active = next_state.active_token.clone();
                        guard.repos.insert(repo_key.clone(), next_state);
                        save_state_atomic(&self.config.state_path, &guard)?;
                        // Drop any unbounded grace token now that all branches are synced
                        self.auth.set_dynamic_path_token(&repo_key, active, None);
                        info!(
                            owner = %owner,
                            repo = %repo,
                            updated_branches = stats.updated,
                            skipped_branches = stats.skipped,
                            "completed previously pending .lfsconfig sync"
                        );
                    }
                    Err(e) => {
                        warn!(
                            owner = %owner,
                            repo = %repo,
                            error = %e,
                            "pending .lfsconfig sync retry failed"
                        );
                    }
                }
                return Ok(());
            }

            if !diff.added.is_empty() {
                info!(
                    owner = %owner,
                    repo = %repo,
                    added = ?diff.added,
                    total_members = current_members.len(),
                    "recorded new repository collaborator(s); no token rotation required"
                );
                let mut next_state = existing;
                next_state.members = current_members;
                next_state.last_checked_unix = now;
                guard.repos.insert(repo_key, next_state);
                save_state_atomic(&self.config.state_path, &guard)?;
            } else {
                debug!(
                    owner = %owner,
                    repo = %repo,
                    members = current_members.len(),
                    "collaborator membership unchanged"
                );
            }
            return Ok(());
        }

        // First-time baseline initialization for this repository
        if let Some(bootstrap) = self.bootstrap_tokens.get(&repo_key).cloned() {
            self.auth
                .set_dynamic_path_token(&repo_key, bootstrap.clone(), None);
            let initial = RepoRotationState {
                active_token: bootstrap,
                members: current_members.clone(),
                last_checked_unix: now,
                last_rotated_unix: None,
                pending_sync: false,
            };
            guard.repos.insert(repo_key, initial);
            save_state_atomic(&self.config.state_path, &guard)?;
            info!(
                owner = %owner,
                repo = %repo,
                members = current_members.len(),
                "initialized auto-rotation baseline from bootstrap REPO_PATH_TOKENS"
            );
        } else {
            let new_token = generate_random_hex_token();
            self.auth
                .set_dynamic_path_token(&repo_key, new_token.clone(), None);
            let mut initial = RepoRotationState {
                active_token: new_token.clone(),
                members: current_members.clone(),
                last_checked_unix: now,
                last_rotated_unix: Some(now),
                pending_sync: true,
            };
            guard.repos.insert(repo_key.clone(), initial.clone());
            save_state_atomic(&self.config.state_path, &guard)?;

            let stats = self
                .sync_lfsconfig_all_branches(owner, repo, &new_token)
                .await?;
            initial.pending_sync = false;
            guard.repos.insert(repo_key, initial);
            save_state_atomic(&self.config.state_path, &guard)?;
            info!(
                owner = %owner,
                repo = %repo,
                members = current_members.len(),
                updated_branches = stats.updated,
                skipped_branches = stats.skipped,
                "generated initial auto-managed LFS path token and synced all branches"
            );
        }

        Ok(())
    }

    async fn fetch_repo_collaborators(&self, owner: &str, repo: &str) -> Result<BTreeSet<String>> {
        let mut members = BTreeSet::new();
        for page in 1..=20 {
            let url = format!(
                "{}/repos/{owner}/{repo}/collaborators?affiliation=all&per_page=100&page={page}",
                self.api_base
            );
            let resp = self
                .http
                .get(&url)
                .header(reqwest::header::ACCEPT, "application/vnd.github+json")
                .header("X-GitHub-Api-Version", "2022-11-28")
                .bearer_auth(&self.config.github_token)
                .send()
                .await
                .with_context(|| format!("failed to list collaborators for {owner}/{repo}"))?;

            if !resp.status().is_success() {
                bail!(
                    "GitHub collaborators API for {owner}/{repo} returned {}",
                    resp.status()
                );
            }

            let batch: Vec<GitHubUser> = resp.json().await?;
            let count = batch.len();
            for u in batch {
                let login = u.login.trim().to_ascii_lowercase();
                if !login.is_empty() {
                    members.insert(login);
                }
            }
            if count < 100 {
                break;
            }
        }
        Ok(members)
    }

    async fn fetch_repo_branches(&self, owner: &str, repo: &str) -> Result<Vec<String>> {
        let mut branches = Vec::new();
        for page in 1..=20 {
            let url = format!(
                "{}/repos/{owner}/{repo}/branches?per_page=100&page={page}",
                self.api_base
            );
            let resp = self
                .http
                .get(&url)
                .header(reqwest::header::ACCEPT, "application/vnd.github+json")
                .header("X-GitHub-Api-Version", "2022-11-28")
                .bearer_auth(&self.config.github_token)
                .send()
                .await
                .with_context(|| format!("failed to list branches for {owner}/{repo}"))?;

            if !resp.status().is_success() {
                bail!(
                    "GitHub branches API for {owner}/{repo} returned {}",
                    resp.status()
                );
            }

            let batch: Vec<GitHubBranch> = resp.json().await?;
            let count = batch.len();
            branches.extend(batch.into_iter().map(|b| b.name));
            if count < 100 {
                break;
            }
        }
        Ok(branches)
    }

    async fn sync_lfsconfig_all_branches(
        &self,
        owner: &str,
        repo: &str,
        new_token: &str,
    ) -> Result<BranchSyncStats> {
        let branches = self.fetch_repo_branches(owner, repo).await?;
        let target_url = format!("{}/k/{new_token}/{owner}/{repo}", self.public_url);
        let mut stats = BranchSyncStats::default();
        let mut failed: Vec<String> = Vec::new();

        for branch in branches {
            match self
                .update_branch_lfsconfig(owner, repo, &branch, &target_url)
                .await
            {
                Ok(true) => stats.updated += 1,
                Ok(false) => stats.skipped += 1,
                Err(e) => {
                    warn!(
                        owner = %owner,
                        repo = %repo,
                        branch = %branch,
                        error = %e,
                        "failed to update .lfsconfig on branch"
                    );
                    failed.push(branch);
                }
            }
        }

        if !failed.is_empty() {
            bail!(
                "failed to sync .lfsconfig on {} branch(es): {}",
                failed.len(),
                failed.join(", ")
            );
        }

        Ok(stats)
    }

    /// Update `.lfsconfig` on a single branch. Returns `Ok(true)` if committed, `Ok(false)` if already up to date.
    async fn update_branch_lfsconfig(
        &self,
        owner: &str,
        repo: &str,
        branch: &str,
        target_url: &str,
    ) -> Result<bool> {
        let get_url = format!("{}/repos/{owner}/{repo}/contents/.lfsconfig", self.api_base);

        for attempt in 0..2 {
            let get_resp = self
                .http
                .get(&get_url)
                .query(&[("ref", branch)])
                .header(reqwest::header::ACCEPT, "application/vnd.github+json")
                .header("X-GitHub-Api-Version", "2022-11-28")
                .bearer_auth(&self.config.github_token)
                .send()
                .await?;

            let (existing_sha, existing_text) = match get_resp.status() {
                StatusCode::OK => {
                    let file: GitHubContentFile = get_resp.json().await?;
                    let decoded = match (file.encoding.as_deref(), file.content.as_deref()) {
                        (Some("base64"), Some(b64)) => {
                            let clean: String =
                                b64.chars().filter(|c| !c.is_whitespace()).collect();
                            let bytes = BASE64
                                .decode(clean)
                                .context("failed to base64-decode .lfsconfig from GitHub")?;
                            Some(String::from_utf8_lossy(&bytes).into_owned())
                        }
                        _ => None,
                    };
                    (Some(file.sha), decoded)
                }
                StatusCode::NOT_FOUND => (None, None),
                status => bail!("GET .lfsconfig on branch '{branch}' returned {status}"),
            };

            let rendered = render_lfsconfig(existing_text.as_deref(), target_url);
            if existing_text.as_deref() == Some(rendered.as_str()) {
                return Ok(false);
            }

            let body = UpdateContentRequest {
                message:
                    "chore(lfs): auto-rotate repository LFS access token after membership change",
                content: BASE64.encode(rendered.as_bytes()),
                branch,
                sha: existing_sha.as_deref(),
            };

            let put_resp = self
                .http
                .put(&get_url)
                .header(reqwest::header::ACCEPT, "application/vnd.github+json")
                .header("X-GitHub-Api-Version", "2022-11-28")
                .bearer_auth(&self.config.github_token)
                .json(&body)
                .send()
                .await?;

            match put_resp.status() {
                StatusCode::OK | StatusCode::CREATED => return Ok(true),
                StatusCode::CONFLICT if attempt == 0 => {
                    debug!(
                        branch = %branch,
                        "409 conflict updating .lfsconfig; refreshing SHA and retrying once"
                    );
                    continue;
                }
                status => {
                    let detail = put_resp.text().await.unwrap_or_default();
                    bail!(
                        "PUT .lfsconfig on branch '{branch}' returned {status}: {}",
                        detail.chars().take(200).collect::<String>()
                    );
                }
            }
        }

        bail!("failed to update .lfsconfig on branch '{branch}' after retry")
    }
}

#[derive(Debug, Default)]
struct BranchSyncStats {
    updated: usize,
    skipped: usize,
}

pub fn canonical_repo_key(owner: &str, repo: &str) -> String {
    format!(
        "{}/{}",
        owner.trim().to_ascii_lowercase(),
        repo.trim().trim_end_matches(".git").to_ascii_lowercase()
    )
}

pub fn diff_membership(previous: &BTreeSet<String>, current: &BTreeSet<String>) -> MembershipDiff {
    let removed = previous.difference(current).cloned().collect();
    let added = current.difference(previous).cloned().collect();
    MembershipDiff { removed, added }
}

pub fn generate_random_hex_token() -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}

/// Produce updated `.lfsconfig` content pointing `[lfs] url` at `target_url`,
/// preserving any unrelated settings already present in `.lfsconfig`.
pub fn render_lfsconfig(existing: Option<&str>, target_url: &str) -> String {
    let Some(content) = existing else {
        return format!("[lfs]\n    url = {target_url}\n");
    };

    let mut out = Vec::new();
    let mut in_lfs_section = false;
    let mut replaced_url = false;
    let mut saw_lfs_section = false;

    for raw_line in content.lines() {
        let trimmed = raw_line.trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            if in_lfs_section && !replaced_url {
                out.push(format!("    url = {target_url}"));
                replaced_url = true;
            }
            in_lfs_section = trimmed.eq_ignore_ascii_case("[lfs]");
            if in_lfs_section {
                saw_lfs_section = true;
            }
            out.push(raw_line.to_string());
            continue;
        }

        if in_lfs_section {
            if let Some((key, _)) = trimmed.split_once('=') {
                if key.trim().eq_ignore_ascii_case("url") {
                    if !replaced_url {
                        out.push(format!("    url = {target_url}"));
                        replaced_url = true;
                    }
                    continue;
                }
            }
        }

        out.push(raw_line.to_string());
    }

    if in_lfs_section && !replaced_url {
        out.push(format!("    url = {target_url}"));
    }

    if !saw_lfs_section {
        if !out.is_empty() && !out.last().map(|s| s.is_empty()).unwrap_or(true) {
            out.push(String::new());
        }
        out.push("[lfs]".to_string());
        out.push(format!("    url = {target_url}"));
    }

    let mut joined = out.join("\n");
    if !joined.ends_with('\n') {
        joined.push('\n');
    }
    joined
}

pub fn load_state_file(path: &Path) -> Result<RotationStateFile> {
    if !path.exists() {
        return Ok(RotationStateFile::default());
    }
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("failed reading rotation state file {}", path.display()))?;
    let parsed: RotationStateFile = serde_json::from_str(&raw)
        .with_context(|| format!("failed parsing rotation state JSON {}", path.display()))?;
    Ok(parsed)
}

pub fn save_state_atomic(path: &Path, state: &RotationStateFile) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).with_context(|| {
                format!(
                    "failed creating directory for rotation state {}",
                    parent.display()
                )
            })?;
        }
    }

    let tmp_path: PathBuf = {
        let mut p = path.as_os_str().to_os_string();
        p.push(".tmp");
        PathBuf::from(p)
    };
    let json = serde_json::to_vec_pretty(state)?;
    std::fs::write(&tmp_path, &json)
        .with_context(|| format!("failed writing temp rotation state {}", tmp_path.display()))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&tmp_path, std::fs::Permissions::from_mode(0o600));
    }

    std::fs::rename(&tmp_path, path).with_context(|| {
        format!(
            "failed atomically replacing rotation state {}",
            path.display()
        )
    })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn diff_membership_detects_removals_and_additions() {
        let prev: BTreeSet<String> = ["alice", "bob", "carol"]
            .into_iter()
            .map(String::from)
            .collect();
        let after_add: BTreeSet<String> = ["alice", "bob", "carol", "dave"]
            .into_iter()
            .map(String::from)
            .collect();
        let d_add = diff_membership(&prev, &after_add);
        assert!(d_add.removed.is_empty());
        assert_eq!(d_add.added, vec!["dave"]);

        let after_remove: BTreeSet<String> = ["alice", "carol", "dave"]
            .into_iter()
            .map(String::from)
            .collect();
        let d_rem = diff_membership(&after_add, &after_remove);
        assert_eq!(d_rem.removed, vec!["bob"]);
        assert!(d_rem.added.is_empty());
    }

    #[test]
    fn render_lfsconfig_replaces_url_and_preserves_other_settings() {
        let target = "https://lfs.example.com/k/new_token_12345678/org/repo";
        assert_eq!(
            render_lfsconfig(None, target),
            "[lfs]\n    url = https://lfs.example.com/k/new_token_12345678/org/repo\n"
        );

        let existing = "[lfs]\n    url = https://lfs.example.com/k/old_token/org/repo\n    locksverify = false\n[other]\n    foo = bar\n";
        let updated = render_lfsconfig(Some(existing), target);
        assert_eq!(
            updated,
            "[lfs]\n    url = https://lfs.example.com/k/new_token_12345678/org/repo\n    locksverify = false\n[other]\n    foo = bar\n"
        );
        // Idempotent on second call
        assert_eq!(render_lfsconfig(Some(&updated), target), updated);
    }

    #[test]
    fn generate_random_hex_token_has_expected_length_and_entropy() {
        let t1 = generate_random_hex_token();
        let t2 = generate_random_hex_token();
        assert_eq!(t1.len(), 64);
        assert_eq!(t2.len(), 64);
        assert!(t1.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
        assert_ne!(t1, t2);
    }

    #[test]
    fn state_file_round_trips_atomically() {
        let dir = std::env::temp_dir().join(format!(
            "git-lfs-oss-rotate-test-{}",
            generate_random_hex_token()
        ));
        let path = dir.join("state.json");
        let mut st = RotationStateFile::default();
        st.repos.insert(
            "example-org/demo".to_string(),
            RepoRotationState {
                active_token: "a".repeat(64),
                members: ["alice".to_string(), "bob".to_string()]
                    .into_iter()
                    .collect(),
                last_checked_unix: 1_700_000_000,
                last_rotated_unix: Some(1_700_000_000),
                pending_sync: false,
            },
        );
        save_state_atomic(&path, &st).unwrap();
        let loaded = load_state_file(&path).unwrap();
        let entry = loaded.repos.get("example-org/demo").unwrap();
        assert_eq!(entry.active_token, "a".repeat(64));
        assert_eq!(entry.members.len(), 2);
        assert!(!entry.pending_sync);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn end_to_end_auto_rotates_on_collaborator_removal_and_persists_across_restart() {
        use crate::auth::Operation;
        use crate::config::{AuthConfig, RepoPathToken};
        use crate::token::TokenSigner;
        use axum::extract::{Query, State as AxumState};
        use axum::routing::get;
        use axum::{Json, Router};
        use std::collections::HashMap;
        use std::sync::RwLock;

        #[derive(Default)]
        struct MockGitHub {
            members: RwLock<Vec<String>>,
            /// branch -> (sha, decoded content)
            lfsconfigs: RwLock<HashMap<String, (String, String)>>,
            put_count: RwLock<usize>,
        }

        let bootstrap_tok = "0".repeat(64);
        let initial_lfs = format!(
            "[lfs]\n    url = https://lfs.example.com/k/{bootstrap_tok}/example-org/demo\n"
        );
        let mock = Arc::new(MockGitHub::default());
        *mock.members.write().unwrap() = vec!["alice".to_string(), "bob".to_string()];
        {
            let mut m = mock.lfsconfigs.write().unwrap();
            m.insert(
                "main".to_string(),
                ("sha_main_1".to_string(), initial_lfs.clone()),
            );
            m.insert(
                "release".to_string(),
                ("sha_rel_1".to_string(), initial_lfs.clone()),
            );
        }

        let app = Router::new()
            .route(
                "/repos/example-org/demo/collaborators",
                get(|AxumState(m): AxumState<Arc<MockGitHub>>| async move {
                    let list: Vec<serde_json::Value> = m
                        .members
                        .read()
                        .unwrap()
                        .iter()
                        .map(|u| serde_json::json!({ "login": u }))
                        .collect();
                    Json(list)
                }),
            )
            .route(
                "/repos/example-org/demo/branches",
                get(|AxumState(m): AxumState<Arc<MockGitHub>>| async move {
                    let list: Vec<serde_json::Value> = m
                        .lfsconfigs
                        .read()
                        .unwrap()
                        .keys()
                        .map(|b| serde_json::json!({ "name": b }))
                        .collect();
                    Json(list)
                }),
            )
            .route(
                "/repos/example-org/demo/contents/.lfsconfig",
                get(
                    |AxumState(m): AxumState<Arc<MockGitHub>>,
                     Query(q): Query<HashMap<String, String>>| async move {
                        let branch = q.get("ref").cloned().unwrap_or_default();
                        let guard = m.lfsconfigs.read().unwrap();
                        if let Some((sha, content)) = guard.get(&branch) {
                            (
                                StatusCode::OK,
                                Json(serde_json::json!({
                                    "sha": sha,
                                    "encoding": "base64",
                                    "content": BASE64.encode(content.as_bytes()),
                                })),
                            )
                        } else {
                            (StatusCode::NOT_FOUND, Json(serde_json::json!({})))
                        }
                    },
                )
                .put(
                    |AxumState(m): AxumState<Arc<MockGitHub>>,
                     Json(body): Json<serde_json::Value>| async move {
                        let branch = body["branch"].as_str().unwrap().to_string();
                        let decoded = String::from_utf8(
                            BASE64.decode(body["content"].as_str().unwrap()).unwrap(),
                        )
                        .unwrap();
                        let mut guard = m.lfsconfigs.write().unwrap();
                        let new_sha = format!("sha_{branch}_rotated");
                        guard.insert(branch, (new_sha, decoded));
                        *m.put_count.write().unwrap() += 1;
                        (StatusCode::OK, Json(serde_json::json!({ "ok": true })))
                    },
                ),
            )
            .with_state(Arc::clone(&mock));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let tmp_dir = std::env::temp_dir().join(format!(
            "git-lfs-oss-e2e-rotate-{}",
            generate_random_hex_token()
        ));
        let state_path = tmp_dir.join("rotation.json");

        let auth_cfg = AuthConfig {
            github_api_base_url: format!("http://{addr}"),
            allowed_orgs: ["example-org".to_string()].into_iter().collect(),
            allowed_repos: Default::default(),
            cache_ttl_secs: 60,
            static_read_tokens: vec![],
            static_write_tokens: vec![],
            repo_path_tokens: vec![RepoPathToken {
                repo_key: "example-org/demo".to_string(),
                token: bootstrap_tok.clone(),
                allow_upload: true,
            }],
        };
        let auth = AuthService::new(auth_cfg.clone(), TokenSigner::new(None)).unwrap();
        let mut bootstrap = BTreeMap::new();
        bootstrap.insert("example-org/demo".to_string(), bootstrap_tok.clone());

        let rot_cfg = AutoRotateConfig {
            repos: vec![("example-org".to_string(), "demo".to_string())],
            github_token: "test-gh-token".to_string(),
            state_path: state_path.clone(),
            interval_secs: 60,
            grace_secs: 0, // immediate revocation for deterministic test
        };

        let rotator = RepoTokenRotator::new(
            format!("http://{addr}"),
            "https://lfs.example.com".to_string(),
            rot_cfg.clone(),
            bootstrap.clone(),
            auth.clone(),
        )
        .unwrap();

        // 1. Initial baseline sync: no rotation, no commits, bootstrap token valid
        rotator.reconcile_all().await;
        assert_eq!(*mock.put_count.read().unwrap(), 0);
        assert!(auth
            .authorize_path_token(&bootstrap_tok, "example-org", "demo", Operation::Upload)
            .is_ok());

        // 2. Member added ("carol"): baseline updated, STILL no rotation and no commits
        mock.members.write().unwrap().push("carol".to_string());
        rotator.reconcile_all().await;
        assert_eq!(*mock.put_count.read().unwrap(), 0);
        assert!(auth
            .authorize_path_token(&bootstrap_tok, "example-org", "demo", Operation::Download)
            .is_ok());

        // 3. Member removed ("bob"): triggers automatic rotation + sync of BOTH branches + revocation!
        mock.members.write().unwrap().retain(|u| u != "bob");
        rotator.reconcile_all().await;
        assert_eq!(*mock.put_count.read().unwrap(), 2);

        // Old bootstrap token is now strictly rejected (403)
        assert!(auth
            .authorize_path_token(&bootstrap_tok, "example-org", "demo", Operation::Download)
            .is_err());

        // Both branches' .lfsconfig contain the same brand-new rotated token
        let persisted = load_state_file(&state_path).unwrap();
        let rotated_tok = persisted
            .repos
            .get("example-org/demo")
            .unwrap()
            .active_token
            .clone();
        assert_ne!(rotated_tok, bootstrap_tok);
        assert_eq!(rotated_tok.len(), 64);
        assert!(
            !persisted
                .repos
                .get("example-org/demo")
                .unwrap()
                .pending_sync
        );

        let expected_url = format!("https://lfs.example.com/k/{rotated_tok}/example-org/demo");
        for b in ["main", "release"] {
            let content = &mock.lfsconfigs.read().unwrap()[b].1;
            assert!(content.contains(&expected_url), "branch {b} not updated");
        }
        assert!(auth
            .authorize_path_token(&rotated_tok, "example-org", "demo", Operation::Upload)
            .is_ok());

        // 4. Simulated container restart: loads persisted rotated token, rejects old .env bootstrap token
        let auth2 = AuthService::new(auth_cfg, TokenSigner::new(None)).unwrap();
        let _rotator2 = RepoTokenRotator::new(
            format!("http://{addr}"),
            "https://lfs.example.com".to_string(),
            rot_cfg,
            bootstrap,
            auth2.clone(),
        )
        .unwrap();
        assert!(auth2
            .authorize_path_token(&rotated_tok, "example-org", "demo", Operation::Download)
            .is_ok());
        assert!(auth2
            .authorize_path_token(&bootstrap_tok, "example-org", "demo", Operation::Download)
            .is_err());

        server_task.abort();
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }
}
