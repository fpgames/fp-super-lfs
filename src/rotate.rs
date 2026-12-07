use crate::auth::AuthService;
use crate::config::{AutoRotateConfig, AutoRotatePrMode};
use anyhow::{bail, Context, Result};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use chrono::Utc;
use rand::rngs::OsRng;
use rand::RngCore;
use reqwest::{Client, StatusCode};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{watch, Mutex};
use tracing::{debug, info, warn};

/// Prefix for temporary branches created when rotating `.lfsconfig` via pull requests.
pub const ROTATE_PR_BRANCH_PREFIX: &str = "chore/lfs-rotate/";

const ROTATE_COMMIT_MESSAGE: &str =
    "chore(lfs): auto-rotate repository LFS access token after membership change";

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

#[derive(Debug, Deserialize)]
struct GitHubRefResponse {
    object: GitHubRefObject,
}

#[derive(Debug, Deserialize)]
struct GitHubRefObject {
    sha: String,
}

#[derive(Debug, Serialize)]
struct CreateRefRequest<'a> {
    #[serde(rename = "ref")]
    ref_name: String,
    sha: &'a str,
}

#[derive(Debug, Serialize)]
struct UpdateRefRequest<'a> {
    sha: &'a str,
    force: bool,
}

#[derive(Debug, Deserialize)]
struct GitHubPullRequest {
    number: u64,
    #[serde(default)]
    node_id: String,
}

#[derive(Debug, Serialize)]
struct CreatePullRequest<'a> {
    title: String,
    head: &'a str,
    base: &'a str,
    body: &'a str,
}

#[derive(Debug, Serialize)]
struct MergePullRequest<'a> {
    commit_title: &'a str,
    merge_method: &'a str,
}

#[derive(Debug, Serialize)]
struct GraphQlRequest<'a> {
    query: &'a str,
    variables: serde_json::Value,
}

#[derive(Debug, Deserialize)]
struct GraphQlResponse {
    #[serde(default)]
    errors: Vec<GraphQlError>,
}

#[derive(Debug, Deserialize)]
struct GraphQlError {
    message: String,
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

    fn pending_grace_token(&self, old_token: String) -> Option<(String, Option<Instant>)> {
        if self.config.pending_max_grace_secs == 0 {
            return None;
        }
        let max_secs = self
            .config
            .pending_max_grace_secs
            .max(self.config.grace_secs);
        Some((
            old_token,
            Some(Instant::now() + Duration::from_secs(max_secs)),
        ))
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

                // Activate new token immediately while bounding old-token lifetime during branch sync
                let pending_grace = self.pending_grace_token(old_token.clone());
                self.auth
                    .set_dynamic_path_token(&repo_key, new_token.clone(), pending_grace);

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
                    Ok(stats) if stats.pending_prs.is_empty() => {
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
                            "automatic LFS path token rotation synced across target branches"
                        );
                    }
                    Ok(stats) => {
                        warn!(
                            owner = %owner,
                            repo = %repo,
                            updated_branches = stats.updated,
                            skipped_branches = stats.skipped,
                            pending_prs = ?stats.pending_prs,
                            pending_max_grace_secs = self.config.pending_max_grace_secs,
                            "auto-rotation PR(s) opened and awaiting merge; previous token will expire after pending_max_grace_secs if not merged sooner"
                        );
                    }
                    Err(e) => {
                        warn!(
                            owner = %owner,
                            repo = %repo,
                            error = %e,
                            pending_max_grace_secs = self.config.pending_max_grace_secs,
                            "branch .lfsconfig sync incomplete after token rotation; previous token bounded by pending_max_grace_secs while retrying"
                        );
                    }
                }
                return Ok(());
            }

            if existing.pending_sync {
                info!(
                    owner = %owner,
                    repo = %repo,
                    "retrying pending .lfsconfig sync across target branches"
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
                    Ok(stats) if stats.pending_prs.is_empty() => {
                        next_state.pending_sync = false;
                        let active = next_state.active_token.clone();
                        guard.repos.insert(repo_key.clone(), next_state);
                        save_state_atomic(&self.config.state_path, &guard)?;
                        // Drop any unbounded grace token now that all target branches are synced
                        self.auth.set_dynamic_path_token(&repo_key, active, None);
                        info!(
                            owner = %owner,
                            repo = %repo,
                            updated_branches = stats.updated,
                            skipped_branches = stats.skipped,
                            "completed previously pending .lfsconfig sync"
                        );
                    }
                    Ok(stats) => {
                        guard.repos.insert(repo_key.clone(), next_state);
                        save_state_atomic(&self.config.state_path, &guard)?;
                        info!(
                            owner = %owner,
                            repo = %repo,
                            updated_branches = stats.updated,
                            skipped_branches = stats.skipped,
                            pending_prs = ?stats.pending_prs,
                            "auto-rotation PR(s) still awaiting merge; will check again on next interval"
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
            if stats.pending_prs.is_empty() {
                initial.pending_sync = false;
                guard.repos.insert(repo_key, initial);
                save_state_atomic(&self.config.state_path, &guard)?;
                info!(
                    owner = %owner,
                    repo = %repo,
                    members = current_members.len(),
                    updated_branches = stats.updated,
                    skipped_branches = stats.skipped,
                    "generated initial auto-managed LFS path token and synced target branches"
                );
            } else {
                info!(
                    owner = %owner,
                    repo = %repo,
                    members = current_members.len(),
                    updated_branches = stats.updated,
                    skipped_branches = stats.skipped,
                    pending_prs = ?stats.pending_prs,
                    "generated initial auto-managed LFS path token; PR(s) awaiting merge"
                );
            }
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
        let all_branches = self.fetch_repo_branches(owner, repo).await?;
        let existing_set: BTreeSet<String> = all_branches.iter().cloned().collect();
        let target_branches = self.select_target_branches(owner, repo, &all_branches)?;
        let target_url = format!("{}/k/{new_token}/{owner}/{repo}", self.public_url);
        let mut stats = BranchSyncStats::default();
        let mut failed: Vec<String> = Vec::new();

        for branch in target_branches {
            let pr_branch = rotation_pr_branch_name(&branch);
            let pr_branch_exists = existing_set.contains(&pr_branch);
            match self
                .update_branch_lfsconfig(owner, repo, &branch, &target_url, pr_branch_exists)
                .await
            {
                Ok(BranchSyncOutcome::Updated) => stats.updated += 1,
                Ok(BranchSyncOutcome::Skipped) => stats.skipped += 1,
                Ok(BranchSyncOutcome::PendingPr(pr_number)) => {
                    stats.pending_prs.push((branch, pr_number));
                }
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

    fn select_target_branches(
        &self,
        owner: &str,
        repo: &str,
        all_branches: &[String],
    ) -> Result<Vec<String>> {
        let existing_non_temp: BTreeSet<&str> = all_branches
            .iter()
            .map(String::as_str)
            .filter(|b| !b.starts_with(ROTATE_PR_BRANCH_PREFIX))
            .collect();

        if let Some(allowlist) = self.config.branches.branches_for_repo(owner, repo) {
            let mut matched = Vec::new();
            for wanted in allowlist {
                if existing_non_temp.contains(wanted.as_str()) {
                    matched.push(wanted.clone());
                } else {
                    warn!(
                        owner = %owner,
                        repo = %repo,
                        branch = %wanted,
                        "allowlisted branch in AUTO_ROTATE_BRANCHES does not exist in repository; skipping"
                    );
                }
            }
            if matched.is_empty() {
                bail!(
                    "none of the configured AUTO_ROTATE_BRANCHES ({}) exist in {owner}/{repo}",
                    allowlist.join(", ")
                );
            }
            return Ok(matched);
        }

        Ok(all_branches
            .iter()
            .filter(|b| !b.starts_with(ROTATE_PR_BRANCH_PREFIX))
            .cloned()
            .collect())
    }

    async fn read_lfsconfig(
        &self,
        owner: &str,
        repo: &str,
        branch: &str,
    ) -> Result<(Option<String>, Option<String>)> {
        let get_url = format!("{}/repos/{owner}/{repo}/contents/.lfsconfig", self.api_base);
        let get_resp = self
            .http
            .get(&get_url)
            .query(&[("ref", branch)])
            .header(reqwest::header::ACCEPT, "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2022-11-28")
            .bearer_auth(&self.config.github_token)
            .send()
            .await?;

        match get_resp.status() {
            StatusCode::OK => {
                let file: GitHubContentFile = get_resp.json().await?;
                let decoded = match (file.encoding.as_deref(), file.content.as_deref()) {
                    (Some("base64"), Some(b64)) => {
                        let clean: String = b64.chars().filter(|c| !c.is_whitespace()).collect();
                        let bytes = BASE64
                            .decode(clean)
                            .context("failed to base64-decode .lfsconfig from GitHub")?;
                        Some(String::from_utf8_lossy(&bytes).into_owned())
                    }
                    _ => None,
                };
                Ok((Some(file.sha), decoded))
            }
            StatusCode::NOT_FOUND => Ok((None, None)),
            status => bail!("GET .lfsconfig on branch '{branch}' returned {status}"),
        }
    }

    async fn put_lfsconfig(
        &self,
        owner: &str,
        repo: &str,
        branch: &str,
        rendered: &str,
        existing_sha: Option<&str>,
    ) -> Result<reqwest::Response> {
        let url = format!("{}/repos/{owner}/{repo}/contents/.lfsconfig", self.api_base);
        let body = UpdateContentRequest {
            message: ROTATE_COMMIT_MESSAGE,
            content: BASE64.encode(rendered.as_bytes()),
            branch,
            sha: existing_sha,
        };
        self.http
            .put(&url)
            .header(reqwest::header::ACCEPT, "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2022-11-28")
            .bearer_auth(&self.config.github_token)
            .json(&body)
            .send()
            .await
            .with_context(|| format!("failed PUT .lfsconfig on branch '{branch}'"))
    }

    /// Update `.lfsconfig` on a single branch according to `AUTO_ROTATE_PR_MODE`.
    async fn update_branch_lfsconfig(
        &self,
        owner: &str,
        repo: &str,
        branch: &str,
        target_url: &str,
        pr_branch_exists: bool,
    ) -> Result<BranchSyncOutcome> {
        for attempt in 0..2 {
            let (existing_sha, existing_text) = self.read_lfsconfig(owner, repo, branch).await?;
            let rendered = render_lfsconfig(existing_text.as_deref(), target_url);
            if existing_text.as_deref() == Some(rendered.as_str()) {
                if pr_branch_exists && self.config.pr_mode != AutoRotatePrMode::Never {
                    let pr_branch = rotation_pr_branch_name(branch);
                    self.delete_branch_best_effort(owner, repo, &pr_branch)
                        .await;
                }
                return Ok(BranchSyncOutcome::Skipped);
            }

            if self.config.pr_mode == AutoRotatePrMode::Always {
                return self
                    .sync_branch_via_pr(owner, repo, branch, &rendered)
                    .await;
            }

            let put_resp = self
                .put_lfsconfig(owner, repo, branch, &rendered, existing_sha.as_deref())
                .await?;

            match put_resp.status() {
                StatusCode::OK | StatusCode::CREATED => return Ok(BranchSyncOutcome::Updated),
                StatusCode::CONFLICT if attempt == 0 => {
                    debug!(
                        branch = %branch,
                        "409 conflict updating .lfsconfig; refreshing SHA and retrying once"
                    );
                    continue;
                }
                status => {
                    let detail = put_resp.text().await.unwrap_or_default();
                    let can_fallback_pr = self.config.pr_mode == AutoRotatePrMode::Auto
                        && matches!(
                            status,
                            StatusCode::FORBIDDEN
                                | StatusCode::CONFLICT
                                | StatusCode::UNPROCESSABLE_ENTITY
                        );
                    if can_fallback_pr {
                        info!(
                            owner = %owner,
                            repo = %repo,
                            branch = %branch,
                            status = %status,
                            "direct push to branch rejected; falling back to automatic pull request rotation"
                        );
                        return self
                            .sync_branch_via_pr(owner, repo, branch, &rendered)
                            .await;
                    }
                    bail!(
                        "PUT .lfsconfig on branch '{branch}' returned {status}: {}",
                        detail.chars().take(200).collect::<String>()
                    );
                }
            }
        }

        bail!("failed to update .lfsconfig on branch '{branch}' after retry")
    }

    async fn sync_branch_via_pr(
        &self,
        owner: &str,
        repo: &str,
        base_branch: &str,
        rendered: &str,
    ) -> Result<BranchSyncOutcome> {
        let pr_branch = rotation_pr_branch_name(base_branch);
        let base_sha = self.get_branch_head_sha(owner, repo, base_branch).await?;

        let mut pr_branch_ready = false;
        if let Some(_existing_pr_sha) = self
            .get_branch_head_sha_opt(owner, repo, &pr_branch)
            .await?
        {
            // Keep an existing rotation branch untouched if it already holds the desired `.lfsconfig`
            // so in-progress status checks on an open PR are not reset on retry.
            let (_, pr_text) = self.read_lfsconfig(owner, repo, &pr_branch).await?;
            if pr_text.as_deref() == Some(rendered) {
                pr_branch_ready = true;
            } else {
                self.force_update_branch_ref(owner, repo, &pr_branch, &base_sha)
                    .await?;
            }
        } else {
            self.create_branch_ref(owner, repo, &pr_branch, &base_sha)
                .await?;
        }

        if !pr_branch_ready {
            let (pr_file_sha, pr_text) = self.read_lfsconfig(owner, repo, &pr_branch).await?;
            if pr_text.as_deref() != Some(rendered) {
                let put_resp = self
                    .put_lfsconfig(owner, repo, &pr_branch, rendered, pr_file_sha.as_deref())
                    .await?;
                if !matches!(put_resp.status(), StatusCode::OK | StatusCode::CREATED) {
                    let status = put_resp.status();
                    let detail = put_resp.text().await.unwrap_or_default();
                    bail!(
                        "PUT .lfsconfig on temporary PR branch '{pr_branch}' returned {status}: {}",
                        detail.chars().take(200).collect::<String>()
                    );
                }
            }
        }

        let pr = match self
            .find_open_pull_request(owner, repo, &pr_branch, base_branch)
            .await?
        {
            Some(existing) => existing,
            None => {
                self.create_pull_request(owner, repo, &pr_branch, base_branch)
                    .await?
            }
        };

        if self
            .try_merge_pull_request(owner, repo, pr.number, base_branch)
            .await?
        {
            self.delete_branch_best_effort(owner, repo, &pr_branch)
                .await;
            info!(
                owner = %owner,
                repo = %repo,
                branch = %base_branch,
                pr_number = pr.number,
                "auto-rotation pull request merged and temporary branch cleaned up"
            );
            return Ok(BranchSyncOutcome::Updated);
        }

        if !pr.node_id.is_empty() {
            match self.enable_pr_auto_merge_or_enqueue(&pr.node_id).await {
                Err(e) => {
                    warn!(
                        owner = %owner,
                        repo = %repo,
                        branch = %base_branch,
                        pr_number = pr.number,
                        error = %e,
                        "could not enable GitHub auto-merge or enqueue rotation PR; will re-attempt merge on next interval"
                    );
                }
                Ok(action) => {
                    info!(
                        owner = %owner,
                        repo = %repo,
                        branch = %base_branch,
                        pr_number = pr.number,
                        action,
                        "scheduled GitHub auto-merge/enqueue for rotation pull request"
                    );
                }
            }
        }

        Ok(BranchSyncOutcome::PendingPr(pr.number))
    }

    async fn get_branch_head_sha(&self, owner: &str, repo: &str, branch: &str) -> Result<String> {
        self.get_branch_head_sha_opt(owner, repo, branch)
            .await?
            .with_context(|| format!("branch ref 'heads/{branch}' not found in {owner}/{repo}"))
    }

    async fn get_branch_head_sha_opt(
        &self,
        owner: &str,
        repo: &str,
        branch: &str,
    ) -> Result<Option<String>> {
        let ref_path = encode_git_ref_path(branch);
        let url = format!(
            "{}/repos/{owner}/{repo}/git/ref/heads/{ref_path}",
            self.api_base
        );
        let resp = self
            .http
            .get(&url)
            .header(reqwest::header::ACCEPT, "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2022-11-28")
            .bearer_auth(&self.config.github_token)
            .send()
            .await?;

        match resp.status() {
            StatusCode::OK => {
                let parsed: GitHubRefResponse = resp.json().await?;
                Ok(Some(parsed.object.sha))
            }
            StatusCode::NOT_FOUND => Ok(None),
            status => bail!("GET git ref 'heads/{branch}' returned {status}"),
        }
    }

    async fn create_branch_ref(
        &self,
        owner: &str,
        repo: &str,
        branch: &str,
        sha: &str,
    ) -> Result<()> {
        let url = format!("{}/repos/{owner}/{repo}/git/refs", self.api_base);
        let body = CreateRefRequest {
            ref_name: format!("refs/heads/{branch}"),
            sha,
        };
        let resp = self
            .http
            .post(&url)
            .header(reqwest::header::ACCEPT, "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2022-11-28")
            .bearer_auth(&self.config.github_token)
            .json(&body)
            .send()
            .await?;

        if resp.status().is_success() {
            return Ok(());
        }
        let status = resp.status();
        let detail = resp.text().await.unwrap_or_default();
        bail!(
            "POST git ref 'refs/heads/{branch}' returned {status}: {}",
            detail.chars().take(200).collect::<String>()
        )
    }

    async fn force_update_branch_ref(
        &self,
        owner: &str,
        repo: &str,
        branch: &str,
        sha: &str,
    ) -> Result<()> {
        let ref_path = encode_git_ref_path(branch);
        let url = format!(
            "{}/repos/{owner}/{repo}/git/refs/heads/{ref_path}",
            self.api_base
        );
        let body = UpdateRefRequest { sha, force: true };
        let resp = self
            .http
            .patch(&url)
            .header(reqwest::header::ACCEPT, "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2022-11-28")
            .bearer_auth(&self.config.github_token)
            .json(&body)
            .send()
            .await?;

        if resp.status().is_success() {
            return Ok(());
        }
        let status = resp.status();
        let detail = resp.text().await.unwrap_or_default();
        bail!(
            "PATCH git ref 'heads/{branch}' returned {status}: {}",
            detail.chars().take(200).collect::<String>()
        )
    }

    async fn delete_branch_best_effort(&self, owner: &str, repo: &str, branch: &str) {
        let ref_path = encode_git_ref_path(branch);
        let url = format!(
            "{}/repos/{owner}/{repo}/git/refs/heads/{ref_path}",
            self.api_base
        );
        match self
            .http
            .delete(&url)
            .header(reqwest::header::ACCEPT, "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2022-11-28")
            .bearer_auth(&self.config.github_token)
            .send()
            .await
        {
            Ok(resp) if resp.status().is_success() || resp.status() == StatusCode::NOT_FOUND => {}
            Ok(resp) => {
                debug!(
                    owner = %owner,
                    repo = %repo,
                    branch = %branch,
                    status = %resp.status(),
                    "best-effort cleanup of temporary rotation branch returned non-2xx"
                );
            }
            Err(e) => {
                debug!(
                    owner = %owner,
                    repo = %repo,
                    branch = %branch,
                    error = %e,
                    "best-effort cleanup of temporary rotation branch failed"
                );
            }
        }
    }

    async fn find_open_pull_request(
        &self,
        owner: &str,
        repo: &str,
        head_branch: &str,
        base_branch: &str,
    ) -> Result<Option<GitHubPullRequest>> {
        let url = format!("{}/repos/{owner}/{repo}/pulls", self.api_base);
        let head_filter = format!("{owner}:{head_branch}");
        let resp = self
            .http
            .get(&url)
            .query(&[
                ("state", "open"),
                ("head", head_filter.as_str()),
                ("base", base_branch),
                ("per_page", "10"),
            ])
            .header(reqwest::header::ACCEPT, "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2022-11-28")
            .bearer_auth(&self.config.github_token)
            .send()
            .await?;

        if !resp.status().is_success() {
            bail!(
                "GET open PRs for '{head_branch}' -> '{base_branch}' returned {}",
                resp.status()
            );
        }
        let prs: Vec<GitHubPullRequest> = resp.json().await?;
        Ok(prs.into_iter().next())
    }

    async fn create_pull_request(
        &self,
        owner: &str,
        repo: &str,
        head_branch: &str,
        base_branch: &str,
    ) -> Result<GitHubPullRequest> {
        let url = format!("{}/repos/{owner}/{repo}/pulls", self.api_base);
        let body = CreatePullRequest {
            title: format!("chore(lfs): rotate repository LFS access token ({base_branch})"),
            head: head_branch,
            base: base_branch,
            body: "Automated `.lfsconfig` path-token rotation triggered by repository collaborator change.\n\nNo plaintext secrets are written to logs; the previous token expires automatically once merged or when the configured maximum pending grace period elapses.",
        };
        let resp = self
            .http
            .post(&url)
            .header(reqwest::header::ACCEPT, "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2022-11-28")
            .bearer_auth(&self.config.github_token)
            .json(&body)
            .send()
            .await?;

        match resp.status() {
            StatusCode::CREATED | StatusCode::OK => {
                let pr: GitHubPullRequest = resp.json().await?;
                Ok(pr)
            }
            StatusCode::UNPROCESSABLE_ENTITY => {
                // Handle race where an open PR already exists
                if let Some(existing) = self
                    .find_open_pull_request(owner, repo, head_branch, base_branch)
                    .await?
                {
                    return Ok(existing);
                }
                let detail = resp.text().await.unwrap_or_default();
                bail!(
                    "POST pull request '{head_branch}' -> '{base_branch}' returned 422: {}",
                    detail.chars().take(200).collect::<String>()
                )
            }
            status => {
                let detail = resp.text().await.unwrap_or_default();
                bail!(
                    "POST pull request '{head_branch}' -> '{base_branch}' returned {status}: {}",
                    detail.chars().take(200).collect::<String>()
                )
            }
        }
    }

    /// Attempt to merge an open rotation PR immediately.
    /// Returns `Ok(true)` if merged, `Ok(false)` if blocked by pending checks / merge queue (`405`/`409`).
    async fn try_merge_pull_request(
        &self,
        owner: &str,
        repo: &str,
        pr_number: u64,
        base_branch: &str,
    ) -> Result<bool> {
        let url = format!(
            "{}/repos/{owner}/{repo}/pulls/{pr_number}/merge",
            self.api_base
        );
        let body = MergePullRequest {
            commit_title: ROTATE_COMMIT_MESSAGE,
            merge_method: self.config.pr_merge_method.rest_name(),
        };
        let resp = self
            .http
            .put(&url)
            .header(reqwest::header::ACCEPT, "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2022-11-28")
            .bearer_auth(&self.config.github_token)
            .json(&body)
            .send()
            .await?;

        match resp.status() {
            StatusCode::OK => Ok(true),
            StatusCode::METHOD_NOT_ALLOWED | StatusCode::CONFLICT => {
                let detail = resp.text().await.unwrap_or_default();
                debug!(
                    owner = %owner,
                    repo = %repo,
                    branch = %base_branch,
                    pr_number,
                    detail = %detail.chars().take(200).collect::<String>(),
                    "rotation PR not immediately mergeable (e.g. required checks pending)"
                );
                Ok(false)
            }
            status => {
                let detail = resp.text().await.unwrap_or_default();
                bail!(
                    "PUT merge PR #{pr_number} into '{base_branch}' returned {status}: {}",
                    detail.chars().take(200).collect::<String>()
                )
            }
        }
    }

    async fn run_graphql_mutation(
        &self,
        op_name: &str,
        query: &str,
        variables: serde_json::Value,
    ) -> Result<()> {
        let url = graphql_endpoint(&self.api_base);
        let body = GraphQlRequest { query, variables };
        let resp = self
            .http
            .post(&url)
            .header(reqwest::header::ACCEPT, "application/vnd.github+json")
            .bearer_auth(&self.config.github_token)
            .json(&body)
            .send()
            .await?;

        if !resp.status().is_success() {
            bail!("GitHub GraphQL {op_name} returned {}", resp.status());
        }
        let parsed: GraphQlResponse = resp.json().await?;
        if !parsed.errors.is_empty() {
            let msg = parsed
                .errors
                .into_iter()
                .map(|e| e.message)
                .collect::<Vec<_>>()
                .join("; ");
            bail!("GitHub GraphQL {op_name} error: {msg}");
        }
        Ok(())
    }

    /// Enable GitHub auto-merge on a rotation PR, with fallbacks for Merge Queue branches:
    /// 1. Try `enablePullRequestAutoMerge` with the configured `mergeMethod`.
    /// 2. If rejected (e.g., Merge Queue requires its own merge method), retry without `mergeMethod`.
    /// 3. If rejected because the PR is already clean/ready for Merge Queue, call `enqueuePullRequest`.
    async fn enable_pr_auto_merge_or_enqueue(
        &self,
        pull_request_node_id: &str,
    ) -> Result<&'static str> {
        let with_method_query = r#"mutation($pullRequestId: ID!, $mergeMethod: PullRequestMergeMethod!) {
  enablePullRequestAutoMerge(input: { pullRequestId: $pullRequestId, mergeMethod: $mergeMethod }) {
    pullRequest { number }
  }
}"#;
        let first_err = match self
            .run_graphql_mutation(
                "enablePullRequestAutoMerge",
                with_method_query,
                serde_json::json!({
                    "pullRequestId": pull_request_node_id,
                    "mergeMethod": self.config.pr_merge_method.graphql_name(),
                }),
            )
            .await
        {
            Ok(()) => return Ok("auto_merge_enabled"),
            Err(e) => e,
        };

        let default_method_query = r#"mutation($pullRequestId: ID!) {
  enablePullRequestAutoMerge(input: { pullRequestId: $pullRequestId }) {
    pullRequest { number }
  }
}"#;
        let second_err = match self
            .run_graphql_mutation(
                "enablePullRequestAutoMerge(default)",
                default_method_query,
                serde_json::json!({
                    "pullRequestId": pull_request_node_id,
                }),
            )
            .await
        {
            Ok(()) => return Ok("auto_merge_enabled_default_method"),
            Err(e) => e,
        };

        let combined_lower = format!("{first_err}; {second_err}").to_ascii_lowercase();
        if combined_lower.contains("clean") || combined_lower.contains("queue") {
            let enqueue_query = r#"mutation($pullRequestId: ID!) {
  enqueuePullRequest(input: { pullRequestId: $pullRequestId }) {
    mergeQueueEntry { id }
  }
}"#;
            if self
                .run_graphql_mutation(
                    "enqueuePullRequest",
                    enqueue_query,
                    serde_json::json!({
                        "pullRequestId": pull_request_node_id,
                    }),
                )
                .await
                .is_ok()
            {
                return Ok("enqueued_in_merge_queue");
            }
        }

        Err(first_err)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BranchSyncOutcome {
    Updated,
    Skipped,
    PendingPr(u64),
}

#[derive(Debug, Default)]
struct BranchSyncStats {
    updated: usize,
    skipped: usize,
    pending_prs: Vec<(String, u64)>,
}

/// Deterministic temporary branch name for PR-based `.lfsconfig` rotation.
pub fn rotation_pr_branch_name(target_branch: &str) -> String {
    let mut slug = String::new();
    let mut prev_dash = false;
    for ch in target_branch.chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '_' | '.') {
            slug.push(ch);
            prev_dash = false;
        } else if !prev_dash && !slug.is_empty() {
            slug.push('-');
            prev_dash = true;
        }
        if slug.len() >= 40 {
            break;
        }
    }
    let slug = slug.trim_matches(|c| c == '-' || c == '.');
    let label = if slug.is_empty() { "branch" } else { slug };
    let digest = Sha256::digest(target_branch.as_bytes());
    let short_hash = hex::encode(&digest[..4]);
    format!("{ROTATE_PR_BRANCH_PREFIX}{label}-{short_hash}")
}

fn graphql_endpoint(api_base: &str) -> String {
    let trimmed = api_base.trim_end_matches('/');
    if let Some(prefix) = trimmed.strip_suffix("/api/v3") {
        format!("{prefix}/api/graphql")
    } else {
        format!("{trimmed}/graphql")
    }
}

fn encode_git_ref_path(branch: &str) -> String {
    branch
        .split('/')
        .map(percent_encode_segment)
        .collect::<Vec<_>>()
        .join("/")
}

fn percent_encode_segment(seg: &str) -> String {
    let mut out = String::with_capacity(seg.len());
    for b in seg.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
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
            public_read_repos: Default::default(),
            cache_ttl_secs: 60,
            static_read_tokens: vec![],
            static_write_tokens: vec![],
            repo_path_tokens: vec![RepoPathToken {
                repo_key: "example-org/demo".to_string(),
                token: bootstrap_tok.clone(),
                allow_upload: true,
            }],
            fork_staging: Default::default(),
        };
        let auth = AuthService::new(auth_cfg.clone()).unwrap();
        let mut bootstrap = BTreeMap::new();
        bootstrap.insert("example-org/demo".to_string(), bootstrap_tok.clone());

        let rot_cfg = AutoRotateConfig {
            repos: vec![("example-org".to_string(), "demo".to_string())],
            github_token: "test-gh-token".to_string(),
            state_path: state_path.clone(),
            interval_secs: 60,
            grace_secs: 0, // immediate revocation for deterministic test
            pending_max_grace_secs: 3_600,
            branches: Default::default(),
            pr_mode: AutoRotatePrMode::Auto,
            pr_merge_method: Default::default(),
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
        let auth2 = AuthService::new(auth_cfg).unwrap();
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

    #[test]
    fn rotation_pr_branch_name_is_deterministic_and_collision_free() {
        let a = rotation_pr_branch_name("main");
        assert!(a.starts_with(ROTATE_PR_BRANCH_PREFIX));
        assert_eq!(a, rotation_pr_branch_name("main"));

        let slash = rotation_pr_branch_name("team/dev");
        let dash = rotation_pr_branch_name("team-dev");
        assert!(slash.starts_with("chore/lfs-rotate/team-dev-"));
        assert_ne!(slash, dash);
    }

    #[test]
    fn graphql_endpoint_handles_github_com_and_ghes() {
        assert_eq!(
            graphql_endpoint("https://api.github.com"),
            "https://api.github.com/graphql"
        );
        assert_eq!(
            graphql_endpoint("https://ghes.example.com/api/v3"),
            "https://ghes.example.com/api/graphql"
        );
    }

    #[tokio::test]
    async fn end_to_end_pr_rotation_with_branch_allowlist_and_protected_fallback() {
        use crate::auth::Operation;
        use crate::config::{
            parse_auto_rotate_branches, AuthConfig, AutoRotatePrMergeMethod, RepoPathToken,
        };
        use axum::extract::{Path as AxumPath, Query, State as AxumState};
        use axum::routing::{get, patch, post, put};
        use axum::{Json, Router};
        use std::collections::HashMap;
        use std::sync::RwLock;

        #[derive(Clone)]
        struct MockPr {
            number: u64,
            node_id: String,
            head: String,
            base: String,
            open: bool,
        }

        #[derive(Default)]
        struct MockPrGitHub {
            members: RwLock<Vec<String>>,
            /// branch -> (head_sha, lfsconfig_sha, decoded_content)
            branches: RwLock<HashMap<String, (String, String, String)>>,
            protected_branches: RwLock<BTreeSet<String>>,
            prs: RwLock<Vec<MockPr>>,
            deleted_branches: RwLock<Vec<String>>,
            merge_returns_405: RwLock<bool>,
            graphql_auto_merge_calls: RwLock<Vec<(String, String)>>,
        }

        let bootstrap_tok = "1".repeat(64);
        let initial_lfs = format!(
            "[lfs]\n    url = https://lfs.example.com/k/{bootstrap_tok}/example-org/demo\n"
        );

        let mock = Arc::new(MockPrGitHub::default());
        *mock.members.write().unwrap() = vec!["alice".to_string(), "bob".to_string()];
        {
            let mut b = mock.branches.write().unwrap();
            b.insert(
                "main".to_string(),
                (
                    "head_main_1".to_string(),
                    "sha_main".to_string(),
                    initial_lfs.clone(),
                ),
            );
            b.insert(
                "team/dev".to_string(),
                (
                    "head_dev_1".to_string(),
                    "sha_dev".to_string(),
                    initial_lfs.clone(),
                ),
            );
            b.insert(
                "legacy-stale".to_string(),
                (
                    "head_legacy_1".to_string(),
                    "sha_legacy".to_string(),
                    initial_lfs.clone(),
                ),
            );
        }
        mock.protected_branches
            .write()
            .unwrap()
            .insert("main".to_string());

        let app = Router::new()
            .route(
                "/repos/example-org/demo/collaborators",
                get(|AxumState(m): AxumState<Arc<MockPrGitHub>>| async move {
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
                get(|AxumState(m): AxumState<Arc<MockPrGitHub>>| async move {
                    let list: Vec<serde_json::Value> = m
                        .branches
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
                    |AxumState(m): AxumState<Arc<MockPrGitHub>>,
                     Query(q): Query<HashMap<String, String>>| async move {
                        let branch = q.get("ref").cloned().unwrap_or_default();
                        let guard = m.branches.read().unwrap();
                        if let Some((_, sha, content)) = guard.get(&branch) {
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
                    |AxumState(m): AxumState<Arc<MockPrGitHub>>,
                     Json(body): Json<serde_json::Value>| async move {
                        let branch = body["branch"].as_str().unwrap().to_string();
                        if m.protected_branches.read().unwrap().contains(&branch) {
                            return (
                                StatusCode::UNPROCESSABLE_ENTITY,
                                Json(serde_json::json!({
                                    "message": "Changes must be made through a pull request."
                                })),
                            );
                        }
                        let decoded = String::from_utf8(
                            BASE64.decode(body["content"].as_str().unwrap()).unwrap(),
                        )
                        .unwrap();
                        let mut guard = m.branches.write().unwrap();
                        let entry = guard.entry(branch.clone()).or_insert_with(|| {
                            (format!("head_{branch}"), format!("sha_{branch}"), String::new())
                        });
                        entry.1 = format!("sha_{branch}_new");
                        entry.2 = decoded;
                        (StatusCode::OK, Json(serde_json::json!({ "ok": true })))
                    },
                ),
            )
            .route(
                "/repos/example-org/demo/git/ref/heads/{*branch}",
                get(
                    |AxumState(m): AxumState<Arc<MockPrGitHub>>,
                     AxumPath(branch): AxumPath<String>| async move {
                        let guard = m.branches.read().unwrap();
                        if let Some((head_sha, _, _)) = guard.get(&branch) {
                            (
                                StatusCode::OK,
                                Json(serde_json::json!({ "object": { "sha": head_sha } })),
                            )
                        } else {
                            (StatusCode::NOT_FOUND, Json(serde_json::json!({})))
                        }
                    },
                ),
            )
            .route(
                "/repos/example-org/demo/git/refs",
                post(
                    |AxumState(m): AxumState<Arc<MockPrGitHub>>,
                     Json(body): Json<serde_json::Value>| async move {
                        let full_ref = body["ref"].as_str().unwrap();
                        let branch = full_ref.strip_prefix("refs/heads/").unwrap().to_string();
                        let sha = body["sha"].as_str().unwrap().to_string();
                        let mut guard = m.branches.write().unwrap();
                        let base_content = guard
                            .values()
                            .find(|(h, _, _)| h == &sha)
                            .map(|(_, s, c)| (s.clone(), c.clone()))
                            .unwrap_or_else(|| ("sha_init".to_string(), String::new()));
                        guard.insert(branch, (sha, base_content.0, base_content.1));
                        (StatusCode::CREATED, Json(serde_json::json!({ "ok": true })))
                    },
                ),
            )
            .route(
                "/repos/example-org/demo/git/refs/heads/{*branch}",
                patch(
                    |AxumState(m): AxumState<Arc<MockPrGitHub>>,
                     AxumPath(branch): AxumPath<String>,
                     Json(body): Json<serde_json::Value>| async move {
                        let sha = body["sha"].as_str().unwrap().to_string();
                        let mut guard = m.branches.write().unwrap();
                        let base_content = guard
                            .values()
                            .find(|(h, _, _)| h == &sha)
                            .map(|(_, s, c)| (s.clone(), c.clone()))
                            .unwrap_or_else(|| ("sha_init".to_string(), String::new()));
                        guard.insert(branch, (sha, base_content.0, base_content.1));
                        (StatusCode::OK, Json(serde_json::json!({ "ok": true })))
                    },
                )
                .delete(
                    |AxumState(m): AxumState<Arc<MockPrGitHub>>,
                     AxumPath(branch): AxumPath<String>| async move {
                        m.branches.write().unwrap().remove(&branch);
                        m.deleted_branches.write().unwrap().push(branch);
                        (StatusCode::NO_CONTENT, Json(serde_json::json!({})))
                    },
                ),
            )
            .route(
                "/repos/example-org/demo/pulls",
                get(
                    |AxumState(m): AxumState<Arc<MockPrGitHub>>,
                     Query(q): Query<HashMap<String, String>>| async move {
                        let head_q = q.get("head").cloned().unwrap_or_default();
                        let head_branch = head_q
                            .split_once(':')
                            .map(|(_, b)| b.to_string())
                            .unwrap_or(head_q);
                        let base_q = q.get("base").cloned().unwrap_or_default();
                        let list: Vec<serde_json::Value> = m
                            .prs
                            .read()
                            .unwrap()
                            .iter()
                            .filter(|pr| pr.open && pr.head == head_branch && pr.base == base_q)
                            .map(|pr| {
                                serde_json::json!({
                                    "number": pr.number,
                                    "node_id": pr.node_id,
                                })
                            })
                            .collect();
                        Json(list)
                    },
                )
                .post(
                    |AxumState(m): AxumState<Arc<MockPrGitHub>>,
                     Json(body): Json<serde_json::Value>| async move {
                        let head = body["head"].as_str().unwrap().to_string();
                        let base = body["base"].as_str().unwrap().to_string();
                        let mut prs = m.prs.write().unwrap();
                        let num = (prs.len() as u64) + 1;
                        let node_id = format!("PR_node_{num}");
                        prs.push(MockPr {
                            number: num,
                            node_id: node_id.clone(),
                            head,
                            base,
                            open: true,
                        });
                        (
                            StatusCode::CREATED,
                            Json(serde_json::json!({ "number": num, "node_id": node_id })),
                        )
                    },
                ),
            )
            .route(
                "/repos/example-org/demo/pulls/{number}/merge",
                put(
                    |AxumState(m): AxumState<Arc<MockPrGitHub>>,
                     AxumPath(number): AxumPath<u64>| async move {
                        if *m.merge_returns_405.read().unwrap() {
                            return (
                                StatusCode::METHOD_NOT_ALLOWED,
                                Json(serde_json::json!({
                                    "message": "Required status check is expected."
                                })),
                            );
                        }
                        let (head, base) = {
                            let mut prs = m.prs.write().unwrap();
                            let pr = prs.iter_mut().find(|p| p.number == number).unwrap();
                            pr.open = false;
                            (pr.head.clone(), pr.base.clone())
                        };
                        let mut branches = m.branches.write().unwrap();
                        let head_content = branches.get(&head).unwrap().2.clone();
                        let base_entry = branches.get_mut(&base).unwrap();
                        base_entry.2 = head_content;
                        (StatusCode::OK, Json(serde_json::json!({ "merged": true })))
                    },
                ),
            )
            .route(
                "/graphql",
                post(
                    |AxumState(m): AxumState<Arc<MockPrGitHub>>,
                     Json(body): Json<serde_json::Value>| async move {
                        let pr_id = body["variables"]["pullRequestId"]
                            .as_str()
                            .unwrap()
                            .to_string();
                        let method = body["variables"]["mergeMethod"]
                            .as_str()
                            .unwrap()
                            .to_string();
                        m.graphql_auto_merge_calls
                            .write()
                            .unwrap()
                            .push((pr_id, method));
                        (
                            StatusCode::OK,
                            Json(serde_json::json!({
                                "data": { "enablePullRequestAutoMerge": { "pullRequest": { "number": 1 } } }
                            })),
                        )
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
            "git-lfs-oss-e2e-pr-rotate-{}",
            generate_random_hex_token()
        ));
        let state_path = tmp_dir.join("rotation.json");

        let auth_cfg = AuthConfig {
            github_api_base_url: format!("http://{addr}"),
            allowed_orgs: ["example-org".to_string()].into_iter().collect(),
            allowed_repos: Default::default(),
            public_read_repos: Default::default(),
            cache_ttl_secs: 60,
            static_read_tokens: vec![],
            static_write_tokens: vec![],
            repo_path_tokens: vec![RepoPathToken {
                repo_key: "example-org/demo".to_string(),
                token: bootstrap_tok.clone(),
                allow_upload: true,
            }],
            fork_staging: Default::default(),
        };
        let auth = AuthService::new(auth_cfg).unwrap();
        let mut bootstrap = BTreeMap::new();
        bootstrap.insert("example-org/demo".to_string(), bootstrap_tok.clone());

        let rot_cfg = AutoRotateConfig {
            repos: vec![("example-org".to_string(), "demo".to_string())],
            github_token: "test-gh-token".to_string(),
            state_path: state_path.clone(),
            interval_secs: 60,
            grace_secs: 0,
            pending_max_grace_secs: 3_600,
            branches: parse_auto_rotate_branches("example-org/demo:main,example-org/demo:team/dev")
                .unwrap(),
            pr_mode: AutoRotatePrMode::Auto,
            pr_merge_method: AutoRotatePrMergeMethod::Squash,
        };

        let rotator = RepoTokenRotator::new(
            format!("http://{addr}"),
            "https://lfs.example.com".to_string(),
            rot_cfg,
            bootstrap.clone(),
            auth.clone(),
        )
        .unwrap();

        // 1. Baseline sync
        rotator.reconcile_all().await;

        // 2. Remove "bob": `main` falls back to PR + immediate merge + temp branch delete;
        // `team/dev` updates directly; `legacy-stale` is untouched due to allowlist!
        mock.members.write().unwrap().retain(|u| u != "bob");
        rotator.reconcile_all().await;

        let persisted = load_state_file(&state_path).unwrap();
        let entry = persisted.repos.get("example-org/demo").unwrap();
        assert!(!entry.pending_sync);
        let tok1 = entry.active_token.clone();
        assert_ne!(tok1, bootstrap_tok);

        let expected1 = format!("https://lfs.example.com/k/{tok1}/example-org/demo");
        {
            let branches = mock.branches.read().unwrap();
            assert!(branches["main"].2.contains(&expected1));
            assert!(branches["team/dev"].2.contains(&expected1));
            assert!(branches["legacy-stale"].2.contains(&bootstrap_tok));
        }
        assert_eq!(mock.prs.read().unwrap().len(), 1);
        assert_eq!(
            mock.deleted_branches.read().unwrap().as_slice(),
            &[rotation_pr_branch_name("main")]
        );
        assert!(auth
            .authorize_path_token(&bootstrap_tok, "example-org", "demo", Operation::Download)
            .is_err());

        // 3. Test PR-always mode when merge is blocked by pending checks (405 -> GraphQL auto-merge)
        *mock.merge_returns_405.write().unwrap() = true;
        mock.members.write().unwrap().push("carol".to_string());

        let rot_cfg_always = AutoRotateConfig {
            repos: vec![("example-org".to_string(), "demo".to_string())],
            github_token: "test-gh-token".to_string(),
            state_path: state_path.clone(),
            interval_secs: 60,
            grace_secs: 0,
            pending_max_grace_secs: 3_600,
            branches: parse_auto_rotate_branches("main").unwrap(),
            pr_mode: AutoRotatePrMode::Always,
            pr_merge_method: AutoRotatePrMergeMethod::Squash,
        };
        let rotator2 = RepoTokenRotator::new(
            format!("http://{addr}"),
            "https://lfs.example.com".to_string(),
            rot_cfg_always,
            bootstrap,
            auth.clone(),
        )
        .unwrap();

        // Record carol added, then remove carol -> triggers rotation #2
        rotator2.reconcile_all().await;
        mock.members.write().unwrap().retain(|u| u != "carol");
        rotator2.reconcile_all().await;

        let persisted2 = load_state_file(&state_path).unwrap();
        let entry2 = persisted2.repos.get("example-org/demo").unwrap();
        assert!(entry2.pending_sync);
        let tok2 = entry2.active_token.clone();
        assert_ne!(tok2, tok1);
        // Previous token remains valid while PR awaits checks/auto-merge
        assert!(auth
            .authorize_path_token(&tok1, "example-org", "demo", Operation::Download)
            .is_ok());
        assert_eq!(mock.prs.read().unwrap().len(), 2);
        assert_eq!(mock.graphql_auto_merge_calls.read().unwrap().len(), 1);
        assert_eq!(
            mock.graphql_auto_merge_calls.read().unwrap()[0],
            ("PR_node_2".to_string(), "SQUASH".to_string())
        );

        // Retry while still blocked: reuses existing PR #2 instead of creating a duplicate PR
        rotator2.reconcile_all().await;
        assert_eq!(mock.prs.read().unwrap().len(), 2);
        assert!(
            load_state_file(&state_path)
                .unwrap()
                .repos
                .get("example-org/demo")
                .unwrap()
                .pending_sync
        );

        // Simulate checks passing (auto-merge or retry merge now succeeds)
        *mock.merge_returns_405.write().unwrap() = false;
        rotator2.reconcile_all().await;

        let persisted3 = load_state_file(&state_path).unwrap();
        assert!(
            !persisted3
                .repos
                .get("example-org/demo")
                .unwrap()
                .pending_sync
        );
        let expected2 = format!("https://lfs.example.com/k/{tok2}/example-org/demo");
        assert!(mock.branches.read().unwrap()["main"].2.contains(&expected2));
        // Previous token is now revoked
        assert!(auth
            .authorize_path_token(&tok1, "example-org", "demo", Operation::Download)
            .is_err());
        assert!(auth
            .authorize_path_token(&tok2, "example-org", "demo", Operation::Upload)
            .is_ok());

        server_task.abort();
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[tokio::test]
    async fn pending_rotation_grace_cap_and_merge_queue_fallbacks() {
        use crate::auth::Operation;
        use crate::config::{
            parse_auto_rotate_branches, AuthConfig, AutoRotatePrMergeMethod, RepoPathToken,
        };
        use axum::extract::{Path as AxumPath, Query, State as AxumState};
        use axum::routing::{get, patch, post, put};
        use axum::{Json, Router};
        use std::collections::HashMap;
        use std::sync::RwLock;

        #[derive(Default)]
        struct MockQueueGitHub {
            members: RwLock<Vec<String>>,
            branches: RwLock<HashMap<String, (String, String, String)>>,
            prs: RwLock<Vec<(u64, String, String, String)>>,
            graphql_log: RwLock<Vec<String>>,
            /// When true, both enablePullRequestAutoMerge mutations return clean-status error so
            /// enqueuePullRequest is exercised.
            clean_for_enqueue: RwLock<bool>,
        }

        let bootstrap_tok = "2".repeat(64);
        let initial_lfs = format!(
            "[lfs]\n    url = https://lfs.example.com/k/{bootstrap_tok}/example-org/demo\n"
        );
        let mock = Arc::new(MockQueueGitHub::default());
        *mock.members.write().unwrap() = vec!["alice".to_string(), "bob".to_string()];
        mock.branches.write().unwrap().insert(
            "main".to_string(),
            (
                "head_main_1".to_string(),
                "sha_main".to_string(),
                initial_lfs,
            ),
        );

        let app = Router::new()
            .route(
                "/repos/example-org/demo/collaborators",
                get(|AxumState(m): AxumState<Arc<MockQueueGitHub>>| async move {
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
                get(|AxumState(m): AxumState<Arc<MockQueueGitHub>>| async move {
                    let list: Vec<serde_json::Value> = m
                        .branches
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
                    |AxumState(m): AxumState<Arc<MockQueueGitHub>>,
                     Query(q): Query<HashMap<String, String>>| async move {
                        let branch = q.get("ref").cloned().unwrap_or_default();
                        let guard = m.branches.read().unwrap();
                        if let Some((_, sha, content)) = guard.get(&branch) {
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
                    |AxumState(m): AxumState<Arc<MockQueueGitHub>>,
                     Json(body): Json<serde_json::Value>| async move {
                        let branch = body["branch"].as_str().unwrap().to_string();
                        let decoded = String::from_utf8(
                            BASE64.decode(body["content"].as_str().unwrap()).unwrap(),
                        )
                        .unwrap();
                        let mut guard = m.branches.write().unwrap();
                        guard.insert(branch, ("head_pr".to_string(), "sha_pr".to_string(), decoded));
                        (StatusCode::OK, Json(serde_json::json!({})))
                    },
                ),
            )
            .route(
                "/repos/example-org/demo/git/ref/heads/{*branch}",
                get(
                    |AxumState(m): AxumState<Arc<MockQueueGitHub>>,
                     AxumPath(branch): AxumPath<String>| async move {
                        let guard = m.branches.read().unwrap();
                        if let Some((head_sha, _, _)) = guard.get(&branch) {
                            (
                                StatusCode::OK,
                                Json(serde_json::json!({ "object": { "sha": head_sha } })),
                            )
                        } else {
                            (StatusCode::NOT_FOUND, Json(serde_json::json!({})))
                        }
                    },
                ),
            )
            .route(
                "/repos/example-org/demo/git/refs",
                post(
                    |AxumState(m): AxumState<Arc<MockQueueGitHub>>,
                     Json(body): Json<serde_json::Value>| async move {
                        let ref_name = body["ref"].as_str().unwrap();
                        let branch = ref_name.strip_prefix("refs/heads/").unwrap().to_string();
                        let sha = body["sha"].as_str().unwrap().to_string();
                        let main_content = m.branches.read().unwrap()["main"].2.clone();
                        m.branches
                            .write()
                            .unwrap()
                            .insert(branch, (sha, "sha_new".to_string(), main_content));
                        (StatusCode::CREATED, Json(serde_json::json!({})))
                    },
                ),
            )
            .route(
                "/repos/example-org/demo/git/refs/heads/{*branch}",
                patch(|| async { (StatusCode::OK, Json(serde_json::json!({}))) }),
            )
            .route(
                "/repos/example-org/demo/pulls",
                get(
                    |AxumState(m): AxumState<Arc<MockQueueGitHub>>,
                     Query(q): Query<HashMap<String, String>>| async move {
                        let head_q = q.get("head").cloned().unwrap_or_default();
                        let head_branch = head_q
                            .split_once(':')
                            .map(|(_, b)| b.to_string())
                            .unwrap_or(head_q);
                        let base_q = q.get("base").cloned().unwrap_or_default();
                        let list: Vec<serde_json::Value> = m
                            .prs
                            .read()
                            .unwrap()
                            .iter()
                            .filter(|(_, _, h, b)| h == &head_branch && b == &base_q)
                            .map(|(n, nid, _, _)| {
                                serde_json::json!({ "number": n, "node_id": nid })
                            })
                            .collect();
                        Json(list)
                    },
                )
                .post(
                    |AxumState(m): AxumState<Arc<MockQueueGitHub>>,
                     Json(body): Json<serde_json::Value>| async move {
                        let head = body["head"].as_str().unwrap().to_string();
                        let base = body["base"].as_str().unwrap().to_string();
                        let mut prs = m.prs.write().unwrap();
                        let num = (prs.len() as u64) + 1;
                        let node_id = format!("PR_mq_{num}");
                        prs.push((num, node_id.clone(), head, base));
                        (
                            StatusCode::CREATED,
                            Json(serde_json::json!({ "number": num, "node_id": node_id })),
                        )
                    },
                ),
            )
            .route(
                "/repos/example-org/demo/pulls/{number}/merge",
                put(|| async {
                    (
                        StatusCode::METHOD_NOT_ALLOWED,
                        Json(serde_json::json!({
                            "message": "Pull request must be merged through the merge queue."
                        })),
                    )
                }),
            )
            .route(
                "/graphql",
                post(
                    |AxumState(m): AxumState<Arc<MockQueueGitHub>>,
                     Json(body): Json<serde_json::Value>| async move {
                        let query = body["query"].as_str().unwrap_or_default();
                        let has_method = body["variables"].get("mergeMethod").is_some();
                        if query.contains("enqueuePullRequest") {
                            m.graphql_log.write().unwrap().push("enqueue".to_string());
                            return (
                                StatusCode::OK,
                                Json(serde_json::json!({
                                    "data": { "enqueuePullRequest": { "mergeQueueEntry": { "id": "MQE_1" } } }
                                })),
                            );
                        }
                        if has_method {
                            m.graphql_log
                                .write()
                                .unwrap()
                                .push("auto_merge_with_method".to_string());
                            return (
                                StatusCode::OK,
                                Json(serde_json::json!({
                                    "errors": [{ "message": "Merge method squash is not allowed on merge queue" }]
                                })),
                            );
                        }
                        m.graphql_log
                            .write()
                            .unwrap()
                            .push("auto_merge_default".to_string());
                        if *m.clean_for_enqueue.read().unwrap() {
                            return (
                                StatusCode::OK,
                                Json(serde_json::json!({
                                    "errors": [{ "message": "Pull request is in clean status" }]
                                })),
                            );
                        }
                        (
                            StatusCode::OK,
                            Json(serde_json::json!({
                                "data": { "enablePullRequestAutoMerge": { "pullRequest": { "number": 1 } } }
                            })),
                        )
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
            "git-lfs-oss-e2e-mq-cap-{}",
            generate_random_hex_token()
        ));
        let state_path = tmp_dir.join("rotation.json");

        let auth = AuthService::new(AuthConfig {
            github_api_base_url: format!("http://{addr}"),
            allowed_orgs: ["example-org".to_string()].into_iter().collect(),
            allowed_repos: Default::default(),
            public_read_repos: Default::default(),
            cache_ttl_secs: 60,
            static_read_tokens: vec![],
            static_write_tokens: vec![],
            repo_path_tokens: vec![RepoPathToken {
                repo_key: "example-org/demo".to_string(),
                token: bootstrap_tok.clone(),
                allow_upload: true,
            }],
            fork_staging: Default::default(),
        })
        .unwrap();
        let mut bootstrap = BTreeMap::new();
        bootstrap.insert("example-org/demo".to_string(), bootstrap_tok.clone());

        // pending_max_grace_secs = 0 immediately revokes old token even while PR is pending merge
        let rot_cfg = AutoRotateConfig {
            repos: vec![("example-org".to_string(), "demo".to_string())],
            github_token: "test-gh-token".to_string(),
            state_path: state_path.clone(),
            interval_secs: 60,
            grace_secs: 0,
            pending_max_grace_secs: 0,
            branches: parse_auto_rotate_branches("main").unwrap(),
            pr_mode: AutoRotatePrMode::Always,
            pr_merge_method: AutoRotatePrMergeMethod::Squash,
        };
        let rotator = RepoTokenRotator::new(
            format!("http://{addr}"),
            "https://lfs.example.com".to_string(),
            rot_cfg,
            bootstrap,
            auth.clone(),
        )
        .unwrap();

        rotator.reconcile_all().await;
        mock.members.write().unwrap().retain(|u| u != "bob");
        rotator.reconcile_all().await;

        // 1. Old token immediately rejected because pending_max_grace_secs == 0
        assert!(auth
            .authorize_path_token(&bootstrap_tok, "example-org", "demo", Operation::Download)
            .is_err());
        // 2. GraphQL fell back from explicit SQUASH to method-less auto-merge for Merge Queue
        assert_eq!(
            mock.graphql_log.read().unwrap().as_slice(),
            &["auto_merge_with_method", "auto_merge_default"]
        );

        // 3. When PR is already clean for merge queue, rotator falls back to enqueuePullRequest
        mock.graphql_log.write().unwrap().clear();
        *mock.clean_for_enqueue.write().unwrap() = true;
        rotator.reconcile_all().await;
        assert_eq!(
            mock.graphql_log.read().unwrap().as_slice(),
            &["auto_merge_with_method", "auto_merge_default", "enqueue"]
        );

        server_task.abort();
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }
}
