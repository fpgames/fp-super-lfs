use crate::lfs::is_valid_oid;
use crate::oss::OssClient;
use anyhow::{bail, Context, Result};
use futures::stream::{self, StreamExt};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::fs::File;
use tokio::io::AsyncReadExt;
use tracing::{error, info, warn};

#[derive(Debug, Clone)]
pub struct MigrateOptions {
    pub owner: String,
    pub repo: String,
    pub objects_dir: PathBuf,
    pub concurrency: usize,
    pub verify_sha256: bool,
    pub dry_run: bool,
    pub retries: usize,
}

#[derive(Debug, Clone)]
struct LocalObject {
    oid: String,
    path: PathBuf,
    size: u64,
}

pub async fn run_migrate(oss: OssClient, opts: MigrateOptions) -> Result<()> {
    let started = Instant::now();
    let repo_clean = opts
        .repo
        .strip_suffix(".git")
        .unwrap_or(&opts.repo)
        .to_string();

    if !opts.objects_dir.exists() {
        bail!(
            "objects directory does not exist: {}",
            opts.objects_dir.display()
        );
    }

    info!(
        owner = %opts.owner,
        repo = %repo_clean,
        dir = %opts.objects_dir.display(),
        concurrency = opts.concurrency,
        verify_sha256 = opts.verify_sha256,
        dry_run = opts.dry_run,
        "scanning local Git LFS objects"
    );

    let local_objects = scan_local_objects(&opts.objects_dir)?;
    let total_count = local_objects.len();
    let total_bytes: u64 = local_objects.iter().map(|o| o.size).sum();
    info!(
        total_objects = total_count,
        total_mb = format!("{:.2}", total_bytes as f64 / (1024.0 * 1024.0)),
        scan_secs = format!("{:.2}", started.elapsed().as_secs_f64()),
        "local scan complete"
    );

    if total_count == 0 {
        info!("no local LFS objects found, nothing to migrate");
        return Ok(());
    }

    let list_started = Instant::now();
    let prefix = oss.config().repo_objects_prefix(&opts.owner, &repo_clean);
    info!(prefix = %prefix, "listing existing objects in OSS for deduplication");
    let existing: HashMap<String, u64> = oss.list_all_objects(&prefix).await?;
    info!(
        existing_objects = existing.len(),
        list_secs = format!("{:.2}", list_started.elapsed().as_secs_f64()),
        "OSS pre-scan complete"
    );

    let mut to_upload = Vec::new();
    let mut skipped_count: usize = 0;
    let mut skipped_bytes: u64 = 0;

    for obj in local_objects {
        let key = oss.config().object_key(&opts.owner, &repo_clean, &obj.oid);
        if let Some(&remote_size) = existing.get(&key) {
            if remote_size == obj.size {
                skipped_count += 1;
                skipped_bytes += obj.size;
                continue;
            }
            warn!(
                oid = %obj.oid,
                local_size = obj.size,
                remote_size,
                "existing OSS object size mismatch; re-uploading"
            );
        }
        to_upload.push((obj, key));
    }

    let pending_count = to_upload.len();
    let pending_bytes: u64 = to_upload.iter().map(|(o, _)| o.size).sum();
    info!(
        skipped_objects = skipped_count,
        skipped_mb = format!("{:.2}", skipped_bytes as f64 / (1024.0 * 1024.0)),
        pending_objects = pending_count,
        pending_mb = format!("{:.2}", pending_bytes as f64 / (1024.0 * 1024.0)),
        "deduplication summary"
    );

    if opts.dry_run || pending_count == 0 {
        info!("dry-run or all objects already synced; done");
        return Ok(());
    }

    let upload_started = Instant::now();
    let uploaded_count = Arc::new(AtomicUsize::new(0));
    let failed_count = Arc::new(AtomicUsize::new(0));
    let uploaded_bytes = Arc::new(AtomicU64::new(0));

    let oss = Arc::new(oss);
    let verify_sha256 = opts.verify_sha256;
    let retries = opts.retries.max(1);

    // Periodic progress reporter
    let prog_uploaded = Arc::clone(&uploaded_count);
    let prog_failed = Arc::clone(&failed_count);
    let prog_bytes = Arc::clone(&uploaded_bytes);
    let reporter = tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(5));
        interval.tick().await;
        loop {
            interval.tick().await;
            let done = prog_uploaded.load(Ordering::Relaxed);
            let fail = prog_failed.load(Ordering::Relaxed);
            let bytes = prog_bytes.load(Ordering::Relaxed);
            let elapsed = upload_started.elapsed().as_secs_f64().max(0.001);
            let mbps = (bytes as f64 / (1024.0 * 1024.0)) / elapsed;
            let pct = ((done + fail) as f64 / pending_count as f64) * 100.0;
            info!(
                progress = format!("{}/{pending_count} ({pct:.1}%)", done + fail),
                uploaded = done,
                failed = fail,
                uploaded_mb = format!("{:.2}", bytes as f64 / (1024.0 * 1024.0)),
                avg_mb_per_sec = format!("{mbps:.2}"),
                elapsed_secs = format!("{elapsed:.1}"),
                "migration progress"
            );
        }
    });

    stream::iter(to_upload)
        .for_each_concurrent(opts.concurrency.max(1), |(obj, key)| {
            let oss = Arc::clone(&oss);
            let uploaded_count = Arc::clone(&uploaded_count);
            let failed_count = Arc::clone(&failed_count);
            let uploaded_bytes = Arc::clone(&uploaded_bytes);
            async move {
                if verify_sha256 {
                    match compute_file_sha256(&obj.path).await {
                        Ok(actual) if actual == obj.oid => {}
                        Ok(actual) => {
                            error!(
                                oid = %obj.oid,
                                actual = %actual,
                                path = %obj.path.display(),
                                "local LFS object SHA-256 mismatch; refusing to upload corrupted file"
                            );
                            failed_count.fetch_add(1, Ordering::Relaxed);
                            return;
                        }
                        Err(e) => {
                            error!(error = %e, oid = %obj.oid, "failed reading local file for SHA-256");
                            failed_count.fetch_add(1, Ordering::Relaxed);
                            return;
                        }
                    }
                }

                let mut last_err = None;
                for attempt in 1..=retries {
                    match oss.put_file_stream(&key, &obj.path, obj.size).await {
                        Ok(()) => {
                            uploaded_count.fetch_add(1, Ordering::Relaxed);
                            uploaded_bytes.fetch_add(obj.size, Ordering::Relaxed);
                            last_err = None;
                            break;
                        }
                        Err(e) => {
                            last_err = Some(e);
                            if attempt < retries {
                                let backoff = Duration::from_millis(250 * (1u64 << (attempt - 1).min(5)));
                                tokio::time::sleep(backoff).await;
                            }
                        }
                    }
                }

                if let Some(e) = last_err {
                    error!(error = %e, oid = %obj.oid, size = obj.size, "failed to upload object after retries");
                    failed_count.fetch_add(1, Ordering::Relaxed);
                }
            }
        })
        .await;

    reporter.abort();

    let final_uploaded = uploaded_count.load(Ordering::Relaxed);
    let final_failed = failed_count.load(Ordering::Relaxed);
    let final_bytes = uploaded_bytes.load(Ordering::Relaxed);
    let upload_secs = upload_started.elapsed().as_secs_f64().max(0.001);
    let avg_mb_s = (final_bytes as f64 / (1024.0 * 1024.0)) / upload_secs;

    info!(
        total_local = total_count,
        skipped = skipped_count,
        uploaded = final_uploaded,
        failed = final_failed,
        uploaded_mb = format!("{:.2}", final_bytes as f64 / (1024.0 * 1024.0)),
        upload_secs = format!("{upload_secs:.2}"),
        avg_mb_per_sec = format!("{avg_mb_s:.2}"),
        total_elapsed_secs = format!("{:.2}", started.elapsed().as_secs_f64()),
        "migration finished"
    );

    if final_failed > 0 {
        bail!(
            "migration completed with {final_failed} failed objects; re-run to retry failed items"
        );
    }

    Ok(())
}

fn scan_local_objects(root: &Path) -> Result<Vec<LocalObject>> {
    let mut results = Vec::new();
    let mut stack = vec![root.to_path_buf()];

    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir)
            .with_context(|| format!("failed reading directory {}", dir.display()))?
        {
            let entry = entry?;
            let path = entry.path();
            let ft = entry.file_type()?;
            if ft.is_dir() {
                stack.push(path);
            } else if ft.is_file() {
                if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
                    if is_valid_oid(name) {
                        let size = entry.metadata()?.len();
                        results.push(LocalObject {
                            oid: name.to_string(),
                            path,
                            size,
                        });
                    }
                }
            }
        }
    }

    // Upload larger files mixed evenly or sorted deterministically
    results.sort_by(|a, b| a.oid.cmp(&b.oid));
    Ok(results)
}

async fn compute_file_sha256(path: &Path) -> Result<String> {
    let mut file = File::open(path).await?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 256 * 1024];
    loop {
        let n = file.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}
