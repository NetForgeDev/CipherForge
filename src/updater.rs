use crate::models::{
    APP_VERSION, AppUpdateMsg, GITHUB_API_LATEST, GITHUB_RELEASES_URL, ReleaseInfo, TempGuard,
    XRAY_API_LATEST, XRAY_FORK_URL, XrayMsg,
};
use rand::Rng;
use serde_json::Value;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::mpsc::Sender;
use std::time::{Duration, Instant};

pub fn xray_bin_name() -> &'static str {
    if cfg!(windows) { "xray.exe" } else { "xray" }
}

pub fn xray_expected_asset_name() -> &'static str {
    if cfg!(target_os = "windows") {
        if cfg!(target_arch = "aarch64") {
            "Xray-windows-arm64-v8a.zip"
        } else {
            "Xray-windows-64.zip"
        }
    } else if cfg!(target_os = "macos") {
        if cfg!(target_arch = "aarch64") {
            "Xray-macos-arm64-v8a.zip"
        } else {
            "Xray-macos-64.zip"
        }
    } else if cfg!(target_arch = "aarch64") {
        "Xray-linux-arm64-v8a.zip"
    } else {
        "Xray-linux-64.zip"
    }
}

fn append_path_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(suffix);
    PathBuf::from(os)
}

pub fn cleanup_old_self_update_binary() {
    let Ok(exe) = std::env::current_exe() else {
        return;
    };
    let old = append_path_suffix(&exe, ".old");
    if !old.exists() {
        return;
    }
    if std::fs::remove_file(&old).is_ok() {
        return;
    }
    // Exiting process may briefly hold the Windows file lock right after self-update restart.
    std::thread::spawn(move || {
        for _ in 0..20 {
            std::thread::sleep(Duration::from_millis(250));
            if !old.exists() || std::fs::remove_file(&old).is_ok() {
                break;
            }
        }
    });
}

pub fn resolve_base_dir() -> PathBuf {
    let bin_name = xray_bin_name();
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
        && dir.join(bin_name).exists()
    {
        return dir.to_path_buf();
    }
    if let Ok(cwd) = std::env::current_dir()
        && cwd.join(bin_name).exists()
    {
        return cwd;
    }
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()))
        .unwrap_or_else(|| PathBuf::from("."))
}

fn parse_version_parts(s: &str) -> Vec<u64> {
    let clean = s.trim().trim_start_matches(['v', 'V']);
    let mut parts = Vec::new();
    for seg in clean.split(['.', '-', '_']) {
        let digits: String = seg.chars().take_while(|c| c.is_ascii_digit()).collect();
        if digits.is_empty() {
            if !parts.is_empty() {
                break;
            }
            continue;
        }
        if let Ok(n) = digits.parse::<u64>() {
            parts.push(n);
        }
    }
    parts
}

pub fn is_newer_version(latest: &str, current: &str) -> bool {
    let a = parse_version_parts(latest);
    let b = parse_version_parts(current);
    if a.is_empty() {
        return false;
    }
    if b.is_empty() {
        return true;
    }
    let len = a.len().max(b.len());
    for i in 0..len {
        let va = *a.get(i).unwrap_or(&0);
        let vb = *b.get(i).unwrap_or(&0);
        if va != vb {
            return va > vb;
        }
    }
    false
}

pub fn format_version_tag(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.starts_with('v') || trimmed.starts_with('V') {
        format!("v{}", &trimmed[1..])
    } else {
        format!("v{trimmed}")
    }
}

fn format_mb(bytes: u64) -> String {
    format!("{:.1} MB", bytes as f64 / (1024.0 * 1024.0))
}

fn make_http_client(timeout_secs: u64) -> Result<reqwest::Client, String> {
    reqwest::Client::builder()
        .user_agent(format!("CipherForge/{APP_VERSION}"))
        .connect_timeout(Duration::from_secs(20))
        .timeout(Duration::from_secs(timeout_secs))
        .build()
        .map_err(|e| e.to_string())
}

async fn fetch_github_release(
    api_url: &str,
    fallback_html: &str,
    preferred_asset: Option<&str>,
) -> Result<ReleaseInfo, String> {
    let client = make_http_client(15)?;
    let resp = client
        .get(api_url)
        .send()
        .await
        .map_err(|e| format!("Network error: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("GitHub API HTTP {}", resp.status()));
    }
    let body = resp.bytes().await.map_err(|e| e.to_string())?;
    let data: Value = serde_json::from_slice(&body).map_err(|e| e.to_string())?;

    let tag = data
        .get("tag_name")
        .and_then(|v| v.as_str())
        .ok_or("No tag_name in release response")?
        .to_string();
    let html_url = data
        .get("html_url")
        .and_then(|v| v.as_str())
        .unwrap_or(fallback_html)
        .to_string();

    let assets: Vec<(&str, &str)> = data
        .get("assets")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|a| {
                    Some((
                        a.get("name")?.as_str()?,
                        a.get("browser_download_url")?.as_str()?,
                    ))
                })
                .collect()
        })
        .unwrap_or_default();

    let os_hint = if cfg!(target_os = "windows") {
        "windows"
    } else if cfg!(target_os = "macos") {
        "macos"
    } else {
        "linux"
    };

    let matched = preferred_asset
        .and_then(|pref| assets.iter().find(|(n, _)| n.eq_ignore_ascii_case(pref)))
        .or_else(|| {
            assets.iter().find(|(n, _)| {
                let lower = n.to_lowercase();
                lower.ends_with(".zip") && lower.contains(os_hint)
            })
        })
        .or_else(|| {
            assets
                .iter()
                .find(|(n, _)| n.to_lowercase().ends_with(".zip"))
        })
        .copied();

    Ok(ReleaseInfo {
        tag,
        html_url,
        asset_name: matched.map(|(n, _)| n.to_string()),
        download_url: matched.map(|(_, u)| u.to_string()),
    })
}

/// Downloads a ZIP archive to a temp file, extracts ONLY the matching binary into `staged_dest`,
/// and guarantees the ZIP file handle is closed and removed before returning.
async fn download_and_extract_single_binary(
    url: &str,
    target_names: &[&str],
    staged_dest: &Path,
    temp_prefix: &str,
    mut on_progress: impl FnMut(String, f32),
) -> Result<(), String> {
    let zip_path = std::env::temp_dir().join(format!(
        "{temp_prefix}_{}_{}.zip",
        std::process::id(),
        rand::rng().random_range(1000..9999)
    ));
    let _zip_guard = TempGuard(zip_path.clone());

    let client = make_http_client(300)?;
    let mut resp = client
        .get(url)
        .send()
        .await
        .map_err(|e| format!("Download failed: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("Download HTTP {}", resp.status()));
    }

    let total = resp.content_length();
    {
        let mut file = std::fs::File::create(&zip_path)
            .map_err(|e| format!("Cannot create temp archive: {e}"))?;
        let mut downloaded: u64 = 0;
        let mut last_report = Instant::now();

        while let Some(chunk) = resp
            .chunk()
            .await
            .map_err(|e| format!("Download stream interrupted: {e}"))?
        {
            file.write_all(&chunk)
                .map_err(|e| format!("Failed writing archive: {e}"))?;
            downloaded += chunk.len() as u64;
            if last_report.elapsed() >= Duration::from_millis(70) {
                let (pct, label) = match total {
                    Some(tot) if tot > 0 => (
                        0.08 + (downloaded as f32 / tot as f32).clamp(0.0, 1.0) * 0.74,
                        format!("Downloading... {} / {}", format_mb(downloaded), format_mb(tot)),
                    ),
                    _ => (0.45, format!("Downloading... {}", format_mb(downloaded))),
                };
                on_progress(label, pct);
                last_report = Instant::now();
            }
        }
        file.flush().map_err(|e| e.to_string())?;
    }

    on_progress(format!("Extracting {} only...", target_names[0]), 0.86);

    // Scoped so the ZIP file handle closes before `_zip_guard` unlinks it on Windows.
    {
        let file = std::fs::File::open(&zip_path)
            .map_err(|e| format!("Failed opening ZIP archive: {e}"))?;
        let mut archive =
            zip::ZipArchive::new(file).map_err(|e| format!("Invalid ZIP archive: {e}"))?;

        let mut extracted = false;
        for i in 0..archive.len() {
            let mut entry = archive
                .by_index(i)
                .map_err(|e| format!("ZIP entry error: {e}"))?;
            if entry.is_dir() {
                continue;
            }
            let Some(fname) = Path::new(entry.name())
                .file_name()
                .and_then(|n| n.to_str())
            else {
                continue;
            };
            if target_names.iter().any(|t| fname.eq_ignore_ascii_case(t)) {
                let mut out = std::fs::File::create(staged_dest)
                    .map_err(|e| format!("Cannot create extracted binary: {e}"))?;
                std::io::copy(&mut entry, &mut out)
                    .map_err(|e| format!("Extraction write failed: {e}"))?;
                out.flush().map_err(|e| e.to_string())?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = std::fs::set_permissions(
                        staged_dest,
                        std::fs::Permissions::from_mode(0o755),
                    );
                }
                extracted = true;
                break;
            }
        }

        if !extracted {
            return Err(format!(
                "Target binary ({}) was not found inside the ZIP archive.",
                target_names.join(" / ")
            ));
        }
    }

    Ok(())
}

/// Atomically swaps `staged` into `target`, backing up any existing file with `backup_suffix`
/// and rolling back automatically if the final rename fails.
fn swap_binary_safely(
    staged: &Path,
    target: &Path,
    backup_suffix: &str,
    remove_backup_after: bool,
) -> Result<(), String> {
    let backup = append_path_suffix(target, backup_suffix);
    let had_existing = target.exists();
    if had_existing {
        if backup.exists() {
            let _ = std::fs::remove_file(&backup);
        }
        std::fs::rename(target, &backup).map_err(|e| {
            format!("Cannot replace existing binary (check permissions or running process): {e}")
        })?;
    }

    if let Err(e) = std::fs::rename(staged, target) {
        if had_existing {
            let _ = std::fs::rename(&backup, target);
        }
        return Err(format!("Failed moving updated binary into place: {e}"));
    }

    if had_existing && remove_backup_after {
        let _ = std::fs::remove_file(&backup);
    }
    Ok(())
}

pub fn spawn_detect_xray_version(path: PathBuf, tx: Sender<XrayMsg>) {
    std::thread::spawn(move || {
        if !path.exists() {
            let _ = tx.send(XrayMsg::VersionDetected(None));
            return;
        }

        let mut cmd = std::process::Command::new(&path);
        cmd.arg("version")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            cmd.creation_flags(CREATE_NO_WINDOW);
        }

        let parsed = cmd.output().ok().and_then(|out| {
            let combined = format!(
                "{}\n{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            for line in combined.lines() {
                let l = line.trim();
                if l.to_lowercase().starts_with("xray ") {
                    let token = l.split_whitespace().nth(1)?;
                    if !parse_version_parts(token).is_empty() {
                        return Some(format_version_tag(token));
                    }
                }
            }
            None
        });

        let _ = tx.send(XrayMsg::VersionDetected(parsed));
    });
}

pub fn spawn_xray_update_check(tx: Sender<XrayMsg>) {
    std::thread::spawn(move || {
        let res = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| e.to_string())
            .and_then(|rt| {
                rt.block_on(fetch_github_release(
                    XRAY_API_LATEST,
                    XRAY_FORK_URL,
                    Some(xray_expected_asset_name()),
                ))
            });
        let _ = tx.send(XrayMsg::CheckResult(res));
    });
}

pub fn spawn_xray_download_install(
    release_opt: Option<ReleaseInfo>,
    target_path: PathBuf,
    tx: Sender<XrayMsg>,
) {
    std::thread::spawn(move || {
        let rt = match tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        {
            Ok(rt) => rt,
            Err(e) => {
                let _ = tx.send(XrayMsg::InstallFailed(e.to_string()));
                return;
            }
        };

        let result: Result<(PathBuf, String), String> = rt.block_on(async {
            let release = match release_opt {
                Some(r) => r,
                None => {
                    let _ = tx.send(XrayMsg::Progress {
                        stage: "Fetching latest patterniha/Xray-core release...".into(),
                        progress: 0.04,
                    });
                    fetch_github_release(
                        XRAY_API_LATEST,
                        XRAY_FORK_URL,
                        Some(xray_expected_asset_name()),
                    )
                    .await?
                }
            };

            let dl_url = release
                .download_url
                .ok_or("No compatible ZIP asset found in latest Xray release.")?;

            if let Some(parent) = target_path.parent()
                && !parent.exists()
            {
                std::fs::create_dir_all(parent)
                    .map_err(|e| format!("Cannot create target directory: {e}"))?;
            }

            let staged_path = append_path_suffix(&target_path, ".new");
            let _staged_guard = TempGuard(staged_path.clone());

            download_and_extract_single_binary(
                &dl_url,
                &[xray_bin_name()],
                &staged_path,
                "cipherforge_xray",
                |stage, progress| {
                    let _ = tx.send(XrayMsg::Progress { stage, progress });
                },
            )
            .await?;

            let _ = tx.send(XrayMsg::Progress {
                stage: "Installing core binary & cleaning up...".into(),
                progress: 0.95,
            });
            swap_binary_safely(&staged_path, &target_path, ".bak", true)?;

            Ok((target_path, format_version_tag(&release.tag)))
        });

        match result {
            Ok((path, tag)) => {
                let _ = tx.send(XrayMsg::InstallDone { path, tag });
            }
            Err(e) => {
                let _ = tx.send(XrayMsg::InstallFailed(e));
            }
        }
    });
}

pub fn spawn_app_update_check(tx: Sender<AppUpdateMsg>) {
    std::thread::spawn(move || {
        let res = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| e.to_string())
            .and_then(|rt| {
                rt.block_on(fetch_github_release(
                    GITHUB_API_LATEST,
                    GITHUB_RELEASES_URL,
                    None,
                ))
            });
        let _ = tx.send(AppUpdateMsg::CheckResult(res));
    });
}

pub fn spawn_app_self_update(download_url: String, tx: Sender<AppUpdateMsg>) {
    std::thread::spawn(move || {
        let rt = match tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        {
            Ok(rt) => rt,
            Err(e) => {
                let _ = tx.send(AppUpdateMsg::Failed(e.to_string()));
                return;
            }
        };

        let result: Result<PathBuf, String> = rt.block_on(async {
            let current_exe =
                std::env::current_exe().map_err(|e| format!("Cannot resolve current exe: {e}"))?;
            let exe_dir = current_exe
                .parent()
                .ok_or("Cannot determine application directory")?;
            let default_name = if cfg!(windows) {
                "CipherForge.exe"
            } else {
                "CipherForge"
            };
            let current_name = current_exe
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or(default_name)
                .to_string();

            let staged_exe = exe_dir.join(format!("{current_name}.new"));
            let _staged_guard = TempGuard(staged_exe.clone());

            let _ = tx.send(AppUpdateMsg::Progress {
                stage: "Connecting to GitHub...".into(),
                progress: 0.04,
            });

            download_and_extract_single_binary(
                &download_url,
                &[current_name.as_str(), default_name],
                &staged_exe,
                "cipherforge_app_update",
                |stage, progress| {
                    let _ = tx.send(AppUpdateMsg::Progress { stage, progress });
                },
            )
            .await?;

            let _ = tx.send(AppUpdateMsg::Progress {
                stage: "Installing update & preparing restart...".into(),
                progress: 0.95,
            });
            // Keep `.old` until next startup because Windows locks running executables.
            swap_binary_safely(&staged_exe, &current_exe, ".old", false)?;

            Ok(current_exe)
        });

        match result {
            Ok(exe_path) => {
                let _ = tx.send(AppUpdateMsg::ReadyToRestart(exe_path));
            }
            Err(e) => {
                let _ = tx.send(AppUpdateMsg::Failed(e));
            }
        }
    });
}