//! CLIProxyAPI Plus sidecar lifecycle and helpers.
//!
//! Minimal integration to enable routing providers through a local
//! OpenAI-compatible endpoint exposed by the sidecar.
//! This module intentionally keeps configuration light so it can be
//! introduced without broad config schema changes. It uses `~/.nsh` for
//! path state and simple files for pid/port/version.

use anyhow::{Context, Result};
use std::io::Write;
use std::path::PathBuf;
use std::process::{Child, Command};
use std::time::Duration;

pub const CLIPROXYAPI_RELEASES_URL: &str =
    "https://api.github.com/repos/router-for-me/CLIProxyAPIPlus/releases/latest";

pub const NOT_INSTALLED: &str = "CLIProxyAPI is not installed, and nsh can no longer download it, \
     because its project was removed from GitHub";

// ── Path helpers ─────────────────────────────────────────────────────────────

pub fn nsh_dir() -> PathBuf {
    crate::config::Config::nsh_dir()
}

pub fn bin_dir() -> PathBuf {
    nsh_dir().join("bin")
}

pub fn exe_path() -> PathBuf {
    #[cfg(windows)]
    {
        bin_dir().join("cliproxyapi.exe")
    }
    #[cfg(not(windows))]
    {
        bin_dir().join("cliproxyapi")
    }
}

pub fn port_file() -> PathBuf {
    nsh_dir().join("cliproxyapi.port")
}

pub fn pid_file() -> PathBuf {
    nsh_dir().join("cliproxyapi.pid")
}

pub fn version_file() -> PathBuf {
    nsh_dir().join("cliproxyapi.version")
}

pub fn config_file() -> PathBuf {
    nsh_dir().join("cliproxyapi-config.yaml")
}

pub fn auth_dir() -> PathBuf {
    nsh_dir().join("cliproxyapi-auth")
}

pub fn log_file() -> PathBuf {
    let logs = nsh_dir().join("logs");
    let _ = std::fs::create_dir_all(&logs);
    logs.join("cliproxyapi.log")
}

pub fn last_check_file() -> PathBuf {
    nsh_dir().join("cliproxyapi-last-check")
}

// ── Platform detection ───────────────────────────────────────────────────────

/// Map host platform to asset name fragment used by releases.
pub fn detect_platform_asset() -> Option<String> {
    let os = std::env::consts::OS;
    let arch = std::env::consts::ARCH;
    let target = match (os, arch) {
        ("macos", "aarch64") => "darwin-arm64",
        ("macos", "x86_64") => "darwin-amd64",
        ("linux", "x86_64") => "linux-amd64",
        ("linux", "aarch64") => "linux-arm64",
        ("windows", "x86_64") => "windows-amd64.exe",
        ("windows", "aarch64") => "windows-arm64.exe",
        _ => return None,
    };
    Some(target.to_string())
}

// ── Update checking and install ─────────────────────────────────────────────

/// Check GitHub for a newer sidecar release. Returns (url, tag) if newer.
pub async fn check_for_update() -> Result<Option<(String, String)>> {
    let client = reqwest::Client::builder()
        .user_agent("nsh-daemon")
        .timeout(Duration::from_secs(30))
        .build()?;

    let resp = client
        .get(CLIPROXYAPI_RELEASES_URL)
        .send()
        .await?
        .error_for_status()?
        .json::<serde_json::Value>()
        .await?;

    let new_version = resp["tag_name"].as_str().unwrap_or("").to_string();
    if new_version.is_empty() {
        return Ok(None);
    }
    let current_version = std::fs::read_to_string(version_file()).unwrap_or_default();
    if new_version.trim() == current_version.trim() {
        return Ok(None);
    }

    let target = match detect_platform_asset() {
        Some(t) => t,
        None => return Ok(None),
    };

    let empty: Vec<serde_json::Value> = Vec::new();
    let assets = resp["assets"].as_array().unwrap_or(&empty);
    let asset = match assets
        .iter()
        .find(|a| a["name"].as_str().unwrap_or("").contains(&target))
    {
        Some(a) => a,
        None => return Ok(None),
    };
    let url = asset["browser_download_url"]
        .as_str()
        .unwrap_or("")
        .to_string();
    if url.is_empty() {
        return Ok(None);
    }
    Ok(Some((url, new_version)))
}

/// Download and write the sidecar binary atomically.
pub async fn download_and_install(url: &str, version: &str) -> Result<PathBuf> {
    let client = reqwest::Client::builder()
        .user_agent("nsh-daemon")
        .timeout(Duration::from_secs(120))
        .build()?;
    std::fs::create_dir_all(bin_dir())?;
    let dest = exe_path();
    let tmp_path = dest.with_extension("tmp");
    let bytes = client
        .get(url)
        .send()
        .await?
        .error_for_status()?
        .bytes()
        .await?;

    // If a tarball, try to extract the binary entry; else write directly
    if url.ends_with(".tar.gz") || url.ends_with(".tgz") {
        let decoder = flate2::read::GzDecoder::new(&bytes[..]);
        let mut archive = tar::Archive::new(decoder);
        let mut written = false;
        for entry in archive.entries()? {
            let mut entry = entry?;
            let path = entry.path()?.to_path_buf();
            if path
                .file_name()
                .map(|n| {
                    let s = n.to_string_lossy();
                    s.starts_with("CLIProxyAPI") || s == "cliproxyapi" || s == "cli-proxy-api"
                })
                .unwrap_or(false)
            {
                let mut file = std::fs::File::create(&tmp_path)?;
                std::io::copy(&mut entry, &mut file)?;
                written = true;
                break;
            }
        }
        if !written {
            anyhow::bail!("sidecar binary not found in archive");
        }
    } else {
        std::fs::write(&tmp_path, &bytes)?;
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&tmp_path, std::fs::Permissions::from_mode(0o755));
    }

    std::fs::rename(&tmp_path, &dest)?;
    let _ = std::fs::write(version_file(), version);
    let _ = std::fs::write(last_check_file(), chrono::Utc::now().to_rfc3339());
    Ok(dest)
}

pub fn is_installed() -> bool {
    exe_path().exists()
}

// ── Port helpers ────────────────────────────────────────────────────────────

pub fn pick_random_port() -> Result<u16> {
    let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    drop(listener);
    Ok(port)
}

pub fn get_port() -> Option<u16> {
    std::fs::read_to_string(port_file())
        .ok()
        .and_then(|s| s.trim().parse().ok())
}

/// Convenience base URL like `http://127.0.0.1:{port}/v1`.
pub fn base_url() -> Option<String> {
    get_port().map(|p| format!("http://127.0.0.1:{p}/v1"))
}

// ── Config file ─────────────────────────────────────────────────────────────

/// The API key that all installations shared before each one got its own.
const SHARED_API_KEY: &str = "nsh-internal";

/// The key that the sidecar accepts: the one in the config that it was started with.
pub fn api_key() -> String {
    std::fs::read_to_string(config_file())
        .ok()
        .and_then(|config| {
            let (_, keys) = config.split_once("api-keys:")?;
            let key = keys
                .lines()
                .find_map(|line| line.trim().strip_prefix("- "))?;
            Some(key.trim_matches('"').to_string())
        })
        .unwrap_or_else(|| SHARED_API_KEY.to_string())
}

pub fn generate_config(port: u16) -> Result<PathBuf> {
    let auth = auth_dir();
    std::fs::create_dir_all(&auth)?;
    let path = config_file();
    let mut key = api_key();
    if key == SHARED_API_KEY {
        key = hex::encode(rand::random::<[u8; 32]>());
    }
    let content = format!(
        r#"host: "127.0.0.1"
port: {port}
auth-dir: "{}"
api-keys:
  - "{key}"
debug: false
"#,
        auth.display()
    );
    // Other users must not read the key. A temporary file is private (0600).
    let mut file = tempfile::NamedTempFile::new_in(nsh_dir())?;
    file.write_all(content.as_bytes())?;
    file.persist(&path)?;
    Ok(path)
}

// ── Lifecycle ───────────────────────────────────────────────────────────────

pub fn start_sidecar(port: u16) -> Result<Child> {
    let exe = exe_path();
    if !exe.exists() {
        anyhow::bail!(NOT_INSTALLED);
    }
    let cfg = generate_config(port)?;
    let log = log_file();
    let out = std::fs::File::create(&log)?;
    let err = out.try_clone()?;
    // The port is in the config. The sidecar has no option for it, and it ends
    // when it gets an option that it does not know.
    let child = Command::new(&exe)
        // The sidecar loads the .env file of its folder. A project must not control it.
        .current_dir(nsh_dir())
        .arg("--config")
        .arg(&cfg)
        .stdout(std::process::Stdio::from(out))
        .stderr(std::process::Stdio::from(err))
        .spawn()
        .context("Failed to spawn CLIProxyAPI")?;
    let _ = std::fs::write(pid_file(), child.id().to_string());
    let _ = std::fs::write(port_file(), port.to_string());
    Ok(child)
}

/// The process in the pid file, if it is the sidecar. After a crash or a reboot
/// the number can belong to a dead child or to another program.
#[cfg(unix)]
fn sidecar_pid() -> Option<i32> {
    let pid: i32 = std::fs::read_to_string(pid_file())
        .ok()?
        .trim()
        .parse()
        .ok()?;
    #[cfg(target_os = "linux")]
    let command = std::fs::read(format!("/proc/{pid}/cmdline")).ok()?;
    #[cfg(not(target_os = "linux"))]
    let command = Command::new("ps")
        .args(["-ww", "-o", "command=", "-p", &pid.to_string()])
        .output()
        .ok()?
        .stdout;
    // Match only the ASCII part of the path: ps can escape the rest.
    String::from_utf8_lossy(&command)
        .replace('\0', " ")
        .contains("cliproxyapi --config ")
        .then_some(pid)
}

pub fn stop_sidecar() -> Result<()> {
    #[cfg(unix)]
    if let Some(pid) = sidecar_pid() {
        // SAFETY: sidecar_pid checked that this pid is the sidecar. SIGTERM is the
        // standard graceful shutdown; if the process has just exited it does nothing.
        unsafe {
            libc::kill(pid, libc::SIGTERM);
        }
    }
    #[cfg(windows)]
    if let Ok(pid_str) = std::fs::read_to_string(pid_file())
        && let Ok(pid) = pid_str.trim().parse::<i32>()
    {
        let _ = Command::new("taskkill")
            .args(["/PID", &pid.to_string(), "/F"])
            .output();
    }
    let _ = std::fs::remove_file(pid_file());
    let _ = std::fs::remove_file(port_file());
    Ok(())
}

pub fn is_sidecar_running() -> bool {
    #[cfg(unix)]
    {
        sidecar_pid().is_some()
    }
    #[cfg(not(unix))]
    {
        pid_file().exists() && port_file().exists()
    }
}

/// Waits up to ten seconds for the sidecar to accept connections, as long as it is alive.
fn accepts_connections(port: u16, mut is_alive: impl FnMut() -> bool) -> bool {
    let address = std::net::SocketAddr::from(([127, 0, 0, 1], port));
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while is_alive() && std::time::Instant::now() < deadline {
        if std::net::TcpStream::connect_timeout(&address, Duration::from_secs(1)).is_ok() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    false
}

pub fn ensure_running() -> Result<u16> {
    // Two callers at the same time would start two sidecars.
    static STARTING: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _starting = STARTING.lock().unwrap_or_else(|e| e.into_inner());

    if is_sidecar_running()
        && api_key() != SHARED_API_KEY
        && let Some(p) = get_port()
        && accepts_connections(p, || true)
    {
        return Ok(p);
    }
    stop_sidecar()?;
    let port = pick_random_port()?;
    let mut child = start_sidecar(port)?;
    let started = accepts_connections(port, || matches!(child.try_wait(), Ok(None)));
    // Without a wait, a sidecar that dies later stays in the process table.
    std::thread::spawn(move || child.wait());
    if !started {
        stop_sidecar()?;
        anyhow::bail!("CLIProxyAPI did not start. See {}", log_file().display());
    }
    Ok(port)
}

// ── Health check / simple test ─────────────────────────────────────────────

pub async fn health_check(port: u16) -> bool {
    let client = reqwest::Client::new();
    let url = format!("http://127.0.0.1:{port}/v1/models");
    client
        .get(&url)
        .bearer_auth(api_key())
        .timeout(Duration::from_secs(5))
        .send()
        .await
        .map(|r| r.status().is_success())
        .unwrap_or(false)
}

pub async fn test_provider(port: u16, model: &str) -> Result<bool> {
    let client = reqwest::Client::new();
    let url = format!("http://127.0.0.1:{port}/v1/chat/completions");
    let body = serde_json::json!({
        "model": model,
        "messages": [{"role": "user", "content": "Say ok"}],
        "max_tokens": 5,
    });
    let resp = client
        .post(&url)
        .bearer_auth(api_key())
        .json(&body)
        .timeout(Duration::from_secs(15))
        .send()
        .await?;
    Ok(resp.status().is_success())
}

// ── OAuth login flag mapping and runner ─────────────────────────────────────

pub fn login_flag_for_provider(provider: &str) -> Option<&'static str> {
    match provider {
        "copilot" => Some("--github-copilot-login"),
        "claude_sub" => Some("--claude-login"),
        "codex_sub" => Some("--codex-login"),
        "gemini_sub" => Some("--login"),
        "kiro" => Some("--kiro-login"),
        "qwen" => Some("--qwen-login"),
        "iflow" => Some("--iflow-login"),
        _ => None,
    }
}

/// Whether the sidecar holds a login for this provider. The type is in the file, because a
/// Gemini login has the name of the account.
pub fn has_login(provider: &str) -> bool {
    let vendor = provider.trim_end_matches("_sub");
    let Ok(files) = std::fs::read_dir(auth_dir()) else {
        return false;
    };
    files
        .flatten()
        .filter_map(|file| std::fs::read(file.path()).ok())
        .filter_map(|login| serde_json::from_slice::<serde_json::Value>(&login).ok())
        .any(|login| {
            login["type"]
                .as_str()
                .is_some_and(|kind| kind.to_lowercase().contains(vendor))
        })
}

pub fn run_oauth_login(provider: &str) -> Result<bool> {
    let exe = exe_path();
    if !exe.exists() {
        anyhow::bail!(NOT_INSTALLED);
    }
    let flag = login_flag_for_provider(provider)
        .ok_or_else(|| anyhow::anyhow!("No login flow defined for provider '{provider}'"))?;
    // The config names the folder for the login
    let config = match config_file() {
        path if path.exists() => path,
        _ => generate_config(8317)?,
    };
    let mut child = Command::new(&exe)
        .current_dir(nsh_dir())
        .arg(flag)
        .arg("--no-browser")
        .arg("--config")
        .arg(&config)
        .stdin(std::process::Stdio::inherit())
        .stdout(std::process::Stdio::inherit())
        .stderr(std::process::Stdio::inherit())
        .spawn()
        .context("Failed to spawn CLIProxyAPI login")?;
    child.wait()?;
    // The exit code is 0 after a cancelled login too
    Ok(has_login(provider))
}

#[derive(Debug, Clone)]
pub struct DetectedOAuthProvider {
    pub provider: String,
    pub source: String,
    pub authenticated: bool,
}

/// Best-effort scan of common OAuth token locations used by CLIProxyAPI or tools.
pub fn detect_existing_oauth_tokens() -> Vec<DetectedOAuthProvider> {
    let mut found = Vec::new();
    let home = dirs::home_dir().unwrap_or_default();

    // Sidecar auth dirs
    for dir in [
        auth_dir(),
        home.join(".cli-proxy-api"),
        home.join(".config/cliproxyapi"),
    ] {
        if dir.is_dir()
            && let Ok(rd) = std::fs::read_dir(&dir)
        {
            for ent in rd.flatten() {
                let name = ent.file_name().to_string_lossy().to_string();
                if !name.ends_with(".json") {
                    continue;
                }
                let provider = if name.starts_with("codex-") {
                    "codex_sub"
                } else if name.starts_with("copilot-") {
                    "copilot"
                } else if name.starts_with("claude-") {
                    "claude_sub"
                } else if name.starts_with("gemini-") {
                    "gemini_sub"
                } else if name.starts_with("qwen-") {
                    "qwen"
                } else if name.starts_with("iflow-") {
                    "iflow"
                } else if name.starts_with("kiro-") {
                    "kiro"
                } else {
                    continue;
                };
                found.push(DetectedOAuthProvider {
                    provider: provider.to_string(),
                    source: format!("{}", dir.join(&name).display()),
                    authenticated: true,
                });
            }
        }
    }

    // Copilot
    for p in [
        home.join(".config/github-copilot/hosts.json"),
        home.join(".config/github-copilot/apps.json"),
    ] {
        if p.exists() {
            found.push(DetectedOAuthProvider {
                provider: "copilot".into(),
                source: format!("{}", p.display()),
                authenticated: true,
            });
        }
    }

    // Claude Code
    for p in [
        home.join(".claude/credentials.json"),
        home.join(".config/claude-code/credentials.json"),
        home.join(".config/claude-code/config.json"),
        home.join(".claude/settings.json"),
    ] {
        if p.exists() {
            found.push(DetectedOAuthProvider {
                provider: "claude_sub".into(),
                source: format!("{}", p.display()),
                authenticated: true,
            });
        }
    }

    found.dedup_by(|a, b| a.provider == b.provider);
    found
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::EnvVarGuard;
    use serial_test::serial;

    fn temp_home_env() -> (tempfile::TempDir, EnvVarGuard, EnvVarGuard, EnvVarGuard) {
        let home = tempfile::tempdir().unwrap();
        let home_guard = EnvVarGuard::set("HOME", home.path());
        let xdg_config_guard = EnvVarGuard::remove("XDG_CONFIG_HOME");
        let xdg_data_guard = EnvVarGuard::remove("XDG_DATA_HOME");
        (home, home_guard, xdg_config_guard, xdg_data_guard)
    }

    #[test]
    #[serial]
    fn path_helpers_and_config_generation_use_nsh_dir() {
        let (home, _home_guard, _xdg_config_guard, _xdg_data_guard) = temp_home_env();
        let expected_nsh_dir = home.path().join(".nsh");

        assert_eq!(nsh_dir(), expected_nsh_dir);
        assert_eq!(bin_dir(), expected_nsh_dir.join("bin"));
        assert_eq!(port_file(), expected_nsh_dir.join("cliproxyapi.port"));
        assert_eq!(pid_file(), expected_nsh_dir.join("cliproxyapi.pid"));
        assert_eq!(version_file(), expected_nsh_dir.join("cliproxyapi.version"));
        assert_eq!(
            config_file(),
            expected_nsh_dir.join("cliproxyapi-config.yaml")
        );
        assert_eq!(auth_dir(), expected_nsh_dir.join("cliproxyapi-auth"));
        assert_eq!(
            last_check_file(),
            expected_nsh_dir.join("cliproxyapi-last-check")
        );

        let log_path = log_file();
        assert_eq!(
            log_path,
            expected_nsh_dir.join("logs").join("cliproxyapi.log")
        );
        assert!(expected_nsh_dir.join("logs").is_dir());

        let path = generate_config(8317).unwrap();
        let content = std::fs::read_to_string(&path).unwrap();
        assert_eq!(path, config_file());
        assert!(content.contains("port: 8317"));
        assert!(content.contains(&format!("auth-dir: \"{}\"", auth_dir().display())));
        assert!(auth_dir().is_dir());
    }

    #[test]
    #[serial]
    fn base_url_and_oauth_detection_use_home_state() {
        let (home, _home_guard, _xdg_config_guard, _xdg_data_guard) = temp_home_env();

        std::fs::create_dir_all(auth_dir()).unwrap();
        std::fs::write(port_file(), "9876").unwrap();
        std::fs::write(auth_dir().join("gemini-session.json"), "{}").unwrap();

        let claude_dir = home.path().join(".claude");
        std::fs::create_dir_all(&claude_dir).unwrap();
        std::fs::write(claude_dir.join("credentials.json"), "{}").unwrap();

        assert_eq!(get_port(), Some(9876));
        assert_eq!(base_url().as_deref(), Some("http://127.0.0.1:9876/v1"));

        let detected = detect_existing_oauth_tokens();
        assert!(detected.iter().any(|entry| entry.provider == "gemini_sub"));
        assert!(detected.iter().any(|entry| entry.provider == "claude_sub"));
    }

    #[cfg(unix)]
    #[test]
    #[serial]
    fn every_installation_gets_its_own_private_key() {
        use std::os::unix::fs::PermissionsExt;
        let new_key = || {
            let _home = temp_home_env();
            let path = generate_config(8317).unwrap();
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
            let key = api_key();
            assert!(std::fs::read_to_string(&path).unwrap().contains(&key));
            generate_config(8318).unwrap();
            assert_eq!(api_key(), key, "a restart keeps the key");
            key
        };
        let (first, second) = (new_key(), new_key());

        assert_ne!(first, second);
        assert_eq!(first.len(), 64);
    }

    #[cfg(unix)]
    #[test]
    #[serial]
    fn a_sidecar_with_the_shared_key_is_restarted_with_its_own_key() {
        let _home = temp_home_env();
        install_sidecar(LISTENING_SIDECAR);
        let _stop = scopeguard::guard((), |_| stop_sidecar().unwrap());
        let old_port = ensure_running().unwrap();
        // The config of a sidecar that an older nsh started.
        let config = std::fs::read_to_string(config_file()).unwrap();
        std::fs::write(config_file(), config.replace(&api_key(), SHARED_API_KEY)).unwrap();
        assert_eq!(api_key(), SHARED_API_KEY, "requests use the key that it accepts");

        let port = ensure_running().unwrap();

        assert_ne!(port, old_port);
        assert_ne!(api_key(), SHARED_API_KEY);
        assert_eq!(ensure_running().unwrap(), port);
    }

    /// A sidecar that reads its port from its config. Like CLIProxyAPI, it has no
    /// option for the port and ends when it gets an option that it does not know.
    #[cfg(unix)]
    const LISTENING_SIDECAR: &str = r#"#!/usr/bin/env perl
use IO::Socket::INET;
die "unknown option: @ARGV" if @ARGV != 2;
open(my $config, "<", $ARGV[1]) or die;
my ($port) = map { /^port: (\d+)/ } <$config>;
my $server = IO::Socket::INET->new(LocalAddr => "127.0.0.1", LocalPort => $port, Listen => 5) or die;
close($server->accept) while 1;
"#;

    #[cfg(unix)]
    fn install_sidecar(script: &str) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::create_dir_all(bin_dir()).unwrap();
        std::fs::write(exe_path(), script).unwrap();
        std::fs::set_permissions(exe_path(), std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    #[cfg(unix)]
    fn accepts_connections_on(port: u16) -> bool {
        std::net::TcpStream::connect(("127.0.0.1", port)).is_ok()
    }

    #[cfg(unix)]
    #[test]
    #[serial]
    fn a_sidecar_that_died_is_started_again() {
        let _home = temp_home_env();
        install_sidecar(LISTENING_SIDECAR);
        let _stop = scopeguard::guard((), |_| stop_sidecar().unwrap());

        let port = ensure_running().unwrap();
        assert!(accepts_connections_on(port));
        assert_eq!(ensure_running().unwrap(), port, "a live sidecar is kept");

        let pid: i32 = std::fs::read_to_string(pid_file())
            .unwrap()
            .parse()
            .unwrap();
        // SAFETY: the pid is that of the sidecar that this test started.
        unsafe { libc::kill(pid, libc::SIGKILL) };
        for _ in 0..100 {
            if !is_sidecar_running() {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        assert!(!is_sidecar_running(), "a dead sidecar must not count as running");

        assert!(accepts_connections_on(ensure_running().unwrap()));
    }

    #[cfg(unix)]
    #[test]
    #[serial]
    fn a_pid_file_that_names_another_program_is_not_trusted() {
        let _home = temp_home_env();
        install_sidecar(LISTENING_SIDECAR);
        let _stop = scopeguard::guard((), |_| stop_sidecar().unwrap());
        let mut other = Command::new("sleep").arg("60").spawn().unwrap();
        let write_stale_files = || {
            std::fs::write(pid_file(), other.id().to_string()).unwrap();
            std::fs::write(port_file(), "1").unwrap();
        };

        write_stale_files();
        let running = is_sidecar_running();
        stop_sidecar().unwrap();
        write_stale_files();
        let port = ensure_running().unwrap();
        let started = accepts_connections_on(port);
        stop_sidecar().unwrap();
        std::thread::sleep(Duration::from_millis(200));
        let other_ended = other.try_wait().unwrap();
        let _ = other.kill();
        let _ = other.wait();

        assert!(!running, "another program must not count as the sidecar");
        assert!(started, "the sidecar should be started on port {port}");
        assert_eq!(other_ended, None, "the other program must be left alone");
    }

    #[cfg(unix)]
    #[test]
    #[serial]
    fn the_sidecar_does_not_run_in_the_folder_of_the_user() {
        let (home, _home_guard, _xdg_config_guard, _xdg_data_guard) = temp_home_env();
        install_sidecar("#!/bin/sh\npwd -P >> \"$HOME/folders\"\n");

        start_sidecar(8317).unwrap().wait().unwrap();
        run_oauth_login("claude_sub").unwrap();

        let folder = nsh_dir().canonicalize().unwrap();
        let folders = std::fs::read_to_string(home.path().join("folders")).unwrap();
        assert_eq!(folders, format!("{0}\n{0}\n", folder.display()));
    }

    #[cfg(unix)]
    #[test]
    #[serial]
    fn a_sidecar_that_ends_at_once_is_an_error() {
        let _home = temp_home_env();
        install_sidecar("#!/bin/sh\nexit 3\n");

        let error = ensure_running().unwrap_err().to_string();

        assert!(error.contains("cliproxyapi.log"), "{error}");
        assert_eq!(get_port(), None);
        assert!(!is_sidecar_running());
    }

    #[test]
    fn login_flag_for_provider_returns_expected_mappings() {
        assert_eq!(
            login_flag_for_provider("copilot"),
            Some("--github-copilot-login")
        );
        assert_eq!(
            login_flag_for_provider("claude_sub"),
            Some("--claude-login")
        );
        assert_eq!(login_flag_for_provider("codex_sub"), Some("--codex-login"));
        assert_eq!(login_flag_for_provider("gemini_sub"), Some("--login"));
        assert_eq!(login_flag_for_provider("unknown"), None);
    }
}
