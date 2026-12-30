use hickory_resolver::{ResolverBuilder, name_server::TokioConnectionProvider};
use sha2::{Digest, Sha256};

pub(super) fn handle_autoconfigure_command(interactive: bool) -> anyhow::Result<()> {
    crate::autoconfigure::run_autoconfigure(interactive)?;
    Ok(())
}

pub(super) fn handle_restart_command() -> anyhow::Result<()> {
    eprint!("nsh: signaling daemon restart...");
    super::daemon_runtime::signal_daemon_restart();
    std::thread::sleep(std::time::Duration::from_millis(1000));
    crate::daemon_client::ensure_global_daemon_running()?;
    eprintln!(" done");
    Ok(())
}

pub(super) async fn handle_update_command() -> anyhow::Result<()> {
    eprintln!("nsh: checking for updates...");

    let target = match current_target_triple() {
        Some(target) => target,
        None => {
            let arch = std::env::consts::ARCH;
            let os = std::env::consts::OS;
            eprintln!("nsh: unsupported platform {os}/{arch}. Build from source:");
            eprintln!("  {BUILD_FROM_SOURCE}");
            std::process::exit(1);
        }
    };

    let records = match resolve_update_txt().await {
        Ok(records) => records,
        Err(error) => {
            eprintln!("nsh: DNS lookup failed: {error}");
            eprintln!("  Falling back to dig...");
            match resolve_update_txt_fallback() {
                Ok(records) => records,
                Err(fallback_error) => {
                    eprintln!("nsh: DNS fallback also failed: {fallback_error}");
                    std::process::exit(1);
                }
            }
        }
    };

    let (version, expected_sha) = match find_latest_for_target(&records, target) {
        Some(found) => found,
        None => {
            eprintln!("nsh: no release found for {target} in DNS records");
            std::process::exit(1);
        }
    };

    let current_version = env!("CARGO_PKG_VERSION");
    if crate::util::compare_versions(&version, current_version) != std::cmp::Ordering::Greater {
        eprintln!("nsh: already up to date (v{current_version})");
        return Ok(());
    }

    eprintln!("nsh: v{version} available (current: v{current_version})");

    let url = format!(
        "https://github.com/fluffypony/nsh/releases/download/v{version}/nsh-{target}.tar.gz"
    );
    eprintln!("nsh: downloading {target}...");
    let client = reqwest::Client::builder()
        .connect_timeout(std::time::Duration::from_secs(10))
        .read_timeout(std::time::Duration::from_secs(60))
        .build()?;
    let download_response = client.get(&url).send().await?;
    if download_response.status() == reqwest::StatusCode::NOT_FOUND {
        eprintln!("nsh: no pre-built binary available. Build from source:");
        eprintln!("  {BUILD_FROM_SOURCE}");
        std::process::exit(1);
    }
    let download_response = download_response.error_for_status()?;

    let bytes = download_response.bytes().await?;

    let staging_dir = crate::config::Config::nsh_dir().join("updates");
    std::fs::create_dir_all(&staging_dir)?;
    let staged_path = staging_dir.join(format!("nsh-{version}-{target}"));

    let decoder = flate2::read::GzDecoder::new(&bytes[..]);
    let mut archive = tar::Archive::new(decoder);
    let mut found = false;
    for entry in archive.entries()? {
        let mut entry = entry?;
        let path = entry.path()?.to_path_buf();
        // `nsh` or `nsh.exe`: the core program. The shim beside it is `nsh-shim`.
        if path.file_stem().is_some_and(|name| name == "nsh") {
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(&staged_path)?;
            std::io::copy(&mut entry, &mut file)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&staged_path, std::fs::Permissions::from_mode(0o755))?;
            }
            found = true;
            break;
        }
    }

    if !found {
        let _ = std::fs::remove_file(&staged_path);
        eprintln!("nsh: binary not found in archive");
        std::process::exit(1);
    }

    let actual_sha = sha256_file(&staged_path)?;
    if actual_sha != expected_sha {
        let _ = std::fs::remove_file(&staged_path);
        eprintln!("nsh: SHA256 verification failed!");
        eprintln!("  Expected: {expected_sha}");
        eprintln!("  Got:      {actual_sha}");
        std::process::exit(1);
    }
    eprintln!("nsh: SHA256 verified (DNS ✓)");

    let current_exe = std::env::current_exe()?;
    let pending_path = crate::config::Config::nsh_dir().join("update_pending");
    let pending_info = serde_json::json!({
        "version": version,
        "staged_path": staged_path.to_string_lossy(),
        "target_binary": current_exe.to_string_lossy(),
        "sha256": expected_sha,
        "downloaded_at": chrono::Utc::now().to_rfc3339(),
    });
    atomic_write(
        &pending_path,
        serde_json::to_string_pretty(&pending_info)?.as_bytes(),
    )?;

    apply_pending_update()?;
    eprintln!("nsh: update applied, daemon will restart gracefully");
    Ok(())
}

fn parse_dns_txt_records(raw: &str) -> Vec<(String, String, String)> {
    fn valid_version(version: &str) -> bool {
        !version.is_empty()
            && version
                .chars()
                .all(|c| c.is_ascii_digit() || c == '.' || c == '-')
    }

    fn valid_target(target: &str) -> bool {
        !target.is_empty()
            && target
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    }

    raw.lines()
        .filter_map(|line| {
            let cleaned = line.trim().trim_matches('"');
            let parts: Vec<&str> = cleaned.splitn(3, ':').collect();
            if parts.len() == 3 {
                let (version, target, sha) = (parts[0], parts[1], parts[2]);
                if valid_version(version)
                    && valid_target(target)
                    && sha.len() == 64
                    && sha.chars().all(|c| c.is_ascii_hexdigit())
                {
                    return Some((version.to_string(), target.to_string(), sha.to_string()));
                }
            }
            None
        })
        .collect()
}

async fn resolve_update_txt() -> anyhow::Result<Vec<(String, String, String)>> {
    lookup_update_txt(hickory_resolver::Resolver::builder_tokio()?).await
}

async fn lookup_update_txt(
    mut builder: ResolverBuilder<TokioConnectionProvider>,
) -> anyhow::Result<Vec<(String, String, String)>> {
    // The records of all targets need more than the 512 bytes that a lookup accepts without EDNS.
    // Some routers send them anyway, and the lookup then ends in a timeout.
    builder.options_mut().edns0 = true;
    // With the dot at the end, a failed lookup does not go on to the search domains.
    let response = builder.build().txt_lookup("update.nsh.tools.").await?;
    let mut raw = String::new();
    for record in response.iter() {
        let txt = record.to_string();
        raw.push_str(txt.trim().trim_matches('"'));
        raw.push('\n');
    }
    let records = parse_dns_txt_records(&raw);
    if records.is_empty() {
        anyhow::bail!("no valid version:target:sha256 records found in DNS TXT");
    }
    Ok(records)
}

fn resolve_update_txt_fallback() -> anyhow::Result<Vec<(String, String, String)>> {
    let output = std::process::Command::new("dig")
        .args(["+short", "TXT", "update.nsh.tools"])
        .output()?;
    if !output.status.success() {
        anyhow::bail!("dig command failed");
    }
    let text = String::from_utf8_lossy(&output.stdout);
    let records = parse_dns_txt_records(&text);
    if records.is_empty() {
        anyhow::bail!("no valid version:target:sha256 records in dig output");
    }
    Ok(records)
}

fn current_target_triple() -> Option<&'static str> {
    let arch = std::env::consts::ARCH;
    let os = std::env::consts::OS;
    match (os, arch) {
        ("macos", "aarch64") => Some("aarch64-apple-darwin"),
        ("macos", "x86_64") => Some("x86_64-apple-darwin"),
        ("freebsd", "x86") => Some("i686-unknown-freebsd"),
        ("freebsd", "x86_64") => Some("x86_64-unknown-freebsd"),
        ("linux", "x86") => Some("i686-unknown-linux-gnu"),
        ("linux", "x86_64") => Some("x86_64-unknown-linux-gnu"),
        ("linux", "aarch64") => Some("aarch64-unknown-linux-gnu"),
        ("linux", "riscv64") => Some("riscv64gc-unknown-linux-gnu"),
        ("windows", "x86_64") => Some("x86_64-pc-windows-msvc"),
        ("windows", "aarch64") => Some("aarch64-pc-windows-msvc"),
        _ => None,
    }
}

fn find_latest_for_target(
    records: &[(String, String, String)],
    target: &str,
) -> Option<(String, String)> {
    let mut best: Option<(String, String)> = None;
    for (version, record_target, sha) in records {
        if record_target == target {
            match &best {
                Some((best_version, _)) => {
                    if crate::util::compare_versions(version, best_version)
                        == std::cmp::Ordering::Greater
                    {
                        best = Some((version.clone(), sha.clone()));
                    }
                }
                None => best = Some((version.clone(), sha.clone())),
            }
        }
    }
    best
}

fn sha256_file(path: &std::path::Path) -> anyhow::Result<String> {
    use std::io::Read;

    let mut file = std::fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 8192];
    loop {
        let bytes_read = file.read(&mut buffer)?;
        if bytes_read == 0 {
            break;
        }
        hasher.update(&buffer[..bytes_read]);
    }
    Ok(format!("{:x}", hasher.finalize()))
}

const BUILD_FROM_SOURCE: &str = "cargo install --locked --git https://github.com/fluffypony/nsh nsh";

pub(super) fn apply_pending_update() -> anyhow::Result<()> {
    let pending_path = crate::config::Config::nsh_dir().join("update_pending");
    if !pending_path.exists() {
        return Ok(());
    }
    let content = std::fs::read_to_string(&pending_path)?;
    let info: serde_json::Value = match serde_json::from_str(&content) {
        Ok(value) => value,
        Err(_) => {
            let _ = std::fs::remove_file(&pending_path);
            anyhow::bail!("corrupt update_pending file, removed");
        }
    };

    let version = info["version"].as_str().unwrap_or("");
    let staged_path_str = info["staged_path"].as_str().unwrap_or("");
    let expected_sha = info["sha256"].as_str().unwrap_or("");

    let staged_path = std::path::PathBuf::from(staged_path_str);
    // The installer can have put this version or a newer one here since the download.
    let is_newer = crate::util::compare_versions(version, env!("CARGO_PKG_VERSION"))
        == std::cmp::Ordering::Greater;
    if !is_newer || !staged_path.exists() {
        let _ = std::fs::remove_file(&pending_path);
        let _ = std::fs::remove_file(&staged_path);
        return Ok(());
    }

    if expected_sha.is_empty() {
        let _ = std::fs::remove_file(&pending_path);
        anyhow::bail!("update_pending missing sha256");
    }
    let actual_sha = sha256_file(&staged_path)?;
    if actual_sha != expected_sha {
        let _ = std::fs::remove_file(&pending_path);
        let _ = std::fs::remove_file(&staged_path);
        anyhow::bail!("staged binary SHA mismatch");
    }

    let core_dir = crate::config::Config::nsh_dir().join("bin");
    std::fs::create_dir_all(&core_dir)?;
    let core_path = core_dir.join(format!("nsh-core{}", std::env::consts::EXE_SUFFIX));
    let tmp_path = core_dir.join("nsh-core.tmp");
    std::fs::copy(&staged_path, &tmp_path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp_path, std::fs::Permissions::from_mode(0o755))?;
    }

    // The archive fits the processor and the system, but perhaps not the C library. A program
    // that cannot start cannot update itself either. With the real HOME, this start would tell
    // the daemon to restart too early.
    let other_home = tempfile::tempdir_in(&core_dir)?;
    let starts = std::process::Command::new(&tmp_path)
        .arg("--version")
        .env("HOME", other_home.path())
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|status| status.success());
    if !starts {
        for file in [&pending_path, &staged_path, &tmp_path] {
            let _ = std::fs::remove_file(file);
        }
        anyhow::bail!(
            "v{version} does not start on this system, so the installed version stays.\n\
             Build it from source: {BUILD_FROM_SOURCE}"
        );
    }

    // Windows does not let a program overwrite itself, but it can be renamed.
    #[cfg(windows)]
    let _ = std::fs::rename(&core_path, core_dir.join("nsh-core.old"));
    std::fs::rename(&tmp_path, &core_path)?;

    let _ = std::fs::remove_file(&pending_path);
    let _ = std::fs::remove_file(&staged_path);

    eprintln!("nsh: updated to v{version}");

    let notice_path = crate::config::Config::nsh_dir().join("update_notice");
    let _ = std::fs::write(
        &notice_path,
        format!(
            "v{version} installed — queries active immediately, shell hooks refresh on next terminal"
        ),
    );

    super::daemon_runtime::signal_daemon_restart();
    Ok(())
}

fn atomic_write(path: &std::path::Path, data: &[u8]) -> std::io::Result<()> {
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, data)?;
    std::fs::rename(&tmp, path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_dns_txt_records_valid() {
        let raw = "0.2.0:aarch64-apple-darwin:abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234\n\
                   0.2.1:x86_64-unknown-linux-gnu:1111222233334444555566667777888899990000aaaabbbbccccddddeeeeffff\n";
        let records = parse_dns_txt_records(raw);
        assert_eq!(records.len(), 2);
        assert_eq!(records[0].0, "0.2.0");
        assert_eq!(records[0].1, "aarch64-apple-darwin");
        assert_eq!(records[1].0, "0.2.1");
        assert_eq!(records[1].1, "x86_64-unknown-linux-gnu");
    }

    #[test]
    fn parse_dns_txt_records_strips_quotes() {
        let raw = "\"0.1.0:aarch64-apple-darwin:abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234\"";
        let records = parse_dns_txt_records(raw);
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].0, "0.1.0");
    }

    #[test]
    fn parse_dns_txt_records_rejects_bad_sha() {
        let raw = "0.2.0:aarch64-apple-darwin:tooshort\n";
        assert!(parse_dns_txt_records(raw).is_empty());
    }

    #[test]
    fn parse_dns_txt_records_rejects_bad_version() {
        let raw = "v0.2.0:aarch64-apple-darwin:abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234\n";
        assert!(parse_dns_txt_records(raw).is_empty());
    }

    #[test]
    fn parse_dns_txt_records_empty_input() {
        assert!(parse_dns_txt_records("").is_empty());
        assert!(parse_dns_txt_records("\n\n").is_empty());
    }

    #[tokio::test]
    async fn the_records_arrive_from_a_router_that_ignores_the_udp_limit() {
        use hickory_resolver::config::{NameServerConfigGroup, ResolverConfig};
        use hickory_resolver::proto::op::{Message, MessageType};
        use hickory_resolver::proto::rr::{RData, Record, rdata::TXT};

        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let router = socket.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buffer = [0; 1500];
            while let Ok((length, client)) = socket.recv_from(&mut buffer).await {
                let mut message = Message::from_vec(&buffer[..length]).unwrap();
                let name = message.queries()[0].name().clone();
                message.set_message_type(MessageType::Response);
                for target in 0..7 {
                    let text =
                        format!("0.2.0:target-{target}-unknown-linux-gnu:{}", "a".repeat(64));
                    let data = RData::TXT(TXT::new(vec![text]));
                    message.add_answer(Record::from_rdata(name.clone(), 60, data));
                }
                let answer = message.to_vec().unwrap();
                assert!(answer.len() > 512);
                socket.send_to(&answer, client).await.unwrap();
            }
        });

        let servers = NameServerConfigGroup::from_ips_clear(&[router.ip()], router.port(), true);
        let config = ResolverConfig::from_parts(None, Vec::new(), servers);
        let builder = hickory_resolver::Resolver::builder_with_config(config, Default::default());
        let records = lookup_update_txt(builder).await.unwrap();
        assert_eq!(records.len(), 7);
    }

    #[test]
    fn find_latest_for_target_picks_highest_version() {
        let records = vec![
            ("0.1.0".into(), "aarch64-apple-darwin".into(), "sha_a".into()),
            ("0.3.0".into(), "aarch64-apple-darwin".into(), "sha_c".into()),
            ("0.2.0".into(), "aarch64-apple-darwin".into(), "sha_b".into()),
        ];
        let result = find_latest_for_target(&records, "aarch64-apple-darwin");
        assert_eq!(result, Some(("0.3.0".into(), "sha_c".into())));
    }

    #[test]
    fn find_latest_for_target_filters_by_target() {
        let records = vec![
            ("0.5.0".into(), "x86_64-unknown-linux-gnu".into(), "sha_l".into()),
            ("0.1.0".into(), "aarch64-apple-darwin".into(), "sha_m".into()),
        ];
        let result = find_latest_for_target(&records, "aarch64-apple-darwin");
        assert_eq!(result, Some(("0.1.0".into(), "sha_m".into())));
    }

    #[test]
    fn find_latest_for_target_none_when_no_match() {
        let records = vec![
            ("0.1.0".into(), "x86_64-unknown-linux-gnu".into(), "sha".into()),
        ];
        assert!(find_latest_for_target(&records, "aarch64-apple-darwin").is_none());
    }

    #[test]
    fn find_latest_for_target_empty_records() {
        assert!(find_latest_for_target(&[], "any-target").is_none());
    }

    #[cfg(unix)]
    #[test]
    #[cfg(unix)]
    #[serial_test::serial]
    fn apply_pending_update_installs_or_says_why_not() {
        let home = tempfile::tempdir().unwrap();
        let _home = crate::test_support::EnvVarGuard::set("HOME", home.path());
        let nsh_dir = home.path().join(".nsh");
        std::fs::create_dir_all(&nsh_dir).unwrap();
        let staged = nsh_dir.join("staged");
        let core = nsh_dir.join("bin/nsh-core");
        let stage_version = |version: &str, program: &str, sha: &str| {
            std::fs::write(&staged, program).unwrap();
            let info = serde_json::json!({"version": version, "staged_path": staged, "sha256": sha});
            std::fs::write(nsh_dir.join("update_pending"), info.to_string()).unwrap();
        };
        let stage = |program: &str, sha: &str| stage_version("9.9.9", program, sha);

        apply_pending_update().unwrap(); // nothing staged

        stage("new core", "0000");
        let err = apply_pending_update().unwrap_err().to_string();
        assert!(err.contains("SHA mismatch"), "{err}");
        assert!(!core.exists() && !staged.exists());

        let stage_with_its_sha = |program: &str| {
            std::fs::write(&staged, program).unwrap();
            stage(program, &sha256_file(&staged).unwrap());
        };
        let working = "#!/bin/sh\n[ \"$1\" = --version ]\n";
        stage_with_its_sha(working);
        apply_pending_update().unwrap();
        assert_eq!(std::fs::read_to_string(&core).unwrap(), working);
        assert!(!nsh_dir.join("update_pending").exists());

        for broken in ["#!/bin/sh\necho 'GLIBC_9.9 not found' >&2; exit 1\n", "\x7fELF"] {
            stage_with_its_sha(broken);
            let err = apply_pending_update().unwrap_err().to_string();
            assert!(err.contains("does not start on this system"), "{err}");
            assert_eq!(std::fs::read_to_string(&core).unwrap(), working);
            let left = std::fs::read_dir(nsh_dir.join("bin")).unwrap().count();
            assert_eq!((left, staged.exists()), (1, false), "{broken}");
        }

        for version in ["0.0.9", env!("CARGO_PKG_VERSION")] {
            std::fs::write(&staged, "#!/bin/sh\n").unwrap();
            stage_version(version, "#!/bin/sh\n", &sha256_file(&staged).unwrap());
            apply_pending_update().unwrap();
            assert_eq!(std::fs::read_to_string(&core).unwrap(), working, "{version}");
            assert!(!nsh_dir.join("update_pending").exists() && !staged.exists());
        }
    }

    #[test]
    fn current_target_triple_returns_something_on_this_platform() {
        // This test runs on the build platform; it should match one of the known triples
        let result = current_target_triple();
        assert!(result.is_some(), "current platform should be supported");
    }
}
