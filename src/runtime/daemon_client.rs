use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};
use std::time::Duration;

#[cfg(unix)]
use std::os::unix::net::UnixStream;

use crate::daemon::{DaemonRequest, DaemonResponse};

fn log_daemon_client(action: &str, payload: &str) {
    crate::debug_io::daemon_log("daemon.log", action, payload);
}

pub fn send_request(session_id: &str, request: &DaemonRequest) -> anyhow::Result<DaemonResponse> {
    #[cfg(not(unix))]
    {
        let _ = (session_id, request);
        anyhow::bail!("daemon transport is not available on this platform")
    }
    #[cfg(unix)]
    {
        let mut last_err = None;
        for attempt in 0..2 {
            match send_request_once(session_id, request) {
                Ok(resp) => return Ok(resp),
                Err(e) if !can_send_again(&e) => return Err(e),
                Err(e) => {
                    if attempt == 0 {
                        tracing::debug!("send_request attempt 0 failed: {e}, retrying...");
                        std::thread::sleep(Duration::from_millis(100));
                    }
                    last_err = Some(e);
                }
            }
        }
        Err(last_err.unwrap())
    }
}

#[cfg(unix)]
fn send_request_once(session_id: &str, request: &DaemonRequest) -> anyhow::Result<DaemonResponse> {
    let socket_path = crate::daemon::daemon_socket_path(session_id);
    let mut stream = UnixStream::connect(&socket_path)?;
    stream.set_write_timeout(Some(Duration::from_secs(2)))?;
    stream.set_read_timeout(Some(Duration::from_secs(30)))?;

    log_daemon_client(
        "client.send_request",
        &format!("session={session_id}\nrequest={request:?}"),
    );
    nsh_proto::sync_framing::write_message(&mut stream, request)?;

    let response: DaemonResponse = nsh_proto::sync_framing::read_message(&mut stream)
        .map_err(no_valid_reply)?;

    log_daemon_client(
        "client.send_request.response",
        &format!("session={session_id}\nresponse={response:?}"),
    );

    Ok(response)
}

pub fn get_system_info() -> anyhow::Result<crate::context::SystemInfoBundle> {
    let request = DaemonRequest::GetSystemInfo;
    match send_to_global(&request) {
        Ok(DaemonResponse::Ok { data: Some(d) }) => Ok(serde_json::from_value(d)?),
        Ok(other) => anyhow::bail!("unexpected daemon response: {other:?}"),
        Err(e) => Err(e),
    }
}

fn no_valid_reply(error: std::io::Error) -> std::io::Error {
    std::io::Error::new(error.kind(), format!("no valid reply from the daemon: {error}"))
}

/// Whether the daemon was not there or ended before it could answer. After a timeout it can
/// still be at work on the request, and would store a command that comes again twice.
/// `InvalidInput` means that the path is too long for a socket, so nobody listens there.
pub fn can_send_again(error: &anyhow::Error) -> bool {
    use std::io::ErrorKind;
    error.downcast_ref::<std::io::Error>().is_some_and(|error| {
        matches!(
            error.kind(),
            ErrorKind::NotFound
                | ErrorKind::ConnectionRefused
                | ErrorKind::ConnectionReset
                | ErrorKind::BrokenPipe
                | ErrorKind::UnexpectedEof
                | ErrorKind::InvalidInput
        )
    })
}

pub fn try_send_request(session_id: &str, request: &DaemonRequest) -> Option<DaemonResponse> {
    send_request(session_id, request).ok()
}

/// Whether the wrapper of a session does its work. The ones from before version 0.2 accept each
/// connection, but on macOS they drop most requests.
#[cfg(unix)]
pub fn wrapper_answers(session_id: &str) -> bool {
    let request = DaemonRequest::Scrollback { max_lines: 1 };
    (0..3).all(|_| send_request_once(session_id, &request).is_ok())
}

#[cfg(not(unix))]
pub fn wrapper_answers(_session_id: &str) -> bool {
    false
}

/// Check whether the global daemon is running and reachable.
///
/// Side effect: removes stale socket/pid files if the recorded PID is no
/// longer alive, so subsequent callers won't waste time connecting to a
/// dead socket.
#[cfg(unix)]
pub fn is_global_daemon_running() -> bool {
    let socket_path = crate::daemon::global_daemon_socket_path();
    if !socket_path.exists() {
        return false;
    }
    if let Ok(pid_str) = std::fs::read_to_string(crate::daemon::global_daemon_pid_path())
        && let Ok(pid) = pid_str.trim().parse::<i32>()
        // SAFETY: `kill(pid, 0)` with signal 0 performs an existence check without
        // delivering a signal. The pid was just parsed from our own pid file, and
        // sending signal 0 to a stale/invalid pid is harmless (returns -1/ESRCH).
        && unsafe { libc::kill(pid, 0) } != 0
        // EPERM means that it runs and belongs to another user, like root in `sudo -s`.
        && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
    {
        // Clean up stale socket/pid left by a crashed daemon.
        let _ = std::fs::remove_file(&socket_path);
        let _ = std::fs::remove_file(crate::daemon::global_daemon_pid_path());
        return false;
    }
    UnixStream::connect(&socket_path)
        .and_then(|s| {
            s.set_write_timeout(Some(Duration::from_millis(100)))?;
            Ok(())
        })
        .is_ok()
}

#[cfg(not(unix))]
pub fn is_global_daemon_running() -> bool {
    false
}

#[cfg(unix)]
pub fn send_to_global(request: &DaemonRequest) -> anyhow::Result<DaemonResponse> {
    let mut last_err = None;
    for attempt in 0..3 {
        match send_to_global_once(request) {
            Ok(resp) => return Ok(resp),
            Err(e) if !can_send_again(&e) => return Err(e),
            Err(e) => {
                if attempt < 2 {
                    tracing::debug!("send_to_global attempt {attempt} failed: {e}, retrying...");
                    std::thread::sleep(Duration::from_millis(200));
                }
                last_err = Some(e);
            }
        }
    }
    Err(last_err.unwrap())
}

#[cfg(unix)]
fn send_to_global_once(request: &DaemonRequest) -> anyhow::Result<DaemonResponse> {
    let socket_path = crate::daemon::global_daemon_socket_path();
    let mut stream = UnixStream::connect(&socket_path)?;
    stream.set_read_timeout(Some(request.reply_timeout()))?;
    stream.set_write_timeout(Some(Duration::from_secs(10)))?;

    log_daemon_client(
        "client.send_to_global",
        &format!("request={request:?}"),
    );
    nsh_proto::sync_framing::write_message(&mut stream, request)?;

    let response: DaemonResponse = if matches!(request, DaemonRequest::InParts(_)) {
        read_parts(&mut stream)
    } else {
        nsh_proto::sync_framing::read_message(&mut stream)
    }
    .map_err(no_valid_reply)?;

    log_daemon_client(
        "client.send_to_global.response",
        &format!("response={response:?}"),
    );

    Ok(response)
}

/// Joins the frames that arrive until the daemon closes the connection. If one is missing, the
/// reply cannot be decoded, which is an error.
#[cfg(unix)]
fn read_parts(stream: &mut UnixStream) -> std::io::Result<DaemonResponse> {
    let mut data = Vec::new();
    loop {
        match nsh_proto::sync_framing::read_frame(stream) {
            Ok(part) => data.extend(part),
            // Without any part, the daemon has ended before it could answer
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof && !data.is_empty() => break,
            Err(e) => return Err(e),
        }
    }
    rmp_serde::from_slice(&data).map_err(std::io::Error::other)
}

#[cfg(not(unix))]
pub fn send_to_global(_request: &DaemonRequest) -> anyhow::Result<DaemonResponse> {
    anyhow::bail!("global daemon not available on this platform")
}

pub fn stop_global_daemon() -> bool {
    #[cfg(unix)]
    {
        let pid_path = crate::daemon::global_daemon_pid_path();
        if let Ok(pid_str) = std::fs::read_to_string(&pid_path)
            && let Ok(pid) = pid_str.trim().parse::<i32>()
        {
            // SAFETY: pid was read from our own pid file; sending SIGTERM to a
            // process we own is a well-defined POSIX operation. If the pid is
            // stale, kill() harmlessly returns -1/ESRCH.
            unsafe { libc::kill(pid, libc::SIGTERM) };
            // The daemon needs up to 7 s to finish open requests and save its memory buffer.
            for _ in 0..80 {
                std::thread::sleep(std::time::Duration::from_millis(100));
                // SAFETY: `kill(pid, 0)` checks whether the process is still alive
                // without delivering a signal. The pid originates from our pid file;
                // a stale pid simply causes kill() to return -1/ESRCH.
                if unsafe { libc::kill(pid, 0) } != 0 {
                    return true;
                }
            }
            // SAFETY: pid was read from our own pid file and the process did not
            // exit after SIGTERM within the grace period. Escalating to SIGKILL is
            // a well-defined POSIX operation; a stale pid is harmless (ESRCH).
            unsafe { libc::kill(pid, libc::SIGKILL) };
            return true;
        }
    }
    false
}

/// Starts the daemon if there is none, and waits until it works.
pub fn ensure_global_daemon_running() -> anyhow::Result<()> {
    use std::io::{Read, Seek};
    use std::process::Stdio;

    if is_global_daemon_running() {
        return Ok(());
    }
    #[cfg(test)]
    if std::env::var_os(crate::global_daemon::tests_lifecycle::RUN_DAEMON).is_none() {
        // Here the program to start is the one with all the tests.
        anyhow::bail!("no daemon runs in this test");
    }

    // Not a pipe: the daemon still writes to it when this process has ended. Not in $TMPDIR,
    // which can be missing or belong to another user, for example after `su`.
    let nsh_dir = crate::config::Config::nsh_dir();
    std::fs::create_dir_all(&nsh_dir)
        .map_err(|error| anyhow::anyhow!("cannot create {}: {error}", nsh_dir.display()))?;
    let mut errors = tempfile::tempfile_in(nsh_dir)?;
    let mut daemon = std::process::Command::new(std::env::current_exe()?)
        .arg("nshd")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(errors.try_clone()?)
        .spawn()?;

    let mut deadline = std::time::Instant::now() + Duration::from_secs(10);
    while std::time::Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(50));
        if is_global_daemon_running() {
            return Ok(());
        }
        match daemon.try_wait()? {
            None => {}
            // Another daemon was faster. It will listen soon.
            Some(status) if status.success() => {
                deadline = deadline.min(std::time::Instant::now() + Duration::from_secs(1));
            }
            Some(status) => {
                let mut reason = String::new();
                errors.rewind()?;
                errors.read_to_string(&mut reason)?;
                let reason = reason.trim().trim_start_matches("Error: ");
                let reason = if reason.is_empty() { status.to_string() } else { reason.into() };
                anyhow::bail!("the daemon cannot start: {reason}");
            }
        }
    }
    anyhow::bail!("the daemon is still starting up, try again in a moment")
}

/// Ensure the global daemon binary version matches ours; gracefully restart if not.
pub fn ensure_daemon_version_matches() -> anyhow::Result<()> {
    // Global cooldown to avoid repeated checks within a short window
    static LAST_VERSION_CHECK: AtomicU64 = AtomicU64::new(0);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let last = LAST_VERSION_CHECK.load(AtomicOrdering::Acquire);
    if now.saturating_sub(last) < 10 {
        return Ok(());
    }
    LAST_VERSION_CHECK.store(now, AtomicOrdering::Release);
    let our_version = env!("CARGO_PKG_VERSION");
    let our_build = env!("NSH_BUILD_VERSION");
    let our_fingerprint = env!("NSH_BUILD_FINGERPRINT");
    match send_to_global(&crate::daemon::DaemonRequest::Status) {
        Ok(crate::daemon::DaemonResponse::Ok { data: Some(d) }) => {
            let daemon_ver = d.get("version").and_then(|v| v.as_str());
            let daemon_build = d.get("build_version").and_then(|v| v.as_str());
            let daemon_fingerprint = d.get("build_fingerprint").and_then(|v| v.as_str());

            let version_mismatch = daemon_ver != Some(our_version);
            let build_mismatch = match daemon_build {
                Some(b) => b != our_build,
                None => false,
            };
            let fingerprint_mismatch = match daemon_fingerprint {
                Some(f) => f != our_fingerprint,
                None => true,
            };

            if version_mismatch || build_mismatch || fingerprint_mismatch {
                tracing::info!(
                    "daemon version/build mismatch detected, performing stop+restart (ver={} build={} fp={})",
                    version_mismatch,
                    build_mismatch,
                    fingerprint_mismatch,
                );
                stop_global_daemon();
                std::thread::sleep(std::time::Duration::from_millis(500));
                ensure_global_daemon_running()?;
            }
        }
        Err(e) if is_global_daemon_running() => {
            // Daemon is running but we can't parse its response — likely an older
            // JSON-speaking daemon that's incompatible with our MessagePack framing.
            // Restart it so it upgrades to the current binary.
            tracing::info!(
                "daemon communication failed ({e}), likely protocol mismatch — restarting"
            );
            stop_global_daemon();
            std::thread::sleep(std::time::Duration::from_millis(500));
            ensure_global_daemon_running()?;
        }
        _ => {}
    }
    Ok(())
}

/// Send SIGHUP to the running global daemon to request a graceful restart.
/// Returns true if the signal was sent successfully.
pub fn signal_daemon_restart() -> bool {
    #[cfg(unix)]
    {
        // Without a daemon the number in the pid file can belong to another program.
        if !is_global_daemon_running() {
            return false;
        }
        // File-based cooldown to avoid restart storms
        let lockfile = crate::config::Config::nsh_dir().join("restart.lock");
        if let Ok(meta) = std::fs::metadata(&lockfile)
            && let Ok(modified) = meta.modified()
            && modified
                .elapsed()
                .map(|d| d.as_secs() < 10)
                .unwrap_or(false)
        {
            tracing::debug!("restart.lock fresh; skipping SIGHUP");
            return false;
        }
        let _ = std::fs::write(&lockfile, format!("{}", std::process::id()));
        let pid_path = crate::daemon::global_daemon_pid_path();
        if let Ok(pid_str) = std::fs::read_to_string(&pid_path)
            && let Ok(pid) = pid_str.trim().parse::<i32>()
        {
            // SAFETY: pid was read from our own pid file; sending SIGHUP to
            // request a graceful restart is a well-defined POSIX operation. If the
            // pid is stale, kill() returns -1 and we report false.
            return unsafe { libc::kill(pid, libc::SIGHUP) } == 0;
        }
        false
    }
    #[cfg(not(unix))]
    {
        false
    }
}

/// Send a request to the global daemon with retry logic for transient failures
/// (e.g., during daemon restarts). Transport retries stay side-effect free.
#[cfg(unix)]
pub fn send_to_global_with_retry(request: DaemonRequest) -> anyhow::Result<DaemonResponse> {
    let overall_start = std::time::Instant::now();
    let max_attempts = 6; // ~3s total with backoff
    for attempt in 0..max_attempts {
        if overall_start.elapsed() > std::time::Duration::from_secs(15) {
            anyhow::bail!("daemon communication timed out after 15s");
        }
        match send_to_global(&request) {
            Ok(resp) => return Ok(resp),
            Err(e) if attempt < max_attempts - 1 => {
                if !can_send_again(&e) {
                    return Err(e);
                }
                let delay = std::time::Duration::from_millis(200 * (attempt as u64 + 1));
                std::thread::sleep(delay);
                tracing::debug!(
                    "daemon connection retry {}/{}: {e:#}",
                    attempt + 1,
                    max_attempts
                );
            }
            Err(e) => return Err(e),
        }
    }
    unreachable!()
}

#[cfg(not(unix))]
pub fn send_to_global_with_retry(_request: DaemonRequest) -> anyhow::Result<DaemonResponse> {
    anyhow::bail!("global daemon not available on this platform")
}


#[cfg(test)]
mod tests {
    #[cfg(not(unix))]
    #[test]
    fn daemon_not_supported_on_non_unix() {
        let req = crate::daemon::DaemonRequest::Status;
        assert!(super::send_request("s", &req).is_err());
        assert!(super::try_send_request("s", &req).is_none());
        assert!(!super::wrapper_answers("s"));
    }

    #[cfg(unix)]
    mod unix_tests {
        use super::super::{send_request, try_send_request, wrapper_answers};
        use crate::daemon::{DaemonRequest, DaemonResponse};
        use crate::test_support::EnvVarGuard;
        use serial_test::serial;
        use std::os::unix::net::{UnixListener, UnixStream};
        use std::path::{Path, PathBuf};

        fn temp_home_env() -> (tempfile::TempDir, EnvVarGuard, EnvVarGuard, EnvVarGuard) {
            let home = tempfile::Builder::new()
                .prefix("nsh-")
                .tempdir_in("/tmp")
                .expect("temp home");
            let home_guard = EnvVarGuard::set("HOME", home.path());
            let xdg_config_guard = EnvVarGuard::remove("XDG_CONFIG_HOME");
            let xdg_data_guard = EnvVarGuard::remove("XDG_DATA_HOME");
            (home, home_guard, xdg_config_guard, xdg_data_guard)
        }

        #[test]
        #[serial]
        fn files_of_a_daemon_that_belongs_to_another_user_stay() {
            let _home = temp_home_env();
            let socket = crate::daemon::global_daemon_socket_path();
            let pid_file = crate::daemon::global_daemon_pid_path();
            std::fs::create_dir_all(socket.parent().unwrap()).unwrap();
            let listener = UnixListener::bind(&socket).unwrap();
            // Process 1 always runs and belongs to root.
            std::fs::write(&pid_file, "1").unwrap();
            assert!(super::super::is_global_daemon_running());
            drop(listener);
            assert!(!super::super::is_global_daemon_running());
            assert!(socket.exists() && pid_file.exists());
        }

        fn daemon_socket_fixture(session_id: &str) -> (PathBuf, UnixListener) {
            let sock_path = crate::daemon::daemon_socket_path(session_id);
            if let Some(parent) = sock_path.parent() {
                std::fs::create_dir_all(parent).unwrap();
            }
            let _ = std::fs::remove_file(&sock_path);
            let listener = UnixListener::bind(&sock_path).unwrap();
            (sock_path, listener)
        }

        fn write_mock_response(stream: &mut UnixStream, response: DaemonResponse) {
            nsh_proto::sync_framing::write_message(stream, &response).unwrap();
        }

        fn spawn_session_daemon(
            session_id: &str,
            handle_request: impl FnOnce(serde_json::Value, &mut UnixStream) + Send + 'static,
        ) -> (PathBuf, std::thread::JoinHandle<()>) {
            let (sock_path, listener) = daemon_socket_fixture(session_id);
            let handler = std::thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                let payload = nsh_proto::sync_framing::read_frame(&mut stream).unwrap();
                // Deserialize MessagePack into DaemonRequest, then convert to JSON Value
                // for test assertions (MessagePack tagged enums don't round-trip via Value).
                let req: DaemonRequest = rmp_serde::from_slice(&payload).unwrap();
                let request = serde_json::to_value(&req).unwrap();
                handle_request(request, &mut stream);
            });
            (sock_path, handler)
        }

        fn cleanup_socket(sock_path: &Path) {
            let _ = std::fs::remove_file(sock_path);
        }

        #[test]
        fn send_request_fails_when_no_socket() {
            let result = send_request("nonexistent_session_xyz", &DaemonRequest::Status);
            assert!(result.is_err());
        }

        #[test]
        fn try_send_request_returns_none_when_no_socket() {
            let result = try_send_request("nonexistent_session_xyz", &DaemonRequest::Status);
            assert!(result.is_none());
        }

        #[test]
        #[serial]
        fn restart_does_not_signal_another_program_with_an_old_daemon_pid() {
            let (_home, _home_guard, _xdg_config_guard, _xdg_data_guard) = temp_home_env();
            let pid_path = crate::daemon::global_daemon_pid_path();
            std::fs::create_dir_all(pid_path.parent().unwrap()).unwrap();
            let mut other = std::process::Command::new("sleep").arg("30").spawn().unwrap();
            std::fs::write(&pid_path, other.id().to_string()).unwrap();
            // The socket file of a daemon that was killed.
            drop(UnixListener::bind(crate::daemon::global_daemon_socket_path()).unwrap());

            assert!(!super::super::signal_daemon_restart());

            std::thread::sleep(std::time::Duration::from_millis(100));
            assert!(other.try_wait().unwrap().is_none(), "it was killed");
            other.kill().unwrap();
            other.wait().unwrap();
        }

        #[test]
        #[serial]
        fn send_request_includes_protocol_version() {
            let (_home, _home_guard, _xdg_config_guard, _xdg_data_guard) = temp_home_env();
            let session_id = format!("pv-{}", std::process::id());
            let (sock_path, handler) = spawn_session_daemon(&session_id, |request, stream| {
                assert_eq!(request["t"], "status");
                write_mock_response(stream, DaemonResponse::ok());
            });

            let resp = send_request(&session_id, &DaemonRequest::Status).unwrap();
            cleanup_socket(&sock_path);
            handler.join().unwrap();
            assert!(matches!(resp, DaemonResponse::Ok { .. }));
        }

        #[test]
        #[serial]
        fn send_request_roundtrip_with_mock_server() {
            let (_home, _home_guard, _xdg_config_guard, _xdg_data_guard) = temp_home_env();
            let session_id = format!("rt-{}", std::process::id());
            let request = DaemonRequest::Heartbeat {
                session: "sess-42".into(),
            };
            let (sock_path, handler) = spawn_session_daemon(&session_id, |parsed, stream| {
                assert_eq!(parsed["t"], "heartbeat");
                assert_eq!(parsed["c"]["session_id"], "sess-42");
                write_mock_response(
                    stream,
                    DaemonResponse::ok_with_payload(serde_json::json!({"received": parsed["t"]})),
                );
            });

            let resp = send_request(&session_id, &request).unwrap();
            cleanup_socket(&sock_path);
            handler.join().unwrap();
            match resp {
                DaemonResponse::Ok { data: Some(d) } => {
                    assert_eq!(d["received"], "heartbeat");
                }
                _ => panic!("expected Ok with data"),
            }
        }

        #[test]
        #[serial]
        fn a_request_goes_out_again_only_if_no_daemon_works_on_it() {
            let (_home, _home_guard, _xdg_config_guard, _xdg_data_guard) = temp_home_env();
            // The second name makes the path too long for a socket
            for nobody in ["nobody".to_string(), "x".repeat(120)] {
                let error = send_request(&nobody, &DaemonRequest::Status).unwrap_err();
                assert!(super::super::can_send_again(&error), "{error}");
            }

            // A daemon that ends before it answers, and then one that answers
            let (_, listener) = daemon_socket_fixture("ends");
            let requests = std::thread::spawn(move || {
                for answers in [false, true] {
                    let (mut stream, _) = listener.accept().unwrap();
                    nsh_proto::sync_framing::read_frame(&mut stream).unwrap();
                    if answers {
                        write_mock_response(&mut stream, DaemonResponse::ok());
                    }
                }
            });
            assert!(send_request("ends", &DaemonRequest::Status).is_ok());
            requests.join().unwrap();

            let (mut client, daemon) = UnixStream::pair().unwrap();
            drop(daemon);
            let error = super::super::no_valid_reply(super::super::read_parts(&mut client).unwrap_err());
            assert!(super::super::can_send_again(&error.into()));

            let (mut client, _daemon) = UnixStream::pair().unwrap();
            let limit = std::time::Duration::from_millis(10);
            client.set_read_timeout(Some(limit)).unwrap();
            let timeout = nsh_proto::sync_framing::read_frame(&mut client).unwrap_err();
            let error = super::super::no_valid_reply(timeout).into();
            assert!(!super::super::can_send_again(&error), "{error}");
        }

        #[test]
        #[serial]
        fn send_request_error_response_from_server() {
            let (_home, _home_guard, _xdg_config_guard, _xdg_data_guard) = temp_home_env();
            let session_id = format!("er-{}", std::process::id());
            let (sock_path, handler) = spawn_session_daemon(&session_id, |_request, stream| {
                write_mock_response(stream, DaemonResponse::error("test error message"));
            });

            let resp = send_request(&session_id, &DaemonRequest::Status).unwrap();
            cleanup_socket(&sock_path);
            handler.join().unwrap();
            match resp {
                DaemonResponse::Error { message } => {
                    assert_eq!(message, "test error message");
                }
                _ => panic!("expected Error response"),
            }
        }

        #[test]
        #[serial]
        fn a_wrapper_that_drops_requests_does_not_answer() {
            let (_home, _home_guard, _xdg_config_guard, _xdg_data_guard) = temp_home_env();
            assert!(!wrapper_answers("s"));

            let socket = crate::daemon::daemon_socket_path("s");
            std::fs::create_dir_all(socket.parent().unwrap()).unwrap();
            for requests_to_answer in [1, 3] {
                let _ = std::fs::remove_file(&socket);
                let listener = UnixListener::bind(&socket).unwrap();
                let wrapper = std::thread::spawn(move || {
                    for _ in 0..requests_to_answer {
                        let (mut stream, _) = listener.accept().unwrap();
                        let _: DaemonRequest =
                            nsh_proto::sync_framing::read_message(&mut stream).unwrap();
                        let answer = DaemonResponse::ok();
                        nsh_proto::sync_framing::write_message(&mut stream, &answer).unwrap();
                    }
                    if requests_to_answer < 3 {
                        drop(listener.accept().unwrap());
                    }
                });
                assert_eq!(wrapper_answers("s"), requests_to_answer == 3);
                wrapper.join().unwrap();
            }
        }

        #[test]
        #[serial]
        fn send_request_with_mock_server() {
            let (_home, _home_guard, _xdg_config_guard, _xdg_data_guard) = temp_home_env();
            let session_id = format!("test_send_{}", std::process::id());
            let sock_path = crate::daemon::daemon_socket_path(&session_id);
            if let Some(parent) = sock_path.parent() {
                std::fs::create_dir_all(parent).unwrap();
            }
            let _ = std::fs::remove_file(&sock_path);
            let listener = UnixListener::bind(&sock_path).unwrap();

            let handler = std::thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                let payload = nsh_proto::sync_framing::read_frame(&mut stream).unwrap();
                let req: DaemonRequest = rmp_serde::from_slice(&payload).unwrap();
                let parsed = serde_json::to_value(&req).unwrap();
                assert_eq!(parsed["t"], "status");

                let resp = DaemonResponse::ok_with_payload(serde_json::json!({"mock": true}));
                nsh_proto::sync_framing::write_message(&mut stream, &resp).unwrap();
            });

            let result = send_request(&session_id, &DaemonRequest::Status);
            let _ = std::fs::remove_file(&sock_path);
            handler.join().unwrap();

            let resp = result.unwrap();
            match resp {
                DaemonResponse::Ok { data: Some(d) } => {
                    assert_eq!(d["mock"], true);
                }
                _ => panic!("expected Ok with data"),
            }
        }

        #[test]
        #[serial]
        fn try_send_request_returns_some_on_success() {
            let (_home, _home_guard, _xdg_config_guard, _xdg_data_guard) = temp_home_env();
            let session_id = format!("test_try_{}", std::process::id());
            let sock_path = crate::daemon::daemon_socket_path(&session_id);
            if let Some(parent) = sock_path.parent() {
                std::fs::create_dir_all(parent).unwrap();
            }
            let _ = std::fs::remove_file(&sock_path);
            let listener = UnixListener::bind(&sock_path).unwrap();

            let handler = std::thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                let _payload = nsh_proto::sync_framing::read_frame(&mut stream).unwrap();

                let resp = DaemonResponse::ok();
                nsh_proto::sync_framing::write_message(&mut stream, &resp).unwrap();
            });

            let result = try_send_request(&session_id, &DaemonRequest::Status);
            let _ = std::fs::remove_file(&sock_path);
            handler.join().unwrap();

            assert!(result.is_some());
            assert!(matches!(result.unwrap(), DaemonResponse::Ok { data: None }));
        }

        #[test]
        #[serial]
        fn send_request_fails_on_invalid_json_response() {
            let (_home, _home_guard, _xdg_config_guard, _xdg_data_guard) = temp_home_env();
            let session_id = format!("test_bad_json_{}", std::process::id());
            let sock_path = crate::daemon::daemon_socket_path(&session_id);
            if let Some(parent) = sock_path.parent() {
                std::fs::create_dir_all(parent).unwrap();
            }
            let _ = std::fs::remove_file(&sock_path);
            let listener = UnixListener::bind(&sock_path).unwrap();

            let handler = std::thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                let _payload = nsh_proto::sync_framing::read_frame(&mut stream).unwrap();

                // Send invalid MessagePack as a framed payload
                nsh_proto::sync_framing::write_frame(&mut stream, b"not valid msgpack").unwrap();
            });

            let result = send_request(&session_id, &DaemonRequest::Status);
            let _ = std::fs::remove_file(&sock_path);
            handler.join().unwrap();

            assert!(result.is_err());
        }

        #[test]
        #[serial]
        fn send_request_fails_when_server_closes_immediately() {
            let (_home, _home_guard, _xdg_config_guard, _xdg_data_guard) = temp_home_env();
            let session_id = format!("test_close_{}", std::process::id());
            let sock_path = crate::daemon::daemon_socket_path(&session_id);
            if let Some(parent) = sock_path.parent() {
                std::fs::create_dir_all(parent).unwrap();
            }
            let _ = std::fs::remove_file(&sock_path);
            let listener = UnixListener::bind(&sock_path).unwrap();

            let handler = std::thread::spawn(move || {
                let (stream, _) = listener.accept().unwrap();
                drop(stream);
            });

            let result = send_request(&session_id, &DaemonRequest::Status);
            let _ = std::fs::remove_file(&sock_path);
            handler.join().unwrap();

            assert!(result.is_err());
        }

        #[test]
        #[serial]
        fn send_request_heartbeat_roundtrip_through_mock() {
            let (_home, _home_guard, _xdg_config_guard, _xdg_data_guard) = temp_home_env();
            let session_id = format!("test_hb_rt_{}", std::process::id());
            let sock_path = crate::daemon::daemon_socket_path(&session_id);
            if let Some(parent) = sock_path.parent() {
                std::fs::create_dir_all(parent).unwrap();
            }
            let _ = std::fs::remove_file(&sock_path);
            let listener = UnixListener::bind(&sock_path).unwrap();

            let handler = std::thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                let payload = nsh_proto::sync_framing::read_frame(&mut stream).unwrap();
                let req: DaemonRequest = rmp_serde::from_slice(&payload).unwrap();
                let parsed = serde_json::to_value(&req).unwrap();
                assert_eq!(parsed["t"], "heartbeat");
                assert_eq!(parsed["c"]["session_id"], "mysess");

                let resp = DaemonResponse::ok();
                nsh_proto::sync_framing::write_message(&mut stream, &resp).unwrap();
            });

            let req = DaemonRequest::Heartbeat {
                session: "mysess".into(),
            };
            let result = send_request(&session_id, &req);
            let _ = std::fs::remove_file(&sock_path);
            handler.join().unwrap();

            let resp = result.unwrap();
            assert!(matches!(resp, DaemonResponse::Ok { data: None }));
        }
    }
}
