//! Iroh-based remote access endpoint for the nsh global daemon.
//!
//! The iroh endpoint runs in the global daemon as the control plane
//! (auth, pairing, session listing). Live PTY I/O (data plane) stays
//! in the shim. The iroh handler bridges between QUIC streams and
//! per-session Unix sockets via the StreamAttach protocol.

use std::fmt;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;

use nsh_proto::{ALPN, RemoteRequest, RemoteResponse, RemoteSessionInfo};

static CONNECTED_PEERS: std::sync::LazyLock<Arc<AtomicU32>> =
    std::sync::LazyLock::new(|| Arc::new(AtomicU32::new(0)));
static ATTACHED_SESSIONS: std::sync::LazyLock<Arc<AtomicU32>> =
    std::sync::LazyLock::new(|| Arc::new(AtomicU32::new(0)));
static ACTIVE_CONNECTIONS: std::sync::LazyLock<
    Arc<std::sync::Mutex<Vec<iroh::endpoint::Connection>>>,
> = std::sync::LazyLock::new(|| Arc::new(std::sync::Mutex::new(Vec::new())));
/// Wakes the queries of remote devices after a revoke.
static REVOKED: tokio::sync::Notify = tokio::sync::Notify::const_new();
/// Cached relay URL from the iroh endpoint, populated at startup.
static HOME_RELAY_URL: std::sync::LazyLock<std::sync::Mutex<Option<String>>> =
    std::sync::LazyLock::new(|| std::sync::Mutex::new(None));

/// Send a best-effort state push to all connected peers via unreliable datagrams.
pub fn broadcast_datagram(payload: &[u8]) {
    if let Ok(mut conns) = ACTIVE_CONNECTIONS.lock() {
        // Keep a connection whose datagram failed: revoke_key must find it.
        conns.retain(|c| c.close_reason().is_none());
        for c in conns.iter() {
            let _ = c.send_datagram(payload.to_vec().into());
        }
    }
}

/// Remove a device's key from the config, close its open connections and end its queries.
/// `nsh remote revoke` removes the key before it asks the daemon, so a key
/// that is already gone is not an error.
pub fn revoke_key(node_id: &str) -> anyhow::Result<()> {
    let removed = crate::config::remove_remote_allowed_key(node_id);
    let revoked = [node_id.to_string()];
    let conns = ACTIVE_CONNECTIONS.lock().unwrap_or_else(|e| e.into_inner());
    for c in conns.iter() {
        if crate::runtime::remote_key::is_key_allowed(&c.remote_id(), &revoked) {
            crate::runtime::global_daemon::log_daemon("iroh.revoked", node_id);
            c.close(1u32.into(), b"unauthorized");
        }
    }
    REVOKED.notify_waiters();
    removed.map(|_| ())
}

fn is_allowed_now(remote_id: &iroh::EndpointId) -> bool {
    let allowed_keys = crate::config::Config::load()
        .map(|c| c.remote.allowed_keys)
        .unwrap_or_default();
    crate::runtime::remote_key::is_key_allowed(remote_id, &allowed_keys)
}

pub fn live_peer_counts() -> (u32, u32) {
    (
        CONNECTED_PEERS.load(Ordering::Relaxed),
        ATTACHED_SESSIONS.load(Ordering::Relaxed),
    )
}

/// Return the cached home relay URL, populated when the iroh endpoint starts.
pub fn home_relay_url() -> Option<String> {
    HOME_RELAY_URL.lock().ok().and_then(|g| g.clone())
}

static STOP: tokio::sync::Notify = tokio::sync::Notify::const_new();

/// Closes the endpoint and its connections. A daemon that restarts can live on for
/// some seconds after the next one has started, and a revoke reaches only that one.
pub fn stop_endpoint() {
    STOP.notify_one();
}

/// Start the iroh remote endpoint in a background thread.
pub fn spawn_iroh_endpoint(
    _config: &crate::config::Config,
) -> anyhow::Result<std::thread::JoinHandle<()>> {
    let secret_key = crate::runtime::remote_key::load_or_create_secret_key()?;

    let handle = std::thread::Builder::new()
        .name("nshd-iroh".into())
        .spawn(move || {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .worker_threads(2)
                .build()
                .expect("iroh tokio runtime");

            rt.block_on(async move {
                if let Err(e) = run_iroh_endpoint(secret_key).await {
                    crate::runtime::global_daemon::log_daemon("iroh.error", &e.to_string());
                }
            });
        })?;

    Ok(handle)
}

/// QUIC-layer auth hook: reject connections from unknown peers before
/// protocol handling, as defense-in-depth alongside the per-connection
/// auth check in NshRemoteHandler::accept.
#[derive(Debug)]
struct NshAuthHook;

#[allow(clippy::manual_async_fn)]
impl iroh::endpoint::EndpointHooks for NshAuthHook {
    fn after_handshake<'a>(
        &'a self,
        info: &'a iroh::endpoint::ConnectionInfo,
    ) -> impl std::future::Future<Output = iroh::endpoint::AfterHandshakeOutcome> + Send + 'a {
        async move {
            let remote_id = info.remote_id();
            if is_allowed_now(&remote_id) {
                iroh::endpoint::AfterHandshakeOutcome::accept()
            } else {
                crate::runtime::global_daemon::log_daemon(
                    "iroh.rejected_hook",
                    &remote_id.to_string(),
                );
                iroh::endpoint::AfterHandshakeOutcome::Reject {
                    error_code: 1u32.into(),
                    reason: b"unauthorized".to_vec(),
                }
            }
        }
    }
}

async fn run_iroh_endpoint(secret_key: iroh::SecretKey) -> anyhow::Result<()> {
    let endpoint = iroh::Endpoint::builder(iroh::endpoint::presets::N0)
        .secret_key(secret_key)
        .alpns(vec![ALPN.to_vec()])
        .hooks(NshAuthHook)
        .bind()
        .await?;
    serve(endpoint).await
}

/// Serves the paired devices until `stop_endpoint` is called.
async fn serve(endpoint: iroh::Endpoint) -> anyhow::Result<()> {
    let node_id = endpoint.id();
    // Watch endpoint address for relay URL changes and keep cache updated
    let mut addr_watcher = endpoint.watch_addr();
    // Seed the initial value
    {
        use iroh::Watcher;
        let initial_addr = addr_watcher.get();
        if let Some(relay) = initial_addr.relay_urls().next()
            && let Ok(mut cached) = HOME_RELAY_URL.lock()
        {
            *cached = Some(relay.to_string());
        }
    }
    // Spawn background task to track relay URL changes
    tokio::spawn(async move {
        use iroh::Watcher;
        loop {
            if addr_watcher.updated().await.is_err() {
                break;
            }
            let addr = addr_watcher.get();
            if let Ok(mut cached) = HOME_RELAY_URL.lock() {
                *cached = addr.relay_urls().next().map(|r| r.to_string());
            }
        }
    });
    crate::runtime::global_daemon::log_daemon("iroh.started", &format!("EndpointId: {node_id}"));

    let handler = NshRemoteHandler;

    let router = iroh::protocol::Router::builder(endpoint)
        .accept(ALPN, handler)
        .spawn();

    // Periodic state push via unreliable datagrams (best-effort)
    tokio::spawn(async {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(5));
        loop {
            interval.tick().await;
            if let Ok(sessions) = list_active_sessions() {
                for session in &sessions {
                    if let Ok(bytes) = rmp_serde::to_vec_named(&session_activity(session))
                        && bytes.len() < 1200
                    {
                        broadcast_datagram(&bytes);
                    }
                }
            }
        }
    });

    // The router runs its accept loop in the background; we block here.
    STOP.notified().await;
    router.shutdown().await?;
    Ok(())
}

/// Truncates the string fields so that the datagram fits within the ~1200 byte
/// QUIC max datagram size.
fn session_activity(session: &RemoteSessionInfo) -> nsh_proto::StatePush {
    let cut = |s: &Option<String>, max: usize| {
        s.as_deref()
            .map(|v| crate::util::truncate_bytes(v, max).to_string())
    };
    nsh_proto::StatePush::SessionActivity {
        session_id: session.session_id.clone(),
        last_cwd: cut(&session.last_cwd, 200),
        git_branch: cut(&session.git_branch, 100),
        running_command: cut(&session.running_command, 200),
    }
}

struct NshRemoteHandler;

impl fmt::Debug for NshRemoteHandler {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NshRemoteHandler").finish()
    }
}

impl iroh::protocol::ProtocolHandler for NshRemoteHandler {
    async fn accept(
        &self,
        connection: iroh::endpoint::Connection,
    ) -> Result<(), iroh::protocol::AcceptError> {
        let remote_id = connection.remote_id();
        let remote_id_str = remote_id.to_string();

        // List the connection before the check, so that a revoke that comes
        // right after the check finds it.
        if let Ok(mut conns) = ACTIVE_CONNECTIONS.lock() {
            conns.retain(|c| c.close_reason().is_none());
            conns.push(connection.clone());
        }

        // Defense-in-depth: the QUIC-layer NshAuthHook should have already
        // rejected unauthorized peers. This check catches edge cases where
        // config was updated between hook check and protocol handling.
        if !is_allowed_now(&remote_id) {
            crate::runtime::global_daemon::log_daemon(
                "iroh.rejected.defense_in_depth",
                &remote_id_str,
            );
            connection.close(1u32.into(), b"unauthorized");
            return Ok(());
        }

        crate::runtime::global_daemon::log_daemon("iroh.accepted", &remote_id_str);

        CONNECTED_PEERS.fetch_add(1, Ordering::Relaxed);

        // Accept bidirectional streams in a loop
        loop {
            let (send, recv) = match connection.accept_bi().await {
                Ok(streams) => streams,
                Err(_) => break,
            };

            // The key can be revoked while the connection is open.
            if !is_allowed_now(&remote_id) {
                crate::runtime::global_daemon::log_daemon("iroh.rejected_stream", &remote_id_str);
                connection.close(1u32.into(), b"unauthorized");
                break;
            }

            let remote_id_str = remote_id_str.clone();
            tokio::spawn(async move {
                if let Err(e) = handle_remote_stream(send, recv, remote_id).await {
                    tracing::debug!("iroh stream error for {remote_id_str}: {e}");
                }
            });
        }

        CONNECTED_PEERS.fetch_sub(1, Ordering::Relaxed);

        Ok(())
    }
}

async fn handle_remote_stream(
    mut send: iroh::endpoint::SendStream,
    mut recv: iroh::endpoint::RecvStream,
    remote_id: iroh::EndpointId,
) -> anyhow::Result<()> {
    let peer_id = &remote_id.to_string();
    tracing::debug!("handling remote stream from peer {peer_id}");
    let request: RemoteRequest = nsh_proto::framing::read_message(&mut recv)
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))?;

    // Validate session_id in requests that use it (prevent path traversal)
    let validate_session_id = |id: &str| -> bool {
        id.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    };

    match request {
        RemoteRequest::ListSessions => {
            let sessions = list_active_sessions()?;
            let response = RemoteResponse::SessionList { sessions };
            nsh_proto::framing::write_message(&mut send, &response)
                .await
                .map_err(|e| anyhow::anyhow!("{e}"))?;
        }

        RemoteRequest::Attach { ref session_id } if !validate_session_id(session_id) => {
            let err = RemoteResponse::Error {
                message: "invalid session_id format".into(),
            };
            nsh_proto::framing::write_message(&mut send, &err)
                .await
                .map_err(|e| anyhow::anyhow!("{e}"))?;
        }

        RemoteRequest::Attach { session_id } => {
            bridge_to_session(
                send,
                recv,
                &session_id,
                peer_id,
                None,
            )
            .await?;
        }

        RemoteRequest::Resume {
            ref session_id, ..
        } if !validate_session_id(session_id) => {
            let err = RemoteResponse::Error {
                message: "invalid session_id format".into(),
            };
            nsh_proto::framing::write_message(&mut send, &err)
                .await
                .map_err(|e| anyhow::anyhow!("{e}"))?;
        }

        RemoteRequest::Resume {
            session_id,
            last_seq,
        } => {
            bridge_to_session(
                send,
                recv,
                &session_id,
                peer_id,
                Some(last_seq),
            )
            .await?;
        }

        RemoteRequest::Query {
            session_id,
            query,
            think,
            private,
        } => {
            if !validate_session_id(&session_id) {
                let err = RemoteResponse::QueryError {
                    message: "invalid session_id".into(),
                };
                nsh_proto::framing::write_message(&mut send, &err)
                    .await
                    .map_err(|e| anyhow::anyhow!("{e}"))?;
                return Ok(());
            }

            // Delegate to the existing query pipeline via subprocess.
            let exe = std::env::current_exe().unwrap_or_else(|_| "nsh".into());
            let mut cmd = tokio::process::Command::new(exe);
            cmd.arg("query");
            if think {
                cmd.arg("--think");
            }
            if private {
                cmd.arg("--private");
            }
            cmd.arg("--").arg(&query);
            cmd.env("NSH_SESSION_ID", &session_id);
            cmd.env("NSH_NO_WRAP", "1");

            // Set CWD to the session's last known working directory
            if let Ok(db) = crate::db::Db::open() {
                if let Ok(Some(cwd)) = db.conn.query_row(
                    "SELECT cwd FROM commands WHERE session_id = ? ORDER BY rowid DESC LIMIT 1",
                    rusqlite::params![&session_id],
                    |row| row.get::<_, Option<String>>(0),
                ) {
                    cmd.current_dir(&cwd);
                }
            }

            let response = match run_query(cmd, &remote_id).await {
                Ok(out) => {
                    let mut result = String::from_utf8_lossy(&out.stdout).to_string();
                    let stderr = String::from_utf8_lossy(&out.stderr);
                    if !stderr.trim().is_empty() {
                        if !result.is_empty() {
                            result.push_str("\n\n");
                        }
                        result.push_str(&stderr);
                    }
                    if out.status.success() {
                        RemoteResponse::QueryComplete { response: result }
                    } else {
                        RemoteResponse::QueryError {
                            message: if result.is_empty() {
                                format!("query exited with {}", out.status)
                            } else {
                                result
                            },
                        }
                    }
                }
                Err(e) => RemoteResponse::QueryError {
                    message: e.to_string(),
                },
            };

            nsh_proto::framing::write_message(&mut send, &response)
                .await
                .map_err(|e| anyhow::anyhow!("{e}"))?;
        }

        RemoteRequest::SessionHistory { ref session_id, .. }
            if !validate_session_id(session_id) =>
        {
            let err = RemoteResponse::Error {
                message: "invalid session_id format".into(),
            };
            nsh_proto::framing::write_message(&mut send, &err)
                .await
                .map_err(|e| anyhow::anyhow!("{e}"))?;
        }

        RemoteRequest::SessionHistory { session_id, limit } => {
            let db = crate::db::Db::open()?;
            // Cap limit to prevent unbounded queries from remote clients
            let capped_limit = (limit as usize).min(500);
            let commands = db.recent_commands_with_summaries(&session_id, capped_limit)?;
            let entries = commands
                .into_iter()
                .map(|c| nsh_proto::SessionHistoryEntry {
                    command: c.command,
                    cwd: c.cwd,
                    exit_code: c.exit_code,
                    started_at: c.started_at,
                    duration_ms: c.duration_ms,
                    summary: c.summary,
                    output_preview: c.output.map(|o| crate::util::truncate(&o, 200)),
                })
                .collect();
            let response = RemoteResponse::SessionHistory { entries };
            nsh_proto::framing::write_message(&mut send, &response)
                .await
                .map_err(|e| anyhow::anyhow!("{e}"))?;
        }

        _ => {
            let err = RemoteResponse::Error {
                message: "unexpected request on new stream".into(),
            };
            nsh_proto::framing::write_message(&mut send, &err)
                .await
                .map_err(|e| anyhow::anyhow!("{e}"))?;
        }
    }

    Ok(())
}

/// Runs the query of a device. A revoke ends it like Ctrl-C, or with SIGKILL after two seconds.
async fn run_query(
    mut cmd: tokio::process::Command,
    remote_id: &iroh::EndpointId,
) -> std::io::Result<std::process::Output> {
    use std::process::Stdio;
    let child = cmd
        // The query and the commands that it runs get the signals together.
        .process_group(0)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let group = child.id().map(|id| id as libc::pid_t);
    let mut output = std::pin::pin!(child.wait_with_output());
    let revoked = async {
        loop {
            // Created before the check, so that it also sees a revoke right after the check.
            let next_revoke = REVOKED.notified();
            if !is_allowed_now(remote_id) {
                break;
            }
            next_revoke.await;
        }
    };
    tokio::select! {
        output = &mut output => return output,
        () = revoked => {}
    }
    for signal in [libc::SIGINT, libc::SIGKILL] {
        if let Some(group) = group {
            // SAFETY: killpg takes no pointers. The group keeps its number while the query or
            // one of its commands runs.
            unsafe { libc::killpg(group, signal) };
        }
        if let Ok(output) =
            tokio::time::timeout(std::time::Duration::from_secs(2), &mut output).await
        {
            return output;
        }
    }
    Err(std::io::ErrorKind::TimedOut.into())
}

/// Bridge a QUIC stream to a per-session Unix socket for attach or resume.
/// Reads binary-framed output `[8-byte seq BE][4-byte len BE][payload]`
/// from the shim and forwards as `RemoteResponse::TerminalData` over QUIC.
async fn bridge_to_session(
    mut send: iroh::endpoint::SendStream,
    mut recv: iroh::endpoint::RecvStream,
    session_id: &str,
    peer_id: &str,
    last_seq: Option<u64>,
) -> anyhow::Result<()> {
    let socket_path = crate::daemon::daemon_socket_path(session_id);
    let unix_stream = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        tokio::net::UnixStream::connect(&socket_path),
    )
    .await
    .map_err(|_| anyhow::anyhow!("timeout connecting to session socket"))??;
    let (unix_read, mut unix_write) = unix_stream.into_split();

    // Send handshake as a typed DaemonRequest (MessagePack-encoded)
    let handshake_req: crate::daemon::DaemonRequest = if let Some(seq) = last_seq {
        crate::daemon::DaemonRequest::StreamResume {
            session: session_id.to_string(),
            last_seq: seq,
            peer_id: Some(peer_id.to_string()),
        }
    } else {
        crate::daemon::DaemonRequest::StreamAttach {
            session: session_id.to_string(),
            peer_id: Some(peer_id.to_string()),
        }
    };
    let req_bytes = rmp_serde::to_vec_named(&handshake_req)?;
    nsh_proto::framing::write_frame(&mut unix_write, &req_bytes).await?;

    // Read handshake response (MessagePack-encoded DaemonResponse)
    let mut unix_read = unix_read;
    let handshake_resp_bytes = nsh_proto::framing::read_frame(&mut unix_read).await?;
    let handshake_resp: crate::daemon::DaemonResponse = rmp_serde::from_slice(&handshake_resp_bytes)
        .map_err(|e| anyhow::anyhow!("handshake response decode: {e}"))?;

    // Extract snapshot from the response payload
    let snapshot = match &handshake_resp {
        crate::daemon::DaemonResponse::Ok { data: Some(data) } => {
            data.get("snapshot")
                .and_then(|s| s.as_str())
                .and_then(|s| {
                    use base64::Engine;
                    base64::engine::general_purpose::STANDARD.decode(s).ok()
                })
                .unwrap_or_default()
        }
        _ => Vec::new(),
    };

    let attach_ok = RemoteResponse::AttachOk {
        initial_screen: snapshot,
    };
    nsh_proto::framing::write_message(&mut send, &attach_ok)
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))?;

    // === Bridge: Unix socket <-> QUIC stream ===

    ATTACHED_SESSIONS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let _session_guard = scopeguard::guard((), |_| {
        ATTACHED_SESSIONS.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
    });

    // Task 1: Unix socket (binary-framed PTY output) -> QUIC (TerminalData)
    let mut output_task = tokio::spawn(async move {
        loop {
            // Read binary frame header: [8-byte seq][4-byte len]
            let mut header = [0u8; 12];
            if tokio::io::AsyncReadExt::read_exact(&mut unix_read, &mut header)
                .await
                .is_err()
            {
                break;
            }
            let seq = u64::from_be_bytes(header[0..8].try_into().unwrap());
            let len = u32::from_be_bytes(header[8..12].try_into().unwrap()) as usize;
            if len > 10 * 1024 * 1024 {
                break;
            }
            let mut payload = vec![0u8; len];
            if tokio::io::AsyncReadExt::read_exact(&mut unix_read, &mut payload)
                .await
                .is_err()
            {
                break;
            }
            let msg = RemoteResponse::TerminalData {
                seq,
                bytes: payload,
            };
            if nsh_proto::framing::write_message(&mut send, &msg)
                .await
                .is_err()
            {
                break;
            }
        }
    });

    // Task 2: QUIC (RemoteRequest) -> Unix socket (length-prefixed commands)
    let mut input_task = tokio::spawn(async move {
        loop {
            match nsh_proto::framing::read_message::<RemoteRequest, _>(&mut recv).await {
                Ok(RemoteRequest::Input { bytes }) => {
                    let cmd = crate::daemon::DaemonRequest::StreamInput { bytes };
                    let cmd_bytes = rmp_serde::to_vec_named(&cmd).unwrap();
                    let len = (cmd_bytes.len() as u32).to_be_bytes();
                    if tokio::io::AsyncWriteExt::write_all(&mut unix_write, &len)
                        .await
                        .is_err()
                    {
                        break;
                    }
                    if tokio::io::AsyncWriteExt::write_all(&mut unix_write, &cmd_bytes)
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
                Ok(RemoteRequest::Resize { cols, rows }) => {
                    let cmd = crate::daemon::DaemonRequest::StreamResize { cols, rows };
                    let cmd_bytes = rmp_serde::to_vec_named(&cmd).unwrap();
                    let len = (cmd_bytes.len() as u32).to_be_bytes();
                    let _ = tokio::io::AsyncWriteExt::write_all(&mut unix_write, &len).await;
                    let _ =
                        tokio::io::AsyncWriteExt::write_all(&mut unix_write, &cmd_bytes).await;
                }
                Ok(RemoteRequest::Detach) | Err(_) => {
                    let cmd = crate::daemon::DaemonRequest::StreamDetach;
                    let cmd_bytes = rmp_serde::to_vec_named(&cmd).unwrap();
                    let len = (cmd_bytes.len() as u32).to_be_bytes();
                    let _ = tokio::io::AsyncWriteExt::write_all(&mut unix_write, &len).await;
                    let _ =
                        tokio::io::AsyncWriteExt::write_all(&mut unix_write, &cmd_bytes).await;
                    break;
                }
                _ => {}
            }
        }
    });

    // Wait for either side to finish, then abort the other
    tokio::select! {
        _ = &mut output_task => { input_task.abort(); }
        _ = &mut input_task => { output_task.abort(); }
    }

    // _session_guard drop handles ATTACHED_SESSIONS decrement
    Ok(())
}

/// Detect the foreground command running in the shell with the given PID.
/// Shell binary names to filter out when detecting foreground commands.
const SHELL_NAMES: &[&str] = &[
    "bash", "zsh", "fish", "sh", "dash",
    "-bash", "-zsh", "-fish", "-sh", "-dash",
];

fn detect_running_command(shell_pid: i64) -> Option<String> {
    if shell_pid <= 0 {
        return None;
    }

    #[cfg(target_os = "linux")]
    {
        // Read /proc/{pid}/stat to get tpgid (terminal foreground process group)
        let stat_path = format!("/proc/{shell_pid}/stat");
        if let Ok(stat) = std::fs::read_to_string(&stat_path) {
            // comm field (field 2) can contain spaces and parens; split after last ')'
            if let Some(after_comm) = stat.rsplit(')').next() {
                let fields: Vec<&str> = after_comm.split_whitespace().collect();
                // fields[0]=state, [1]=ppid, [2]=pgrp, [3]=session, [4]=tty_nr, [5]=tpgid
                if let Some(tpgid_str) = fields.get(5) {
                    if let Ok(tpgid) = tpgid_str.parse::<i64>() {
                        if tpgid > 0 && tpgid != shell_pid {
                            let fg_cmdline = format!("/proc/{tpgid}/cmdline");
                            if let Ok(bytes) = std::fs::read(&fg_cmdline) {
                                let cmd: String = bytes
                                    .split(|&b| b == 0)
                                    .filter(|s| !s.is_empty())
                                    .filter_map(|s| std::str::from_utf8(s).ok())
                                    .collect::<Vec<_>>()
                                    .join(" ");
                                if !cmd.is_empty() {
                                    return Some(cmd);
                                }
                            }
                        }
                    }
                }
            }
        }

        // Fallback: read /proc/{pid}/task/{pid}/children
        let children_path = format!("/proc/{shell_pid}/task/{shell_pid}/children");
        if let Ok(children) = std::fs::read_to_string(&children_path) {
            if let Some(child_pid) = children.split_whitespace().last() {
                let child_cmdline = format!("/proc/{child_pid}/cmdline");
                if let Ok(bytes) = std::fs::read(&child_cmdline) {
                    let args: Vec<&str> = bytes
                        .split(|&b| b == 0)
                        .filter(|s| !s.is_empty())
                        .filter_map(|s| std::str::from_utf8(s).ok())
                        .collect();
                    if !args.is_empty() {
                        let base = args[0].rsplit('/').next().unwrap_or(args[0]);
                        if !SHELL_NAMES.contains(&base) {
                            return Some(args.join(" "));
                        }
                    }
                }
            }
        }

        None
    }

    #[cfg(target_os = "macos")]
    {
        // Find children via pgrep, then resolve each to a command
        if let Ok(children_output) = std::process::Command::new("pgrep")
            .args(["-P", &shell_pid.to_string()])
            .output()
            && children_output.status.success()
        {
            let text = String::from_utf8_lossy(&children_output.stdout);
            for child_pid in text.lines() {
                let child_pid = child_pid.trim();
                if child_pid.is_empty() {
                    continue;
                }
                if let Ok(cmd_output) = std::process::Command::new("ps")
                    .args(["-o", "command=", "-p", child_pid])
                    .output()
                    && cmd_output.status.success()
                {
                    let cmd = String::from_utf8_lossy(&cmd_output.stdout)
                        .trim()
                        .to_string();
                    let base = cmd
                        .split_whitespace()
                        .next()
                        .unwrap_or("")
                        .rsplit('/')
                        .next()
                        .unwrap_or("");
                    if !cmd.is_empty() && !SHELL_NAMES.contains(&base) {
                        return Some(cmd);
                    }
                }
            }
        }
        None
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        None
    }
}

/// Cached DB handle for the remote endpoint thread (avoids opening a new
/// connection on every 5-second polling call and every ListSessions request).
static REMOTE_DB: std::sync::LazyLock<std::sync::Mutex<Option<crate::db::Db>>> =
    std::sync::LazyLock::new(|| std::sync::Mutex::new(None));

fn list_active_sessions() -> anyhow::Result<Vec<RemoteSessionInfo>> {
    let mut db_guard = REMOTE_DB.lock().unwrap_or_else(|e| e.into_inner());

    // Health check: verify connection is still valid
    if let Some(ref db) = *db_guard {
        if db.conn.query_row("SELECT 1", [], |_| Ok(())).is_err() {
            *db_guard = None; // Force reconnect
        }
    }

    if db_guard.is_none() {
        *db_guard = Some(crate::db::Db::open()?);
    }
    let db = db_guard.as_ref().unwrap();
    let nsh_dir = crate::config::Config::nsh_dir();
    let mut stmt = db.conn.prepare(
        "SELECT s.id, s.tty, s.shell, s.pid, s.label,
                (SELECT c.cwd FROM commands c WHERE c.session_id = s.id ORDER BY c.started_at DESC LIMIT 1),
                (SELECT c.command FROM commands c WHERE c.session_id = s.id ORDER BY c.started_at DESC LIMIT 1)
         FROM sessions s WHERE s.ended_at IS NULL",
    )?;
    let sessions = stmt
        .query_map([], |row| {
            let tty: String = row.get(1)?;
            let db_cwd: Option<String> = row.get(5)?;
            // Also try filesystem CWD (more current than DB)
            let tty_safe = tty.replace('/', "_");
            let fs_cwd = std::fs::read_to_string(nsh_dir.join(format!("cwd_{tty_safe}")))
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            let effective_cwd = fs_cwd.or(db_cwd);

            // Detect git branch from CWD (walk up to find .git)
            let git_branch = effective_cwd.as_deref().and_then(|cwd| {
                let mut dir = std::path::Path::new(cwd);
                loop {
                    let head = dir.join(".git/HEAD");
                    if let Ok(content) = std::fs::read_to_string(&head) {
                        return content
                            .trim()
                            .strip_prefix("ref: refs/heads/")
                            .map(|b| b.trim().to_string())
                            .or_else(|| Some(content.trim().chars().take(8).collect()));
                    }
                    dir = dir.parent()?;
                }
            });

            let pid: i64 = row.get(3)?;
            let running_command = detect_running_command(pid);
            Ok(RemoteSessionInfo {
                session_id: row.get(0)?,
                tty,
                shell: row.get(2)?,
                pid,
                label: row.get(4)?,
                last_cwd: effective_cwd,
                last_command: row.get(6)?,
                git_branch,
                running_command,
            })
        })?
        .filter_map(|r| r.ok())
        .filter(|s| {
            // Filter out zombie sessions where the shell PID is no longer alive
            #[cfg(unix)]
            {
                if s.pid > 0
                    // SAFETY: kill(pid, 0) checks process existence without signaling.
                    && unsafe { libc::kill(s.pid as libc::pid_t, 0) } != 0
                {
                    return false;
                }
            }
            true
        })
        .collect();
    Ok(sessions)
}

/// Remote status info returned to callers.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct RemoteStatusPayload {
    pub enabled: bool,
    pub node_id: Option<String>,
    pub relay_url: Option<String>,
    pub connected_peers: u32,
    pub attached_sessions: u32,
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::test_support::temp_home;
    use serial_test::serial;
    use std::time::Duration;

    /// An endpoint on the loopback interface, without relay, lookup or port mapping.
    async fn local_endpoint() -> iroh::Endpoint {
        iroh::Endpoint::empty_builder()
            .alpns(vec![ALPN.to_vec()])
            .portmapper_config(iroh::endpoint::PortmapperConfig::Disabled)
            .clear_ip_transports()
            .bind_addr("127.0.0.1:0")
            .unwrap()
            .bind()
            .await
            .unwrap()
    }

    async fn local_host() -> (iroh::protocol::Router, iroh::EndpointAddr) {
        let endpoint = local_endpoint().await;
        let addr = iroh::EndpointAddr::new(endpoint.id()).with_ip_addr(endpoint.bound_sockets()[0]);
        let router = iroh::protocol::Router::builder(endpoint)
            .accept(ALPN, NshRemoteHandler)
            .spawn();
        (router, addr)
    }

    /// Sends a request that every stream answers without a session.
    async fn ask(connection: &iroh::endpoint::Connection) -> anyhow::Result<RemoteResponse> {
        let (mut send, mut recv) = connection.open_bi().await?;
        nsh_proto::framing::write_message(&mut send, &RemoteRequest::Detach)
            .await
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        nsh_proto::framing::read_message(&mut recv)
            .await
            .map_err(|e| anyhow::anyhow!("{e}"))
    }

    async fn wait_until_closed(connection: &iroh::endpoint::Connection) -> String {
        tokio::time::timeout(Duration::from_secs(5), connection.closed())
            .await
            .expect("the connection should be closed")
            .to_string()
    }

    #[tokio::test(flavor = "multi_thread")]
    #[serial]
    async fn revoke_key_closes_the_open_connection_of_that_device_only() {
        let _home = temp_home();
        let (router, addr) = local_host().await;
        let (phone, tablet) = (local_endpoint().await, local_endpoint().await);
        let phone_id = phone.id().to_string();
        crate::config::add_remote_allowed_key(&phone_id).unwrap();
        crate::config::add_remote_allowed_key(&tablet.id().to_string()).unwrap();

        let phone_connection = phone.connect(addr.clone(), ALPN).await.unwrap();
        let tablet_connection = tablet.connect(addr, ALPN).await.unwrap();
        ask(&phone_connection).await.unwrap();
        ask(&tablet_connection).await.unwrap();

        // A push that is too long to send must not hide the connection from a revoke.
        broadcast_datagram(&[0; 100_000]);
        // `nsh remote revoke` removes the key itself before it asks the daemon,
        // and the daemon answers on a thread without a tokio runtime.
        assert!(crate::config::remove_remote_allowed_key(&phone_id).unwrap());
        std::thread::spawn(move || revoke_key(&phone_id))
            .join()
            .unwrap()
            .unwrap();

        let reason = wait_until_closed(&phone_connection).await;
        assert!(reason.contains("unauthorized"), "{reason}");
        ask(&tablet_connection).await.unwrap();
        router.shutdown().await.unwrap();
    }

    #[tokio::test(flavor = "multi_thread")]
    #[serial]
    async fn revoke_key_detaches_an_attached_terminal() {
        use nsh_proto::framing::{read_message, write_message};
        let _home = temp_home();
        let shim = tokio::net::UnixListener::bind(crate::daemon::daemon_socket_path("s1")).unwrap();
        let (router, addr) = local_host().await;
        let phone = local_endpoint().await;
        let phone_id = phone.id().to_string();
        crate::config::add_remote_allowed_key(&phone_id).unwrap();

        let connection = phone.connect(addr, ALPN).await.unwrap();
        let (mut send, mut recv) = connection.open_bi().await.unwrap();
        let attach = RemoteRequest::Attach {
            session_id: "s1".into(),
        };
        write_message(&mut send, &attach).await.unwrap();
        let (mut shell, _) = shim.accept().await.unwrap();
        let _: crate::daemon::DaemonRequest = read_message(&mut shell).await.unwrap();
        write_message(&mut shell, &crate::daemon::DaemonResponse::ok())
            .await
            .unwrap();
        let attached: RemoteResponse = read_message(&mut recv).await.unwrap();
        assert!(matches!(attached, RemoteResponse::AttachOk { .. }));

        revoke_key(&phone_id).unwrap();

        let request: crate::daemon::DaemonRequest =
            tokio::time::timeout(Duration::from_secs(5), read_message(&mut shell))
                .await
                .expect("the shell should be told to detach")
                .unwrap();
        assert!(matches!(request, crate::daemon::DaemonRequest::StreamDetach));
        router.shutdown().await.unwrap();
    }

    #[tokio::test(flavor = "multi_thread")]
    #[serial]
    async fn revoke_key_ends_the_query_of_that_device_only() {
        let (home, _guard) = temp_home();
        let [phone, tablet] = [1, 2].map(|n| iroh::SecretKey::from([n; 32]).public());
        // The second query and its command ignore Ctrl-C.
        for (name, start) in [("a", ""), ("b", "trap '' INT; ")] {
            for device in [&phone, &tablet] {
                crate::config::add_remote_allowed_key(&device.to_string()).unwrap();
            }
            let mut query = tokio::process::Command::new("/bin/sh");
            let script = format!("{start}echo > {name}1; sleep 8; echo > {name}2");
            query.args(["-c", &script]).current_dir(home.path());
            let running = tokio::spawn(async move { run_query(query, &phone).await });
            while !home.path().join(format!("{name}1")).exists() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }

            revoke_key(&tablet.to_string()).unwrap();
            tokio::time::sleep(Duration::from_millis(200)).await;
            assert!(!running.is_finished(), "the key of the phone is still allowed");
            revoke_key(&phone.to_string()).unwrap();

            let output = tokio::time::timeout(Duration::from_secs(5), running)
                .await
                .expect("the query should end")
                .unwrap();
            assert!(!output.unwrap().status.success());
            assert!(!home.path().join(format!("{name}2")).exists());
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    #[serial]
    async fn a_daemon_that_stops_disconnects_its_devices() {
        let _home = temp_home();
        // A test that stops a daemon without an endpoint leaves its signal behind.
        let _ = tokio::time::timeout(std::time::Duration::ZERO, STOP.notified()).await;
        let host = local_endpoint().await;
        let addr = iroh::EndpointAddr::new(host.id()).with_ip_addr(host.bound_sockets()[0]);
        let serving = tokio::spawn(serve(host));
        let phone = local_endpoint().await;
        crate::config::add_remote_allowed_key(&phone.id().to_string()).unwrap();
        let connection = phone.connect(addr, ALPN).await.unwrap();
        ask(&connection).await.unwrap();

        stop_endpoint();

        wait_until_closed(&connection).await;
        serving.await.unwrap().unwrap();
    }

    #[tokio::test(flavor = "multi_thread")]
    #[serial]
    async fn a_new_stream_is_refused_after_the_key_is_removed_from_the_config() {
        let _home = temp_home();
        let (router, addr) = local_host().await;
        let phone = local_endpoint().await;
        let phone_id = phone.id().to_string();
        crate::config::add_remote_allowed_key(&phone_id).unwrap();

        let connection = phone.connect(addr, ALPN).await.unwrap();
        ask(&connection).await.unwrap();
        assert!(crate::config::remove_remote_allowed_key(&phone_id).unwrap());

        assert!(ask(&connection).await.is_err());
        let reason = wait_until_closed(&connection).await;
        assert!(reason.contains("unauthorized"), "{reason}");
        router.shutdown().await.unwrap();
    }

    #[test]
    fn session_activity_cuts_long_fields_between_characters() {
        // One ASCII byte first, so that every even cut falls inside an "é".
        let long = format!("a{}", "é".repeat(125));
        let session = RemoteSessionInfo {
            session_id: "s1".into(),
            tty: "/dev/ttys001".into(),
            shell: "zsh".into(),
            pid: 1,
            label: None,
            last_cwd: Some(long.clone()),
            last_command: None,
            git_branch: Some(long.clone()),
            running_command: Some(long.clone()),
        };

        let nsh_proto::StatePush::SessionActivity {
            last_cwd,
            git_branch,
            running_command,
            ..
        } = session_activity(&session)
        else {
            panic!("expected a session activity push");
        };

        assert_eq!(last_cwd.as_deref(), Some(&long[..199]));
        assert_eq!(git_branch.as_deref(), Some(&long[..99]));
        assert_eq!(running_command.as_deref(), Some(&long[..199]));
    }
}
