use anyhow::Context;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::daemon::{DaemonRequest, DaemonResponse};

// ── Memory background task types ──────────────────────
enum MemoryTask {
    FlushIngestion,
    IngestBatch {
        events: Vec<crate::memory::types::ShellEvent>,
    },
    RunDecay,
    RunReflection,
    BootstrapScan,
}

fn exclude_core_from_search(
    requested: Option<crate::memory::types::MemoryType>,
) -> Option<crate::memory::types::MemoryType> {
    match requested {
        Some(crate::memory::types::MemoryType::Core) => None,
        other => other,
    }
}

fn parse_memory_json(input: &str) -> Result<serde_json::Value, String> {
    serde_json::from_str::<serde_json::Value>(input)
        .map_err(|error| format!("invalid memory tool JSON: {error}"))
}

fn caller_conversation(caller: &crate::daemon::CallerContext) -> Vec<crate::provider::Message> {
    caller
        .explicit_user_request
        .as_ref()
        .map(|text| {
            vec![crate::provider::Message {
                role: crate::provider::Role::User,
                content: vec![crate::provider::ContentBlock::Text { text: text.clone() }],
            }]
        })
        .unwrap_or_default()
}

fn authorize_memory_tool_request(
    caller: &crate::daemon::CallerContext,
    tool_name: &str,
    input: &serde_json::Value,
) -> Result<(), String> {
    crate::security::assess_memory_tool_call(tool_name, input, &caller_conversation(caller))
}

fn require_sensitive_memory_confirmation(action: &str, confirmed: bool) -> Result<(), String> {
    if confirmed {
        Ok(())
    } else {
        Err(format!("{action} requires explicit confirmation"))
    }
}

fn sensitive_daemon_audit_fields(
    caller: &crate::daemon::CallerContext,
    action: &str,
    details: &str,
) -> (String, String, String) {
    let query = caller.explicit_user_request.as_deref().unwrap_or(action);
    let redact = crate::memory::privacy::redact_secrets_for_memory;
    (
        caller
            .session
            .clone()
            .unwrap_or_else(|| "global".to_string()),
        redact(query),
        redact(details),
    )
}

fn audit_sensitive_daemon_action(
    caller: &crate::daemon::CallerContext,
    action: &str,
    details: &str,
) -> anyhow::Result<()> {
    audit_sensitive_daemon_action_with(caller, action, details, |session, query, tool, response, risk| {
        crate::audit::audit_log(session, query, tool, response, risk)
    })
}

fn audit_sensitive_daemon_action_with<F>(
    caller: &crate::daemon::CallerContext,
    action: &str,
    details: &str,
    audit_log: F,
) -> anyhow::Result<()>
where
    F: FnOnce(&str, &str, &str, &str, &str) -> anyhow::Result<()>,
{
    let (session, query, response) = sensitive_daemon_audit_fields(caller, action, details);
    audit_log(&session, &query, action, &response, "high")
        .with_context(|| format!("failed to audit sensitive daemon action `{action}`"))
}

fn authorize_session_access(
    db: &crate::db::Db,
    caller: &crate::daemon::CallerContext,
    target_session: &str,
) -> Result<(), String> {
    match db.session_visible_to_caller(caller.session.as_deref(), target_session) {
        Ok(true) => Ok(()),
        Ok(false) => Err(format!(
            "caller session {:?} cannot access session '{target_session}'",
            caller.session
        )),
        Err(error) => Err(format!("session access check failed: {error}")),
    }
}

type MemoryTaskSender = mpsc::Sender<MemoryTask>;
type MemoryRuntimeParts = (
    crate::config::Config,
    Arc<crate::memory::MemorySystem>,
    MemoryQueueGuards,
    MemoryTaskTracker,
    MemoryTaskSender,
    std::thread::JoinHandle<()>,
);
type DbWorkerParts = (
    mpsc::Sender<WriteCommand>,
    mpsc::Sender<ReadCommand>,
    std::thread::JoinHandle<()>,
    Vec<std::thread::JoinHandle<()>>,
);

enum MemoryQueueDecision {
    Enqueued,
    Busy,
}

impl MemoryQueueDecision {
    fn as_status(&self) -> &'static str {
        match self {
            MemoryQueueDecision::Enqueued => "queued",
            MemoryQueueDecision::Busy => "already_queued",
        }
    }
}

#[derive(Clone)]
struct MemoryQueueGuards {
    decay_pending: Arc<AtomicBool>,
    reflection_pending: Arc<AtomicBool>,
    bootstrap_pending: Arc<AtomicBool>,
}

impl MemoryQueueGuards {
    fn new() -> Self {
        Self {
            decay_pending: Arc::new(AtomicBool::new(false)),
            reflection_pending: Arc::new(AtomicBool::new(false)),
            bootstrap_pending: Arc::new(AtomicBool::new(false)),
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum MemoryTaskKind {
    FlushIngestion,
    IngestBatch,
    RunDecay,
    RunReflection,
    BootstrapScan,
}

impl MemoryTaskKind {
    fn from_task(task: &MemoryTask) -> Self {
        match task {
            MemoryTask::FlushIngestion => Self::FlushIngestion,
            MemoryTask::IngestBatch { .. } => Self::IngestBatch,
            MemoryTask::RunDecay => Self::RunDecay,
            MemoryTask::RunReflection => Self::RunReflection,
            MemoryTask::BootstrapScan => Self::BootstrapScan,
        }
    }

    fn status_key(self) -> &'static str {
        match self {
            Self::FlushIngestion => "flush_ingestion",
            Self::IngestBatch => "ingest_batch",
            Self::RunDecay => "run_decay",
            Self::RunReflection => "run_reflection",
            Self::BootstrapScan => "bootstrap_scan",
        }
    }

    fn error_log_key(self) -> &'static str {
        match self {
            Self::FlushIngestion => "memory.flush.error",
            Self::IngestBatch => "memory.ingest.error",
            Self::RunDecay => "memory.decay.error",
            Self::RunReflection => "memory.reflection.error",
            Self::BootstrapScan => "memory.bootstrap.error",
        }
    }
}

#[derive(Clone, Debug)]
struct MemoryTaskStatus {
    state: String,
    finished_at: Option<String>,
    error: Option<String>,
}

impl Default for MemoryTaskStatus {
    fn default() -> Self {
        Self {
            state: "idle".to_string(),
            finished_at: None,
            error: None,
        }
    }
}

#[derive(Clone, Default)]
struct MemoryTaskTracker {
    flush_ingestion: Arc<Mutex<MemoryTaskStatus>>,
    ingest_batch: Arc<Mutex<MemoryTaskStatus>>,
    run_decay: Arc<Mutex<MemoryTaskStatus>>,
    run_reflection: Arc<Mutex<MemoryTaskStatus>>,
    bootstrap_scan: Arc<Mutex<MemoryTaskStatus>>,
}

impl MemoryTaskTracker {
    fn slot(&self, kind: MemoryTaskKind) -> &Arc<Mutex<MemoryTaskStatus>> {
        match kind {
            MemoryTaskKind::FlushIngestion => &self.flush_ingestion,
            MemoryTaskKind::IngestBatch => &self.ingest_batch,
            MemoryTaskKind::RunDecay => &self.run_decay,
            MemoryTaskKind::RunReflection => &self.run_reflection,
            MemoryTaskKind::BootstrapScan => &self.bootstrap_scan,
        }
    }

    fn update(&self, kind: MemoryTaskKind, update: impl FnOnce(&mut MemoryTaskStatus)) {
        let mut guard = self
            .slot(kind)
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        update(&mut guard);
    }

    fn mark_running(&self, kind: MemoryTaskKind) {
        self.update(kind, |status| {
            status.state = "running".to_string();
            status.error = None;
        });
    }

    fn mark_queued(&self, kind: MemoryTaskKind) {
        self.update(kind, |status| {
            status.state = "queued".to_string();
            status.error = None;
        });
    }

    fn mark_succeeded(&self, kind: MemoryTaskKind) {
        self.update(kind, |status| {
            status.state = "ok".to_string();
            status.finished_at = Some(chrono::Utc::now().to_rfc3339());
            status.error = None;
        });
    }

    fn mark_failed(&self, kind: MemoryTaskKind, error: String) {
        self.update(kind, |status| {
            status.state = "error".to_string();
            status.finished_at = Some(chrono::Utc::now().to_rfc3339());
            status.error = Some(error);
        });
    }

    fn task_snapshot(&self, kind: MemoryTaskKind) -> serde_json::Value {
        let guard = self
            .slot(kind)
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        serde_json::json!({
            "state": guard.state,
            "finished_at": guard.finished_at,
            "error": guard.error,
        })
    }

    fn snapshot_json(&self) -> serde_json::Value {
        serde_json::json!({
            "flush_ingestion": self.task_snapshot(MemoryTaskKind::FlushIngestion),
            "ingest_batch": self.task_snapshot(MemoryTaskKind::IngestBatch),
            "run_decay": self.task_snapshot(MemoryTaskKind::RunDecay),
            "run_reflection": self.task_snapshot(MemoryTaskKind::RunReflection),
            "bootstrap_scan": self.task_snapshot(MemoryTaskKind::BootstrapScan),
        })
    }
}

// In-memory active session tracking for per-session notifications
#[derive(Clone)]
pub struct SessionInfo {
    last_seen: Instant,
    tty: Option<String>,
    shell: Option<String>,
    pid: Option<i64>,
}
type ActiveSessions =
    std::sync::Arc<std::sync::RwLock<std::collections::HashMap<String, SessionInfo>>>;

pub(crate) fn log_daemon(action: &str, payload: &str) {
    crate::debug_io::daemon_log("daemon.log", action, payload);
}

#[cfg(unix)]
fn pid_alive(pid: i64) -> bool {
    if pid <= 0 {
        return false;
    }
    // SAFETY: libc::kill with signal 0 performs an existence check without
    // delivering a signal. The pid is validated > 0 above and cast to i32 is
    // lossless for valid Unix PIDs.
    unsafe { libc::kill(pid as i32, 0) == 0 }
}

/// Cleanup per-session artifacts when a session ends or is pruned.
fn cleanup_session_artifacts(session_id: &str, _info: &SessionInfo) {
    let dir = crate::config::Config::nsh_dir();
    // Remove per-session message file if any
    let _ = std::fs::remove_file(dir.join(format!("nsh_msg_{}", session_id)));
    // Do NOT delete the per-TTY CWD file here: if the user reuses the same
    // terminal, the new session's CWD file would be deleted prematurely.
    // Let it be naturally overwritten by the next active session on that TTY.
}

fn restart_marker_path() -> std::path::PathBuf {
    crate::config::Config::nsh_dir().join("nshd_restart_pending")
}

fn acquire_global_daemon_lock() -> anyhow::Result<Option<std::fs::File>> {
    let lock_path = crate::daemon::global_daemon_lock_path();
    let lock_file = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .open(&lock_path)?;

    use std::os::fd::AsRawFd;
    // SAFETY: lock_file is an open File whose fd is valid for the duration
    // of this call. LOCK_EX | LOCK_NB is a valid flock operation.
    let ret = unsafe { libc::flock(lock_file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if ret != 0 {
        log_daemon(
            "server.lifecycle",
            "another daemon already holds lock; exiting",
        );
        return Ok(None);
    }

    Ok(Some(lock_file))
}

fn detach_global_daemon() {
    // SAFETY: setsid() creates a new session for the calling process. This is
    // called once during daemon startup before any threads are spawned, so there
    // are no concurrent thread-safety concerns.
    unsafe {
        libc::setsid();
    }
    // A shell hook starts the daemon from any directory. Staying in it would, for
    // example, keep the user from ejecting a disk.
    if let Some(home) = dirs::home_dir() {
        let _ = std::env::set_current_dir(home);
    }
}

fn write_global_pid_file() -> anyhow::Result<std::path::PathBuf> {
    let pid_path = crate::daemon::global_daemon_pid_path();
    std::fs::write(&pid_path, std::process::id().to_string())?;
    Ok(pid_path)
}

/// Whoever started this daemon has read its errors by now. The daemon runs for days, so
/// it must not fill a file that nobody can open any more.
fn silence_stderr() {
    use std::io::IsTerminal;
    use std::os::fd::AsRawFd;
    if std::io::stderr().is_terminal() {
        return;
    }
    if let Ok(null) = std::fs::File::options().write(true).open("/dev/null") {
        // SAFETY: `null` is open, and dup2 replaces the descriptor of stderr in one step.
        unsafe { libc::dup2(null.as_raw_fd(), libc::STDERR_FILENO) };
    }
}

fn bind_global_listener() -> anyhow::Result<(std::path::PathBuf, std::os::unix::net::UnixListener)>
{
    let socket_path = crate::daemon::global_daemon_socket_path();
    let _ = std::fs::remove_file(&socket_path);
    let listener = std::os::unix::net::UnixListener::bind(&socket_path)?;
    Ok((socket_path, listener))
}

fn open_daemon_datastores() -> anyhow::Result<(crate::db::Db, Vec<crate::db::Db>)> {
    let write_db = crate::db::Db::open()?;
    let read_dbs: Vec<crate::db::Db> = (0..3)
        .filter_map(|_| crate::db::Db::open_readonly().ok())
        .collect();
    if read_dbs.is_empty() {
        anyhow::bail!("nshd: failed to open any read-only DB connections");
    }

    Ok((write_db, read_dbs))
}

fn start_memory_runtime() -> anyhow::Result<MemoryRuntimeParts> {
    let config = crate::config::Config::load().unwrap_or_else(|_| {
        // With the default settings alone, memory could be on although the user has it off, and
        // could send commands to a provider that they do not use
        let mut config = crate::config::Config::default();
        config.memory.enabled = false;
        config.provider.default = "none".into();
        config
    });
    let db_path = crate::config::Config::nsh_dir().join("nsh.db");
    let memory_queue_guards = MemoryQueueGuards::new();
    let memory_task_tracker = MemoryTaskTracker::default();
    let mut memory = crate::memory::MemorySystem::open(config.memory.clone(), db_path.clone())
        .with_context(|| format!("cannot open {}", db_path.display()))?;
    memory.follow_config_file(crate::config::Config::path());
    let memory = Arc::new(memory);

    let (memory_tx, memory_rx) = mpsc::channel::<MemoryTask>();
    let memory_for_thread = Arc::clone(&memory);
    let buffer_age = Duration::from_secs(config.memory.ingestion_buffer_age_secs.max(1));
    let memory_guards_for_thread = memory_queue_guards.clone();
    let memory_tracker_for_thread = memory_task_tracker.clone();
    let memory_thread = std::thread::Builder::new()
        .name("nshd-memory".into())
        .spawn(move || {
            run_memory_thread(
                memory_for_thread,
                memory_rx,
                buffer_age,
                memory_guards_for_thread,
                memory_tracker_for_thread,
            );
        })?;

    Ok((
        config,
        memory,
        memory_queue_guards,
        memory_task_tracker,
        memory_tx,
        memory_thread,
    ))
}

fn start_db_worker_threads(
    write_db: crate::db::Db,
    read_dbs: Vec<crate::db::Db>,
    memory: Arc<crate::memory::MemorySystem>,
    memory_task_tracker: MemoryTaskTracker,
    memory_tx: MemoryTaskSender,
    memory_queue_guards: MemoryQueueGuards,
) -> anyhow::Result<DbWorkerParts> {
    let (write_tx, write_rx) = mpsc::channel::<WriteCommand>();
    let (read_tx, read_rx) = mpsc::channel::<ReadCommand>();
    let read_rx = Arc::new(Mutex::new(read_rx));

    let memory_for_writer = Arc::clone(&memory);
    let memory_tracker_for_writer = memory_task_tracker.clone();
    let memory_tx_for_writer = memory_tx.clone();
    let memory_guards_for_writer = memory_queue_guards.clone();
    let write_thread = std::thread::Builder::new()
        .name("nshd-writer".into())
        .spawn(move || {
            run_write_thread(
                write_db,
                write_rx,
                memory_for_writer,
                memory_tracker_for_writer,
                memory_tx_for_writer,
                memory_guards_for_writer,
            );
        })?;

    let read_threads: Vec<_> = read_dbs
        .into_iter()
        .enumerate()
        .map(|(index, db)| {
            let rx = Arc::clone(&read_rx);
            let memory = Arc::clone(&memory);
            let tracker = memory_task_tracker.clone();
            std::thread::Builder::new()
                .name(format!("nshd-reader-{index}"))
                .spawn(move || {
                    run_read_thread(db, rx, memory, tracker);
                })
                .unwrap()
        })
        .collect();

    Ok((write_tx, read_tx, write_thread, read_threads))
}

/// The first scan and the reflection send data to the model.
fn due_memory_maintenance(memory: &crate::memory::MemorySystem) -> Vec<MemoryTask> {
    let recording = memory.is_recording();
    let mut tasks = Vec::new();
    if recording && !memory.has_bootstrapped() {
        tasks.push(MemoryTask::BootstrapScan);
    }
    if memory.should_run_decay() {
        tasks.push(MemoryTask::RunDecay);
    }
    if recording && memory.should_run_reflection() {
        tasks.push(MemoryTask::RunReflection);
    }
    tasks
}

fn schedule_startup_memory_maintenance(
    memory: &crate::memory::MemorySystem,
    memory_tx: &MemoryTaskSender,
    memory_queue_guards: &MemoryQueueGuards,
    memory_task_tracker: &MemoryTaskTracker,
) {
    for task in due_memory_maintenance(memory) {
        if let Err(error) =
            queue_memory_task(memory_tx, memory_queue_guards, memory_task_tracker, task)
        {
            tracing::debug!("memory maintenance enqueue failed at startup: {error}");
        }
    }
}

fn spawn_background_monitors(
    restart_pending: Arc<AtomicBool>,
    active_sessions: ActiveSessions,
) -> anyhow::Result<()> {
    spawn_system_monitor(restart_pending, active_sessions);
    spawn_sidecar_update_checker()?;
    Ok(())
}

fn spawn_system_monitor(restart_pending: Arc<AtomicBool>, active_sessions: ActiveSessions) {
    let monitor_exe_path = std::env::current_exe().ok();
    let monitor_initial_mtime = monitor_exe_path
        .as_ref()
        .and_then(|path| std::fs::metadata(path).ok())
        .and_then(|metadata| metadata.modified().ok());
    std::thread::spawn(move || {
        let mut last_skill_pull = std::time::Instant::now();
        let mut last_prune = std::time::Instant::now();
        loop {
            let _ = crate::context::load_or_sample_volatile_info();
            let _ = crate::context::load_or_refresh_semi_dynamic_info();
            if last_skill_pull.elapsed() > std::time::Duration::from_secs(3600) {
                last_skill_pull = std::time::Instant::now();
                if let Some(skills_dir) =
                    dirs::home_dir().map(|home| home.join(".nsh").join("skills"))
                    && skills_dir.is_dir()
                    && let Ok(entries) = std::fs::read_dir(&skills_dir)
                {
                    for entry in entries.flatten() {
                        let path = entry.path();
                        if path.join(".git").is_dir() {
                            let _ = std::process::Command::new("git")
                                .args([
                                    "-C",
                                    path.to_string_lossy().as_ref(),
                                    "pull",
                                    "--ff-only",
                                    "-q",
                                ])
                                .stdin(std::process::Stdio::null())
                                .stdout(std::process::Stdio::null())
                                .stderr(std::process::Stdio::null())
                                .status();
                        }
                    }
                }
            }
            if last_prune.elapsed() > std::time::Duration::from_secs(300) {
                last_prune = std::time::Instant::now();
                let cutoff = Instant::now() - Duration::from_secs(600);
                if let Ok(mut guard) = active_sessions.write() {
                    let stale: Vec<(String, SessionInfo)> = guard
                        .iter()
                        .filter(|(_, info)| info.last_seen < cutoff)
                        .map(|(session_id, info)| (session_id.clone(), info.clone()))
                        .collect();
                    guard.retain(|_, info| info.last_seen >= cutoff);
                    drop(guard);
                    for (session_id, info) in stale {
                        cleanup_session_artifacts(&session_id, &info);
                    }
                }
            }
            if let Some(ref path) = monitor_exe_path
                && let Ok(metadata) = std::fs::metadata(path)
                && let Ok(mtime) = metadata.modified()
                && Some(mtime) != monitor_initial_mtime
            {
                tracing::info!("nshd: binary updated on disk, scheduling graceful restart");
                restart_pending.store(true, Ordering::Relaxed);
                break;
            }
            std::thread::sleep(Duration::from_secs(10));
        }
    });
}

fn spawn_sidecar_update_checker() -> anyhow::Result<()> {
    std::thread::Builder::new()
        .name("nshd-update-checker".into())
        .spawn(|| {
            loop {
                std::thread::sleep(Duration::from_secs(3600));
                if crate::config::Config::load()
                    .is_ok_and(|config| crate::provider::bootstrap::may_update_sidecar(&config))
                {
                    update_sidecar();
                }
            }
        })?;
    Ok(())
}

/// Installs a newer sidecar if there is one, and keeps the result for `nsh cli-proxy status`.
fn update_sidecar() {
    let status = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(anyhow::Error::from)
        .and_then(|runtime| {
            runtime.block_on(async {
                let Some((url, version)) = crate::cliproxyapi::check_for_update().await? else {
                    return Ok("up_to_date");
                };
                crate::cliproxyapi::download_and_install(&url, &version).await?;
                if crate::cliproxyapi::is_sidecar_running() {
                    crate::cliproxyapi::stop_sidecar()?;
                    crate::cliproxyapi::ensure_running()?;
                }
                Ok("updated")
            })
        })
        .map_or_else(|e| format!("error: {e}"), str::to_string);

    if let Ok(db) = crate::db::Db::open() {
        let now = chrono::Utc::now().to_rfc3339();
        let _ = db.set_meta("cliproxyapi_last_update_check", &now);
        let _ = db.set_meta("cliproxyapi_last_update_status", &status);
        if let Ok(version) = std::fs::read_to_string(crate::cliproxyapi::version_file()) {
            let _ = db.set_meta("cliproxyapi_installed_version", version.trim());
        }
    }
}

/// How long the daemon runs without local clients.
const IDLE_LIMIT: Duration = Duration::from_secs(300);

/// Remote access keeps an idle daemon up, because nothing on this machine would start
/// it again for a remote device. The user can switch it off while the daemon runs.
fn remote_access_is_on() -> bool {
    cfg!(feature = "remote")
        && crate::config::Config::load().map_or(true, |config| config.remote.enabled)
}

#[allow(clippy::too_many_arguments)]
fn run_global_accept_loop(
    listener: &std::os::unix::net::UnixListener,
    write_tx: &mpsc::Sender<WriteCommand>,
    read_tx: &mpsc::Sender<ReadCommand>,
    active_conns: Arc<AtomicUsize>,
    active_sessions: ActiveSessions,
    last_activity: Arc<Mutex<Instant>>,
    restart_pending: Arc<AtomicBool>,
    stop_requested: Arc<AtomicBool>,
    idle_limit: Duration,
    serves_remote: bool,
    state_bus: Arc<crate::runtime::state_bus::StateBus>,
) -> anyhow::Result<()> {
    const MAX_GLOBAL_CONNS: usize = 32;

    listener.set_nonblocking(true)?;

    {
        let hup_flag = Arc::clone(&restart_pending);
        signal_hook::flag::register(signal_hook::consts::SIGHUP, hup_flag)?;
    }

    loop {
        if stop_requested.load(Ordering::Relaxed) {
            log_daemon("server.lifecycle", "asked to stop; shutting down");
            restart_pending.store(false, Ordering::Relaxed);
            break;
        }
        match listener.accept() {
            Ok((stream, _)) => {
                if !crate::util::check_peer_uid(&stream, false) {
                    continue;
                }
                if active_conns.load(Ordering::Relaxed) >= MAX_GLOBAL_CONNS {
                    let _ = write_response(&stream, &DaemonResponse::error("too many connections"));
                    continue;
                }
                active_conns.fetch_add(1, Ordering::Relaxed);
                *last_activity.lock().unwrap() = Instant::now();
                let write_tx = write_tx.clone();
                let read_tx = read_tx.clone();
                let active_conns = Arc::clone(&active_conns);
                let last_activity = Arc::clone(&last_activity);
                let active_sessions = Arc::clone(&active_sessions);
                let state_bus = Arc::clone(&state_bus);
                std::thread::spawn(move || {
                    handle_global_connection(stream, write_tx, read_tx, active_sessions, state_bus);
                    *last_activity.lock().unwrap() = Instant::now();
                    active_conns.fetch_sub(1, Ordering::Relaxed);
                });
            }
            Err(ref error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                // `nsh doctor` on a large database can take longer than the idle limit.
                let idle = active_conns.load(Ordering::Relaxed) == 0
                    && last_activity.lock().unwrap().elapsed() > idle_limit;
                if idle && serves_remote && remote_access_is_on() {
                    // Look again after another idle time.
                    *last_activity.lock().unwrap() = Instant::now();
                } else if idle {
                    tracing::info!("nshd: idle timeout, shutting down");
                    log_daemon("server.lifecycle", "idle timeout reached; shutting down");
                    break;
                }
                if restart_pending.load(Ordering::Relaxed) {
                    log_daemon("server.lifecycle", "restart requested");
                    break;
                }
                // Deleting the marker makes it ask for one restart, not for one after another.
                if std::fs::remove_file(restart_marker_path()).is_ok() {
                    log_daemon("server.lifecycle", "restart marker detected, shutting down");
                    restart_pending.store(true, Ordering::Relaxed);
                    notify_sessions_about_hook_restart(&active_sessions);
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(error) => {
                tracing::warn!("nshd: accept error: {error}");
                log_daemon("server.accept.error", &error.to_string());
                std::thread::sleep(Duration::from_millis(100));
            }
        }
    }

    #[cfg(feature = "remote")]
    crate::runtime::remote::stop_endpoint();
    Ok(())
}

fn notify_sessions_about_hook_restart(active_sessions: &ActiveSessions) {
    let dir = crate::config::Config::nsh_dir();
    if let Ok(guard) = active_sessions.read() {
        for (session_id, info) in guard.iter() {
            if let Some(pid) = info.pid
                && !pid_alive(pid)
            {
                continue;
            }
            if let Some(tty) = &info.tty
                && !std::path::Path::new(tty).exists()
            {
                continue;
            }
            let message = match info.shell.as_deref() {
                Some("zsh") => "hooks_updated: zsh will auto-reload when idle\n",
                Some("bash") => "hooks_updated: bash will refresh hooks on next prompt\n",
                Some("fish") => "hooks_updated: fish auto-reloads hooks\n",
                _ => "hooks_updated\n",
            };
            let _ = std::fs::write(dir.join(format!("nsh_msg_{}", session_id)), message);
        }
    }
}

/// Unlike `join`, gives up at the deadline: a model call or an open connection
/// can keep a thread busy for minutes.
fn wait_for_thread(thread: &std::thread::JoinHandle<()>, deadline: Instant) {
    while !thread.is_finished() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// Saves what is still in the memory buffer when the daemon exits. Not a task
/// for the memory thread, which may be stuck in a model call.
fn spawn_final_memory_flush(
    memory: Arc<crate::memory::MemorySystem>,
) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        let flushed = crate::config::Config::load().and_then(|config| {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?;
            let llm = crate::memory::llm_adapter::ProviderLlmClient::new(&config);
            runtime.block_on(memory.flush_ingestion(&llm))
        });
        if let Err(error) = flushed {
            log_daemon("memory.flush.error", &error.to_string());
        }
    })
}

fn maybe_reexec_global_daemon(restart_pending: &AtomicBool, stop_requested: &AtomicBool) {
    if !restart_pending.load(Ordering::Relaxed) {
        return;
    }
    // An installer may still be writing the new program, and one restart must not follow
    // another without a pause. A client that needs a daemon now starts one itself.
    std::thread::sleep(Duration::from_secs(2));
    if stop_requested.load(Ordering::Relaxed) {
        return;
    }

    let args: Vec<String> = std::env::args().collect();
    let core_path = crate::config::Config::nsh_dir()
        .join("bin")
        .join("nsh-core");
    let target = if core_path.exists() {
        core_path
    } else if let Ok(exe) = std::env::current_exe() {
        exe
    } else {
        let cargo_home = std::env::var("CARGO_HOME")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|_| dirs::home_dir().unwrap_or_default().join(".cargo"));
        let cargo_nsh = cargo_home.join("bin").join("nsh");
        if cargo_nsh.exists() {
            cargo_nsh
        } else {
            tracing::error!("cannot find binary for re-exec");
            return;
        }
    };
    use std::os::unix::process::CommandExt;
    let err = std::process::Command::new(&target).args(&args[1..]).exec();
    tracing::info!("nshd re-exec failed: {err}");
}

pub fn run_global_daemon() -> anyhow::Result<()> {
    log_daemon("server.lifecycle", "starting global daemon");

    let lock_file = match acquire_global_daemon_lock()? {
        Some(lock_file) => lock_file,
        None => return Ok(()),
    };
    // This start is the restart that the marker asks for. Older versions of
    // `nsh update` always leave one behind.
    let _ = std::fs::remove_file(restart_marker_path());
    detach_global_daemon();

    let pid_path = write_global_pid_file()?;
    // For its clients, a daemon that listens is one that works.
    let (write_db, read_dbs) = open_daemon_datastores()?;
    let (config, memory, memory_queue_guards, memory_task_tracker, memory_tx, memory_thread) =
        start_memory_runtime()?;
    let (socket_path, listener) = bind_global_listener()?;
    silence_stderr();
    // These can take a while. Requests wait for them.
    let _ = write_db.cleanup_orphaned_sessions();
    crate::history_import::import_if_needed(&write_db);
    let _ = write_db.backfill_command_entities_if_needed();
    // For the daemon's own requests to the provider. A query asks for the sidecar itself.
    // A sidecar that runs already can still have the API key that all installations shared.
    if crate::provider::bootstrap::needs_sidecar(&config)
        || crate::cliproxyapi::is_sidecar_running()
    {
        std::thread::spawn(|| {
            if let Err(e) = crate::cliproxyapi::ensure_running() {
                log_daemon("cliproxyapi.start_error", &e.to_string());
            }
        });
    }
    let (write_tx, read_tx, write_thread, read_threads) = start_db_worker_threads(
        write_db,
        read_dbs,
        Arc::clone(&memory),
        memory_task_tracker.clone(),
        memory_tx.clone(),
        memory_queue_guards.clone(),
    )?;
    schedule_startup_memory_maintenance(
        &memory,
        &memory_tx,
        &memory_queue_guards,
        &memory_task_tracker,
    );

    let active_conns = Arc::new(AtomicUsize::new(0));
    let active_sessions: ActiveSessions =
        std::sync::Arc::new(std::sync::RwLock::new(std::collections::HashMap::new()));
    let last_activity = Arc::new(Mutex::new(Instant::now()));
    let restart_pending = Arc::new(AtomicBool::new(false));
    let state_bus = Arc::new(crate::runtime::state_bus::StateBus::new());

    // Start iroh remote endpoint if enabled
    #[cfg(feature = "remote")]
    let _iroh_handle = if config.remote.enabled {
        match crate::runtime::remote::spawn_iroh_endpoint(&config) {
            Ok(handle) => {
                let node_id_str = crate::runtime::remote_key::load_or_create_secret_key()
                    .map(|k| k.public().to_string())
                    .unwrap_or_else(|_| "unknown".into());
                log_daemon(
                    "server.lifecycle",
                    &format!("iroh remote enabled, EndpointId: {node_id_str}"),
                );
                Some(handle)
            }
            Err(e) => {
                log_daemon("iroh.startup_error", &e.to_string());
                None
            }
        }
    } else {
        None
    };

    spawn_background_monitors(Arc::clone(&restart_pending), Arc::clone(&active_sessions))?;
    let stop_requested = Arc::new(AtomicBool::new(false));
    signal_hook::flag::register(signal_hook::consts::SIGTERM, Arc::clone(&stop_requested))?;
    run_global_accept_loop(
        &listener,
        &write_tx,
        &read_tx,
        Arc::clone(&active_conns),
        Arc::clone(&active_sessions),
        Arc::clone(&last_activity),
        Arc::clone(&restart_pending),
        Arc::clone(&stop_requested),
        IDLE_LIMIT,
        config.remote.enabled,
        Arc::clone(&state_bus),
    )?;

    // Step aside first: new clients must not wait for the work that is left,
    // and the lock would keep a new daemon from starting.
    drop(listener);
    let _ = std::fs::remove_file(&socket_path);
    let _ = std::fs::remove_file(&pid_path);
    drop(lock_file);
    // Save the memory buffer next: `stop_global_daemon` kills after 8 s.
    let flush = spawn_final_memory_flush(Arc::clone(&memory));

    drop(write_tx);
    drop(read_tx);
    drop(memory_tx);
    // The writer ends when the last open request has its answer.
    let restarting = restart_pending.load(Ordering::Relaxed);
    let patience = Duration::from_secs(if restarting { 10 } else { 2 });
    wait_for_thread(&write_thread, Instant::now() + patience);
    // That request can have recorded one more command.
    let last_flush = spawn_final_memory_flush(memory);
    let deadline = Instant::now() + Duration::from_secs(5);
    wait_for_thread(&flush, deadline);
    wait_for_thread(&last_flush, deadline);
    wait_for_thread(&memory_thread, deadline);
    for thread in &read_threads {
        wait_for_thread(thread, deadline);
    }
    log_daemon("server.lifecycle", "stopped global daemon");

    maybe_reexec_global_daemon(&restart_pending, &stop_requested);
    Ok(())
}

struct WriteCommand {
    request: DaemonRequest,
    reply: mpsc::Sender<DaemonResponse>,
}

struct ReadCommand {
    request: DaemonRequest,
    reply: mpsc::Sender<DaemonResponse>,
}

fn run_write_thread(
    db: crate::db::Db,
    rx: mpsc::Receiver<WriteCommand>,
    memory: Arc<crate::memory::MemorySystem>,
    memory_task_tracker: MemoryTaskTracker,
    memory_tx: MemoryTaskSender,
    queue_guards: MemoryQueueGuards,
) {
    // Track last known project root per session for ProjectSwitch detection
    let mut session_project_roots: std::collections::HashMap<String, String> =
        std::collections::HashMap::new();

    loop {
        let first = match rx.recv() {
            Ok(cmd) => cmd,
            Err(_) => break,
        };

        let mut batch = vec![first];
        loop {
            if batch.len() >= 10 {
                break;
            }
            match rx.try_recv() {
                Ok(cmd) => batch.push(cmd),
                Err(_) => break,
            }
        }

        for cmd in batch {
            let resp = answer_or_report_panic(|| {
                execute_write(
                    &db,
                    cmd.request,
                    &memory,
                    &memory_task_tracker,
                    &memory_tx,
                    &queue_guards,
                    &mut session_project_roots,
                )
            });
            let _ = cmd.reply.send(resp);
        }
    }
}

fn run_memory_thread(
    memory: Arc<crate::memory::MemorySystem>,
    rx: mpsc::Receiver<MemoryTask>,
    buffer_age: Duration,
    queue_guards: MemoryQueueGuards,
    memory_task_tracker: MemoryTaskTracker,
) {
    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            log_daemon(
                "memory.thread.error",
                &format!("failed to create tokio runtime: {e}"),
            );
            return;
        }
    };

    // No task runs while the config file has a mistake. The commands wait in the buffer, and the
    // maintenance that is due starts when the file is repaired.
    let mut config_has_mistake = crate::config::Config::load().is_err();
    let mut due = Vec::new().into_iter();

    // Process tasks: recv_timeout() blocks this thread until a task arrives (or channel closes).
    // Each task is executed via block_on for the async LLM calls, wrapped in
    // catch_unwind to prevent a panic from killing the memory thread.
    loop {
        if config_has_mistake && crate::config::Config::load().is_ok() {
            config_has_mistake = false;
            due = due_memory_maintenance(&memory).into_iter();
        }
        let task = match due.next().map_or_else(|| rx.recv_timeout(buffer_age), Ok) {
            Ok(task) => task,
            // The writer looks at the buffer's age only when a command arrives.
            Err(mpsc::RecvTimeoutError::Timeout) if memory.should_flush_ingestion() => {
                MemoryTask::FlushIngestion
            }
            Err(mpsc::RecvTimeoutError::Timeout) => continue,
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        };
        let task_kind = MemoryTaskKind::from_task(&task);
        let task_name = task_kind.status_key();
        memory_task_tracker.mark_running(task_kind);
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            // With old or default settings, commands could go to a provider that the user does not
            // use any more, and memories could expire that they want to keep.
            let config = crate::config::Config::load().map_err(|error| {
                config_has_mistake = true;
                error.to_string()
            })?;
            let llm = crate::memory::llm_adapter::ProviderLlmClient::new(&config);
            match task {
                MemoryTask::FlushIngestion => rt.block_on(async {
                    match tokio::time::timeout(
                        std::time::Duration::from_secs(120),
                        memory.flush_ingestion(&llm),
                    )
                    .await
                    {
                        // Commands can wait for a summary by the model as well.
                        Ok(Ok(())) if memory.is_recording() => {
                            let summaries = crate::summary::backfill_llm_summaries(&config);
                            if let Ok(Err(error)) =
                                tokio::time::timeout(Duration::from_secs(120), summaries).await
                            {
                                tracing::debug!("LLM summary backfill: {error}");
                            }
                            Ok(())
                        }
                        Ok(Ok(())) => Ok(()),
                        Ok(Err(error)) => Err(error.to_string()),
                        Err(_) => Err("timed out after 120s".to_string()),
                    }
                }),
                MemoryTask::IngestBatch { events } => rt.block_on(async {
                    match tokio::time::timeout(
                        std::time::Duration::from_secs(120),
                        memory.ingest_batch(&events, &llm),
                    )
                    .await
                    {
                        Ok(Ok(_)) => Ok(()),
                        Ok(Err(error)) => Err(error.to_string()),
                        Err(_) => Err("timed out after 120s".to_string()),
                    }
                }),
                MemoryTask::RunDecay => rt.block_on(async {
                    match tokio::time::timeout(std::time::Duration::from_secs(120), async {
                        memory.flush_ingestion(&llm).await?;
                        memory.run_decay(config.memory.expire_after_days)?;
                        Ok::<(), anyhow::Error>(())
                    })
                    .await
                    {
                        Ok(Ok(())) => Ok(()),
                        Ok(Err(error)) => Err(error.to_string()),
                        Err(_) => Err("timed out after 120s".to_string()),
                    }
                }),
                MemoryTask::RunReflection => rt.block_on(async {
                    match tokio::time::timeout(
                        std::time::Duration::from_secs(120),
                        memory.run_reflection(&llm),
                    )
                    .await
                    {
                        Ok(Ok(_)) => Ok(()),
                        Ok(Err(error)) => Err(error.to_string()),
                        Err(_) => Err("timed out after 120s".to_string()),
                    }
                }),
                MemoryTask::BootstrapScan => rt.block_on(async {
                    match tokio::time::timeout(
                        std::time::Duration::from_secs(120),
                        memory.bootstrap_scan(&llm),
                    )
                    .await
                    {
                        Ok(Ok(_)) => Ok(()),
                        Ok(Err(error)) => Err(error.to_string()),
                        Err(_) => Err("timed out after 120s".to_string()),
                    }
                }),
            }
        }));

        // Always clear queue flags, even after panic, so maintenance work can be retried.
        match task_name {
            "run_decay" => {
                queue_guards.decay_pending.store(false, Ordering::SeqCst);
            }
            "run_reflection" => {
                queue_guards
                    .reflection_pending
                    .store(false, Ordering::SeqCst);
            }
            "bootstrap_scan" => {
                queue_guards
                    .bootstrap_pending
                    .store(false, Ordering::SeqCst);
            }
            _ => {}
        }
        match result {
            Ok(Ok(())) => {
                memory_task_tracker.mark_succeeded(task_kind);
            }
            Ok(Err(error)) => {
                tracing::warn!("memory {task_name} failed: {error}");
                log_daemon(task_kind.error_log_key(), &error);
                memory_task_tracker.mark_failed(task_kind, error);
            }
            Err(error) => {
                let panic_message = format!("panic in {task_name}: {error:?}");
                log_daemon("memory.thread.panic", &panic_message);
                memory_task_tracker.mark_failed(task_kind, panic_message);
            }
        }
    }

    log_daemon("memory.thread", "memory thread exiting");
}

fn execute_write(
    db: &crate::db::Db,
    request: DaemonRequest,
    memory: &crate::memory::MemorySystem,
    memory_task_tracker: &MemoryTaskTracker,
    memory_tx: &MemoryTaskSender,
    queue_guards: &MemoryQueueGuards,
    session_project_roots: &mut std::collections::HashMap<String, String>,
) -> DaemonResponse {
    try_execute_write(
        db,
        request,
        memory,
        memory_task_tracker,
        memory_tx,
        queue_guards,
        session_project_roots,
    )
    .unwrap_or_else(|error| DaemonResponse::error(format!("{error:#}")))
}

fn rollback_failed_command_record(
    db: &crate::db::Db,
    command_id: i64,
    error: anyhow::Error,
) -> anyhow::Error {
    match db.delete_command_by_id(command_id) {
        Ok(()) => error,
        Err(cleanup_error) => error.context(format!(
            "failed to remove partially recorded command {command_id}: {cleanup_error}"
        )),
    }
}

/// A question to nsh, as the user types it or as the shell hooks run it. nsh keeps it with its
/// answer as a conversation, or not at all if it is private.
fn is_question(command: &str) -> bool {
    let words: Vec<&str> = command.split_whitespace().take(2).collect();
    matches!(
        words.first(),
        Some(&("?" | "??" | "?!" | "nsh_query" | "nsh_query_think" | "nsh_query_private"))
    ) || words == ["nsh", "query"]
}

fn try_execute_write(
    db: &crate::db::Db,
    request: DaemonRequest,
    memory: &crate::memory::MemorySystem,
    memory_task_tracker: &MemoryTaskTracker,
    memory_tx: &MemoryTaskSender,
    queue_guards: &MemoryQueueGuards,
    session_project_roots: &mut std::collections::HashMap<String, String>,
) -> anyhow::Result<DaemonResponse> {
    let req_dbg = format!("{request:?}");
    log_daemon("server.execute_write.request", &req_dbg);
    match request {
        DaemonRequest::Restart => {
            // Handled in accept loop via marker file; acknowledge
            let marker = restart_marker_path();
            std::fs::write(&marker, "").with_context(|| {
                format!("failed to write restart marker at {}", marker.display())
            })?;
            Ok(DaemonResponse::ok())
        }
        // The shell hooks send this next to the real command. It is no command, and the
        // directory of the real one shows a project switch just as well.
        DaemonRequest::Record { command, .. }
            if command == "__nsh_project_switch" || is_question(&command) =>
        {
            Ok(DaemonResponse::ok())
        }
        DaemonRequest::Record {
            session,
            command,
            cwd,
            exit_code,
            started_at,
            tty,
            pid,
            shell,
            duration_ms,
            output,
        } => {
            let id = db
                .insert_command(
                    &session,
                    &command,
                    &cwd,
                    Some(exit_code),
                    &started_at,
                    duration_ms,
                    output.as_deref(),
                    &tty,
                    &shell,
                    pid,
                )
                .with_context(|| {
                    format!("failed to record command `{command}` for session `{session}`")
                })?;

            let output_text = output.as_deref().unwrap_or("");
            let required_side_effects = (|| -> anyhow::Result<()> {
                if let Some(trivial) =
                    crate::summary::trivial_summary(&command, exit_code, output_text)
                {
                    db.update_summary(id, &trivial).with_context(|| {
                        format!("failed to persist trivial summary for command record {id}")
                    })?;
                }

                if let Some((conv_id, suggested_cmd)) = db
                    .find_pending_conversation(&session)
                    .with_context(|| {
                        format!(
                            "failed to look up pending conversation after recording command {id} for session `{session}`"
                        )
                    })?
                {
                    if command.trim() == suggested_cmd.trim() {
                        let redaction = crate::memory::privacy::redaction_settings();
                        let snippet =
                            crate::util::redact_and_keep_ends(output_text, 500, &redaction);
                        let snippet_ref = if snippet.is_empty() {
                            None
                        } else {
                            Some(snippet.as_str())
                        };
                        db.update_conversation_result(conv_id, exit_code, snippet_ref)
                            .with_context(|| {
                                format!(
                                    "failed to update pending conversation {conv_id} for command record {id}"
                                )
                            })?;
                    } else {
                        let correction = format!(
                            "User ran different command: {}",
                            crate::util::truncate(&command, 200)
                        );
                        db.update_conversation_result(conv_id, exit_code, Some(&correction))
                            .with_context(|| {
                                format!(
                                    "failed to mark pending conversation {conv_id} as superseded by command record {id}"
                                )
                            })?;
                    }
                }

                Ok(())
            })();

            if let Err(error) = required_side_effects {
                return Err(rollback_failed_command_record(db, id, error));
            }

            // Detect project switches via CWD change.
            if let Some(project_root) = detect_project_root_fast(&cwd) {
                let switched = match session_project_roots.get(&session) {
                    Some(prev) => prev != &project_root,
                    None => true, // first command in session, record but don't emit event
                };
                let is_first = !session_project_roots.contains_key(&session);
                session_project_roots.insert(session.clone(), project_root.clone());
                if switched && !is_first {
                    let event = crate::memory::types::ShellEvent {
                        event_type: crate::memory::types::ShellEventType::ProjectSwitch,
                        command: None,
                        output: None,
                        exit_code: None,
                        working_dir: Some(cwd.clone()),
                        session_id: Some(session.clone()),
                        timestamp: chrono::Utc::now().to_rfc3339(),
                        git_context: None,
                        instruction: None,
                        file_path: None,
                    };
                    memory.record_event(event);
                }
            }

            if (command.starts_with("ssh ") || command == "ssh")
                && let Err(error) = db.backfill_command_entities_if_needed()
            {
                tracing::warn!(
                    "failed to backfill command entities after recording command {id} for session `{session}`: {error}"
                );
            }

            // ── Memory: record generic command execution ─────────────
            // Ask the per-session capture engine only when no output came with the command:
            // a wrapper that sends the output has nothing left to answer.
            let mut captured_output = output;
            #[cfg(unix)]
            {
                if captured_output.is_none() && !tty.is_empty() {
                    let req = crate::daemon::DaemonRequest::CaptureRead {
                        session: session.clone(),
                        max_lines: 500,
                    };
                    if let Some(crate::daemon::DaemonResponse::Ok { data: Some(d) }) =
                        crate::daemon_client::try_send_request(&session, &req)
                    {
                        captured_output = d
                            .get("output")
                            .and_then(|v| v.as_str())
                            .map(|s| s.to_string());
                    }
                }
            }

            let event = crate::memory::types::ShellEvent {
                event_type: crate::memory::types::ShellEventType::CommandExecution,
                command: Some(command.clone()),
                output: captured_output,
                exit_code: Some(exit_code),
                working_dir: Some(cwd.clone()),
                session_id: Some(session.clone()),
                timestamp: started_at.clone(),
                git_context: None,
                instruction: None,
                file_path: None,
            };
            // What memory must not see is not for the model that writes the summaries either.
            if !memory.record_event(event)
                && let Err(error) = db.skip_llm_summary(id)
            {
                return Err(rollback_failed_command_record(db, id, error.into()));
            }
            if memory.should_flush_ingestion() {
                let _ = memory_tx.send(MemoryTask::FlushIngestion);
            }

            Ok(DaemonResponse::ok_with_payload(serde_json::json!({"id": id})))
        }
        DaemonRequest::Heartbeat { session } => {
            db.update_heartbeat(&session)
                .with_context(|| format!("failed to update heartbeat for session `{session}`"))?;
            crate::daemon::generate_pending_summaries(db);
            Ok(DaemonResponse::ok())
        }
        DaemonRequest::CreateSession {
            session,
            tty,
            shell,
            pid,
        } => {
            db.create_session(&session, &tty, &shell, pid)
                .with_context(|| format!("failed to create session `{session}`"))?;
            // Emit a SessionStart event into memory (best-effort)
            let event = crate::memory::types::ShellEvent {
                event_type: crate::memory::types::ShellEventType::SessionStart,
                command: None,
                output: None,
                exit_code: None,
                working_dir: None,
                session_id: Some(session.clone()),
                timestamp: chrono::Utc::now().to_rfc3339(),
                git_context: None,
                instruction: None,
                file_path: None,
            };
            memory.record_event(event);
            if memory.should_flush_ingestion() {
                let _ = memory_tx.send(MemoryTask::FlushIngestion);
            }
            Ok(DaemonResponse::ok())
        }
        DaemonRequest::EndSession { session } => {
            db.end_session(&session)
                .with_context(|| format!("failed to end session `{session}`"))?;
            session_project_roots.remove(&session);
            // Emit a SessionEnd event into memory (best-effort)
            let event = crate::memory::types::ShellEvent {
                event_type: crate::memory::types::ShellEventType::SessionEnd,
                command: None,
                output: None,
                exit_code: None,
                working_dir: None,
                session_id: Some(session.clone()),
                timestamp: chrono::Utc::now().to_rfc3339(),
                git_context: None,
                instruction: None,
                file_path: None,
            };
            memory.record_event(event);
            if memory.should_flush_ingestion() {
                let _ = memory_tx.send(MemoryTask::FlushIngestion);
            }
            Ok(DaemonResponse::ok())
        }
        DaemonRequest::SetSessionLabel {
            session,
            label,
            caller,
        } => {
            if let Err(error) = authorize_session_access(db, &caller, &session) {
                return Ok(DaemonResponse::error(format!(
                    "Security check failed: {error}"
                )));
            }
            let updated = db
                .set_session_label(&session, &label)
                .with_context(|| format!("failed to set label for session `{session}`"))?;
            Ok(DaemonResponse::ok_with_payload(
                crate::daemon::SessionLabelUpdatePayload { updated },
            ))
        }
        DaemonRequest::ClearConversations { session, caller } => {
            if let Err(error) = authorize_session_access(db, &caller, &session) {
                return Ok(DaemonResponse::error(format!(
                    "Security check failed: {error}"
                )));
            }
            db.clear_conversations(&session).with_context(|| {
                format!("failed to clear conversations for session `{session}`")
            })?;
            Ok(DaemonResponse::ok())
        }
        DaemonRequest::InsertConversation {
            session_id,
            query,
            response_type,
            response,
            explanation,
            executed,
            pending,
            caller,
        } => {
            if let Err(error) = authorize_session_access(db, &caller, &session_id) {
                return Ok(DaemonResponse::error(format!(
                    "Security check failed: {error}"
                )));
            }
            let id = db
                .insert_conversation(
                    &session_id,
                    &query,
                    response_type.as_str(),
                    &response,
                    explanation.as_deref(),
                    executed,
                    pending,
                )
                .with_context(|| {
                    format!("failed to insert conversation for session `{session_id}`")
                })?;
            Ok(DaemonResponse::ok_with_payload(serde_json::json!({"id": id})))
        }
        DaemonRequest::InsertUsage {
            session_id,
            query_text,
            model,
            provider,
            input_tokens,
            output_tokens,
            cost_usd,
            generation_id,
            caller,
        } => {
            if let Err(error) = authorize_session_access(db, &caller, &session_id) {
                return Ok(DaemonResponse::error(format!(
                    "Security check failed: {error}"
                )));
            }
            db.insert_usage(
                &session_id,
                query_text.as_deref(),
                &model,
                &provider,
                input_tokens,
                output_tokens,
                cost_usd,
                generation_id.as_deref(),
            )
            .with_context(|| format!("failed to insert usage for session `{session_id}`"))?;
            Ok(DaemonResponse::ok())
        }
        DaemonRequest::UpdateConversationResult {
            conv_id,
            exit_code,
            output_snippet,
            caller,
        } => {
            match db.conversation_session_id(conv_id) {
                Ok(Some(session_id)) => {
                    if let Err(error) = authorize_session_access(db, &caller, &session_id) {
                        return Ok(DaemonResponse::error(format!(
                            "Security check failed: {error}"
                        )));
                    }
                }
                Ok(None) => {} // conversation not found — update will be a no-op
                Err(error) => {
                    return Ok(DaemonResponse::error(format!(
                        "Security check failed: could not verify conversation ownership: {error}"
                    )));
                }
            }
            db.update_conversation_result(conv_id, exit_code, output_snippet.as_deref())
                .with_context(|| format!("failed to update conversation result for {conv_id}"))?;
            Ok(DaemonResponse::ok())
        }

        DaemonRequest::SetMeta { key, value } => {
            db.set_meta(&key, &value)
                .with_context(|| format!("failed to set metadata key `{key}`"))?;
            Ok(DaemonResponse::ok())
        }
        DaemonRequest::Prune { retention_days } => {
            let count = db.prune(retention_days).with_context(|| {
                format!("failed to prune records older than {retention_days} days")
            })?;
            Ok(DaemonResponse::ok_with_payload(
                serde_json::json!({"pruned": count}),
            ))
        }
        DaemonRequest::RebuildFts => {
            db.rebuild_fts().context("failed to rebuild FTS indexes")?;
            Ok(DaemonResponse::ok())
        }
        DaemonRequest::CleanupOrphanedSessions => {
            let count = db
                .cleanup_orphaned_sessions()
                .context("failed to clean up orphaned sessions")?;
            Ok(DaemonResponse::ok_with_payload(
                serde_json::json!({"cleaned": count}),
            ))
        }
        DaemonRequest::UpdateSummary { id, summary } => {
            let updated = db
                .update_summary(id, &summary)
                .with_context(|| format!("failed to update summary for command {id}"))?;
            Ok(DaemonResponse::ok_with_payload(
                serde_json::json!({"updated": updated}),
            ))
        }
        DaemonRequest::UpdateUsageCost {
            generation_id,
            cost,
        } => {
            let updated = db
                .update_usage_cost(&generation_id, cost)
                .with_context(|| {
                    format!("failed to update usage cost for generation `{generation_id}`")
                })?;
            Ok(DaemonResponse::ok_with_payload(
                serde_json::json!({"updated": updated}),
            ))
        }
        DaemonRequest::MarkUnsummarizedForLlm => {
            let count = db
                .mark_unsummarized_for_llm()
                .context("failed to mark unsummarized commands for LLM processing")?;
            Ok(DaemonResponse::ok_with_payload(
                serde_json::json!({"count": count}),
            ))
        }
        DaemonRequest::BackfillEntities => {
            let count = db
                .backfill_command_entities_if_needed()
                .context("failed to backfill command entities")?;
            Ok(DaemonResponse::ok_with_payload(
                serde_json::json!({"backfilled": count}),
            ))
        }
        DaemonRequest::GenerateSummaries | DaemonRequest::SummarizeCheck { .. } => {
            crate::daemon::generate_pending_summaries(db);
            Ok(DaemonResponse::ok())
        }
        // ── Memory write operations ──────────────────────
        DaemonRequest::MemoryRecordEvent { event_json } => {
            match serde_json::from_str::<crate::memory::types::ShellEvent>(&event_json) {
                Ok(event) => {
                    memory.record_event(event);
                    // Auto-flush when buffer is ready
                    if memory.should_flush_ingestion()
                        && memory_tx.send(MemoryTask::FlushIngestion).is_err()
                    {
                        tracing::debug!("memory thread disconnected, flush skipped");
                    }
                    Ok(DaemonResponse::ok())
                }
                Err(e) => Ok(DaemonResponse::error(format!("invalid event JSON: {e}"))),
            }
        }
        DaemonRequest::MemoryFlushIngestion => {
            if memory_tx.send(MemoryTask::FlushIngestion).is_err() {
                tracing::debug!("memory thread disconnected, flush skipped");
            }
            Ok(DaemonResponse::ok())
        }
        DaemonRequest::MemoryIngestBatch { events_json } => {
            match serde_json::from_str::<Vec<crate::memory::types::ShellEvent>>(&events_json) {
                Ok(events) => {
                    if memory_tx.send(MemoryTask::IngestBatch { events }).is_err() {
                        tracing::debug!("memory thread disconnected, ingest skipped");
                    }
                    Ok(DaemonResponse::ok())
                }
                Err(e) => Ok(DaemonResponse::error(format!("invalid events JSON: {e}"))),
            }
        }
        DaemonRequest::MemoryCoreAppend {
            label,
            content,
            caller,
        } => {
            let op = crate::memory::types::CoreOp::Append;
            let lbl = crate::memory::types::CoreLabel::from_str(&label)
                .map_err(|_| DaemonResponse::error(format!("invalid core label: {label}")));
            match lbl {
                Err(e) => Ok(e),
                Ok(l) => {
                    let input = serde_json::json!({
                        "label": label,
                        "content": content,
                    });
                    if let Err(error) =
                        authorize_memory_tool_request(&caller, "core_memory_append", &input)
                    {
                        return Ok(DaemonResponse::error(format!(
                            "Security check failed: {error}"
                        )));
                    }
                    memory
                        .update_core_block(l, op, &content)
                        .with_context(|| format!("failed to append core memory block `{label}`"))?;
                    Ok(DaemonResponse::ok())
                }
            }
        }
        DaemonRequest::MemoryCoreRewrite {
            label,
            content,
            caller,
        } => {
            let op = crate::memory::types::CoreOp::Rewrite;
            let lbl = crate::memory::types::CoreLabel::from_str(&label)
                .map_err(|_| DaemonResponse::error(format!("invalid core label: {label}")));
            match lbl {
                Err(e) => Ok(e),
                Ok(l) => {
                    let input = serde_json::json!({
                        "label": label,
                        "content": content,
                    });
                    if let Err(error) =
                        authorize_memory_tool_request(&caller, "core_memory_rewrite", &input)
                    {
                        return Ok(DaemonResponse::error(format!(
                            "Security check failed: {error}"
                        )));
                    }
                    memory.update_core_block(l, op, &content).with_context(|| {
                        format!("failed to rewrite core memory block `{label}`")
                    })?;
                    Ok(DaemonResponse::ok())
                }
            }
        }
        DaemonRequest::MemoryStore {
            memory_type,
            data_json,
            caller,
        } => {
            let parsed_data = match parse_memory_json(&data_json) {
                Ok(parsed_data) => parsed_data,
                Err(error) => return Ok(DaemonResponse::error(error)),
            };
            let input = serde_json::json!({
                "memory_type": memory_type.as_str(),
                "data": parsed_data
            });
            if let Err(error) = authorize_memory_tool_request(&caller, "store_memory", &input) {
                return Ok(DaemonResponse::error(format!(
                    "Security check failed: {error}"
                )));
            }
            use crate::daemon_db::DbAccess;
            let id = DbAccess::memory_store(db, memory_type, &data_json).with_context(|| {
                format!("failed to store {} memory entry", memory_type.as_str())
            })?;
            Ok(DaemonResponse::ok_with_payload(serde_json::json!({"id": id})))
        }
        DaemonRequest::MemoryDelete {
            memory_type,
            id,
            confirmed,
            caller,
        } => {
            if let Err(error) = require_sensitive_memory_confirmation("memory delete", confirmed) {
                return Ok(DaemonResponse::error(format!(
                    "Security check failed: {error}"
                )));
            }
            audit_sensitive_daemon_action(
                &caller,
                "memory_delete",
                &format!("{}:{id}", memory_type.as_str()),
            )?;
            memory.delete_memory(memory_type, &id).with_context(|| {
                format!("failed to delete {} memory `{id}`", memory_type.as_str())
            })?;
            Ok(DaemonResponse::ok())
        }
        DaemonRequest::MemoryRunDecay => {
            queue_memory_task_response(
                memory_tx,
                queue_guards,
                memory_task_tracker,
                MemoryTask::RunDecay,
            )
        }
        DaemonRequest::MemoryRunReflection => {
            queue_memory_task_response(
                memory_tx,
                queue_guards,
                memory_task_tracker,
                MemoryTask::RunReflection,
            )
        }
        DaemonRequest::MemoryBootstrapScan => {
            queue_memory_task_response(
                memory_tx,
                queue_guards,
                memory_task_tracker,
                MemoryTask::BootstrapScan,
            )
        }
        DaemonRequest::MemoryClearAll { confirmed, caller } => {
            if let Err(error) = require_sensitive_memory_confirmation("memory clear-all", confirmed)
            {
                return Ok(DaemonResponse::error(format!(
                    "Security check failed: {error}"
                )));
            }
            audit_sensitive_daemon_action(&caller, "memory_clear_all", "all")?;
            memory
                .clear_all()
                .context("failed to clear all memory data")?;
            Ok(DaemonResponse::ok())
        }
        DaemonRequest::MemoryClearByType {
            memory_type,
            confirmed,
            caller,
        } => {
            if let Err(error) =
                require_sensitive_memory_confirmation("memory clear-by-type", confirmed)
            {
                return Ok(DaemonResponse::error(format!(
                    "Security check failed: {error}"
                )));
            }
            audit_sensitive_daemon_action(&caller, "memory_clear_by_type", memory_type.as_str())?;
            if memory_type == crate::memory::types::MemoryType::Episodic {
                memory.forget_waiting_commands();
            }
            let tx = db.conn.unchecked_transaction()?;
            crate::memory::store::access::MemoryStoreAccess::new(&tx).count_clear()?;
            db.clear_memories_by_type(memory_type).with_context(|| {
                format!("failed to clear {} memory records", memory_type.as_str())
            })?;
            tx.commit()?;
            Ok(DaemonResponse::ok())
        }
        DaemonRequest::RunDoctor {
            retention_days,
            no_prune,
            no_vacuum,
        } => {
            let config = crate::config::Config::load().unwrap_or_default();
            let report = db
                .run_doctor(retention_days, no_prune, no_vacuum, &config)
                .context("failed to run doctor checks")?;
            Ok(DaemonResponse::ok_with_payload(report))
        }
        other => {
            let _ = other;
            let resp = DaemonResponse::error("unexpected write request");
            log_daemon("server.execute_write.response", &format!("{resp:?}"));
            Ok(resp)
        }
    }
}

fn enqueue_unique_memory_task(
    memory_tx: &MemoryTaskSender,
    queue_guards: &MemoryQueueGuards,
    task: MemoryTask,
) -> anyhow::Result<MemoryQueueDecision> {
    let pending_flag = match task {
        MemoryTask::RunDecay => Some(&queue_guards.decay_pending),
        MemoryTask::RunReflection => Some(&queue_guards.reflection_pending),
        MemoryTask::BootstrapScan => Some(&queue_guards.bootstrap_pending),
        _ => None,
    };

    if let Some(flag) = pending_flag
        && flag
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
    {
        return Ok(MemoryQueueDecision::Busy);
    }

    if memory_tx.send(task).is_err() {
        if let Some(flag) = pending_flag {
            flag.store(false, Ordering::SeqCst);
        }
        anyhow::bail!("memory thread disconnected");
    }

    Ok(MemoryQueueDecision::Enqueued)
}

fn queue_memory_task(
    memory_tx: &MemoryTaskSender,
    queue_guards: &MemoryQueueGuards,
    memory_task_tracker: &MemoryTaskTracker,
    task: MemoryTask,
) -> anyhow::Result<MemoryQueueDecision> {
    let task_kind = MemoryTaskKind::from_task(&task);
    let decision = enqueue_unique_memory_task(memory_tx, queue_guards, task)?;
    if matches!(decision, MemoryQueueDecision::Enqueued) {
        memory_task_tracker.mark_queued(task_kind);
    }
    Ok(decision)
}

fn queue_memory_task_response(
    memory_tx: &MemoryTaskSender,
    queue_guards: &MemoryQueueGuards,
    memory_task_tracker: &MemoryTaskTracker,
    task: MemoryTask,
) -> anyhow::Result<DaemonResponse> {
    // With a mistake in the file, the task would not run.
    crate::config::Config::load()?;
    let task_kind = MemoryTaskKind::from_task(&task);
    let task_name = task_kind.status_key();
    match queue_memory_task(memory_tx, queue_guards, memory_task_tracker, task) {
        Ok(status) => Ok(DaemonResponse::ok_with_payload(serde_json::json!({
            "status": status.as_status(),
            "task": memory_task_tracker.task_snapshot(task_kind),
        }))),
        Err(error) => {
            memory_task_tracker.mark_failed(task_kind, error.to_string());
            tracing::debug!("memory thread disconnected, {task_name} skipped: {error}");
            Err(error)
        }
    }
}

fn run_read_thread(
    db: crate::db::Db,
    rx: Arc<Mutex<mpsc::Receiver<ReadCommand>>>,
    memory: Arc<crate::memory::MemorySystem>,
    memory_task_tracker: MemoryTaskTracker,
) {
    loop {
        // One reader waits for a request, and the others wait for the lock.
        let next = rx.lock().unwrap_or_else(|e| e.into_inner()).recv();
        let Ok(ReadCommand { request, reply }) = next else {
            return;
        };
        let _ = reply.send(answer_or_report_panic(|| {
            execute_read(&db, &memory, &memory_task_tracker, request)
        }));
    }
}

/// There is one writer and there are only a few readers, so one bad row must not end them.
fn answer_or_report_panic(answer: impl FnOnce() -> DaemonResponse) -> DaemonResponse {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(answer)).unwrap_or_else(|panic| {
        let reason = panic
            .downcast_ref::<String>()
            .map(String::as_str)
            .or_else(|| panic.downcast_ref::<&str>().copied())
            .unwrap_or("unknown reason");
        log_daemon("server.request.panic", reason);
        DaemonResponse::error("internal error in the daemon")
    })
}

fn execute_read(
    db: &crate::db::Db,
    memory: &crate::memory::MemorySystem,
    memory_task_tracker: &MemoryTaskTracker,
    request: DaemonRequest,
) -> DaemonResponse {
    let req_dbg = format!("{request:?}");
    log_daemon("server.execute_read.request", &req_dbg);
    match request {
        DaemonRequest::GetVersion => {
            DaemonResponse::ok_with_payload(crate::daemon::DaemonStatusPayload {
                version: env!("CARGO_PKG_VERSION").to_string(),
                build_version: env!("NSH_BUILD_VERSION").to_string(),
                build_fingerprint: env!("NSH_BUILD_FINGERPRINT").to_string(),
                pid: None,
                daemon_type: None,
                protocol_version: Some(crate::daemon::DAEMON_PROTOCOL_VERSION),
                wrapper_protocol_version: None,
            })
        }
        DaemonRequest::SearchHistory { query, limit } => match db.search_history(&query, limit) {
            Ok(results) => {
                DaemonResponse::ok_with_payload(crate::daemon::HistorySearchPayload { results })
            }
            Err(e) => DaemonResponse::error(format!("{e}")),
        },
        DaemonRequest::GetConversations {
            session,
            limit,
            caller,
        } => {
            if let Err(error) = authorize_session_access(db, &caller, &session) {
                return DaemonResponse::error(format!("Security check failed: {error}"));
            }
            match db.get_conversations(&session, limit) {
                Ok(conversations) => {
                    DaemonResponse::ok_with_payload(crate::daemon::ConversationsPayload {
                        conversations,
                    })
                }
                Err(e) => DaemonResponse::error(format!("{e}")),
            }
        }
        DaemonRequest::FindPendingConversation { session, caller } => {
            if let Err(error) = authorize_session_access(db, &caller, &session) {
                return DaemonResponse::error(format!("Security check failed: {error}"));
            }
            match db.find_pending_conversation(&session) {
                Ok(Some((id, cmd))) => {
                    DaemonResponse::ok_with_payload(serde_json::json!({"id": id, "command": cmd}))
                }
                Ok(None) => DaemonResponse::ok_with_payload(serde_json::json!({"found": false})),
                Err(e) => DaemonResponse::error(format!("{e}")),
            }
        }
        DaemonRequest::LatestCwdForTty { tty } => match db.latest_cwd_for_tty(&tty) {
            Ok(cwd) => DaemonResponse::ok_with_payload(crate::daemon::LatestCwdPayload { cwd }),
            Err(e) => DaemonResponse::error(format!("{e}")),
        },
        DaemonRequest::GetUsageStats { period } => {
            match db.get_usage_stats(period) {
                Ok(stats) => {
                    let payload = crate::daemon::UsageStatsPayload {
                        stats: stats
                            .into_iter()
                            .map(|(model, calls, input_tokens, output_tokens, cost_usd)| {
                                crate::daemon::UsageStatsEntry {
                                    model,
                                    calls,
                                    input_tokens,
                                    output_tokens,
                                    cost_usd,
                                }
                            })
                            .collect(),
                    };
                    DaemonResponse::ok_with_payload(payload)
                }
                Err(e) => DaemonResponse::error(format!("{e}")),
            }
        }

        DaemonRequest::GetMeta { key } => match db.get_meta(&key) {
            Ok(value) => DaemonResponse::ok_with_payload(serde_json::json!({"value": value})),
            Err(e) => DaemonResponse::error(format!("{e}")),
        },
        DaemonRequest::GetSessionLabel { session, caller } => {
            if let Err(error) = authorize_session_access(db, &caller, &session) {
                return DaemonResponse::error(format!("Security check failed: {error}"));
            }
            match db.get_session_label(&session) {
                Ok(label) => {
                    DaemonResponse::ok_with_payload(crate::daemon::SessionLabelPayload { label })
                }
                Err(e) => DaemonResponse::error(format!("{e}")),
            }
        }
        DaemonRequest::RecentCommandsWithSummaries {
            session,
            limit,
            caller,
        } => {
            if let Err(error) = authorize_session_access(db, &caller, &session) {
                return DaemonResponse::error(format!("Security check failed: {error}"));
            }
            match db.recent_commands_with_summaries(&session, limit) {
                Ok(cmds) => {
                    let json: Vec<serde_json::Value> = cmds.iter().map(|c| {
                        serde_json::json!({
                            "command": c.command, "cwd": c.cwd, "exit_code": c.exit_code,
                            "started_at": c.started_at, "duration_ms": c.duration_ms, "summary": c.summary,
                            "output": c.output,
                        })
                    }).collect();
                    DaemonResponse::ok_with_payload(serde_json::json!({"commands": json}))
                }
                Err(e) => DaemonResponse::error(format!("{e}")),
            }
        }
        DaemonRequest::OtherSessionsWithSummaries {
            session,
            max_ttys,
            summaries_per_tty,
            caller,
        } => {
            if let Err(error) = authorize_session_access(db, &caller, &session) {
                return DaemonResponse::error(format!("Security check failed: {error}"));
            }
            match db.other_sessions_with_summaries(&session, max_ttys, summaries_per_tty) {
                Ok(cmds) => {
                    let json: Vec<serde_json::Value> = cmds
                        .iter()
                        .map(|c| {
                            serde_json::json!({
                                "command": c.command, "cwd": c.cwd, "exit_code": c.exit_code,
                                "started_at": c.started_at, "summary": c.summary,
                                "tty": c.tty, "shell": c.shell, "session_id": c.session_id,
                            })
                        })
                        .collect();
                    DaemonResponse::ok_with_payload(serde_json::json!({"commands": json}))
                }
                Err(e) => DaemonResponse::error(format!("{e}")),
            }
        }
        DaemonRequest::SearchHistoryAdvanced {
            fts_query,
            regex_pattern,
            since,
            until,
            exit_code,
            failed_only,
            session_filter,
            current_session,
            limit,
        } => {
            match db.search_history_advanced(
                fts_query.as_deref(),
                regex_pattern.as_deref(),
                since.as_deref(),
                until.as_deref(),
                exit_code,
                failed_only,
                session_filter.as_deref(),
                current_session.as_deref(),
                limit,
            ) {
                Ok(results) => {
                    let json: Vec<serde_json::Value> = results
                        .iter()
                        .map(|r| {
                            serde_json::json!({
                                "id": r.id, "session_id": r.session_id, "command": r.command,
                                "cwd": r.cwd, "exit_code": r.exit_code, "started_at": r.started_at,
                                "output": r.output, "summary": r.summary,
                                "cmd_highlight": r.cmd_highlight,
                                "output_highlight": r.output_highlight,
                            })
                        })
                        .collect();
                    DaemonResponse::ok_with_payload(serde_json::json!({"results": json}))
                }
                Err(e) => DaemonResponse::error(format!("{e}")),
            }
        }
        DaemonRequest::SearchCommandEntities {
            executable,
            entity,
            entity_type,
            since,
            until,
            session_filter,
            current_session,
            limit,
        } => {
            match db.search_command_entities(
                executable.as_deref(),
                entity.as_deref(),
                entity_type.as_deref(),
                since.as_deref(),
                until.as_deref(),
                session_filter.as_deref(),
                current_session.as_deref(),
                limit,
            ) {
                Ok(results) => {
                    let json: Vec<serde_json::Value> = results.iter().map(|r| {
                        serde_json::json!({
                            "command_id": r.command_id, "session_id": r.session_id,
                            "command": crate::util::truncate(&r.command, 500), "cwd": r.cwd, "started_at": r.started_at,
                            "executable": r.executable, "entity": r.entity, "entity_type": r.entity_type,
                        })
                    }).collect();
                    DaemonResponse::ok_with_payload(serde_json::json!({"results": json}))
                }
                Err(e) => DaemonResponse::error(format!("{e}")),
            }
        }
        DaemonRequest::CommandCount => match db.command_count() {
            Ok(count) => DaemonResponse::ok_with_payload(serde_json::json!({"count": count})),
            Err(e) => DaemonResponse::error(format!("{e}")),
        },
        DaemonRequest::CommandsNeedingSummary { limit } => {
            match db.commands_needing_summary(limit) {
                Ok(cmds) => {
                    let json: Vec<serde_json::Value> = cmds.iter().map(|c| {
                        serde_json::json!({"id": c.id, "command": c.command, "cwd": c.cwd, "exit_code": c.exit_code, "output": c.output})
                    }).collect();
                    DaemonResponse::ok_with_payload(serde_json::json!({"commands": json}))
                }
                Err(e) => DaemonResponse::error(format!("{e}")),
            }
        }
        DaemonRequest::CommandsNeedingLlmSummary { limit } => {
            match db.commands_needing_llm_summary(limit) {
                Ok(cmds) => {
                    let json: Vec<serde_json::Value> = cmds.iter().map(|c| {
                        serde_json::json!({"id": c.id, "command": c.command, "cwd": c.cwd, "exit_code": c.exit_code, "output": c.output})
                    }).collect();
                    DaemonResponse::ok_with_payload(serde_json::json!({"commands": json}))
                }
                Err(e) => DaemonResponse::error(format!("{e}")),
            }
        }
        DaemonRequest::Status => {
            DaemonResponse::ok_with_payload(crate::daemon::DaemonStatusPayload {
                version: env!("CARGO_PKG_VERSION").to_string(),
                build_version: env!("NSH_BUILD_VERSION").to_string(),
                build_fingerprint: env!("NSH_BUILD_FINGERPRINT").to_string(),
                pid: Some(std::process::id()),
                daemon_type: Some("global".to_string()),
                protocol_version: None,
                wrapper_protocol_version: None,
            })
        }
        DaemonRequest::GetSystemInfo => {
            let static_info = crate::context::load_or_refresh_static_info();
            let semi_dynamic = crate::context::load_or_refresh_semi_dynamic_info();
            let (cpu_samples, memory_usage, load_average) =
                crate::context::load_or_sample_volatile_info();
            let bundle = crate::context::SystemInfoBundle {
                static_info: static_info.to_snapshot(),
                semi_dynamic: semi_dynamic.to_snapshot(),
                cpu_samples,
                memory_usage,
                load_average,
            };
            match serde_json::to_value(bundle) {
                Ok(value) => DaemonResponse::ok_with_payload(value),
                Err(e) => DaemonResponse::error(format!("{e}")),
            }
        }
        // ── Memory read operations ──────────────────────
        DaemonRequest::MemoryRetrieve {
            context_json,
            caller,
        } => {
            let input = serde_json::json!({ "context_json_len": context_json.len() });
            if let Err(error) =
                authorize_memory_tool_request(&caller, "memory_retrieve", &input)
            {
                return DaemonResponse::error(format!("Security check failed: {error}"));
            }
            tracing::debug!("memory: retrieve (len={})", context_json.len());
            // Parse context
            match serde_json::from_str::<crate::memory::types::MemoryQueryContext>(&context_json) {
                Ok(ctx) => {
                    // For read path, perform retrieval without LLM (fast path handles most cases)
                    let rt = match tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                    {
                        Ok(rt) => rt,
                        Err(e) => {
                            return DaemonResponse::error(format!(
                                "memory runtime init failed: {e}"
                            ));
                        }
                    };
                    let result = rt.block_on(async { memory.retrieve_for_query(&ctx, None).await });
                    match result {
                        Ok(memories) => {
                            let prompt = memory.build_memory_prompt(&memories);
                            DaemonResponse::ok_with_payload(serde_json::json!({
                                "prompt": prompt,
                            }))
                        }
                        Err(e) => DaemonResponse::error(format!("{e}")),
                    }
                }
                Err(e) => DaemonResponse::error(format!("invalid context JSON: {e}")),
            }
        }
        DaemonRequest::MemorySearch {
            query,
            memory_type,
            limit,
            caller,
        } => {
            let input = serde_json::json!({ "query": &query });
            if let Err(error) =
                authorize_memory_tool_request(&caller, "memory_search", &input)
            {
                return DaemonResponse::error(format!("Security check failed: {error}"));
            }
            // Use MemorySystem search across all types for now
            match memory.search(&query, exclude_core_from_search(memory_type), limit) {
                Ok(results) => {
                    let json: Vec<serde_json::Value> = results
                        .into_iter()
                        .map(|r| {
                            serde_json::json!({
                                "type": r.memory_type.as_str(),
                                "id": r.id,
                                "summary": r.summary,
                                "score": r.score,
                            })
                        })
                        .collect();
                    DaemonResponse::ok_with_payload(serde_json::json!({"results": json}))
                }
                Err(e) => DaemonResponse::error(format!("{e}")),
            }
        }
        DaemonRequest::MemoryGetCore { caller } => {
            let input = serde_json::json!({});
            if let Err(error) =
                authorize_memory_tool_request(&caller, "memory_get_core", &input)
            {
                return DaemonResponse::error(format!("Security check failed: {error}"));
            }
            match memory.core_memory() {
                Ok(blocks) => {
                    let json: Vec<serde_json::Value> = blocks
                        .iter()
                        .map(|b| {
                            serde_json::json!({
                                "label": b.label.as_str(),
                                "value": b.value,
                                "char_limit": b.char_limit,
                                "updated_at": b.updated_at,
                            })
                        })
                        .collect();
                    DaemonResponse::ok_with_payload(serde_json::json!({"blocks": json}))
                }
                Err(e) => DaemonResponse::error(format!("{e}")),
            }
        }
        DaemonRequest::MemoryRetrieveSecret {
            caption_query,
            caller,
        } => {
            let input = serde_json::json!({ "caption_query": caption_query });
            if let Err(error) = authorize_memory_tool_request(&caller, "retrieve_secret", &input) {
                return DaemonResponse::error(format!("Security check failed: {error}"));
            }
            if let Err(error) =
                audit_sensitive_daemon_action(&caller, "retrieve_secret", &caption_query)
            {
                return DaemonResponse::error(format!("{error:#}"));
            }
            match db.search_knowledge_fts(&caption_query, 3, &["low", "medium", "high"]) {
                Ok(results) => {
                    let json: Vec<serde_json::Value> = results
                        .iter()
                        .map(|r| {
                            let decrypted = crate::memory::store::knowledge_crypto::decrypt_secret(
                                &r.secret_value,
                            )
                            .ok();
                            serde_json::json!({
                                "id": r.id,
                                "caption": r.caption,
                                "entry_type": r.entry_type,
                                "sensitivity": r.sensitivity.as_str(),
                                "secret_value": decrypted,
                            })
                        })
                        .collect();
                    DaemonResponse::ok_with_payload(serde_json::json!({"results": json}))
                }
                Err(e) => DaemonResponse::error(format!("{e}")),
            }
        }
        DaemonRequest::MemoryExportAll => match memory.export_all() {
            Ok(data) => DaemonResponse::ok_with_payload(data),
            Err(e) => DaemonResponse::error(format!("{e}")),
        },
        DaemonRequest::MemoryStats => {
            match memory.stats() {
                Ok(stats) => {
                    // Read telemetry from memory_config (NULL-safe defaults)
                    let decay_runs: i64 = db
                        .get_memory_config("decay_runs")
                        .ok()
                        .flatten()
                        .and_then(|s| s.parse::<i64>().ok())
                        .unwrap_or(0);
                    let last_decay_at = db
                        .get_memory_config("last_decay_at")
                        .ok()
                        .flatten()
                        .unwrap_or_else(|| "".into());
                    let reflection_runs: i64 = db
                        .get_memory_config("reflection_runs")
                        .ok()
                        .flatten()
                        .and_then(|s| s.parse::<i64>().ok())
                        .unwrap_or(0);
                    let last_reflection_at = db
                        .get_memory_config("last_reflection_at")
                        .ok()
                        .flatten()
                        .unwrap_or_else(|| "".into());

                    DaemonResponse::ok_with_payload(serde_json::json!({
                        "core": stats.core_count,
                        "episodic": stats.episodic_count,
                        "semantic": stats.semantic_count,
                        "procedural": stats.procedural_count,
                        "resource": stats.resource_count,
                        "knowledge": stats.knowledge_count,
                        "decay_runs": decay_runs,
                        "last_decay_at": last_decay_at,
                        "reflection_runs": reflection_runs,
                        "last_reflection_at": last_reflection_at,
                        "background_tasks": memory_task_tracker.snapshot_json(),
                    }))
                }
                Err(e) => DaemonResponse::error(format!("{e}")),
            }
        }
        DaemonRequest::Scrollback { .. }
        | DaemonRequest::CaptureMark { .. }
        | DaemonRequest::CaptureRead { .. } => {
            DaemonResponse::error("capture operations are per-session only")
        }
        other => {
            let _ = other;
            let resp = DaemonResponse::error("unexpected read request");
            log_daemon("server.execute_read.response", &format!("{resp:?}"));
            resp
        }
    }
}

#[cfg(test)]
mod tests_memory_stats {
    use super::{execute_read, MemoryTaskTracker};
    use crate::daemon::{DaemonRequest, DaemonResponse};

    #[test]
    fn memory_stats_includes_telemetry() {
        // In-memory DB and MemorySystem
        let db = crate::db::Db::open_in_memory().expect("db");
        let mem = crate::memory::MemorySystem::open_in_memory().expect("mem");
        let tracker = MemoryTaskTracker::default();
        // Seed telemetry
        db.set_memory_config("decay_runs", "9").unwrap();
        db.set_memory_config("reflection_runs", "3").unwrap();
        db.set_memory_config("last_decay_at", "2026-02-21 12:34:56")
            .unwrap();
        db.set_memory_config("last_reflection_at", "2026-02-20 08:10:11")
            .unwrap();

        let resp = execute_read(&db, &mem, &tracker, DaemonRequest::MemoryStats);
        match resp {
            DaemonResponse::Ok { data: Some(d) } => {
                assert!(d.get("core").is_some());
                assert_eq!(d["decay_runs"].as_i64(), Some(9));
                assert_eq!(d["reflection_runs"].as_i64(), Some(3));
                assert_eq!(d["last_decay_at"].as_str(), Some("2026-02-21 12:34:56"));
                assert_eq!(
                    d["last_reflection_at"].as_str(),
                    Some("2026-02-20 08:10:11")
                );
                assert_eq!(d["background_tasks"]["run_decay"]["state"].as_str(), Some("idle"));
                assert_eq!(
                    d["background_tasks"]["run_reflection"]["state"].as_str(),
                    Some("idle")
                );
            }
            other => panic!("unexpected response: {other:?}"),
        }
    }
}

#[cfg(test)]
pub(crate) mod tests_lifecycle {
    use super::*;
    use crate::test_support::EnvVarGuard;
    use serial_test::serial;
    use std::os::unix::net::UnixStream;

    /// A HOME of its own, short enough for a socket path.
    pub(crate) fn temp_home() -> (tempfile::TempDir, [EnvVarGuard; 3]) {
        let home = tempfile::Builder::new()
            .prefix("nsh-")
            .tempdir_in("/tmp")
            .expect("temp home");
        std::fs::create_dir_all(home.path().join(".nsh")).expect("nsh dir");
        let guards = [
            EnvVarGuard::set("HOME", home.path()),
            EnvVarGuard::remove("XDG_CONFIG_HOME"),
            EnvVarGuard::remove("XDG_DATA_HOME"),
        ];
        (home, guards)
    }

    fn wait_until(limit: Duration, mut condition: impl FnMut() -> bool) -> bool {
        let start = Instant::now();
        while start.elapsed() < limit {
            if condition() {
                return true;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        condition()
    }

    /// The accept loop on the socket of the current HOME, with nobody behind it.
    struct RunningLoop {
        active_conns: Arc<AtomicUsize>,
        restart_pending: Arc<AtomicBool>,
        stop_requested: Arc<AtomicBool>,
        ended: mpsc::Receiver<()>,
    }

    impl Drop for RunningLoop {
        fn drop(&mut self) {
            self.stop_requested.store(true, Ordering::Relaxed);
        }
    }

    fn start_accept_loop(idle_limit: Duration) -> RunningLoop {
        let (_, listener) = bind_global_listener().expect("bind");
        let active_conns = Arc::new(AtomicUsize::new(0));
        let restart_pending = Arc::new(AtomicBool::new(false));
        let stop_requested = Arc::new(AtomicBool::new(false));
        let (ended_tx, ended) = mpsc::channel();
        let (conns, restart) = (Arc::clone(&active_conns), Arc::clone(&restart_pending));
        let stop = Arc::clone(&stop_requested);
        std::thread::spawn(move || {
            let (write_tx, _write_rx) = mpsc::channel();
            let (read_tx, _read_rx) = mpsc::channel();
            run_global_accept_loop(
                &listener,
                &write_tx,
                &read_tx,
                conns,
                ActiveSessions::default(),
                Arc::new(Mutex::new(Instant::now())),
                restart,
                stop,
                idle_limit,
                true,
                Arc::default(),
            )
            .expect("accept loop");
            let _ = ended_tx.send(());
        });
        RunningLoop {
            active_conns,
            restart_pending,
            stop_requested,
            ended,
        }
    }

    /// Asks the daemon of the current HOME, without the patience of the real client.
    pub(crate) fn ask_daemon(request: &DaemonRequest) -> Option<DaemonResponse> {
        let mut stream =
            UnixStream::connect(crate::daemon::global_daemon_socket_path()).ok()?;
        stream.set_read_timeout(Some(Duration::from_secs(2))).ok()?;
        nsh_proto::sync_framing::write_message(&mut stream, request).ok()?;
        nsh_proto::sync_framing::read_message(&mut stream).ok()
    }

    pub(crate) const RUN_DAEMON: &str = "NSH_TEST_RUN_DAEMON";

    /// Not a test on its own. `<this binary> nshd` runs only the tests with "nshd" in
    /// their name, so with `RUN_DAEMON` set it is a daemon, just like `nsh-core nshd`.
    /// Serial, because a test may set `RUN_DAEMON` for the daemon that nsh starts.
    #[test]
    #[serial]
    fn nshd_in_a_child_process() {
        if std::env::var_os(RUN_DAEMON).is_some() {
            // Compiles the patterns, which takes seconds in a debug build on a busy machine.
            crate::memory::privacy::redact_secrets_for_memory("");
            run_global_daemon().expect("daemon");
        }
    }

    /// For a daemon with a model server at this port on this machine.
    pub(crate) fn write_config(model_port: u16) {
        std::fs::write(
            crate::config::Config::path(),
            format!(
                "[provider]\ndefault = \"ollama\"\nmodel = \"m\"\n\
                 [provider.ollama]\nbase_url = \"http://127.0.0.1:{model_port}/v1\"\n"
            ),
        )
        .expect("write config");
    }

    /// The real daemon in a child process. It uses the HOME of the current test.
    struct DaemonProcess(std::process::Child);

    impl DaemonProcess {
        fn start(model_port: u16) -> Self {
            write_config(model_port);
            let child = std::process::Command::new(std::env::current_exe().expect("test binary"))
                .arg("nshd")
                .env(RUN_DAEMON, "1")
                .env("NSH_DEBUG_LLM_IO", "1")
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
                .expect("start daemon process");
            let daemon = Self(child);
            assert!(
                wait_until(Duration::from_secs(20), || {
                    ask_daemon(&DaemonRequest::Status).is_some()
                }),
                "the daemon did not start"
            );
            daemon
        }

        fn signal(&self, signal: i32) {
            // SAFETY: the pid is our own child, which has not been waited for.
            unsafe { libc::kill(self.0.id() as i32, signal) };
        }

        fn log() -> String {
            let path = crate::config::Config::nsh_dir().join("debug/daemon.log");
            std::fs::read_to_string(path).unwrap_or_default()
        }
    }

    impl Drop for DaemonProcess {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    #[test]
    #[serial]
    fn restart_goes_ahead_although_a_connection_stays_open() {
        let _home = temp_home();
        let running = start_accept_loop(IDLE_LIMIT);
        let _open = UnixStream::connect(crate::daemon::global_daemon_socket_path()).unwrap();
        assert!(wait_until(Duration::from_secs(5), || {
            running.active_conns.load(Ordering::Relaxed) == 1
        }));

        running.restart_pending.store(true, Ordering::Relaxed);

        assert!(
            running.ended.recv_timeout(Duration::from_secs(10)).is_ok(),
            "the daemon went on running"
        );
        assert!(
            running.restart_pending.load(Ordering::Relaxed),
            "the daemon forgot that it has to start again"
        );
    }

    #[test]
    #[serial]
    fn restart_marker_is_used_up_by_the_restart_it_asks_for() {
        let _home = temp_home();
        let marker = crate::config::Config::nsh_dir().join("nshd_restart_pending");
        std::fs::write(&marker, "").unwrap();

        let running = start_accept_loop(IDLE_LIMIT);

        assert!(running.ended.recv_timeout(Duration::from_secs(10)).is_ok());
        assert!(running.restart_pending.load(Ordering::Relaxed));
        assert!(!marker.exists(), "the next daemon would restart again");
    }

    #[test]
    #[serial]
    fn restart_marker_from_before_the_start_is_deleted() {
        let _home = temp_home();
        let marker = crate::config::Config::nsh_dir().join("nshd_restart_pending");
        std::fs::write(&marker, "").unwrap();

        let _daemon = DaemonProcess::start(1);
        // Long enough for the accept loop to look for the marker.
        std::thread::sleep(Duration::from_millis(300));

        assert!(!marker.exists());
        assert!(!DaemonProcess::log().contains("restart marker detected"));
    }

    #[test]
    #[serial]
    fn daemon_that_works_on_a_request_is_not_idle() {
        let _home = temp_home();
        let running = start_accept_loop(Duration::from_secs(1));
        let open = UnixStream::connect(crate::daemon::global_daemon_socket_path()).unwrap();
        assert!(running.ended.recv_timeout(Duration::from_secs(2)).is_err());

        drop(open);
        assert!(running.ended.recv_timeout(Duration::from_secs(5)).is_ok());
    }

    #[test]
    #[serial]
    fn remote_access_keeps_an_idle_daemon_running_until_it_is_switched_off() {
        let _home = temp_home();
        let config = crate::config::Config::path();
        std::fs::write(&config, "[remote]\nenabled = true\n").unwrap();

        let running = start_accept_loop(Duration::from_millis(200));
        assert!(running.ended.recv_timeout(Duration::from_millis(800)).is_err());
        // Somebody edits the file and makes a mistake.
        std::fs::write(&config, "[remote]\nenabled = tru\n").unwrap();
        assert!(running.ended.recv_timeout(Duration::from_millis(800)).is_err());

        std::fs::write(&config, "[remote]\nenabled = false\n").unwrap();
        assert!(running.ended.recv_timeout(Duration::from_secs(5)).is_ok());
    }

    fn failed_command(command: &str) -> DaemonRequest {
        DaemonRequest::Record {
            session: "s1".into(),
            command: command.into(),
            cwd: "/tmp".into(),
            exit_code: 1,
            started_at: chrono::Utc::now().to_rfc3339(),
            tty: "/dev/ttys999".into(),
            pid: 0,
            shell: "zsh".into(),
            duration_ms: Some(5),
            output: Some("something went wrong".into()),
        }
    }

    /// The writer's side of the daemon, without its thread.
    struct Writer {
        db: crate::db::Db,
        memory: crate::memory::MemorySystem,
    }

    impl Writer {
        fn new() -> Self {
            Self {
                db: crate::db::Db::open_in_memory().expect("open db"),
                memory: crate::memory::MemorySystem::open_in_memory().expect("open memory"),
            }
        }

        /// For the database in the HOME of the current test.
        fn on_disk() -> Self {
            let db = crate::db::Db::open().expect("open db");
            let file = crate::config::Config::nsh_dir().join("nsh.db");
            let memory = crate::memory::MemorySystem::open(Default::default(), file);
            Self { db, memory: memory.expect("open memory") }
        }

        fn clear(&self, memory_type: crate::memory::types::MemoryType) {
            let caller = Default::default();
            let request = DaemonRequest::MemoryClearByType { memory_type, confirmed: true, caller };
            let response = self.execute(request);
            assert!(matches!(response, DaemonResponse::Ok { .. }), "{response:?}");
        }

        fn execute(&self, request: DaemonRequest) -> DaemonResponse {
            let (memory_tx, _memory_rx) = mpsc::channel();
            execute_write(
                &self.db,
                request,
                &self.memory,
                &MemoryTaskTracker::default(),
                &memory_tx,
                &MemoryQueueGuards::new(),
                &mut std::collections::HashMap::new(),
            )
        }
    }

    /// Keeps the prompts that a model would get.
    #[derive(Default)]
    struct RecordingLlm(Mutex<Vec<String>>);

    #[async_trait::async_trait]
    impl crate::memory::llm_adapter::MemoryLlmClient for RecordingLlm {
        async fn complete_json(&self, prompt: &str) -> anyhow::Result<serde_json::Value> {
            self.0.lock().unwrap().push(prompt.to_string());
            Ok(serde_json::json!([]))
        }
    }

    /// The user clears the semantic memories before this model answers.
    struct ClearedMeanwhile;

    #[async_trait::async_trait]
    impl crate::memory::llm_adapter::MemoryLlmClient for ClearedMeanwhile {
        async fn complete_json(&self, _prompt: &str) -> anyhow::Result<serde_json::Value> {
            Writer::on_disk().clear(crate::memory::types::MemoryType::Semantic);
            Ok(serde_json::json!([{
                "op": "SemanticInsert", "name": "plan", "category": "work",
                "summary": "a secret plan", "details": null, "search_keywords": "plan"
            }]))
        }
    }

    #[test]
    #[serial]
    fn clearing_one_type_of_memories_brings_none_of_them_back() {
        let _home = temp_home();
        let writer = Writer::on_disk();
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let counts = || {
            let stats = writer.memory.stats().unwrap();
            (stats.episodic_count, stats.semantic_count)
        };

        writer.execute(failed_command("make plan"));
        runtime.block_on(writer.memory.flush_ingestion(&ClearedMeanwhile)).unwrap();
        assert_eq!(counts(), (1, 0), "only the command itself stays");

        writer.execute(failed_command("make other"));
        writer.clear(crate::memory::types::MemoryType::Episodic);
        let llm = RecordingLlm::default();
        runtime.block_on(writer.memory.flush_ingestion(&llm)).unwrap();
        assert_eq!((counts(), llm.0.lock().unwrap().len()), ((0, 0), 0));
    }

    #[test]
    #[serial]
    fn the_next_question_knows_the_end_of_a_long_output() {
        let _home = temp_home();
        let writer = Writer::new();
        let db = &writer.db;
        db.create_session("s1", "/dev/ttys999", "zsh", 0).unwrap();
        db.insert_conversation("s1", "build it", "command", "make", None, false, true).unwrap();
        let mut request = failed_command("make");
        if let DaemonRequest::Record { output, .. } = &mut request {
            *output = Some(format!("{}error: no rule", "compiling\n".repeat(1000)));
        }
        writer.execute(request);

        let snippet = db.get_conversations("s1", 1).unwrap().remove(0).result_output_snippet.unwrap();
        assert!(snippet.starts_with("compiling\n") && snippet.len() < 600, "{snippet}");
        assert!(snippet.ends_with("\nerror: no rule"), "{snippet}");
    }

    #[test]
    fn questions_and_the_marker_of_the_hooks_are_no_commands() {
        let writer = Writer::new();
        writer.db.create_session("s1", "/dev/ttys999", "zsh", 0).unwrap();
        let suggested = writer
            .db
            .insert_conversation("s1", "build it", "command", "cargo build", None, false, true)
            .unwrap();

        for line in [
            "__nsh_project_switch",
            "?! about my divorce",
            "nsh_query_private about my divorce",
            "? fix",
            "nsh query --private -- 'about my divorce'",
        ] {
            writer.execute(failed_command(line));
        }

        assert_eq!(writer.db.command_count().unwrap(), 0);
        assert_eq!(
            writer.db.find_pending_conversation("s1").unwrap(),
            Some((suggested, "cargo build".to_string()))
        );
    }

    #[test]
    #[serial]
    fn memory_gets_the_output_that_came_with_the_command() {
        let _home = temp_home();
        // The wrapper has given the output away with the command, so nothing is left to read.
        let listener =
            std::os::unix::net::UnixListener::bind(crate::daemon::daemon_socket_path("s1"))
                .expect("bind session socket");
        std::thread::spawn(move || {
            for mut stream in listener.incoming().flatten() {
                let _ = nsh_proto::sync_framing::read_frame(&mut stream);
                let nothing = DaemonResponse::ok_with_payload(serde_json::json!({"output": ""}));
                let _ = nsh_proto::sync_framing::write_message(&mut stream, &nothing);
            }
        });
        let writer = Writer::new();
        let llm = RecordingLlm::default();

        writer.execute(failed_command("make"));
        tokio::runtime::Runtime::new()
            .unwrap()
            .block_on(writer.memory.flush_ingestion(&llm))
            .unwrap();

        let prompts = llm.0.into_inner().unwrap();
        assert!(
            prompts.len() == 1 && prompts[0].contains("something went wrong"),
            "{prompts:?}"
        );
    }

    #[test]
    #[serial]
    fn commands_from_an_ignored_folder_are_not_queued_for_a_summary() {
        let _home = temp_home();
        for (ignored, queued) in [("/tmp", 0), ("/somewhere/else", 1)] {
            let ignore_file = crate::config::Config::nsh_dir().join("memory_ignore");
            std::fs::write(ignore_file, ignored).unwrap();
            let mut writer = Writer::new();
            writer.memory =
                crate::memory::MemorySystem::open(Default::default(), ":memory:".into())
                    .expect("open memory");

            writer.execute(failed_command("make"));
            let session = "s1".to_string();
            writer.execute(DaemonRequest::Heartbeat { session });

            let waiting = writer.db.commands_needing_llm_summary(10).unwrap();
            assert_eq!(waiting.len(), queued, "{ignored} is ignored");
        }
    }

    fn remembered_commands() -> Vec<String> {
        let path = crate::config::Config::nsh_dir().join("nsh.db");
        let db = rusqlite::Connection::open(path).expect("open database");
        let mut rows = db
            .prepare("SELECT command FROM episodic_memory WHERE command IS NOT NULL ORDER BY command")
            .expect("read memory");
        rows.query_map([], |row| row.get(0))
            .expect("read memory")
            .flatten()
            .collect()
    }

    /// A model server that takes every request and never answers.
    fn start_silent_model() -> (u16, mpsc::Receiver<()>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind model server");
        let port = listener.local_addr().expect("address").port();
        let (asked_tx, asked) = mpsc::channel();
        std::thread::spawn(move || {
            let mut open = Vec::new();
            for stream in listener.incoming().flatten() {
                open.push(stream);
                let _ = asked_tx.send(());
            }
        });
        (port, asked)
    }

    #[test]
    #[serial]
    fn restart_neither_waits_for_the_model_nor_forgets_commands() {
        let _home = temp_home();
        let (port, asked) = start_silent_model();
        let old = DaemonProcess::start(port);
        ask_daemon(&failed_command("make first")).expect("record");
        ask_daemon(&DaemonRequest::MemoryFlushIngestion).expect("flush");
        asked
            .recv_timeout(Duration::from_secs(10))
            .expect("the daemon waits for the model");
        ask_daemon(&failed_command("make second")).expect("record");

        old.signal(libc::SIGHUP);

        assert!(
            wait_until(Duration::from_secs(1), || {
                !crate::daemon::global_daemon_socket_path().exists()
            }),
            "clients still go to the daemon that is about to exit"
        );
        // Fails if the old daemon still holds the lock.
        let _new = DaemonProcess::start(port);
        assert!(
            wait_until(Duration::from_secs(8), || {
                remembered_commands() == ["make first", "make second"]
            }),
            "remembered: {:?}",
            remembered_commands()
        );
    }

    #[test]
    #[serial]
    fn restart_makes_room_at_once_and_still_answers_an_open_request() {
        let _home = temp_home();
        let old = DaemonProcess::start(1);
        let socket = crate::daemon::global_daemon_socket_path();
        let mut open = UnixStream::connect(&socket).expect("connect");
        open.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        // Time for the daemon to accept it.
        std::thread::sleep(Duration::from_millis(500));

        old.signal(libc::SIGHUP);

        assert!(
            wait_until(Duration::from_secs(1), || !socket.exists()),
            "clients still go to the daemon that is about to exit"
        );
        // Fails if the old daemon still holds the lock.
        let _new = DaemonProcess::start(1);
        nsh_proto::sync_framing::write_message(&mut open, &DaemonRequest::Status).unwrap();
        let answer = nsh_proto::sync_framing::read_message(&mut open).expect("answer");
        let DaemonResponse::Ok { data: Some(status) } = answer else {
            panic!("{answer:?}");
        };
        assert_eq!(status["pid"], old.0.id());
    }

    #[test]
    #[serial]
    fn restarted_daemon_is_back_soon() {
        let _home = temp_home();
        let daemon = DaemonProcess::start(1);
        let socket = crate::daemon::global_daemon_socket_path();

        daemon.signal(libc::SIGHUP);

        let start = Instant::now();
        assert!(wait_until(Duration::from_secs(4), || !socket.exists()));
        assert!(
            wait_until(Duration::from_secs(6).saturating_sub(start.elapsed()), || {
                ask_daemon(&DaemonRequest::Status).is_some()
            }),
            "a client gives up before the daemon is back"
        );
    }

    #[test]
    #[serial]
    fn token_usage_is_stored_through_the_daemon() {
        use crate::daemon_db::DbAccess;

        let _home = temp_home();
        let _daemon = DaemonProcess::start(1);
        let usage = crate::provider::Usage {
            input_tokens: 100,
            output_tokens: 20,
            cost_usd: Some(0.5),
        };
        let session = crate::daemon::current_caller_context().session.unwrap();
        let db = crate::daemon_db::DaemonDb::new();
        db.insert_usage(&session, "a-model", "openrouter", &usage).unwrap();
    }

    #[test]
    #[serial]
    fn daemon_can_be_stopped_while_it_restarts() {
        let _home = temp_home();
        let mut daemon = DaemonProcess::start(1);
        let socket = crate::daemon::global_daemon_socket_path();
        daemon.signal(libc::SIGHUP);
        assert!(wait_until(Duration::from_secs(4), || !socket.exists()));

        daemon.signal(libc::SIGTERM);

        assert!(
            wait_until(Duration::from_secs(8), || {
                daemon.0.try_wait().expect("wait").is_some()
            }),
            "the daemon started again"
        );
    }

    #[test]
    #[serial]
    fn stopped_daemon_saves_the_memory_buffer() {
        let _home = temp_home();
        let mut daemon = DaemonProcess::start(1);
        ask_daemon(&failed_command("make only")).expect("record");

        daemon.signal(libc::SIGTERM);

        assert!(
            wait_until(Duration::from_secs(8), || {
                daemon.0.try_wait().expect("wait").is_some()
            }),
            "the daemon did not stop"
        );
        assert_eq!(remembered_commands(), ["make only"]);
    }

    #[test]
    #[serial]
    fn stopping_daemon_saves_the_memory_buffer_before_and_after_open_requests() {
        let _home = temp_home();
        let (port, _asked) = start_silent_model();
        let daemon = DaemonProcess::start(port);
        ask_daemon(&failed_command("make first")).expect("record");
        let mut open =
            UnixStream::connect(crate::daemon::global_daemon_socket_path()).expect("connect");
        // Time for the daemon to accept it.
        std::thread::sleep(Duration::from_millis(500));

        daemon.signal(libc::SIGTERM);

        assert!(
            wait_until(Duration::from_millis(1500), || {
                remembered_commands() == ["make first"]
            }),
            "`stop_global_daemon` kills the daemon before it saves the buffer"
        );
        nsh_proto::sync_framing::write_message(&mut open, &failed_command("make second"))
            .expect("send");
        assert!(
            wait_until(Duration::from_secs(4), || {
                remembered_commands() == ["make first", "make second"]
            }),
            "remembered: {:?}",
            remembered_commands()
        );
    }

    #[test]
    #[serial]
    fn incognito_works_in_a_running_daemon() {
        let _home = temp_home();
        let mut daemon = DaemonProcess::start(1);
        ask_daemon(&failed_command("make before")).expect("record");

        let path = crate::config::Config::path();
        let config = std::fs::read_to_string(&path).unwrap();
        std::fs::write(&path, format!("{config}\n[memory]\nincognito = true\n")).unwrap();
        ask_daemon(&failed_command("make secret")).expect("record");
        daemon.signal(libc::SIGTERM);

        assert!(wait_until(Duration::from_secs(8), || {
            daemon.0.try_wait().expect("wait").is_some()
        }));
        assert_eq!(remembered_commands(), Vec::<String>::new());
    }

    #[test]
    fn panic_in_one_read_request_does_not_stop_the_reader() {
        let db = crate::db::Db::open_in_memory().expect("open db");
        let memory = Arc::new(crate::memory::MemorySystem::open_in_memory().expect("open memory"));
        memory.poison_db();
        let (read_tx, read_rx) = mpsc::channel();
        std::thread::spawn(move || {
            run_read_thread(db, Arc::new(Mutex::new(read_rx)), memory, Default::default());
        });
        let ask = |request| {
            let (reply, answer) = mpsc::channel();
            let _ = read_tx.send(ReadCommand { request, reply });
            answer.recv_timeout(Duration::from_secs(5))
        };

        let failed = ask(DaemonRequest::MemoryStats);
        assert!(matches!(failed, Ok(DaemonResponse::Error { .. })), "{failed:?}");
        let next = ask(DaemonRequest::CommandCount);
        assert!(matches!(next, Ok(DaemonResponse::Ok { .. })), "{next:?}");
    }

    #[test]
    #[serial]
    fn panic_in_one_write_request_does_not_stop_the_writer() {
        let _home = temp_home();
        let db = crate::db::Db::open_in_memory().expect("open db");
        let memory = Arc::new(crate::memory::MemorySystem::open_in_memory().expect("open memory"));
        memory.poison_db();
        let (write_tx, write_rx) = mpsc::channel();
        let (memory_tx, _memory_rx) = mpsc::channel();
        std::thread::spawn(move || {
            let guards = MemoryQueueGuards::new();
            run_write_thread(db, write_rx, memory, Default::default(), memory_tx, guards);
        });
        let ask = |request| {
            let (reply, answer) = mpsc::channel();
            let _ = write_tx.send(WriteCommand { request, reply });
            answer.recv_timeout(Duration::from_secs(5))
        };

        let failed = ask(DaemonRequest::MemoryDelete {
            memory_type: crate::memory::types::MemoryType::Semantic,
            id: "x".into(),
            confirmed: true,
            caller: Default::default(),
        });
        assert!(matches!(failed, Ok(DaemonResponse::Error { .. })), "{failed:?}");
        let next = ask(DaemonRequest::MarkUnsummarizedForLlm);
        assert!(matches!(next, Ok(DaemonResponse::Ok { .. })), "{next:?}");
    }

    #[test]
    #[serial]
    fn the_model_gets_nothing_at_start_while_memory_is_off() {
        let _home = temp_home();
        let tasks_at_start = |change: fn(&mut crate::config::MemoryConfig)| {
            let mut config = crate::config::MemoryConfig::default();
            change(&mut config);
            let memory = crate::memory::MemorySystem::open(config, ":memory:".into()).unwrap();
            let (memory_tx, memory_rx) = mpsc::channel();
            let guards = MemoryQueueGuards::new();
            schedule_startup_memory_maintenance(&memory, &memory_tx, &guards, &Default::default());
            drop(memory_tx);
            let names = memory_rx.iter().map(|task| MemoryTaskKind::from_task(&task).status_key());
            names.collect::<Vec<_>>()
        };
        assert_eq!(tasks_at_start(|_| ()), ["bootstrap_scan", "run_decay"]);
        assert_eq!(tasks_at_start(|config| config.enabled = false), ["run_decay"]);
        assert_eq!(tasks_at_start(|config| config.incognito = true), ["run_decay"]);
    }

    #[test]
    #[serial]
    fn a_database_that_cannot_be_opened_has_no_substitute() {
        let _home = temp_home();
        let database = crate::config::Config::nsh_dir().join("nsh.db");
        std::fs::create_dir(&database).unwrap();

        let error = start_memory_runtime().err().expect("the daemon starts without its database");

        assert!(error.to_string().contains(&*database.to_string_lossy()), "{error:#}");
    }

    #[test]
    #[serial]
    fn no_model_gets_data_when_the_config_has_a_mistake_at_the_start() {
        let _home = temp_home();
        for (mistake, repaired) in [
            ("[memory]\nenabled = false\n[hints", "[memory]\nenabled = false\n"),
            ("[memory]\nfade_after_days = \"soon\"\n", "[memory]\nfade_after_days = 9\n"),
        ] {
            std::fs::write(crate::config::Config::path(), mistake).unwrap();
            let (config, memory, _, _, _, _) = start_memory_runtime().unwrap();
            let provider = crate::provider::ActiveProvider::default_from_config(&config);
            assert!(provider.is_err(), "{mistake}");
            assert_eq!(memory.is_recording(), mistake.contains("fade"), "{mistake}");

            std::fs::write(crate::config::Config::path(), repaired).unwrap();
            assert_eq!(memory.is_recording(), repaired.contains("fade"), "{repaired}");
        }
    }

    /// A model that finds nothing to remember and has one summary for every command.
    struct Model {
        runtime: tokio::runtime::Runtime,
        server: wiremock::MockServer,
    }

    impl Model {
        fn start() -> Self {
            use wiremock::{Mock, MockServer, ResponseTemplate, matchers};
            let says = |text: &str| {
                ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "choices": [{"message": {"role": "assistant", "content": text}}]
                }))
            };
            let runtime = tokio::runtime::Runtime::new().expect("runtime");
            let server = runtime.block_on(async {
                let server = MockServer::start().await;
                Mock::given(matchers::body_string_contains("Summarize this shell command"))
                    .respond_with(says("The build failed."))
                    .mount(&server)
                    .await;
                Mock::given(matchers::any())
                    .respond_with(says("[]"))
                    .mount(&server)
                    .await;
                server
            });
            Self { runtime, server }
        }

        fn requests_with(&self, text: &str) -> Vec<String> {
            self.runtime
                .block_on(self.server.received_requests())
                .expect("requests")
                .iter()
                .map(|request| String::from_utf8_lossy(&request.body).into_owned())
                .filter(|body| body.contains(text))
                .collect()
        }

        fn summary_requests(&self) -> Vec<String> {
            self.requests_with("Summarize this shell command")
        }
    }

    fn summaries() -> Vec<(String, String)> {
        let path = crate::config::Config::nsh_dir().join("nsh.db");
        let db = rusqlite::Connection::open(path).expect("open database");
        let mut rows = db
            .prepare("SELECT command, summary FROM commands WHERE summary IS NOT NULL")
            .expect("read commands");
        rows.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
            .expect("read commands")
            .flatten()
            .collect()
    }

    /// Has the daemon do what it does every minute, and waits until that is done.
    fn flush_memory() {
        // The heartbeat queues the commands that need a summary.
        let session = "s1".to_string();
        ask_daemon(&DaemonRequest::Heartbeat { session }).expect("heartbeat");
        ask_daemon(&DaemonRequest::MemoryFlushIngestion).expect("flush");
        assert!(wait_until(Duration::from_secs(10), || {
            let stats = ask_daemon(&DaemonRequest::MemoryStats);
            matches!(stats, Some(DaemonResponse::Ok { data: Some(stats) })
                if stats["background_tasks"]["flush_ingestion"]["state"] == "ok")
        }));
    }

    #[test]
    #[serial]
    fn command_waits_for_its_summary_until_the_model_can_be_reached() {
        let _home = temp_home();
        let model = Model::start();
        // Memory stores this one without the model, so only the summary needs it.
        let mut command = failed_command("echo hello");
        if let DaemonRequest::Record { exit_code, .. } = &mut command {
            *exit_code = 0;
        }

        let offline = DaemonProcess::start(1);
        ask_daemon(&command).expect("record");
        flush_memory();
        assert_eq!(summaries(), []);
        drop(offline);

        let _online = DaemonProcess::start(model.server.address().port());
        flush_memory();
        let expected = [("echo hello".to_string(), "The build failed.".to_string())];
        assert_eq!(summaries(), expected);
    }

    #[test]
    #[serial]
    fn commands_get_a_summary_but_not_those_from_incognito() {
        let _home = temp_home();
        let model = Model::start();
        let _daemon = DaemonProcess::start(model.server.address().port());
        ask_daemon(&failed_command("make before")).expect("record");

        let path = crate::config::Config::path();
        let config = std::fs::read_to_string(&path).unwrap();
        std::fs::write(&path, format!("{config}\n[memory]\nincognito = true\n")).unwrap();
        ask_daemon(&failed_command("make secret")).expect("record");
        flush_memory();
        assert_eq!(model.summary_requests(), Vec::<String>::new());

        std::fs::write(&path, config).unwrap();
        flush_memory();
        let expected = [("make before".to_string(), "The build failed.".to_string())];
        assert_eq!(summaries(), expected);
        assert_eq!(model.summary_requests().len(), 1);
    }

    #[test]
    #[serial]
    fn summary_prompts_follow_a_changed_redaction_pattern() {
        let _home = temp_home();
        let model = Model::start();
        let _daemon = DaemonProcess::start(model.server.address().port());
        let path = crate::config::Config::path();
        let config = std::fs::read_to_string(&path).unwrap();
        let pattern = "[redaction]\npatterns = [\"went wrong\"]";
        std::fs::write(&path, format!("{config}\n{pattern}\n")).unwrap();

        ask_daemon(&failed_command("make")).expect("record");
        flush_memory();

        let requests = model.summary_requests();
        assert_eq!(requests.len(), 1);
        assert!(requests[0].contains("something"), "{requests:?}");
        assert!(!requests[0].contains("went wrong"), "{requests:?}");
    }

    #[test]
    #[serial]
    fn prompts_go_to_the_provider_that_the_user_changed_to() {
        let _home = temp_home();
        let (old, new) = (Model::start(), Model::start());
        let mut daemon = DaemonProcess::start(old.server.address().port());

        write_config(new.server.address().port());
        ask_daemon(&failed_command("make first")).expect("record");
        flush_memory();
        // With a mistake in the file, nobody knows which provider the user wants.
        std::fs::write(crate::config::Config::path(), "[provider").unwrap();
        ask_daemon(&failed_command("make second")).expect("record");
        ask_daemon(&DaemonRequest::MemoryFlushIngestion).expect("flush");
        assert!(wait_until(Duration::from_secs(10), || {
            let stats = ask_daemon(&DaemonRequest::MemoryStats);
            matches!(stats, Some(DaemonResponse::Ok { data: Some(stats) })
                if stats["background_tasks"]["flush_ingestion"]["state"] == "error")
        }));
        assert_eq!(new.requests_with("make second"), Vec::<String>::new());

        write_config(new.server.address().port());
        flush_memory();
        for command in ["make first", "make second"] {
            assert_eq!(old.requests_with(command), Vec::<String>::new());
            // One for the memory and one for the summary.
            assert_eq!(new.requests_with(command).len(), 2, "{command}");
        }

        std::fs::write(crate::config::Config::path(), "[provider").unwrap();
        ask_daemon(&failed_command("make third")).expect("record");
        daemon.signal(libc::SIGTERM);
        assert!(wait_until(Duration::from_secs(8), || {
            daemon.0.try_wait().expect("wait").is_some()
        }));
        for model in [old, new] {
            assert_eq!(model.requests_with("make third"), Vec::<String>::new());
        }
    }

    #[test]
    #[serial]
    fn memories_expire_as_the_config_says_now_and_not_while_it_has_a_mistake() {
        let _home = temp_home();
        let save = |settings: &str| {
            let text = format!("[provider]\ndefault = \"none\"\n[memory]\n{settings}");
            std::fs::write(crate::config::Config::path(), text).unwrap();
        };
        save("expire_after_days = 365\n[hints");
        let db = crate::db::Db::open().unwrap();
        db.conn_execute_batch(
            "INSERT INTO episodic_memory (id, event_type, summary, occurred_at)
             VALUES ('ep_1', 'command_execution', 'Ran `make`', datetime('now', '-100 days'))",
        )
        .unwrap();
        let (_, memory, guards, tracker, memory_tx, _) = start_memory_runtime().unwrap();
        let state = |kind| tracker.task_snapshot(kind)["state"].clone();
        let reaches = |kind, end: &str| wait_until(Duration::from_secs(10), || state(kind) == end);
        let ask = |request| {
            let projects = &mut Default::default();
            execute_write(&db, request, &memory, &tracker, &memory_tx, &guards, projects)
        };
        let episodes = || memory.stats().unwrap().episodic_count;

        schedule_startup_memory_maintenance(&memory, &memory_tx, &guards, &tracker);
        assert!(reaches(MemoryTaskKind::RunDecay, "error"));
        assert_eq!(state(MemoryTaskKind::BootstrapScan), "idle");
        assert_eq!(episodes(), 1, "the default is 90 days");
        let refused = ask(DaemonRequest::MemoryRunDecay);
        assert!(matches!(&refused, DaemonResponse::Error { message } if message.contains("line 5")), "{refused:?}");

        // Any task or the next minute shows that the file is repaired. Then comes what was due.
        save("expire_after_days = 365\n");
        ask(DaemonRequest::MemoryFlushIngestion);
        assert!(reaches(MemoryTaskKind::RunDecay, "ok"));
        assert!(reaches(MemoryTaskKind::BootstrapScan, "ok"));
        assert_eq!(episodes(), 1, "the user wants to keep memories for a year");

        save("expire_after_days = 30\n");
        let accepted = ask(DaemonRequest::MemoryRunDecay);
        assert!(matches!(accepted, DaemonResponse::Ok { .. }), "{accepted:?}");
        assert!(wait_until(Duration::from_secs(10), || episodes() == 0));
    }

    #[test]
    #[serial]
    fn memory_buffer_is_flushed_when_no_more_commands_come() {
        let _home = temp_home();
        let config = crate::config::MemoryConfig {
            ingestion_buffer_age_secs: 1,
            ..Default::default()
        };
        let memory = Arc::new(
            crate::memory::MemorySystem::open(config, ":memory:".into()).expect("open memory"),
        );
        memory.record_event(crate::memory::ingestion::make_test_event("make last", 0));
        let (_memory_tx, memory_rx) = mpsc::channel();
        let for_thread = Arc::clone(&memory);
        std::thread::spawn(move || {
            let guards = MemoryQueueGuards::new();
            let buffer_age = Duration::from_secs(1);
            run_memory_thread(for_thread, memory_rx, buffer_age, guards, Default::default());
        });

        assert!(
            wait_until(Duration::from_secs(5), || {
                memory.stats().expect("stats").episodic_count == 1
            }),
            "the event stays in the buffer until the next command"
        );
    }
}

#[cfg(unix)]
fn handle_global_connection(
    stream: std::os::unix::net::UnixStream,
    write_tx: mpsc::Sender<WriteCommand>,
    read_tx: mpsc::Sender<ReadCommand>,
    active_sessions: std::sync::Arc<
        std::sync::RwLock<std::collections::HashMap<String, SessionInfo>>,
    >,
    state_bus: Arc<crate::runtime::state_bus::StateBus>,
) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(60)));

    let payload = match nsh_proto::sync_framing::read_frame(&mut &stream) {
        Ok(data) => data,
        Err(_) => return,
    };

    let request: DaemonRequest = match rmp_serde::from_slice(&payload) {
        Ok(r) => r,
        Err(e) => {
            let resp = DaemonResponse::error(format!("parse error: {e}"));
            if let Err(e) = write_response(&stream, &resp) {
                tracing::warn!("daemon: failed to write parse error response: {e}");
            }
            let _ = stream.shutdown(std::net::Shutdown::Write);
            return;
        }
    };
    let (request, in_parts) = match request {
        DaemonRequest::InParts(inner) => (*inner, true),
        other => (other, false),
    };
    log_daemon(
        "server.connection.request",
        &format!("{request:?}"),
    );
    // Track active session IDs for per-session notifications (in-memory)
    match &request {
        DaemonRequest::CreateSession {
            session,
            tty,
            shell,
            pid,
        } => {
            if let Ok(mut guard) = active_sessions.write() {
                guard.insert(
                    session.clone(),
                    SessionInfo {
                        last_seen: Instant::now(),
                        tty: Some(tty.clone()),
                        shell: Some(shell.clone()),
                        pid: Some(*pid),
                    },
                );
            }
            state_bus.publish(crate::runtime::state_bus::BusEvent::SessionCreated {
                session_id: session.clone(),
                tty: tty.clone(),
                shell: shell.clone(),
            });
        }
        DaemonRequest::Heartbeat { session } => {
            if let Ok(mut guard) = active_sessions.write() {
                guard
                    .entry(session.clone())
                    .and_modify(|info| info.last_seen = Instant::now())
                    .or_insert(SessionInfo {
                        last_seen: Instant::now(),
                        tty: None,
                        shell: None,
                        pid: None,
                    });
            }
        }
        DaemonRequest::EndSession { session } => {
            if let Ok(mut guard) = active_sessions.write()
                && let Some(info) = guard.remove(session)
            {
                cleanup_session_artifacts(session, &info);
            }
            state_bus.publish(crate::runtime::state_bus::BusEvent::SessionEnded {
                session_id: session.clone(),
            });
        }
        // Upsert on Record so sessions whose first message is Record still
        // appear in active_sessions (insert_command auto-creates sessions in DB).
        DaemonRequest::Record {
            session,
            tty,
            shell,
            pid,
            command,
            exit_code,
            ..
        } => {
            if let Ok(mut guard) = active_sessions.write() {
                guard
                    .entry(session.clone())
                    .and_modify(|info| info.last_seen = Instant::now())
                    .or_insert(SessionInfo {
                        last_seen: Instant::now(),
                        tty: Some(tty.clone()),
                        shell: Some(shell.clone()),
                        pid: Some(i64::from(*pid)),
                    });
            }
            state_bus.publish(crate::runtime::state_bus::BusEvent::CommandRecorded {
                session_id: session.clone(),
                command: command.clone(),
                exit_code: *exit_code,
            });
        }
        _ => {}
    }

    let (reply_tx, reply_rx) = mpsc::channel();

    // Intercept sidecar management requests in the main thread, since they are
    // fast and not DB-bound, to avoid unnecessary worker routing.
    if let Some(resp) = handle_sidecar_requests_inline(&request) {
        let _ = write_response(&stream, &resp);
        let _ = stream.shutdown(std::net::Shutdown::Write);
        return;
    }

    let reply_timeout = request.reply_timeout();
    let is_write = is_write_request(&request);
    let send_result = if is_write {
        write_tx
            .send(WriteCommand {
                request,
                reply: reply_tx,
            })
            .map_err(|_| ())
    } else {
        read_tx
            .send(ReadCommand {
                request,
                reply: reply_tx,
            })
            .map_err(|_| ())
    };

    if send_result.is_err() {
        if let Err(e) = write_response(&stream, &DaemonResponse::error("daemon shutting down")) {
            tracing::warn!("daemon: failed to write shutdown response: {e}");
        }
        let _ = stream.shutdown(std::net::Shutdown::Write);
        return;
    }

    match reply_rx.recv_timeout(reply_timeout) {
        Ok(resp) => {
            log_daemon("server.connection.response", &format!("{resp:?}"));
            let written = if in_parts {
                write_response_in_parts(&stream, &resp)
            } else {
                write_response(&stream, &resp)
            };
            if let Err(e) = written {
                tracing::warn!("daemon: failed to write response: {e}");
            }
        }
        Err(_) => {
            if let Err(e) = write_response(&stream, &DaemonResponse::error("timeout")) {
                tracing::warn!("daemon: failed to write timeout response: {e}");
            }
        }
    }
    let _ = stream.shutdown(std::net::Shutdown::Write);
}

fn handle_sidecar_requests_inline(req: &DaemonRequest) -> Option<DaemonResponse> {
    match req {
        DaemonRequest::EnsureCLIProxyApi => Some(match crate::cliproxyapi::ensure_running() {
            Ok(port) => DaemonResponse::ok_with_payload(serde_json::json!({"port": port})),
            Err(e) => DaemonResponse::error(e.to_string()),
        }),
        DaemonRequest::CLIProxyApiStatus => {
            let running = crate::cliproxyapi::is_sidecar_running();
            let port = crate::cliproxyapi::get_port();
            let version = std::fs::read_to_string(crate::cliproxyapi::version_file()).ok();
            let pid = std::fs::read_to_string(crate::cliproxyapi::pid_file())
                .ok()
                .and_then(|s| s.trim().parse::<u32>().ok());
            // Read last update info from DB meta if present
            let (last_check, last_status, installed_version) = match crate::db::Db::open_readonly()
            {
                Ok(db) => {
                    let lc = db.get_meta("cliproxyapi_last_update_check").ok().flatten();
                    let ls = db.get_meta("cliproxyapi_last_update_status").ok().flatten();
                    let iv = db.get_meta("cliproxyapi_installed_version").ok().flatten();
                    (lc, ls, iv)
                }
                Err(_) => (None, None, None),
            };
            Some(DaemonResponse::ok_with_payload(
                crate::daemon::CLIProxyApiStatusPayload {
                    running,
                    port,
                    version,
                    pid,
                    last_update_check: last_check,
                    last_update_status: last_status,
                    installed_version,
                },
            ))
        }
        DaemonRequest::CLIProxyApiRestart => {
            let _ = crate::cliproxyapi::stop_sidecar();
            Some(match crate::cliproxyapi::ensure_running() {
                Ok(port) => DaemonResponse::ok_with_payload(serde_json::json!({"port": port})),
                Err(e) => DaemonResponse::error(e.to_string()),
            })
        }
        DaemonRequest::StopCLIProxyApi => Some(match crate::cliproxyapi::stop_sidecar() {
            Ok(()) => DaemonResponse::ok(),
            Err(e) => DaemonResponse::error(e.to_string()),
        }),
        DaemonRequest::CheckForUpdates => {
            let _ = std::thread::Builder::new()
                .name("nshd-update-check".into())
                .spawn(update_sidecar);
            Some(DaemonResponse::ok())
        }
        #[cfg(feature = "remote")]
        DaemonRequest::RemoteStatus => {
            let config = crate::config::Config::load().unwrap_or_default();
            let node_id = crate::runtime::remote_key::load_or_create_secret_key()
                .ok()
                .map(|k| k.public().to_string());
            let (peers, sessions) = crate::runtime::remote::live_peer_counts();
            Some(DaemonResponse::ok_with_payload(
                crate::runtime::remote::RemoteStatusPayload {
                    enabled: config.remote.enabled,
                    node_id,
                    relay_url: crate::runtime::remote::home_relay_url(),
                    connected_peers: peers,
                    attached_sessions: sessions,
                },
            ))
        }
        #[cfg(feature = "remote")]
        DaemonRequest::RemoteRevoke { node_id } => {
            Some(match crate::runtime::remote::revoke_key(node_id) {
                Ok(()) => DaemonResponse::ok(),
                Err(e) => DaemonResponse::error(e.to_string()),
            })
        }
        _ => None,
    }
}

fn is_write_request(req: &DaemonRequest) -> bool {
    #[cfg(feature = "remote")]
    if matches!(req, DaemonRequest::RemoteRevoke { .. }) {
        return true;
    }
    matches!(
        req,
        DaemonRequest::Record { .. }
            | DaemonRequest::Heartbeat { .. }
            | DaemonRequest::CreateSession { .. }
            | DaemonRequest::EndSession { .. }
            | DaemonRequest::SetSessionLabel { .. }
            | DaemonRequest::ClearConversations { .. }
            | DaemonRequest::InsertConversation { .. }
            | DaemonRequest::InsertUsage { .. }
            | DaemonRequest::UpdateConversationResult { .. }
            | DaemonRequest::SetMeta { .. }
            | DaemonRequest::Prune { .. }
            | DaemonRequest::RebuildFts
            | DaemonRequest::CleanupOrphanedSessions
            | DaemonRequest::UpdateSummary { .. }
            | DaemonRequest::UpdateUsageCost { .. }
            | DaemonRequest::MarkUnsummarizedForLlm
            | DaemonRequest::BackfillEntities
            | DaemonRequest::GenerateSummaries
            | DaemonRequest::SummarizeCheck { .. }
            | DaemonRequest::RunDoctor { .. }
            // Memory write operations
            | DaemonRequest::MemoryRecordEvent { .. }
            | DaemonRequest::MemoryFlushIngestion
            | DaemonRequest::MemoryIngestBatch { .. }
            | DaemonRequest::MemoryCoreAppend { .. }
            | DaemonRequest::MemoryCoreRewrite { .. }
            | DaemonRequest::MemoryStore { .. }
            | DaemonRequest::MemoryDelete { .. }
            | DaemonRequest::MemoryRunDecay
            | DaemonRequest::MemoryRunReflection
            | DaemonRequest::MemoryBootstrapScan
            | DaemonRequest::MemoryClearAll { .. }
            | DaemonRequest::MemoryClearByType { .. }
    )
}

/// Walk up from `cwd` to find a project root (directory containing `.git`, `Cargo.toml`,
/// `package.json`, `go.mod`, `pyproject.toml`, etc.). Returns the root path string,
/// or `None` if the CWD is at or above the home directory with no markers.
fn detect_project_root_fast(cwd: &str) -> Option<String> {
    use std::path::Path;

    // Skip project detection for paths under ~/.nsh/ (skills, config, etc.)
    if let Some(nsh_dir) = dirs::home_dir().map(|h| h.join(".nsh"))
        && Path::new(cwd).starts_with(&nsh_dir)
    {
        return None;
    }

    let markers = [
        ".git",
        "Cargo.toml",
        "package.json",
        "go.mod",
        "pyproject.toml",
        "setup.py",
        "Makefile",
        "CMakeLists.txt",
        "pom.xml",
        "build.gradle",
    ];

    let mut dir = Path::new(cwd);
    let home = dirs::home_dir();
    loop {
        for marker in &markers {
            if dir.join(marker).exists() {
                // Canonicalize to handle symlinks consistently
                return Some(
                    dir.canonicalize()
                        .ok()
                        .map(|p| p.to_string_lossy().to_string())
                        .unwrap_or_else(|| dir.to_string_lossy().to_string()),
                );
            }
        }
        // Stop at home directory or filesystem root
        if let Some(ref h) = home
            && dir == h.as_path()
        {
            return None;
        }
        match dir.parent() {
            Some(p) if p != dir => dir = p,
            _ => return None,
        }
    }
}

#[cfg(unix)]
fn write_response(
    stream: &std::os::unix::net::UnixStream,
    resp: &DaemonResponse,
) -> std::io::Result<()> {
    let mut w = std::io::BufWriter::with_capacity(256 * 1024, stream);
    let mut data = rmp_serde::to_vec_named(resp).map_err(std::io::Error::other)?;
    // The client refuses a longer frame and would never see the reply.
    if data.len() > nsh_proto::sync_framing::MAX_FRAME_SIZE {
        let error = DaemonResponse::error(format!(
            "the result is too large to send ({:.1} MB), ask for fewer results",
            data.len() as f64 / 1_048_576.0
        ));
        data = rmp_serde::to_vec_named(&error).map_err(std::io::Error::other)?;
    }
    nsh_proto::sync_framing::write_frame(&mut w, &data)
}

/// Writes the reply to a request that came as `DaemonRequest::InParts`.
#[cfg(unix)]
fn write_response_in_parts(
    stream: &std::os::unix::net::UnixStream,
    resp: &DaemonResponse,
) -> std::io::Result<()> {
    let mut w = std::io::BufWriter::with_capacity(256 * 1024, stream);
    let data = rmp_serde::to_vec_named(resp).map_err(std::io::Error::other)?;
    data.chunks(nsh_proto::sync_framing::MAX_FRAME_SIZE)
        .try_for_each(|part| nsh_proto::sync_framing::write_frame(&mut w, part))
}

#[cfg(all(test, unix))]
mod tests_replies {
    use super::{
        MemoryQueueGuards, MemoryTaskTracker, ReadCommand, execute_read, execute_write,
        handle_global_connection, write_response,
    };
    use crate::daemon::{DaemonRequest, DaemonResponse};
    use crate::test_support::EnvVarGuard;

    #[test]
    fn oversized_reply_arrives_as_an_error() {
        let (server, mut client) = std::os::unix::net::UnixStream::pair().unwrap();
        let writer = std::thread::spawn(move || {
            let resp = DaemonResponse::ok_with_payload("x".repeat(2 * 1024 * 1024));
            write_response(&server, &resp)
        });
        let received = nsh_proto::sync_framing::read_message(&mut client);
        drop(client);
        let _ = writer.join().unwrap();

        match received.expect("a frame that the client can read") {
            DaemonResponse::Error { message } => assert!(message.contains("too large"), "{message}"),
            other => panic!("expected an error, got {other:?}"),
        }
    }

    #[test]
    #[serial_test::serial]
    fn large_export_arrives_in_parts() {
        let home = tempfile::Builder::new().prefix("nsh-").tempdir_in("/tmp").unwrap();
        let _home = EnvVarGuard::set("HOME", home.path());
        let socket = crate::daemon::global_daemon_socket_path();
        std::fs::create_dir_all(socket.parent().unwrap()).unwrap();
        let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
        let (write_tx, _write_rx) = std::sync::mpsc::channel();
        let (read_tx, read_rx) = std::sync::mpsc::channel::<ReadCommand>();
        let export = "x".repeat(2_500_000);
        let reply = export.clone();
        std::thread::spawn(move || {
            let command = read_rx.recv().unwrap();
            assert!(matches!(command.request, DaemonRequest::MemoryExportAll));
            command.reply.send(DaemonResponse::ok_with_payload(reply)).unwrap();
        });
        std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            handle_global_connection(stream, write_tx, read_tx, Default::default(), Default::default());
        });

        let request = DaemonRequest::MemoryExportAll.in_parts();
        let response = crate::daemon_client::send_to_global(&request).unwrap();

        assert!(response.into_payload::<String>().unwrap() == export);
    }

    #[test]
    #[serial_test::serial]
    fn the_outputs_of_the_history_arrive_whole() {
        use crate::daemon_db::DbAccess;
        let home = tempfile::Builder::new().prefix("nsh-").tempdir_in("/tmp").unwrap();
        let _home = EnvVarGuard::set("HOME", home.path());
        let socket = crate::daemon::global_daemon_socket_path();
        std::fs::create_dir_all(socket.parent().unwrap()).unwrap();
        let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
        let (write_tx, _write_rx) = std::sync::mpsc::channel();
        let (read_tx, read_rx) = std::sync::mpsc::channel::<ReadCommand>();
        let output = format!("{}the error", "x".repeat(60_000));
        let stored = output.clone();
        std::thread::spawn(move || {
            let mut db = crate::db::Db::open_in_memory().unwrap();
            db.max_output_bytes = 65_536;
            for number in 0..20 {
                let time = format!("2026-01-01T00:00:{number:02}Z");
                db.insert_command(
                    "s1", "make", "/", Some(2), &time, None, Some(&stored), "tty", "zsh", 1,
                )
                .unwrap();
            }
            let command = read_rx.recv().unwrap();
            let memory = crate::memory::MemorySystem::open_in_memory().unwrap();
            let reply = execute_read(&db, &memory, &MemoryTaskTracker::default(), command.request);
            command.reply.send(reply).unwrap();
        });
        std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            handle_global_connection(stream, write_tx, read_tx, Default::default(), Default::default());
        });

        let _session = EnvVarGuard::set("NSH_SESSION_ID", "s1");
        let history = crate::daemon_db::DaemonDb::new().recent_commands_with_summaries("s1", 20);

        let history = history.unwrap();
        assert_eq!(history.len(), 20);
        assert!(history.iter().all(|command| command.output.as_ref() == Some(&output)));
    }

    #[test]
    #[serial_test::serial]
    fn doctor_reply_carries_the_report() {
        let home = tempfile::tempdir().unwrap();
        let _home = EnvVarGuard::set("HOME", home.path());
        std::fs::create_dir(home.path().join(".nsh")).unwrap();
        std::fs::write(home.path().join(".nsh/config.toml"), "[provider\n").unwrap();
        let db = crate::db::Db::open_in_memory().unwrap();
        let memory = crate::memory::MemorySystem::open_in_memory().unwrap();
        let (memory_tx, _memory_rx) = std::sync::mpsc::channel();

        let response = execute_write(
            &db,
            DaemonRequest::RunDoctor {
                retention_days: 30,
                no_prune: true,
                no_vacuum: true,
            },
            &memory,
            &MemoryTaskTracker::default(),
            &memory_tx,
            &MemoryQueueGuards::new(),
            &mut std::collections::HashMap::new(),
        );

        let report: serde_json::Value = response.into_payload().expect("a report");
        let text = report["text"].as_str().unwrap();
        assert!(text.contains("Config file... MISTAKE: line 1"), "{text}");
        assert!(text.contains("Integrity check... ok"), "{text}");
        assert_eq!(report["failed"], true);
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::{
        audit_sensitive_daemon_action_with, enqueue_unique_memory_task, execute_read,
        execute_write, handle_global_connection, is_write_request, parse_memory_json,
        sensitive_daemon_audit_fields, MemoryQueueDecision, MemoryQueueGuards, MemoryTask,
        MemoryTaskTracker, ReadCommand, WriteCommand,
    };
    use crate::daemon::{DaemonRequest, DaemonResponse};
    use crate::test_support::EnvVarGuard;
    use std::os::unix::net::UnixStream;
    use std::sync::mpsc;
    use std::time::Duration;

    fn send_request_and_read_response(
        request_line: &str,
        write_tx: mpsc::Sender<WriteCommand>,
        read_tx: mpsc::Sender<ReadCommand>,
        write_rx: mpsc::Receiver<WriteCommand>,
        read_rx: mpsc::Receiver<ReadCommand>,
    ) -> (DaemonResponse, Option<WriteCommand>, Option<ReadCommand>) {
        let (server, mut client) = UnixStream::pair().expect("unix stream pair");
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("set read timeout");

        let handler = std::thread::spawn(move || {
            let sessions =
                std::sync::Arc::new(std::sync::RwLock::new(std::collections::HashMap::new()));
            let state_bus = std::sync::Arc::new(crate::runtime::state_bus::StateBus::new());
            handle_global_connection(server, write_tx, read_tx, sessions, state_bus);
        });

        // Send request as length-prefixed MessagePack frame
        let req: DaemonRequest =
            serde_json::from_str(request_line).expect("parse test request JSON");
        let msgpack_bytes = rmp_serde::to_vec_named(&req).expect("encode request as msgpack");
        nsh_proto::sync_framing::write_frame(&mut client, &msgpack_bytes)
            .expect("write request to daemon conn");

        let write_cmd = write_rx.recv_timeout(Duration::from_millis(300)).ok();
        let read_cmd = read_rx.recv_timeout(Duration::from_millis(300)).ok();

        if let Some(cmd) = &write_cmd {
            let _ = cmd
                .reply
                .send(DaemonResponse::ok_with_payload(serde_json::json!({
                    "routed": "write"
                })));
        }
        if let Some(cmd) = &read_cmd {
            let _ = cmd
                .reply
                .send(DaemonResponse::ok_with_payload(serde_json::json!({
                    "routed": "read"
                })));
        }

        // Read response as length-prefixed MessagePack frame
        let response_bytes = nsh_proto::sync_framing::read_frame(&mut client)
            .expect("read daemon response");
        let response: DaemonResponse =
            rmp_serde::from_slice(&response_bytes).expect("parse daemon response msgpack");

        handler.join().expect("join daemon connection handler");
        (response, write_cmd, read_cmd)
    }

    fn send_raw_bytes_and_read_response(
        raw_bytes: &[u8],
        write_tx: mpsc::Sender<WriteCommand>,
        read_tx: mpsc::Sender<ReadCommand>,
    ) -> DaemonResponse {
        let (server, mut client) = UnixStream::pair().expect("unix stream pair");
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("set read timeout");

        let handler = std::thread::spawn(move || {
            let sessions =
                std::sync::Arc::new(std::sync::RwLock::new(std::collections::HashMap::new()));
            let state_bus = std::sync::Arc::new(crate::runtime::state_bus::StateBus::new());
            handle_global_connection(server, write_tx, read_tx, sessions, state_bus);
        });

        nsh_proto::sync_framing::write_frame(&mut client, raw_bytes)
            .expect("write raw bytes to daemon conn");

        let response_bytes = nsh_proto::sync_framing::read_frame(&mut client)
            .expect("read daemon response");
        let response: DaemonResponse =
            rmp_serde::from_slice(&response_bytes).expect("parse daemon response msgpack");

        handler.join().expect("join daemon connection handler");
        response
    }

    #[test]
    fn is_write_request_classifies_representative_variants() {
        assert!(is_write_request(&DaemonRequest::Heartbeat {
            session: "s".into()
        }));
        assert!(is_write_request(&DaemonRequest::RunDoctor {
            retention_days: 30,
            no_prune: false,
            no_vacuum: false,
        }));
        assert!(!is_write_request(&DaemonRequest::Status));
        assert!(!is_write_request(&DaemonRequest::SearchHistory {
            query: "ls".into(),
            limit: 5,
        }));
    }

    #[test]
    fn handle_global_connection_routes_write_request_to_write_channel() {
        let request = serde_json::to_string(&DaemonRequest::Heartbeat {
            session: "sess-write".into(),
        })
        .expect("serialize request");

        let (write_tx, write_rx) = mpsc::channel();
        let (read_tx, read_rx) = mpsc::channel();
        let (response, write_cmd, read_cmd) =
            send_request_and_read_response(&request, write_tx, read_tx, write_rx, read_rx);

        assert!(write_cmd.is_some(), "expected write command to be routed");
        assert!(read_cmd.is_none(), "did not expect read command");
        match response {
            DaemonResponse::Ok { data: Some(d) } => {
                assert_eq!(d["routed"], "write");
            }
            other => panic!("expected Ok with routed=write, got {other:?}"),
        }
    }

    #[test]
    fn handle_global_connection_routes_read_request_to_read_channel() {
        let request = serde_json::to_string(&DaemonRequest::Status).expect("serialize request");

        let (write_tx, write_rx) = mpsc::channel();
        let (read_tx, read_rx) = mpsc::channel();
        let (response, write_cmd, read_cmd) =
            send_request_and_read_response(&request, write_tx, read_tx, write_rx, read_rx);

        assert!(write_cmd.is_none(), "did not expect write command");
        assert!(read_cmd.is_some(), "expected read command to be routed");
        match response {
            DaemonResponse::Ok { data: Some(d) } => {
                assert_eq!(d["routed"], "read");
            }
            other => panic!("expected Ok with routed=read, got {other:?}"),
        }
    }

    #[test]
    fn handle_global_connection_returns_parse_error_for_invalid_input() {
        let (write_tx, _write_rx) = mpsc::channel();
        let (read_tx, _read_rx) = mpsc::channel();
        let response = send_raw_bytes_and_read_response(b"not valid msgpack", write_tx, read_tx);

        match response {
            DaemonResponse::Error { message } => {
                assert!(
                    message.contains("parse error"),
                    "unexpected error message: {message}"
                );
            }
            other => panic!("expected Error with parse error, got {other:?}"),
        }
    }

    #[test]
    fn parse_memory_json_rejects_invalid_json() {
        let err = parse_memory_json("{not-json").expect_err("invalid JSON should fail");
        assert!(err.contains("invalid memory tool JSON"));
    }

    #[test]
    fn execute_read_rejects_cross_tty_session_access() {
        let db = crate::db::Db::open_in_memory().expect("open db");
        db.create_session("caller", "/dev/pts/0", "zsh", 1)
            .expect("create caller");
        db.create_session("target", "/dev/pts/1", "zsh", 2)
            .expect("create target");
        db.insert_conversation("target", "q", "chat", "r", None, false, false)
            .expect("insert conversation");
        let memory = crate::memory::MemorySystem::open_in_memory().expect("open memory");
        let tracker = MemoryTaskTracker::default();

        let response = execute_read(
            &db,
            &memory,
            &tracker,
            DaemonRequest::GetConversations {
                session: "target".into(),
                limit: 10,
                caller: crate::daemon::CallerContext {
                    session: Some("caller".into()),
                    explicit_user_request: None,
                },
            },
        );

        match response {
            DaemonResponse::Error { message } => {
                assert!(message.contains("Security check failed"));
                assert!(message.contains("cannot access session"));
            }
            other => panic!("expected access error, got {other:?}"),
        }
    }

    #[test]
    fn execute_read_requires_explicit_user_request_for_secret_lookup() {
        let db = crate::db::Db::open_in_memory().expect("open db");
        let memory = crate::memory::MemorySystem::open_in_memory().expect("open memory");
        let tracker = MemoryTaskTracker::default();

        let response = execute_read(
            &db,
            &memory,
            &tracker,
            DaemonRequest::MemoryRetrieveSecret {
                caption_query: "prod api".into(),
                caller: crate::daemon::CallerContext {
                    session: Some("caller".into()),
                    explicit_user_request: None,
                },
            },
        );

        match response {
            DaemonResponse::Error { message } => {
                assert!(message.contains("Security check failed"));
                assert!(message.contains("explicitly requests"));
            }
            other => panic!("expected secret access error, got {other:?}"),
        }
    }

    #[test]
    #[serial_test::serial]
    fn execute_read_audits_authorized_secret_lookup() {
        let home = tempfile::tempdir().expect("temp home");
        let _home_guard = EnvVarGuard::set("HOME", home.path());
        let _xdg_config_guard = EnvVarGuard::remove("XDG_CONFIG_HOME");
        let _xdg_data_guard = EnvVarGuard::remove("XDG_DATA_HOME");
        std::fs::create_dir_all(crate::config::Config::nsh_dir()).expect("create nsh dir");

        let db = crate::db::Db::open_in_memory().expect("open db");
        db.store_knowledge_memory(
            "token",
            "Production API key",
            "sk-prod-123",
            crate::memory::types::Sensitivity::High,
            "prod api key",
        )
        .expect("store knowledge");
        let memory = crate::memory::MemorySystem::open_in_memory().expect("open memory");
        let tracker = MemoryTaskTracker::default();

        let response = execute_read(
            &db,
            &memory,
            &tracker,
            DaemonRequest::MemoryRetrieveSecret {
                caption_query: "Production API".into(),
                caller: crate::daemon::CallerContext {
                    session: Some("caller".into()),
                    explicit_user_request: Some("show me the production api key".into()),
                },
            },
        );

        match response {
            DaemonResponse::Ok { data: Some(data) } => {
                let results = data["results"].as_array().expect("results array");
                assert_eq!(results.len(), 1);
                assert_eq!(results[0]["caption"], "Production API key");
                assert_eq!(results[0]["secret_value"], "sk-prod-123");
            }
            other => panic!("expected ok response, got {other:?}"),
        }
    }

    #[test]
    fn sensitive_daemon_audit_fields_use_caller_context() {
        let caller = crate::daemon::CallerContext {
            session: Some("caller".into()),
            explicit_user_request: Some("is AKIAIOSFODNN7EXAMPLE my production key".into()),
        };

        let (session, query, response) =
            sensitive_daemon_audit_fields(&caller, "retrieve_secret", "Production API");

        assert_eq!(session, "caller");
        assert!(query.ends_with(" my production key"), "{query}");
        assert!(!query.contains("AKIA"), "{query}");
        assert_eq!(response, "Production API");
    }

    #[test]
    fn audit_sensitive_daemon_action_surfaces_audit_failures() {
        let caller = crate::daemon::CallerContext {
            session: Some("caller".into()),
            explicit_user_request: Some("show me the production api key".into()),
        };

        let error = audit_sensitive_daemon_action_with(
            &caller,
            "retrieve_secret",
            "Production API",
            |_, _, _, _, _| Err(anyhow::anyhow!("disk full")),
        )
        .expect_err("audit error should surface");

        assert!(
            error
                .to_string()
                .contains("failed to audit sensitive daemon action `retrieve_secret`"),
            "unexpected message: {error:#}"
        );
        assert!(format!("{error:#}").contains("disk full"));
    }

    #[test]
    fn execute_write_requires_confirmation_for_memory_clear_all() {
        let db = crate::db::Db::open_in_memory().expect("open db");
        let memory = crate::memory::MemorySystem::open_in_memory().expect("open memory");
        let tracker = MemoryTaskTracker::default();
        let (memory_tx, _memory_rx) = mpsc::channel();
        let queue_guards = MemoryQueueGuards::new();
        let mut session_project_roots = std::collections::HashMap::new();

        let response = execute_write(
            &db,
            DaemonRequest::MemoryClearAll {
                confirmed: false,
                caller: crate::daemon::CallerContext::default(),
            },
            &memory,
            &tracker,
            &memory_tx,
            &queue_guards,
            &mut session_project_roots,
        );

        match response {
            DaemonResponse::Error { message } => {
                assert!(message.contains("Security check failed"));
                assert!(message.contains("explicit confirmation"));
            }
            other => panic!("expected confirmation error, got {other:?}"),
        }
    }

    #[test]
    fn enqueue_unique_memory_task_deduplicates_decay() {
        let (memory_tx, memory_rx) = mpsc::channel();
        let queue_guards = MemoryQueueGuards::new();

        assert!(matches!(
            enqueue_unique_memory_task(&memory_tx, &queue_guards, MemoryTask::RunDecay)
                .expect("first enqueue"),
            MemoryQueueDecision::Enqueued
        ));
        assert!(matches!(
            enqueue_unique_memory_task(&memory_tx, &queue_guards, MemoryTask::RunDecay)
                .expect("second enqueue"),
            MemoryQueueDecision::Busy
        ));
        assert!(matches!(
            memory_rx.recv().expect("queued task"),
            MemoryTask::RunDecay
        ));
    }

    #[test]
    fn execute_write_queues_memory_decay_task() {
        let db = crate::db::Db::open_in_memory().expect("open db");
        let memory = crate::memory::MemorySystem::open_in_memory().expect("open memory");
        let tracker = MemoryTaskTracker::default();
        let (memory_tx, memory_rx) = mpsc::channel();
        let queue_guards = MemoryQueueGuards::new();
        let mut session_project_roots = std::collections::HashMap::new();

        let response = execute_write(
            &db,
            DaemonRequest::MemoryRunDecay,
            &memory,
            &tracker,
            &memory_tx,
            &queue_guards,
            &mut session_project_roots,
        );

        match response {
            DaemonResponse::Ok { data: Some(data) } => {
                assert_eq!(data["status"].as_str(), Some("queued"));
                assert_eq!(data["task"]["state"].as_str(), Some("queued"));
            }
            other => panic!("expected queued response, got {other:?}"),
        }
        assert!(matches!(
            memory_rx.recv().expect("queued task"),
            MemoryTask::RunDecay
        ));
    }

    #[test]
    fn execute_write_rolls_back_record_when_summary_side_effect_fails() {
        let db = crate::db::Db::open_in_memory().expect("open db");
        db.conn_execute_batch(
            "
            CREATE TRIGGER fail_summary_update
            BEFORE UPDATE OF summary ON commands
            BEGIN
                SELECT RAISE(ABORT, 'summary write blocked');
            END;
            ",
        )
        .expect("install summary failure trigger");
        let memory = crate::memory::MemorySystem::open_in_memory().expect("open memory");
        let tracker = MemoryTaskTracker::default();
        let (memory_tx, _memory_rx) = mpsc::channel();
        let queue_guards = MemoryQueueGuards::new();
        let mut session_project_roots = std::collections::HashMap::new();

        let response = execute_write(
            &db,
            DaemonRequest::Record {
                session: "sess-1".into(),
                command: "true".into(),
                cwd: "/tmp".into(),
                exit_code: 0,
                started_at: "2026-02-01T10:00:00Z".into(),
                tty: "/dev/pts/0".into(),
                pid: 1234,
                shell: "zsh".into(),
                duration_ms: Some(12),
                output: None,
            },
            &memory,
            &tracker,
            &memory_tx,
            &queue_guards,
            &mut session_project_roots,
        );

        match response {
            DaemonResponse::Error { message } => {
                assert!(
                    message.contains("failed to persist trivial summary"),
                    "unexpected message: {message}"
                );
                assert!(
                    message.contains("summary write blocked"),
                    "unexpected message: {message}"
                );
            }
            other => panic!("expected record failure, got {other:?}"),
        }

        assert_eq!(db.command_count().expect("count commands"), 0);
    }
}
