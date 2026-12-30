use std::fmt::Write as _;

use rusqlite::params;
use rusqlite::OptionalExtension;

use super::Db;
use super::types::DoctorReport;

impl Db {
    /// Prune old data beyond retention period
    pub fn prune(&self, retention_days: u32) -> rusqlite::Result<usize> {
        let cutoff = chrono::Utc::now()
            .checked_sub_signed(chrono::Duration::days(retention_days.into()))
            .unwrap_or(chrono::DateTime::<chrono::Utc>::MIN_UTC);
        let cutoff_str = cutoff.to_rfc3339();
        let tx = self.conn.unchecked_transaction()?;
        tx.execute(
            "DELETE FROM conversations WHERE created_at < ?",
            params![cutoff_str],
        )?;
        let deleted = tx.execute(
            "DELETE FROM commands WHERE started_at < ?",
            params![cutoff_str],
        )?;
        // Commands and conversations refer to their session, so keep it while it has any.
        tx.execute(
            "DELETE FROM sessions \
             WHERE ended_at IS NOT NULL AND ended_at < ? \
               AND NOT EXISTS (SELECT 1 FROM commands WHERE session_id = sessions.id) \
               AND NOT EXISTS (SELECT 1 FROM conversations WHERE session_id = sessions.id)",
            params![cutoff_str],
        )?;
        tx.commit()?;
        self.optimize_fts()?;
        Ok(deleted)
    }

    /// Shrinks the file by the pages that hold no data. SQLite frees one page for each row read.
    fn free_unused_pages(&self) -> rusqlite::Result<()> {
        let mut stmt = self.conn.prepare("PRAGMA incremental_vacuum")?;
        let mut rows = stmt.query([])?;
        while rows.next()?.is_some() {}
        // Until a checkpoint, the change is only in the WAL file.
        self.conn.query_row("PRAGMA wal_checkpoint", [], |_| Ok(()))
    }

    pub fn rebuild_fts(&self) -> rusqlite::Result<()> {
        self.conn
            .execute_batch("INSERT INTO commands_fts(commands_fts) VALUES('rebuild')")
    }

    pub fn optimize_fts(&self) -> rusqlite::Result<()> {
        self.conn
            .execute_batch("INSERT INTO commands_fts(commands_fts) VALUES('optimize')")
    }

    /// Checks a search index and compares it with its table, which SQLite skips without rank 1.
    fn check_index(&self, index: &str) -> rusqlite::Result<()> {
        self.conn.execute_batch(&format!(
            "INSERT INTO {index}({index}, rank) VALUES('integrity-check', 1)"
        ))
    }

    pub fn check_fts_integrity(&self) -> rusqlite::Result<()> {
        self.check_index("commands_fts")
    }

    #[cfg(test)]
    pub fn prune_if_due(&self, retention_days: u32) -> rusqlite::Result<()> {
        let should_prune: bool = self
            .conn
            .query_row(
                "SELECT COALESCE( \
                   (SELECT value FROM meta WHERE key='last_prune_at'), \
                   '2000-01-01T00:00:00Z' \
                 ) < datetime('now', '-1 day')",
                [],
                |row| row.get(0),
            )
            .unwrap_or(true);

        if should_prune {
            self.prune(retention_days)?;
            let now = chrono::Utc::now().to_rfc3339();
            self.conn.execute(
                "INSERT OR REPLACE INTO meta(key, value) VALUES ('last_prune_at', ?)",
                params![now],
            )?;
        }
        Ok(())
    }

    pub fn get_meta(&self, key: &str) -> rusqlite::Result<Option<String>> {
        self.conn
            .query_row(
                "SELECT value FROM meta WHERE key = ?",
                params![key],
                |row| row.get(0),
            )
            .optional()
    }

    pub fn set_meta(&self, key: &str, value: &str) -> rusqlite::Result<()> {
        self.conn.execute(
            "INSERT OR REPLACE INTO meta(key, value) VALUES (?, ?)",
            params![key, value],
        )?;
        Ok(())
    }

    pub fn run_doctor(
        &self,
        retention_days: u32,
        no_prune: bool,
        no_vacuum: bool,
        config: &crate::config::Config,
    ) -> anyhow::Result<DoctorReport> {
        fn outcome(failed: &mut bool, result: Result<String, impl std::fmt::Display>) -> String {
            result.unwrap_or_else(|e| {
                *failed = true;
                format!("FAILED: {e}")
            })
        }
        let mut out = String::new();
        let mut failed = false;

        // 1. Config file validation
        write!(out, "  Config file... ")?;
        let config_path = crate::config::Config::path();
        if config_path.exists() {
            match std::fs::read_to_string(&config_path) {
                Ok(content) => match crate::config::parse_config_text::<crate::config::Config>(&content) {
                    Ok(_) => writeln!(out, "OK ({})", config_path.display())?,
                    Err(e) => {
                        failed = true;
                        writeln!(out, "MISTAKE: {e}")?;
                    }
                },
                Err(e) => {
                    failed = true;
                    writeln!(out, "READ ERROR: {e}")?;
                }
            }
        } else {
            writeln!(out, "not found (using defaults)")?;
        }

        // 2. Shell hook integrity
        write!(out, "  Shell hooks... ")?;
        let shell = std::env::var("SHELL").unwrap_or_default();
        let shell_name = shell.rsplit('/').next().unwrap_or("");
        let home = dirs::home_dir().unwrap_or_default();
        let folder = |variable: &str, default: &str| {
            std::env::var_os(variable).map_or_else(|| home.join(default), std::path::PathBuf::from)
        };
        let rc_files = match shell_name {
            "zsh" => vec![folder("ZDOTDIR", "").join(".zshrc")],
            "bash" => {
                let login_files = [".bash_profile", ".bash_login", ".profile"];
                let login_files = login_files.map(|file| home.join(file));
                // A login shell reads only the first of these. Terminal on macOS starts those
                let login = login_files.iter().find(|path| path.exists());
                let login = login.unwrap_or(&login_files[0]).clone();
                let reads_bashrc = std::fs::read_to_string(&login)
                    .is_ok_and(|content| content.contains("bashrc"));
                if reads_bashrc || !cfg!(target_os = "macos") {
                    vec![home.join(".bashrc"), login]
                } else {
                    vec![login]
                }
            }
            // Also on macOS, which has its config folder elsewhere.
            "fish" => ["conf.d/nsh.fish", "config.fish"]
                .map(|file| folder("XDG_CONFIG_HOME", ".config").join("fish").join(file))
                .to_vec(),
            _ => vec![],
        };
        let has_nsh = rc_files.iter().find(|path| {
            let content = std::fs::read_to_string(path).unwrap_or_default();
            content.contains("nsh init") || content.contains("nsh wrap")
        });
        if let Some(path) = has_nsh {
            writeln!(out, "OK ({})", path.display())?;
        } else if rc_files.is_empty() {
            writeln!(out, "unknown shell: {shell_name}")?;
        } else {
            let rc_files: Vec<_> = rc_files.iter().map(|path| path.display().to_string()).collect();
            writeln!(out, "MISSING: no nsh init in {}", rc_files.join(" or "))?;
        }

        // 3. DB size report
        write!(out, "  Database... ")?;
        let db_path = crate::config::Config::nsh_dir().join("nsh.db");
        let db_size = std::fs::metadata(&db_path).map(|m| m.len()).unwrap_or(0);
        let db_size_str = if db_size > 1_048_576 {
            format!("{:.1} MB", db_size as f64 / 1_048_576.0)
        } else {
            format!("{:.1} KB", db_size as f64 / 1024.0)
        };
        writeln!(out, "{db_size_str}")?;

        // 4. FTS5 integrity
        write!(out, "  FTS5 integrity... ")?;
        match self.check_fts_integrity() {
            Ok(()) => writeln!(out, "OK")?,
            Err(e) => {
                writeln!(out, "FAILED: {e}")?;
                let rebuilt = self.rebuild_fts().map(|()| "done".into());
                writeln!(out, "  Rebuilding FTS5 index... {}", outcome(&mut failed, rebuilt))?;
            }
        }

        let optimized = self.optimize_fts().map(|()| "OK".into());
        writeln!(out, "  FTS5 optimize... {}", outcome(&mut failed, optimized))?;

        // 5. Orphaned sessions
        let cleaned = self
            .cleanup_orphaned_sessions()
            .map(|cleaned| format!("{cleaned} cleaned"));
        writeln!(out, "  Orphaned sessions... {}", outcome(&mut failed, cleaned))?;

        // 6. Missing summaries count
        write!(out, "  Missing summaries... ")?;
        let missing_count: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM commands WHERE output IS NOT NULL AND summary IS NULL AND summary_status IS NULL",
            [],
            |row| row.get(0),
        ).unwrap_or(0);
        if missing_count > 0 {
            writeln!(out, "{missing_count} commands without summaries")?;
        } else {
            writeln!(out, "none")?;
        }

        // Memory system check
        write!(out, "  Memory tables... ")?;
        let memory_count: i64 = self
            .conn
            .query_row(
                "SELECT (SELECT COUNT(*) FROM episodic_memory) + \
                    (SELECT COUNT(*) FROM semantic_memory) + \
                    (SELECT COUNT(*) FROM procedural_memory) + \
                    (SELECT COUNT(*) FROM resource_memory) + \
                    (SELECT COUNT(*) FROM knowledge_vault)",
                [],
                |row| row.get(0),
            )
            .unwrap_or(0);
        writeln!(out, "{memory_count} total memory entries")?;

        write!(out, "  Core memory... ")?;
        let core_count: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM core_memory", [], |row| row.get(0))
            .unwrap_or(0);
        writeln!(out, "{core_count} blocks")?;

        write!(out, "  Memory FTS5 integrity... ")?;
        let mut mem_fts_ok = true;
        for table in [
            "episodic_memory_fts",
            "semantic_memory_fts",
            "procedural_memory_fts",
            "resource_memory_fts",
            "knowledge_vault_fts",
        ] {
            if let Err(e) = self.check_index(table) {
                write!(out, "FAILED ({table}): {e}. Rebuilding... ")?;
                let rebuilt = self
                    .conn
                    .execute_batch(&format!("INSERT INTO {table}({table}) VALUES('rebuild')"))
                    .map(|()| "done".into());
                writeln!(out, "{}", outcome(&mut failed, rebuilt))?;
                mem_fts_ok = false;
            }
        }
        if mem_fts_ok {
            writeln!(out, "OK")?;
        }

        write!(out, "  Core memory usage... ")?;
        for block in self.core_memory().unwrap_or_default() {
            let pct = if block.char_limit > 0 {
                (block.value.len() as f64 / block.char_limit as f64 * 100.0) as usize
            } else {
                0
            };
            write!(out, "{}={}% ", block.label, pct)?;
        }
        writeln!(out)?;

        // 7. Orphaned socket/PID files
        write!(out, "  Orphaned files... ")?;
        let nsh_dir = crate::config::Config::nsh_dir();
        let mut orphaned_count = 0;
        if let Ok(entries) = std::fs::read_dir(&nsh_dir) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                // Clean up orphaned per-TTY CWD files (skip active sessions)
                if name.starts_with("cwd_") && !name.ends_with(".tmp") {
                    // Extract TTY from filename: cwd__dev_ttys011 → /dev/ttys011
                    let tty = name.trim_start_matches("cwd_").replace('_', "/");
                    let tty_active: bool = self
                        .conn
                        .query_row(
                            "SELECT COUNT(*) > 0 FROM sessions WHERE tty = ? AND ended_at IS NULL",
                            params![tty],
                            |row| row.get(0),
                        )
                        .unwrap_or(false);
                    if !tty_active {
                        let _ = std::fs::remove_file(entry.path());
                        orphaned_count += 1;
                    }
                    continue;
                }
                if (name.starts_with("daemon_")
                    && (name.ends_with(".sock") || name.ends_with(".pid")))
                    || name.starts_with("scrollback_") && !name.ends_with(".sock")
                    || (name.starts_with("pending_") && name.ends_with(".json"))
                {
                    let session_id = name
                        .trim_start_matches("daemon_")
                        .trim_start_matches("scrollback_")
                        .trim_start_matches("pending_")
                        .trim_end_matches(".json")
                        .trim_end_matches(".sock")
                        .trim_end_matches(".pid")
                        .trim_end_matches(".tmp");
                    let session_active: bool = self
                        .conn
                        .query_row(
                            "SELECT COUNT(*) > 0 FROM sessions WHERE id = ? AND ended_at IS NULL",
                            params![session_id],
                            |row| row.get(0),
                        )
                        .unwrap_or(false);
                    // A shell that works has no row after somebody replaced the database, and
                    // PowerShell has none before its first command.
                    #[cfg(unix)]
                    let session_active = session_active
                        || std::os::unix::net::UnixStream::connect(
                            crate::daemon::daemon_socket_path(session_id),
                        )
                        .is_ok();
                    if !session_active {
                        let _ = std::fs::remove_file(entry.path());
                        orphaned_count += 1;
                    }
                }
            }
        }
        writeln!(out, "{orphaned_count} removed")?;

        // 8. Pruning
        if !no_prune {
            let pruned = self
                .prune(retention_days)
                .map(|pruned| format!("{pruned} commands removed"));
            writeln!(
                out,
                "  Pruning old data ({retention_days} days)... {}",
                outcome(&mut failed, pruned)
            )?;
        } else {
            writeln!(out, "  Pruning... skipped")?;
        }

        // 9. Vacuum
        if !no_vacuum {
            let vacuumed = self
                .free_unused_pages()
                .and_then(|()| {
                    self.conn.query_row(
                        "SELECT freelist_count * page_size \
                         FROM pragma_freelist_count, pragma_page_size",
                        [],
                        |row| row.get::<_, i64>(0),
                    )
                })
                .map(|unused| match unused {
                    0 => "OK".into(),
                    // Only a full VACUUM changes that, and it blocks the daemon while it copies
                    // the whole file.
                    _ => format!(
                        "a database file from an older nsh cannot shrink, \
                         but new data will use the {:.1} MB that are free in it",
                        unused as f64 / 1_048_576.0
                    ),
                });
            writeln!(out, "  Incremental vacuum... {}", outcome(&mut failed, vacuumed))?;
        } else {
            writeln!(out, "  Vacuum... skipped (--no-vacuum)")?;
        }

        // 10. Integrity check
        let integrity = self
            .conn
            .query_row("PRAGMA integrity_check", [], |row| row.get::<_, String>(0))
            .map_err(|e| e.to_string())
            .and_then(|result| if result == "ok" { Ok(result) } else { Err(result) });
        writeln!(out, "  Integrity check... {}", outcome(&mut failed, integrity))?;

        // 11. Remote access
        write!(out, "  Remote access... ")?;
        if config.remote.enabled {
            let key_path = crate::config::Config::nsh_dir().join("remote_key");
            if key_path.exists() {
                writeln!(
                    out,
                    "enabled ({} authorized keys)",
                    config.remote.allowed_keys.len()
                )?;
            } else {
                writeln!(out, "enabled but no key generated (run `nsh remote pair`)")?;
            }
        } else {
            writeln!(out, "disabled")?;
        }

        // 12. Memory health section
        let mem_health = self.build_memory_health_section();
        write!(out, "{mem_health}")?;

        Ok(DoctorReport { text: out, failed })
    }

    pub(crate) fn build_memory_health_section(&self) -> String {
        // Fetch counts
        let stats = self.memory_stats().unwrap_or_default();
        let decay_runs: i64 = self
            .get_memory_config("decay_runs")
            .ok()
            .flatten()
            .and_then(|s| s.parse::<i64>().ok())
            .unwrap_or(0);
        let last_decay_at = self
            .get_memory_config("last_decay_at")
            .ok()
            .flatten()
            .unwrap_or_else(|| "".into());
        let reflection_runs: i64 = self
            .get_memory_config("reflection_runs")
            .ok()
            .flatten()
            .and_then(|s| s.parse::<i64>().ok())
            .unwrap_or(0);
        let last_reflection_at = self
            .get_memory_config("last_reflection_at")
            .ok()
            .flatten()
            .unwrap_or_else(|| "".into());

        // Heuristics
        let mut decay_status = "OK".to_string();
        if let Some(ts) = Self::parse_sqlite_datetime(&last_decay_at)
            && (chrono::Utc::now() - ts).num_hours() > 48 {
                decay_status = "WARN: last decay > 48h ago".into();
            }
        let mut reflection_status = "OK".to_string();
        if reflection_runs == 0 && stats.episodic_count > 100 {
            reflection_status = "WARN: no reflections and episodic>100".into();
        }

        let mut s = String::new();
        s.push_str("\nMemory Health:\n");
        s.push_str(&format!("  Last decay: {last_decay_at} ({decay_status})\n"));
        s.push_str(&format!("  Decay runs: {decay_runs}\n"));
        s.push_str(&format!(
            "  Last reflection: {last_reflection_at} ({reflection_status})\n"
        ));
        s.push_str(&format!("  Reflection runs: {reflection_runs}\n"));
        s.push_str(&format!(
            "  Notes: episodic={}, semantic={}, procedural={}\n",
            stats.episodic_count, stats.semantic_count, stats.procedural_count
        ));
        s
    }

    pub(crate) fn parse_sqlite_datetime(s: &str) -> Option<chrono::DateTime<chrono::Utc>> {
        chrono::DateTime::parse_from_rfc3339(s)
            .ok()
            .map(|dt| dt.with_timezone(&chrono::Utc))
            .or_else(|| {
                chrono::NaiveDateTime::parse_from_str(s, "%Y-%m-%d %H:%M:%S")
                    .ok()
                    .map(|dt| dt.and_utc())
            })
    }
}
