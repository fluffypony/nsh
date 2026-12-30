use std::sync::{Arc, Mutex};

use rusqlite::Connection;

use crate::memory::llm_adapter::MemoryLlmClient;
use crate::memory::store::access::MemoryStoreAccess;
use crate::memory::types::{BootstrapReport, DecayReport, ReflectionReport};

pub struct MemoryMaintenance<'a> {
    db: &'a Arc<Mutex<Connection>>,
    config: &'a crate::config::MemoryConfig,
}

impl<'a> MemoryMaintenance<'a> {
    pub fn new(
        db: &'a Arc<Mutex<Connection>>,
        config: &'a crate::config::MemoryConfig,
    ) -> Self {
        Self { db, config }
    }

    pub fn run_decay(&self, expire_after_days: u32) -> anyhow::Result<DecayReport> {
        let conn = self.db.lock().unwrap();
        let report = crate::memory::decay::run_decay(&conn, expire_after_days)?;
        crate::memory::decay::record_decay_run(&conn)?;
        Ok(report)
    }

    pub async fn run_reflection(
        &self,
        llm: &dyn MemoryLlmClient,
    ) -> anyhow::Result<ReflectionReport> {
        let (clears, unconsolidated, core, semantic, procedural) = {
            let conn = self.db.lock().unwrap();
            let clears = MemoryStoreAccess::new(&conn).clears()?;
            let unconsolidated = crate::memory::store::episodic::list_unconsolidated(&conn, 100)?;
            if unconsolidated.is_empty() {
                return Ok(ReflectionReport::default());
            }
            let core = crate::memory::store::core::get_all(&conn)?;
            let semantic = crate::memory::store::semantic::list_all(&conn)?;
            let procedural = crate::memory::store::procedural::list_all(&conn)?;
            (clears, unconsolidated, core, semantic, procedural)
        };

        let prompt =
            crate::memory::reflection::build_reflection_prompt(&unconsolidated, &core, &semantic, &procedural);
        let response = llm.complete_json(&prompt).await?;
        let Some(ops) = crate::memory::reflection::parse_reflection_response(&response) else {
            // LLM response was unparseable. Track consecutive failures via memory_config
            // and mark events as consolidated after 3 consecutive failures to prevent
            // an infinite retry loop on persistently problematic events.
            let conn = self.db.lock().unwrap();
            let consecutive_failures: i64 = conn
                .query_row(
                    "SELECT CAST(COALESCE((SELECT value FROM memory_config WHERE key = 'reflection_parse_failures'), '0') AS INTEGER)",
                    [],
                    |r| r.get(0),
                )
                .unwrap_or(0);
            let new_count = consecutive_failures + 1;
            let _ = conn.execute(
                "INSERT INTO memory_config(key, value) VALUES('reflection_parse_failures', ?1) \
                 ON CONFLICT(key) DO UPDATE SET value = ?1",
                rusqlite::params![new_count.to_string()],
            );
            if new_count >= 3 {
                let ids: Vec<String> = unconsolidated.iter().map(|e| e.id.clone()).collect();
                let _ = crate::memory::store::episodic::mark_consolidated(&conn, &ids);
                let _ = conn.execute(
                    "DELETE FROM memory_config WHERE key = 'reflection_parse_failures'",
                    [],
                );
            }
            return Ok(ReflectionReport::default());
        };
        // Reset failure counter on successful parse
        {
            let conn = self.db.lock().unwrap();
            let _ = conn.execute(
                "DELETE FROM memory_config WHERE key = 'reflection_parse_failures'",
                [],
            );
        }

        let mut report = ReflectionReport::default();
        let ids: Vec<String> = unconsolidated.iter().map(|event| event.id.clone()).collect();
        let conn = self.db.lock().unwrap();
        let Some(tx) = MemoryStoreAccess::new(&conn).begin_unless_cleared(clears)? else {
            return Ok(report);
        };
        let store = MemoryStoreAccess::new(&tx);
        for op in &ops {
            if store.apply_op(op).is_ok() {
                report.ops_applied += 1;
            } else {
                report.ops_failed += 1;
            }
        }
        // Only mark events as consolidated when all ops succeeded (or LLM
        // returned an empty ops list, meaning nothing needed consolidation).
        if report.ops_failed == 0 {
            crate::memory::store::episodic::mark_consolidated(&tx, &ids)?;
        }
        let _ = tx.execute(
            "INSERT INTO memory_config(key, value) VALUES('last_reflection_at', datetime('now')) \
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            rusqlite::params![],
        );
        let _ = tx.execute(
            "INSERT INTO memory_config(key, value) VALUES('reflection_runs', '1') \
             ON CONFLICT(key) DO UPDATE SET value = CAST(value AS INTEGER) + 1",
            rusqlite::params![],
        );
        tx.commit()?;
        Ok(report)
    }

    pub async fn bootstrap_scan(
        &self,
        llm: &dyn MemoryLlmClient,
    ) -> anyhow::Result<BootstrapReport> {
        let home = dirs::home_dir().unwrap_or_default();
        let config_files = [
            (".zshrc", "Zsh configuration"),
            (".bashrc", "Bash configuration"),
            (".bash_profile", "Bash profile"),
            (".profile", "Shell profile"),
            (".gitconfig", "Git configuration"),
            (".cargo/config.toml", "Cargo configuration"),
        ];

        let mut report = BootstrapReport::default();
        let clears = MemoryStoreAccess::new(&self.db.lock().unwrap()).clears()?;

        for (filename, description) in &config_files {
            let path = home.join(filename);
            if !path.exists() {
                continue;
            }
            let content = match std::fs::read_to_string(&path) {
                Ok(content) => content,
                Err(_) => continue,
            };
            if content.len() > 50_000 {
                continue;
            }
            let redacted = crate::memory::privacy::redact_secrets_for_memory(&content);
            let (shown, note) = match *filename {
                ".gitconfig" | ".cargo/config.toml" => {
                    (crate::memory::bootstrap::hide_secret_settings(&redacted), "")
                }
                _ => (
                    crate::memory::bootstrap::shell_outline(&redacted),
                    ", names without their values",
                ),
            };
            if shown.is_empty() {
                continue;
            }
            let prompt = format!(
                "Summarize this config file in 2-3 sentences. What tools, settings, and preferences does it reveal?\n\nFile: {filename} ({description}{note})\n\n```\n{shown}\n```\n\nAlso provide 5-10 search keywords as a space-separated string.\n\nRespond with JSON: {{\"summary\": \"...\", \"keywords\": \"...\"}}"
            );

            if let Ok(response) = llm.complete_json(&prompt).await {
                let (summary, keywords) =
                    crate::memory::bootstrap::parse_bootstrap_response(&response, description);
                let path_str = path.to_string_lossy().to_string();
                let hash = crate::memory::bootstrap::compute_hash(&content);
                let conn = self.db.lock().unwrap();
                let Some(tx) = MemoryStoreAccess::new(&conn).begin_unless_cleared(clears)? else {
                    break;
                };
                crate::memory::store::resource::store(
                    &tx,
                    &crate::memory::store::resource::ResourceWrite {
                        resource_type: "config",
                        file_path: Some(&path_str),
                        file_hash: Some(&hash),
                        title: description,
                        summary: &summary,
                        content: None,
                        search_keywords: &keywords,
                    },
                )?;
                tx.commit()?;
                report.files_scanned += 1;
            }
        }

        let tools = crate::memory::bootstrap::detect_installed_tools();
        let conn = self.db.lock().unwrap();
        if !tools.is_empty()
            && let Some(tx) = MemoryStoreAccess::new(&conn).begin_unless_cleared(clears)?
        {
            let env_text = format!("Installed tools: {}", tools.join(", "));
            crate::memory::store::core::append(
                &tx,
                crate::memory::types::CoreLabel::Environment,
                &env_text,
            )?;
            tx.commit()?;
        }

        // Also after a clear, or the next start of the daemon would scan again.
        conn.execute(
            "INSERT OR REPLACE INTO memory_config (key, value) VALUES ('last_bootstrap_at', datetime('now'))",
            [],
        )?;

        Ok(report)
    }

    pub fn has_bootstrapped(&self) -> bool {
        let conn = self.db.lock().unwrap();
        crate::memory::bootstrap::has_bootstrapped(&conn)
    }

    pub fn should_run_reflection(&self) -> bool {
        let conn = self.db.lock().unwrap();
        crate::memory::reflection::should_run_reflection(&conn, self.config.consolidation_threshold)
    }

    pub fn should_run_decay(&self) -> bool {
        let conn = self.db.lock().unwrap();
        crate::memory::decay::should_run_decay(&conn)
    }
}

#[cfg(test)]
mod tests {
    use super::MemoryMaintenance;
    use crate::memory::test_support::{setup_memory, MockLlm, RecordingLlm};
    use rusqlite::Connection;

    fn insert_unconsolidated_event(conn: &Connection) -> String {
        let event = crate::memory::types::EpisodicEventCreate {
            event_type: crate::memory::types::EventType::CommandExecution,
            actor: crate::memory::types::Actor::User,
            summary: "ran cargo test".into(),
            details: None,
            command: Some("cargo test".into()),
            exit_code: Some(0),
            working_dir: Some("/tmp".into()),
            project_context: None,
            search_keywords: "cargo test".into(),
        };
        let lock = conn;
        crate::memory::store::episodic::insert(lock, &event).unwrap()
    }

    /// Everything secret here contains `hunter2`, in forms that no pattern knows.
    #[tokio::test]
    #[serial_test::serial]
    async fn bootstrap_sends_no_secrets_from_config_files() {
        let home = tempfile::tempdir().unwrap();
        let _home = crate::test_support::EnvVarGuard::set("HOME", home.path());
        let shell = r#"
# the old pin was hunter2
setopt HIST_IGNORE_DUPS share_history
export EDITOR=nvim
export DEPLOY_PIN=hunter2
export -x CERTIFICATE="hunter2abc
hunter2abc
  hunter2abc="
typeset -gx LOGIN='bob hunter2'
LOGINS[prod]=hunter2
plugins=(git hunter2)
[ -f ~/.pin ] && export PIN=hunter2
OPTIONS="--pin=hunter2 ; source hunter2"
alias prod='ssh -p 22 bob:hunter2@prod; source hunter2'
alias -g NOPIN="| grep -v hunter2"
cat > ~/.pgpass <<EOF
db:5432:shop:bob:hunter2
EOF
eval "$(starship init zsh --pin hunter2)"
eval "$(PIN=hunter2 mise activate)"
source <(kubectl completion zsh hunter2)
[ -s "$NVM_DIR/nvm.sh" ] && \. "$NVM_DIR/nvm.sh" hunter2
if [ -f ~/.fzf.zsh ]; then source ~/.fzf.zsh; fi
mkcd() { mkdir hunter2 }
function greet { echo hunter2 }
"#;
        for (name, text) in [
            (".zshrc", shell),
            (".bashrc", shell),
            (".bash_profile", shell),
            (".profile", shell),
            (
                ".gitconfig",
                "[core]\n\teditor = vim\n[credential]\n\thelper = osxkeychain\n\
                 [github]\n\ttoken = hunter2\n[sendemail]\n\tsmtpPass = hunter2\n\
                 [http]\n\textraHeader = AUTHORIZATION: basic hunter2\n\
                 \tproxy = bob:hunter2@proxy.example.com:8080\n\
                 [url \"https://bob:hunter2@git.example.com/\"]\n\
                 # token = hunter2\n\t; the old pin was hunter2\n[gitlab] token = hunter2\n\
                 [alias]\n\tst = status\n\
                 \tapi = !gh api -H 'Authorization: token hunter2' user\n",
            ),
            (
                ".cargo/config.toml",
                "[build]\njobs = 4\n[registries.shop]\ntoken = \"hunter2\"\n\
                 [registry]\n\"token\" = \"hunter2\"\n[registries]\n\
                 lab = { index = \"https://lab.example.com\", token = \"hunter2\" }\n",
            ),
            (".npmrc", "//npm.example.com/:_password=hunter2\n"),
            (".docker/config.json", r#"{"auths": {"ghcr.io": {"auth": "hunter2"}}}"#),
            (".ssh/config", "Host hunter2\n"),
        ] {
            let path = home.path().join(name);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, text).unwrap();
        }

        let (db, config) = setup_memory();
        let llm = RecordingLlm {
            response: serde_json::json!({"summary": "a summary", "keywords": "zsh"}),
            ..Default::default()
        };
        let report = MemoryMaintenance::new(&db, &config)
            .bootstrap_scan(&llm)
            .await
            .unwrap();

        let prompts = llm.prompts.lock().unwrap();
        for prompt in prompts.iter() {
            assert!(!prompt.contains("hunter2"), "{prompt}");
        }
        assert_eq!(report.files_scanned, 6);
        for name in [
            "setopt HIST_IGNORE_DUPS share_history",
            "variable EDITOR",
            "variable DEPLOY_PIN",
            "variable CERTIFICATE",
            "variable LOGIN",
            "variable LOGINS",
            "variable plugins",
            "alias prod",
            "alias NOPIN",
            "runs starship",
            "runs kubectl",
            "source $NVM_DIR/nvm.sh",
            "source ~/.fzf.zsh",
            "function mkcd",
            "function greet",
        ] {
            assert!(prompts[0].lines().any(|line| line == name), "{name}: {}", prompts[0]);
        }
        assert!(prompts[4].contains("editor = vim"), "{}", prompts[4]);
        assert!(prompts[4].contains("helper = osxkeychain"), "{}", prompts[4]);
        assert!(prompts[4].contains("st = status"), "{}", prompts[4]);
        assert!(prompts[5].contains("jobs = 4"), "{}", prompts[5]);
        assert!(prompts[5].contains("https://lab.example.com"), "{}", prompts[5]);
    }

    #[tokio::test]
    async fn reflection_no_consolidation_on_partial_failure() {
        let (db, config) = setup_memory();
        let id = {
            let conn = db.lock().unwrap();
            insert_unconsolidated_event(&conn)
        };

        // Add a trigger that blocks all semantic inserts to force write failures
        {
            let conn = db.lock().unwrap();
            conn.execute_batch(
                "CREATE TRIGGER block_semantic_insert BEFORE INSERT ON semantic_memory \
                 BEGIN SELECT RAISE(ABORT, 'blocked by test trigger'); END;"
            ).unwrap();
        }

        // LLM returns a SemanticInsert which will fail due to the trigger
        let llm = MockLlm {
            response: serde_json::json!([
                {
                    "op": "SemanticInsert",
                    "name": "fact",
                    "category": "general",
                    "summary": "a fact",
                    "search_keywords": "test"
                }
            ]),
        };

        let maintenance = MemoryMaintenance::new(&db, &config);
        let report = maintenance.run_reflection(&llm).await.unwrap();

        assert!(
            report.ops_failed > 0,
            "expected at least one failed op, got applied={} failed={}",
            report.ops_applied,
            report.ops_failed,
        );

        // Event should NOT be marked as consolidated since the op failed
        let conn = db.lock().unwrap();
        let unconsolidated =
            crate::memory::store::episodic::list_unconsolidated(&conn, 100).unwrap();
        assert!(
            unconsolidated.iter().any(|e| e.id == id),
            "event should remain unconsolidated after partial failure"
        );
    }

    #[tokio::test]
    async fn reflection_consolidates_when_no_ops_returned() {
        let (db, config) = setup_memory();
        let id = {
            let conn = db.lock().unwrap();
            insert_unconsolidated_event(&conn)
        };

        // LLM returns a valid empty array — nothing to consolidate
        let llm = MockLlm {
            response: serde_json::json!([]),
        };

        let maintenance = MemoryMaintenance::new(&db, &config);
        let report = maintenance.run_reflection(&llm).await.unwrap();

        assert_eq!(report.ops_applied, 0);
        assert_eq!(report.ops_failed, 0);

        // Event should be marked consolidated since nothing failed
        let conn = db.lock().unwrap();
        let unconsolidated =
            crate::memory::store::episodic::list_unconsolidated(&conn, 100).unwrap();
        assert!(
            !unconsolidated.iter().any(|e| e.id == id),
            "event should be marked consolidated when no ops fail"
        );
    }
}
