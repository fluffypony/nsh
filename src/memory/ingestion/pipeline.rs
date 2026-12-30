use std::sync::{Arc, Mutex};

use rusqlite::Connection;

use crate::memory::ingestion::{self, IngestionBuffer};
use crate::memory::llm_adapter::MemoryLlmClient;
use crate::memory::store::access::MemoryStoreAccess;
use crate::memory::types::{MemoryOp, ShellEvent};

pub struct MemoryIngestionPipeline<'a> {
    db: &'a Arc<Mutex<Connection>>,
    config: &'a crate::config::MemoryConfig,
    buffer: &'a Mutex<IngestionBuffer>,
    ignore_patterns: &'a [String],
}

impl<'a> MemoryIngestionPipeline<'a> {
    pub fn new(
        db: &'a Arc<Mutex<Connection>>,
        config: &'a crate::config::MemoryConfig,
        buffer: &'a Mutex<IngestionBuffer>,
        ignore_patterns: &'a [String],
    ) -> Self {
        Self {
            db,
            config,
            buffer,
            ignore_patterns,
        }
    }

    /// Is memory on? If not, the buffer is emptied as well: nothing that is still
    /// in it may be stored or sent to the model any more.
    pub fn is_recording(&self) -> bool {
        let recording = self.config.enabled && !self.config.incognito;
        if !recording {
            self.buffer.lock().unwrap().flush();
        }
        recording
    }

    /// Returns false for an event that memory must not see.
    pub fn record_event(&self, event: ShellEvent) -> bool {
        if !self.is_recording() {
            return false;
        }

        if let Some(cwd) = event.working_dir.as_deref()
            && (crate::memory::privacy::is_ignored_path(cwd, self.ignore_patterns)
                || crate::memory::privacy::is_ignored_path(cwd, &self.config.ignore_paths))
        {
            return false;
        }

        if let Some(output) = event.output.as_deref() {
            if crate::memory::privacy::is_password_prompt(output) {
                return false;
            }
            if crate::memory::privacy::should_skip_output(output) {
                return false;
            }
        }

        let mut buffer = self.buffer.lock().unwrap();
        let _ = buffer.push(event);
        true
    }

    pub async fn flush_ingestion(&self, llm: &dyn MemoryLlmClient) -> anyhow::Result<()> {
        if !self.is_recording() {
            return Ok(());
        }
        // Read before the events leave the buffer, because a clear empties only the buffer.
        let clears = self.clears()?;
        let events = {
            let mut buffer = self.buffer.lock().unwrap();
            if buffer.is_empty() {
                return Ok(());
            }
            buffer.flush()
        };
        self.ingest(&events, clears, llm).await?;
        Ok(())
    }

    pub async fn ingest_batch(
        &self,
        events: &[ShellEvent],
        llm: &dyn MemoryLlmClient,
    ) -> anyhow::Result<Vec<MemoryOp>> {
        self.ingest(events, self.clears()?, llm).await
    }

    fn clears(&self) -> anyhow::Result<i64> {
        MemoryStoreAccess::new(&self.db.lock().unwrap()).clears()
    }

    /// Stores nothing more if the user has cleared memories since `clears` was read.
    async fn ingest(
        &self,
        events: &[ShellEvent],
        clears: i64,
        llm: &dyn MemoryLlmClient,
    ) -> anyhow::Result<Vec<MemoryOp>> {
        if !self.is_recording() {
            return Ok(Vec::new());
        }
        let mut all_ops = Vec::new();
        let mut complex_events = Vec::new();

        // First of all, so that rows, keywords and shortened output have no secrets
        let redaction = crate::memory::privacy::redaction_settings();
        let events = events
            .iter()
            .map(|event| crate::memory::privacy::redact_event(event, &redaction));
        for event in events {
            let decision = crate::memory::ingestion::router::route(&event);
            if ingestion::can_fast_path(&event) && decision.only_episodic() {
                let episodic = ingestion::fast_path_episodic(&event);
                let conn = self.db.lock().unwrap();
                let Some(tx) = MemoryStoreAccess::new(&conn).begin_unless_cleared(clears)? else {
                    return Ok(all_ops);
                };
                let merge_id = ingestion::consolidator::find_merge_candidate(&tx, &episodic, 30)?;
                let op = if let Some(target_id) = merge_id {
                    MemoryOp::EpisodicMerge {
                        target_id,
                        combined_summary: episodic.summary,
                        additional_details: episodic.details,
                        search_keywords: episodic.search_keywords,
                    }
                } else {
                    MemoryOp::EpisodicInsert { event: episodic }
                };
                MemoryStoreAccess::new(&tx).apply_op(&op)?;
                tx.commit()?;
                all_ops.push(op);
            } else {
                complex_events.push(event);
            }
        }

        if !complex_events.is_empty() {
            let (core, recent, semantic, procedural) = {
                let conn = self.db.lock().unwrap();
                let core = crate::memory::store::core::get_all(&conn)?;
                let recent = crate::memory::store::episodic::list_recent(&conn, 10, None, None)?;
                let semantic = crate::memory::store::semantic::list_all(&conn)?;
                let procedural = crate::memory::store::procedural::list_all(&conn)?;
                (core, recent, semantic, procedural)
            };

            // The model can fail, take too long or be cut off by the daemon's exit.
            // Until it answers, plain episodes hold the place of these events.
            let placeholders = {
                let conn = self.db.lock().unwrap();
                let Some(tx) = MemoryStoreAccess::new(&conn).begin_unless_cleared(clears)? else {
                    return Ok(all_ops);
                };
                let placeholders = complex_events
                    .iter()
                    .map(|event| {
                        let mut event = event.clone();
                        event.command = event
                            .command
                            .as_deref()
                            .map(crate::memory::privacy::redact_secrets_for_memory);
                        let episode = ingestion::fast_path_episodic(&event);
                        crate::memory::store::episodic::insert(&tx, &episode)
                    })
                    .collect::<anyhow::Result<Vec<_>>>()?;
                tx.commit()?;
                placeholders
            };

            let ops = ingestion::extractor::extract_memory_ops(
                &complex_events,
                &core,
                &recent,
                &semantic,
                &procedural,
                llm,
            )
            .await?;
            // For many events, the answer of the model can end at the token limit.
            let Some(ops) = ops else {
                return Ok(all_ops);
            };

            let conn = self.db.lock().unwrap();
            let Some(tx) = MemoryStoreAccess::new(&conn).begin_unless_cleared(clears)? else {
                return Ok(all_ops);
            };
            let store = MemoryStoreAccess::new(&tx);
            let stored = ops
                .iter()
                .try_for_each(|op| store.apply_op(op))
                .and_then(|()| crate::memory::store::episodic::delete(&tx, &placeholders));
            // What came before a failure stays.
            let committed = tx.commit();
            stored?;
            committed?;
            all_ops.extend(ops);
        }

        Ok(all_ops)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use crate::memory::ingestion::IngestionBuffer;
    use crate::memory::test_support::{setup_memory, MockLlm, RecordingLlm};
    use crate::memory::types::{MemoryOp, ShellEvent, ShellEventType};

    use super::{MemoryIngestionPipeline, MemoryStoreAccess};

    fn make_event(cmd: &str, exit_code: i32) -> ShellEvent {
        crate::memory::ingestion::make_test_event(cmd, exit_code)
    }

    #[tokio::test]
    async fn ingest_batch_fast_path_produces_episodic_insert() {
        let (db, config) = setup_memory();
        let buffer = Mutex::new(IngestionBuffer::new(15, 60));
        let pipeline = MemoryIngestionPipeline::new(&db, &config, &buffer, &[]);
        let llm = MockLlm {
            response: serde_json::json!([]),
        };

        let events = vec![make_event("ls", 0)];
        let ops = pipeline.ingest_batch(&events, &llm).await.unwrap();

        assert_eq!(ops.len(), 1);
        assert!(
            matches!(&ops[0], MemoryOp::EpisodicInsert { .. }),
            "fast-path command should produce EpisodicInsert"
        );

        // Verify it was persisted to the DB
        {
            let conn = db.lock().unwrap();
            let count = crate::memory::store::episodic::count(&conn).unwrap();
            assert_eq!(count, 1);
        }
    }

    #[tokio::test]
    async fn ingest_batch_complex_event_routes_through_extractor() {
        let (db, config) = setup_memory();
        let buffer = Mutex::new(IngestionBuffer::new(15, 60));
        let pipeline = MemoryIngestionPipeline::new(&db, &config, &buffer, &[]);

        // MockLlm returns a SemanticInsert op for complex events
        let llm = MockLlm {
            response: serde_json::json!([{
                "op": "SemanticInsert",
                "name": "rust_project",
                "category": "tools",
                "summary": "User works on a Rust project",
                "details": null,
                "search_keywords": "rust cargo project"
            }]),
        };

        // UserInstruction events cannot be fast-pathed
        let event = ShellEvent {
            event_type: ShellEventType::UserInstruction,
            command: None,
            output: None,
            exit_code: None,
            working_dir: Some("/home/user/project".into()),
            session_id: None,
            timestamp: chrono::Utc::now().to_rfc3339(),
            git_context: None,
            instruction: Some("I prefer dark mode".into()),
            file_path: None,
        };

        let ops = pipeline.ingest_batch(&[event], &llm).await.unwrap();

        assert!(
            !ops.is_empty(),
            "complex event should produce ops from extractor"
        );
        assert!(
            ops.iter()
                .any(|op| matches!(op, MemoryOp::SemanticInsert { .. })),
            "should contain SemanticInsert from LLM extraction"
        );

        // Verify semantic item was persisted
        {
            let conn = db.lock().unwrap();
            let count = crate::memory::store::semantic::count(&conn).unwrap();
            assert_eq!(count, 1);
        }
    }

    #[tokio::test]
    async fn ingest_batch_mixed_events_splits_fast_and_complex() {
        let (db, config) = setup_memory();
        let buffer = Mutex::new(IngestionBuffer::new(15, 60));
        let pipeline = MemoryIngestionPipeline::new(&db, &config, &buffer, &[]);

        let llm = MockLlm {
            response: serde_json::json!([{
                "op": "NoOp",
                "reason": "no useful memory from this event"
            }]),
        };

        let events = vec![
            // Fast-path: simple command
            make_event("ls", 0),
            // Complex: user instruction
            ShellEvent {
                event_type: ShellEventType::UserInstruction,
                command: None,
                output: None,
                exit_code: None,
                working_dir: None,
                session_id: None,
                timestamp: chrono::Utc::now().to_rfc3339(),
                git_context: None,
                instruction: Some("How do I build this?".into()),
                file_path: None,
            },
        ];

        let ops = pipeline.ingest_batch(&events, &llm).await.unwrap();

        // Should have at least the fast-path EpisodicInsert + NoOp from extractor
        assert!(ops.len() >= 2);
        assert!(
            ops.iter()
                .any(|op| matches!(op, MemoryOp::EpisodicInsert { .. })),
            "fast-path event should produce EpisodicInsert"
        );
        assert!(
            ops.iter()
                .any(|op| matches!(op, MemoryOp::NoOp { .. })),
            "complex event should produce NoOp from mock"
        );
    }

    #[tokio::test]
    async fn flush_ingestion_empty_buffer_is_noop() {
        let (db, config) = setup_memory();
        let buffer = Mutex::new(IngestionBuffer::new(15, 60));
        let pipeline = MemoryIngestionPipeline::new(&db, &config, &buffer, &[]);
        let llm = MockLlm {
            response: serde_json::json!([]),
        };

        // Flushing empty buffer should succeed without touching DB
        pipeline.flush_ingestion(&llm).await.unwrap();

        {
            let conn = db.lock().unwrap();
            let count = crate::memory::store::episodic::count(&conn).unwrap();
            assert_eq!(count, 0);
        }
    }

    #[tokio::test]
    async fn flush_ingestion_drains_buffer_and_persists() {
        let (db, config) = setup_memory();
        let buffer = Mutex::new(IngestionBuffer::new(15, 60));
        let pipeline = MemoryIngestionPipeline::new(&db, &config, &buffer, &[]);
        let llm = MockLlm {
            response: serde_json::json!([]),
        };

        // Push events into buffer via record_event
        pipeline.record_event(make_event("pwd", 0));
        pipeline.record_event(make_event("whoami", 0));

        assert!(!buffer.lock().unwrap().is_empty());

        pipeline.flush_ingestion(&llm).await.unwrap();

        assert!(buffer.lock().unwrap().is_empty());

        {
            let conn = db.lock().unwrap();
            let count = crate::memory::store::episodic::count(&conn).unwrap();
            assert_eq!(count, 2);
        }
    }

    struct UnreachableLlm;

    #[async_trait::async_trait]
    impl crate::memory::llm_adapter::MemoryLlmClient for UnreachableLlm {
        async fn complete_json(&self, _prompt: &str) -> anyhow::Result<serde_json::Value> {
            anyhow::bail!("no route to host")
        }
    }

    fn episodes(
        db: &std::sync::Arc<Mutex<rusqlite::Connection>>,
    ) -> Vec<crate::memory::types::EpisodicEvent> {
        crate::memory::store::episodic::list_all(&db.lock().unwrap()).unwrap()
    }

    #[tokio::test]
    async fn events_are_kept_when_the_model_cannot_be_reached() {
        let (db, config) = setup_memory();
        let buffer = Mutex::new(IngestionBuffer::new(15, 60));
        let pipeline = MemoryIngestionPipeline::new(&db, &config, &buffer, &[]);
        let secret = "ghp_16C7e42F292c6912E7710c838347Ae178B4a";
        pipeline.record_event(make_event(&format!("GITHUB_TOKEN={secret} cargo publish"), 101));

        assert!(pipeline.flush_ingestion(&UnreachableLlm).await.is_err());

        let saved = episodes(&db);
        assert_eq!(saved.len(), 1, "the failed command was lost");
        assert!(saved[0].summary.contains("cargo publish"), "{saved:?}");
        assert!(!format!("{saved:?}").contains(secret), "{saved:?}");
    }

    #[tokio::test]
    async fn answer_of_the_model_replaces_the_plain_episode() {
        let (db, config) = setup_memory();
        let buffer = Mutex::new(IngestionBuffer::new(15, 60));
        let pipeline = MemoryIngestionPipeline::new(&db, &config, &buffer, &[]);
        let llm = MockLlm {
            response: serde_json::json!([{
                "op": "EpisodicInsert",
                "event": {
                    "event_type": "command_error",
                    "actor": "user",
                    "summary": "Publishing failed: not logged in",
                    "search_keywords": "cargo publish login"
                }
            }]),
        };
        pipeline.record_event(make_event("cargo publish", 101));

        pipeline.flush_ingestion(&llm).await.unwrap();

        let saved = episodes(&db);
        assert_eq!(saved.len(), 1, "{saved:?}");
        assert_eq!(saved[0].summary, "Publishing failed: not logged in");
    }

    #[tokio::test]
    async fn plain_episodes_stay_when_the_answer_of_the_model_is_cut() {
        let (db, config) = setup_memory();
        let buffer = Mutex::new(IngestionBuffer::new(15, 60));
        let pipeline = MemoryIngestionPipeline::new(&db, &config, &buffer, &[]);
        let cut = r#"[{"op": "NoOp", "reason": "routine"}, {"op": "EpisodicInsert", "event": {"#;
        let llm = MockLlm { response: crate::json_extract::extract_json(cut).unwrap() };
        pipeline.record_event(make_event("cargo publish", 101));

        pipeline.flush_ingestion(&llm).await.unwrap();

        assert_eq!(episodes(&db).len(), 1, "the failed command was lost");
    }

    /// The clear comes when the events have left the buffer and nobody has asked the model yet.
    #[tokio::test]
    async fn commands_on_their_way_to_the_model_are_cleared_too() {
        let (db, config) = setup_memory();
        let buffer = Mutex::new(IngestionBuffer::new(15, 60));
        let pipeline = MemoryIngestionPipeline::new(&db, &config, &buffer, &[]);
        let clears = pipeline.clears().unwrap();
        MemoryStoreAccess::new(&db.lock().unwrap()).clear_all().unwrap();
        let llm = RecordingLlm::default();

        for event in [make_event("ls", 0), make_event("cargo publish", 101)] {
            assert!(pipeline.ingest(&[event], clears, &llm).await.unwrap().is_empty());
        }

        assert_eq!(*llm.prompts.lock().unwrap(), Vec::<String>::new());
        assert!(episodes(&db).is_empty(), "{:?}", episodes(&db));
    }

    #[test]
    fn record_event_skipped_in_incognito_mode() {
        let (db, mut config) = setup_memory();
        config.incognito = true;
        let buffer = Mutex::new(IngestionBuffer::new(15, 60));
        let pipeline = MemoryIngestionPipeline::new(&db, &config, &buffer, &[]);

        pipeline.record_event(make_event("ls", 0));

        assert!(buffer.lock().unwrap().is_empty());
    }

    #[test]
    fn record_event_skipped_when_disabled() {
        let (db, mut config) = setup_memory();
        config.enabled = false;
        let buffer = Mutex::new(IngestionBuffer::new(15, 60));
        let pipeline = MemoryIngestionPipeline::new(&db, &config, &buffer, &[]);

        pipeline.record_event(make_event("ls", 0));

        assert!(buffer.lock().unwrap().is_empty());
    }

    #[test]
    fn record_event_skipped_for_ignored_path() {
        let (db, config) = setup_memory();
        let buffer = Mutex::new(IngestionBuffer::new(15, 60));
        let ignore_patterns = vec!["/secret/*".to_string()];
        let pipeline = MemoryIngestionPipeline::new(&db, &config, &buffer, &ignore_patterns);

        let mut event = make_event("ls", 0);
        event.working_dir = Some("/secret/stuff".into());
        pipeline.record_event(event);

        assert!(buffer.lock().unwrap().is_empty());
    }

    #[test]
    fn record_event_buffers_normal_event() {
        let (db, config) = setup_memory();
        let buffer = Mutex::new(IngestionBuffer::new(15, 60));
        let pipeline = MemoryIngestionPipeline::new(&db, &config, &buffer, &[]);

        pipeline.record_event(make_event("ls", 0));

        assert_eq!(buffer.lock().unwrap().len(), 1);
    }
}
