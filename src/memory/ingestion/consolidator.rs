use rusqlite::{Connection, OptionalExtension, params};

use crate::memory::types::EpisodicEventCreate;

/// Find a recent row that records the same event: same command, same result,
/// same folder. Similar text is not enough, because `systemctl stop nginx` and
/// `systemctl start nginx` are nearly the same text.
pub fn find_merge_candidate(
    conn: &Connection,
    new: &EpisodicEventCreate,
    time_window_secs: i64,
) -> anyhow::Result<Option<String>> {
    let id = conn
        .query_row(
            "SELECT id FROM episodic_memory
             WHERE occurred_at >= datetime('now', ? || ' seconds')
               AND summary = ? AND command IS ? AND exit_code IS ? AND working_dir IS ?
             ORDER BY occurred_at DESC
             LIMIT 1",
            params![
                format!("-{time_window_secs}"),
                new.summary,
                new.command,
                new.exit_code,
                new.working_dir,
            ],
            |row| row.get(0),
        )
        .optional()?;
    Ok(id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::memory::schema::create_memory_tables;

    fn setup() -> Connection {
        let conn = Connection::open_in_memory().unwrap();
        create_memory_tables(&conn).unwrap();
        conn
    }

    #[tokio::test]
    async fn different_commands_keep_their_own_rows() {
        use crate::memory::ingestion::{IngestionBuffer, make_test_event, pipeline};
        use crate::memory::test_support::{MockLlm, setup_memory};

        let (db, config) = setup_memory();
        let buffer = std::sync::Mutex::new(IngestionBuffer::new(15, 60));
        let pipeline = pipeline::MemoryIngestionPipeline::new(&db, &config, &buffer, &[]);
        let llm = MockLlm {
            response: serde_json::json!([]),
        };

        let commands = [
            "systemctl stop nginx.service",
            "systemctl start nginx.service",
            "ssh deploy@web-01.example.com",
            "ssh deploy@web-02.example.com",
            "mv report.txt archive/2026",
            "cp report.txt archive/2026",
        ];
        let mut events: Vec<_> = commands.iter().map(|c| make_test_event(c, 0)).collect();
        // The same command in the same folder is a repeat. In another folder it is not.
        events.push(make_test_event(commands[0], 0));
        events.push(make_test_event(commands[0], 0));
        events[7].working_dir = Some("/srv".into());
        for dir in ["/work/shop-api", "/work/shop-app"] {
            let mut event = make_test_event("", 0);
            event.event_type = crate::memory::types::ShellEventType::ProjectSwitch;
            event.command = None;
            event.exit_code = None;
            event.working_dir = Some(dir.into());
            events.push(event);
        }
        pipeline.ingest_batch(&events, &llm).await.unwrap();

        let conn = db.lock().unwrap();
        let rows = crate::memory::store::episodic::list_all(&conn).unwrap();
        for row in &rows {
            let expected = match (&row.command, &row.working_dir) {
                (Some(command), _) => format!("Ran `{command}` (exit 0)"),
                (None, dir) => format!("Switched to project at {}", dir.as_deref().unwrap()),
            };
            assert_eq!(row.summary, expected);
        }
        assert_eq!(rows.len(), commands.len() + 3);
    }

    fn build_event() -> EpisodicEventCreate {
        let event = crate::memory::ingestion::make_test_event("cargo build", 0);
        crate::memory::ingestion::fast_path_episodic(&event)
    }

    fn insert_aged(conn: &Connection, event: &EpisodicEventCreate, age_secs: u32) -> String {
        let id = crate::memory::store::episodic::insert(conn, event).unwrap();
        conn.execute(
            "UPDATE episodic_memory SET occurred_at = datetime('now', ?) WHERE id = ?",
            params![format!("-{age_secs} seconds"), id],
        )
        .unwrap();
        id
    }

    #[test]
    fn no_candidate_empty_db() {
        let conn = setup();
        let result = find_merge_candidate(&conn, &build_event(), 30).unwrap();
        assert!(result.is_none());
    }

    #[test]
    fn finds_exact_match() {
        let conn = setup();
        let id = insert_aged(&conn, &build_event(), 0);
        let result = find_merge_candidate(&conn, &build_event(), 30).unwrap();
        assert_eq!(result, Some(id));
    }

    #[test]
    fn finds_exact_match_without_a_command() {
        let conn = setup();
        let mut event = build_event();
        event.summary = "Session started".into();
        event.command = None;
        event.exit_code = None;
        event.working_dir = None;
        let id = insert_aged(&conn, &event, 0);
        assert_eq!(find_merge_candidate(&conn, &event, 30).unwrap(), Some(id));
    }

    #[test]
    fn a_difference_in_command_exit_code_or_folder_is_no_match() {
        let conn = setup();
        insert_aged(&conn, &build_event(), 0);

        let mut other_command = build_event();
        other_command.command = Some("cargo build --release".into());
        let mut other_exit = build_event();
        other_exit.exit_code = Some(1);
        let mut other_folder = build_event();
        other_folder.working_dir = Some("/srv".into());
        for event in [other_command, other_exit, other_folder] {
            assert_eq!(find_merge_candidate(&conn, &event, 30).unwrap(), None);
        }
    }

    #[test]
    fn time_window_excludes_old() {
        let conn = setup();
        let id = insert_aged(&conn, &build_event(), 60);
        assert_eq!(find_merge_candidate(&conn, &build_event(), 30).unwrap(), None);
        assert_eq!(
            find_merge_candidate(&conn, &build_event(), 600).unwrap(),
            Some(id)
        );
    }

    #[test]
    fn picks_most_recent_match() {
        let conn = setup();
        insert_aged(&conn, &build_event(), 10);
        let newer = insert_aged(&conn, &build_event(), 5);
        assert_eq!(
            find_merge_candidate(&conn, &build_event(), 30).unwrap(),
            Some(newer)
        );
    }
}
