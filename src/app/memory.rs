use crate::cli::MemoryAction;

use super::daemon_runtime::{global_daemon_payload, optional_global_daemon_payload};

/// A refusal of the daemon is an error, like a daemon that does not answer.
fn ask_daemon(
    request: &crate::daemon::DaemonRequest,
) -> anyhow::Result<Option<serde_json::Value>> {
    optional_global_daemon_payload(request)
}

fn print_json(data: &serde_json::Value) -> anyhow::Result<()> {
    println!("{}", serde_json::to_string_pretty(data)?);
    Ok(())
}

pub(super) fn handle_memory_command(action: MemoryAction) -> anyhow::Result<()> {
    match action {
        MemoryAction::Search {
            query,
            r#type,
            limit,
        } => {
            let request = crate::daemon::DaemonRequest::MemorySearch {
                query,
                memory_type: match r#type {
                    Some(memory_type) => {
                        Some(crate::memory::types::MemoryType::parse(&memory_type)?)
                    }
                    None => None,
                },
                limit,
                caller: crate::daemon::current_caller_context(),
            };
            match ask_daemon(&request)? {
                Some(data) => print_json(&data)?,
                None => println!("No results"),
            }
        }
        MemoryAction::Stats => {
            let request = crate::daemon::DaemonRequest::MemoryStats;
            match ask_daemon(&request)? {
                Some(data) => print_json(&data)?,
                None => eprintln!("nsh: no memory stats available"),
            }
        }
        MemoryAction::Core => {
            let request = crate::daemon::DaemonRequest::MemoryGetCore {
                caller: crate::daemon::current_caller_context(),
            };
            match ask_daemon(&request)? {
                Some(data) => print_json(&data)?,
                None => eprintln!("nsh: no core memory blocks found"),
            }
        }
        MemoryAction::Maintain => {
            eprintln!("Queueing memory decay...");
            ask_daemon(&crate::daemon::DaemonRequest::MemoryRunDecay)?;
            eprintln!("Queueing memory reflection...");
            ask_daemon(&crate::daemon::DaemonRequest::MemoryRunReflection)?;
            eprintln!("Memory maintenance queued.");
        }
        MemoryAction::Bootstrap => {
            eprintln!("Queueing memory bootstrap scan...");
            ask_daemon(&crate::daemon::DaemonRequest::MemoryBootstrapScan)?;
            eprintln!("Bootstrap scan queued.");
        }
        MemoryAction::Clear { r#type } => {
            if let Some(ref memory_type) = r#type {
                let Ok(parsed_type) = crate::memory::types::MemoryType::parse(memory_type) else {
                    anyhow::bail!(
                        "unknown memory type '{memory_type}'. Valid types: episodic, semantic, procedural, resource, knowledge, core"
                    );
                };
                ask_daemon(&crate::daemon::DaemonRequest::MemoryClearByType {
                    memory_type: parsed_type,
                    confirmed: true,
                    caller: crate::daemon::current_caller_context(),
                })?;
                eprintln!("{memory_type} memories cleared.");
            } else {
                ask_daemon(&crate::daemon::DaemonRequest::MemoryClearAll {
                    confirmed: true,
                    caller: crate::daemon::current_caller_context(),
                })?;
                eprintln!("All memories cleared.");
            }
        }
        MemoryAction::Decay => {
            ask_daemon(&crate::daemon::DaemonRequest::MemoryRunDecay)?;
            eprintln!("Memory decay queued.");
        }
        MemoryAction::Reflect => {
            ask_daemon(&crate::daemon::DaemonRequest::MemoryRunReflection)?;
            eprintln!("Memory reflection queued.");
        }
        MemoryAction::Export { format: _ } => {
            let request = crate::daemon::DaemonRequest::MemoryExportAll.in_parts();
            match ask_daemon(&request)? {
                Some(data) => print_json(&data)?,
                None => eprintln!("nsh: no memory data to export"),
            }
        }
        MemoryAction::Telemetry => {
            let request = crate::daemon::DaemonRequest::MemoryStats;
            let telemetry =
                global_daemon_payload::<crate::daemon::MemoryTelemetryPayload>(&request)?;
            println!("{}", serde_json::to_string_pretty(&telemetry)?);
        }
    }
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::daemon::DaemonResponse;

    #[test]
    #[serial_test::serial]
    fn a_refusal_of_the_daemon_is_an_error() {
        for (reply, succeeds) in [
            (DaemonResponse::ok(), true),
            (DaemonResponse::error("database is locked"), false),
        ] {
            let _home = crate::test_support::temp_home();
            let _requests = crate::test_support::fake_global_daemon(reply);
            for (name, action) in [
                ("stats", MemoryAction::Stats),
                ("core", MemoryAction::Core),
                ("maintain", MemoryAction::Maintain),
                ("bootstrap", MemoryAction::Bootstrap),
                ("decay", MemoryAction::Decay),
                ("reflect", MemoryAction::Reflect),
                ("clear", MemoryAction::Clear { r#type: None }),
                ("export", MemoryAction::Export { format: None }),
            ] {
                assert_eq!(handle_memory_command(action).is_ok(), succeeds, "{name}");
            }
        }
    }

    #[test]
    fn clear_refuses_an_unknown_memory_type() {
        let clear = MemoryAction::Clear {
            r#type: Some("facts".into()),
        };
        let error = handle_memory_command(clear).unwrap_err().to_string();
        assert!(error.contains("unknown memory type 'facts'"), "{error}");
    }
}
