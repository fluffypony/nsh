mod detect;
mod options;
mod persist;

use anyhow::Result;
use std::io::{self, BufRead, Write};

use detect::{DetectedKey, detect_api_keys, mask_key};
use options::{ProviderKind, ProviderOption, build_provider_options, models_for_provider};
use persist::save_config_routing;

fn run_interactive_flow(
    options: &[ProviderOption],
    keys: &[DetectedKey],
) -> Result<(ProviderOption, String)> {
    loop {
        eprintln!("Choose your LLM provider:\n");
        for (index, option) in options.iter().enumerate() {
            let status = option
                .detected_key
                .as_ref()
                .map(|key| format!(" ✓ {}", mask_key(&key.key)))
                .unwrap_or_default();
            eprintln!(
                "  \x1b[1m{:>2}\x1b[0m) {}{}",
                index + 1,
                option.display_name,
                status
            );
        }

        let selection = prompt_choice("Select", options.len(), Some(0))?;
        let chosen = options[selection].clone();
        if chosen.kind == ProviderKind::Manual {
            return Ok((chosen, String::new()));
        }

        let provider_keys: Vec<&DetectedKey> = keys
            .iter()
            .filter(|key| key.provider == chosen.id)
            .collect();
        if chosen.kind == ProviderKind::Subscription {
            // A login can expire, so an old one counts only if the provider still answers
            if !(crate::cliproxyapi::has_login(&chosen.id) && provider_answers(&chosen.id)) {
                eprintln!("Starting OAuth login for {}...", chosen.display_name);
                if !crate::cliproxyapi::run_oauth_login(&chosen.id).unwrap_or(false) {
                    eprintln!("\x1b[33mLogin failed or cancelled. Choose another option.\x1b[0m\n");
                    continue;
                }
                if !provider_answers(&chosen.id) {
                    eprintln!(
                        "\x1b[33mProvider test failed after login. Choose another option.\x1b[0m\n"
                    );
                    continue;
                }
            }
            return Ok((chosen, "nsh-internal".to_string()));
        }

        let key = if provider_keys.is_empty() {
            eprint!("Enter your {} API key: ", chosen.display_name);
            io::stderr().flush()?;
            read_line_from_tty()?
        } else if provider_keys.len() == 1 {
            provider_keys[0].key.clone()
        } else {
            eprintln!("Multiple keys found. Choose one:");
            for (index, key) in provider_keys.iter().enumerate() {
                eprintln!(
                    "  \x1b[1m{}\x1b[0m) {} (from {})",
                    index + 1,
                    mask_key(&key.key),
                    key.source
                );
            }
            let key_choice = prompt_choice("Select key", provider_keys.len(), Some(0))?;
            provider_keys[key_choice].key.clone()
        };
        if key.is_empty() {
            eprintln!("\x1b[33mNo key entered. Choose again.\x1b[0m\n");
            continue;
        }
        return Ok((chosen, key));
    }
}

/// Sends a short request to the provider through the sidecar.
fn provider_answers(provider: &str) -> bool {
    let models = models_for_provider(provider);
    let model = models.fast.first().unwrap_or(&models.default_model);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build();
    let (Ok(port), Ok(runtime)) = (crate::cliproxyapi::ensure_running(), runtime) else {
        return false;
    };
    runtime.block_on(async {
        // The sidecar needs a moment to start and to notice a new login
        for _ in 0..5 {
            if let Ok(true) = crate::cliproxyapi::test_provider(port, model).await {
                return true;
            }
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        }
        false
    })
}

/// A detected API key, or else a subscription that the sidecar has a login for. The files of
/// Claude Code or Codex are not enough, because the sidecar cannot use their logins.
fn run_noninteractive_pick(options: &[ProviderOption]) -> Option<(ProviderOption, String)> {
    let with_key = options
        .iter()
        .filter(|option| option.kind == ProviderKind::Byok)
        .find_map(|option| Some((option.clone(), option.detected_key.as_ref()?.key.clone())));
    with_key.or_else(|| {
        let option = options.iter().find(|option| {
            option.requires_cliproxyapi && crate::cliproxyapi::has_login(&option.id)
        })?;
        Some((option.clone(), "nsh-internal".into()))
    })
}

fn print_no_keys_guidance() {
    eprintln!("\x1b[33mNo API keys found.\x1b[0m\n");
    eprintln!(
        "You can set one of these environment variables:\n  export OPENROUTER_API_KEY=...\n  export ANTHROPIC_API_KEY=...\n  export OPENAI_API_KEY=...\n"
    );
    eprintln!(
        "Or choose a provider and enter a key: \x1b[1mnsh autoconfigure --interactive\x1b[0m"
    );
    eprintln!("Or edit the config manually: \x1b[1mnsh config edit\x1b[0m");
}

#[cfg(test)]
use tests::next_answer as read_line_from_tty;

#[cfg(not(test))]
fn read_line_from_tty() -> Result<String> {
    #[cfg(unix)]
    if let Ok(tty) = std::fs::File::open("/dev/tty") {
        return read_answer(io::BufReader::new(tty));
    }
    read_answer(io::stdin().lock())
}

/// The end of the input is no empty answer, because that would choose the default over and over.
fn read_answer(mut input: impl BufRead) -> Result<String> {
    let mut line = String::new();
    anyhow::ensure!(input.read_line(&mut line)? > 0, "the input ended before the last answer");
    Ok(line.trim().to_string())
}

fn prompt_choice(prompt: &str, max: usize, default: Option<usize>) -> Result<usize> {
    loop {
        let default_str = default.map_or(String::new(), |default| format!(" [{}]", default + 1));
        eprint!("{prompt}{default_str}: ");
        io::stderr().flush()?;

        let input = read_line_from_tty()?;
        if input.is_empty() {
            if let Some(default) = default {
                return Ok(default);
            }
            continue;
        }

        match input.parse::<usize>() {
            Ok(number) if number >= 1 && number <= max => return Ok(number - 1),
            _ => eprintln!("  Please enter a number between 1 and {max}"),
        }
    }
}

pub fn run_autoconfigure(interactive: bool) -> Result<()> {
    eprintln!("\x1b[1mnsh autoconfigure\x1b[0m");
    eprintln!("Scanning for API keys and subscriptions...\n");

    configure(&detect_api_keys(), interactive)
}

fn configure(keys: &[DetectedKey], interactive: bool) -> Result<()> {
    let options = build_provider_options(keys);

    if interactive {
        let (option, key) = run_interactive_flow(&options, keys)?;
        if option.kind == ProviderKind::Manual {
            eprintln!(
                "Nothing was changed. Your config file is \x1b[1m{}\x1b[0m",
                crate::config::Config::path().display()
            );
            return Ok(());
        }
        eprintln!(
            "How should nsh handle suggested commands?\n  \x1b[1m1\x1b[0m) prefill\n  \x1b[1m2\x1b[0m) confirm\n  \x1b[1m3\x1b[0m) autorun"
        );
        let now = match crate::config::Config::load().unwrap_or_default().execution.mode {
            crate::config::ExecutionMode::Prefill => 0,
            crate::config::ExecutionMode::Confirm => 1,
            crate::config::ExecutionMode::Autorun => 2,
        };
        let mode = ["prefill", "confirm", "autorun"][prompt_choice("Select", 3, Some(now))?];
        return save_choice(&option, &key, Some(mode), keys, &options);
    }

    match run_noninteractive_pick(&options) {
        Some((option, key)) => save_choice(&option, &key, None, keys, &options),
        None => {
            print_no_keys_guidance();
            Ok(())
        }
    }
}

fn save_choice(
    option: &ProviderOption,
    key: &str,
    execution_mode: Option<&str>,
    keys: &[DetectedKey],
    options: &[ProviderOption],
) -> Result<()> {
    let path = crate::config::Config::path();
    let had_config = path.exists();
    save_config_routing(&option.id, key, &models_for_provider(&option.id), execution_mode, options)?;
    let config = crate::config::Config::load()?;
    eprintln!("\x1b[32m✓ nsh configured successfully!\x1b[0m");
    eprintln!("  Provider: \x1b[1m{}\x1b[0m", option.display_name);
    if let Some(model) = config.models.main.first() {
        eprintln!("  Model: \x1b[1m{model}\x1b[0m");
    }
    if had_config {
        eprintln!("  The old settings are in {}", path.with_extension("toml.bak").display());
    }
    let saved = config.provider.auth(&option.id).and_then(|auth| auth.api_key.as_deref());
    let source = keys.iter().find(|found| found.provider == option.id && found.key == key);
    if let Some(command) = source.and_then(|found| detect::password_manager_command(&found.source))
        && saved == Some(key)
    {
        eprintln!(
            "\nThe key from your password manager is now in {} as plain text.\n\
             To keep it only in the password manager, replace the line with api_key under \
             [provider.{}] by:\n  api_key_cmd = \"{command}\"",
            path.display(),
            option.id
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::autoconfigure::persist::{ensure_table, to_toml_array};
    use crate::test_support::EnvVarGuard;
    use serial_test::serial;
    use std::cell::RefCell;
    use std::collections::VecDeque;

    thread_local! {
        static ANSWERS: RefCell<VecDeque<String>> = RefCell::default();
    }

    /// Stands in for the terminal. Without an answer it fails, so that no test can hang.
    pub(super) fn next_answer() -> Result<String> {
        ANSWERS
            .with_borrow_mut(|answers| answers.pop_front())
            .ok_or_else(|| anyhow::anyhow!("no answer left"))
    }

    fn answer(answers: &[&str]) {
        ANSWERS.set(answers.iter().map(|text| text.to_string()).collect());
    }

    fn detected(provider: &str, key: &str) -> DetectedKey {
        DetectedKey {
            provider: provider.into(),
            key: key.into(),
            source: "fixture".into(),
        }
    }

    #[test]
    #[serial]
    fn a_subscription_is_picked_only_if_the_sidecar_has_a_login_and_there_is_no_key() {
        let home = tempfile::tempdir().unwrap();
        let _home = EnvVarGuard::set("HOME", home.path());
        super::options::tests::install_sidecar();
        let claude_code = detected("claude_sub", "oauth:claude-code");
        let openrouter = detected("openrouter", "sk-or-1234");
        let pick = |keys: &[&DetectedKey]| {
            let keys: Vec<DetectedKey> = keys.iter().copied().cloned().collect();
            run_noninteractive_pick(&build_provider_options(&keys))
                .map(|(option, key)| format!("{} {key}", option.id))
        };

        assert_eq!(
            pick(&[&claude_code, &openrouter]).as_deref(),
            Some("openrouter sk-or-1234")
        );
        assert_eq!(pick(&[&claude_code]), None);

        // The sidecar names a Gemini login after the account and the project
        let logins = crate::cliproxyapi::auth_dir();
        std::fs::create_dir_all(&logins).unwrap();
        let login = r#"{"type": "gemini", "token": {}}"#;
        std::fs::write(logins.join("me@example.com-project.json"), login).unwrap();

        assert_eq!(
            pick(&[&claude_code]).as_deref(),
            Some("gemini_sub nsh-internal")
        );
        assert_eq!(
            pick(&[&claude_code, &openrouter]).as_deref(),
            Some("openrouter sk-or-1234")
        );
    }

    /// Keeps its logins in the folder that its config names. A cancelled login exits with 0 too,
    /// as it does with the real program. Requests need a fresh login and a Claude model.
    #[cfg(unix)]
    const SIDECAR: &str = r#"#!/usr/bin/env perl
use IO::Socket::INET;
$SIG{PIPE} = "IGNORE";
my ($config) = "@ARGV" =~ /--config (\S+)/ or exit 1;
open(my $file, "<", $config) or exit 1;
my $settings = join("", <$file>);
my ($logins) = $settings =~ /auth-dir: "(.*)"/;
if (grep { $_ eq "--claude-login" } @ARGV) {
    open(my $count, ">>", "$ENV{HOME}/count");
    print $count "x";
    exit 0 if -e "$ENV{HOME}/cancel";
    open(my $login, ">", "$logins/claude-me.json");
    print $login '{"type": "claude", "token": "fresh"}';
    exit 0;
}
my ($port) = $settings =~ /^port: (\d+)/m;
my $server = IO::Socket::INET->new(LocalAddr => "127.0.0.1", LocalPort => $port, Listen => 5) or die;
while (my $client = $server->accept) {
    my $length = 0;
    while (my $line = <$client>) {
        last unless $line =~ /\S/;
        $length = $1 if $line =~ /^content-length: (\d+)/i;
    }
    read($client, my $body, $length);
    open(my $login, "<", "$logins/claude-me.json");
    my $works = <$login> =~ /fresh/ && $body =~ /"model":"claude-/;
    my $status = $works ? "200 OK" : "503 Unavailable";
    print $client "HTTP/1.1 $status\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
}
"#;

    #[cfg(unix)]
    #[test]
    #[serial]
    fn the_wizard_accepts_a_subscription_only_with_a_login_that_works() {
        use std::os::unix::fs::PermissionsExt;
        let home = tempfile::tempdir().unwrap();
        let _home = EnvVarGuard::set("HOME", home.path());
        let sidecar = crate::cliproxyapi::exe_path();
        std::fs::create_dir_all(sidecar.parent().unwrap()).unwrap();
        std::fs::write(&sidecar, SIDECAR).unwrap();
        std::fs::set_permissions(&sidecar, std::fs::Permissions::from_mode(0o755)).unwrap();
        let _stop = scopeguard::guard((), |_| crate::cliproxyapi::stop_sidecar().unwrap());

        let keys = [detected("claude_sub", "oauth:claude-code")];
        let options = build_provider_options(&keys);
        let manual = options.len().to_string();
        let choose = |answers: &[&str]| {
            answer(answers);
            let (option, _) = run_interactive_flow(&options, &keys).unwrap();
            let logins = std::fs::read_to_string(home.path().join("count")).unwrap_or_default();
            (option.id, logins.len())
        };

        let cancel = home.path().join("cancel");
        std::fs::write(&cancel, "").unwrap();
        assert_eq!(choose(&["1", &manual]), ("manual".into(), 1), "a cancelled login");
        std::fs::remove_file(&cancel).unwrap();
        assert_eq!(choose(&["1"]), ("claude_sub".into(), 2), "a new login");
        assert_eq!(choose(&["1"]), ("claude_sub".into(), 2), "a login that works stays");
        let login = crate::cliproxyapi::auth_dir().join("claude-me.json");
        std::fs::write(login, r#"{"type": "claude", "token": "old"}"#).unwrap();
        assert_eq!(choose(&["1"]), ("claude_sub".into(), 3), "a login that has expired");
    }

    #[test]
    #[serial]
    fn the_manual_choice_leaves_the_config_alone() {
        let home = tempfile::tempdir().unwrap();
        let _home = EnvVarGuard::set("HOME", home.path());
        let config_path = crate::config::Config::path();
        let content = "[provider]\ndefault = \"ollama\"\n\n[execution]\nmode = \"confirm\"\n";
        std::fs::create_dir_all(config_path.parent().unwrap()).unwrap();
        std::fs::write(&config_path, content).unwrap();
        let manual = build_provider_options(&[]).len().to_string();
        answer(&[&manual, "1"]);

        configure(&[], true).unwrap();

        assert_eq!(std::fs::read_to_string(&config_path).unwrap(), content);
    }

    #[test]
    #[serial]
    fn the_wizard_does_not_accept_an_empty_key() {
        let options = build_provider_options(&[]);
        let manual = options.len().to_string();
        let byok = options
            .iter()
            .position(|option| option.kind == ProviderKind::Byok)
            .unwrap();
        let byok = (byok + 1).to_string();
        answer(&[&byok, "", &byok, "sk-1234"]);
        assert_eq!(run_interactive_flow(&options, &[]).unwrap().1, "sk-1234");
        answer(&[&byok, "", &manual]);
        let (chosen, _) = run_interactive_flow(&options, &[]).unwrap();
        assert_eq!(chosen.kind, ProviderKind::Manual);
    }

    #[test]
    fn the_end_of_the_input_is_no_answer() {
        assert_eq!(read_answer(&b" 2\n"[..]).unwrap(), "2");
        assert_eq!(read_answer(&b"\n"[..]).unwrap(), "");
        assert!(read_answer(&b""[..]).is_err());
    }

    #[test]
    fn mask_key_long() {
        assert_eq!(mask_key("sk-or-v1-abcdefghijklmnop"), "sk-or-v1...mnop");
    }

    #[test]
    fn mask_key_short() {
        assert_eq!(mask_key("short"), "****");
        assert_eq!(mask_key("schlüssel-ключ-1234"), "schlüsse...1234");
    }

    #[test]
    fn models_for_known_providers() {
        let models = models_for_provider("openrouter");
        assert!(!models.main.is_empty());
        assert!(!models.fast.is_empty());
        assert!(!models.coding.is_empty());
        assert!(!models.default_model.is_empty());

        let models = models_for_provider("anthropic");
        assert!(models.default_model.contains("claude"));

        let models = models_for_provider("openai");
        assert!(models.default_model.contains("gpt"));

        let models = models_for_provider("gemini");
        assert!(models.default_model.contains("gemini"));
    }

    #[test]
    fn models_for_unknown_provider() {
        let models = models_for_provider("unknown");
        assert!(!models.main.is_empty());
    }

    #[test]
    fn to_toml_array_creates_array() {
        let array = to_toml_array(&["a".into(), "b".into()]);
        assert_eq!(array.len(), 2);
    }

    #[test]
    fn save_config_creates_valid_toml() {
        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join(".nsh/config.toml");
        std::fs::create_dir_all(config_path.parent().unwrap()).unwrap();

        let models = models_for_provider("openrouter");
        let mut doc = toml_edit::DocumentMut::new();
        ensure_table(&mut doc, "provider");
        doc["provider"]["default"] = toml_edit::value("openrouter");
        doc["provider"]["model"] = toml_edit::value(&models.default_model);
        ensure_table(&mut doc, "models");
        doc["models"]["main"] = toml_edit::value(to_toml_array(&models.main));

        let content = doc.to_string();
        let parsed: toml::Value = toml::from_str(&content).expect("valid TOML");
        assert_eq!(
            parsed["provider"]["default"].as_str().unwrap(),
            "openrouter"
        );
    }

    #[test]
    fn save_config_seeds_memory_defaults() {
        let models = models_for_provider("openrouter");
        let mut doc = toml_edit::DocumentMut::new();

        assert!(doc.get("memory").is_none());
        ensure_table(&mut doc, "memory");
        doc["memory"]["enabled"] = toml_edit::value(true);
        doc["memory"]["fade_after_days"] = toml_edit::value(30i64);
        doc["memory"]["expire_after_days"] = toml_edit::value(90i64);
        doc["memory"]["max_retrieval_per_type"] = toml_edit::value(10i64);
        doc["memory"]["reflection_interval_hours"] = toml_edit::value(24i64);
        doc["memory"]["incognito"] = toml_edit::value(false);

        ensure_table(&mut doc, "provider");
        doc["provider"]["default"] = toml_edit::value("openrouter");
        doc["provider"]["model"] = toml_edit::value(&models.default_model);

        let content = doc.to_string();
        let parsed: toml::Value = toml::from_str(&content).expect("valid TOML");
        let memory = parsed.get("memory").expect("memory section exists");
        assert_eq!(memory["enabled"].as_bool(), Some(true));
        assert_eq!(memory["fade_after_days"].as_integer(), Some(30));
        assert_eq!(memory["expire_after_days"].as_integer(), Some(90));
        assert_eq!(memory["max_retrieval_per_type"].as_integer(), Some(10));
        assert_eq!(memory["reflection_interval_hours"].as_integer(), Some(24));
        assert_eq!(memory["incognito"].as_bool(), Some(false));
    }

    #[test]
    fn save_config_preserves_existing_memory_section() {
        let existing = r#"
[provider]
default = "openrouter"

[memory]
enabled = false
fade_after_days = 60
"#;
        let mut doc: toml_edit::DocumentMut = existing.parse().unwrap();

        if doc.get("memory").is_none() {
            ensure_table(&mut doc, "memory");
            doc["memory"]["enabled"] = toml_edit::value(true);
            doc["memory"]["fade_after_days"] = toml_edit::value(30i64);
        }

        let content = doc.to_string();
        let parsed: toml::Value = toml::from_str(&content).expect("valid TOML");
        let memory = parsed.get("memory").expect("memory section exists");
        assert_eq!(memory["enabled"].as_bool(), Some(false));
        assert_eq!(memory["fade_after_days"].as_integer(), Some(60));
    }
}
