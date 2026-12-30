use std::process::Command;

/// `man` opens any file whose path it gets, also a private key. So the argument must be
/// a plain name, and not an option.
fn is_page_name(name: &str) -> bool {
    !name.starts_with('-')
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "_.+:@[-".contains(c))
}

pub fn execute(cmd: &str, section: Option<u8>) -> anyhow::Result<String> {
    if !is_page_name(cmd) {
        return Ok(format!("No man page found for '{cmd}'"));
    }
    let mut args = vec![];
    if let Some(s) = section {
        args.push(s.to_string());
    }
    args.push(cmd.to_string());

    let output = Command::new("man")
        .args(&args)
        .env("MANPAGER", "cat")
        .env("COLUMNS", "80")
        .output()?;

    if !output.status.success() {
        return Ok(format!("No man page found for '{cmd}'"));
    }

    let text = String::from_utf8_lossy(&output.stdout);
    let truncated = crate::util::truncate(&text, 4000);
    Ok(format!("[OS: {}] {}", std::env::consts::OS, truncated))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_man_page_ls() {
        let result = execute("ls", None).unwrap();
        assert!(result.contains("ls") || result.contains("No man page"));
    }

    #[test]
    fn test_man_page_nonexistent() {
        let result = execute("nonexistent_command_xyz_12345", None).unwrap();
        assert!(result.contains("No man page found"));
    }

    #[test]
    fn test_man_page_opens_no_file_and_takes_no_option() {
        let file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(file.path(), "a line of the key").unwrap();
        for name in [file.path().to_str().unwrap(), "../key", "-k", "--help"] {
            let result = execute(name, None).unwrap();
            assert!(result.contains("No man page found"), "{result}");
        }
        for name in ["ls", "git-commit", "g++", "perl5.34", "File::Temp", "["] {
            assert!(is_page_name(name), "{name}");
        }
    }

    #[test]
    fn test_man_page_with_section() {
        let result = execute("ls", Some(1)).unwrap();
        assert!(!result.is_empty());
    }
}
