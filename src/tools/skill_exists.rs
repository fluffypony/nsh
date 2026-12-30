pub fn execute(input: &serde_json::Value) -> anyhow::Result<String> {
    let name = input["name"].as_str().unwrap_or("");
    if name.is_empty()
        || !name
            .chars()
            .all(|c| c.is_alphanumeric() || c == '_' || c == '-')
    {
        anyhow::bail!(
            "skill_exists: provide a valid skill name (alphanumeric + underscores/hyphens)"
        );
    }
    let skills = crate::skills::load_skills();
    let found = skills.iter().find(|s| s.name == name);
    if let Some(s) = found {
        let base = crate::config::Config::nsh_dir().join("skills");
        let toml = base.join(format!("{name}.toml"));
        let md = base.join(format!("{name}.md"));
        let mut status = format!("Installed: {}", crate::skills::tool_name(s));
        if let Some(ref src) = s.source_dir {
            status.push_str(&format!("\nRepo: {}", src.display()));
        }
        if toml.exists() {
            status.push_str(&format!("\nTOML: {}", toml.display()));
        }
        if md.exists() {
            status.push_str(&format!("\nDocs: {}", md.display()));
        }
        if s.docs.is_some() {
            status
                .push_str("\nType: doc-based skill (instructions loaded from SKILL.md/README.md)");
        }
        Ok(status)
    } else {
        Ok(format!("Not installed: {name}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn test_invalid_name() {
        assert!(execute(&json!({"name":"bad name"})).is_err());
    }

    #[test]
    fn test_empty_name() {
        assert!(execute(&json!({"name":""})).is_err());
    }
}
