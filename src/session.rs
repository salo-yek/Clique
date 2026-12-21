//! Saving, loading and exporting conversations.

use crate::message::{Message, Role};
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Serialize, Deserialize)]
pub struct Saved {
    pub version: u32,
    pub model: Option<String>,
    pub saved_at: String,
    pub cwd: Option<String>,
    pub messages: Vec<Message>,
}

pub fn dir() -> PathBuf {
    crate::config::data_dir().join("sessions")
}

fn sanitize(name: &str) -> String {
    let s: String = name
        .trim()
        .chars()
        .map(|c| {
            if c.is_alphanumeric() || c == '-' || c == '_' || c == '.' {
                c
            } else {
                '-'
            }
        })
        .collect();
    let s = s.trim_matches('.').to_string();
    if s.is_empty() {
        "session".into()
    } else {
        s
    }
}

pub fn save(
    name: &str,
    model: Option<String>,
    cwd: &std::path::Path,
    messages: &[Message],
) -> Result<PathBuf> {
    let d = dir();
    std::fs::create_dir_all(&d)?;
    let path = d.join(format!("{}.json", sanitize(name)));
    let s = Saved {
        version: 1,
        model,
        saved_at: crate::tools::fs::today(),
        cwd: Some(cwd.display().to_string()),
        messages: messages.to_vec(),
    };
    std::fs::write(&path, serde_json::to_string(&s)?)?;
    Ok(path)
}

pub fn load(name: &str) -> Result<Saved> {
    let path = dir().join(format!("{}.json", sanitize(name)));
    let text =
        std::fs::read_to_string(&path).with_context(|| format!("no session named '{name}'"))?;
    Ok(serde_json::from_str(&text)?)
}

/// (name, saved_at, first user message preview), newest first.
pub fn list() -> Vec<(String, String, String)> {
    let Ok(rd) = std::fs::read_dir(dir()) else {
        return Vec::new();
    };
    let mut v: Vec<(std::time::SystemTime, String, String, String)> = rd
        .flatten()
        .filter(|e| e.path().extension().map(|x| x == "json").unwrap_or(false))
        .filter_map(|e| {
            let name = e.path().file_stem()?.to_string_lossy().into_owned();
            let mtime = e.metadata().ok()?.modified().ok()?;
            let s: Saved = serde_json::from_str(&std::fs::read_to_string(e.path()).ok()?).ok()?;
            let preview = s
                .messages
                .iter()
                .find(|m| m.role == Role::User)
                .map(|m| {
                    m.content
                        .lines()
                        .next()
                        .unwrap_or("")
                        .chars()
                        .take(60)
                        .collect()
                })
                .unwrap_or_default();
            Some((mtime, name, s.saved_at, preview))
        })
        .collect();
    v.sort_by_key(|e| std::cmp::Reverse(e.0));
    v.into_iter().map(|(_, n, d, p)| (n, d, p)).collect()
}

pub fn to_markdown(messages: &[Message], model: Option<&str>) -> String {
    let mut s = format!(
        "# Clique conversation\n\n_{}{}_\n\n",
        crate::tools::fs::today(),
        model.map(|m| format!(" · {m}")).unwrap_or_default()
    );
    for m in messages {
        match m.role {
            Role::User => s.push_str(&format!("## You\n\n{}\n\n", m.content)),
            Role::Assistant => {
                if !m.content.trim().is_empty() {
                    s.push_str(&format!("## Assistant\n\n{}\n\n", m.content));
                }
                for c in &m.tool_calls {
                    s.push_str(&format!("> **tool** `{}` `{}`\n\n", c.name, c.arguments));
                }
            }
            Role::Tool => {
                let body: String = m.content.chars().take(2000).collect();
                s.push_str(&format!(
                    "<details><summary>{} result</summary>\n\n```\n{}\n```\n</details>\n\n",
                    m.tool_name.as_deref().unwrap_or("tool"),
                    body
                ));
            }
            Role::System => {}
        }
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitizes_names() {
        assert_eq!(sanitize("../../etc/passwd"), "-..-etc-passwd");
        assert_eq!(sanitize("my chat"), "my-chat");
        assert_eq!(sanitize(""), "session");
    }
}
