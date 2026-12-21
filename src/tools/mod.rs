//! Agent tools.

pub mod calc;
pub mod fs;
pub mod image;
pub mod shell;
pub mod web;

use crate::message::Image;
use crate::providers::ToolSpec;
use serde_json::{json, Value};
use std::path::{Component, Path, PathBuf};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Category {
    Read,
    Write,
    Delete,
    Shell,
    Network,
    System,
    Compute,
}

impl Category {
    pub fn name(self) -> &'static str {
        match self {
            Category::Read => "read",
            Category::Write => "write",
            Category::Delete => "delete",
            Category::Shell => "shell",
            Category::Network => "network",
            Category::System => "system",
            Category::Compute => "compute",
        }
    }
}

pub struct ToolDef {
    pub name: &'static str,
    pub summary: &'static str,
    pub description: &'static str,
    pub category: Category,
    pub params: fn() -> Value,
}

fn obj(props: Value, required: &[&str]) -> Value {
    json!({"type": "object", "properties": props, "required": required})
}

pub fn all() -> &'static [ToolDef] {
    &TOOLS
}

static TOOLS: [ToolDef; 15] = [
    ToolDef {
        name: "read_file",
        summary: "read a text file (optionally a line range)",
        description: "Read a UTF-8 text file. Returns the content with its line range. Use offset/limit for large files.",
        category: Category::Read,
        params: || obj(json!({
            "path": {"type": "string", "description": "File path, relative to the working directory or absolute"},
            "offset": {"type": "integer", "description": "1-based first line to read (default 1)"},
            "limit": {"type": "integer", "description": "Maximum number of lines (default 2000)"}
        }), &["path"]),
    },
    ToolDef {
        name: "write_file",
        summary: "create or overwrite a file",
        description: "Create or overwrite a file with the given content. Parent directories are created. Prefer edit_file for changes to existing files.",
        category: Category::Write,
        params: || obj(json!({
            "path": {"type": "string", "description": "File path"},
            "content": {"type": "string", "description": "Full file content"}
        }), &["path", "content"]),
    },
    ToolDef {
        name: "edit_file",
        summary: "replace exact text in a file",
        description: "Replace an exact snippet in a file. old_string must match exactly once (include surrounding lines to make it unique) unless replace_all is true.",
        category: Category::Write,
        params: || obj(json!({
            "path": {"type": "string"},
            "old_string": {"type": "string", "description": "Exact text to replace"},
            "new_string": {"type": "string", "description": "Replacement text"},
            "replace_all": {"type": "boolean", "description": "Replace every occurrence (default false)"}
        }), &["path", "old_string", "new_string"]),
    },
    ToolDef {
        name: "delete_file",
        summary: "delete a file or empty directory",
        description: "Delete a single file or an empty directory.",
        category: Category::Delete,
        params: || obj(json!({"path": {"type": "string"}}), &["path"]),
    },
    ToolDef {
        name: "list_directory",
        summary: "list a directory (optionally recursive)",
        description: "List files and folders. depth 1 lists the folder itself; up to 4 recurses (skipping .git, node_modules, target and similar).",
        category: Category::Read,
        params: || obj(json!({
            "path": {"type": "string", "description": "Directory (default: working directory)"},
            "depth": {"type": "integer", "description": "1-4, default 1"}
        }), &[]),
    },
    ToolDef {
        name: "find_files",
        summary: "find files by glob pattern",
        description: "Find files matching a glob such as **/*.rs or src/**/test_*.py.",
        category: Category::Read,
        params: || obj(json!({
            "pattern": {"type": "string", "description": "Glob pattern"},
            "path": {"type": "string", "description": "Base directory (default: working directory)"}
        }), &["pattern"]),
    },
    ToolDef {
        name: "search_files",
        summary: "regex search across files (grep)",
        description: "Search file contents with a regular expression. Returns matching lines with file and line number.",
        category: Category::Read,
        params: || obj(json!({
            "pattern": {"type": "string", "description": "Regular expression"},
            "path": {"type": "string", "description": "File or directory (default: working directory)"},
            "glob": {"type": "string", "description": "Only search files matching this glob, e.g. *.ts"},
            "ignore_case": {"type": "boolean"}
        }), &["pattern"]),
    },
    ToolDef {
        name: "path_info",
        summary: "check whether a path exists, size and dates",
        description: "Report whether a path exists, its type, size and modification time.",
        category: Category::Read,
        params: || obj(json!({"path": {"type": "string"}}), &["path"]),
    },
    ToolDef {
        name: "execute_shell",
        summary: "run a shell command",
        description: "Run a command in the system shell (bash/sh on Unix, cmd on Windows) in the working directory. Returns exit code, stdout and stderr.",
        category: Category::Shell,
        params: || obj(json!({
            "command": {"type": "string"},
            "timeout_secs": {"type": "integer", "description": "Default 120, max 900"}
        }), &["command"]),
    },
    ToolDef {
        name: "search_web",
        summary: "search the web",
        description: "Search the web. Returns titles, URLs and snippets. Follow up with fetch_url to read a page.",
        category: Category::Network,
        params: || obj(json!({
            "query": {"type": "string"},
            "count": {"type": "integer", "description": "Number of results, default 6, max 10"}
        }), &["query"]),
    },
    ToolDef {
        name: "fetch_url",
        summary: "download a web page as readable text",
        description: "Fetch an http(s) URL and return its readable text (HTML is converted to text).",
        category: Category::Network,
        params: || obj(json!({
            "url": {"type": "string"},
            "max_chars": {"type": "integer", "description": "Default 20000"}
        }), &["url"]),
    },
    ToolDef {
        name: "view_image",
        summary: "look at an image file (vision models)",
        description: "Load an image file so you can see it. The image is attached to the conversation after this call.",
        category: Category::Read,
        params: || obj(json!({"path": {"type": "string"}}), &["path"]),
    },
    ToolDef {
        name: "calculate",
        summary: "evaluate a math expression",
        description: "Evaluate a math expression: + - * / % ^, parentheses, sqrt abs sin cos tan asin acos atan ln log log2 exp floor ceil round min max pow, constants pi e.",
        category: Category::Compute,
        params: || obj(json!({"expression": {"type": "string"}}), &["expression"]),
    },
    ToolDef {
        name: "system_info",
        summary: "OS, architecture, shell, working directory",
        description: "Describe the host system: OS, architecture, CPU count, shell, user, working directory.",
        category: Category::System,
        params: || obj(json!({}), &[]),
    },
    ToolDef {
        name: "get_env",
        summary: "read an environment variable (secrets redacted)",
        description: "Read an environment variable. Values of variables that look like secrets are redacted.",
        category: Category::System,
        params: || obj(json!({"name": {"type": "string"}}), &["name"]),
    },
];

/// Friendly label for a tool id, the way Claude Code and Codex name their tools.
pub fn display_name(name: &str) -> Option<&'static str> {
    Some(match name {
        "read_file" => "Read",
        "write_file" => "Write",
        "edit_file" => "Update",
        "delete_file" => "Delete",
        "list_directory" => "List",
        "find_files" => "Find",
        "search_files" => "Search",
        "path_info" => "Info",
        "execute_shell" => "Bash",
        "search_web" => "WebSearch",
        "fetch_url" => "Fetch",
        "view_image" => "View",
        "calculate" => "Calc",
        "system_info" => "System",
        "get_env" => "Env",
        _ => return None,
    })
}

pub fn find(name: &str) -> Option<&'static ToolDef> {
    TOOLS.iter().find(|t| t.name == name)
}

pub fn specs() -> Vec<ToolSpec> {
    TOOLS
        .iter()
        .map(|t| ToolSpec {
            name: t.name.into(),
            description: t.description.into(),
            parameters: (t.params)(),
        })
        .collect()
}

pub struct Ctx {
    pub cwd: PathBuf,
    pub client: reqwest::Client,
    pub searxng_url: Option<String>,
    pub brave_key: Option<String>,
    pub tavily_key: Option<String>,
    pub show_output: bool,
}

pub struct Output {
    pub ok: bool,
    /// What the model sees.
    pub content: String,
    /// One-line result for the UI.
    pub summary: String,
    pub image: Option<Image>,
}

impl Output {
    pub fn ok(content: impl Into<String>, summary: impl Into<String>) -> Self {
        Self {
            ok: true,
            content: content.into(),
            summary: summary.into(),
            image: None,
        }
    }
    pub fn err(msg: impl Into<String>) -> Self {
        let m = msg.into();
        Self {
            ok: false,
            content: format!("Error: {m}"),
            summary: m,
            image: None,
        }
    }
}

pub fn arg_str<'a>(args: &'a Value, key: &str) -> Option<&'a str> {
    args.get(key).and_then(|v| v.as_str())
}

pub fn arg_u64(args: &Value, key: &str) -> Option<u64> {
    args.get(key).and_then(|v| {
        v.as_u64()
            .or_else(|| v.as_str().and_then(|s| s.trim().parse().ok()))
    })
}

pub fn arg_bool(args: &Value, key: &str) -> bool {
    args.get(key)
        .map(|v| v.as_bool().unwrap_or_else(|| v.as_str() == Some("true")))
        .unwrap_or(false)
}

pub async fn execute(name: &str, args: &Value, ctx: &Ctx) -> Output {
    if let Some(raw) = args.get("_raw") {
        return Output::err(format!("arguments were not valid JSON: {}", raw));
    }
    match name {
        "read_file" => fs::read_file(args, ctx),
        "write_file" => fs::write_file(args, ctx),
        "edit_file" => fs::edit_file(args, ctx),
        "delete_file" => fs::delete_file(args, ctx),
        "list_directory" => fs::list_directory(args, ctx),
        "find_files" => fs::find_files(args, ctx),
        "search_files" => fs::search_files(args, ctx),
        "path_info" => fs::path_info(args, ctx),
        "view_image" => image::view_image(args, ctx),
        "execute_shell" => shell::execute(args, ctx).await,
        "search_web" => web::search(args, ctx).await,
        "fetch_url" => web::fetch(args, ctx).await,
        "calculate" => match arg_str(args, "expression") {
            Some(e) => match calc::eval(e) {
                Ok(v) => {
                    let s = calc::format(v);
                    Output::ok(format!("{e} = {s}"), format!("= {s}"))
                }
                Err(err) => Output::err(err),
            },
            None => Output::err("missing 'expression'"),
        },
        "system_info" => fs::system_info(ctx),
        "get_env" => fs::get_env(args),
        other => Output::err(format!("unknown tool '{other}'")),
    }
}

// ── paths ────────────────────────────────────────────────────────────────────

pub fn expand_home(p: &str) -> PathBuf {
    if p == "~" {
        return dirs::home_dir().unwrap_or_else(|| PathBuf::from(p));
    }
    if let Some(rest) = p.strip_prefix("~/").or_else(|| p.strip_prefix("~\\")) {
        if let Some(h) = dirs::home_dir() {
            return h.join(rest);
        }
    }
    PathBuf::from(p)
}

/// Lexically normalize (`a/./b/../c` → `a/c`) without touching the filesystem.
pub fn normalize(p: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for c in p.components() {
        match c {
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    out.push("..");
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

pub fn resolve(cwd: &Path, p: &str) -> PathBuf {
    let p = expand_home(p.trim());
    let abs = if p.is_absolute() { p } else { cwd.join(p) };
    normalize(&abs)
}

/// Resolve symlinks of the longest existing ancestor so `cwd/link -> /etc` counts as outside.
fn real(p: &Path) -> PathBuf {
    let mut existing = p.to_path_buf();
    let mut rest = Vec::new();
    while !existing.exists() {
        match existing.file_name() {
            Some(n) => rest.push(n.to_os_string()),
            None => break,
        }
        if !existing.pop() {
            break;
        }
    }
    let mut base = std::fs::canonicalize(&existing).unwrap_or(existing);
    for n in rest.into_iter().rev() {
        base.push(n);
    }
    base
}

pub fn is_outside(cwd: &Path, p: &Path) -> bool {
    let c = real(cwd);
    let t = real(p);
    !t.starts_with(&c)
}

/// Paths a call touches, for the outside-working-directory check.
pub fn target_paths(name: &str, args: &Value, cwd: &Path) -> Vec<PathBuf> {
    match name {
        "read_file" | "write_file" | "edit_file" | "delete_file" | "path_info" | "view_image" => {
            arg_str(args, "path")
                .map(|p| vec![resolve(cwd, p)])
                .unwrap_or_default()
        }
        "list_directory" | "find_files" | "search_files" => {
            vec![resolve(cwd, arg_str(args, "path").unwrap_or("."))]
        }
        _ => Vec::new(),
    }
}

pub fn display_path(cwd: &Path, p: &Path) -> String {
    if let Ok(rel) = p.strip_prefix(cwd) {
        let s = rel.display().to_string();
        return if s.is_empty() { ".".into() } else { s };
    }
    if let Some(home) = dirs::home_dir() {
        if let Ok(rel) = p.strip_prefix(&home) {
            return format!("~/{}", rel.display());
        }
    }
    p.display().to_string()
}

/// `~/projects/x` style path for display.
pub fn pretty_path(p: &Path) -> String {
    if let Some(home) = dirs::home_dir() {
        if let Ok(rel) = p.strip_prefix(&home) {
            let s = rel.display().to_string();
            return if s.is_empty() {
                "~".into()
            } else {
                format!("~/{s}")
            };
        }
    }
    p.display().to_string()
}

/// Short description of a call for the UI ("src/main.rs", "$ cargo build", …).
pub fn describe(name: &str, args: &Value, cwd: &Path) -> String {
    let path = |k: &str| arg_str(args, k).map(|p| display_path(cwd, &resolve(cwd, p)));
    let s = match name {
        "execute_shell" => {
            arg_str(args, "command").map(|c| format!("$ {}", c.lines().next().unwrap_or("")))
        }
        "search_web" => arg_str(args, "query").map(|q| format!("\"{q}\"")),
        "fetch_url" => arg_str(args, "url").map(String::from),
        "calculate" => arg_str(args, "expression").map(String::from),
        "get_env" => arg_str(args, "name").map(String::from),
        "find_files" => arg_str(args, "pattern").map(|p| match path("path") {
            Some(base) if base != "." => format!("{p} in {base}"),
            _ => p.to_string(),
        }),
        "search_files" => arg_str(args, "pattern").map(|p| match path("path") {
            Some(base) if base != "." => format!("/{p}/ in {base}"),
            _ => format!("/{p}/"),
        }),
        "list_directory" => Some(path("path").unwrap_or_else(|| ".".into())),
        "read_file" => {
            path("path").map(
                |p| match (arg_u64(args, "offset"), arg_u64(args, "limit")) {
                    (Some(o), Some(l)) => format!("{p}:{o}-{}", o + l.saturating_sub(1)),
                    (Some(o), None) => format!("{p}:{o}-"),
                    _ => p,
                },
            )
        }
        _ => path("path"),
    };
    s.unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_and_detects_outside() {
        let cwd = std::env::temp_dir().join("clique_test_cwd");
        std::fs::create_dir_all(&cwd).unwrap();
        assert!(!is_outside(&cwd, &resolve(&cwd, "a/../b.txt")));
        assert!(is_outside(&cwd, &resolve(&cwd, "../escape.txt")));
        assert_eq!(normalize(Path::new("/a/./b/../c")), PathBuf::from("/a/c"));
    }

    #[test]
    fn every_tool_has_object_schema() {
        for t in all() {
            let p = (t.params)();
            assert_eq!(p["type"], "object", "{}", t.name);
            assert!(crate::permissions::default_for(t.category) != crate::permissions::Perm::Deny);
        }
    }
}
