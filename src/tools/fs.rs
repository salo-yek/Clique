//! File-system tools.

use super::{arg_bool, arg_str, arg_u64, display_path, resolve, Ctx, Output};
use serde_json::{json, Value};
use std::path::Path;
use std::time::SystemTime;

const MAX_READ_BYTES: u64 = 20 * 1024 * 1024;
const MAX_READ_LINES: usize = 2000;
const MAX_READ_CHARS: usize = 120_000;
const SKIP_DIRS: &[&str] = &[
    ".git",
    "node_modules",
    "target",
    ".venv",
    "venv",
    "__pycache__",
    "dist",
    "build",
    ".next",
    ".idea",
    ".vs",
    "bin",
    "obj",
];

fn is_protected(p: &Path) -> bool {
    // Writing inside .git can corrupt the repository; git itself should do that.
    p.components().any(|c| c.as_os_str() == ".git")
}

pub fn human_size(n: u64) -> String {
    const U: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut v = n as f64;
    let mut i = 0;
    while v >= 1024.0 && i < U.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{n} B")
    } else {
        format!("{v:.1} {}", U[i])
    }
}

fn fmt_time(t: SystemTime) -> String {
    let secs = t
        .duration_since(SystemTime::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    // Civil-from-days (Howard Hinnant), UTC.
    let days = secs.div_euclid(86_400);
    let sod = secs.rem_euclid(86_400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02} UTC",
        sod / 3600,
        (sod % 3600) / 60
    )
}

pub fn today() -> String {
    fmt_time(SystemTime::now())[..10].to_string()
}

fn read_text(path: &Path) -> Result<String, String> {
    let meta = std::fs::metadata(path).map_err(|e| e.to_string())?;
    if meta.is_dir() {
        return Err("is a directory (use list_directory)".into());
    }
    if meta.len() > MAX_READ_BYTES {
        return Err(format!(
            "file is {} — too large to read",
            human_size(meta.len())
        ));
    }
    let bytes = std::fs::read(path).map_err(|e| e.to_string())?;
    if bytes.iter().take(8000).any(|b| *b == 0) {
        return Err("binary file".into());
    }
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

pub fn read_file(args: &Value, ctx: &Ctx) -> Output {
    let Some(p) = arg_str(args, "path") else {
        return Output::err("missing 'path'");
    };
    let path = resolve(&ctx.cwd, p);
    let text = match read_text(&path) {
        Ok(t) => t,
        Err(e) => return Output::err(format!("{}: {e}", display_path(&ctx.cwd, &path))),
    };
    let lines: Vec<&str> = text.lines().collect();
    let total = lines.len();
    let offset = arg_u64(args, "offset").unwrap_or(1).max(1) as usize;
    let limit = arg_u64(args, "limit")
        .map(|l| l as usize)
        .unwrap_or(MAX_READ_LINES)
        .clamp(1, MAX_READ_LINES);
    if offset > total.max(1) {
        return Output::err(format!("offset {offset} is past the end ({total} lines)"));
    }
    let start = offset - 1;
    let mut end = (start + limit).min(total);
    let mut body = String::new();
    for (i, l) in lines[start..end].iter().enumerate() {
        if body.len() + l.len() > MAX_READ_CHARS {
            end = start + i;
            break;
        }
        body.push_str(l);
        body.push('\n');
    }
    let shown = display_path(&ctx.cwd, &path);
    let more = if end < total {
        format!(
            "\n[{} more lines — call again with offset={}]",
            total - end,
            end + 1
        )
    } else {
        String::new()
    };
    let header = if total == 0 {
        format!("{shown} (empty file)\n")
    } else {
        format!("{shown} (lines {}-{} of {total})\n", start + 1, end)
    };
    let summary = if start == 0 && end == total {
        format!("{total} lines · {}", human_size(text.len() as u64))
    } else {
        format!("lines {}-{} of {total}", start + 1, end)
    };
    Output::ok(format!("{header}{body}{more}"), summary)
}

pub fn write_file(args: &Value, ctx: &Ctx) -> Output {
    let (Some(p), Some(content)) = (arg_str(args, "path"), arg_str(args, "content")) else {
        return Output::err("missing 'path' or 'content'");
    };
    let path = resolve(&ctx.cwd, p);
    if is_protected(&path) {
        return Output::err("refusing to write inside .git");
    }
    let existed = path.exists();
    if path.is_dir() {
        return Output::err("path is a directory");
    }
    if let Some(dir) = path.parent() {
        if let Err(e) = std::fs::create_dir_all(dir) {
            return Output::err(e.to_string());
        }
    }
    match std::fs::write(&path, content) {
        Ok(()) => {
            let n = content.lines().count();
            let verb = if existed { "overwrote" } else { "created" };
            Output::ok(
                format!(
                    "{verb} {} ({n} lines, {} bytes)",
                    display_path(&ctx.cwd, &path),
                    content.len()
                ),
                format!("{verb} · {n} lines"),
            )
        }
        Err(e) => Output::err(e.to_string()),
    }
}

pub fn edit_file(args: &Value, ctx: &Ctx) -> Output {
    let (Some(p), Some(old), Some(new)) = (
        arg_str(args, "path"),
        arg_str(args, "old_string"),
        arg_str(args, "new_string"),
    ) else {
        return Output::err("missing 'path', 'old_string' or 'new_string'");
    };
    if old.is_empty() {
        return Output::err("old_string is empty — use write_file to create files");
    }
    let path = resolve(&ctx.cwd, p);
    if is_protected(&path) {
        return Output::err("refusing to edit inside .git");
    }
    let text = match read_text(&path) {
        Ok(t) => t,
        Err(e) => return Output::err(e),
    };
    // Tolerate CRLF files when the model sends LF snippets.
    let crlf = text.contains("\r\n") && !old.contains("\r\n");
    let (old_n, new_n) = if crlf {
        (old.replace('\n', "\r\n"), new.replace('\n', "\r\n"))
    } else {
        (old.to_string(), new.to_string())
    };
    let count = text.matches(&old_n).count();
    if count == 0 {
        return Output::err("old_string not found — read the file again and copy the text exactly");
    }
    let all = arg_bool(args, "replace_all");
    if count > 1 && !all {
        return Output::err(format!(
            "old_string occurs {count} times — add surrounding context or set replace_all"
        ));
    }
    let updated = if all {
        text.replace(&old_n, &new_n)
    } else {
        text.replacen(&old_n, &new_n, 1)
    };
    match std::fs::write(&path, &updated) {
        Ok(()) => {
            let removed = old.lines().count();
            let added = new.lines().count();
            Output::ok(
                format!(
                    "edited {} ({count} replacement{})",
                    display_path(&ctx.cwd, &path),
                    if count == 1 { "" } else { "s" }
                ),
                format!(
                    "+{added} −{removed}{}",
                    if count > 1 {
                        format!(" ×{count}")
                    } else {
                        String::new()
                    }
                ),
            )
        }
        Err(e) => Output::err(e.to_string()),
    }
}

pub fn delete_file(args: &Value, ctx: &Ctx) -> Output {
    let Some(p) = arg_str(args, "path") else {
        return Output::err("missing 'path'");
    };
    let path = resolve(&ctx.cwd, p);
    if is_protected(&path) {
        return Output::err("refusing to delete inside .git");
    }
    if path == ctx.cwd {
        return Output::err("refusing to delete the working directory");
    }
    let meta = match std::fs::symlink_metadata(&path) {
        Ok(m) => m,
        Err(e) => return Output::err(e.to_string()),
    };
    let res = if meta.is_dir() {
        std::fs::remove_dir(&path)
    } else {
        std::fs::remove_file(&path)
    };
    match res {
        Ok(()) => Output::ok(
            format!("deleted {}", display_path(&ctx.cwd, &path)),
            "deleted",
        ),
        Err(e) if meta.is_dir() => {
            Output::err(format!("{e} (only empty directories can be deleted)"))
        }
        Err(e) => Output::err(e.to_string()),
    }
}

pub fn list_directory(args: &Value, ctx: &Ctx) -> Output {
    let path = resolve(&ctx.cwd, arg_str(args, "path").unwrap_or("."));
    let depth = arg_u64(args, "depth").unwrap_or(1).clamp(1, 4) as usize;
    if !path.is_dir() {
        return Output::err(format!(
            "not a directory: {}",
            display_path(&ctx.cwd, &path)
        ));
    }
    let mut lines = Vec::new();
    let (mut files, mut dirs) = (0usize, 0usize);
    fn walk(
        dir: &Path,
        prefix: &str,
        depth: usize,
        lines: &mut Vec<String>,
        files: &mut usize,
        dirs: &mut usize,
    ) {
        let Ok(rd) = std::fs::read_dir(dir) else {
            return;
        };
        let mut entries: Vec<_> = rd.flatten().collect();
        entries.sort_by_key(|e| {
            (
                !e.path().is_dir(),
                e.file_name().to_string_lossy().to_lowercase(),
            )
        });
        for e in entries {
            if lines.len() >= 600 {
                return;
            }
            let name = e.file_name().to_string_lossy().into_owned();
            let p = e.path();
            if p.is_dir() {
                *dirs += 1;
                let skipped = SKIP_DIRS.contains(&name.as_str());
                lines.push(format!(
                    "{prefix}{name}/{}",
                    if skipped && depth > 1 {
                        "  (skipped)"
                    } else {
                        ""
                    }
                ));
                if depth > 1 && !skipped {
                    walk(&p, &format!("{prefix}  "), depth - 1, lines, files, dirs);
                }
            } else {
                *files += 1;
                let size = e
                    .metadata()
                    .map(|m| human_size(m.len()))
                    .unwrap_or_default();
                lines.push(format!("{prefix}{name}  {size}"));
            }
        }
    }
    walk(&path, "", depth, &mut lines, &mut files, &mut dirs);
    let truncated = if lines.len() >= 600 {
        "\n[truncated at 600 entries]"
    } else {
        ""
    };
    Output::ok(
        format!(
            "{}/\n{}{truncated}",
            display_path(&ctx.cwd, &path),
            lines.join("\n")
        ),
        format!("{dirs} folders · {files} files"),
    )
}

fn walk_files(base: &Path, cb: &mut dyn FnMut(&Path) -> bool) {
    let mut stack = vec![base.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&dir) else {
            continue;
        };
        let mut entries: Vec<_> = rd.flatten().collect();
        entries.sort_by_key(|e| e.file_name());
        for e in entries.iter().rev() {
            let p = e.path();
            let Ok(ft) = e.file_type() else { continue };
            if ft.is_dir() {
                let name = e.file_name();
                if !SKIP_DIRS.contains(&name.to_string_lossy().as_ref()) {
                    stack.push(p);
                }
            } else if ft.is_file() && !cb(&p) {
                return;
            }
        }
    }
}

pub fn find_files(args: &Value, ctx: &Ctx) -> Output {
    let Some(pattern) = arg_str(args, "pattern") else {
        return Output::err("missing 'pattern'");
    };
    let base = resolve(&ctx.cwd, arg_str(args, "path").unwrap_or("."));
    let pat = match glob::Pattern::new(pattern) {
        Ok(p) => p,
        Err(e) => return Output::err(format!("bad glob: {e}")),
    };
    let opts = glob::MatchOptions {
        case_sensitive: false,
        require_literal_separator: false,
        require_literal_leading_dot: false,
    };
    let name_only = !pattern.contains('/') && !pattern.contains('\\');
    let mut found = Vec::new();
    walk_files(&base, &mut |p| {
        let rel = p.strip_prefix(&base).unwrap_or(p);
        let hit = if name_only {
            p.file_name()
                .map(|n| pat.matches_with(&n.to_string_lossy(), opts))
                .unwrap_or(false)
        } else {
            pat.matches_path_with(rel, opts)
        };
        if hit {
            found.push(display_path(&ctx.cwd, p));
        }
        found.len() < 300
    });
    let n = found.len();
    let more = if n >= 300 {
        "\n[stopped at 300 matches]"
    } else {
        ""
    };
    Output::ok(
        if n == 0 {
            "no matching files".to_string()
        } else {
            format!("{}{more}", found.join("\n"))
        },
        format!("{n} file{}", if n == 1 { "" } else { "s" }),
    )
}

pub fn search_files(args: &Value, ctx: &Ctx) -> Output {
    let Some(pattern) = arg_str(args, "pattern") else {
        return Output::err("missing 'pattern'");
    };
    let re = match regex::RegexBuilder::new(pattern)
        .case_insensitive(arg_bool(args, "ignore_case"))
        .size_limit(1 << 22)
        .build()
    {
        Ok(r) => r,
        Err(e) => return Output::err(format!("bad regex: {e}")),
    };
    let base = resolve(&ctx.cwd, arg_str(args, "path").unwrap_or("."));
    let file_glob = arg_str(args, "glob").and_then(|g| glob::Pattern::new(g).ok());
    let mut hits = Vec::new();
    let mut files_hit = 0usize;
    let mut scan = |p: &Path| -> bool {
        if let Some(g) = &file_glob {
            let name = p
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            if !g.matches(&name) && !g.matches_path(p.strip_prefix(&base).unwrap_or(p)) {
                return true;
            }
        }
        let Ok(meta) = std::fs::metadata(p) else {
            return true;
        };
        if meta.len() > 4 * 1024 * 1024 {
            return true;
        }
        let Ok(bytes) = std::fs::read(p) else {
            return true;
        };
        if bytes.iter().take(4000).any(|b| *b == 0) {
            return true;
        }
        let text = String::from_utf8_lossy(&bytes);
        let mut any = false;
        for (i, line) in text.lines().enumerate() {
            if re.is_match(line) {
                any = true;
                let l: String = line.trim().chars().take(240).collect();
                hits.push(format!("{}:{}: {l}", display_path(&ctx.cwd, p), i + 1));
                if hits.len() >= 200 {
                    return false;
                }
            }
        }
        if any {
            files_hit += 1;
        }
        true
    };
    if base.is_file() {
        scan(&base);
    } else if base.is_dir() {
        walk_files(&base, &mut scan);
    } else {
        return Output::err(format!("no such path: {}", display_path(&ctx.cwd, &base)));
    }
    let n = hits.len();
    let more = if n >= 200 {
        "\n[stopped at 200 matches]"
    } else {
        ""
    };
    Output::ok(
        if n == 0 {
            "no matches".to_string()
        } else {
            format!("{}{more}", hits.join("\n"))
        },
        format!(
            "{n} match{} in {files_hit} file{}",
            if n == 1 { "" } else { "es" },
            if files_hit == 1 { "" } else { "s" }
        ),
    )
}

pub fn path_info(args: &Value, ctx: &Ctx) -> Output {
    let Some(p) = arg_str(args, "path") else {
        return Output::err("missing 'path'");
    };
    let path = resolve(&ctx.cwd, p);
    match std::fs::metadata(&path) {
        Ok(m) => {
            let kind = if m.is_dir() {
                "directory"
            } else if m.is_file() {
                "file"
            } else {
                "other"
            };
            let v = json!({
                "path": display_path(&ctx.cwd, &path),
                "exists": true,
                "type": kind,
                "size": m.len(),
                "size_human": human_size(m.len()),
                "modified": m.modified().map(fmt_time).unwrap_or_default(),
                "readonly": m.permissions().readonly(),
            });
            Output::ok(v.to_string(), format!("{kind} · {}", human_size(m.len())))
        }
        Err(_) => Output::ok(
            json!({"path": display_path(&ctx.cwd, &path), "exists": false}).to_string(),
            "does not exist",
        ),
    }
}

fn hostname() -> String {
    std::env::var("HOSTNAME")
        .or_else(|_| std::env::var("COMPUTERNAME"))
        .ok()
        .or_else(|| {
            std::fs::read_to_string("/etc/hostname")
                .ok()
                .map(|s| s.trim().to_string())
        })
        .unwrap_or_else(|| "unknown".into())
}

pub fn system_info(ctx: &Ctx) -> Output {
    let v = json!({
        "os": std::env::consts::OS,
        "family": std::env::consts::FAMILY,
        "arch": std::env::consts::ARCH,
        "cpus": std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1),
        "hostname": hostname(),
        "user": std::env::var("USER").or_else(|_| std::env::var("USERNAME")).unwrap_or_default(),
        "shell": super::shell::shell_name(),
        "cwd": ctx.cwd.display().to_string(),
        "date": today(),
    });
    Output::ok(
        v.to_string(),
        format!("{} {}", std::env::consts::OS, std::env::consts::ARCH),
    )
}

pub fn is_secret_name(name: &str) -> bool {
    let n = name.to_uppercase();
    [
        "KEY",
        "TOKEN",
        "SECRET",
        "PASS",
        "AUTH",
        "CREDENTIAL",
        "COOKIE",
        "SESSION",
        "PRIVATE",
    ]
    .iter()
    .any(|s| n.contains(s))
}

pub fn get_env(args: &Value) -> Output {
    let Some(name) = arg_str(args, "name") else {
        return Output::err("missing 'name'");
    };
    match std::env::var(name) {
        Ok(_) if is_secret_name(name) => {
            Output::ok(format!("{name} is set (value redacted)"), "set · redacted")
        }
        Ok(v) => {
            let shown: String = v.chars().take(2000).collect();
            Output::ok(format!("{name}={shown}"), "set")
        }
        Err(_) => Output::ok(format!("{name} is not set"), "not set"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ctx(dir: &Path) -> Ctx {
        Ctx {
            cwd: dir.to_path_buf(),
            client: reqwest::Client::new(),
            searxng_url: None,
            brave_key: None,
            tavily_key: None,
            show_output: false,
        }
    }

    #[test]
    fn write_read_edit_delete() {
        let d = tempfile::tempdir().unwrap();
        let c = ctx(d.path());
        assert!(
            write_file(
                &json!({"path": "sub/a.txt", "content": "one\ntwo\nthree\n"}),
                &c
            )
            .ok
        );
        let r = read_file(&json!({"path": "sub/a.txt", "offset": 2, "limit": 1}), &c);
        assert!(r.content.contains("two") && !r.content.contains("one"));
        let e = edit_file(
            &json!({"path": "sub/a.txt", "old_string": "two", "new_string": "2"}),
            &c,
        );
        assert!(e.ok, "{}", e.content);
        assert_eq!(
            std::fs::read_to_string(d.path().join("sub/a.txt")).unwrap(),
            "one\n2\nthree\n"
        );
        let miss = edit_file(
            &json!({"path": "sub/a.txt", "old_string": "zzz", "new_string": "y"}),
            &c,
        );
        assert!(!miss.ok);
        let s = search_files(&json!({"pattern": "thr+ee"}), &c);
        assert!(s.content.contains("a.txt:3"), "{}", s.content);
        let f = find_files(&json!({"pattern": "*.txt"}), &c);
        assert!(f.content.contains("a.txt"));
        assert!(delete_file(&json!({"path": "sub/a.txt"}), &c).ok);
        assert!(!d.path().join("sub/a.txt").exists());
    }

    #[test]
    fn protects_git() {
        let d = tempfile::tempdir().unwrap();
        let c = ctx(d.path());
        assert!(!write_file(&json!({"path": ".git/config", "content": "x"}), &c).ok);
    }

    #[test]
    fn redacts_secrets() {
        std::env::set_var("CLIQUE_TEST_API_KEY", "supersecret");
        let o = get_env(&json!({"name": "CLIQUE_TEST_API_KEY"}));
        assert!(!o.content.contains("supersecret"));
    }

    #[test]
    fn dates() {
        assert_eq!(fmt_time(SystemTime::UNIX_EPOCH), "1970-01-01 00:00 UTC");
        let t = SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_798_156_800); // 2026-12-25
        assert_eq!(&fmt_time(t)[..10], "2026-12-25");
    }
}
