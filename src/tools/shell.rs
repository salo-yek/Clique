//! Shell command execution with timeout, process-group cleanup and live output.

use super::{arg_str, arg_u64, Ctx, Output};
use crate::ui;
use serde_json::Value;
use std::process::Stdio;
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, BufReader};

const HEAD: usize = 8_000;
const TAIL: usize = 16_000;
const LIVE_LINES: usize = 12;

/// A speed bump against obviously catastrophic commands. The permission prompt is the real
/// safeguard; this only catches commands nobody wants an agent to run.
fn catastrophic(cmd: &str) -> Option<&'static str> {
    let patterns: &[(&str, &str)] = &[
        (
            r"\brm\s+(-[a-zA-Z]*[rf][a-zA-Z]*\s+)+(/|/\*|~|~/|\$HOME)(\s|$)",
            "recursive delete of / or home",
        ),
        (r"\bmkfs(\.\w+)?\b", "formats a filesystem"),
        (
            r"\bdd\b.*\bof=/dev/(sd|hd|nvme|disk|mmcblk)",
            "writes raw to a disk",
        ),
        (r":\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:", "fork bomb"),
        (
            r">\s*/dev/(sd|hd|nvme|disk)[a-z0-9]*",
            "overwrites a disk device",
        ),
        (
            r"\bchmod\s+(-R\s+)?[0-7]{3,4}\s+/(\s|$)",
            "changes permissions of /",
        ),
        (r"(?i)\bformat\s+[a-z]:", "formats a drive"),
        (
            r"(?i)\bRemove-Item\b.*-Recurse.*\s[A-Za-z]:\\?\s*$",
            "recursive delete of a drive",
        ),
    ];
    for (p, why) in patterns {
        if regex::Regex::new(p)
            .map(|r| r.is_match(cmd))
            .unwrap_or(false)
        {
            return Some(why);
        }
    }
    None
}

pub fn shell_name() -> String {
    if cfg!(windows) {
        "cmd".into()
    } else if std::path::Path::new("/bin/bash").exists() {
        "bash".into()
    } else {
        "sh".into()
    }
}

fn clip(s: &str) -> String {
    if s.len() <= HEAD + TAIL {
        return s.to_string();
    }
    let mut h = HEAD;
    while !s.is_char_boundary(h) {
        h -= 1;
    }
    let mut t = s.len() - TAIL;
    while !s.is_char_boundary(t) {
        t += 1;
    }
    format!("{}\n… [{} bytes omitted] …\n{}", &s[..h], t - h, &s[t..])
}

pub async fn execute(args: &Value, ctx: &Ctx) -> Output {
    let Some(cmd) = arg_str(args, "command")
        .map(str::trim)
        .filter(|c| !c.is_empty())
    else {
        return Output::err("missing 'command'");
    };
    if let Some(why) = catastrophic(cmd) {
        return Output::err(format!("blocked: {why}"));
    }
    let timeout = Duration::from_secs(arg_u64(args, "timeout_secs").unwrap_or(120).clamp(1, 900));

    #[cfg(windows)]
    let mut command = {
        let mut c = tokio::process::Command::new("cmd");
        c.arg("/C").raw_arg(cmd);
        c
    };
    #[cfg(not(windows))]
    let mut command = {
        let mut c = tokio::process::Command::new(if shell_name() == "bash" {
            "/bin/bash"
        } else {
            "/bin/sh"
        });
        c.arg("-c").arg(cmd);
        c.process_group(0);
        c
    };
    command
        .current_dir(&ctx.cwd)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env("CLIQUE", "1")
        .env("GIT_PAGER", "cat")
        .env("PAGER", "cat")
        .kill_on_drop(true);

    let start = Instant::now();
    let mut child = match command.spawn() {
        Ok(c) => c,
        Err(e) => return Output::err(format!("could not start shell: {e}")),
    };
    let pid = child.id();
    let stdout = child.stdout.take().expect("stdout");
    let stderr = child.stderr.take().expect("stderr");

    let live = ctx.show_output;
    let collect = |pipe: Box<dyn tokio::io::AsyncRead + Unpin + Send>, is_err: bool| async move {
        let mut reader = BufReader::new(pipe);
        let mut acc = String::new();
        let mut line = Vec::new();
        let mut shown = 0usize;
        loop {
            line.clear();
            match reader.read_until(b'\n', &mut line).await {
                Ok(0) | Err(_) => break,
                Ok(_) => {
                    let s = String::from_utf8_lossy(&line);
                    if live && shown < LIVE_LINES {
                        ui::widgets::shell_line(s.trim_end(), is_err);
                        shown += 1;
                    }
                    if acc.len() < 4 * 1024 * 1024 {
                        acc.push_str(&s);
                    }
                }
            }
        }
        acc
    };
    let out_task = tokio::spawn(collect(Box::new(stdout), false));
    let err_task = tokio::spawn(collect(Box::new(stderr), true));

    let status = tokio::time::timeout(timeout, child.wait()).await;
    let timed_out = status.is_err();
    if timed_out {
        kill_tree(&mut child, pid).await;
    }
    let stdout = out_task.await.unwrap_or_default();
    let stderr = err_task.await.unwrap_or_default();
    let elapsed = start.elapsed();

    let code = match &status {
        Ok(Ok(s)) => s.code(),
        _ => None,
    };
    let total_lines = stdout.lines().count() + stderr.lines().count();
    if live && total_lines > LIVE_LINES {
        ui::widgets::shell_line(&format!("… {} more lines", total_lines - LIVE_LINES), false);
    }

    let mut content = String::new();
    if timed_out {
        content.push_str(&format!(
            "timed out after {}s (process killed)\n",
            timeout.as_secs()
        ));
    } else {
        content.push_str(&format!(
            "exit code: {}\n",
            code.map_or("signal".into(), |c| c.to_string())
        ));
    }
    if !stdout.is_empty() {
        content.push_str("--- stdout ---\n");
        content.push_str(&clip(&stdout));
        if !stdout.ends_with('\n') {
            content.push('\n');
        }
    }
    if !stderr.is_empty() {
        content.push_str("--- stderr ---\n");
        content.push_str(&clip(&stderr));
    }
    if stdout.is_empty() && stderr.is_empty() {
        content.push_str("(no output)\n");
    }
    let secs = elapsed.as_secs_f32();
    let ok = !timed_out && code == Some(0);
    let summary = if timed_out {
        format!("timed out after {}s", timeout.as_secs())
    } else {
        format!(
            "exit {} · {secs:.1}s",
            code.map_or("signal".into(), |c| c.to_string())
        )
    };
    Output {
        ok,
        content,
        summary,
        image: None,
    }
}

async fn kill_tree(child: &mut tokio::process::Child, pid: Option<u32>) {
    #[cfg(unix)]
    if let Some(pid) = pid {
        // Negative pid targets the whole process group created with process_group(0).
        unsafe {
            libc::kill(-(pid as i32), libc::SIGKILL);
        }
    }
    #[cfg(windows)]
    if let Some(pid) = pid {
        let _ = tokio::process::Command::new("taskkill")
            .args(["/F", "/T", "/PID", &pid.to_string()])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .await;
    }
    let _ = child.kill().await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_catastrophes_but_not_dev_null() {
        assert!(catastrophic("rm -rf /").is_some());
        assert!(catastrophic("sudo rm -rf ~").is_some());
        assert!(catastrophic("mkfs.ext4 /dev/sda1").is_some());
        assert!(catastrophic("cargo build > /dev/null 2>&1").is_none());
        assert!(catastrophic("rm -rf ./build").is_none());
        assert!(catastrophic("ls; rm notes.txt").is_none());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn runs_and_times_out() {
        use serde_json::json;
        let ctx = Ctx {
            cwd: std::env::temp_dir(),
            client: reqwest::Client::new(),
            searxng_url: None,
            brave_key: None,
            tavily_key: None,
            show_output: false,
        };
        let o = execute(
            &json!({"command": "echo \"hi $((1+1))\"; echo oops >&2"}),
            &ctx,
        )
        .await;
        assert!(o.ok);
        assert!(o.content.contains("hi 2"), "{}", o.content);
        assert!(o.content.contains("oops"));
        let t = execute(
            &json!({"command": "sleep 5; echo late", "timeout_secs": 1}),
            &ctx,
        )
        .await;
        assert!(!t.ok);
        assert!(t.content.contains("timed out"));
        let f = execute(&json!({"command": "exit 3"}), &ctx).await;
        assert!(!f.ok);
        assert!(f.summary.starts_with("exit 3"));
    }
}
