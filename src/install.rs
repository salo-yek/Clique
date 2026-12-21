//! System integration: the `clique` command on PATH and a double-click launcher.

use std::path::{Path, PathBuf};

#[cfg(unix)]
const MARK_START: &str = "# >>> clique path >>>";
#[cfg(unix)]
const MARK_END: &str = "# <<< clique path <<<";

pub fn exe_path() -> Result<PathBuf, String> {
    let exe =
        std::env::current_exe().map_err(|e| format!("couldn't locate the clique binary: {e}"))?;
    Ok(std::fs::canonicalize(&exe).unwrap_or(exe))
}

pub fn home_dir() -> Result<PathBuf, String> {
    dirs::home_dir().ok_or_else(|| "couldn't locate your home folder".to_string())
}

pub fn bin_dir() -> Result<PathBuf, String> {
    Ok(home_dir()?.join(".local").join("bin"))
}

/// The user's desktop folder, falling back to `~/Desktop` when xdg-user-dirs isn't set up.
fn desktop_folder() -> Option<PathBuf> {
    if let Some(d) = dirs::desktop_dir() {
        if d.is_dir() {
            return Some(d);
        }
    }
    let fallback = dirs::home_dir()?.join("Desktop");
    fallback.is_dir().then_some(fallback)
}

fn exe_name() -> String {
    format!("clique{}", std::env::consts::EXE_SUFFIX)
}

fn norm_path(p: &Path) -> String {
    let c = std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
    let s = c.to_string_lossy().into_owned();
    if cfg!(windows) {
        s.to_lowercase()
    } else {
        s
    }
}

fn same_path(a: &Path, b: &Path) -> bool {
    norm_path(a) == norm_path(b)
}

fn path_has_dir(dir: &Path) -> bool {
    std::env::var_os("PATH")
        .map(|p| std::env::split_paths(&p).any(|e| same_path(&e, dir)))
        .unwrap_or(false)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinkState {
    Missing,
    Ours,
    Other,
}

pub struct PathStatus {
    pub exe: PathBuf,
    pub link: PathBuf,
    pub link_state: LinkState,
    pub on_path: bool,
    pub rc_file: Option<PathBuf>,
    pub rc_configured: bool,
}

// ── PATH management ─────────────────────────────────────────────────────────

#[cfg(unix)]
fn link_state(link: &Path, exe: &Path) -> LinkState {
    let Ok(meta) = std::fs::symlink_metadata(link) else {
        return LinkState::Missing;
    };
    if !meta.file_type().is_symlink() {
        return LinkState::Other;
    }
    let Ok(target) = std::fs::read_link(link) else {
        return LinkState::Other;
    };
    let resolved = if target.is_absolute() {
        target
    } else {
        link.parent().map(|p| p.join(&target)).unwrap_or(target)
    };
    if same_path(&resolved, exe) {
        LinkState::Ours
    } else {
        LinkState::Other
    }
}

#[cfg(not(unix))]
fn link_state(link: &Path, exe: &Path) -> LinkState {
    if !link.exists() {
        LinkState::Missing
    } else if std::fs::read(link).ok() == std::fs::read(exe).ok() {
        LinkState::Ours
    } else {
        LinkState::Other
    }
}

#[cfg(unix)]
fn link_exe(exe: &Path, link: &Path) -> Result<(), String> {
    std::os::unix::fs::symlink(exe, link)
        .map_err(|e| format!("couldn't link {}: {e}", link.display()))
}

#[cfg(not(unix))]
fn link_exe(exe: &Path, link: &Path) -> Result<(), String> {
    std::fs::copy(exe, link)
        .map(|_| ())
        .map_err(|e| format!("couldn't copy the binary to {}: {e}", link.display()))
}

#[cfg(unix)]
fn rc_file() -> Option<PathBuf> {
    let home = dirs::home_dir()?;
    let shell = std::env::var("SHELL").unwrap_or_default();
    let name = Path::new(&shell)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    Some(match name {
        "fish" => home.join(".config").join("fish").join("config.fish"),
        "zsh" => home.join(".zshrc"),
        "bash" => home.join(".bashrc"),
        _ => home.join(".profile"),
    })
}

#[cfg(unix)]
fn rc_block(rc: &Path) -> String {
    let is_fish = rc
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n == "config.fish");
    let line = if is_fish {
        "set -gx PATH $HOME/.local/bin $PATH"
    } else {
        "export PATH=\"$HOME/.local/bin:$PATH\""
    };
    format!("{MARK_START}\n{line}\n{MARK_END}\n")
}

#[cfg(unix)]
fn rc_configured() -> bool {
    rc_file()
        .and_then(|p| std::fs::read_to_string(p).ok())
        .is_some_and(|s| s.contains(MARK_START))
}

#[cfg(unix)]
fn add_rc_block(rc: &Path) -> Result<(), String> {
    if rc_configured() {
        return Ok(());
    }
    use std::io::Write;
    if let Some(parent) = rc.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("couldn't create {}: {e}", parent.display()))?;
    }
    let existing = std::fs::read_to_string(rc).unwrap_or_default();
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(rc)
        .map_err(|e| format!("couldn't open {}: {e}", rc.display()))?;
    if !existing.is_empty() && !existing.ends_with('\n') {
        writeln!(f).map_err(|e| format!("couldn't write {}: {e}", rc.display()))?;
    }
    f.write_all(rc_block(rc).as_bytes())
        .map_err(|e| format!("couldn't write {}: {e}", rc.display()))
}

#[cfg(unix)]
fn strip_block(contents: &str) -> (String, bool) {
    let mut out = String::new();
    let mut pending: Vec<&str> = Vec::new();
    let mut skipping = false;
    let mut removed = false;
    for line in contents.split_inclusive('\n') {
        let bare = line.trim_end_matches(['\r', '\n']);
        if skipping {
            pending.push(line);
            if bare == MARK_END {
                skipping = false;
                pending.clear();
                removed = true;
            }
            continue;
        }
        if bare == MARK_START {
            skipping = true;
            pending.push(line);
            continue;
        }
        out.push_str(line);
    }
    // Leave a malformed (unclosed) block untouched.
    for line in pending {
        out.push_str(line);
    }
    (out, removed)
}

#[cfg(unix)]
fn remove_rc_block(rc: &Path) -> Result<bool, String> {
    let Ok(contents) = std::fs::read_to_string(rc) else {
        return Ok(false);
    };
    let (out, removed) = strip_block(&contents);
    if removed {
        std::fs::write(rc, out).map_err(|e| format!("couldn't update {}: {e}", rc.display()))?;
    }
    Ok(removed)
}

#[cfg(windows)]
fn windows_user_path() -> Result<String, String> {
    let out = std::process::Command::new("powershell")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "[Environment]::GetEnvironmentVariable('Path','User')",
        ])
        .output()
        .map_err(|e| format!("couldn't read the Windows user PATH: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "couldn't read the Windows user PATH: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

#[cfg(windows)]
fn windows_set_user_path(value: &str) -> Result<(), String> {
    let out = std::process::Command::new("powershell")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "[Environment]::SetEnvironmentVariable('Path', $env:CLIQUE_PATH_VALUE, 'User')",
        ])
        .env("CLIQUE_PATH_VALUE", value)
        .output()
        .map_err(|e| format!("couldn't update the Windows user PATH: {e}"))?;
    if out.status.success() {
        Ok(())
    } else {
        Err(format!(
            "couldn't update the Windows user PATH: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ))
    }
}

#[cfg(windows)]
fn windows_entries(value: &str) -> Vec<String> {
    value
        .split(';')
        .map(|x| x.trim().trim_matches('"').to_string())
        .filter(|x| !x.is_empty())
        .collect()
}

#[cfg(unix)]
fn persistent_on_path() -> bool {
    rc_configured()
}

#[cfg(windows)]
fn persistent_on_path() -> bool {
    let Ok(dir) = bin_dir() else {
        return false;
    };
    windows_user_path()
        .map(|p| {
            windows_entries(&p)
                .iter()
                .any(|e| same_path(Path::new(e), &dir))
        })
        .unwrap_or(false)
}

#[cfg(not(any(unix, windows)))]
fn persistent_on_path() -> bool {
    false
}

#[cfg(unix)]
fn ensure_path_dir(dir: &Path) -> Result<Option<String>, String> {
    if rc_configured() || path_has_dir(dir) {
        return Ok(None);
    }
    let rc = rc_file().ok_or_else(|| "couldn't determine your shell rc file".to_string())?;
    add_rc_block(&rc)?;
    Ok(Some(format!(
        "added {} to PATH in {} — open a new terminal (or run: source {})",
        dir.display(),
        rc.display(),
        rc.display()
    )))
}

#[cfg(windows)]
fn ensure_path_dir(dir: &Path) -> Result<Option<String>, String> {
    let current = windows_user_path()?;
    let mut entries = windows_entries(&current);
    if entries.iter().any(|e| same_path(Path::new(e), dir)) {
        return Ok(None);
    }
    entries.push(dir.display().to_string());
    windows_set_user_path(&entries.join(";"))?;
    Ok(Some(format!(
        "added {} to the Windows user PATH — open a new terminal",
        dir.display()
    )))
}

#[cfg(not(any(unix, windows)))]
fn ensure_path_dir(_dir: &Path) -> Result<Option<String>, String> {
    Err("automatic PATH changes aren't supported on this platform".into())
}

#[cfg(windows)]
fn remove_from_user_path(dir: &Path) -> Result<bool, String> {
    let current = windows_user_path()?;
    let entries = windows_entries(&current);
    let kept: Vec<String> = entries
        .iter()
        .filter(|e| !same_path(Path::new(e), dir))
        .cloned()
        .collect();
    if kept.len() == entries.len() {
        return Ok(false);
    }
    windows_set_user_path(&kept.join(";"))?;
    Ok(true)
}

pub fn path_status() -> Result<PathStatus, String> {
    let exe = exe_path()?;
    let dir = bin_dir()?;
    let link = dir.join(exe_name());
    let link_state = link_state(&link, &exe);
    let exe_on_path = exe.parent().is_some_and(path_has_dir);
    let persistent = persistent_on_path();
    let on_path =
        exe_on_path || (link_state == LinkState::Ours && (path_has_dir(&dir) || persistent));
    Ok(PathStatus {
        exe,
        link,
        link_state,
        on_path,
        rc_file: {
            #[cfg(unix)]
            {
                rc_file()
            }
            #[cfg(not(unix))]
            {
                None
            }
        },
        rc_configured: persistent,
    })
}

pub fn path_add() -> Result<Vec<String>, String> {
    let exe = exe_path()?;
    if let Some(dir) = exe.parent() {
        if path_has_dir(dir) {
            return Ok(vec![format!(
                "clique is already on PATH: {}",
                exe.display()
            )]);
        }
    }
    let dir = bin_dir()?;
    std::fs::create_dir_all(&dir).map_err(|e| format!("couldn't create {}: {e}", dir.display()))?;
    let link = dir.join(exe_name());
    let mut out = Vec::new();
    match link_state(&link, &exe) {
        LinkState::Ours => out.push(format!(
            "already linked: {} → {}",
            link.display(),
            exe.display()
        )),
        LinkState::Other => {
            return Err(format!(
                "{} already exists and isn't a link to this binary — remove it first",
                link.display()
            ))
        }
        LinkState::Missing => {
            link_exe(&exe, &link)?;
            out.push(format!("linked {} → {}", link.display(), exe.display()));
        }
    }
    match ensure_path_dir(&dir)? {
        Some(msg) => out.push(msg),
        None => out.push(format!("{} is already on PATH", dir.display())),
    }
    Ok(out)
}

pub fn path_remove() -> Result<Vec<String>, String> {
    let exe = exe_path()?;
    let dir = bin_dir()?;
    let link = dir.join(exe_name());
    let mut out = Vec::new();
    match link_state(&link, &exe) {
        LinkState::Missing => {}
        LinkState::Ours => {
            std::fs::remove_file(&link)
                .map_err(|e| format!("couldn't remove {}: {e}", link.display()))?;
            out.push(format!("removed {}", link.display()));
        }
        LinkState::Other => {
            return Err(format!(
                "{} exists but wasn't created by clique — leaving it alone",
                link.display()
            ))
        }
    }
    let mut startup_changed = false;
    #[cfg(unix)]
    {
        if let Some(rc) = rc_file() {
            if remove_rc_block(&rc)? {
                startup_changed = true;
                out.push(format!(
                    "removed the clique PATH entry from {}",
                    rc.display()
                ));
            }
        }
    }
    #[cfg(windows)]
    {
        if remove_from_user_path(&dir)? {
            startup_changed = true;
            out.push("removed the clique entry from the Windows user PATH".into());
        }
    }
    if out.is_empty() {
        out.push("clique isn't installed on PATH — nothing to remove".into());
    } else if startup_changed {
        out.push("open a new terminal for the change to take effect".into());
    }
    Ok(out)
}

// ── double-click launcher ───────────────────────────────────────────────────

/// Paths of the launcher files we manage, and whether each one exists.
pub fn desktop_status() -> Result<Vec<(PathBuf, bool)>, String> {
    #[cfg(target_os = "linux")]
    {
        let data = dirs::data_dir()
            .ok_or_else(|| "couldn't locate your application data folder".to_string())?;
        let entry = data.join("applications").join("clique.desktop");
        let mut entries = vec![(entry.clone(), entry.exists())];
        if let Some(desktop) = desktop_folder() {
            let shortcut = desktop.join("clique.desktop");
            entries.push((shortcut.clone(), shortcut.exists()));
        }
        Ok(entries)
    }
    #[cfg(target_os = "macos")]
    {
        let path = macos_launcher_path()?;
        Ok(vec![(path.clone(), path.exists())])
    }
    #[cfg(windows)]
    {
        let path = windows_launcher_path()?;
        Ok(vec![(path.clone(), path.exists())])
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        Err("desktop launchers aren't supported on this platform".into())
    }
}

pub fn desktop_add() -> Result<Vec<String>, String> {
    #[cfg(target_os = "linux")]
    {
        let exe = exe_path()?;
        let home = home_dir()?;
        let has_icon = install_icon();
        let content = desktop_entry(&exe, &home, has_icon);
        let data = dirs::data_dir()
            .ok_or_else(|| "couldn't locate your application data folder".to_string())?;
        let app_entry = data.join("applications").join("clique.desktop");
        write_launcher(&app_entry, &content)?;
        let mut out = vec![format!("installed app menu entry: {}", app_entry.display())];
        match desktop_folder() {
            Some(desktop) => {
                let shortcut = desktop.join("clique.desktop");
                write_launcher(&shortcut, &content)?;
                out.push(format!(
                    "installed double-click shortcut: {}",
                    shortcut.display()
                ));
            }
            None => out
                .push("no Desktop folder found — launch Clique from your app menu instead".into()),
        }
        out.push(
            "if your file manager asks about the shortcut, choose 'Allow Launching' / 'Trust and Launch'"
                .into(),
        );
        Ok(out)
    }
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::fs::PermissionsExt;
        let exe = exe_path()?;
        let path = macos_launcher_path()?;
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("couldn't create {}: {e}", parent.display()))?;
        }
        let script = format!(
            "#!/bin/sh\nexec {} \"$@\"\n",
            sh_quote(&exe.to_string_lossy())
        );
        std::fs::write(&path, script)
            .map_err(|e| format!("couldn't write {}: {e}", path.display()))?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))
            .map_err(|e| format!("couldn't mark {} executable: {e}", path.display()))?;
        Ok(vec![format!(
            "installed double-click launcher: {}",
            path.display()
        )])
    }
    #[cfg(windows)]
    {
        let exe = exe_path()?;
        let path = windows_launcher_path()?;
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("couldn't create {}: {e}", parent.display()))?;
        }
        let script = format!("@echo off\r\n\"{}\" %*\r\n", exe.display());
        std::fs::write(&path, script)
            .map_err(|e| format!("couldn't write {}: {e}", path.display()))?;
        Ok(vec![format!(
            "installed double-click launcher: {}",
            path.display()
        )])
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        Err("desktop launchers aren't supported on this platform".into())
    }
}

pub fn desktop_remove() -> Result<Vec<String>, String> {
    #[cfg(target_os = "linux")]
    {
        let data = dirs::data_dir()
            .ok_or_else(|| "couldn't locate your application data folder".to_string())?;
        let mut targets = vec![data.join("applications").join("clique.desktop")];
        if let Some(desktop) = desktop_folder() {
            targets.push(desktop.join("clique.desktop"));
        }
        let mut out = Vec::new();
        for path in targets {
            if path.exists() {
                std::fs::remove_file(&path)
                    .map_err(|e| format!("couldn't remove {}: {e}", path.display()))?;
                out.push(format!("removed {}", path.display()));
            }
        }
        let icon = data
            .join("icons")
            .join("hicolor")
            .join("scalable")
            .join("apps")
            .join("clique.svg");
        let _ = std::fs::remove_file(icon);
        if out.is_empty() {
            out.push("no double-click launcher is installed".into());
        } else {
            out.push("if the shortcut is still visible on your desktop, refresh it".into());
        }
        Ok(out)
    }
    #[cfg(target_os = "macos")]
    {
        let path = macos_launcher_path()?;
        if path.exists() {
            std::fs::remove_file(&path)
                .map_err(|e| format!("couldn't remove {}: {e}", path.display()))?;
            Ok(vec![format!("removed {}", path.display())])
        } else {
            Ok(vec!["no double-click launcher is installed".into()])
        }
    }
    #[cfg(windows)]
    {
        let path = windows_launcher_path()?;
        if path.exists() {
            std::fs::remove_file(&path)
                .map_err(|e| format!("couldn't remove {}: {e}", path.display()))?;
            Ok(vec![format!("removed {}", path.display())])
        } else {
            Ok(vec!["no double-click launcher is installed".into()])
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        Err("desktop launchers aren't supported on this platform".into())
    }
}

#[cfg(target_os = "linux")]
const ICON_SVG: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64">
  <rect width="64" height="64" rx="14" fill="#1b1a18"/>
  <rect x="13" y="14" width="5" height="36" rx="2.5" fill="#d98e4a"/>
  <path d="M27 22h21M27 32h14M27 42h19" stroke="#e4e0d6" stroke-width="4" stroke-linecap="round"/>
  <circle cx="48" cy="32" r="3.5" fill="#6fae9e"/>
</svg>
"##;

#[cfg(target_os = "linux")]
fn install_icon() -> bool {
    let Some(data) = dirs::data_dir() else {
        return false;
    };
    let dir = data
        .join("icons")
        .join("hicolor")
        .join("scalable")
        .join("apps");
    if std::fs::create_dir_all(&dir).is_err() {
        return false;
    }
    std::fs::write(dir.join("clique.svg"), ICON_SVG).is_ok()
}

#[cfg(target_os = "linux")]
fn desktop_exec_quote(p: &Path) -> String {
    let raw = p.to_string_lossy();
    let mut out = String::from("\"");
    for ch in raw.chars() {
        match ch {
            '"' | '`' | '$' | '\\' => {
                out.push('\\');
                out.push(ch);
            }
            '%' => out.push_str("%%"),
            _ => out.push(ch),
        }
    }
    out.push('"');
    out
}

#[cfg(target_os = "linux")]
fn desktop_entry(exe: &Path, cwd: &Path, custom_icon: bool) -> String {
    format!(
        "[Desktop Entry]\n\
         Type=Application\n\
         Version=1.0\n\
         Name=Clique\n\
         GenericName=AI Terminal\n\
         Comment=AI gateway for local & cloud models\n\
         Exec={}\n\
         Path={}\n\
         Icon={}\n\
         Terminal=true\n\
         Categories=Development;Utility;\n\
         StartupNotify=false\n",
        desktop_exec_quote(exe),
        cwd.display(),
        if custom_icon {
            "clique"
        } else {
            "utilities-terminal"
        }
    )
}

#[cfg(target_os = "linux")]
fn write_launcher(path: &Path, content: &str) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("couldn't create {}: {e}", parent.display()))?;
    }
    std::fs::write(path, content).map_err(|e| format!("couldn't write {}: {e}", path.display()))?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755))
        .map_err(|e| format!("couldn't mark {} executable: {e}", path.display()))?;
    // Ask GNOME/GTK file managers to trust a launcher placed on the Desktop.
    let p = path.to_string_lossy().into_owned();
    let _ = std::process::Command::new("gio")
        .args(["set", p.as_str(), "metadata::trusted", "true"])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status();
    Ok(())
}

#[cfg(target_os = "macos")]
fn macos_launcher_path() -> Result<PathBuf, String> {
    let desktop =
        desktop_folder().ok_or_else(|| "couldn't locate your Desktop folder".to_string())?;
    Ok(desktop.join("Clique.command"))
}

#[cfg(target_os = "macos")]
fn sh_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

#[cfg(windows)]
fn windows_launcher_path() -> Result<PathBuf, String> {
    let desktop =
        desktop_folder().ok_or_else(|| "couldn't locate your Desktop folder".to_string())?;
    Ok(desktop.join("Clique.cmd"))
}

#[cfg(all(test, unix))]
mod unix_tests {
    use super::*;

    #[test]
    fn strips_managed_block() {
        let src = "before\nexport X=1\n# >>> clique path >>>\nexport PATH=\"$HOME/.local/bin:$PATH\"\n# <<< clique path <<<\nafter\n";
        let (out, removed) = strip_block(src);
        assert!(removed);
        assert_eq!(out, "before\nexport X=1\nafter\n");
        let (again, removed2) = strip_block(&out);
        assert!(!removed2);
        assert_eq!(again, out);
    }
}

#[cfg(all(test, target_os = "linux"))]
mod linux_tests {
    use super::*;

    #[test]
    fn desktop_entry_quotes_paths() {
        let s = desktop_entry(
            Path::new("/home/me/My Apps/clique"),
            Path::new("/home/me"),
            true,
        );
        assert!(s.contains("Exec=\"/home/me/My Apps/clique\""));
        assert!(s.contains("Path=/home/me"));
        assert!(s.contains("Icon=clique"));
        assert!(s.contains("Terminal=true"));
    }
}
