//! Application state and slash commands.

use crate::config::{Config, Mode, ThinkMode};
use crate::install::{self, LinkState};
use crate::message::{Image, Message, Role};
use crate::permissions::{Perm, Permissions};
use crate::providers::{self, catalog, Registry, Status};
use crate::secrets::{self, Secrets};
use crate::session;
use crate::tools;
use crate::ui::input::{Command, Editor};
use crate::ui::spinner::Spinner;
use crate::ui::theme::{self, ACCENT, ACCENT2, DIM, ERR, FAINT, MUTED, OK, TEXT, WARN};
use crate::ui::{line, widgets};
use std::collections::HashSet;
use std::path::PathBuf;
use std::time::Instant;

pub static COMMANDS: [Command; 26] = [
    Command {
        name: "/help",
        args: "",
        desc: "show commands and shortcuts",
    },
    Command {
        name: "/model",
        args: "[name]",
        desc: "pick a model (fuzzy search) or switch directly",
    },
    Command {
        name: "/key",
        args: "[provider]",
        desc: "add or replace an API key",
    },
    Command {
        name: "/providers",
        args: "[refresh]",
        desc: "OpenRouter and Ollama status",
    },
    Command {
        name: "/mode",
        args: "[chat|agent]",
        desc: "toggle tools on/off",
    },
    Command {
        name: "/think",
        args: "[on|off|auto|show|hide|low|high|max]",
        desc: "reasoning controls",
    },
    Command {
        name: "/image",
        args: "<path>",
        desc: "attach an image to your next message",
    },
    Command {
        name: "/retry",
        args: "",
        desc: "regenerate the last answer",
    },
    Command {
        name: "/undo",
        args: "",
        desc: "remove the last exchange",
    },
    Command {
        name: "/clear",
        args: "",
        desc: "start a new conversation",
    },
    Command {
        name: "/save",
        args: "[name]",
        desc: "save this conversation",
    },
    Command {
        name: "/load",
        args: "[name]",
        desc: "load a saved conversation",
    },
    Command {
        name: "/export",
        args: "[file.md]",
        desc: "export the conversation as Markdown",
    },
    Command {
        name: "/tools",
        args: "",
        desc: "list agent tools and their permissions",
    },
    Command {
        name: "/perms",
        args: "[tool ask|allow|deny | reset]",
        desc: "change tool permissions",
    },
    Command {
        name: "/yolo",
        args: "",
        desc: "auto-approve every tool call this session",
    },
    Command {
        name: "/system",
        args: "[text|reset]",
        desc: "extra instructions for the model",
    },
    Command {
        name: "/temp",
        args: "[0-2|default]",
        desc: "sampling temperature",
    },
    Command {
        name: "/cd",
        args: "<dir>",
        desc: "change the working directory",
    },
    Command {
        name: "/path",
        args: "[status|add|remove]",
        desc: "manage the clique command on your PATH",
    },
    Command {
        name: "/desktop",
        args: "[status|install|remove]",
        desc: "double-click launcher on your desktop / app menu",
    },
    Command {
        name: "/stats",
        args: "",
        desc: "token usage for this session",
    },
    Command {
        name: "/config",
        args: "",
        desc: "show settings and file locations",
    },
    Command {
        name: "/copy",
        args: "",
        desc: "copy the last answer to the clipboard",
    },
    Command {
        name: "/version",
        args: "",
        desc: "show version",
    },
    Command {
        name: "/quit",
        args: "",
        desc: "exit (also Ctrl+D)",
    },
];

#[derive(Default)]
pub struct Stats {
    pub input: u64,
    pub output: u64,
    pub turns: u64,
    pub tool_calls: u64,
}

pub struct App {
    pub cfg: Config,
    pub secrets: Secrets,
    pub reg: Registry,
    pub model: Option<(String, String)>,
    pub mode: Mode,
    pub history: Vec<Message>,
    pub perms: Permissions,
    pub pending_images: Vec<Image>,
    pub stats: Stats,
    pub editor: Editor,
    pub cwd: PathBuf,
    pub interactive: bool,
    pub plain: bool,
    pub text_tool_models: HashSet<String>,
    pub started: Instant,
}

fn pm_id(key: &str) -> String {
    key.split_once('/')
        .map(|(_, m)| m.to_string())
        .unwrap_or_else(|| key.to_string())
}

pub enum Flow {
    Continue,
    Turn,
    Quit,
}

fn report_action(result: Result<Vec<String>, String>) {
    match result {
        Ok(lines) => {
            let mut it = lines.into_iter();
            if let Some(first) = it.next() {
                widgets::ok(&first);
            }
            for rest in it {
                widgets::hint(&rest);
            }
        }
        Err(e) => widgets::error(&e),
    }
}

impl App {
    pub fn new(cfg: Config, interactive: bool, plain: bool) -> App {
        let secrets = Secrets::load();
        let reg = Registry::new(&cfg, &secrets, providers::http_client());
        let perms = Permissions::new(cfg.permissions.clone());
        let history_path = interactive.then(|| crate::config::data_dir().join("history.jsonl"));
        let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
        let mut editor = Editor::new(history_path, &COMMANDS);
        editor.root = cwd.clone();
        App {
            mode: cfg.mode,
            cfg,
            secrets,
            reg,
            model: None,
            history: Vec::new(),
            perms,
            pending_images: Vec::new(),
            stats: Stats::default(),
            editor,
            cwd,
            interactive,
            plain,
            text_tool_models: HashSet::new(),
            started: Instant::now(),
        }
    }

    pub fn model_key(&self) -> Option<String> {
        self.model.as_ref().map(|(p, m)| format!("{p}/{m}"))
    }

    pub fn tool_ctx(&self) -> tools::Ctx {
        tools::Ctx {
            cwd: self.cwd.clone(),
            client: self.reg.client.clone(),
            searxng_url: self.cfg.search.searxng_url.clone(),
            brave_key: self.secrets.get("brave", Some("BRAVE_API_KEY")),
            tavily_key: self.secrets.get("tavily", Some("TAVILY_API_KEY")),
            show_output: !self.plain,
        }
    }

    pub fn save_config(&mut self) {
        self.cfg.permissions = self.perms.saved.clone();
        if let Err(e) = self.cfg.save() {
            widgets::warn(&format!("couldn't save settings: {e}"));
        }
    }

    pub fn save_permissions(&mut self) {
        self.save_config();
    }

    pub fn refresh_editor_models(&mut self) {
        self.editor.models = self.reg.models.iter().map(|m| m.key()).collect();
    }

    pub async fn refresh(&mut self, only: Option<&str>) {
        let mut sp =
            (self.interactive && !self.plain).then(|| Spinner::start("checking providers"));
        self.reg.refresh(only).await;
        if let Some(s) = sp.as_mut() {
            s.stop();
        }
        self.refresh_editor_models();
    }

    /// Resolve "provider/model", a bare model id, or a unique substring.
    pub fn resolve_model(&self, query: &str) -> Result<(String, String), String> {
        let q = query.trim();
        if let Some((p, m)) = q.split_once('/') {
            if self.reg.provider(p).is_some() {
                return Ok((p.to_string(), m.to_string()));
            }
        }
        let exact: Vec<_> = self.reg.models.iter().filter(|m| m.id == q).collect();
        if exact.len() == 1 {
            return Ok((exact[0].provider.clone(), exact[0].id.clone()));
        }
        let ql = q.to_lowercase();
        let fuzzy: Vec<_> = self
            .reg
            .models
            .iter()
            .filter(|m| {
                m.key().to_lowercase().contains(&ql)
                    || m.label
                        .as_deref()
                        .is_some_and(|l| l.to_lowercase().contains(&ql))
            })
            .collect();
        match fuzzy.len() {
            1 => Ok((fuzzy[0].provider.clone(), fuzzy[0].id.clone())),
            0 => Err(format!("no model matches '{q}' (try /model to browse)")),
            n => Err(format!(
                "{n} models match '{q}' — be more specific or use /model to pick"
            )),
        }
    }

    pub fn choose_default_model(&mut self, cli: Option<&str>) {
        if let Some(q) = cli {
            match self.resolve_model(q) {
                Ok(m) => {
                    self.model = Some(m);
                    return;
                }
                Err(e) => widgets::warn(&e),
            }
        }
        if let Some(d) = self.cfg.default_model.clone() {
            if let Some((p, m)) = d.split_once('/') {
                let available = self.reg.model(p, m).is_some()
                    || self.reg.provider(p).is_some_and(|pp| {
                        pp.key.is_some() && !matches!(pp.status, Status::Offline(_))
                    });
                if available {
                    self.model = Some((p.to_string(), m.to_string()));
                    return;
                }
            }
        }
        for (p, m) in catalog::DEFAULT_PREFERENCE {
            if self.reg.model(p, m).is_some() {
                self.model = Some((p.to_string(), m.to_string()));
                return;
            }
        }
        // Prefer a local model that can use tools, then anything.
        let pick = self
            .reg
            .models
            .iter()
            .find(|m| m.provider == "ollama" && m.caps.tools == Some(true))
            .or_else(|| self.reg.models.iter().find(|m| !m.offline))
            .or_else(|| self.reg.models.first());
        self.model = pick.map(|m| (m.provider.clone(), m.id.clone()));
    }

    pub fn set_model(&mut self, pm: (String, String)) {
        let key = format!("{}/{}", pm.0, pm.1);
        let info = self.reg.model(&pm.0, &pm.1).cloned();
        self.model = Some(pm);
        self.cfg.default_model = Some(key.clone());
        self.save_config();
        let label = info
            .as_ref()
            .and_then(|m| m.label.clone())
            .unwrap_or_else(|| pm_id(&key));
        let badges = info
            .as_ref()
            .map(|m| widgets::badges(&m.caps))
            .unwrap_or_default();
        widgets::ok(&format!(
            "{}  {}  {badges}",
            theme::paint_bold(&label, TEXT),
            theme::paint(&key, DIM)
        ));
        if self.mode == Mode::Agent && info.as_ref().and_then(|m| m.caps.tools) == Some(false) {
            widgets::hint("no native tool calling — agent mode will use text-based tool calls");
        }
    }

    // ── startup screen ──────────────────────────────────────────────────

    /// Lines under the ASCII wordmark: provider health, active model, mode and folder.
    fn home_details(&self) -> Vec<String> {
        let mut out = Vec::new();
        out.push(format!(
            "{}  {}  {}",
            theme::paint("one prompt for every model", MUTED),
            theme::paint("·", FAINT),
            theme::paint(concat!("v", env!("CARGO_PKG_VERSION")), DIM)
        ));
        let mut statuses: Vec<String> = Vec::new();
        for p in &self.reg.providers {
            let row = match &p.status {
                Status::Online(n) => Some((theme::paint("●", OK), TEXT, format!("{n} models"))),
                Status::Offline(why) if !p.spec.local || p.spec.id == "ollama" => {
                    Some((theme::paint("○", ERR), MUTED, why.clone()))
                }
                Status::Offline(_) => None,
                Status::NoKey => Some((
                    theme::paint("○", FAINT),
                    DIM,
                    "no key — /key to connect".to_string(),
                )),
                Status::Unchecked => None,
            };
            if let Some((dot, name_c, note)) = row {
                statuses.push(format!(
                    "{dot} {}  {}",
                    theme::paint(&p.spec.name, name_c),
                    theme::paint(&note, DIM)
                ));
            }
        }
        if !statuses.is_empty() {
            out.push(String::new());
            out.push(statuses.join("    "));
        }
        match &self.model {
            Some((p, m)) => {
                let info = self.reg.model(p, m);
                let label = info
                    .and_then(|i| i.label.clone())
                    .unwrap_or_else(|| m.clone());
                let mut parts: Vec<String> = Vec::new();
                if let Some(c) = info.map(|i| &i.caps) {
                    if c.tools == Some(true) {
                        parts.push("tools".into());
                    }
                    if c.vision == Some(true) {
                        parts.push("vision".into());
                    }
                    if c.thinking == Some(true) {
                        parts.push("think".into());
                    }
                    if let Some(ctx) = c.context {
                        parts.push(widgets::fmt_ctx(ctx));
                    }
                }
                let line = if parts.is_empty() {
                    theme::paint_bold(&label, TEXT)
                } else {
                    format!(
                        "{}  {}",
                        theme::paint_bold(&label, TEXT),
                        theme::paint(&parts.join(" · "), DIM)
                    )
                };
                out.push(line);
            }
            None => out.push(theme::paint(
                "no model yet — run Ollama locally or connect OpenRouter with /key",
                WARN,
            )),
        }
        let mode_c: theme::Rgb = match self.mode {
            Mode::Agent => ACCENT,
            Mode::Chat => ACCENT2,
        };
        out.push(format!(
            "{}  {}  {}",
            theme::chip(self.mode.name(), mode_c),
            theme::paint("·", FAINT),
            theme::paint(&tools::pretty_path(&self.cwd), DIM)
        ));
        let any_online = self
            .reg
            .providers
            .iter()
            .any(|p| matches!(p.status, Status::Online(_)));
        if self.model.is_none() || !any_online {
            out.push(String::new());
            out.push(theme::chip("Get started", ACCENT));
            let step = |cmd: &str, desc: &str| {
                format!("{}   {}", theme::paint(cmd, MUTED), theme::paint(desc, DIM))
            };
            out.push(step("/key openrouter", "connect a cloud key"));
            out.push(step("ollama serve", "or run local models"));
            out.push(step("/model", "pick a model and type a message"));
        }
        out
    }

    /// Plain top-left header used when resuming a conversation.
    pub fn welcome(&self) {
        for row in widgets::wordmark() {
            line(&format!("  {row}"));
        }
        for l in self.home_details() {
            if l.is_empty() {
                line("");
            } else {
                line(&format!("  {l}"));
            }
        }
        line("");
    }

    /// Centred launcher shown before the first message: wordmark, session,
    /// then the input prompt sits in the middle of the screen.
    pub fn show_home(&mut self, hint: Option<&str>) {
        crate::ui::emit("\x1b[2J\x1b[H");
        let (cols, rows) = crossterm::terminal::size()
            .map(|(w, h)| (w as usize, h as usize))
            .unwrap_or((100, 30));
        let width = cols.max(20);
        let rows_n = rows.max(12);
        let mark = widgets::wordmark();
        let details = self.home_details();
        let mark_w = mark
            .iter()
            .map(|l| theme::visible_width(l))
            .max()
            .unwrap_or(0);
        let total = mark.len() + details.len() + 5;
        let top = rows_n.saturating_sub(total) / 2;
        let mut out = "\n".repeat(top);
        let mpad = " ".repeat(width.saturating_sub(mark_w) / 2);
        for l in &mark {
            out.push_str(&mpad);
            out.push_str(l);
            out.push('\n');
        }
        for l in &details {
            if l.is_empty() {
                out.push('\n');
                continue;
            }
            let w = theme::visible_width(l);
            out.push_str(&" ".repeat(width.saturating_sub(w) / 2));
            out.push_str(l);
            out.push('\n');
        }
        out.push('\n');
        crate::ui::emit(&out);
        let panel = width.saturating_sub(8).clamp(12, 64);
        self.editor.indent = width.saturating_sub(panel) / 2;
        self.editor.frame = true;
        self.editor.footer = Some(match hint {
            Some(h) => h.to_string(),
            None => "enter send · @ files · / commands · ? help".to_string(),
        });
        self.editor.placeholder = Some("Ask anything".into());
    }

    pub fn show_status(&self) {
        let model = self
            .model
            .as_ref()
            .map(|(p, m)| {
                self.reg
                    .model(p, m)
                    .and_then(|i| i.label.clone())
                    .unwrap_or_else(|| m.clone())
            })
            .unwrap_or_else(|| "no model".into());
        let cwd = tools::pretty_path(&self.cwd);
        widgets::status_line(
            self.mode.name(),
            &model,
            &cwd,
            self.stats.input + self.stats.output,
            self.pending_images.len(),
            self.perms.yolo,
        );
    }

    // ── commands ────────────────────────────────────────────────────────

    pub async fn command(&mut self, input: &str) -> Flow {
        let (cmd, arg) = match input.split_once(char::is_whitespace) {
            Some((c, a)) => (c, a.trim()),
            None => (input, ""),
        };
        match cmd {
            "/quit" | "/exit" | "/q" => return Flow::Quit,
            "/help" | "/?" => self.help(),
            "/model" | "/models" | "/m" => self.cmd_model(arg).await,
            "/key" | "/api" | "/login" => self.cmd_key(arg).await,
            "/providers" | "/provider" => self.cmd_providers(arg).await,
            "/mode" => {
                self.mode = match arg {
                    "chat" => Mode::Chat,
                    "agent" => Mode::Agent,
                    _ => match self.mode {
                        Mode::Chat => Mode::Agent,
                        Mode::Agent => Mode::Chat,
                    },
                };
                self.cfg.mode = self.mode;
                self.save_config();
                match self.mode {
                    Mode::Agent => widgets::ok(&format!(
                        "{} — tools on, asks before changing anything",
                        theme::paint("agent", ACCENT)
                    )),
                    Mode::Chat => widgets::ok(&format!(
                        "{} — plain conversation, no tools",
                        theme::paint("chat", ACCENT2)
                    )),
                }
            }
            "/think" => self.cmd_think(arg),
            "/image" | "/img" => self.cmd_image(arg),
            "/retry" | "/regen" => {
                match self.history.iter().rposition(|m| {
                    m.role == Role::User
                        && !m.content.starts_with("[tool result")
                        && !m.content.starts_with("[attached by")
                }) {
                    Some(i) => {
                        self.history.truncate(i + 1);
                        return Flow::Turn;
                    }
                    None => widgets::info("nothing to retry"),
                }
            }
            "/undo" => {
                match self.history.iter().rposition(|m| {
                    m.role == Role::User
                        && !m.content.starts_with("[tool result")
                        && !m.content.starts_with("[attached by")
                }) {
                    Some(i) => {
                        let removed = self.history.len() - i;
                        self.history.truncate(i);
                        widgets::ok(&format!("removed the last exchange ({removed} messages)"));
                    }
                    None => widgets::info("nothing to undo"),
                }
            }
            "/clear" | "/new" | "/reset" => {
                self.autosave();
                self.history.clear();
                self.pending_images.clear();
                self.stats = Stats::default();
            }
            "/save" => {
                let name = if arg.is_empty() {
                    format!("chat-{}", tools::fs::today())
                } else {
                    arg.to_string()
                };
                match session::save(&name, self.model_key(), &self.cwd, &self.history) {
                    Ok(p) => widgets::ok(&format!(
                        "saved → {}",
                        theme::paint(&p.display().to_string(), DIM)
                    )),
                    Err(e) => widgets::error(&e.to_string()),
                }
            }
            "/load" | "/resume" => self.cmd_load(arg),
            "/sessions" => self.cmd_load(""),
            "/export" => self.cmd_export(arg),
            "/tools" => self.cmd_tools(),
            "/perms" | "/permissions" => self.cmd_perms(arg),
            "/yolo" => {
                self.perms.yolo = !self.perms.yolo;
                if self.perms.yolo {
                    widgets::warn(&format!(
                        "{} every tool call runs without asking until you exit or run /yolo again",
                        theme::paint_bold("auto-approve on:", ERR)
                    ));
                } else {
                    widgets::ok("auto-approve off — risky tools ask again");
                }
            }
            "/system" => match arg {
                "" => match &self.cfg.system_prompt {
                    Some(s) => widgets::kv("system", s),
                    None => widgets::info("no extra instructions — /system <text> to add some"),
                },
                "reset" | "clear" => {
                    self.cfg.system_prompt = None;
                    self.save_config();
                    widgets::ok("extra instructions removed");
                }
                text => {
                    self.cfg.system_prompt = Some(text.to_string());
                    self.save_config();
                    widgets::ok("instructions saved — used in every conversation");
                }
            },
            "/temp" | "/temperature" => match arg {
                "" => widgets::kv(
                    "temp",
                    &self
                        .cfg
                        .temperature
                        .map(|t| t.to_string())
                        .unwrap_or_else(|| "provider default".into()),
                ),
                "default" | "reset" => {
                    self.cfg.temperature = None;
                    self.save_config();
                    widgets::ok("temperature → provider default");
                }
                v => match v.parse::<f32>() {
                    Ok(t) if (0.0..=2.0).contains(&t) => {
                        self.cfg.temperature = Some(t);
                        self.save_config();
                        widgets::ok(&format!("temperature → {t}"));
                    }
                    _ => widgets::error("temperature must be between 0 and 2"),
                },
            },
            "/cd" => {
                if arg.is_empty() {
                    widgets::kv("folder", &self.cwd.display().to_string());
                } else {
                    let p = tools::resolve(&self.cwd, arg);
                    if p.is_dir() {
                        let _ = std::env::set_current_dir(&p);
                        self.cwd = std::fs::canonicalize(&p).unwrap_or(p);
                        widgets::ok(&format!("folder → {}", self.cwd.display()));
                    } else {
                        widgets::error(&format!("not a directory: {}", p.display()));
                    }
                }
            }
            "/path" => self.cmd_path(arg),
            "/desktop" | "/launcher" => self.cmd_desktop(arg),
            "/stats" | "/usage" => {
                widgets::kv(
                    "tokens",
                    &format!(
                        "{} in · {} out",
                        widgets::fmt_tokens(self.stats.input),
                        widgets::fmt_tokens(self.stats.output)
                    ),
                );
                widgets::kv(
                    "turns",
                    &format!(
                        "{} · {} tool calls",
                        self.stats.turns, self.stats.tool_calls
                    ),
                );
                widgets::kv("history", &format!("{} messages", self.history.len()));
                widgets::kv(
                    "uptime",
                    &format!("{:.0} min", self.started.elapsed().as_secs_f32() / 60.0),
                );
            }
            "/config" | "/settings" => self.cmd_config(),
            "/copy" => self.cmd_copy(),
            "/version" => widgets::kv("clique", concat!("v", env!("CARGO_PKG_VERSION"))),
            other => {
                let needle = other.trim_start_matches('/');
                let near: Vec<&str> = COMMANDS
                    .iter()
                    .map(|c| c.name)
                    .filter(|n| n.contains(needle))
                    .collect();
                widgets::error(&format!("unknown command {other}"));
                if !near.is_empty() {
                    widgets::hint(&format!("did you mean {}?", near.join(", ")));
                }
                widgets::hint("/help lists every command · start a message with // to send text that begins with /");
            }
        }
        Flow::Continue
    }

    fn help(&self) {
        widgets::section("Getting started");
        for tip in [
            "type a message to chat — in agent mode the model can read, search, run and edit",
            "type @ to pick a file · start a message with // to send text that begins with /",
            "↑ recalls earlier messages · ctrl+c cancels a reply or clears the line",
        ] {
            line(&format!("  {}", theme::paint(tip, MUTED)));
        }
        let groups: [(&str, &[&str]); 5] = [
            (
                "Chat",
                &[
                    "/help", "/mode", "/think", "/temp", "/system", "/image", "/retry", "/undo",
                    "/clear", "/copy",
                ],
            ),
            ("Models & providers", &["/model", "/key", "/providers"]),
            ("Sessions", &["/save", "/load", "/export"]),
            ("Agent", &["/tools", "/perms", "/yolo", "/cd", "/stats"]),
            (
                "Setup",
                &["/path", "/desktop", "/config", "/version", "/quit"],
            ),
        ];
        let mut shown: HashSet<&str> = HashSet::new();
        for (title, names) in groups {
            widgets::section(title);
            for name in names {
                let Some(c) = COMMANDS.iter().find(|c| c.name == *name) else {
                    continue;
                };
                shown.insert(c.name);
                self.help_row(c);
            }
        }
        let rest: Vec<&Command> = COMMANDS
            .iter()
            .filter(|c| !shown.contains(c.name))
            .collect();
        if !rest.is_empty() {
            widgets::section("Other");
            for c in rest {
                self.help_row(c);
            }
        }
        widgets::section("Keys");
        let keys = [
            ("enter", "send"),
            ("alt+enter · ctrl+j · \\", "new line"),
            ("tab · →", "complete a command or @file"),
            ("↑ ↓", "history / move between lines"),
            ("@", "pick a file from this folder"),
            ("ctrl+r · ctrl+y", "retry · copy last answer (empty prompt)"),
            ("ctrl+c", "cancel reply · clear line · exit (twice)"),
            (
                "ctrl+w · ctrl+u · ctrl+k",
                "delete word · to start · to end",
            ),
            ("ctrl+l", "clear screen"),
            ("ctrl+d", "exit"),
        ];
        for (k, d) in keys {
            line(&format!(
                "  {}{}{}",
                widgets::keycap(k),
                " ".repeat(34usize.saturating_sub(k.chars().count())),
                theme::paint(d, MUTED)
            ));
        }
        line("");
    }

    fn help_row(&self, c: &Command) {
        let args = if c.args.is_empty() {
            String::new()
        } else {
            format!(" {}", c.args)
        };
        let left = format!("{}{}", c.name, args);
        let pad = 34usize.saturating_sub(left.chars().count());
        line(&format!(
            "  {}{}{}{}",
            theme::paint(c.name, ACCENT),
            theme::paint(&args, DIM),
            " ".repeat(pad),
            theme::paint(c.desc, MUTED)
        ));
    }

    async fn cmd_model(&mut self, arg: &str) {
        if arg == "refresh" {
            self.refresh(None).await;
            widgets::ok(&format!("{} models", self.reg.models.len()));
            return;
        }
        if !arg.is_empty() {
            match self.resolve_model(arg) {
                Ok(pm) => self.set_model(pm),
                Err(e) => widgets::error(&e),
            }
            return;
        }
        if self.reg.models.is_empty() {
            self.refresh(None).await;
        }
        if self.reg.models.is_empty() {
            widgets::warn("no models available — start Ollama (ollama serve) or connect OpenRouter with /key openrouter");
            return;
        }
        let current = self.model_key();
        let choices = widgets::model_choices(&self.reg.models, current.as_deref());
        let start = choices
            .iter()
            .position(|c| Some(&c.key) == current.as_ref())
            .unwrap_or(0);
        let ans = inquire::Select::new("model", choices)
            .with_page_size(14)
            .with_starting_cursor(start)
            .with_help_message("type to filter · ↑↓ move · enter select · esc cancel")
            .prompt();
        if let Ok(c) = ans {
            if let Some((p, m)) = c.key.split_once('/') {
                self.set_model((p.to_string(), m.to_string()));
            }
        }
    }

    async fn cmd_key(&mut self, arg: &str) {
        let mut parts = arg.split_whitespace();
        let target = parts.next().map(str::to_lowercase);
        let clear = parts
            .next()
            .is_some_and(|x| matches!(x, "clear" | "remove" | "delete"));
        let key_ids: Vec<String> = self
            .reg
            .providers
            .iter()
            .map(|p| p.spec.id.clone())
            .chain(["brave".to_string(), "tavily".to_string()])
            .collect();
        let id = match target {
            Some(t) if key_ids.contains(&t) => t,
            Some(t) => {
                widgets::error(&format!(
                    "unknown provider '{t}' — one of: {}",
                    key_ids.join(", ")
                ));
                return;
            }
            None => {
                let opts: Vec<String> = key_ids
                    .iter()
                    .map(|id| {
                        let (name, env) = self.key_meta(id);
                        let state = match self.secrets.source(id, env.as_deref()) {
                            Some("env") => format!("set via {}", env.unwrap_or_default()),
                            Some(_) => "saved".into(),
                            None => "not set".into(),
                        };
                        format!("{id:<11} {name:<16} {state}")
                    })
                    .collect();
                match inquire::Select::new("provider", opts)
                    .with_page_size(12)
                    .prompt()
                {
                    Ok(s) => s.split_whitespace().next().unwrap_or("").to_string(),
                    Err(_) => return,
                }
            }
        };
        let (name, env) = self.key_meta(&id);
        if clear {
            match self.secrets.remove(&id) {
                Ok(true) => widgets::ok(&format!("{name} key removed")),
                Ok(false) => widgets::info("no saved key"),
                Err(e) => widgets::error(&e.to_string()),
            }
            self.reg.set_key(&id, self.secrets.get(&id, env.as_deref()));
            return;
        }
        if let Some(url) = self.reg.provider(&id).and_then(|p| p.spec.key_url.clone()) {
            widgets::hint(&format!("get one at {url}"));
        }
        let key = inquire::Password::new(&format!("{name} API key"))
            .without_confirmation()
            .with_display_mode(inquire::PasswordDisplayMode::Masked)
            .with_help_message("stored encrypted on this machine · enter to save · esc to cancel")
            .prompt();
        let Ok(key) = key else { return };
        let key = key.trim().to_string();
        if key.is_empty() {
            widgets::info("cancelled");
            return;
        }
        if let Err(e) = self.secrets.set(&id, &key) {
            widgets::error(&format!("couldn't save key: {e}"));
            return;
        }
        widgets::ok(&format!("{name} key saved ({})", secrets::mask(&key)));
        if self.reg.provider(&id).is_none() {
            return; // search keys
        }
        self.reg.set_key(&id, Some(key));
        self.refresh(Some(&id)).await;
        match self.reg.provider(&id).map(|p| p.status.clone()) {
            Some(Status::Online(n)) => {
                widgets::ok(&format!("{name}: {n} models available"));
                if self.model.is_none()
                    || self
                        .model
                        .as_ref()
                        .is_some_and(|(p, _)| p == "ollama" && self.cfg.default_model.is_none())
                {
                    let pick = catalog::DEFAULT_PREFERENCE
                        .iter()
                        .find_map(|(p, m)| self.reg.model(p, m))
                        .or_else(|| {
                            self.reg
                                .models
                                .iter()
                                .find(|m| m.provider == id && m.featured)
                        })
                        .or_else(|| self.reg.models.iter().find(|m| m.provider == id));
                    if let Some(m) = pick.map(|m| (m.provider.clone(), m.id.clone())) {
                        self.set_model(m);
                    }
                } else {
                    widgets::hint("/model to switch");
                }
            }
            Some(Status::Offline(why)) => widgets::warn(&format!(
                "{name} didn't accept the key or isn't reachable ({why})"
            )),
            _ => {}
        }
    }

    fn key_meta(&self, id: &str) -> (String, Option<String>) {
        match id {
            "brave" => ("Brave Search".into(), Some("BRAVE_API_KEY".into())),
            "tavily" => ("Tavily".into(), Some("TAVILY_API_KEY".into())),
            _ => self
                .reg
                .provider(id)
                .map(|p| (p.spec.name.clone(), p.spec.key_env.clone()))
                .unwrap_or_else(|| (id.to_string(), None)),
        }
    }

    async fn cmd_providers(&mut self, arg: &str) {
        match arg {
            "" | "refresh" => {
                if arg == "refresh" {
                    self.refresh(None).await;
                }
                widgets::section("Providers");
                for p in &self.reg.providers {
                    let (dot, state) = match &p.status {
                        Status::Online(n) => (
                            theme::paint("●", OK),
                            theme::paint(&format!("{n} models"), MUTED),
                        ),
                        Status::Offline(w) => (theme::paint("●", ERR), theme::paint(w, ERR)),
                        Status::NoKey => (
                            theme::paint("○", FAINT),
                            theme::paint("no key — /key openrouter", DIM),
                        ),
                        Status::Unchecked => {
                            (theme::paint("○", FAINT), theme::paint("not checked", DIM))
                        }
                    };
                    let src = self
                        .secrets
                        .source(&p.spec.id, p.spec.key_env.as_deref())
                        .map(|s| theme::paint(&format!(" · key {s}"), DIM))
                        .unwrap_or_default();
                    line(&format!(
                        "  {dot} {:<12}{:<30}{state}{src}",
                        p.spec.name,
                        theme::truncate(
                            &p.spec
                                .base_url
                                .replace("https://", "")
                                .replace("http://", ""),
                            29
                        ),
                    ));
                }
                line("");
                widgets::hint("/key openrouter · /providers refresh · Ollama URL: --ollama-url or $OLLAMA_HOST");
            }
            _ => widgets::error("usage: /providers [refresh]"),
        }
    }

    fn cmd_think(&mut self, arg: &str) {
        match arg {
            "" => {
                widgets::kv(
                    "reasoning",
                    match self.cfg.think {
                        ThinkMode::Auto => "auto (model default)",
                        ThinkMode::On => "on",
                        ThinkMode::Off => "off",
                    },
                );
                widgets::kv("effort", self.cfg.effort.as_deref().unwrap_or("default"));
                widgets::kv(
                    "display",
                    if self.cfg.show_thinking {
                        "stream reasoning"
                    } else {
                        "compact"
                    },
                );
                widgets::hint("/think on|off|auto · low|medium|high|max|default · show|hide");
                return;
            }
            "on" => self.cfg.think = ThinkMode::On,
            "off" => self.cfg.think = ThinkMode::Off,
            "auto" => self.cfg.think = ThinkMode::Auto,
            "show" => self.cfg.show_thinking = true,
            "hide" => self.cfg.show_thinking = false,
            "low" | "medium" | "high" | "max" | "xhigh" | "minimal" => {
                self.cfg.effort = Some(arg.to_string())
            }
            "default" => self.cfg.effort = None,
            _ => {
                widgets::error("usage: /think on|off|auto|show|hide|low|medium|high|max|default");
                return;
            }
        }
        self.save_config();
        widgets::ok(&format!(
            "reasoning {} · effort {} · {}",
            match self.cfg.think {
                ThinkMode::Auto => "auto",
                ThinkMode::On => "on",
                ThinkMode::Off => "off",
            },
            self.cfg.effort.as_deref().unwrap_or("default"),
            if self.cfg.show_thinking {
                "streamed"
            } else {
                "compact"
            }
        ));
    }

    fn cmd_image(&mut self, arg: &str) {
        match arg {
            "" => {
                if self.pending_images.is_empty() {
                    widgets::info("usage: /image <path> — attaches to your next message (/image clear to drop)");
                } else {
                    let names: Vec<_> =
                        self.pending_images.iter().map(|i| i.name.clone()).collect();
                    widgets::kv("attached", &names.join(", "));
                }
            }
            "clear" => {
                self.pending_images.clear();
                widgets::ok("attachments cleared");
            }
            path => {
                let path = path.trim_matches(|c| c == '"' || c == '\'');
                let p = tools::resolve(&self.cwd, path);
                match tools::image::load(&p) {
                    Ok((img, dims, size)) => {
                        let d = dims.map(|(w, h)| format!("{w}×{h}")).unwrap_or_default();
                        widgets::ok(&format!(
                            "attached {} {}",
                            img.name,
                            theme::paint(&format!("{d} · {}", tools::fs::human_size(size)), DIM)
                        ));
                        self.pending_images.push(img);
                        if let Some((pid, mid)) = &self.model {
                            if self.reg.model(pid, mid).and_then(|m| m.caps.vision) == Some(false) {
                                widgets::warn("the current model doesn't accept images — /model to pick one with vision");
                            }
                        }
                    }
                    Err(e) => widgets::error(&e),
                }
            }
        }
    }

    fn cmd_load(&mut self, arg: &str) {
        let name = if arg.is_empty() {
            let list = session::list();
            if list.is_empty() {
                widgets::info("no saved conversations yet — /save to create one");
                return;
            }
            let opts: Vec<String> = list
                .iter()
                .map(|(n, d, p)| format!("{n:<24} {d}  {p}"))
                .collect();
            match inquire::Select::new("conversation", opts)
                .with_page_size(12)
                .prompt()
            {
                Ok(s) => s.split_whitespace().next().unwrap_or("").to_string(),
                Err(_) => return,
            }
        } else {
            arg.to_string()
        };
        match session::load(&name) {
            Ok(s) => {
                self.history = s.messages;
                let turns = self.history.iter().filter(|m| m.role == Role::User).count();
                widgets::ok(&format!("loaded '{name}' · {turns} turns"));
                if let Some(m) = s.model {
                    if let Some((p, id)) = m.split_once('/') {
                        if self.reg.provider(p).is_some() {
                            self.model = Some((p.to_string(), id.to_string()));
                        }
                    }
                }
                if let Some(last) = self
                    .history
                    .iter()
                    .rev()
                    .find(|m| m.role == Role::Assistant && !m.content.trim().is_empty())
                {
                    let preview: String = last.content.chars().take(300).collect();
                    let mut md = crate::ui::markdown::Markdown::new(crate::ui::content_width());
                    widgets::hint("last answer:");
                    crate::ui::emit(&md.push(&preview));
                    crate::ui::emit(&md.finish());
                }
            }
            Err(e) => widgets::error(&e.to_string()),
        }
    }

    fn cmd_export(&self, arg: &str) {
        if self.history.is_empty() {
            widgets::info("nothing to export yet");
            return;
        }
        let name = if arg.is_empty() {
            format!("clique-{}.md", tools::fs::today())
        } else {
            arg.to_string()
        };
        let path = tools::resolve(&self.cwd, &name);
        match std::fs::write(
            &path,
            session::to_markdown(&self.history, self.model_key().as_deref()),
        ) {
            Ok(()) => widgets::ok(&format!(
                "exported → {}",
                tools::display_path(&self.cwd, &path)
            )),
            Err(e) => widgets::error(&e.to_string()),
        }
    }

    fn cmd_path(&mut self, arg: &str) {
        match arg {
            "" | "status" => match install::path_status() {
                Ok(s) => {
                    widgets::section("PATH");
                    widgets::kv("binary", &s.exe.display().to_string());
                    let link = match s.link_state {
                        LinkState::Ours => {
                            format!("{} → {}", s.link.display(), s.exe.display())
                        }
                        LinkState::Other => format!("{}  (exists, not ours)", s.link.display()),
                        LinkState::Missing => "not installed".to_string(),
                    };
                    widgets::kv("link", &link);
                    let state = if s.on_path {
                        theme::paint("on PATH", OK)
                    } else {
                        theme::paint("not on PATH — /path add", WARN)
                    };
                    widgets::kv("status", &state);
                    if let Some(rc) = &s.rc_file {
                        let entry = if s.rc_configured {
                            theme::paint("PATH entry added", OK)
                        } else {
                            theme::paint("no PATH entry", DIM)
                        };
                        widgets::kv("shell", &format!("{}  {entry}", rc.display()));
                    }
                    widgets::hint("/path add · /path remove · /path status");
                }
                Err(e) => widgets::error(&e),
            },
            "add" | "enable" | "install" => report_action(install::path_add()),
            "remove" | "disable" | "uninstall" | "rm" => report_action(install::path_remove()),
            _ => widgets::error("usage: /path [status|add|remove]"),
        }
    }

    fn cmd_desktop(&mut self, arg: &str) {
        match arg {
            "" | "status" => match install::desktop_status() {
                Ok(entries) => {
                    widgets::section("Desktop launcher");
                    for (path, exists) in entries {
                        let state = if exists {
                            theme::paint("installed", OK)
                        } else {
                            theme::paint("not installed", DIM)
                        };
                        widgets::kv("launcher", &format!("{}  {state}", path.display()));
                    }
                    widgets::hint("/desktop install · /desktop remove · /desktop status");
                }
                Err(e) => widgets::error(&e),
            },
            "install" | "add" | "enable" => report_action(install::desktop_add()),
            "remove" | "uninstall" | "delete" | "rm" => report_action(install::desktop_remove()),
            _ => widgets::error("usage: /desktop [status|install|remove]"),
        }
    }

    fn cmd_tools(&self) {
        widgets::section("Agent tools");
        for t in tools::all() {
            let (p, src) = self.perms.effective(t.name, t.category);
            let pc = match p {
                Perm::Allow => OK,
                Perm::Ask => WARN,
                Perm::Deny => ERR,
            };
            let c = theme::category_color(t.category);
            line(&format!(
                "  {} {:<15}{:<9}{}{}",
                theme::paint("●", c),
                t.name,
                theme::paint(t.category.name(), DIM),
                theme::paint(&format!("{:<7}", p.name()), pc),
                theme::paint(
                    &format!("{}  {}", if src == "default" { "" } else { src }, t.summary),
                    MUTED
                ),
            ));
        }
        line("");
        widgets::hint("read-only tools also ask when the path is outside the working folder · /perms to change");
    }

    fn cmd_perms(&mut self, arg: &str) {
        let parts: Vec<&str> = arg.split_whitespace().collect();
        match parts.as_slice() {
            [] => self.cmd_tools(),
            ["reset"] => {
                self.perms.reset();
                self.save_config();
                widgets::ok("permissions reset to defaults");
            }
            [tool, p] => {
                let Some(def) = tools::find(tool) else {
                    widgets::error(&format!("unknown tool '{tool}'"));
                    return;
                };
                if *p == "default" {
                    self.perms.unset(def.name);
                } else if let Some(perm) = Perm::parse(p) {
                    self.perms.set(def.name, perm);
                } else {
                    widgets::error("permission must be ask, allow, deny or default");
                    return;
                }
                self.save_config();
                let (e, _) = self.perms.effective(def.name, def.category);
                widgets::ok(&format!("{} → {}", def.name, e.name()));
            }
            _ => widgets::error("usage: /perms [<tool> ask|allow|deny|default] | /perms reset"),
        }
    }

    fn cmd_config(&self) {
        widgets::section("Settings");
        widgets::kv(
            "config",
            &crate::config::config_dir()
                .join("config.json")
                .display()
                .to_string(),
        );
        widgets::kv("data", &crate::config::data_dir().display().to_string());
        widgets::kv("model", self.cfg.default_model.as_deref().unwrap_or("auto"));
        widgets::kv("mode", self.mode.name());
        widgets::kv(
            "temp",
            &self
                .cfg
                .temperature
                .map(|t| t.to_string())
                .unwrap_or_else(|| "default".into()),
        );
        widgets::kv("steps", &self.cfg.max_agent_steps.to_string());
        widgets::kv(
            "ollama",
            &self
                .reg
                .provider("ollama")
                .map(|p| p.spec.base_url.clone())
                .unwrap_or_default(),
        );
        widgets::kv(
            "search",
            &if self.secrets.get("brave", Some("BRAVE_API_KEY")).is_some() {
                "Brave".to_string()
            } else if self.secrets.get("tavily", Some("TAVILY_API_KEY")).is_some() {
                "Tavily".to_string()
            } else if let Some(u) = &self.cfg.search.searxng_url {
                format!("SearXNG {u}")
            } else {
                "DuckDuckGo (no key)".to_string()
            },
        );
        line("");
    }

    fn cmd_copy(&self) {
        let Some(last) = self
            .history
            .iter()
            .rev()
            .find(|m| m.role == Role::Assistant && !m.content.trim().is_empty())
        else {
            widgets::info("no answer to copy yet");
            return;
        };
        // OSC 52 asks the terminal to set the clipboard; works over SSH in most modern terminals.
        use base64::Engine;
        let b64 = base64::engine::general_purpose::STANDARD.encode(last.content.as_bytes());
        crate::ui::emit(&format!("\x1b]52;c;{b64}\x07"));
        widgets::ok(&format!(
            "copied {} characters (needs a terminal with OSC 52 clipboard support)",
            last.content.chars().count()
        ));
    }

    pub fn autosave(&self) {
        if self.history.iter().any(|m| m.role == Role::User) {
            let _ = session::save("last", self.model_key(), &self.cwd, &self.history);
        }
    }

    /// Build the user message for a prompt, attaching pending images.
    pub fn push_user(&mut self, text: &str) {
        let mut m = Message::user(text);
        m.images = std::mem::take(&mut self.pending_images);
        self.history.push(m);
    }
}
