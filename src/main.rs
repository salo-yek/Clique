//! Clique — a secure, elegant AI gateway for local and cloud models in your terminal.
//!
//! Copyright (c) 2026 saloyek. MIT licensed.

mod agent;
mod app;
mod config;
mod install;
mod message;
mod permissions;
mod providers;
mod secrets;
mod session;
mod textcalls;
mod tools;
mod ui;

use app::{App, Flow};
use clap::Parser;
use config::{Config, Mode};
use std::io::{IsTerminal, Read};
use std::process::ExitCode;
use std::time::{Duration, Instant};
use ui::input::Input;
use ui::widgets;

#[derive(Parser)]
#[command(
    name = "clique",
    version,
    about = "A secure, elegant AI gateway for local & cloud models in your terminal"
)]
struct Cli {
    /// Ask a single question and exit. Piped stdin is appended as context.
    prompt: Vec<String>,
    /// Model to use: provider/model, a model id, or a unique part of one.
    #[arg(short, long)]
    model: Option<String>,
    /// Start in agent mode (tools enabled).
    #[arg(long, conflicts_with = "chat")]
    agent: bool,
    /// Start in chat mode (no tools).
    #[arg(long)]
    chat: bool,
    /// Resume the previous conversation.
    #[arg(short = 'c', long = "continue")]
    resume: bool,
    /// Ollama server URL (default http://localhost:11434 or $OLLAMA_HOST).
    #[arg(long)]
    ollama_url: Option<String>,
    /// List available models and exit.
    #[arg(long)]
    list_models: bool,
    /// Create a double-click launcher (desktop shortcut + app menu entry) and exit.
    #[arg(long)]
    install_desktop: bool,
    /// Remove the double-click launcher and exit.
    #[arg(long)]
    remove_desktop: bool,
    /// Link the clique binary into ~/.local/bin and add it to your shell PATH, then exit.
    #[arg(long)]
    add_path: bool,
    /// Remove the clique binary link and its PATH entry, then exit.
    #[arg(long)]
    remove_path: bool,
    /// Disable colours.
    #[arg(long)]
    no_color: bool,
}

type ActionResult = Result<Vec<String>, String>;
type SystemAction = fn() -> ActionResult;

fn system_action(cli: &Cli) -> Option<ExitCode> {
    let actions: [(bool, SystemAction); 4] = [
        (cli.add_path, install::path_add),
        (cli.remove_path, install::path_remove),
        (cli.install_desktop, install::desktop_add),
        (cli.remove_desktop, install::desktop_remove),
    ];
    if !actions.iter().any(|(on, _)| *on) {
        return None;
    }
    let mut ok = true;
    for (on, run) in actions {
        if !on {
            continue;
        }
        match run() {
            Ok(lines) => {
                for line in lines {
                    println!("  {line}");
                }
            }
            Err(e) => {
                eprintln!("  clique: {e}");
                ok = false;
            }
        }
    }
    Some(if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}

/// Read piped stdin. When a prompt was also given, stdin is optional context: if no data
/// arrives promptly (an inherited, never-closed stdin in cron/CI/IDEs), don't wait for it.
/// Once the first byte arrives, the whole input is read however long the producer takes.
fn read_piped_stdin(has_prompt: bool) -> String {
    enum Msg {
        Started,
        Done(Vec<u8>),
    }
    let (tx, rx) = std::sync::mpsc::channel::<Msg>();
    std::thread::spawn(move || {
        let mut stdin = std::io::stdin().lock();
        let mut first = [0u8; 1];
        let mut all = Vec::new();
        if let Ok(1) = stdin.read(&mut first) {
            let _ = tx.send(Msg::Started);
            all.push(first[0]);
            let _ = stdin.read_to_end(&mut all);
        }
        let _ = tx.send(Msg::Done(all));
    });
    let first = if has_prompt && !stdin_is_pipe_or_file() {
        match rx.recv_timeout(Duration::from_millis(1500)) {
            Ok(m) => m,
            Err(_) => return String::new(),
        }
    } else {
        match rx.recv() {
            Ok(m) => m,
            Err(_) => return String::new(),
        }
    };
    let bytes = match first {
        Msg::Done(b) => b,
        Msg::Started => match rx.recv() {
            Ok(Msg::Done(b)) => b,
            _ => Vec::new(),
        },
    };
    String::from_utf8_lossy(&bytes).into_owned()
}

/// A real pipe (`cmd | clique`) or redirected file (`clique < f`): worth waiting for.
fn stdin_is_pipe_or_file() -> bool {
    #[cfg(unix)]
    {
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(0, &mut st) } != 0 {
            return false;
        }
        let kind = st.st_mode & libc::S_IFMT;
        kind == libc::S_IFIFO || kind == libc::S_IFREG
    }
    #[cfg(not(unix))]
    {
        true
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    let stdin_tty = std::io::stdin().is_terminal();
    let stdout_tty = std::io::stdout().is_terminal();
    ui::theme::init(cli.no_color);
    ui::install_panic_hook();
    widgets::init_inquire();

    if let Some(code) = system_action(&cli) {
        return code;
    }

    let mut cfg = Config::load();
    if let Some(u) = &cli.ollama_url {
        cfg.ollama_url = Some(u.clone());
    }

    let mut prompt = cli.prompt.join(" ");
    let piped = if stdin_tty || cli.list_models {
        String::new()
    } else {
        read_piped_stdin(!prompt.trim().is_empty())
    };
    let one_shot = !prompt.trim().is_empty() || !piped.trim().is_empty() || cli.list_models;
    let interactive = !one_shot && stdin_tty && stdout_tty;
    if !one_shot && !interactive {
        eprintln!("clique: interactive mode needs a terminal — pass a prompt, e.g. clique \"explain this\" < file.txt");
        return ExitCode::from(2);
    }

    let mut app = App::new(cfg, interactive, one_shot && !stdout_tty);
    if cli.agent {
        app.mode = Mode::Agent;
    } else if cli.chat || (one_shot && !cli.agent) {
        app.mode = Mode::Chat;
    }

    if interactive {
        ui::screen::init();
    }

    app.refresh(None).await;
    app.choose_default_model(cli.model.as_deref());

    if cli.list_models {
        for m in &app.reg.models {
            let label = m.label.clone().unwrap_or_default();
            println!("{:<48} {}", m.key(), label);
        }
        return ExitCode::SUCCESS;
    }

    if one_shot {
        if !piped.trim().is_empty() {
            prompt = if prompt.trim().is_empty() {
                piped
            } else {
                format!("{prompt}\n\n<stdin>\n{}\n</stdin>", piped.trim_end())
            };
        }
        app.push_user(&prompt);
        if let Err(e) = agent::run_turn(&mut app).await {
            eprintln!("clique: {e:#}");
            return ExitCode::FAILURE;
        }
        let failed = app
            .history
            .last()
            .is_none_or(|m| m.role != message::Role::Assistant);
        return if failed {
            ExitCode::FAILURE
        } else {
            ExitCode::SUCCESS
        };
    }

    let mut startup_note: Option<String> = None;
    if cli.resume {
        match session::load("last") {
            Ok(s) => {
                app.history = s.messages;
            }
            Err(_) => startup_note = Some("no previous conversation to resume".into()),
        }
    }

    let mut home = app.history.is_empty();
    if !home {
        app.welcome();
    }
    if cli.resume && !app.history.is_empty() {
        let turns = app
            .history
            .iter()
            .filter(|m| m.role == message::Role::User)
            .count();
        widgets::ok(&format!("resumed previous conversation · {turns} turns"));
    }

    let mut last_interrupt: Option<Instant> = None;
    let mut home_hint = startup_note;
    loop {
        if home {
            app.show_home(home_hint.as_deref());
            home_hint = None;
        } else {
            app.show_status();
        }
        let (p, w) = widgets::prompt(app.mode == Mode::Agent);
        let input = match app.editor.read(&p, w) {
            Ok(i) => i,
            Err(e) => {
                widgets::error(&format!("terminal error: {e}"));
                break;
            }
        };
        match input {
            Input::Eof => break,
            Input::Shortcut(cmd) => {
                if home {
                    home = false;
                    ui::screen::clear_body();
                    app.editor.reset_layout();
                }
                app.editor.placeholder = None;
                app.editor.clear_submitted();
                match app.command(cmd).await {
                    Flow::Quit => break,
                    Flow::Continue => {}
                    Flow::Turn => {
                        if let Err(e) = agent::run_turn(&mut app).await {
                            widgets::error(&format!("{e:#}"));
                        }
                        app.autosave();
                    }
                }
            }
            Input::Interrupt => {
                if last_interrupt.is_some_and(|t| t.elapsed() < Duration::from_secs(2)) {
                    break;
                }
                last_interrupt = Some(Instant::now());
                if home {
                    home_hint = Some("press ctrl+c again to exit".into());
                } else {
                    widgets::hint("press ctrl+c again to exit");
                }
                continue;
            }
            Input::Line(text) => {
                let trimmed = text.trim();
                if trimmed.is_empty() {
                    app.editor.clear_submitted();
                    continue;
                }
                let was_home = home;
                if home {
                    home = false;
                    ui::screen::clear_body();
                    app.editor.reset_layout();
                }
                app.editor.placeholder = None;
                app.editor.clear_submitted();
                // A bare `?` is shorthand for /help.
                let trimmed = if trimmed == "?" { "/help" } else { trimmed };
                let mut reset_home = false;
                // `//text` sends a message that starts with a slash.
                let run = if trimmed.starts_with('/') && !trimmed.starts_with("//") {
                    if was_home {
                        widgets::command_echo(trimmed);
                    }
                    let clearing = matches!(trimmed, "/clear" | "/new" | "/reset");
                    match app.command(trimmed).await {
                        Flow::Quit => break,
                        Flow::Continue => {
                            reset_home = clearing;
                            false
                        }
                        Flow::Turn => true,
                    }
                } else {
                    let msg = trimmed
                        .strip_prefix('/')
                        .filter(|_| trimmed.starts_with("//"))
                        .unwrap_or(&text);
                    let body = msg.trim_end();
                    app.push_user(body);
                    widgets::user_message(body);
                    true
                };
                if reset_home {
                    home = true;
                    app.editor.reset_layout();
                    ui::screen::reset();
                    continue;
                }
                if run {
                    if let Err(e) = agent::run_turn(&mut app).await {
                        widgets::error(&format!("{e:#}"));
                    }
                    app.autosave();
                }
            }
        }
    }
    app.autosave();
    ui::screen::finish();
    ui::line("");
    widgets::hint("bye — clique -c resumes this conversation");
    ExitCode::SUCCESS
}
