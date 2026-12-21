//! Line editor: history, multi-line input, bracketed paste, word motions and a
//! slash-command menu with ghost-text completion.

use super::theme::{self, ACCENT, ACCENT2, DIM, FAINT, MUTED, TEXT};
use crossterm::event::{
    self, DisableBracketedPaste, EnableBracketedPaste, Event, KeyCode, KeyEvent, KeyEventKind,
    KeyModifiers,
};
use crossterm::{execute, terminal};
use std::cell::RefCell;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use unicode_width::UnicodeWidthChar;

pub struct Command {
    pub name: &'static str,
    pub args: &'static str,
    pub desc: &'static str,
}

pub enum Input {
    Line(String),
    Interrupt,
    Eof,
    /// A key pressed on an empty prompt that runs a command (e.g. ctrl+r → /retry).
    Shortcut(&'static str),
}

pub struct Editor {
    history: Vec<String>,
    path: Option<PathBuf>,
    commands: &'static [Command],
    pub models: Vec<String>,
    /// Dim text shown on an empty prompt (e.g. "ask anything · / for commands").
    pub placeholder: Option<String>,
    /// Root that `@file` mentions are completed from.
    pub root: PathBuf,
    /// Left padding applied to every prompt/menu line (centred home layout).
    pub indent: usize,
    /// One-off message shown under the composer instead of the status line.
    pub hint: Option<String>,
    /// Left half of the status line under the composer (model · mode · folder).
    pub status_left: Option<String>,
    /// Right half of that line (tokens, attachments, `? for shortcuts`).
    pub status_right: Option<String>,
    /// Frame the composer between two quiet horizontal rules.
    pub frame: bool,
    files: RefCell<FileCache>,
    last_rows: usize,
}

struct FileCache {
    at: Instant,
    list: Vec<String>,
}

#[derive(Default)]
struct State {
    buf: Vec<char>,
    cur: usize,
    hist_idx: Option<usize>,
    draft: Vec<char>,
    sel: usize,
    menu_off: bool,
    files_off: bool,
    rows_above: usize,
}

const MENU_MAX: usize = 8;

impl Editor {
    pub fn new(path: Option<PathBuf>, commands: &'static [Command]) -> Editor {
        let history = path
            .as_ref()
            .and_then(|p| std::fs::read_to_string(p).ok())
            .map(|t| {
                t.lines()
                    .filter_map(|l| serde_json::from_str::<String>(l).ok())
                    .collect()
            })
            .unwrap_or_default();
        Editor {
            history,
            path,
            commands,
            models: Vec::new(),
            placeholder: None,
            root: PathBuf::from("."),
            indent: 0,
            hint: None,
            status_left: None,
            status_right: None,
            frame: true,
            files: RefCell::new(FileCache {
                at: Instant::now() - Duration::from_secs(10),
                list: Vec::new(),
            }),
            last_rows: 0,
        }
    }

    /// Return to the plain, flush-left transcript layout.
    pub fn reset_layout(&mut self) {
        self.indent = 0;
        self.hint = None;
        self.last_rows = 0;
    }

    /// Erase the input block that was just submitted, leaving the cursor at its first row.
    pub fn clear_submitted(&self) {
        let up = self.last_rows + 1;
        print_raw(&format!("\r\x1b[{up}A\x1b[J"));
    }

    fn remember(&mut self, line: &str) {
        if line.trim().is_empty() || self.history.last().map(|l| l == line).unwrap_or(false) {
            return;
        }
        self.history.push(line.to_string());
        if self.history.len() > 1000 {
            self.history.drain(..self.history.len() - 1000);
        }
        if let Some(p) = &self.path {
            if let Some(dir) = p.parent() {
                let _ = std::fs::create_dir_all(dir);
            }
            let text: String = self
                .history
                .iter()
                .map(|l| format!("{}\n", serde_json::to_string(l).unwrap_or_default()))
                .collect();
            let _ = std::fs::write(p, text);
        }
    }

    fn matches(&self, st: &State) -> Vec<&'static Command> {
        if st.menu_off || st.buf.first() != Some(&'/') || st.buf.iter().any(|c| c.is_whitespace()) {
            return Vec::new();
        }
        let typed: String = st.buf.iter().collect();
        let needle = typed.trim_start_matches('/');
        let mut scored: Vec<(i32, usize, &'static Command)> = self
            .commands
            .iter()
            .enumerate()
            .filter_map(|(i, c)| fuzzy_score(c.name, needle).map(|s| (s, i, c)))
            .collect();
        scored.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
        scored.into_iter().map(|(_, _, c)| c).collect()
    }

    fn file_list(&self) -> Vec<String> {
        let mut cache = self.files.borrow_mut();
        if cache.at.elapsed() > Duration::from_secs(5) {
            cache.list = walk_files(&self.root, 2000);
            cache.at = Instant::now();
        }
        cache.list.clone()
    }

    /// `@path` candidates at the cursor, best fuzzy matches first.
    fn mention_matches(&self, st: &State) -> Vec<String> {
        if st.files_off {
            return Vec::new();
        }
        let Some(tok) = token_at(st) else {
            return Vec::new();
        };
        let Some(prefix) = tok.strip_prefix('@') else {
            return Vec::new();
        };
        let mut scored: Vec<(i32, String)> = self
            .file_list()
            .into_iter()
            .filter_map(|f| fuzzy_score(&f, prefix).map(|s| (s, f)))
            .collect();
        scored.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
        scored.into_iter().map(|(_, f)| f).take(24).collect()
    }

    pub fn read(&mut self, prompt: &str, prompt_w: usize) -> io::Result<Input> {
        terminal::enable_raw_mode()?;
        let _ = execute!(io::stdout(), EnableBracketedPaste);
        let mut st = State::default();
        let res = self.run(&mut st, prompt, prompt_w);
        let _ = execute!(io::stdout(), DisableBracketedPaste);
        terminal::disable_raw_mode()?;
        if let Ok(Input::Line(l)) = &res {
            self.remember(l);
        }
        res
    }

    fn run(&mut self, st: &mut State, prompt: &str, pw: usize) -> io::Result<Input> {
        self.render(st, prompt, pw, false);
        loop {
            let ev = event::read()?;
            match ev {
                Event::Key(k) if k.kind != KeyEventKind::Release => {
                    if let Some(done) = self.key(st, k) {
                        self.render(st, prompt, pw, true);
                        self.last_rows = st.rows_above;
                        print_raw("\r\n");
                        return Ok(done);
                    }
                }
                Event::Paste(s) => {
                    let s = s
                        .replace("\r\n", "\n")
                        .replace('\r', "\n")
                        .replace('\t', "    ");
                    for c in s.chars().filter(|c| !c.is_control() || *c == '\n') {
                        insert(st, c);
                    }
                }
                Event::Resize(..) => {}
                _ => continue,
            }
            self.render(st, prompt, pw, false);
        }
    }

    fn key(&mut self, st: &mut State, k: KeyEvent) -> Option<Input> {
        let ctrl = k.modifiers.contains(KeyModifiers::CONTROL);
        let alt = k.modifiers.contains(KeyModifiers::ALT);
        let shift = k.modifiers.contains(KeyModifiers::SHIFT);
        let menu = self.matches(st);
        let files = self.mention_matches(st);
        match k.code {
            KeyCode::Enter => {
                if !menu.is_empty() {
                    let c = menu[st.sel.min(menu.len() - 1)];
                    let typed: String = st.buf.iter().collect();
                    if typed != c.name {
                        set(st, c.name);
                        if !c.args.is_empty() && !c.args.starts_with('[') {
                            insert(st, ' ');
                            return None;
                        }
                    }
                    return Some(Input::Line(c.name.to_string()));
                }
                if alt || shift {
                    insert(st, '\n');
                } else if st.cur > 0 && st.buf[st.cur - 1] == '\\' {
                    st.buf[st.cur - 1] = '\n';
                } else {
                    let s: String = st.buf.iter().collect();
                    return Some(Input::Line(s));
                }
            }
            KeyCode::Char('j') if ctrl => insert(st, '\n'),
            KeyCode::Char('r') if ctrl && st.buf.is_empty() => {
                return Some(Input::Shortcut("/retry"));
            }
            KeyCode::Char('y') if ctrl && st.buf.is_empty() => {
                return Some(Input::Shortcut("/copy"));
            }
            KeyCode::Char('c') if ctrl => {
                if st.buf.is_empty() {
                    return Some(Input::Interrupt);
                }
                st.buf.clear();
                st.cur = 0;
            }
            KeyCode::Char('d') if ctrl => {
                if st.buf.is_empty() {
                    return Some(Input::Eof);
                }
                if st.cur < st.buf.len() {
                    st.buf.remove(st.cur);
                }
            }
            KeyCode::Char('a') if ctrl => st.cur = line_start(st),
            KeyCode::Char('e') if ctrl => st.cur = line_end(st),
            KeyCode::Char('u') if ctrl => {
                let s = line_start(st);
                st.buf.drain(s..st.cur);
                st.cur = s;
            }
            KeyCode::Char('k') if ctrl => {
                let e = line_end(st);
                st.buf.drain(st.cur..e);
            }
            KeyCode::Char('w') if ctrl => delete_word_back(st),
            KeyCode::Char('l') if ctrl => {
                print_raw("\x1b[2J\x1b[H");
                st.rows_above = 0;
            }
            KeyCode::Home => st.cur = line_start(st),
            KeyCode::End => st.cur = line_end(st),
            KeyCode::Backspace if ctrl || alt => delete_word_back(st),
            KeyCode::Backspace => {
                if st.cur > 0 {
                    st.cur -= 1;
                    st.buf.remove(st.cur);
                }
                st.menu_off = false;
            }
            KeyCode::Delete => {
                if st.cur < st.buf.len() {
                    st.buf.remove(st.cur);
                }
            }
            KeyCode::Left if ctrl || alt => st.cur = word_left(st),
            KeyCode::Right if ctrl || alt => st.cur = word_right(st),
            KeyCode::Left => st.cur = st.cur.saturating_sub(1),
            KeyCode::Right => {
                if st.cur == st.buf.len() {
                    if let Some(f) = files.get(st.sel.min(files.len().saturating_sub(1))) {
                        complete_mention(st, f);
                    } else if let Some(c) = menu.get(st.sel) {
                        set(st, c.name);
                    }
                } else {
                    st.cur += 1;
                }
            }
            KeyCode::Tab => {
                if let Some(f) = files.get(st.sel.min(files.len().saturating_sub(1))) {
                    complete_mention(st, f);
                } else if let Some(c) = menu.get(st.sel.min(menu.len().saturating_sub(1))) {
                    set(st, c.name);
                    if !c.args.is_empty() {
                        insert(st, ' ');
                    }
                } else {
                    self.complete_arg(st);
                }
            }
            KeyCode::Up => {
                if !files.is_empty() {
                    st.sel = if st.sel == 0 {
                        files.len() - 1
                    } else {
                        st.sel - 1
                    };
                } else if !menu.is_empty() {
                    st.sel = if st.sel == 0 {
                        menu.len() - 1
                    } else {
                        st.sel - 1
                    };
                } else if cur_line(st) > 0 {
                    move_vertical(st, -1);
                } else {
                    self.history_prev(st);
                }
            }
            KeyCode::Down => {
                if !files.is_empty() {
                    st.sel = (st.sel + 1) % files.len();
                } else if !menu.is_empty() {
                    st.sel = (st.sel + 1) % menu.len();
                } else if cur_line(st) < line_count(st) - 1 {
                    move_vertical(st, 1);
                } else {
                    self.history_next(st);
                }
            }
            KeyCode::Esc => {
                if !menu.is_empty() {
                    st.menu_off = true;
                } else if !files.is_empty() {
                    st.files_off = true;
                }
            }
            KeyCode::Char(c) if !ctrl || alt => {
                insert(st, c);
                st.sel = 0;
            }
            _ => {}
        }
        None
    }

    fn complete_arg(&self, st: &mut State) {
        let text: String = st.buf.iter().collect();
        let Some(rest) = text.strip_prefix("/model ") else {
            return;
        };
        let hits: Vec<&String> = self
            .models
            .iter()
            .filter(|m| {
                m.starts_with(rest) || m.split('/').nth(1).is_some_and(|id| id.starts_with(rest))
            })
            .collect();
        if hits.len() == 1 {
            set(st, &format!("/model {}", hits[0]));
        } else if hits.len() > 1 {
            // Extend to the longest common prefix.
            let first = hits[0].as_str();
            let mut n = first.len();
            for h in &hits[1..] {
                n = n.min(
                    first
                        .bytes()
                        .zip(h.bytes())
                        .take_while(|(a, b)| a == b)
                        .count(),
                );
            }
            if n > rest.len() && first.is_char_boundary(n) {
                set(st, &format!("/model {}", &first[..n]));
            }
        }
    }

    fn history_prev(&self, st: &mut State) {
        if self.history.is_empty() {
            return;
        }
        let idx = match st.hist_idx {
            None => {
                st.draft = st.buf.clone();
                self.history.len() - 1
            }
            Some(0) => 0,
            Some(i) => i - 1,
        };
        st.hist_idx = Some(idx);
        st.buf = self.history[idx].chars().collect();
        st.cur = st.buf.len();
        st.menu_off = true;
    }

    fn history_next(&self, st: &mut State) {
        let Some(i) = st.hist_idx else { return };
        if i + 1 >= self.history.len() {
            st.hist_idx = None;
            st.buf = std::mem::take(&mut st.draft);
        } else {
            st.hist_idx = Some(i + 1);
            st.buf = self.history[i + 1].chars().collect();
        }
        st.cur = st.buf.len();
    }

    fn render(&self, st: &mut State, prompt: &str, pw: usize, final_: bool) {
        let width = super::term_width().max(20);
        let indent = self.indent.min(width.saturating_sub(20));
        let margin = " ".repeat(indent);
        let mut out = String::from("\r");
        if st.rows_above > 0 {
            out.push_str(&format!("\x1b[{}A", st.rows_above));
        }
        out.push_str("\x1b[J");

        let panel_w = width.saturating_sub(2 * indent).max(20);
        let rule = theme::paint(&"─".repeat(panel_w), FAINT);
        if self.frame {
            out.push_str(&margin);
            out.push_str(&rule);
            out.push_str("\r\n");
        }

        let text: String = st.buf.iter().collect();
        let lines: Vec<&str> = text.split('\n').collect();
        let (cl, cc) = cursor_line_col(st);
        let cont = " ".repeat(pw);

        let menu = if final_ { Vec::new() } else { self.matches(st) };
        let files = if final_ {
            Vec::new()
        } else {
            self.mention_matches(st)
        };
        let needle = text.trim_start_matches('/').to_string();
        let sel = st.sel.min(menu.len().saturating_sub(1));

        let inner = if self.frame { "  " } else { "" };
        let inner_w = inner.len();
        let avail = if self.frame {
            panel_w.saturating_sub(inner_w + pw).max(8)
        } else {
            width.saturating_sub(indent + pw).max(8)
        };
        let mut row = 0usize;
        let mut cursor = (0usize, 0usize);
        let mut end = (0usize, 0usize);
        let mut end_w = 0usize;
        if self.frame {
            // The composer wraps inside its panel instead of across the terminal.
            let mut rows: Vec<(usize, usize, String, bool)> = Vec::new();
            for (i, l) in lines.iter().enumerate() {
                for (k, (chunk, start)) in wrap_chunks(l, avail).into_iter().enumerate() {
                    rows.push((i, start, chunk, k == 0));
                }
            }
            let last = rows.len().saturating_sub(1);
            for (vi, (li, start, chunk, first)) in rows.iter().enumerate() {
                if vi > 0 {
                    out.push_str("\r\n");
                }
                out.push_str(&margin);
                out.push_str(inner);
                out.push_str(if *first && *li == 0 { prompt } else { &cont });
                if *first && *li == 0 && chunk.starts_with('/') {
                    let (cmd, rest) = chunk.split_at(chunk.find(' ').unwrap_or(chunk.len()));
                    out.push_str(&theme::paint(cmd, ACCENT));
                    out.push_str(rest);
                } else {
                    out.push_str(chunk);
                }
                let col = indent + inner_w + pw + str_width(chunk);
                if *li == cl && *start <= cc {
                    let before: String = chunk.chars().take(cc - *start).collect();
                    cursor = (row, indent + inner_w + pw + str_width(&before));
                }
                if vi == last {
                    end = (row, col);
                    end_w = col;
                }
                row += 1;
            }
        } else {
            for (i, l) in lines.iter().enumerate() {
                if i > 0 {
                    out.push_str("\r\n");
                }
                out.push_str(&margin);
                out.push_str(inner);
                out.push_str(if i == 0 { prompt } else { &cont });
                if i == 0 && l.starts_with('/') {
                    let (cmd, rest) = l.split_at(l.find(' ').unwrap_or(l.len()));
                    out.push_str(&theme::paint(cmd, ACCENT));
                    out.push_str(rest);
                } else {
                    out.push_str(l);
                }
                let lw = indent + inner_w + pw + str_width(l);
                if i == cl {
                    let before: String = l.chars().take(cc).collect();
                    let cw = indent + inner_w + pw + str_width(&before);
                    cursor = (row + cw / width, cw % width);
                }
                if i == lines.len() - 1 {
                    let total = lw;
                    end = (row + total / width, total % width);
                    end_w = total;
                }
                row += lw.max(1).div_ceil(width);
            }
        }
        if !final_ && menu.is_empty() && st.buf.is_empty() {
            if let Some(p) = &self.placeholder {
                let room = avail.saturating_sub(1);
                if room > 8 {
                    out.push_str(&theme::paint(&theme::truncate(p, room), FAINT));
                }
            }
        }
        if !self.frame && end.1 == 0 && end_w > 0 {
            out.push_str("\r\n");
        }
        let mut menu_rows = 0usize;
        let menu_open = !files.is_empty() || !menu.is_empty();
        let row_w = super::widgets::rule_w()
            .min(width.saturating_sub(2 * indent + 2))
            .max(20);
        if !final_ && !menu_open && self.frame {
            out.push_str("\r\n");
            out.push_str(&margin);
            out.push_str(&rule);
            menu_rows += 1;
        }
        if !final_ && !menu_open {
            let row = if let Some(h) = &self.hint {
                theme::paint(h, DIM)
            } else {
                let left = self.status_left.clone().unwrap_or_default();
                let right = self.status_right.clone().unwrap_or_default();
                let (lw, rw) = (theme::visible_width(&left), theme::visible_width(&right));
                let pad = panel_w.saturating_sub(2 * inner_w + lw + rw);
                if pad >= 2 {
                    format!("{left}{}{right}", " ".repeat(pad))
                } else {
                    left
                }
            };
            if !row.is_empty() {
                out.push_str("\r\n");
                out.push_str(&margin);
                out.push_str(inner);
                out.push_str(&row);
                menu_rows += 1;
            }
        }
        if menu_open {
            let label = if files.is_empty() {
                "commands"
            } else {
                "files"
            };
            let info = if files.is_empty() {
                if menu.len() > MENU_MAX {
                    format!("{} of {} · ↑↓ scroll", sel + 1, menu.len())
                } else if menu.len() > 1 {
                    format!("{} commands · ↑↓ select · tab fill", menu.len())
                } else {
                    "tab to complete".to_string()
                }
            } else {
                let fsel = st.sel.min(files.len().saturating_sub(1));
                if files.len() == 1 {
                    "tab to insert".to_string()
                } else {
                    format!("{} of {} · ↑↓ select · tab insert", fsel + 1, files.len())
                }
            };
            let left = theme::chip(label, ACCENT);
            let pad = row_w
                .saturating_sub(theme::visible_width(&left) + theme::visible_width(&info))
                .max(2);
            out.push_str(&format!(
                "\r\n{margin}{inner}{left}{}{}",
                " ".repeat(pad),
                theme::paint(&info, DIM)
            ));
            menu_rows += 1;
        }
        if !files.is_empty() {
            let fsel = st.sel.min(files.len().saturating_sub(1));
            let prefix = token_at(st)
                .and_then(|t| t.strip_prefix('@').map(|s| s.to_string()))
                .unwrap_or_default();
            let start = menu_window(files.len(), fsel, MENU_MAX);
            for (i, f) in files.iter().enumerate().skip(start).take(MENU_MAX) {
                if i == fsel {
                    let w = str_width(f);
                    let pad = row_w.saturating_sub(2 + w);
                    let bg = theme::bg(theme::SELECT);
                    let fg_acc = theme::fg(ACCENT);
                    let fg_text = theme::fg(TEXT);
                    let reset = theme::reset();
                    out.push_str(&format!(
                        "\r\n{margin}  {bg}{fg_acc}❯ {fg_text}{}{}{reset}",
                        name_runs(f, &prefix, TEXT, ACCENT2),
                        " ".repeat(pad)
                    ));
                } else {
                    out.push_str(&format!(
                        "\r\n{margin}    {}",
                        paint_name(f, &prefix, false)
                    ));
                }
                menu_rows += 1;
            }
        } else {
            let start = menu_window(menu.len(), sel, MENU_MAX);
            let tail_w = row_w.saturating_sub(14);
            for (i, c) in menu.iter().enumerate().skip(start).take(MENU_MAX) {
                let args_src = c.args.to_string();
                let (desc, args) = if args_src.is_empty() {
                    (theme::truncate(c.desc, tail_w), String::new())
                } else {
                    let a = theme::truncate(&args_src, tail_w.saturating_sub(6));
                    let a_w = str_width(&a);
                    let d_w = tail_w.saturating_sub(a_w + 2);
                    (theme::truncate(c.desc, d_w), a)
                };
                let name_pad = " ".repeat(12usize.saturating_sub(c.name.chars().count()));
                if i == sel {
                    let extra = if args.is_empty() {
                        0
                    } else {
                        2 + str_width(&args)
                    };
                    let used = 2 + 12 + str_width(&desc) + extra;
                    let pad = row_w.saturating_sub(used);
                    let bg = theme::bg(theme::SELECT);
                    let fg_acc = theme::fg(ACCENT);
                    let fg_text = theme::fg(TEXT);
                    let fg_dim = theme::fg(DIM);
                    let reset = theme::reset();
                    let runs = name_runs(c.name, &needle, TEXT, ACCENT2);
                    out.push_str(&format!(
                        "\r\n{margin}  {bg}{fg_acc}❯ {}{runs}{name_pad}{fg_text}{desc}",
                        theme::bold()
                    ));
                    if !args.is_empty() {
                        out.push_str(&format!("  {fg_dim}{args}"));
                    }
                    out.push_str(&format!("{}{reset}", " ".repeat(pad)));
                } else {
                    let name = paint_name(c.name, &needle, false);
                    let mut row = format!(
                        "\r\n{margin}    {name}{name_pad}{}",
                        theme::paint(&desc, MUTED)
                    );
                    if !args.is_empty() {
                        row.push_str(&format!("  {}", theme::paint(&args, DIM)));
                    }
                    out.push_str(&row);
                }
                menu_rows += 1;
            }
        }
        if !final_ && menu_open && self.frame {
            out.push_str("\r\n");
            out.push_str(&margin);
            out.push_str(&rule);
            menu_rows += 1;
        }
        let base = usize::from(self.frame);
        let target = if final_ { end } else { cursor };
        let target = (target.0 + base, target.1);
        let now = end.0 + base + menu_rows;
        if now > target.0 {
            out.push_str(&format!("\x1b[{}A", now - target.0));
        }
        out.push('\r');
        if target.1 > 0 {
            out.push_str(&format!("\x1b[{}C", target.1));
        }
        st.rows_above = target.0;
        print_raw(&out);
    }
}

/// Files under `root`, relative, skipping hidden and build directories.
fn walk_files(root: &Path, max: usize) -> Vec<String> {
    let mut out = Vec::new();
    let mut stack = vec![(root.to_path_buf(), 0usize)];
    while let Some((dir, depth)) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in rd.flatten() {
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().to_string();
            if name.starts_with('.')
                || matches!(
                    name.as_str(),
                    "target" | "node_modules" | "dist" | "build" | "vendor" | "__pycache__"
                )
            {
                continue;
            }
            let Ok(ft) = entry.file_type() else { continue };
            if ft.is_dir() {
                if depth < 4 {
                    stack.push((path, depth + 1));
                }
            } else if ft.is_file() {
                if let Ok(rel) = path.strip_prefix(root) {
                    out.push(rel.to_string_lossy().replace('\\', "/"));
                }
                if out.len() >= max {
                    out.sort();
                    return out;
                }
            }
        }
    }
    out.sort();
    out
}

/// Whitespace-delimited token containing the cursor, as (start, end).
fn token_bounds(st: &State) -> (usize, usize) {
    let mut start = st.cur;
    while start > 0 && !st.buf[start - 1].is_whitespace() {
        start -= 1;
    }
    let mut end = st.cur;
    while end < st.buf.len() && !st.buf[end].is_whitespace() {
        end += 1;
    }
    (start, end)
}

fn token_at(st: &State) -> Option<String> {
    let (start, end) = token_bounds(st);
    (end > start).then(|| st.buf[start..end].iter().collect())
}

/// Replace the `@token` at the cursor with a completed path.
fn complete_mention(st: &mut State, path: &str) {
    let (start, end) = token_bounds(st);
    let replacement: Vec<char> = format!("@{path}").chars().collect();
    st.cur = start + replacement.len();
    st.buf.splice(start..end, replacement);
}

/// Positions of `needle`'s characters inside `name`, matched as a case-insensitive
/// subsequence. `None` when `needle` isn't contained in that order.
fn fuzzy_positions(name: &str, needle: &str) -> Option<Vec<usize>> {
    if needle.is_empty() {
        return Some(Vec::new());
    }
    let mut want = needle.chars().peekable();
    let mut out = Vec::new();
    for (i, c) in name.chars().enumerate() {
        if want.peek().is_some_and(|n| n.eq_ignore_ascii_case(&c)) {
            out.push(i);
            want.next();
        }
    }
    want.peek().is_none().then_some(out)
}

/// Higher is better: prefixes first, then contiguous runs, then earlier matches.
fn fuzzy_score(name: &str, needle: &str) -> Option<i32> {
    let pos = fuzzy_positions(name, needle)?;
    if needle.is_empty() {
        return Some(0);
    }
    let mut score = 0i32;
    if name
        .trim_start_matches('/')
        .to_lowercase()
        .starts_with(&needle.to_lowercase())
    {
        score += 100;
    }
    score += pos.windows(2).filter(|w| w[1] == w[0] + 1).count() as i32 * 10;
    score -= pos[0] as i32;
    score -= name.chars().count() as i32 / 8;
    Some(score)
}

/// A command name with the characters you typed highlighted.
fn paint_name(name: &str, needle: &str, selected: bool) -> String {
    let hits = fuzzy_positions(name, needle).unwrap_or_default();
    let mut out = String::new();
    for (i, c) in name.chars().enumerate() {
        let s = c.to_string();
        if hits.contains(&i) {
            out.push_str(&theme::paint_bold(&s, ACCENT));
        } else if selected {
            out.push_str(&theme::paint_bold(&s, theme::TEXT));
        } else {
            out.push_str(&theme::paint(&s, theme::TEXT));
        }
    }
    out
}

/// Like `paint_name`, but only switches colour so a selected row keeps its background.
fn name_runs(name: &str, needle: &str, base: theme::Rgb, hit: theme::Rgb) -> String {
    let hits = fuzzy_positions(name, needle).unwrap_or_default();
    let mut out = String::new();
    for (i, c) in name.chars().enumerate() {
        let col = if !needle.is_empty() && hits.contains(&i) {
            hit
        } else {
            base
        };
        out.push_str(&theme::fg(col));
        out.push(c);
    }
    out
}

/// First index of the visible window for a menu of `len` entries with `sel` selected.
fn menu_window(len: usize, sel: usize, max: usize) -> usize {
    if len <= max || max == 0 {
        return 0;
    }
    let sel = sel.min(len - 1);
    sel.saturating_sub(max - 1).min(len - max)
}

fn print_raw(s: &str) {
    let _g = super::OUT.lock().unwrap_or_else(|e| e.into_inner());
    let mut o = io::stdout().lock();
    let _ = o.write_all(s.as_bytes());
    let _ = o.flush();
}

fn str_width(s: &str) -> usize {
    s.chars().map(|c| c.width().unwrap_or(0)).sum()
}

/// Split a logical line into visual chunks of at most `w` columns, each paired
/// with the index of its first character in the line.
fn wrap_chunks(line: &str, w: usize) -> Vec<(String, usize)> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut start = 0usize;
    let mut used = 0usize;
    for (i, c) in line.chars().enumerate() {
        let cw = c.width().unwrap_or(0);
        if used + cw > w && !cur.is_empty() {
            out.push((std::mem::take(&mut cur), start));
            start = i;
            used = 0;
        }
        cur.push(c);
        used += cw;
    }
    out.push((cur, start));
    out
}

fn insert(st: &mut State, c: char) {
    let c = if c == '\t' { ' ' } else { c };
    st.buf.insert(st.cur, c);
    st.cur += 1;
    st.hist_idx = None;
    st.files_off = false;
}

fn set(st: &mut State, s: &str) {
    st.buf = s.chars().collect();
    st.cur = st.buf.len();
}

fn line_start(st: &State) -> usize {
    st.buf[..st.cur]
        .iter()
        .rposition(|c| *c == '\n')
        .map_or(0, |p| p + 1)
}

fn line_end(st: &State) -> usize {
    st.buf[st.cur..]
        .iter()
        .position(|c| *c == '\n')
        .map_or(st.buf.len(), |p| st.cur + p)
}

fn cur_line(st: &State) -> usize {
    st.buf[..st.cur].iter().filter(|c| **c == '\n').count()
}

fn line_count(st: &State) -> usize {
    st.buf.iter().filter(|c| **c == '\n').count() + 1
}

fn cursor_line_col(st: &State) -> (usize, usize) {
    (cur_line(st), st.cur - line_start(st))
}

fn move_vertical(st: &mut State, dir: i32) {
    let col = st.cur - line_start(st);
    if dir < 0 {
        let start = line_start(st);
        if start == 0 {
            return;
        }
        let prev_end = start - 1;
        let prev_start = st.buf[..prev_end]
            .iter()
            .rposition(|c| *c == '\n')
            .map_or(0, |p| p + 1);
        st.cur = (prev_start + col).min(prev_end);
    } else {
        let end = line_end(st);
        if end >= st.buf.len() {
            return;
        }
        let next_start = end + 1;
        let next_end = st.buf[next_start..]
            .iter()
            .position(|c| *c == '\n')
            .map_or(st.buf.len(), |p| next_start + p);
        st.cur = (next_start + col).min(next_end);
    }
}

fn word_left(st: &State) -> usize {
    let mut i = st.cur;
    while i > 0 && !st.buf[i - 1].is_alphanumeric() {
        i -= 1;
    }
    while i > 0 && st.buf[i - 1].is_alphanumeric() {
        i -= 1;
    }
    i
}

fn word_right(st: &State) -> usize {
    let mut i = st.cur;
    let n = st.buf.len();
    while i < n && !st.buf[i].is_alphanumeric() {
        i += 1;
    }
    while i < n && st.buf[i].is_alphanumeric() {
        i += 1;
    }
    i
}

fn delete_word_back(st: &mut State) {
    let to = word_left(st);
    st.buf.drain(to..st.cur);
    st.cur = to;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn st(s: &str, cur: usize) -> State {
        State {
            buf: s.chars().collect(),
            cur,
            ..Default::default()
        }
    }

    #[test]
    fn chunks_wrap_inside_the_panel() {
        assert_eq!(
            wrap_chunks("abcdefgh", 3),
            vec![
                ("abc".to_string(), 0),
                ("def".to_string(), 3),
                ("gh".to_string(), 6)
            ]
        );
        assert_eq!(wrap_chunks("", 4), vec![(String::new(), 0)]);
    }

    #[test]
    fn motions() {
        let mut s = st("hello big world", 15);
        assert_eq!(word_left(&s), 10);
        delete_word_back(&mut s);
        assert_eq!(s.buf.iter().collect::<String>(), "hello big ");
        let mut m = st("ab\ncdef\ng", 6);
        move_vertical(&mut m, -1);
        assert_eq!(m.cur, 2);
        move_vertical(&mut m, 1);
        assert_eq!(m.cur, 5);
        assert_eq!(cursor_line_col(&m), (1, 2));
    }

    static CMDS: [Command; 4] = [
        Command {
            name: "/model",
            args: "[name]",
            desc: "",
        },
        Command {
            name: "/mode",
            args: "",
            desc: "",
        },
        Command {
            name: "/help",
            args: "",
            desc: "",
        },
        Command {
            name: "/yolo",
            args: "",
            desc: "",
        },
    ];

    #[test]
    fn menu_filters_by_prefix() {
        let e = Editor::new(None, &CMDS);
        let s = st("/mo", 3);
        let m: Vec<_> = e.matches(&s).iter().map(|c| c.name).collect();
        assert_eq!(m, vec!["/model", "/mode"]);
        let s = st("/model x", 8);
        assert!(e.matches(&s).is_empty());
    }

    #[test]
    fn menu_matches_fuzzy_subsequences() {
        let e = Editor::new(None, &CMDS);
        let s = st("/ylo", 4);
        let m: Vec<_> = e.matches(&s).iter().map(|c| c.name).collect();
        assert_eq!(m, vec!["/yolo"]);
        assert_eq!(fuzzy_positions("/model", "mdl"), Some(vec![1, 3, 5]));
        assert_eq!(fuzzy_positions("/model", "xyz"), None);
    }

    #[test]
    fn mentions_complete() {
        let mut s = st("look at @src/ma", 14);
        assert_eq!(token_at(&s).as_deref(), Some("@src/ma"));
        complete_mention(&mut s, "src/main.rs");
        assert_eq!(s.buf.iter().collect::<String>(), "look at @src/main.rs");
        assert_eq!(s.cur, 20);
    }

    #[test]
    fn menu_window_follows_selection() {
        assert_eq!(menu_window(3, 0, 8), 0);
        assert_eq!(menu_window(26, 0, 8), 0);
        assert_eq!(menu_window(26, 7, 8), 0);
        assert_eq!(menu_window(26, 8, 8), 1);
        assert_eq!(menu_window(26, 25, 8), 18);
        assert_eq!(menu_window(26, 99, 8), 18);
        assert_eq!(menu_window(26, 3, 0), 0);
    }
}
