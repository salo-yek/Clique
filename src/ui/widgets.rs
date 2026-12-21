//! Reusable pieces of the interface: banner, status line, tool rows, permission prompt,
//! pickers and small message helpers.

use super::theme::{
    self, Rgb, ACCENT, ACCENT2, DIM, ERR, FAINT, MUTED, OK, TEXT, THINK_LINE, WARN,
};
use super::{emit, line};
use crate::providers::{Caps, ModelInfo};
use unicode_width::UnicodeWidthChar;

/// Everything a turn writes sits on this margin, under its marker.
const BODY: &str = "    ";

pub fn ok(msg: &str) {
    line(&format!("  {} {}", theme::paint("✓", OK), msg));
}
pub fn info(msg: &str) {
    line(&format!(
        "  {} {}",
        theme::paint("•", ACCENT),
        theme::paint(msg, MUTED)
    ));
}
pub fn warn(msg: &str) {
    line(&format!("  {} {}", theme::paint("!", WARN), msg));
}
pub fn error(msg: &str) {
    line(&format!("  {} {}", theme::paint("✗", ERR), msg));
}
pub fn hint(msg: &str) {
    line(&format!("    {}", theme::paint(msg, DIM)));
}

pub fn kv(key: &str, value: &str) {
    line(&format!(
        "  {}  {value}",
        theme::paint(&format!("{key:<8}"), DIM)
    ));
}

pub fn section(title: &str) {
    line("");
    line(&format!("  {}", theme::chip(title, ACCENT)));
}

/// A key you can press, in bold ink.
pub fn keycap(k: &str) -> String {
    theme::chip(k, TEXT)
}

// ── visual language ─────────────────────────────────────────────────────────
//
// A quiet, marker-led transcript. The block wordmark opens the session; every
// assistant step and tool call is marked with a dot, tool output hangs off a
// corner glyph, the user speaks from a tinted block, and keys are shown as
// bold caps. No vertical bars anywhere.

pub fn rule_w() -> usize {
    super::term_width().saturating_sub(4).clamp(16, 96)
}

/// "Clique" in a wide slanted ASCII face, from the `lean` figlet alphabet.
const WORDMARK: [&str; 7] = [
    r"     _/_/_/  _/  _/",
    r"  _/        _/        _/_/_/  _/    _/    _/_/",
    r" _/        _/  _/  _/    _/  _/    _/  _/_/_/_/",
    r"_/        _/  _/  _/    _/  _/    _/  _/",
    r" _/_/_/  _/  _/    _/_/_/    _/_/_/    _/_/_/",
    r"                      _/",
    r"                     _/",
];

pub fn wordmark() -> Vec<String> {
    WORDMARK
        .iter()
        .map(|row| theme::paint_bold(row, TEXT))
        .collect()
}

/// Echo a slash command that was submitted from the centred home screen.
pub fn command_echo(text: &str) {
    line(&format!(
        "  {} {}",
        theme::paint("❯", ACCENT),
        theme::paint(text, ACCENT)
    ));
}

pub fn badges(c: &Caps) -> String {
    let mut v = Vec::new();
    if c.tools == Some(true) {
        v.push(theme::paint("tools", ACCENT2));
    }
    if c.vision == Some(true) {
        v.push(theme::paint("vision", theme::INFO));
    }
    if c.thinking == Some(true) {
        v.push(theme::paint("think", ACCENT));
    }
    if let Some(ctx) = c.context {
        v.push(theme::paint(&fmt_ctx(ctx), DIM));
    }
    v.join(&theme::paint(" · ", FAINT))
}

pub fn fmt_ctx(n: u64) -> String {
    if n >= 1_000_000 {
        let m = n as f64 / 1e6;
        if (m.fract()).abs() < 0.05 {
            format!("{}M ctx", m.round() as u64)
        } else {
            format!("{m:.1}M ctx")
        }
    } else if n >= 1000 {
        format!("{}k ctx", n / 1000)
    } else {
        format!("{n} ctx")
    }
}

pub fn fmt_tokens(n: u64) -> String {
    if n >= 1_000_000 {
        format!("{:.1}M", n as f64 / 1e6)
    } else if n >= 10_000 {
        format!("{}k", n / 1000)
    } else if n >= 1000 {
        format!("{:.1}k", n as f64 / 1000.0)
    } else {
        format!("{n}")
    }
}

/// The prompt itself: returns (styled, visible width).
pub fn prompt(agent: bool) -> (String, usize) {
    let c = if agent { ACCENT } else { ACCENT2 };
    (format!("{} ", theme::paint_bold("❯", c)), 2)
}

/// Word-wrap plain text to `width` columns, preserving blank lines and breaking
/// overlong words. Used for the printed user message.
fn wrap_plain(text: &str, width: usize) -> Vec<String> {
    let width = width.max(1);
    let mut out = Vec::new();
    for raw in text.split('\n') {
        let expanded = raw.replace('\t', "    ");
        let line = expanded.trim_end();
        if line.trim().is_empty() {
            out.push(String::new());
            continue;
        }
        let mut cur = String::new();
        let mut cur_w = 0usize;
        for word in line.split_whitespace() {
            let word_w: usize = word.chars().map(|c| c.width().unwrap_or(0)).sum();
            if cur_w > 0 && cur_w + 1 + word_w > width {
                out.push(std::mem::take(&mut cur));
                cur_w = 0;
            }
            if word_w > width {
                for ch in word.chars() {
                    let cw = ch.width().unwrap_or(0);
                    if cur_w > 0 && cur_w + cw > width {
                        out.push(std::mem::take(&mut cur));
                        cur_w = 0;
                    }
                    cur.push(ch);
                    cur_w += cw;
                }
            } else {
                if cur_w > 0 {
                    cur.push(' ');
                    cur_w += 1;
                }
                cur.push_str(word);
                cur_w += word_w;
            }
        }
        if !cur.is_empty() {
            out.push(cur);
        }
    }
    if out.is_empty() {
        out.push(String::new());
    }
    out
}

/// Echo a submitted user message: a chevron in the gutter, plain text after it.
pub fn user_message(text: &str) {
    line("");
    let inner = rule_w().saturating_sub(4);
    for (i, l) in wrap_plain(text, inner).iter().enumerate() {
        if i == 0 {
            line(&format!(
                "  {} {}",
                theme::paint("›", ACCENT2),
                theme::paint(l, TEXT)
            ));
        } else {
            line(&format!("    {}", theme::paint(l, TEXT)));
        }
    }
}

/// Left text at its own indent, right text flush to the margin.
fn spread(left: &str, right: &str) -> String {
    if right.is_empty() {
        return left.to_string();
    }
    let target = 2 + rule_w();
    let (lw, rw) = (theme::visible_width(left), theme::visible_width(right));
    let pad = target.saturating_sub(lw + rw).max(2);
    format!("{left}{}{right}", " ".repeat(pad))
}

/// "2s", "1m 12s" — how long a turn worked.
pub fn fmt_duration(secs: f32) -> String {
    let s = secs.max(0.0);
    if s < 60.0 {
        if s < 10.0 {
            format!("{s:.1}s")
        } else {
            format!("{s:.0}s")
        }
    } else {
        let m = (s / 60.0).floor();
        format!("{m:.0}m {:.0}s", s - m * 60.0)
    }
}

/// Local wall-clock time, e.g. `4:24 PM`.
pub fn clock_now() -> String {
    let epoch = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let (h, m) = local_hm(epoch);
    let (h12, ampm) = match h % 12 {
        0 => (12, if h < 12 { "AM" } else { "PM" }),
        n => (n, if h < 12 { "AM" } else { "PM" }),
    };
    format!("{h12}:{m:02} {ampm}")
}

#[cfg(unix)]
fn local_hm(epoch: i64) -> (i64, i64) {
    unsafe {
        let mut tm: libc::tm = std::mem::zeroed();
        let t = epoch as libc::time_t;
        if libc::localtime_r(&t, &mut tm).is_null() {
            return utc_hm(epoch);
        }
        (tm.tm_hour as i64, tm.tm_min as i64)
    }
}

#[cfg(not(unix))]
fn local_hm(epoch: i64) -> (i64, i64) {
    utc_hm(epoch)
}

fn utc_hm(epoch: i64) -> (i64, i64) {
    let mins = (epoch / 60).rem_euclid(1440);
    (mins / 60, mins % 60)
}

/// Codex-style meta line under a reply: how long it worked, and when.
pub fn worked(secs: f32) {
    line(&format!(
        "{BODY}{} {} {}",
        theme::paint(&format!("Worked for {}", fmt_duration(secs)), DIM),
        theme::paint("•", FAINT),
        theme::paint(&clock_now(), DIM)
    ));
}

fn thought_line(secs: f32, _chars: usize) -> String {
    format!(
        "{BODY}{} {}",
        theme::paint("✦", THINK_LINE),
        theme::paint_italic(&format!("thought for {secs:.1}s"), DIM)
    )
}

/// Compact one-line summary shown when thought text is hidden.
pub fn thought_summary(secs: f32, chars: usize) {
    line(&thought_line(secs, chars));
}

/// Opening line of the expanded thinking block.
pub fn thinking_start() {
    line(&format!("{BODY}{}", theme::tag("thinking", THINK_LINE)));
}

/// Closing caption under the expanded thinking block.
pub fn thinking_end(secs: f32, chars: usize) {
    line(&thought_line(secs, chars));
}

pub fn tool_start(name: &str, cat: crate::tools::Category, desc: &str) {
    let c = theme::category_color(cat);
    let label = crate::tools::display_name(name).unwrap_or(name);
    let width = super::term_width();
    let d = theme::truncate(desc, width.saturating_sub(label.len() + 12).max(10));
    line(&format!(
        "  {} {}  {}",
        theme::paint("⏺", c),
        theme::paint_bold(label, c),
        theme::paint(&d, MUTED)
    ));
}

pub fn tool_end(ok_: bool, summary: &str, ms: u128) {
    let t = if ms >= 1000 {
        format!("{:.1}s", ms as f64 / 1000.0)
    } else {
        format!("{ms}ms")
    };
    let width = super::term_width();
    let s = theme::truncate(summary, width.saturating_sub(18).max(10));
    let body = if ok_ {
        theme::paint(&s, MUTED)
    } else {
        theme::paint(&format!("✗ {s}"), ERR)
    };
    line(&format!(
        "{BODY}  {} {body} {}",
        theme::paint("⎿", FAINT),
        theme::paint(&format!("· {t}"), FAINT)
    ));
}

pub fn shell_line(text: &str, is_err: bool) {
    let width = super::term_width();
    let t = theme::truncate(text, width.saturating_sub(12).max(10));
    let c = if is_err {
        theme::Rgb(240, 118, 138)
    } else {
        DIM
    };
    line(&format!("{BODY}  {}", theme::paint(&t, c)));
}

pub struct PermissionView<'a> {
    pub tool: &'a str,
    pub category: crate::tools::Category,
    pub what: String,
    pub detail: Vec<String>,
    pub outside_cwd: bool,
}

/// Draw the permission prompt and read one choice.
/// Returns 'y' once, 's' session, 'a' always, 'n' deny, 'N' never, None = stop the turn.
pub fn permission(v: &PermissionView) -> Option<char> {
    let c = theme::category_color(v.category);
    let target = 2 + rule_w();
    let verb = match v.category {
        crate::tools::Category::Write => "change a file",
        crate::tools::Category::Delete => "delete a file",
        crate::tools::Category::Shell => "run a shell command",
        crate::tools::Category::Network => "access the network",
        crate::tools::Category::Read => "read a file",
        crate::tools::Category::System => "inspect the system",
        crate::tools::Category::Compute => "compute something",
    };
    let head = format!(
        "  {} {}  {}?",
        theme::paint("⏺", WARN),
        theme::paint_bold("Allow", WARN),
        theme::paint_bold(v.tool, c)
    );
    let mut card: Vec<String> = vec![String::new(), spread(&head, &theme::paint(verb, DIM))];
    for l in v.what.lines().take(6) {
        card.push(format!(
            "{BODY}{}",
            theme::truncate(l, target.saturating_sub(4))
        ));
    }
    for d in &v.detail {
        card.push(format!("{BODY}{d}"));
    }
    if v.outside_cwd {
        card.push(format!(
            "{BODY}{} {}",
            theme::paint("!", WARN),
            theme::paint("outside the working directory", WARN)
        ));
    }
    let options: [(char, &str, Rgb); 6] = [
        ('y', "allow once", OK),
        ('s', "allow for this session", OK),
        ('a', "always allow", OK),
        ('n', "deny", ERR),
        ('N', "never ask", ERR),
        ('\x1b', "stop this turn", DIM),
    ];
    let live = super::screen::active();
    let choice = if live {
        choose_option(&options, &card).and_then(|i| {
            let k = options[i].0;
            (k != '\x1b').then_some(k)
        })
    } else {
        for l in &card {
            line(l);
        }
        choose_option(&options, &[]).and_then(|i| {
            let k = options[i].0;
            (k != '\x1b').then_some(k)
        })
    };
    let (mark, label, col) = match choice {
        Some('s') => ("✓", "allowed for this session", OK),
        Some('a') => ("✓", "always allowed", OK),
        Some('n') => ("✗", "declined", ERR),
        Some('N') => ("✗", "never allowed", ERR),
        Some(_) => ("✓", "approved", OK),
        None => ("·", "stopped", DIM),
    };
    let result = format!(
        "{BODY}{} {}",
        theme::paint(mark, col),
        theme::paint(label, DIM)
    );
    if live {
        let mut block = String::new();
        for l in &card {
            block.push_str(l);
            block.push('\n');
        }
        block.push_str(&result);
        block.push_str("\n\n");
        emit(&block);
    } else {
        line(&result);
        line("");
    }
    choice
}

/// Arrow-key chooser: ↑↓ move, enter confirm, esc stop. Returns the selected index.
/// In full-screen mode the card prelude and options are drawn as a transient overlay
/// just above the docked composer instead of scrolling inline.
fn choose_option(options: &[(char, &str, Rgb)], prelude: &[String]) -> Option<usize> {
    use crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
    use crossterm::terminal;
    if terminal::enable_raw_mode().is_err() {
        return None;
    }
    let row_w = rule_w().saturating_sub(2);
    let option_rows = |sel: usize| -> Vec<String> {
        let mut out = Vec::new();
        for (i, (k, label, col)) in options.iter().enumerate() {
            let key = if *k == '\x1b' {
                "esc".to_string()
            } else {
                k.to_string()
            };
            let key_pad = " ".repeat(3usize.saturating_sub(key.chars().count()));
            if i == sel {
                let plain_len = 2 + 3 + 1 + label.chars().count();
                let pad = row_w.saturating_sub(plain_len);
                let bg = theme::bg(theme::SELECT);
                let fg_acc = theme::fg(ACCENT);
                let fg_key = theme::fg(*col);
                let fg_text = theme::fg(TEXT);
                let reset = theme::reset();
                out.push(format!(
                    "{BODY}{bg}{fg_acc}❯ {fg_key}{}{key}{key_pad} {fg_text}{label}{}{reset}",
                    theme::bold(),
                    " ".repeat(pad),
                ));
            } else {
                out.push(format!(
                    "{BODY}  {}{} {}",
                    theme::chip(&key, *col),
                    key_pad,
                    theme::paint(label, MUTED)
                ));
            }
        }
        out
    };
    let mut sel = 0usize;
    let live = super::screen::active();
    let show = |sel: usize| -> Vec<String> {
        let mut rows = prelude.to_vec();
        rows.extend(option_rows(sel));
        rows
    };
    if live {
        super::screen::set_live(show(sel));
    } else {
        emit(&(option_rows(sel).join("\r\n") + "\r\n"));
    }
    let res = loop {
        match event::read() {
            Ok(Event::Key(k)) if k.kind != KeyEventKind::Release => {
                match k.code {
                    KeyCode::Up | KeyCode::Left => {
                        sel = if sel == 0 { options.len() - 1 } else { sel - 1 };
                    }
                    KeyCode::Down | KeyCode::Right => sel = (sel + 1) % options.len(),
                    KeyCode::Enter => break Some(sel),
                    KeyCode::Esc => break None,
                    KeyCode::Char('c') if k.modifiers.contains(KeyModifiers::CONTROL) => {
                        break None
                    }
                    KeyCode::Char(c) => {
                        if let Some(i) = options.iter().position(|(k, _, _)| *k == c) {
                            break Some(i);
                        }
                        continue;
                    }
                    _ => continue,
                }
                if live {
                    super::screen::set_live(show(sel));
                } else {
                    emit(&format!(
                        "\x1b[{}A\x1b[J{}",
                        options.len(),
                        option_rows(sel).join("\r\n") + "\r\n"
                    ));
                }
            }
            Ok(Event::Resize(..)) if live => super::screen::set_live(show(sel)),
            Ok(_) => {}
            Err(_) => break None,
        }
    };
    let _ = terminal::disable_raw_mode();
    if live {
        super::screen::clear_live();
    } else {
        emit(&format!("\x1b[{}A\x1b[J", options.len()));
    }
    res
}

/// Diff-style preview lines for write/edit permission cards.
pub fn preview_edit(old: &str, new: &str) -> Vec<String> {
    let mut v = Vec::new();
    let max = 8;
    let o: Vec<&str> = old.lines().collect();
    let n: Vec<&str> = new.lines().collect();
    for l in o.iter().take(max) {
        v.push(theme::paint(&format!("- {}", theme::truncate(l, 90)), ERR));
    }
    if o.len() > max {
        v.push(theme::paint(&format!("  … {} more", o.len() - max), DIM));
    }
    for l in n.iter().take(max) {
        v.push(theme::paint(&format!("+ {}", theme::truncate(l, 90)), OK));
    }
    if n.len() > max {
        v.push(theme::paint(&format!("  … {} more", n.len() - max), DIM));
    }
    v
}

pub fn preview_write(content: &str, existing_lines: Option<usize>) -> Vec<String> {
    let n = content.lines().count();
    let mut v = vec![theme::paint(
        &match existing_lines {
            Some(old) => format!("overwrite · {old} → {n} lines"),
            None => format!("new file · {n} lines"),
        },
        MUTED,
    )];
    for l in content.lines().take(6) {
        v.push(theme::paint(&format!("+ {}", theme::truncate(l, 90)), OK));
    }
    if n > 6 {
        v.push(theme::paint(&format!("  … {} more lines", n - 6), DIM));
    }
    v
}

// ── pickers ─────────────────────────────────────────────────────────────────

pub fn init_inquire() {
    use inquire::ui::{Attributes, Color, RenderConfig, StyleSheet, Styled};
    let rgb = |c: Rgb| Color::Rgb {
        r: c.0,
        g: c.1,
        b: c.2,
    };
    let mut rc = RenderConfig::default_colored();
    if theme::enabled() {
        rc.prompt_prefix = Styled::new("❯").with_fg(rgb(ACCENT));
        rc.answered_prompt_prefix = Styled::new("✓").with_fg(rgb(OK));
        rc.highlighted_option_prefix = Styled::new("❯").with_fg(rgb(ACCENT));
        rc.scroll_up_prefix = Styled::new("↑").with_fg(rgb(DIM));
        rc.scroll_down_prefix = Styled::new("↓").with_fg(rgb(DIM));
        rc.selected_option = Some(
            StyleSheet::new()
                .with_fg(rgb(TEXT))
                .with_attr(Attributes::BOLD),
        );
        rc.option = StyleSheet::new().with_fg(rgb(TEXT));
        rc.help_message = StyleSheet::new().with_fg(rgb(DIM));
        rc.answer = StyleSheet::new().with_fg(rgb(ACCENT2));
        rc.prompt = StyleSheet::new().with_attr(Attributes::BOLD);
        rc.text_input = StyleSheet::new().with_fg(rgb(TEXT));
        rc.placeholder = StyleSheet::new().with_fg(rgb(FAINT));
    } else {
        rc = RenderConfig::empty();
    }
    inquire::set_global_render_config(rc);
}

pub struct ModelChoice {
    pub key: String,
    pub text: String,
}

impl std::fmt::Display for ModelChoice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.text)
    }
}

pub fn model_choices(models: &[ModelInfo], current: Option<&str>) -> Vec<ModelChoice> {
    let width = super::term_width().saturating_sub(4);
    let id_w = models
        .iter()
        .map(|m| m.id.chars().count())
        .max()
        .unwrap_or(10)
        .clamp(12, 34);
    models
        .iter()
        .map(|m| {
            let key = m.key();
            let mark = if Some(key.as_str()) == current {
                "●"
            } else {
                " "
            };
            let place = if m.provider == "ollama" {
                "local"
            } else {
                "cloud"
            };
            let mut caps = Vec::new();
            if m.caps.tools == Some(true) {
                caps.push("tools");
            }
            if m.caps.vision == Some(true) {
                caps.push("vision");
            }
            if m.caps.thinking == Some(true) {
                caps.push("think");
            }
            let ctx = m
                .caps
                .context
                .map(|c| fmt_ctx(c).replace(" ctx", ""))
                .unwrap_or_default();
            let label = m.label.clone().unwrap_or_default();
            let note = if m.offline { "listing unavailable" } else { "" };
            let text = format!(
                "{mark} {place}  {:<id_w$}  {:<20}  {:<17} {:>5}  {note}",
                theme::truncate(&m.id, id_w + 1),
                theme::truncate(&label, 21),
                caps.join(" "),
                ctx,
            );
            ModelChoice {
                key,
                text: theme::truncate(text.trim_end(), width),
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wraps_user_text() {
        let lines = wrap_plain("one two three four\n\nsupercalifragilistic", 10);
        assert_eq!(lines[0], "one two");
        assert_eq!(lines[1], "three four");
        assert_eq!(lines[2], "");
        assert!(lines[3..].iter().all(|l| l.width_at_most(10)));
        assert_eq!(lines[3..].concat(), "supercalifragilistic");
    }

    trait WidthAtMost {
        fn width_at_most(&self, n: usize) -> bool;
    }
    impl WidthAtMost for String {
        fn width_at_most(&self, n: usize) -> bool {
            self.chars()
                .map(|c| unicode_width::UnicodeWidthChar::width(c).unwrap_or(0))
                .sum::<usize>()
                <= n
        }
    }

    #[test]
    fn formats_durations() {
        assert_eq!(fmt_duration(0.84), "0.8s");
        assert_eq!(fmt_duration(2.0), "2.0s");
        assert_eq!(fmt_duration(42.4), "42s");
        assert_eq!(fmt_duration(75.0), "1m 15s");
        assert_eq!(utc_hm(0), (0, 0));
    }

    #[test]
    fn formats_numbers() {
        assert_eq!(fmt_ctx(1_000_000), "1M ctx");
        assert_eq!(fmt_ctx(131_072), "131k ctx");
        assert_eq!(fmt_tokens(1234), "1.2k");
        assert_eq!(fmt_tokens(45_000), "45k");
        assert_eq!(fmt_tokens(12), "12");
    }

    #[test]
    fn wordmark_is_ascii() {
        assert!(WORDMARK.iter().all(|row| row.is_ascii()));
        let width = WORDMARK
            .iter()
            .map(|r| r.chars().count())
            .max()
            .unwrap_or(0);
        assert!((40..=60).contains(&width));
    }

    #[test]
    fn transcript_avoids_vertical_bars() {
        assert!(!BODY.contains('│'));
        assert!(!BODY.contains('▌'));
        assert!(!BODY.contains('|'));
    }
}
