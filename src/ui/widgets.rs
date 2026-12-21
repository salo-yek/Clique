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

/// `key label   key label …` — key caps with quiet labels.
pub fn keys_hint(pairs: &[(&str, &str)]) -> String {
    pairs
        .iter()
        .map(|(k, label)| format!("{} {}", keycap(k), theme::paint(label, MUTED)))
        .collect::<Vec<_>>()
        .join("   ")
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

pub fn rule(n: usize) -> String {
    theme::paint(&"─".repeat(n), FAINT)
}

/// "Clique" in a slanted ASCII face, from the classic `slant` figlet alphabet.
const WORDMARK: [&str; 6] = [
    r"   _________",
    r"  / ____/ (_)___ ___  _____",
    r" / /   / / / __ `/ / / / _ \",
    r"/ /___/ / / /_/ / /_/ /  __/",
    r"\____/_/_/\__, /\__,_/\___/",
    r"            /_/",
];

pub fn banner() {
    line("");
    for row in WORDMARK {
        line(&format!("  {}", theme::paint(row, ACCENT)));
    }
    line(&format!(
        "  {}  {}",
        theme::paint("one prompt for every model", MUTED),
        theme::paint(concat!("v", env!("CARGO_PKG_VERSION")), FAINT)
    ));
    line("");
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

/// Echo a submitted user message as a tinted block led by a chevron.
pub fn user_message(text: &str) {
    line("");
    let row_w = rule_w();
    let inner = row_w.saturating_sub(4);
    for (i, l) in wrap_plain(text, inner).iter().enumerate() {
        let marker = if i == 0 { "› " } else { "  " };
        let pad = row_w.saturating_sub(2 + theme::visible_width(l));
        let bg = theme::bg(theme::FIELD);
        let fg = theme::fg(TEXT);
        let reset = theme::reset();
        line(&format!(
            "  {bg}{}{marker}{fg}{l}{}{reset}",
            theme::fg(ACCENT2),
            " ".repeat(pad),
        ));
    }
}

/// Dim context line shown above each prompt, separated from the turn above by a rule.
pub fn status_line(mode: &str, model: &str, cwd: &str, tokens: u64, images: usize, yolo: bool) {
    let mode_c: Rgb = if mode == "agent" { ACCENT } else { ACCENT2 };
    let left = format!(
        "  {}  {}  {}",
        theme::chip(mode, mode_c),
        theme::paint(model, MUTED),
        theme::paint(cwd, DIM)
    );
    let mut right: Vec<String> = Vec::new();
    if images > 0 {
        right.push(theme::paint(
            &format!("+{images} image{}", if images == 1 { "" } else { "s" }),
            theme::INFO,
        ));
    }
    if yolo {
        right.push(theme::paint("auto-approve", ERR));
    }
    if tokens > 0 {
        right.push(theme::paint(&format!("{} tok", fmt_tokens(tokens)), DIM));
    }
    right.push(theme::paint("? help", FAINT));
    line("");
    line(&format!("  {}", rule(rule_w())));
    line(&spread(&left, &right.join(&theme::paint(" · ", FAINT))));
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

/// Opening line of an assistant step: a dot and the model name. Follow-up steps
/// after a tool call are quieter so the first marker stays the anchor.
pub fn assistant_header(label: &str, continuation: bool) {
    line("");
    if continuation {
        line(&format!(
            "  {} {}",
            theme::paint("⏺", FAINT),
            theme::paint(label, DIM)
        ));
    } else {
        line(&format!(
            "  {} {}",
            theme::paint("⏺", ACCENT),
            theme::chip(label, ACCENT)
        ));
    }
}

fn words_phrase(chars: usize) -> String {
    let words = (chars / 5).max(1);
    format!("~{} words", fmt_tokens(words as u64))
}

fn thought_line(secs: f32, chars: usize) -> String {
    format!(
        "{BODY}{} {}",
        theme::paint("✦", THINK_LINE),
        theme::paint_italic(
            &format!("thought for {secs:.1}s · {}", words_phrase(chars)),
            DIM
        )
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
    let width = super::term_width();
    let d = theme::truncate(desc, width.saturating_sub(name.len() + 12).max(10));
    line(&format!(
        "  {} {}  {}",
        theme::paint("⏺", c),
        theme::paint_bold(name, c),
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

/// What you can do next, and what the turn cost.
pub fn footer(input: u64, output: u64, secs: f32, gen_secs: f32) {
    let left = format!(
        "{BODY}{}",
        keys_hint(&[("ctrl+r", "retry"), ("ctrl+y", "copy"), ("/undo", "undo")])
    );
    let mut parts = Vec::new();
    if input > 0 || output > 0 {
        parts.push(format!("{} in", fmt_tokens(input)));
        parts.push(format!("{} out", fmt_tokens(output)));
        if gen_secs > 0.2 && output > 0 {
            parts.push(format!("{:.0} tok/s", output as f32 / gen_secs));
        }
    }
    parts.push(format!("{secs:.1}s"));
    line("");
    line(&spread(&left, &theme::paint(&parts.join(" · "), DIM)));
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
        "  {} {}  {}",
        theme::paint("⏺", WARN),
        theme::paint_bold("Allow", WARN),
        theme::paint_bold(v.tool, c)
    );
    line("");
    line(&spread(&head, &theme::paint(verb, DIM)));
    for l in v.what.lines().take(6) {
        line(&format!(
            "{BODY}{}",
            theme::truncate(l, target.saturating_sub(4))
        ));
    }
    for d in &v.detail {
        line(&format!("{BODY}{d}"));
    }
    if v.outside_cwd {
        line(&format!(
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
    let choice = choose_option(&options).and_then(|i| {
        let k = options[i].0;
        (k != '\x1b').then_some(k)
    });
    let (mark, label, col) = match choice {
        Some('s') => ("✓", "allowed for this session", OK),
        Some('a') => ("✓", "always allowed", OK),
        Some('n') => ("✗", "declined", ERR),
        Some('N') => ("✗", "never allowed", ERR),
        Some(_) => ("✓", "approved", OK),
        None => ("·", "stopped", DIM),
    };
    line(&format!(
        "{BODY}{} {}",
        theme::paint(mark, col),
        theme::paint(label, DIM)
    ));
    line("");
    choice
}

/// Arrow-key chooser: ↑↓ move, enter confirm, esc stop. Returns the selected index.
fn choose_option(options: &[(char, &str, Rgb)]) -> Option<usize> {
    use crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
    use crossterm::terminal;
    if terminal::enable_raw_mode().is_err() {
        return None;
    }
    let row_w = rule_w().saturating_sub(2);
    let draw = |sel: usize| {
        let mut out = format!(
            "{BODY}{}\r\n",
            theme::paint("↑↓ choose · enter confirm · esc stop", DIM)
        );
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
                out.push_str(&format!(
                    "{BODY}{bg}{fg_acc}❯ {fg_key}{}{key}{key_pad} {fg_text}{label}{}{reset}\r\n",
                    theme::bold(),
                    " ".repeat(pad),
                ));
            } else {
                out.push_str(&format!(
                    "{BODY}  {}{} {}\r\n",
                    theme::chip(&key, *col),
                    key_pad,
                    theme::paint(label, MUTED)
                ));
            }
        }
        out
    };
    let mut sel = 0usize;
    emit(&draw(sel));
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
                emit(&format!("\x1b[{}A\x1b[J{}", options.len() + 1, draw(sel)));
            }
            Ok(_) => {}
            Err(_) => break None,
        }
    };
    let _ = terminal::disable_raw_mode();
    emit(&format!("\x1b[{}A\x1b[J", options.len() + 1));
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
                .with_fg(rgb(ACCENT))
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
    }

    #[test]
    fn transcript_avoids_vertical_bars() {
        assert!(!BODY.contains('│'));
        assert!(!BODY.contains('▌'));
        assert!(!BODY.contains('|'));
    }
}
