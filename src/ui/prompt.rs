//! Integrated pickers and prompts rendered in the transcript instead of taking over
//! the terminal, so the pinned composer stays put while you choose a model or enter a key.

use super::theme::{self, ACCENT, DIM, FAINT, MUTED, SELECT, TEXT};
use super::widgets::rule_w;
use crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
use crossterm::terminal;

pub fn choose(title: &str, choices: &[String], page_size: usize, start: usize) -> Option<usize> {
    if !super::screen::active() || choices.is_empty() {
        return None;
    }
    if terminal::enable_raw_mode().is_err() {
        return None;
    }
    let page = page_size.max(3);
    let mut query = String::new();
    let mut filtered: Vec<usize> = (0..choices.len()).collect();
    let mut sel = start.min(choices.len().saturating_sub(1));
    let mut rendered = String::new();

    let draw = |query: &str, filtered: &[usize], sel: usize, prev: &mut String| {
        let lines = choice_lines(title, choices, filtered, sel, query, page);
        let key = lines.join("\n");
        if key != *prev {
            *prev = key;
            super::screen::set_live(lines);
        }
    };
    draw(&query, &filtered, sel, &mut rendered);

    let mut picked = None;
    while let Ok(ev) = event::read() {
        match ev {
            Event::Key(k) if k.kind != KeyEventKind::Release => {
                let ctrl = k.modifiers.contains(KeyModifiers::CONTROL);
                let alt = k.modifiers.contains(KeyModifiers::ALT);
                match k.code {
                    KeyCode::Esc => break,
                    KeyCode::Char('c') if ctrl => break,
                    KeyCode::Enter => {
                        if let Some(&idx) = filtered.get(sel) {
                            picked = Some(idx);
                        }
                        break;
                    }
                    KeyCode::Up => {
                        if !filtered.is_empty() {
                            sel = if sel == 0 {
                                filtered.len() - 1
                            } else {
                                sel - 1
                            };
                        }
                    }
                    KeyCode::Down => {
                        if !filtered.is_empty() {
                            sel = (sel + 1) % filtered.len();
                        }
                    }
                    KeyCode::PageUp => {
                        if !filtered.is_empty() {
                            sel = sel.saturating_sub(page);
                        }
                    }
                    KeyCode::PageDown => {
                        if !filtered.is_empty() {
                            sel = (sel + page).min(filtered.len() - 1);
                        }
                    }
                    KeyCode::Home => sel = 0,
                    KeyCode::End => {
                        if !filtered.is_empty() {
                            sel = filtered.len() - 1;
                        }
                    }
                    KeyCode::Backspace => {
                        if query.pop().is_some() {
                            filtered = filter_choices(choices, &query);
                            sel = 0;
                        }
                    }
                    KeyCode::Char(ch) if !ctrl || alt => {
                        query.push(ch);
                        filtered = filter_choices(choices, &query);
                        sel = 0;
                    }
                    _ => {}
                }
                draw(&query, &filtered, sel, &mut rendered);
            }
            Event::Resize(..) => {
                rendered.clear();
                draw(&query, &filtered, sel, &mut rendered);
            }
            _ => {}
        }
    }
    let _ = terminal::disable_raw_mode();
    super::screen::clear_live();
    picked
}

pub fn text(title: &str, masked: bool, help: &str) -> Option<String> {
    if !super::screen::active() {
        return None;
    }
    if terminal::enable_raw_mode().is_err() {
        return None;
    }
    let mut buf = String::new();
    let mut rendered = String::new();
    let draw = |buf: &str, prev: &mut String| {
        let lines = input_lines(title, buf, masked, help);
        let key = lines.join("\n");
        if key != *prev {
            *prev = key;
            super::screen::set_live(lines);
        }
    };
    draw(&buf, &mut rendered);

    let mut result = None;
    while let Ok(ev) = event::read() {
        match ev {
            Event::Key(k) if k.kind != KeyEventKind::Release => {
                let ctrl = k.modifiers.contains(KeyModifiers::CONTROL);
                let alt = k.modifiers.contains(KeyModifiers::ALT);
                match k.code {
                    KeyCode::Esc => break,
                    KeyCode::Char('c') if ctrl => break,
                    KeyCode::Enter => {
                        result = Some(buf.clone());
                        break;
                    }
                    KeyCode::Backspace => {
                        buf.pop();
                    }
                    KeyCode::Char('u') if ctrl => buf.clear(),
                    KeyCode::Char(ch) if !ctrl || alt => buf.push(ch),
                    _ => {}
                }
                draw(&buf, &mut rendered);
            }
            Event::Paste(s) => {
                for ch in s.chars().filter(|c| !c.is_control()) {
                    buf.push(ch);
                }
                draw(&buf, &mut rendered);
            }
            Event::Resize(..) => {
                rendered.clear();
                draw(&buf, &mut rendered);
            }
            _ => {}
        }
    }
    let _ = terminal::disable_raw_mode();
    super::screen::clear_live();
    result
}

fn filter_choices(choices: &[String], query: &str) -> Vec<usize> {
    let needle = query.to_lowercase();
    choices
        .iter()
        .enumerate()
        .filter(|(_, c)| needle.is_empty() || c.to_lowercase().contains(&needle))
        .map(|(i, _)| i)
        .collect()
}

fn choice_lines(
    title: &str,
    choices: &[String],
    filtered: &[usize],
    sel: usize,
    query: &str,
    page: usize,
) -> Vec<String> {
    let mut lines = Vec::new();
    let mut head = format!(
        "  {} {}",
        theme::paint("❯", ACCENT),
        theme::paint_bold(title, ACCENT)
    );
    if !query.is_empty() {
        head.push_str("  ");
        head.push_str(&theme::paint(query, TEXT));
    }
    head.push_str(&theme::paint("_", FAINT));
    lines.push(head);

    let row_w = rule_w();
    if filtered.is_empty() {
        lines.push(format!("    {}", theme::paint("no matches", DIM)));
    } else {
        let sel = sel.min(filtered.len() - 1);
        let start = window(filtered.len(), sel, page);
        for pos in start..(start + page).min(filtered.len()) {
            let text = &choices[filtered[pos]];
            if pos == sel {
                let pad = row_w.saturating_sub(2 + theme::visible_width(text));
                let bg = theme::bg(SELECT);
                let fg_acc = theme::fg(ACCENT);
                let fg_text = theme::fg(TEXT);
                let reset = theme::reset();
                lines.push(format!(
                    "  {bg}{fg_acc}❯ {fg_text}{text}{}{reset}",
                    " ".repeat(pad)
                ));
            } else {
                lines.push(format!("    {}", theme::paint(text, MUTED)));
            }
        }
    }
    lines.push(format!(
        "  {}",
        theme::paint(
            "[type to filter · ↑↓ move · enter select · esc cancel]",
            FAINT
        )
    ));
    lines
}

fn input_lines(title: &str, buf: &str, masked: bool, help: &str) -> Vec<String> {
    let shown = if masked {
        "*".repeat(buf.chars().count())
    } else {
        buf.to_string()
    };
    vec![
        format!(
            "  {} {}",
            theme::paint("❯", ACCENT),
            theme::paint_bold(title, ACCENT)
        ),
        format!(
            "  {}{}",
            theme::paint(&shown, TEXT),
            theme::paint("_", FAINT)
        ),
        format!("  {}", theme::paint(&format!("[{help}]"), FAINT)),
    ]
}

fn window(len: usize, sel: usize, max: usize) -> usize {
    if len <= max || max == 0 {
        return 0;
    }
    let sel = sel.min(len - 1);
    sel.saturating_sub(max - 1).min(len - max)
}
