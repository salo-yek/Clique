//! Full-screen transcript with a composer docked to the bottom of the terminal.
//!
//! Transcript output is kept as styled lines in memory and the viewport is redrawn in
//! place, so the composer stays pinned to the lower edge the way Codex and Claude Code do
//! it. PageUp/PageDown scroll through the transcript.

use crossterm::terminal::{self, LeaveAlternateScreen};
use std::io::{self, Write};
use std::sync::{Mutex, OnceLock};
use unicode_width::UnicodeWidthChar;

const MAX_LINES: usize = 20_000;

struct Screen {
    active: bool,
    cols: usize,
    rows: usize,
    /// Finished transcript lines, each one terminal row (may carry SGR styling).
    transcript: Vec<String>,
    /// Text emitted since the last newline.
    partial: String,
    /// Transient rows drawn after the transcript (spinner, permission options).
    live: Vec<String>,
    /// Centred block shown on the empty home screen (wordmark, warning).
    intro: Option<Vec<String>>,
    /// Lines scrolled up from the tail; 0 follows new output.
    scroll: usize,
    /// Composer block at the bottom of the screen.
    dock: Vec<String>,
    /// Cursor position relative to the dock (row, col), zero-based.
    dock_cursor: Option<(usize, usize)>,
    last: Vec<String>,
    last_size: (usize, usize),
}

fn cell() -> &'static Mutex<Screen> {
    static SCREEN: OnceLock<Mutex<Screen>> = OnceLock::new();
    SCREEN.get_or_init(|| {
        Mutex::new(Screen {
            active: false,
            cols: 100,
            rows: 30,
            transcript: Vec::new(),
            partial: String::new(),
            live: Vec::new(),
            intro: None,
            scroll: 0,
            dock: Vec::new(),
            dock_cursor: None,
            last: Vec::new(),
            last_size: (0, 0),
        })
    })
}

fn lock() -> std::sync::MutexGuard<'static, Screen> {
    cell().lock().unwrap_or_else(|e| e.into_inner())
}

/// Enter the alternate screen and take over rendering.
pub fn init() {
    let mut s = lock();
    if s.active {
        return;
    }
    let (cols, rows) = terminal::size().unwrap_or((100, 30));
    s.active = true;
    s.cols = cols as usize;
    s.rows = rows as usize;
    s.transcript.clear();
    s.partial.clear();
    s.live.clear();
    s.intro = None;
    s.scroll = 0;
    s.dock.clear();
    s.dock_cursor = None;
    s.last.clear();
    s.last_size = (0, 0);
    let mut out = io::stdout().lock();
    let _ = out.write_all(b"\x1b[?1049h\x1b[?7l\x1b[?25l\x1b[2J\x1b[H");
    let _ = out.flush();
}

/// Leave the alternate screen and restore the terminal.
pub fn finish() {
    let mut s = lock();
    if !s.active {
        return;
    }
    s.active = false;
    let mut out = io::stdout().lock();
    let _ = out.write_all(b"\x1b[0m\x1b[?7h\x1b[?25h");
    let _ = crossterm::execute!(out, LeaveAlternateScreen);
    let _ = out.flush();
}

pub fn active() -> bool {
    lock().active
}

/// Write an escape sequence straight to the terminal without adding it to the transcript.
pub fn raw(seq: &str) {
    let _s = lock();
    let mut out = io::stdout().lock();
    let _ = out.write_all(seq.as_bytes());
    let _ = out.flush();
}

/// Append transcript output and repaint.
pub fn print(text: &str) {
    let mut s = lock();
    if !s.active {
        return;
    }
    s.push(text);
    s.render();
}

/// Replace the transient rows shown after the transcript.
pub fn set_live(lines: Vec<String>) {
    let mut s = lock();
    if !s.active {
        return;
    }
    s.live = lines;
    s.render();
}

pub fn clear_live() {
    let mut s = lock();
    if !s.active || s.live.is_empty() {
        return;
    }
    s.live.clear();
    s.render();
}

/// Set (or clear) the centred block shown on the home screen.
pub fn set_intro(lines: Option<Vec<String>>) {
    let mut s = lock();
    if !s.active {
        return;
    }
    s.intro = lines;
    s.render();
}

/// Replace the bottom composer block.
pub fn set_dock(lines: Vec<String>, cursor: Option<(usize, usize)>) {
    let mut s = lock();
    if !s.active {
        return;
    }
    s.dock = lines;
    s.dock_cursor = cursor;
    s.render();
}

/// Clear the transcript, intro and transient rows, keeping the dock.
pub fn clear_body() {
    let mut s = lock();
    if !s.active {
        return;
    }
    s.transcript.clear();
    s.partial.clear();
    s.live.clear();
    s.intro = None;
    s.scroll = 0;
    s.render();
}

/// Forget everything including the dock (used by `/clear`).
pub fn reset() {
    let mut s = lock();
    if !s.active {
        return;
    }
    s.transcript.clear();
    s.partial.clear();
    s.live.clear();
    s.intro = None;
    s.scroll = 0;
    s.dock.clear();
    s.dock_cursor = None;
    s.render();
}

pub fn scroll_page(direction: isize) {
    let mut s = lock();
    if !s.active {
        return;
    }
    let body_h = s.body_height();
    let step = (body_h / 2).max(1) as isize;
    s.scroll_by(-direction * step);
    s.render();
}

pub fn scroll_to_bottom() {
    let mut s = lock();
    if !s.active || s.scroll == 0 {
        return;
    }
    s.scroll = 0;
    s.render();
}

pub fn is_scrolled() -> bool {
    lock().scroll > 0
}

/// Force the next render to repaint every row (e.g. after a terminal resize).
pub fn redraw() {
    let mut s = lock();
    if !s.active {
        return;
    }
    s.last.clear();
    s.last_size = (0, 0);
    s.render();
}

impl Screen {
    fn push(&mut self, text: &str) {
        let mut first = true;
        for chunk in text.split('\n') {
            if !first {
                let line = std::mem::take(&mut self.partial);
                if self.transcript.len() >= MAX_LINES {
                    let drop = self.transcript.len() - MAX_LINES + 1;
                    self.transcript.drain(..drop);
                }
                self.transcript.push(line);
            }
            first = false;
            let chunk = chunk.trim_end_matches('\r');
            self.partial.push_str(chunk);
        }
        // New output follows the tail again.
        if !text.is_empty() {
            self.scroll = 0;
        }
    }

    fn content_lines(&self) -> Vec<&str> {
        let mut v: Vec<&str> = self.transcript.iter().map(String::as_str).collect();
        if !self.partial.is_empty() {
            v.push(self.partial.as_str());
        }
        v
    }

    fn body_height(&self) -> usize {
        let (_, rows) = terminal::size().unwrap_or((self.cols as u16, self.rows as u16));
        (rows as usize).max(1).saturating_sub(self.dock.len())
    }

    fn scroll_by(&mut self, delta: isize) {
        let total = self.content_lines().len();
        let body_h = self.body_height();
        let text_h = body_h.saturating_sub(self.live.len().min(body_h));
        let max = total.saturating_sub(text_h);
        let next = self.scroll.saturating_add_signed(delta).min(max);
        self.scroll = next.min(max);
    }

    fn compose_body(&self, body_h: usize, cols: usize) -> Vec<String> {
        let mut rows = vec![String::new(); body_h];
        if body_h == 0 {
            return rows;
        }
        let content = self.content_lines();
        let intro_only = content.is_empty() && self.live.is_empty();
        if let Some(intro) = &self.intro {
            if intro_only {
                let top = body_h.saturating_sub(intro.len()) / 2;
                for (i, line) in intro.iter().enumerate() {
                    if top + i >= body_h {
                        break;
                    }
                    rows[top + i] = fit_line(line, cols);
                }
                return rows;
            }
        }
        // Transient rows (spinner, pickers, permission chooser) sit just above the
        // pinned composer; the transcript scrolls in the space above them.
        let live_h = self.live.len().min(body_h);
        let text_h = body_h - live_h;
        let total = content.len();
        if total <= text_h {
            for (i, line) in content.iter().enumerate() {
                rows[i] = fit_line(line, cols);
            }
        } else {
            let max_scroll = total - text_h;
            let scroll = self.scroll.min(max_scroll);
            let start = total - text_h - scroll;
            for (i, line) in content[start..start + text_h].iter().enumerate() {
                rows[i] = fit_line(line, cols);
            }
        }
        let live_start = self.live.len() - live_h;
        for (i, line) in self.live[live_start..].iter().enumerate() {
            rows[text_h + i] = fit_line(line, cols);
        }
        rows
    }

    fn render(&mut self) {
        if !self.active {
            return;
        }
        let (c, r) = terminal::size().unwrap_or((self.cols as u16, self.rows as u16));
        let (cols, rows) = ((c as usize).max(1), (r as usize).max(1));
        if cols != self.cols || rows != self.rows {
            self.cols = cols;
            self.rows = rows;
            self.last.clear();
            self.last_size = (0, 0);
        }
        let dock_h = self.dock.len().min(rows);
        let dock_lines: &[String] = if self.dock.len() > dock_h {
            &self.dock[self.dock.len() - dock_h..]
        } else {
            &self.dock
        };
        let intro_only = self.intro.is_some()
            && self.transcript.is_empty()
            && self.partial.is_empty()
            && self.live.is_empty();

        let mut grid;
        let dock_top;
        if let (true, Some(intro), Some(top)) = (
            intro_only,
            self.intro.as_ref(),
            home_top(rows, self.intro.as_ref().map_or(0, Vec::len), dock_h),
        ) {
            grid = vec![String::new(); rows];
            for (i, line) in intro.iter().enumerate() {
                if top + i < rows {
                    grid[top + i] = fit_line(line, cols);
                }
            }
            dock_top = top + intro.len();
        } else {
            let body_h = rows - dock_h;
            grid = self.compose_body(body_h, cols);
            grid.resize(rows, String::new());
            dock_top = body_h;
        }
        for (i, line) in dock_lines.iter().enumerate() {
            if dock_top + i < rows {
                grid[dock_top + i] = fit_line(line, cols);
            }
        }

        let cursor = self.dock_cursor.and_then(|(rel_r, col)| {
            if rel_r >= dock_h {
                return None;
            }
            let abs_r = dock_top + rel_r;
            (abs_r < rows).then_some((abs_r, col.min(cols.saturating_sub(1))))
        });

        let full = self.last.len() != rows || self.last_size != (cols, rows);
        let mut buf = String::new();
        buf.push_str("\x1b[?2026h");
        if full {
            buf.push_str("\x1b[2J");
        }
        for (i, line) in grid.iter().enumerate() {
            if full || self.last.get(i).map(|x| x != line).unwrap_or(true) {
                buf.push_str(&format!("\x1b[{};1H{}\x1b[0m\x1b[K", i + 1, line));
            }
        }
        if let Some((row, col)) = cursor {
            buf.push_str(&format!("\x1b[{};{}H\x1b[?25h", row + 1, col + 1));
        } else {
            buf.push_str(&format!("\x1b[{};1H\x1b[?25l", rows));
        }
        buf.push_str("\x1b[?2026l");

        self.last = grid;
        self.last_size = (cols, rows);
        let mut out = io::stdout().lock();
        let _ = out.write_all(buf.as_bytes());
        let _ = out.flush();
    }
}

/// Top row for the home screen's combined wordmark and composer block.
fn home_top(rows: usize, intro_h: usize, dock_h: usize) -> Option<usize> {
    let total = intro_h + dock_h;
    (total <= rows).then(|| (rows - total) / 2)
}

/// Keep the visible part of a styled line within `cols`, preserving SGR colours and
/// dropping anything that would wrap onto the next row.
fn fit_line(line: &str, cols: usize) -> String {
    if cols == 0 {
        return String::new();
    }
    let mut out = String::new();
    let mut width = 0usize;
    let mut chars = line.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            out.push(ch);
            match chars.peek().copied() {
                Some('[') => {
                    out.push(chars.next().unwrap());
                    for n in chars.by_ref() {
                        out.push(n);
                        if n.is_ascii_alphabetic() || n == '~' {
                            break;
                        }
                    }
                }
                Some(']') => {
                    out.push(chars.next().unwrap());
                    while let Some(n) = chars.next() {
                        out.push(n);
                        if n == '\x07' {
                            break;
                        }
                        if n == '\x1b' && chars.peek() == Some(&'\\') {
                            out.push(chars.next().unwrap());
                            break;
                        }
                    }
                }
                _ => {}
            }
            continue;
        }
        if ch == '\t' {
            let n = 4usize.min(cols.saturating_sub(width));
            out.push_str(&" ".repeat(n));
            width += n;
            continue;
        }
        let cw = ch.width().unwrap_or(0);
        if width + cw > cols {
            break;
        }
        out.push(ch);
        width += cw;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_screen() -> Screen {
        Screen {
            active: false,
            cols: 20,
            rows: 10,
            transcript: (0..8).map(|i| format!("line{i}")).collect(),
            partial: String::new(),
            live: vec!["live".into()],
            intro: None,
            scroll: 0,
            dock: Vec::new(),
            dock_cursor: None,
            last: Vec::new(),
            last_size: (0, 0),
        }
    }

    #[test]
    fn compose_body_keeps_live_above_dock_and_scrolls_transcript() {
        let mut s = test_screen();
        let tail = s.compose_body(4, 20);
        assert_eq!(tail, vec!["line5", "line6", "line7", "live"]);
        s.scroll = 2;
        let up = s.compose_body(4, 20);
        assert_eq!(up, vec!["line3", "line4", "line5", "live"]);
    }

    #[test]
    fn home_top_centers_wordmark_and_composer_together() {
        assert_eq!(home_top(36, 8, 4), Some(12));
        assert_eq!(home_top(12, 8, 4), Some(0));
        assert_eq!(home_top(10, 8, 4), None);
    }

    #[test]
    fn fit_line_keeps_ansi_and_cuts_visible_width() {
        let styled = "\x1b[38;2;1;2;3mabcdef\x1b[0m";
        let fitted = fit_line(styled, 3);
        assert_eq!(crate::ui::theme::visible_width(&fitted), 3);
        assert!(fitted.starts_with("\x1b[38;2;1;2;3mabc"));
        assert_eq!(fit_line("abcdef", 10), "abcdef");
        assert_eq!(fit_line("日本", 3), "日");
        assert_eq!(fit_line("a\tb", 6), "a    b");
    }
}
