//! Colour palette and ANSI styling helpers.
//!
//! Truecolor when the terminal advertises it (COLORTERM, Windows Terminal, iTerm, WezTerm…),
//! 256-colour approximations otherwise, and plain text with NO_COLOR or when not a TTY.

use std::sync::atomic::{AtomicU8, Ordering};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rgb(pub u8, pub u8, pub u8);

// "Ledger" palette — warm ink, copper and sage. One accent per role, no gradients.
pub const ACCENT: Rgb = Rgb(217, 142, 74); // copper
pub const ACCENT2: Rgb = Rgb(111, 174, 158); // sage
pub const PINK: Rgb = Rgb(201, 122, 133); // rose
pub const TEXT: Rgb = Rgb(228, 224, 214); // bone
pub const MUTED: Rgb = Rgb(168, 162, 150);
pub const DIM: Rgb = Rgb(124, 119, 109);
pub const FAINT: Rgb = Rgb(87, 83, 75);
pub const OK: Rgb = Rgb(143, 191, 127); // moss
pub const WARN: Rgb = Rgb(217, 180, 90); // ochre
pub const ERR: Rgb = Rgb(217, 115, 106); // brick
pub const INFO: Rgb = Rgb(127, 163, 201); // slate
pub const CODE: Rgb = Rgb(214, 209, 196);
pub const INLINE_CODE: Rgb = Rgb(224, 183, 126);
pub const THINK_LINE: Rgb = Rgb(156, 114, 76); // muted copper for reasoning gutters
pub const THINK_TEXT: Rgb = Rgb(143, 137, 125); // quiet ink for reasoning

/// 0 = none, 1 = 256 colours, 2 = truecolor
static LEVEL: AtomicU8 = AtomicU8::new(2);

pub fn init(force_off: bool) {
    use std::io::IsTerminal;
    let level = if force_off
        || std::env::var_os("NO_COLOR").is_some()
        || !std::io::stdout().is_terminal()
    {
        0
    } else {
        let ct = std::env::var("COLORTERM")
            .unwrap_or_default()
            .to_lowercase();
        let term_prog = std::env::var("TERM_PROGRAM").unwrap_or_default();
        let truecolor = ct.contains("truecolor")
            || ct.contains("24bit")
            || std::env::var_os("WT_SESSION").is_some()
            || matches!(
                term_prog.as_str(),
                "iTerm.app" | "WezTerm" | "vscode" | "ghostty" | "Hyper" | "Tabby"
            )
            || std::env::var_os("KITTY_WINDOW_ID").is_some();
        if truecolor || cfg!(windows) {
            2
        } else {
            1
        }
    };
    #[cfg(windows)]
    if level > 0 {
        let _ = crossterm::ansi_support::supports_ansi();
    }
    LEVEL.store(level, Ordering::Relaxed);
}

pub fn enabled() -> bool {
    LEVEL.load(Ordering::Relaxed) > 0
}

fn to_256(c: Rgb) -> u8 {
    let Rgb(r, g, b) = c;
    if r == g && g == b {
        if r < 8 {
            return 16;
        }
        if r > 248 {
            return 231;
        }
        return 232 + ((r as u16 - 8) * 24 / 247) as u8;
    }
    let q = |v: u8| -> u8 {
        if v < 48 {
            0
        } else if v < 115 {
            1
        } else {
            ((v as u16 - 35) / 40) as u8
        }
    };
    16 + 36 * q(r) + 6 * q(g) + q(b)
}

pub fn fg(c: Rgb) -> String {
    match LEVEL.load(Ordering::Relaxed) {
        0 => String::new(),
        1 => format!("\x1b[38;5;{}m", to_256(c)),
        _ => format!("\x1b[38;2;{};{};{}m", c.0, c.1, c.2),
    }
}

macro_rules! sgr {
    ($name:ident, $code:expr) => {
        pub fn $name() -> &'static str {
            if enabled() {
                $code
            } else {
                ""
            }
        }
    };
}
sgr!(reset, "\x1b[0m");
sgr!(bold, "\x1b[1m");
sgr!(italic, "\x1b[3m");
sgr!(underline, "\x1b[4m");
sgr!(strike, "\x1b[9m");

pub fn paint(text: &str, c: Rgb) -> String {
    if !enabled() {
        return text.to_string();
    }
    format!("{}{text}{}", fg(c), reset())
}

pub fn paint_bold(text: &str, c: Rgb) -> String {
    if !enabled() {
        return text.to_string();
    }
    format!("{}{}{text}{}", bold(), fg(c), reset())
}

pub fn paint_italic(text: &str, c: Rgb) -> String {
    if !enabled() {
        return text.to_string();
    }
    format!("{}{}{text}{}", italic(), fg(c), reset())
}

pub fn category_color(cat: crate::tools::Category) -> Rgb {
    use crate::tools::Category::*;
    match cat {
        Read => INFO,
        Write => WARN,
        Delete => ERR,
        Shell => PINK,
        Network => ACCENT2,
        System => ACCENT,
        Compute => MUTED,
    }
}

/// Visible width of a string that may contain ANSI escapes.
pub fn visible_width(s: &str) -> usize {
    use unicode_width::UnicodeWidthChar;
    let mut w = 0;
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            if chars.peek() == Some(&'[') {
                chars.next();
                for n in chars.by_ref() {
                    if n.is_ascii_alphabetic() {
                        break;
                    }
                }
            }
            continue;
        }
        w += c.width().unwrap_or(0);
    }
    w
}

/// Truncate plain text to a display width, adding an ellipsis.
pub fn truncate(s: &str, max: usize) -> String {
    use unicode_width::UnicodeWidthChar;
    let mut w = 0;
    let mut out = String::new();
    for c in s.chars() {
        let cw = c.width().unwrap_or(0);
        if w + cw > max.saturating_sub(1) {
            out.push('…');
            return out;
        }
        w += cw;
        out.push(c);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn widths() {
        assert_eq!(visible_width("\x1b[38;2;1;2;3mhello\x1b[0m"), 5);
        assert_eq!(visible_width("日本"), 4);
        assert_eq!(truncate("abcdefgh", 5), "abcd…");
        assert_eq!(truncate("abc", 5), "abc");
    }

    #[test]
    fn approximates_256() {
        assert_eq!(to_256(Rgb(255, 0, 0)), 196);
        assert_eq!(to_256(Rgb(0, 0, 0)), 16);
    }
}
