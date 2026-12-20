//! Colour palette and ANSI styling helpers.
//!
//! Truecolor when the terminal advertises it (COLORTERM, Windows Terminal, iTerm, WezTerm…),
//! 256-colour approximations otherwise, and plain text with NO_COLOR or when not a TTY.

use std::sync::atomic::{AtomicU8, Ordering};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rgb(pub u8, pub u8, pub u8);

// "Nocturne" palette.
pub const ACCENT: Rgb = Rgb(167, 139, 250); // violet
pub const ACCENT2: Rgb = Rgb(45, 212, 191); // teal
pub const PINK: Rgb = Rgb(244, 114, 182);
pub const TEXT: Rgb = Rgb(226, 232, 240);
pub const MUTED: Rgb = Rgb(148, 163, 184);
pub const DIM: Rgb = Rgb(100, 116, 139);
pub const FAINT: Rgb = Rgb(71, 85, 105);
pub const OK: Rgb = Rgb(52, 211, 153);
pub const WARN: Rgb = Rgb(251, 191, 36);
pub const ERR: Rgb = Rgb(248, 113, 113);
pub const INFO: Rgb = Rgb(96, 165, 250);
pub const CODE: Rgb = Rgb(203, 213, 225);
pub const INLINE_CODE: Rgb = Rgb(125, 211, 252);

pub const GRADIENT: [Rgb; 3] = [Rgb(196, 181, 253), Rgb(139, 92, 246), Rgb(45, 212, 191)];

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

fn lerp(a: Rgb, b: Rgb, t: f32) -> Rgb {
    let m = |x: u8, y: u8| (x as f32 + (y as f32 - x as f32) * t).round() as u8;
    Rgb(m(a.0, b.0), m(a.1, b.1), m(a.2, b.2))
}

pub fn gradient_at(t: f32) -> Rgb {
    let t = t.clamp(0.0, 1.0);
    let seg = (GRADIENT.len() - 1) as f32;
    let i = ((t * seg).floor() as usize).min(GRADIENT.len() - 2);
    lerp(GRADIENT[i], GRADIENT[i + 1], t * seg - i as f32)
}

/// Colour each visible character along the brand gradient.
pub fn gradient(text: &str) -> String {
    if !enabled() {
        return text.to_string();
    }
    let n = text.chars().count().max(2) - 1;
    let mut out = String::new();
    for (i, ch) in text.chars().enumerate() {
        if ch == ' ' {
            out.push(' ');
        } else {
            out.push_str(&fg(gradient_at(i as f32 / n as f32)));
            out.push(ch);
        }
    }
    out.push_str(reset());
    out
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
#[cfg(test)]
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
