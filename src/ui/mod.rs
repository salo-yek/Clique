//! Terminal UI.

pub mod input;
pub mod markdown;
pub mod prompt;
pub mod screen;
pub mod spinner;
pub mod theme;
pub mod widgets;

use std::io::Write;
use std::sync::Mutex;

/// Serialises writes from the main task and the spinner task.
pub static OUT: Mutex<()> = Mutex::new(());

pub fn emit(s: &str) {
    if screen::active() {
        screen::print(s);
        return;
    }
    let _g = OUT.lock().unwrap_or_else(|e| e.into_inner());
    let mut out = std::io::stdout().lock();
    let _ = out.write_all(s.as_bytes());
    let _ = out.flush();
}

/// Write an escape sequence (clipboard, etc.) straight to the terminal.
pub fn raw(s: &str) {
    if screen::active() {
        screen::raw(s);
        return;
    }
    emit(s);
}

pub fn line(s: &str) {
    emit(&format!("{s}\n"));
}

pub fn term_width() -> usize {
    crossterm::terminal::size()
        .map(|(w, _)| w as usize)
        .unwrap_or(100)
        .max(20)
}

/// Content width for prose: comfortable reading length, never wider than the terminal.
pub fn content_width() -> usize {
    term_width().saturating_sub(2).clamp(20, 110)
}

pub fn is_tty() -> bool {
    use std::io::IsTerminal;
    std::io::stdout().is_terminal() && std::io::stdin().is_terminal()
}

/// Restore the terminal if we panic while in raw mode.
pub fn install_panic_hook() {
    let prev = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let _ = crossterm::terminal::disable_raw_mode();
        crate::ui::screen::finish();
        let _ = crossterm::execute!(
            std::io::stdout(),
            crossterm::event::DisableBracketedPaste,
            crossterm::cursor::Show
        );
        prev(info);
    }));
}
