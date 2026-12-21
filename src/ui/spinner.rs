//! Animated status line ("⠋ thinking · 2.4s") drawn by a background task.

use super::theme::{self, DIM, MUTED};
use super::OUT;
use std::io::Write;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const FRAMES: [&str; 10] = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];

pub struct Spinner {
    stop: Arc<AtomicBool>,
    label: Arc<Mutex<String>>,
    active: bool,
}

impl Spinner {
    pub fn start(label: &str) -> Spinner {
        let stop = Arc::new(AtomicBool::new(false));
        let lbl = Arc::new(Mutex::new(label.to_string()));
        let start = Instant::now();
        let active = super::is_tty();
        if active {
            let stop2 = stop.clone();
            let lbl2 = lbl.clone();
            tokio::spawn(async move {
                let mut i = 0usize;
                loop {
                    tokio::time::sleep(Duration::from_millis(80)).await;
                    let _g = OUT.lock().unwrap_or_else(|e| e.into_inner());
                    if stop2.load(Ordering::SeqCst) {
                        break;
                    }
                    let label = lbl2.lock().map(|l| l.clone()).unwrap_or_default();
                    let secs = start.elapsed().as_secs_f32();
                    let frame = theme::paint(FRAMES[i % FRAMES.len()], theme::ACCENT);
                    let row = format!(
                        "  {frame} {} {} {}",
                        theme::paint(&label, MUTED),
                        theme::paint(&format!("{secs:.1}s"), DIM),
                        theme::paint("· ctrl+c cancels", theme::FAINT)
                    );
                    if super::screen::active() {
                        super::screen::set_live(vec![row]);
                    } else {
                        let mut out = std::io::stdout().lock();
                        let _ = write!(out, "\r\x1b[2K{row}");
                        let _ = out.flush();
                    }
                    i += 1;
                }
            });
        }
        Spinner {
            stop,
            label: lbl,
            active,
        }
    }

    pub fn set_label(&self, label: &str) {
        if let Ok(mut l) = self.label.lock() {
            *l = label.to_string();
        }
    }

    /// Stop and erase the line. Safe to call more than once.
    pub fn stop(&mut self) {
        if !self.active {
            return;
        }
        let _g = OUT.lock().unwrap_or_else(|e| e.into_inner());
        self.stop.store(true, Ordering::SeqCst);
        if super::screen::active() {
            super::screen::clear_live();
        } else {
            let mut out = std::io::stdout().lock();
            let _ = write!(out, "\r\x1b[2K");
            let _ = out.flush();
        }
        self.active = false;
    }
}

impl Drop for Spinner {
    fn drop(&mut self) {
        self.stop();
    }
}
