//! Streaming Markdown → ANSI renderer.
//!
//! Text arrives token by token. Block structure is decided from the first few characters
//! of each line; inline formatting and word wrapping happen word by word, so output appears
//! as the model writes it while still getting headings, lists, quotes, code blocks with a
//! gutter, tables with box borders, bold/italic/code spans and links.
//!
//! Control characters (including ESC) from the model are dropped so model output can't
//! drive the terminal.

use super::theme::{
    self, ACCENT, ACCENT2, CODE, DIM, FAINT, FIELD, INLINE_CODE, MUTED, TEXT, THINK_TEXT,
};
use unicode_width::{UnicodeWidthChar, UnicodeWidthStr};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Mode {
    Undecided,
    Inline,
    Code,
    Buffer,
}

enum Decision {
    Wait,
    Para(usize),
    Heading(u8, usize),
    Bullet(usize, usize),
    Ordered(String, usize, usize),
    Quote(usize),
    Buffer,
}

pub struct Markdown {
    width: usize,
    margin: String,
    margin_w: usize,
    reasoning: bool,

    raw: String,
    mode: Mode,

    word: String,
    pending_space: bool,
    col: usize,
    prefix_end: usize,
    cont_prefix: String,
    cont_w: usize,
    line_style: String,
    bold: bool,
    italic: bool,
    code: bool,
    strike: bool,
    link: bool,

    in_code: bool,
    table: Vec<String>,
    blank_run: usize,
    started: bool,
    out: String,
}

impl Markdown {
    pub fn new(width: usize) -> Self {
        Self::with_margin(width, false)
    }

    /// Dim, italic rendering for model reasoning.
    pub fn reasoning(width: usize) -> Self {
        Self::with_margin(width, true)
    }

    fn with_margin(width: usize, reasoning: bool) -> Self {
        let margin = "      ".to_string();
        let margin_w = 6;
        Markdown {
            width: width.max(margin_w + 10),
            margin,
            margin_w,
            reasoning,
            raw: String::new(),
            mode: Mode::Undecided,
            word: String::new(),
            pending_space: false,
            col: 0,
            prefix_end: 0,
            cont_prefix: String::new(),
            cont_w: 0,
            line_style: String::new(),
            bold: false,
            italic: false,
            code: false,
            strike: false,
            link: false,
            in_code: false,
            table: Vec::new(),
            blank_run: 0,
            started: false,
            out: String::new(),
        }
    }

    pub fn push(&mut self, s: &str) -> String {
        for ch in s.chars() {
            self.feed(ch);
        }
        std::mem::take(&mut self.out)
    }

    pub fn finish(&mut self) -> String {
        if self.mode != Mode::Undecided || !self.raw.is_empty() {
            self.end_line();
        }
        self.flush_table();
        if self.in_code {
            self.close_code();
        }
        std::mem::take(&mut self.out)
    }

    fn base_style(&self) -> String {
        if self.reasoning {
            format!("{}{}", theme::italic(), theme::fg(THINK_TEXT))
        } else {
            theme::fg(TEXT)
        }
    }

    fn feed(&mut self, ch: char) {
        if ch == '\n' {
            self.end_line();
            return;
        }
        if ch.is_control() && ch != '\t' {
            return;
        }
        match self.mode {
            Mode::Undecided => {
                self.raw.push(ch);
                self.try_decide(false);
            }
            Mode::Inline => self.inline_char(ch),
            Mode::Code => self.code_char(ch),
            Mode::Buffer => {
                self.raw.push(ch);
                if self.raw.len() > 8000 {
                    let lead = self.raw.len() - self.raw.trim_start().len();
                    self.begin_para(lead);
                }
            }
        }
    }

    fn lead_cols(raw: &str) -> usize {
        raw.chars()
            .take_while(|c| *c == ' ' || *c == '\t')
            .map(|c| if c == '\t' { 4 } else { 1 })
            .sum()
    }

    fn try_decide(&mut self, final_: bool) {
        let lead_bytes = self.raw.len() - self.raw.trim_start().len();
        let t = self.raw[lead_bytes..].to_string();
        let lead = Self::lead_cols(&self.raw);

        if self.in_code {
            if t.is_empty() {
                return;
            }
            if t.starts_with("```") || t.starts_with("~~~") {
                self.mode = Mode::Buffer;
                return;
            }
            if !final_ && ("```".starts_with(t.as_str()) || "~~~".starts_with(t.as_str())) {
                return;
            }
            self.start_code_line();
            return;
        }
        if t.is_empty() {
            return;
        }
        let chars: Vec<char> = t.chars().collect();
        let c0 = chars[0];
        let wait_or_para = if final_ {
            Decision::Para(lead_bytes)
        } else {
            Decision::Wait
        };
        let d = match c0 {
            '#' => {
                let hashes = chars.iter().take_while(|c| **c == '#').count();
                match chars.get(hashes) {
                    None => wait_or_para,
                    Some(' ') if hashes <= 6 => {
                        Decision::Heading(hashes as u8, lead_bytes + hashes + 1)
                    }
                    _ => Decision::Para(lead_bytes),
                }
            }
            '`' | '~' => {
                if chars.len() >= 3 && chars[..3].iter().all(|c| *c == c0) {
                    Decision::Buffer
                } else if chars.iter().all(|c| *c == c0) {
                    wait_or_para
                } else {
                    Decision::Para(lead_bytes)
                }
            }
            '-' | '*' | '+' | '_' => match chars.get(1) {
                None => wait_or_para,
                Some(' ') if c0 != '_' => {
                    let content: String = chars[2..].iter().collect();
                    let task_prefix = ["[ ] ", "[x] ", "[X] "]
                        .iter()
                        .any(|p| p.starts_with(content.as_str()));
                    if !final_ && task_prefix && content.len() < 4 {
                        Decision::Wait
                    } else if content.chars().all(|c| c == c0 || c == ' ') && content.contains(c0) {
                        Decision::Buffer // "- - -" style rule
                    } else {
                        Decision::Bullet(lead / 2, lead_bytes + 2)
                    }
                }
                Some(x) if *x == c0 && c0 != '+' => match chars.get(2) {
                    None => wait_or_para,
                    Some(y) if *y == c0 => Decision::Buffer,
                    _ => Decision::Para(lead_bytes),
                },
                _ => Decision::Para(lead_bytes),
            },
            '0'..='9' => {
                let digits = chars.iter().take_while(|c| c.is_ascii_digit()).count();
                match (chars.get(digits), chars.get(digits + 1)) {
                    (None, _) if digits <= 9 => wait_or_para,
                    (Some('.' | ')'), None) => wait_or_para,
                    (Some('.' | ')'), Some(' ')) => {
                        let num: String = chars[..=digits].iter().collect();
                        Decision::Ordered(num, lead / 2, lead_bytes + digits + 2)
                    }
                    _ => Decision::Para(lead_bytes),
                }
            }
            '>' => {
                let skip = if chars.get(1) == Some(&' ') { 2 } else { 1 };
                Decision::Quote(lead_bytes + skip)
            }
            '|' => Decision::Buffer,
            _ => Decision::Para(lead_bytes),
        };
        match d {
            Decision::Wait => {}
            Decision::Buffer => self.mode = Mode::Buffer,
            Decision::Para(start) => self.begin_para(start),
            Decision::Heading(level, start) => {
                let style = if self.reasoning {
                    format!("{}{}{}", theme::italic(), theme::bold(), theme::fg(MUTED))
                } else {
                    match level {
                        1 | 2 => format!("{}{}", theme::bold(), theme::fg(ACCENT)),
                        3 => format!("{}{}", theme::bold(), theme::fg(ACCENT2)),
                        _ => theme::bold().to_string(),
                    }
                };
                let m = self.margin.clone();
                let w = self.margin_w;
                self.begin(start, m.clone(), w, m, w, style);
            }
            Decision::Bullet(level, start) => {
                let level = level.min(4);
                let glyph = ["•", "◦", "▪", "‣", "•"][level];
                let mut content_start = start;
                let rest = &self.raw[start.min(self.raw.len())..];
                let (glyph, colour) = if rest.starts_with("[ ] ") {
                    content_start += 4;
                    ("☐", MUTED)
                } else if rest.starts_with("[x] ") || rest.starts_with("[X] ") {
                    content_start += 4;
                    ("☑", theme::OK)
                } else {
                    (glyph, if self.reasoning { MUTED } else { ACCENT })
                };
                let pad = " ".repeat(level * 2);
                let prefix = format!("{}{pad}{} ", self.margin, theme::paint(glyph, colour));
                let w = self.margin_w + level * 2 + glyph.width() + 1;
                let cont = format!("{}{}", self.margin, " ".repeat(w - self.margin_w));
                let style = self.base_style();
                self.begin(content_start, prefix, w, cont, w, style);
            }
            Decision::Ordered(num, level, start) => {
                let level = level.min(4);
                let pad = " ".repeat(level * 2);
                let num_col = if self.reasoning { MUTED } else { ACCENT };
                let prefix = format!("{}{pad}{} ", self.margin, theme::paint(&num, num_col));
                let w = self.margin_w + level * 2 + num.width() + 1;
                let cont = format!("{}{}", self.margin, " ".repeat(w - self.margin_w));
                let style = self.base_style();
                self.begin(start, prefix, w, cont, w, style);
            }
            Decision::Quote(start) => {
                let prefix = format!("{}{} ", self.margin, theme::paint("»", FAINT));
                let w = self.margin_w + 2;
                let cont = format!("{}  ", self.margin);
                let style = format!("{}{}", theme::italic(), theme::fg(MUTED));
                self.begin(start, prefix, w, cont, w, style);
            }
        }
    }

    fn begin_para(&mut self, start: usize) {
        let m = self.margin.clone();
        let w = self.margin_w;
        let style = self.base_style();
        self.begin(start, m.clone(), w, m, w, style);
    }

    fn begin(
        &mut self,
        content_start: usize,
        prefix: String,
        prefix_w: usize,
        cont: String,
        cont_w: usize,
        style: String,
    ) {
        self.flush_table();
        self.started = true;
        self.blank_run = 0;
        self.out.push_str(&prefix);
        self.col = prefix_w;
        self.prefix_end = prefix_w;
        self.cont_prefix = cont;
        self.cont_w = cont_w;
        self.line_style = style;
        let st = self.current_style();
        self.out.push_str(&st);
        self.mode = Mode::Inline;
        let content: String = self
            .raw
            .get(content_start.min(self.raw.len())..)
            .unwrap_or("")
            .to_string();
        self.raw.clear();
        for c in content.chars() {
            self.inline_char(c);
        }
    }

    fn start_code_line(&mut self) {
        self.started = true;
        self.blank_run = 0;
        let content = std::mem::take(&mut self.raw).replace('\t', "    ");
        self.out.push_str(&format!(
            "{}{}  {}",
            self.margin,
            theme::bg(FIELD),
            theme::fg(CODE)
        ));
        self.col = self.margin_w + 2;
        for c in content.chars() {
            self.code_char(c);
        }
        self.mode = Mode::Code;
    }

    /// One character of code, opening a new field row when the line is full.
    fn code_char(&mut self, c: char) {
        let w = if c == '\t' { 4 } else { c.width().unwrap_or(0) };
        if self.col + w > self.width && self.col > self.margin_w + 2 {
            self.out.push_str(theme::reset());
            self.out.push('\n');
            self.out.push_str(&format!(
                "{}{}  {}",
                self.margin,
                theme::bg(FIELD),
                theme::fg(CODE)
            ));
            self.col = self.margin_w + 2;
        }
        if c == '\t' {
            self.out.push_str("    ");
        } else {
            self.out.push(c);
        }
        self.col += w;
    }

    /// Fill the rest of a code line with the field colour and close it.
    fn end_code_line(&mut self) {
        let pad = self.width.saturating_sub(self.col);
        self.out.push_str(&" ".repeat(pad));
        self.out.push_str(theme::reset());
        self.out.push('\n');
        self.col = 0;
    }

    fn close_code(&mut self) {
        self.in_code = false;
    }

    fn end_line(&mut self) {
        if self.mode == Mode::Undecided {
            if self.raw.trim().is_empty() {
                self.raw.clear();
                self.blank_line();
                return;
            }
            self.try_decide(true);
        }
        match self.mode {
            Mode::Inline => {
                self.flush_word();
                self.out.push_str(theme::reset());
                self.out.push('\n');
            }
            Mode::Code => self.end_code_line(),
            Mode::Buffer => self.finish_buffer_line(),
            Mode::Undecided => {}
        }
        self.reset_line();
    }

    fn reset_line(&mut self) {
        self.raw.clear();
        self.mode = Mode::Undecided;
        self.word.clear();
        self.pending_space = false;
        self.col = 0;
        self.bold = false;
        self.italic = false;
        self.code = false;
        self.strike = false;
        self.link = false;
    }

    fn blank_line(&mut self) {
        if self.in_code {
            let pad = self.width.saturating_sub(self.margin_w);
            self.out.push_str(&format!(
                "{}{}{}{}\n",
                self.margin,
                theme::bg(FIELD),
                " ".repeat(pad),
                theme::reset()
            ));
            return;
        }
        self.flush_table();
        if self.started && self.blank_run == 0 {
            self.out.push('\n');
        }
        self.blank_run += 1;
    }

    fn finish_buffer_line(&mut self) {
        let raw = std::mem::take(&mut self.raw);
        let t = raw.trim();
        let fence = t.starts_with("```") || t.starts_with("~~~");
        if fence {
            if self.in_code {
                if t.chars().all(|c| c == '`' || c == '~') {
                    self.close_code();
                } else {
                    self.raw = raw;
                    self.start_code_line();
                    self.end_code_line();
                }
            } else {
                self.flush_table();
                self.started = true;
                self.blank_run = 0;
                let lang = t.trim_start_matches(['`', '~']).trim();
                let tag = if lang.is_empty() {
                    String::new()
                } else {
                    theme::tag(lang, MUTED)
                };
                let used = self.margin_w + theme::visible_width(&tag) + 1;
                let w = self.width.saturating_sub(used).min(80);
                let head = if tag.is_empty() {
                    format!("{}{}\n", self.margin, theme::paint(&"─".repeat(w), FAINT))
                } else {
                    format!(
                        "{}{tag} {}\n",
                        self.margin,
                        theme::paint(&"─".repeat(w), FAINT)
                    )
                };
                self.out.push_str(&head);
                self.in_code = true;
            }
            return;
        }
        if t.starts_with('|') {
            self.started = true;
            self.blank_run = 0;
            self.table.push(t.to_string());
            return;
        }
        let rule_chars = t.chars().filter(|c| !c.is_whitespace()).collect::<String>();
        if rule_chars.len() >= 3 {
            let first = rule_chars.chars().next().unwrap_or('-');
            if matches!(first, '-' | '*' | '_') && rule_chars.chars().all(|c| c == first) {
                self.flush_table();
                self.started = true;
                self.blank_run = 0;
                let w = self.width.saturating_sub(self.margin_w).min(60);
                self.out.push_str(&format!(
                    "{}{}\n",
                    self.margin,
                    theme::paint(&"─".repeat(w), FAINT)
                ));
                return;
            }
        }
        // Not special after all: render as a paragraph line.
        let lead = raw.len() - raw.trim_start().len();
        self.raw = raw;
        self.begin_para(lead);
        self.flush_word();
        self.out.push_str(theme::reset());
        self.out.push('\n');
    }

    fn current_style(&self) -> String {
        if !theme::enabled() {
            return String::new();
        }
        let mut s = self.line_style.clone();
        if self.bold {
            s.push_str(theme::bold());
        }
        if self.italic {
            s.push_str(theme::italic());
        }
        if self.strike {
            s.push_str(theme::strike());
        }
        if self.code {
            if self.reasoning {
                s.push_str(&theme::fg(MUTED));
            } else {
                s.push_str(&theme::fg(INLINE_CODE));
            }
        }
        if self.link {
            s.push_str(theme::underline());
            let link_col = if self.reasoning { MUTED } else { ACCENT2 };
            s.push_str(&theme::fg(link_col));
        }
        s
    }

    fn restyle(&self) -> String {
        format!("{}{}", theme::reset(), self.current_style())
    }

    fn inline_char(&mut self, ch: char) {
        if ch == ' ' || ch == '\t' {
            // Inside an inline code span, keep spaces as part of the "word" so wrapping
            // doesn't split `cargo build --release` awkwardly mid-span … but cap it.
            self.flush_word();
            if self.col > self.prefix_end {
                self.pending_space = true;
            }
        } else {
            self.word.push(ch);
        }
    }

    fn wrap(&mut self) {
        self.out.push_str(theme::reset());
        self.out.push('\n');
        let cont = self.cont_prefix.clone();
        self.out.push_str(&cont);
        self.col = self.cont_w;
        self.prefix_end = self.col;
        let st = self.current_style();
        self.out.push_str(&st);
    }

    fn flush_word(&mut self) {
        if self.word.is_empty() {
            return;
        }
        let word = std::mem::take(&mut self.word);
        let (styled, w) = self.style_word(&word);
        if self.pending_space {
            if self.col + 1 + w > self.width && self.col > self.prefix_end {
                self.wrap();
            } else {
                self.out.push(' ');
                self.col += 1;
            }
        } else if self.col + w > self.width && self.col > self.prefix_end {
            self.wrap();
        }
        self.out.push_str(&styled);
        self.col += w;
        self.pending_space = false;
    }

    fn style_word(&mut self, word: &str) -> (String, usize) {
        let chars: Vec<char> = word.chars().collect();
        let n = chars.len();
        let mut s = String::new();
        let mut w = 0usize;
        let mut i = 0;
        let push = |s: &mut String, w: &mut usize, c: char| {
            s.push(c);
            *w += c.width().unwrap_or(0);
        };
        while i < n {
            let c = chars[i];
            if self.code {
                if c == '`' {
                    self.code = false;
                    s.push_str(&self.restyle());
                } else {
                    push(&mut s, &mut w, c);
                }
                i += 1;
                continue;
            }
            match c {
                '\\' if i + 1 < n && chars[i + 1].is_ascii_punctuation() => {
                    push(&mut s, &mut w, chars[i + 1]);
                    i += 2;
                }
                '`' => {
                    self.code = true;
                    s.push_str(&self.current_style());
                    i += 1;
                }
                '*' | '_' if i + 1 < n && chars[i + 1] == c => {
                    let at_edge = i == 0
                        || i + 2 >= n
                        || !chars[i - 1].is_alphanumeric()
                        || !chars[i + 2].is_alphanumeric();
                    if c == '_' && !at_edge {
                        push(&mut s, &mut w, c);
                        push(&mut s, &mut w, c);
                    } else {
                        self.bold = !self.bold;
                        s.push_str(&self.restyle());
                    }
                    i += 2;
                }
                '*' | '_' => {
                    let opening = !self.italic
                        && i + 1 < n
                        && !chars[i + 1].is_whitespace()
                        && (i == 0 || !chars[i - 1].is_alphanumeric());
                    let closing =
                        self.italic && i > 0 && (i + 1 == n || !chars[i + 1].is_alphanumeric());
                    if opening || closing {
                        self.italic = !self.italic;
                        s.push_str(&self.restyle());
                    } else {
                        push(&mut s, &mut w, c);
                    }
                    i += 1;
                }
                '~' if i + 1 < n && chars[i + 1] == '~' => {
                    self.strike = !self.strike;
                    s.push_str(&self.restyle());
                    i += 2;
                }
                '[' if !self.link && (i == 0 || chars[i - 1] == '(') => {
                    let rest: String = chars[i..].iter().collect();
                    let closes_here = rest.contains(']');
                    if closes_here && !rest.contains("](") {
                        push(&mut s, &mut w, c); // [1], [x] …
                    } else {
                        self.link = true;
                        s.push_str(&self.current_style());
                    }
                    i += 1;
                }
                ']' if self.link => {
                    self.link = false;
                    s.push_str(&self.restyle());
                    if i + 1 < n && chars[i + 1] == '(' {
                        if let Some(j) = (i + 2..n).find(|&j| chars[j] == ')') {
                            let url: String = chars[i + 2..j].iter().collect();
                            if !url.is_empty() {
                                let shown = format!(" ({url})");
                                s.push_str(&theme::fg(DIM));
                                s.push_str(&shown);
                                s.push_str(&self.restyle());
                                w += shown.width();
                            }
                            i = j + 1;
                            continue;
                        }
                    }
                    i += 1;
                }
                _ => {
                    push(&mut s, &mut w, c);
                    i += 1;
                }
            }
        }
        (s, w)
    }

    fn flush_table(&mut self) {
        if self.table.is_empty() {
            return;
        }
        let rows = std::mem::take(&mut self.table);
        let out = render_table(
            &rows,
            self.width.saturating_sub(self.margin_w),
            &self.margin,
        );
        self.out.push_str(&out);
    }
}

fn clean_cell(s: &str) -> String {
    let mut t = s.replace("**", "").replace("__", "").replace('`', "");
    // [text](url) -> text
    while let (Some(a), Some(b)) = (t.find('['), t.find("](")) {
        if b < a {
            break;
        }
        let Some(c) = t[b..].find(')').map(|x| x + b) else {
            break;
        };
        let text = t[a + 1..b].to_string();
        t.replace_range(a..=c, &text);
    }
    t.replace("<br>", " ").trim().to_string()
}

pub fn render_table(rows: &[String], avail: usize, margin: &str) -> String {
    let border = |s: &str| theme::paint(s, FAINT);
    let mut parsed: Vec<Vec<String>> = Vec::new();
    let mut header_rows = 0usize;
    for r in rows {
        let inner = r.trim().trim_start_matches('|');
        let inner = inner.strip_suffix('|').unwrap_or(inner);
        let cells: Vec<String> = inner.split('|').map(clean_cell).collect();
        let is_sep = cells.iter().all(|c| {
            let c = c.trim();
            !c.is_empty() && c.trim_matches(':').chars().all(|x| x == '-')
        });
        if is_sep {
            if header_rows == 0 {
                header_rows = parsed.len();
            }
            continue;
        }
        parsed.push(cells);
    }
    if parsed.is_empty() {
        return String::new();
    }
    let ncols = parsed.iter().map(|r| r.len()).max().unwrap_or(1);
    let mut widths = vec![1usize; ncols];
    for r in &parsed {
        for (i, c) in r.iter().enumerate() {
            widths[i] = widths[i].max(c.width());
        }
    }
    const GAP: usize = 3;
    let overhead = GAP * ncols.saturating_sub(1);
    let budget = avail.saturating_sub(overhead).max(ncols * 3);
    while widths.iter().sum::<usize>() > budget {
        let (idx, max) = widths
            .iter()
            .enumerate()
            .max_by_key(|(_, w)| **w)
            .map(|(i, w)| (i, *w))
            .unwrap();
        if max <= 3 {
            break;
        }
        widths[idx] -= 1;
    }
    let total: usize = widths.iter().sum::<usize>() + overhead;
    let rule_line = || format!("{margin}{}\n", border(&"─".repeat(total)));
    let render_row = |r: &[String], header: bool| -> String {
        let mut cells = Vec::new();
        for (i, w) in widths.iter().enumerate() {
            let cell = r.get(i).map(String::as_str).unwrap_or("");
            let cell = if cell.width() > *w {
                theme::truncate(cell, *w)
            } else {
                cell.to_string()
            };
            let pad = w.saturating_sub(cell.width());
            let padded = format!("{cell}{}", " ".repeat(pad));
            let txt = if header {
                theme::paint_bold(&padded, theme::TEXT)
            } else {
                padded
            };
            cells.push(txt);
        }
        let gap = " ".repeat(GAP);
        format!("{margin}{}\n", cells.join(&gap).trim_end())
    };
    let mut out = rule_line();
    for (ri, r) in parsed.iter().enumerate() {
        out.push_str(&render_row(r.as_slice(), ri < header_rows));
        if header_rows > 0 && ri + 1 == header_rows {
            out.push_str(&rule_line());
        }
    }
    out.push_str(&rule_line());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn render(chunks: &[&str]) -> String {
        theme::init(true); // plain output for assertions
        let mut md = Markdown::new(60);
        let mut s = String::new();
        for c in chunks {
            s.push_str(&md.push(c));
        }
        s.push_str(&md.finish());
        s
    }

    #[test]
    fn streams_paragraphs_and_wraps() {
        let out = render(&[
            "Hello **wor",
            "ld**, this is a fairly long line that should wrap at sixty columns nicely.",
        ]);
        assert!(out.contains("Hello world,"));
        assert!(!out.contains("**"));
        for l in out.lines() {
            assert!(l.width() <= 60, "too wide: {l:?}");
        }
    }

    #[test]
    fn headings_lists_and_code() {
        let out = render(&[
            "# Ti",
            "tle\n\n- one\n- [x] done\n",
            "1. first\n\n```rust\nfn main() {}\n```\n",
            "after `code` end",
        ]);
        assert!(out.contains("Title"));
        assert!(!out.contains("# Title"));
        assert!(out.contains("• one"));
        assert!(out.contains("☑ done"));
        assert!(out.contains("1. first"));
        assert!(out.contains(" rust "));
        assert!(out.contains("        fn main() {}"));
        assert!(!out.contains('│'));
        assert!(!out.contains('╭'));
        assert!(out.contains("after code end"));
    }

    #[test]
    fn tables() {
        let out = render(&["| a | bb |\n|---|---|\n| 1 | 2 |\n\ntext"]);
        assert!(out.contains("a   bb"));
        assert!(out.contains("1   2"));
        assert!(out.contains('─'));
        assert!(!out.contains('│'));
        assert!(out.contains("text"));
    }

    #[test]
    fn keeps_snake_case_and_math() {
        let out = render(&["call my_func_name with 2*3*4 items"]);
        assert!(out.contains("my_func_name"));
        assert!(out.contains("2*3*4"));
    }

    #[test]
    fn links_and_citations() {
        let out = render(&["see [the docs](https://x.y/z) and note [1]"]);
        assert!(out.contains("the docs (https://x.y/z)"));
        assert!(out.contains("[1]"));
    }

    #[test]
    fn strips_escape_sequences() {
        let out = render(&["evil \x1b[2Jclear"]);
        assert!(!out.contains('\x1b'));
    }

    #[test]
    fn reasoning_uses_clean_margin() {
        theme::init(true);
        let mut md = Markdown::reasoning(60);
        let mut s = String::new();
        for c in ["# Plan\n", "\n", "- check `a` and *b*\n", "\n", "done"] {
            s.push_str(&md.push(c));
        }
        s.push_str(&md.finish());
        assert!(s.contains("      Plan"), "{s}");
        assert!(s.contains("      • check a and b"), "{s}");
        assert!(s.lines().all(|l| l.is_empty() || l.starts_with("      ")));
        assert!(!s.contains('┊'));
    }

    #[test]
    fn transcript_has_no_vertical_bars() {
        let out = render(&["> quoted line\n\n| a | b |\n|---|---|\n| 1 | 2 |\n\n```\ncode\n```\n"]);
        for glyph in ['│', '┃', '▏', '▌', '┊'] {
            assert!(!out.contains(glyph), "found {glyph}: {out}");
        }
        assert!(out.contains("» quoted line"));
    }

    #[test]
    fn rules_and_dashes() {
        let out = render(&["---\n--flag is fine\n"]);
        assert!(out.contains("────"));
        assert!(out.contains("--flag is fine"));
    }
}
