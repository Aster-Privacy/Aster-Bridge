//
// Aster Communications Inc.
//
// Copyright (c) 2026 Aster Communications Inc.
//
// This file is part of this project.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program. If not, see <https://www.gnu.org/licenses/>.
//
use std::io::{IsTerminal, Write};

use serde_json::{Map, Value};

use crate::cli::{ColorChoice, GlobalArgs, ThemeChoice};
use crate::exit::CliError;
use crate::theme::{self, ColorDepth, Palette, Role};

pub fn write_stdout(text: &str) {
    write_stdout_raw(&crate::container::localize(text));
}

pub fn write_stdout_raw(text: &str) {
    let stdout = std::io::stdout();
    let mut handle = stdout.lock();
    if handle.write_all(text.as_bytes()).is_err() || handle.flush().is_err() {
        restore_console();
        std::process::exit(crate::exit::EXIT_OK);
    }
}

macro_rules! out_line {
    () => { $crate::output::write_stdout("\n") };
    ($($arg:tt)*) => {
        $crate::output::write_stdout(&format!("{}\n", format_args!($($arg)*)))
    };
}

macro_rules! out_text {
    ($($arg:tt)*) => { $crate::output::write_stdout(&format!($($arg)*)) };
}

pub(crate) use out_text;

pub const SCHEMA_VERSION: u64 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tone {
    Good,
    Warn,
    Bad,
    Muted,
    Accent,
}

impl Tone {
    fn role(self) -> Role {
        match self {
            Tone::Good => Role::Good,
            Tone::Warn => Role::Warn,
            Tone::Bad => Role::Bad,
            Tone::Muted => Role::Muted,
            Tone::Accent => Role::Accent,
        }
    }
}

const SWEEP_TAIL: usize = 6;

fn sweep_period(width: usize) -> usize {
    width.saturating_sub(1).max(1) * 2
}

fn sweep_levels(width: usize, frame: usize) -> Vec<usize> {
    if width == 0 {
        return Vec::new();
    }
    let travel = width - 1;
    let period = sweep_period(width);
    let step = frame % period;
    let head = if step <= travel { step } else { period - step };
    (0..width)
        .map(|index| SWEEP_TAIL - index.abs_diff(head).min(SWEEP_TAIL))
        .collect()
}

#[derive(Debug, Clone, Copy)]
pub struct Output {
    pub json: bool,
    palette: Palette,
    err_palette: Palette,
    animate: bool,
    unicode: bool,
    rich_unicode: bool,
}

impl Output {
    pub fn new(global: &GlobalArgs) -> Self {
        Self::build(
            global.json,
            global.color,
            global.theme,
            std::io::stdout().is_terminal(),
            std::io::stderr().is_terminal(),
        )
    }

    pub fn build(
        json: bool,
        color: ColorChoice,
        theme_choice: ThemeChoice,
        stdout_tty: bool,
        stderr_tty: bool,
    ) -> Self {
        Self::assemble(
            json,
            color,
            theme_choice,
            stdout_tty,
            stderr_tty,
            vt_ready(false, stdout_tty),
            vt_ready(true, stderr_tty),
        )
    }

    pub fn assemble(
        json: bool,
        color: ColorChoice,
        theme_choice: ThemeChoice,
        stdout_tty: bool,
        stderr_tty: bool,
        stdout_vt: bool,
        stderr_vt: bool,
    ) -> Self {
        let appearance = theme::detect_appearance(theme_choice);
        let choice = if json { ColorChoice::Never } else { color };
        let depth = theme::detect_depth(choice, stdout_tty, stdout_vt);
        let err_depth = theme::detect_depth(choice, stderr_tty, stderr_vt);
        Self {
            json,
            palette: Palette::new(appearance, depth),
            err_palette: Palette::new(appearance, err_depth),
            animate: !json && stdout_tty && depth != ColorDepth::None,
            unicode: unicode_ready(),
            rich_unicode: unicode_ready() && rich_glyphs_ready(),
        }
    }

    #[cfg(test)]
    pub(crate) fn true_color() -> Self {
        let appearance = theme::detect_appearance(ThemeChoice::Dark);
        Self {
            json: false,
            palette: Palette::new(appearance, ColorDepth::TrueColor),
            err_palette: Palette::new(appearance, ColorDepth::TrueColor),
            animate: true,
            unicode: true,
            rich_unicode: true,
        }
    }

    pub fn ansi(&self) -> bool {
        self.palette.depth != ColorDepth::None
    }

    #[cfg(test)]
    pub(crate) fn ascii() -> Self {
        Self { unicode: false, rich_unicode: false, ..Self::build(false, ColorChoice::Never, ThemeChoice::Dark, false, false) }
    }

    pub fn animates(&self) -> bool {
        self.animate
    }

    pub fn unicode(&self) -> bool {
        self.unicode
    }

    pub fn stdout_is_terminal(&self) -> bool {
        !self.json && std::io::stdout().is_terminal()
    }

    pub fn json(&self, value: Value) {
        write_stdout_raw(&format!("{}\n", envelope(value)));
        let _ = std::io::stdout().flush();
    }

    pub fn line(&self, text: impl AsRef<str>) {
        let text = text.as_ref();
        if text.is_empty() {
            out_line!();
        } else {
            out_line!("  {}", text);
        }
    }

    pub fn line_as_written(&self, text: &str) {
        let indent = if text.is_empty() { "" } else { "  " };
        write_stdout_raw(&format!("{indent}{text}\n"));
    }

    pub fn blank(&self) {
        out_line!();
    }

    pub fn bold(&self, text: &str) -> String {
        if !self.ansi() {
            return text.to_string();
        }
        self.wrap(text, "1".to_string())
    }

    pub fn dim(&self, text: &str) -> String {
        self.wrap(text, self.palette.sequence(Role::Muted))
    }

    pub fn tone(&self, text: &str, tone: Tone) -> String {
        self.wrap(text, self.palette.sequence(tone.role()))
    }

    pub fn accent(&self, text: &str) -> String {
        self.wrap(text, self.palette.sequence(Role::Accent))
    }

    pub fn strong_accent(&self, text: &str) -> String {
        let sequence = self.palette.sequence(Role::Accent);
        if sequence.is_empty() {
            return text.to_string();
        }
        self.wrap(text, format!("1;{}", sequence))
    }

    pub fn gradient(&self, text: &str) -> String {
        self.gradient_from(text, 0)
    }

    pub fn gradient_from(&self, text: &str, offset: usize) -> String {
        if !self.ansi() {
            return text.to_string();
        }
        if self.palette.depth == ColorDepth::Ansi16 {
            return self.accent(text);
        }
        let chars: Vec<char> = text.chars().collect();
        let span = chars.len().max(2);
        let mut painted = String::with_capacity(text.len() * 12);
        for (index, character) in chars.iter().enumerate() {
            let position = (index + offset) % span;
            let wave = if position * 2 <= span {
                position * 2
            } else {
                span * 2 - position * 2
            };
            let color = self
                .palette
                .gradient(Role::AccentDeep, Role::AccentSoft, span, wave.min(span));
            painted.push_str(&format!(
                "\x1b[{}m{}",
                self.palette.rgb_sequence(color, Role::Accent),
                character
            ));
        }
        painted.push_str("\x1b[0m");
        painted
    }

    pub fn sweeps(&self) -> bool {
        self.ansi() && self.palette.depth != ColorDepth::Ansi16
    }

    pub fn sweep(&self, text: &str, frame: usize) -> String {
        if !self.ansi() {
            return text.to_string();
        }
        if self.palette.depth == ColorDepth::Ansi16 {
            return self.accent(text);
        }
        let chars: Vec<char> = text.chars().collect();
        if chars.is_empty() {
            return String::new();
        }
        let levels = sweep_levels(chars.len(), frame);
        let mut painted = String::with_capacity(text.len() * 4);
        let mut previous = usize::MAX;
        for (character, level) in chars.iter().zip(levels) {
            if level != previous {
                let color =
                    self.palette
                        .gradient(Role::AccentDeep, Role::AccentSoft, SWEEP_TAIL, level);
                painted.push_str(&format!(
                    "\x1b[{}m",
                    self.palette.rgb_sequence(color, Role::Accent)
                ));
                previous = level;
            }
            painted.push(*character);
        }
        painted.push_str("\x1b[0m");
        painted
    }

    pub fn heading(&self, text: &str) -> String {
        if !self.ansi() {
            return text.to_string();
        }
        format!("\x1b[1m{}", self.gradient(text))
    }

    pub fn mark(&self, tone: Tone) -> String {
        let glyph = match (tone, self.unicode) {
            (Tone::Good, true) if self.rich_unicode => "\u{2713}",
            (Tone::Good, true) => "\u{221a}",
            (Tone::Good, false) => "+",
            (Tone::Bad, true) if self.rich_unicode => "\u{2717}",
            (Tone::Bad, true) => "\u{d7}",
            (Tone::Bad, false) => "x",
            (Tone::Warn, _) => "!",
            (Tone::Muted, true) | (Tone::Accent, true) => "\u{2022}",
            (Tone::Muted, false) | (Tone::Accent, false) => "-",
        };
        self.tone(glyph, tone)
    }

    fn wrap(&self, text: &str, code: String) -> String {
        if code.is_empty() {
            text.to_string()
        } else {
            format!("\x1b[{}m{}\x1b[0m", code, text)
        }
    }

    pub fn banner(&self, tone: Tone, title: &str) {
        self.line(self.titled(tone, title));
    }

    pub fn titled(&self, tone: Tone, title: &str) -> String {
        match tone {
            Tone::Good | Tone::Accent => self.heading(title),
            Tone::Warn | Tone::Bad | Tone::Muted => self.bold(title),
        }
    }

    pub fn fields(&self, rows: &[(&str, String)]) {
        for line in self.field_lines(rows) {
            out_line!("{}", line);
        }
    }

    pub fn field_lines(&self, rows: &[(&str, String)]) -> Vec<String> {
        let width = rows
            .iter()
            .map(|(label, _)| visible_len(label))
            .max()
            .unwrap_or(0);
        rows.iter()
            .map(|(label, value)| format!("  {}  {}", self.dim(&pad(label, width)), value))
            .collect()
    }

    pub fn steps(&self, rows: &[(String, String)]) {
        let width = rows
            .iter()
            .map(|(text, _)| visible_len(text))
            .max()
            .unwrap_or(0);
        for (index, (text, command)) in rows.iter().enumerate() {
            out_line!(
                "  {} {}  {}",
                self.accent(&format!("{}.", index + 1)),
                pad(text, width),
                self.strong_accent(command)
            );
        }
    }

    pub fn table(&self, headers: &[&str], rows: &[Vec<String>]) {
        let mut widths: Vec<usize> = headers.iter().map(|h| visible_len(h)).collect();
        for row in rows {
            for (i, cell) in row.iter().enumerate() {
                if i < widths.len() {
                    widths[i] = widths[i].max(visible_len(cell));
                }
            }
        }
        fit_columns(&mut widths, terminal_width());
        let header = headers
            .iter()
            .enumerate()
            .map(|(i, h)| pad(&truncate_visible(h, widths[i]), widths[i]))
            .collect::<Vec<_>>()
            .join("  ");
        out_line!("  {}", self.dim(header.trim_end()));
        for row in rows {
            let line = row
                .iter()
                .enumerate()
                .map(|(i, cell)| {
                    let width = widths.get(i).copied().unwrap_or(0);
                    pad(&truncate_visible(cell, width), width)
                })
                .collect::<Vec<_>>()
                .join("  ");
            out_line!("  {}", line.trim_end());
        }
    }

    pub fn warn(&self, text: impl AsRef<str>) {
        if self.json {
            eprintln!("{}", serde_json::json!({ "warning": text.as_ref() }));
            return;
        }
        let sequence = self.err_palette.sequence(Role::Warn);
        let label = if sequence.is_empty() {
            "warning:".to_string()
        } else {
            format!("\x1b[1;{}mwarning:\x1b[0m", sequence)
        };
        eprintln!("{} {}", label, crate::container::localize(text.as_ref()));
    }

    pub fn error(&self, err: &CliError) {
        if self.json {
            let mut map = Map::new();
            map.insert("error".to_string(), err.to_json());
            self.json(Value::Object(map));
            return;
        }
        let sequence = self.err_palette.sequence(Role::Bad);
        let label = if sequence.is_empty() {
            "error:".to_string()
        } else {
            format!("\x1b[1;{}merror:\x1b[0m", sequence)
        };
        eprintln!("{} {}", label, crate::container::localize(&err.message));
        for (name, value) in error_details(err) {
            eprintln!(
                "  {}  {}",
                self.err_dim(&pad(name, DETAIL_LABEL_WIDTH)),
                indent_continuation(&crate::container::localize(&value))
            );
        }
    }

    fn err_dim(&self, text: &str) -> String {
        let sequence = self.err_palette.sequence(Role::Muted);
        if sequence.is_empty() {
            return text.to_string();
        }
        format!("\x1b[{}m{}\x1b[0m", sequence, text)
    }
}

const DETAIL_LABEL_WIDTH: usize = 9;

fn indent_continuation(value: &str) -> String {
    if !value.contains('\n') {
        return value.to_string();
    }
    let padding = " ".repeat(DETAIL_LABEL_WIDTH + 4);
    value.replace('\n', &format!("\n{}", padding))
}

pub fn error_details(err: &CliError) -> Vec<(&'static str, String)> {
    let mut rows = Vec::new();
    match err.reference() {
        Some(reference) => rows.push(("reference", format!("{} ({})", reference, err.code))),
        None => rows.push(("reference", err.code.clone())),
    }
    if let Some(hint) = &err.hint {
        rows.push(("next step", hint.clone()));
    }
    if let Some(reference) = err.reference() {
        rows.push(("help", format!("aster-bridge errors {}", reference)));
    }
    rows
}

pub fn terminal_width() -> Option<usize> {
    if let Some(columns) = std::env::var("COLUMNS")
        .ok()
        .and_then(|value| value.trim().parse::<usize>().ok())
    {
        if columns > 0 {
            return Some(columns);
        }
    }
    console_size().map(|(width, _)| width)
}

pub fn terminal_height() -> Option<usize> {
    console_size().and_then(|(_, height)| height)
}

fn at_least_one(cells: i32) -> Option<usize> {
    usize::try_from(cells).ok().filter(|cells| *cells > 0)
}

#[cfg(windows)]
fn console_size() -> Option<(usize, Option<usize>)> {
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows_sys::Win32::System::Console::{
        GetConsoleScreenBufferInfo, GetStdHandle, CONSOLE_SCREEN_BUFFER_INFO, STD_OUTPUT_HANDLE,
    };
    unsafe {
        let handle = GetStdHandle(STD_OUTPUT_HANDLE);
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            return None;
        }
        let mut info: CONSOLE_SCREEN_BUFFER_INFO = std::mem::zeroed();
        if GetConsoleScreenBufferInfo(handle, &mut info) == 0 {
            return None;
        }
        let window = info.srWindow;
        let width = i32::from(window.Right) - i32::from(window.Left) + 1;
        let height = i32::from(window.Bottom) - i32::from(window.Top) + 1;
        Some((at_least_one(width)?, at_least_one(height)))
    }
}

#[cfg(unix)]
fn console_size() -> Option<(usize, Option<usize>)> {
    let mut size = libc::winsize {
        ws_row: 0,
        ws_col: 0,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    for descriptor in [libc::STDOUT_FILENO, libc::STDERR_FILENO, libc::STDIN_FILENO] {
        let ok = unsafe { libc::ioctl(descriptor, libc::TIOCGWINSZ, &mut size) } == 0;
        if ok && size.ws_col > 0 {
            return Some((usize::from(size.ws_col), at_least_one(i32::from(size.ws_row))));
        }
    }
    None
}

#[cfg(not(any(windows, unix)))]
fn console_size() -> Option<(usize, Option<usize>)> {
    None
}

const NARROWEST_COLUMN: usize = 4;

fn fit_columns(widths: &mut [usize], terminal: Option<usize>) {
    let Some(terminal) = terminal else {
        return;
    };
    if widths.is_empty() {
        return;
    }
    let room = terminal.saturating_sub(3 + 2 * (widths.len() - 1));
    if room == 0 {
        return;
    }
    for index in (0..widths.len()).rev() {
        let total: usize = widths.iter().sum();
        if total <= room {
            return;
        }
        let surplus = total - room;
        let spare = widths[index].saturating_sub(NARROWEST_COLUMN);
        widths[index] -= surplus.min(spare);
    }
}

const JOINER: char = '\u{200d}';
const EMOJI_STYLE: char = '\u{fe0f}';
const DRAWN_NARROW: [char; 3] = ['\u{2713}', '\u{2717}', '\u{2726}'];

pub fn truncate_visible(text: &str, width: usize) -> String {
    if visible_len(text) <= width {
        return text.to_string();
    }
    let mut kept = String::with_capacity(text.len());
    let mut visible = 0usize;
    let mut inside = false;
    let mut colored = false;
    let mut before = None;
    for character in text.chars() {
        if character == '\x1b' {
            inside = true;
            colored = true;
            kept.push(character);
            continue;
        }
        if inside {
            kept.push(character);
            if character == 'm' {
                inside = false;
            }
            continue;
        }
        let columns = columns_after(before, character);
        if visible + columns + 1 > width {
            kept.truncate(kept.trim_end_matches(JOINER).len());
            kept.push('\u{2026}');
            break;
        }
        kept.push(character);
        visible += columns;
        before = Some(character);
    }
    if colored {
        kept.push_str("\x1b[0m");
    }
    kept
}

fn rich_glyphs_ready() -> bool {
    if !cfg!(windows) {
        return true;
    }
    std::env::var_os("WT_SESSION").is_some()
        || std::env::var_os("TERM").is_some()
        || std::env::var_os("TERM_PROGRAM").is_some()
}

#[cfg(windows)]
fn unicode_ready() -> bool {
    use windows_sys::Win32::System::Console::{GetConsoleOutputCP, SetConsoleOutputCP};
    if std::env::var_os("WT_SESSION").is_some()
        || std::env::var_os("TERM").is_some()
        || std::env::var_os("TERM_PROGRAM").is_some()
    {
        return true;
    }
    unsafe {
        const CP_UTF8: u32 = 65001;
        let previous = GetConsoleOutputCP();
        if previous == CP_UTF8 {
            return true;
        }
        if SetConsoleOutputCP(CP_UTF8) == 0 {
            return false;
        }
        PREVIOUS_CODE_PAGE.store(previous, std::sync::atomic::Ordering::SeqCst);
        true
    }
}

#[cfg(windows)]
static PREVIOUS_CODE_PAGE: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

#[cfg(windows)]
pub fn restore_console() {
    use windows_sys::Win32::System::Console::SetConsoleOutputCP;
    let previous = PREVIOUS_CODE_PAGE.swap(0, std::sync::atomic::Ordering::SeqCst);
    if previous != 0 {
        unsafe {
            SetConsoleOutputCP(previous);
        }
    }
}

#[cfg(not(windows))]
pub fn restore_console() {}

#[cfg(not(windows))]
fn unicode_ready() -> bool {
    true
}

pub fn error_colors_ready() -> bool {
    vt_ready(false, std::io::stdout().is_terminal()) && vt_ready(true, std::io::stderr().is_terminal())
}

fn vt_ready(stderr: bool, is_terminal: bool) -> bool {
    if !is_terminal {
        return true;
    }
    enable_ansi(stderr)
}

#[cfg(windows)]
fn enable_ansi(stderr: bool) -> bool {
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows_sys::Win32::System::Console::{
        GetConsoleMode, GetStdHandle, SetConsoleMode, ENABLE_VIRTUAL_TERMINAL_PROCESSING,
        STD_ERROR_HANDLE, STD_OUTPUT_HANDLE,
    };
    unsafe {
        let handle = GetStdHandle(if stderr { STD_ERROR_HANDLE } else { STD_OUTPUT_HANDLE });
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            return false;
        }
        let mut mode = 0;
        if GetConsoleMode(handle, &mut mode) == 0 {
            return false;
        }
        if mode & ENABLE_VIRTUAL_TERMINAL_PROCESSING != 0 {
            return true;
        }
        SetConsoleMode(handle, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING) != 0
    }
}

#[cfg(not(windows))]
fn enable_ansi(_stderr: bool) -> bool {
    true
}

pub fn envelope(value: Value) -> String {
    let mut map = Map::new();
    map.insert("schema".to_string(), Value::from(SCHEMA_VERSION));
    match value {
        Value::Object(object) => {
            for (key, item) in object {
                if key != "schema" {
                    map.insert(key, item);
                }
            }
        }
        Value::Null => {}
        other => {
            map.insert("data".to_string(), other);
        }
    }
    Value::Object(map).to_string()
}

pub fn visible_len(text: &str) -> usize {
    let mut count = 0;
    let mut in_escape = false;
    let mut before = None;
    for c in text.chars() {
        if in_escape {
            if c == 'm' {
                in_escape = false;
            }
        } else if c == '\x1b' {
            in_escape = true;
        } else {
            count += columns_after(before, c);
            before = Some(c);
        }
    }
    count
}

fn columns_after(before: Option<char>, character: char) -> usize {
    match before {
        Some(before) if character == EMOJI_STYLE && char_columns(before) == 1 => 1,
        _ => char_columns(character),
    }
}

fn char_columns(character: char) -> usize {
    let point = u32::from(character);
    if character == JOINER || matches!(point, 0x0300..=0x036f | 0x20d0..=0x20ff | 0xfe00..=0xfe0f) {
        return 0;
    }
    if DRAWN_NARROW.contains(&character) {
        return 1;
    }
    let wide = matches!(
        point,
        0x1100..=0x115f
            | 0x231a..=0x231b
            | 0x2328..=0x232a
            | 0x23cf
            | 0x23e9..=0x23fa
            | 0x25aa..=0x25ab
            | 0x25b6
            | 0x25c0
            | 0x25fb..=0x25fe
            | 0x2600..=0x27bf
            | 0x2934..=0x2935
            | 0x2b05..=0x2b07
            | 0x2b1b..=0x2b1c
            | 0x2b50
            | 0x2b55
            | 0x2e80..=0x303e
            | 0x3041..=0x33ff
            | 0x3400..=0x4dbf
            | 0x4e00..=0x9fff
            | 0xa000..=0xa4cf
            | 0xac00..=0xd7a3
            | 0xf900..=0xfaff
            | 0xfe30..=0xfe6f
            | 0xff00..=0xff60
            | 0xffe0..=0xffe6
            | 0x1f000..=0x1faff
            | 0x20000..=0x3fffd
    );
    if wide {
        2
    } else {
        1
    }
}

fn belongs_with(before: char, character: char, keeps_emoji_whole: bool) -> bool {
    let is_skin_tone = ('\u{1f3fb}'..='\u{1f3ff}').contains(&character);
    char_columns(character) == 0
        || (keeps_emoji_whole && (before == JOINER || (is_skin_tone && char_columns(before) == 2)))
}

fn pieces(text: &str, keeps_emoji_whole: bool) -> Vec<&str> {
    let mut found = Vec::new();
    let mut start = 0;
    let mut before = None;
    for (at, character) in text.char_indices() {
        if before.is_some_and(|before| !belongs_with(before, character, keeps_emoji_whole)) {
            found.push(&text[start..at]);
            start = at;
        }
        before = Some(character);
    }
    if start < text.len() {
        found.push(&text[start..]);
    }
    found
}

pub fn wrapped(line: &str, room: usize) -> Vec<String> {
    let mut rows = Vec::new();
    let mut row = String::new();
    let mut used = 0;
    let fitting = pieces(line, true).into_iter().flat_map(|piece| {
        if visible_len(piece) > room {
            pieces(piece, false)
        } else {
            vec![piece]
        }
    });
    for piece in fitting {
        let columns = visible_len(piece);
        while used > 0 && used + columns > room {
            let rest = match row.rfind(' ') {
                Some(space) if space > 0 => row.split_off(space + 1),
                _ => String::new(),
            };
            rows.push(std::mem::replace(&mut row, rest).trim_end().to_string());
            used = visible_len(&row);
        }
        row.push_str(piece);
        used += columns;
    }
    rows.push(row);
    rows
}

pub fn pad(text: &str, width: usize) -> String {
    let len = visible_len(text);
    if len >= width {
        text.to_string()
    } else {
        format!("{}{}", text, " ".repeat(width - len))
    }
}

pub fn format_timestamp(unix: i64) -> String {
    use chrono::TimeZone;
    match chrono::Local.timestamp_opt(unix, 0).single() {
        Some(t) => t.format("%Y-%m-%d %H:%M").to_string(),
        None => "-".to_string(),
    }
}

pub fn format_elapsed(seconds: i64) -> String {
    let seconds = seconds.max(0);
    if seconds < 60 {
        return format!("{} seconds", seconds);
    }
    let minutes = seconds / 60;
    if minutes < 60 {
        return plural_unit(minutes, "minute");
    }
    let hours = minutes / 60;
    if hours < 24 {
        return plural_unit(hours, "hour");
    }
    plural_unit(hours / 24, "day")
}

pub fn format_relative(unix: i64, now: i64) -> String {
    if unix <= 0 {
        return "an unknown time".to_string();
    }
    let difference = now - unix;
    if difference < 0 {
        return format_timestamp(unix);
    }
    if difference < 45 {
        return "just now".to_string();
    }
    format!("{} ago", format_elapsed(difference))
}

fn plural_unit(count: i64, unit: &str) -> String {
    if count == 1 {
        format!("1 {}", unit)
    } else {
        format!("{} {}s", count, unit)
    }
}

pub fn title_case(text: &str) -> String {
    let mut chars = text.chars();
    match chars.next() {
        Some(first) => first.to_uppercase().collect::<String>() + chars.as_str(),
        None => String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn painted(theme_choice: ThemeChoice) -> Output {
        Output::assemble(
            false,
            ColorChoice::Always,
            theme_choice,
            true,
            true,
            true,
            true,
        )
    }

    fn plain() -> Output {
        Output::build(false, ColorChoice::Never, ThemeChoice::Dark, true, true)
    }

    #[test]
    fn envelope_always_carries_schema() {
        let text = envelope(serde_json::json!({"running": true, "schema": 99}));
        let parsed: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(parsed["schema"], 1);
        assert_eq!(parsed["running"], true);
    }

    #[test]
    fn visible_len_ignores_color_codes() {
        assert_eq!(visible_len("\x1b[32mok\x1b[0m"), 2);
        assert_eq!(pad("\x1b[1mab\x1b[0m", 4), "\x1b[1mab\x1b[0m  ");
    }

    #[test]
    fn json_mode_never_colors_or_animates() {
        let out = Output::build(true, ColorChoice::Always, ThemeChoice::Dark, true, true);
        assert!(!out.animates());
        assert_eq!(out.accent("hi"), "hi");
        assert_eq!(out.gradient("hi"), "hi");
        assert_eq!(out.dim("hi"), "hi");
        assert_eq!(out.bold("hi"), "hi");
    }

    #[test]
    fn color_never_leaves_the_text_bare() {
        let out = plain();
        assert_eq!(out.accent("hi"), "hi");
        assert_eq!(out.tone("hi", Tone::Good), "hi");
        assert_eq!(out.heading("hi"), "hi");
        assert!(!out.animates());
        assert!(!out.mark(Tone::Good).contains('\x1b'));
    }

    #[test]
    fn a_pipe_gets_no_color_by_default() {
        let out = Output::build(false, ColorChoice::Auto, ThemeChoice::Dark, false, false);
        assert!(!out.ansi());
        assert!(!out.animates());
        assert_eq!(out.accent("hi"), "hi");
        assert_eq!(out.bold("hi"), "hi");
    }

    #[test]
    fn titles_have_no_symbol_in_front() {
        for tone in [Tone::Good, Tone::Accent, Tone::Warn, Tone::Bad, Tone::Muted] {
            assert_eq!(Output::ascii().titled(tone, "AI apps"), "AI apps");
            assert!(!Output::true_color().titled(tone, "AI apps").contains(['\u{2726}', '\u{25cf}', '\u{2022}', '\u{2713}']));
        }
    }

    #[test]
    fn the_classic_console_gets_marks_that_its_font_has() {
        let classic = Output { rich_unicode: false, ..Output::true_color() };
        assert_eq!(strip_ansi(&classic.mark(Tone::Good)), "\u{221a}");
        assert_eq!(strip_ansi(&classic.mark(Tone::Bad)), "\u{d7}");
        assert_eq!(strip_ansi(&Output::true_color().mark(Tone::Good)), "\u{2713}");
    }

    #[test]
    fn a_muted_banner_writes_no_escapes_to_a_pipe() {
        let out = Output::build(false, ColorChoice::Auto, ThemeChoice::Dark, false, false);
        assert!(!out.bold("No app passwords").contains('\x1b'));
        assert!(!out.mark(Tone::Muted).contains('\x1b'));
    }

    #[test]
    fn light_and_dark_use_different_blues() {
        let dark = painted(ThemeChoice::Dark).accent("aster");
        let light = painted(ThemeChoice::Light).accent("aster");
        assert!(dark.contains('\x1b'));
        assert!(light.contains('\x1b'));
        assert_ne!(dark, light);
    }

    fn band_center(levels: &[usize]) -> Option<usize> {
        let peak = *levels.iter().max()?;
        if peak == 0 {
            return None;
        }
        let mut hits = levels
            .iter()
            .enumerate()
            .filter(|(_, level)| **level == peak);
        let first = hits.next()?.0;
        if hits.next().is_some() {
            return None;
        }
        Some(first)
    }

    #[test]
    fn sweep_moves_one_column_per_frame_and_turns_around() {
        let width = 28usize;
        let period = sweep_period(width);
        let centers: Vec<Option<usize>> = (0..period)
            .map(|frame| band_center(&sweep_levels(width, frame)))
            .collect();
        let mut previous: Option<usize> = None;
        for center in &centers {
            let center = center.expect("the band is always on screen");
            if let Some(last) = previous {
                assert!(
                    center.abs_diff(last) <= 1,
                    "band jumped from {} to {}",
                    last,
                    center
                );
            }
            previous = Some(center);
        }
        assert!(centers.iter().flatten().any(|center| *center == 0));
        assert!(centers.iter().flatten().any(|center| *center == width - 1));
        assert_eq!(sweep_levels(width, 0), sweep_levels(width, period));
        assert_ne!(sweep_levels(width, 0), sweep_levels(width, 1));
    }

    #[test]
    fn a_short_line_is_left_alone_and_a_long_one_is_cut_with_an_ellipsis() {
        assert_eq!(truncate_visible("hello", 10), "hello");
        assert_eq!(truncate_visible("hello", 5), "hello");
        assert_eq!(truncate_visible("hello", 4), "hel\u{2026}");
        assert_eq!(visible_len(&truncate_visible("hello world", 6)), 6);
        assert_eq!(truncate_visible("hello", 0), "\u{2026}");
    }

    #[test]
    fn emoji_take_the_room_a_terminal_may_give_them() {
        for wide in ["\u{2705}", "\u{1fa77}", "\u{26a0}\u{fe0f}", "\u{a9}\u{fe0f}", "1\u{fe0f}\u{20e3}", "\u{4f60}", "\u{1f7e2}", "\u{2b50}", "\u{231a}"] {
            assert!(visible_len(wide) >= 2, "{wide}");
        }
        assert_eq!(visible_len("\u{2705} \u{4f60}\u{597d}"), 7);
        assert_eq!(visible_len("\u{2764}\u{fe0f}"), 2);
        assert_eq!(visible_len("e\u{301}"), 1);
        for drawn in ["\u{2713}", "\u{2717}", "\u{2726}", "\u{25cf}", "\u{203a}", "\u{2191}", "\u{2502}"] {
            assert_eq!(visible_len(drawn), 1, "{drawn}");
        }
    }

    #[test]
    fn wrapped_text_stays_inside_its_room() {
        let family = "\u{1f468}\u{200d}\u{1f469}\u{200d}\u{1f467}";
        let endless = "\u{1f468}\u{200d}".repeat(20);
        for piece in ["\u{2705}", "\u{1fa77}", "\u{26a0}\u{fe0f}", "\u{a9}\u{fe0f}", "\u{4f60}", "\u{1f44d}\u{1f3fd}", family, &endless] {
            for text in [piece.repeat(15), format!("To {}", format!("{piece} ").repeat(15))] {
                let rows = wrapped(&text, 11);
                assert!(rows.len() > 1);
                let without_spaces = |text: &str| text.replace(' ', "");
                assert_eq!(without_spaces(&rows.concat()), without_spaces(&text));
                for row in rows {
                    assert!(visible_len(&row) <= 11, "{row}");
                    assert!(!row.starts_with(['\u{fe0f}', '\u{200d}', '\u{1f3fd}']), "{row:?}");
                }
            }
        }
        assert_eq!(wrapped(&"\u{2705}".repeat(4), 4), ["\u{2705}\u{2705}", "\u{2705}\u{2705}"]);
    }

    #[test]
    fn a_joined_emoji_moves_to_the_next_line_in_one_piece() {
        let family = "\u{1f468}\u{200d}\u{1f469}\u{200d}\u{1f467}";
        assert_eq!(wrapped(&format!("abcdefgh{family}"), 10), ["abcdefgh", family]);
        assert_eq!(truncate_visible(&format!("ab{family}cd"), 6), "ab\u{1f468}\u{2026}");
    }

    #[test]
    fn truncating_keeps_color_codes_and_always_resets() {
        let out = Output::assemble(
            false,
            ColorChoice::Always,
            ThemeChoice::Dark,
            true,
            true,
            true,
            true,
        );
        let painted = out.sweep("Listening for your email app", 4);
        let cut = truncate_visible(&painted, 10);
        assert_eq!(visible_len(&cut), 10);
        assert!(cut.ends_with("\x1b[0m"));
        assert!(!truncate_visible("plain text here", 6).contains('\x1b'));
    }

    #[test]
    fn a_hint_that_wraps_lines_up_under_its_label() {
        let indented = indent_continuation("first line\nsecond line");
        assert_eq!(indented, "first line\n             second line");
        assert_eq!(indent_continuation("only one line"), "only one line");
    }

    #[test]
    fn a_wide_table_fits_a_narrow_terminal() {
        let mut widths = vec![10, 4, 26, 46];
        fit_columns(&mut widths, Some(40));
        assert!(widths.iter().sum::<usize>() + 3 + 2 * 3 <= 40);
        assert_eq!(widths[0], 10);
        assert_eq!(widths[1], 4);
    }

    #[test]
    fn a_table_that_already_fits_keeps_its_columns() {
        let mut widths = vec![10, 4, 26, 46];
        let original = widths.clone();
        fit_columns(&mut widths, Some(200));
        assert_eq!(widths, original);
        let mut unknown = original.clone();
        fit_columns(&mut unknown, None);
        assert_eq!(unknown, original);
    }

    #[test]
    fn columns_never_shrink_past_the_narrowest_width() {
        let mut widths = vec![30, 30, 30];
        fit_columns(&mut widths, Some(8));
        assert!(widths.iter().all(|width| *width >= NARROWEST_COLUMN));
    }

    #[test]
    fn sweep_levels_stay_within_the_tail() {
        for frame in 0..200 {
            let levels = sweep_levels(28, frame);
            assert_eq!(levels.len(), 28);
            assert!(levels.iter().all(|level| *level <= SWEEP_TAIL));
            for pair in levels.windows(2) {
                assert!(pair[1].abs_diff(pair[0]) <= 1);
            }
        }
        assert!(sweep_levels(0, 5).is_empty());
    }

    #[test]
    fn sweep_frames_differ_so_the_line_animates() {
        let out = Output::true_color();
        let text = "Listening for your email app";
        let first = out.sweep(text, 10);
        assert_ne!(first, out.sweep(text, 11));
        assert_eq!(
            first,
            out.sweep(text, 10 + sweep_period(text.chars().count()))
        );
    }

    #[test]
    fn sweep_keeps_every_character_and_resets_color() {
        let out = Output::assemble(
            false,
            ColorChoice::Always,
            ThemeChoice::Dark,
            true,
            true,
            true,
            true,
        );
        let text = "Listening for your email app";
        for frame in 0..40 {
            let painted = out.sweep(text, frame);
            let stripped: String = strip_ansi(&painted);
            assert_eq!(stripped, text);
            assert!(painted.ends_with("\x1b[0m"));
        }
    }

    #[test]
    fn sweep_without_color_returns_the_plain_text() {
        let out = Output::build(false, ColorChoice::Never, ThemeChoice::Dark, false, false);
        assert_eq!(out.sweep("Working", 3), "Working");
        assert_eq!(out.sweep("", 0), "");
    }

    fn strip_ansi(text: &str) -> String {
        let mut plain = String::new();
        let mut inside = false;
        for character in text.chars() {
            if character == '\x1b' {
                inside = true;
                continue;
            }
            if inside {
                if character == 'm' {
                    inside = false;
                }
                continue;
            }
            plain.push(character);
        }
        plain
    }

    #[test]
    fn gradient_paints_every_character_and_resets() {
        let out = painted(ThemeChoice::Dark);
        let text = out.gradient("aster");
        assert_eq!(visible_len(&text), 5);
        assert!(text.ends_with("\x1b[0m"));
    }

    #[test]
    fn marks_carry_meaning_without_color() {
        let out = plain();
        assert_ne!(out.mark(Tone::Good), out.mark(Tone::Bad));
        assert_ne!(out.mark(Tone::Warn), out.mark(Tone::Good));
    }

    #[test]
    fn elapsed_and_relative_read_as_sentences() {
        assert_eq!(format_elapsed(5), "5 seconds");
        assert_eq!(format_elapsed(60), "1 minute");
        assert_eq!(format_elapsed(7200), "2 hours");
        assert_eq!(format_elapsed(172_800), "2 days");
        assert_eq!(format_relative(100, 110), "just now");
        assert_eq!(format_relative(1, 121), "2 minutes ago");
        assert_eq!(format_relative(0, 120), "an unknown time");
    }
}
