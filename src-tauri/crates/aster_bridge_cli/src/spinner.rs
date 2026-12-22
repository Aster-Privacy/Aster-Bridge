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
use std::future::Future;
use std::io::Write;
use std::time::Duration;

use crate::output::{terminal_width, truncate_visible, visible_len, Output, Tone};

pub const FRAME_INTERVAL: Duration = Duration::from_millis(100);

const GUTTER: &str = "  ";
const DOTS_HOLD: usize = 4;
const DOTS: [&str; 4] = ["   ", ".  ", ".. ", "..."];

pub struct Spinner {
    out: Output,
    label: String,
    detail: String,
    frame: usize,
    drawn: usize,
    apart: bool,
    painted: String,
    cursor_hidden: bool,
}

impl Spinner {
    pub fn start(out: &Output, label: impl Into<String>) -> Self {
        let mut spinner = Self {
            out: *out,
            label: label.into(),
            detail: String::new(),
            frame: 0,
            drawn: 0,
            apart: false,
            painted: String::new(),
            cursor_hidden: false,
        };
        if spinner.out.animates() {
            spinner.draw();
        } else if !spinner.out.json {
            spinner.out.line(&spinner.label);
        }
        spinner
    }

    pub fn keep_apart(&mut self) {
        self.apart = self.out.ansi();
    }

    pub fn set_detail(&mut self, detail: impl Into<String>) {
        self.detail = detail.into();
    }

    pub fn tick(&mut self) {
        if !self.out.animates() {
            return;
        }
        self.frame = self.frame.wrapping_add(1);
        self.draw();
    }

    pub fn clear(&mut self) {
        self.painted.clear();
        if self.drawn == 0 {
            self.show_cursor();
            return;
        }
        let frame = self.erase();
        self.drawn = 0;
        self.write(&frame);
        self.show_cursor();
    }

    fn erase(&self) -> String {
        if self.apart {
            "\r\x1b[2K\x1b[1A".to_string()
        } else if self.out.ansi() {
            "\r\x1b[2K".to_string()
        } else {
            format!("\r{}\r", " ".repeat(self.drawn))
        }
    }

    fn write(&self, frame: &str) {
        let mut stdout = std::io::stdout().lock();
        let _ = stdout.write_all(frame.as_bytes());
        let _ = stdout.flush();
    }

    fn hide_cursor(&mut self) {
        if self.cursor_hidden || !self.out.ansi() {
            return;
        }
        self.cursor_hidden = true;
        self.write("\x1b[?25l");
    }

    fn show_cursor(&mut self) {
        if !self.cursor_hidden {
            return;
        }
        self.cursor_hidden = false;
        self.write("\x1b[?25h");
    }

    pub fn finish(&mut self, tone: Tone, text: impl AsRef<str>) {
        self.clear();
        if self.out.json {
            return;
        }
        self.out
            .line(format!("{} {}", self.out.mark(tone), text.as_ref()));
    }

    fn draw(&mut self) {
        if !viewport_follows_cursor() {
            return;
        }
        if let Some(frame) = self.compose(terminal_width()) {
            self.hide_cursor();
            self.write(&frame);
        }
    }

    fn compose(&mut self, width: Option<usize>) -> Option<String> {
        let mut rendered = if self.out.sweeps() {
            self.out.sweep(&self.label, self.frame)
        } else {
            let dots = DOTS[(self.frame / DOTS_HOLD) % DOTS.len()];
            self.out.accent(&format!("{}{}", self.label, dots))
        };
        if !self.detail.is_empty() {
            rendered.push_str(&format!("  {}", self.out.dim(&self.detail)));
        }
        if let Some(width) = width {
            let room = width.saturating_sub(GUTTER.len() + 1);
            if room == 0 {
                return None;
            }
            rendered = truncate_visible(&rendered, room);
        }
        if rendered == self.painted {
            return None;
        }
        let visible = GUTTER.len() + visible_len(&rendered);
        let mut frame = String::with_capacity(rendered.len() + 16);
        if self.apart && self.drawn == 0 {
            frame.push('\n');
        }
        frame.push('\r');
        frame.push_str(GUTTER);
        frame.push_str(&rendered);
        let room = width.map_or(usize::MAX, |width| width.saturating_sub(1));
        let padding = (self.drawn.saturating_sub(visible)).min(room.saturating_sub(visible));
        if padding > 0 {
            frame.push_str(&" ".repeat(padding));
        }
        self.drawn = visible;
        self.painted = rendered;
        Some(frame)
    }
}

#[cfg(windows)]
fn viewport_follows_cursor() -> bool {
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows_sys::Win32::System::Console::{
        GetConsoleScreenBufferInfo, GetStdHandle, CONSOLE_SCREEN_BUFFER_INFO, STD_OUTPUT_HANDLE,
    };
    unsafe {
        let handle = GetStdHandle(STD_OUTPUT_HANDLE);
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            return true;
        }
        let mut info: CONSOLE_SCREEN_BUFFER_INFO = std::mem::zeroed();
        if GetConsoleScreenBufferInfo(handle, &mut info) == 0 {
            return true;
        }
        info.dwCursorPosition.Y >= info.srWindow.Top
            && info.dwCursorPosition.Y <= info.srWindow.Bottom
    }
}

#[cfg(not(windows))]
fn viewport_follows_cursor() -> bool {
    true
}

pub async fn while_working<F, T>(out: &Output, quiet: bool, label: &str, work: F) -> T
where
    F: Future<Output = T>,
{
    if quiet {
        return work.await;
    }
    let mut spinner = Spinner::start(out, label);
    tokio::pin!(work);
    let mut ticker = tokio::time::interval(FRAME_INTERVAL);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            value = &mut work => {
                spinner.clear();
                return value;
            }
            _ = ticker.tick() => spinner.tick(),
        }
    }
}

impl Drop for Spinner {
    fn drop(&mut self) {
        self.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::{ColorChoice, ThemeChoice};

    fn plain() -> Output {
        Output::build(false, ColorChoice::Never, ThemeChoice::Dark, false, false)
    }

    fn animating() -> Output {
        Output::true_color()
    }

    #[test]
    fn a_frame_is_one_write_that_repaints_in_place() {
        let out = animating();
        let mut spinner = Spinner::start(&out, "Listening for your email app");
        spinner.painted.clear();
        let frame = spinner.compose(Some(120)).expect("first frame");
        assert!(frame.starts_with("\r  "));
        assert_eq!(frame.matches('\r').count(), 1);
        assert_eq!(frame.matches("\x1b[2K").count(), 0);
        assert!(frame.ends_with("\x1b[0m"));
    }

    #[test]
    fn a_label_set_apart_keeps_one_empty_line_above_it() {
        let mut spinner = Spinner::start(&animating(), "Watching");
        spinner.keep_apart();
        spinner.painted.clear();
        spinner.drawn = 0;
        let first = spinner.compose(Some(120)).expect("first frame");
        assert!(first.starts_with("\n\r  "), "{first:?}");
        spinner.painted.clear();
        let next = spinner.compose(Some(120)).expect("next frame");
        assert!(next.starts_with("\r  "), "{next:?}");
        assert_eq!(spinner.erase(), "\r\x1b[2K\x1b[1A");
    }

    #[test]
    fn a_colored_label_moves_without_a_symbol_beside_it() {
        let mut spinner = Spinner::start(&animating(), "Working");
        spinner.painted.clear();
        let frame = spinner.compose(Some(120)).expect("frame");
        assert_eq!(visible_len(frame.trim_start_matches('\r')), "  Working".len());
    }

    #[test]
    fn a_plain_label_moves_with_trailing_dots() {
        let mut spinner = Spinner::start(&Output::ascii(), "Working");
        spinner.set_detail("up 3s");
        let mut seen = std::collections::BTreeSet::new();
        for frame in 0..40 {
            spinner.frame = frame;
            spinner.painted.clear();
            let frame = spinner.compose(Some(120)).expect("frame");
            assert!(frame.is_ascii());
            assert_eq!(frame.trim_start_matches('\r').find("up 3s"), Some(14), "{frame}");
            seen.insert(frame.trim_start_matches('\r').trim().replace("up 3s", "").trim_end().to_string());
        }
        assert_eq!(seen.into_iter().collect::<Vec<_>>(), ["Working", "Working.", "Working..", "Working..."]);
    }

    #[test]
    fn an_unchanged_frame_is_not_written_again() {
        let out = animating();
        let mut spinner = Spinner::start(&out, "Working");
        spinner.painted.clear();
        assert!(spinner.compose(Some(120)).is_some());
        assert!(spinner.compose(Some(120)).is_none());
        spinner.frame += 1;
        assert!(spinner.compose(Some(120)).is_some());
    }

    #[test]
    fn a_frame_never_outgrows_the_terminal() {
        let out = animating();
        let mut spinner = Spinner::start(&out, "Listening for your email app");
        spinner.set_detail("up 3m 20s  \u{b7}  Press Control-C to stop.");
        for width in [8usize, 20, 40, 64] {
            spinner.painted.clear();
            spinner.frame += 1;
            let frame = spinner.compose(Some(width)).expect("frame");
            let body = frame.trim_start_matches('\r');
            assert!(
                visible_len(body) < width,
                "width {} produced {} columns",
                width,
                visible_len(body)
            );
        }
        spinner.painted.clear();
        assert!(spinner.compose(Some(3)).is_none());
    }

    #[test]
    fn the_label_animates_across_frames() {
        let out = animating();
        let mut spinner = Spinner::start(&out, "Listening for your email app");
        let mut seen = std::collections::HashSet::new();
        for _ in 0..12 {
            spinner.frame += 1;
            spinner.painted.clear();
            seen.insert(spinner.compose(Some(120)).expect("frame"));
        }
        assert_eq!(seen.len(), 12);
    }

    #[test]
    fn clearing_restores_the_cursor_and_forgets_the_frame() {
        let out = animating();
        let mut spinner = Spinner::start(&out, "Working");
        spinner.painted.clear();
        let _ = spinner.compose(Some(120));
        assert!(!spinner.painted.is_empty());
        spinner.clear();
        assert_eq!(spinner.drawn, 0);
        assert!(spinner.painted.is_empty());
        assert!(!spinner.cursor_hidden);
    }

    #[test]
    fn a_non_animating_output_never_spins() {
        let out = plain();
        let mut spinner = Spinner::start(&out, "Waiting");
        spinner.tick();
        spinner.tick();
        assert_eq!(spinner.drawn, 0);
    }

    #[test]
    fn json_output_writes_no_spinner_text() {
        let out = Output::build(true, ColorChoice::Always, ThemeChoice::Dark, true, true);
        let mut spinner = Spinner::start(&out, "Waiting");
        spinner.tick();
        spinner.finish(Tone::Good, "done");
        assert_eq!(spinner.drawn, 0);
    }

    #[test]
    fn an_animating_output_draws_and_clears() {
        let out = Output::assemble(
            false,
            ColorChoice::Always,
            ThemeChoice::Dark,
            true,
            true,
            true,
            true,
        );
        let mut spinner = Spinner::start(&out, "Waiting for you to enter the code");
        spinner.set_detail("expires in 9:12");
        spinner.tick();
        assert!(spinner.drawn > 0);
        spinner.clear();
        assert_eq!(spinner.drawn, 0);
    }
}
