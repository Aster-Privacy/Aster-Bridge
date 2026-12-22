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

use std::time::Duration;

use crate::exit::CliResult;
use crate::keyboard::{self, Keyboard};
use crate::output::{self, terminal_height, terminal_width, truncate_visible, visible_len, Output};
use crate::prompt;

const GUTTER: usize = 4;
const GAP: usize = 4;
const NARROWEST_NOTE: usize = 16;
const NARROWEST_WITH_NOTES: usize = 40;
const LONGEST_SEQUENCE: usize = 64;
const LOOK_AGAIN: Duration = Duration::from_millis(30);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Row {
    pub name: String,
    pub note: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Move {
    Up,
    Down,
    First,
    Last,
    Choose,
    Cancel,
    Letter(char),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    At(usize),
    Chosen(usize),
    Canceled,
}

#[derive(Default)]
struct Keys {
    unfinished: Vec<char>,
}

impl Keys {
    fn read(&mut self, typed: &[char]) -> Vec<Move> {
        if typed.is_empty() {
            let waiting = std::mem::take(&mut self.unfinished);
            return if waiting == ['\x1b'] { vec![Move::Cancel] } else { Vec::new() };
        }
        let mut keys = std::mem::take(&mut self.unfinished);
        keys.extend_from_slice(typed);
        let mut moves = Vec::new();
        let mut rest = keys.as_slice();
        while !rest.is_empty() {
            let Some((moved, used)) = next_key(rest) else {
                if rest.len() <= LONGEST_SEQUENCE {
                    self.unfinished = rest.to_vec();
                }
                break;
            };
            moves.extend(moved);
            rest = &rest[used..];
        }
        moves
    }
}

fn next_key(keys: &[char]) -> Option<(Option<Move>, usize)> {
    match keys {
        ['\x1b'] | ['\x1b', '['] | ['\x1b', 'O'] => None,
        ['\x1b', '\x1b', ..] => Some((Some(Move::Cancel), 1)),
        ['\x1b', '[', rest @ ..] => {
            let end = rest.iter().position(|key| ('\x40'..='\x7e').contains(key))?;
            let moved = match (&rest[..end], rest[end]) {
                ([], key) => arrow(key),
                (['1'], '~') => Some(Move::First),
                (['4'], '~') => Some(Move::Last),
                _ => None,
            };
            Some((moved, end + 3))
        }
        ['\x1b', 'O', key, ..] => Some((arrow(*key), 3)),
        ['\x1b', _, ..] => Some((None, 2)),
        ['\r' | '\n', ..] => Some((Some(Move::Choose), 1)),
        ['\x03', ..] => Some((Some(Move::Cancel), 1)),
        [letter, ..] if letter.is_ascii_alphabetic() => Some((Some(Move::Letter(*letter)), 1)),
        _ => Some((None, 1)),
    }
}

fn arrow(key: char) -> Option<Move> {
    match key {
        'A' => Some(Move::Up),
        'B' => Some(Move::Down),
        'H' => Some(Move::First),
        'F' => Some(Move::Last),
        _ => None,
    }
}

fn step(rows: &[Row], at: usize, moved: Move) -> Step {
    let last = rows.len() - 1;
    Step::At(match moved {
        Move::Choose => return Step::Chosen(at),
        Move::Cancel => return Step::Canceled,
        Move::Up => at.checked_sub(1).unwrap_or(last),
        Move::Down if at == last => 0,
        Move::Down => at + 1,
        Move::First => 0,
        Move::Last => last,
        Move::Letter(letter) => (1..=rows.len())
            .map(|ahead| (at + ahead) % rows.len())
            .find(|row| starts_with(&rows[*row].name, letter))
            .unwrap_or(at),
    })
}

fn starts_with(name: &str, letter: char) -> bool {
    name.chars().next().is_some_and(|first| first.eq_ignore_ascii_case(&letter))
}

fn view(out: &Output, question: &str, rows: &[Row], at: usize, width: usize) -> Vec<String> {
    let longest = rows.iter().map(|row| visible_len(&row.name)).max().unwrap_or(0);
    let note_at = GUTTER + longest + GAP;
    let note_room = width.saturating_sub(note_at + 1);
    let has_notes = width >= NARROWEST_WITH_NOTES && note_room >= NARROWEST_NOTE;
    let (pointer, keys) = if out.unicode() {
        ("  \u{203a} ", "\u{2191}\u{2193} Move   Enter Choose   Esc Cancel")
    } else {
        ("  > ", "Up/Down Move   Enter Choose   Esc Cancel")
    };

    let mut lines: Vec<String> = output::wrapped(question, width.saturating_sub(3).max(1))
        .iter()
        .map(|line| format!("  {}", out.heading(line)))
        .collect();
    lines.push(String::new());
    for (index, row) in rows.iter().enumerate() {
        let is_selected = index == at;
        let name = shortened(&row.name, width.saturating_sub(GUTTER + 1));
        let notes = if has_notes && !row.note.is_empty() {
            output::wrapped(&row.note, note_room)
        } else {
            Vec::new()
        };
        let mut notes = notes.into_iter().map(|note| if is_selected { note } else { out.dim(&note) });
        let first = notes.next().map_or_else(String::new, |note| {
            format!("{}{note}", " ".repeat(longest - visible_len(&name) + GAP))
        });
        lines.push(if is_selected {
            format!("{}{}{first}", out.accent(pointer), out.strong_accent(&name))
        } else {
            format!("{}{name}{first}", " ".repeat(GUTTER))
        });
        lines.extend(notes.map(|note| format!("{}{note}", " ".repeat(note_at))));
    }
    lines.push(String::new());
    lines.push(format!("  {}", out.dim(&shortened(keys, width.saturating_sub(3)))));
    lines
}

fn shortened(text: &str, room: usize) -> String {
    if room == 0 {
        return String::new();
    }
    truncate_visible(text, room)
}

pub fn pick(out: &Output, question: &str, rows: &[Row], start: usize) -> CliResult<Option<usize>> {
    if rows.is_empty() {
        return Ok(None);
    }
    let start = start.min(rows.len() - 1);
    if let Some(list) = List::open(out, question, rows, start) {
        return Ok(list.answer());
    }
    let longest = rows.iter().map(|row| visible_len(&row.name)).max().unwrap_or(0);
    let choices: Vec<String> = rows
        .iter()
        .map(|row| {
            let gap = " ".repeat(longest - visible_len(&row.name) + GAP);
            format!("{}{gap}{}", row.name, row.note).trim_end().to_string()
        })
        .collect();
    prompt::choose(question, &choices).map(Some)
}

struct List<'a> {
    out: &'a Output,
    question: &'a str,
    rows: &'a [Row],
    at: usize,
    keyboard: Keyboard,
    drawn: Vec<usize>,
}

impl<'a> List<'a> {
    fn open(out: &'a Output, question: &'a str, rows: &'a [Row], at: usize) -> Option<Self> {
        if !out.animates() || !out.ansi() || prompt::test_answer().is_some() {
            return None;
        }
        if view(out, question, rows, at, terminal_width()?).len() >= terminal_height()? {
            return None;
        }
        let keyboard = Keyboard::open_for_choosing()?;
        keyboard::forget_typed();
        output::write_stdout_raw("\x1b[?25l");
        Some(Self { out, question, rows, at, keyboard, drawn: Vec::new() })
    }

    fn answer(mut self) -> Option<usize> {
        let mut keys = Keys::default();
        self.draw();
        loop {
            let typed = self.keyboard.typed()?;
            for moved in keys.read(&typed) {
                match step(self.rows, self.at, moved) {
                    Step::At(at) if at == self.at => {}
                    Step::At(at) => {
                        self.at = at;
                        self.draw();
                    }
                    Step::Canceled => return None,
                    Step::Chosen(at) => {
                        self.erase();
                        self.out.line(format!("{}  {}", self.out.dim(self.question), self.out.strong_accent(&self.rows[at].name)));
                        return Some(at);
                    }
                }
            }
            std::thread::sleep(LOOK_AGAIN);
        }
    }

    fn draw(&mut self) {
        let lines = view(self.out, self.question, self.rows, self.at, width());
        let mut frame = back_to_start(&self.drawn, width());
        for line in &lines {
            frame.push_str(line);
            frame.push('\n');
        }
        self.drawn = lines.iter().map(|line| visible_len(line)).collect();
        output::write_stdout_raw(&frame);
    }

    fn erase(&mut self) {
        if !self.drawn.is_empty() {
            output::write_stdout_raw(&back_to_start(&self.drawn, width()));
            self.drawn.clear();
        }
    }
}

impl Drop for List<'_> {
    fn drop(&mut self) {
        self.erase();
        output::write_stdout_raw("\x1b[?25h");
    }
}

fn width() -> usize {
    terminal_width().unwrap_or(NARROWEST_WITH_NOTES)
}

fn back_to_start(drawn: &[usize], width: usize) -> String {
    if drawn.is_empty() {
        return String::new();
    }
    let rows: usize = drawn.iter().map(|columns| columns.div_ceil(width.max(1)).max(1)).sum();
    format!("\x1b[{rows}A\r\x1b[J")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::output::visible_len;

    fn rows() -> Vec<Row> {
        [
            ("Claude", "On this computer"),
            ("Claude Code", "Connected"),
            ("Cursor", ""),
            ("Another app", ""),
        ]
        .into_iter()
        .map(|(name, note)| Row { name: name.to_string(), note: note.to_string() })
        .collect()
    }

    fn typed(text: &str) -> Vec<Move> {
        let mut keys = Keys::default();
        let mut found = keys.read(&text.chars().collect::<Vec<_>>());
        found.extend(keys.read(&[]));
        found
    }

    #[test]
    fn arrow_keys_move_in_both_terminal_styles() {
        for keys in ["\x1b[A\x1b[B\x1b[H\x1b[F", "\x1bOA\x1bOB\x1bOH\x1bOF"] {
            assert_eq!(typed(keys), [Move::Up, Move::Down, Move::First, Move::Last], "{keys:?}");
        }
    }

    #[test]
    fn home_and_end_work_in_older_terminals() {
        assert_eq!(typed("\x1b[1~\x1b[4~"), [Move::First, Move::Last]);
    }

    #[test]
    fn an_arrow_key_that_arrives_in_pieces_does_not_cancel() {
        let mut keys = Keys::default();
        assert_eq!(keys.read(&['\x1b']), []);
        assert_eq!(keys.read(&['[']), []);
        assert_eq!(keys.read(&['B']), [Move::Down]);
        assert_eq!(keys.read(&[]), []);
    }

    #[test]
    fn enter_chooses_and_escape_cancels() {
        assert_eq!(typed("\r"), [Move::Choose]);
        assert_eq!(typed("\n"), [Move::Choose]);
        assert_eq!(typed("\x1b"), [Move::Cancel]);
        assert_eq!(typed("\x03"), [Move::Cancel]);
    }

    #[test]
    fn a_redraw_starts_at_the_top_even_after_the_window_gets_narrower() {
        assert_eq!(back_to_start(&[], 80), "");
        assert_eq!(back_to_start(&[20, 0, 60], 80), "\x1b[3A\r\x1b[J");
        assert_eq!(back_to_start(&[20, 0, 60], 30), "\x1b[4A\r\x1b[J");
    }

    #[test]
    fn keys_the_list_does_not_use_do_nothing() {
        for keys in ["\x1b[3~", "\x1b[1;5A", "\x1bx", "\x1b[C", "\t", "7", " "] {
            assert_eq!(typed(keys), [], "{keys:?}");
        }
        assert_eq!(typed("\x1b[3~\x1b[B"), [Move::Down]);
    }

    #[test]
    fn the_list_wraps_around_at_both_ends() {
        let rows = rows();
        assert_eq!(step(&rows, 0, Move::Up), Step::At(3));
        assert_eq!(step(&rows, 3, Move::Down), Step::At(0));
        assert_eq!(step(&rows, 1, Move::Down), Step::At(2));
        assert_eq!(step(&rows, 2, Move::First), Step::At(0));
        assert_eq!(step(&rows, 1, Move::Last), Step::At(3));
    }

    #[test]
    fn every_row_can_be_chosen() {
        let rows = rows();
        for at in 0..rows.len() {
            assert_eq!(step(&rows, at, Move::Choose), Step::Chosen(at));
        }
        assert_eq!(step(&rows, 2, Move::Cancel), Step::Canceled);
    }

    #[test]
    fn a_letter_jumps_to_the_next_row_that_starts_with_it() {
        let rows = rows();
        assert_eq!(typed("c"), [Move::Letter('c')]);
        assert_eq!(step(&rows, 0, Move::Letter('c')), Step::At(1));
        assert_eq!(step(&rows, 2, Move::Letter('C')), Step::At(0));
        assert_eq!(step(&rows, 0, Move::Letter('a')), Step::At(3));
        assert_eq!(step(&rows, 1, Move::Letter('z')), Step::At(1));
    }

    #[test]
    fn the_list_lines_up_names_and_notes() {
        assert_eq!(
            view(&Output::ascii(), "Connect an AI app", &rows(), 1, 80),
            [
                "  Connect an AI app",
                "",
                "    Claude         On this computer",
                "  > Claude Code    Connected",
                "    Cursor",
                "    Another app",
                "",
                "  Up/Down Move   Enter Choose   Esc Cancel",
            ]
        );
    }

    #[test]
    fn long_notes_wrap_under_themselves() {
        let rows = [Row { name: "Ask first".into(), note: "Asks before it sends mail or deletes anything forever".into() }];
        let shown = view(&Output::ascii(), "What can it do?", &rows, 0, 47);
        assert_eq!(shown[2], "  > Ask first    Asks before it sends mail or");
        assert_eq!(shown[3], "                 deletes anything forever");
    }

    #[test]
    fn no_line_reaches_the_edge_of_the_window() {
        let rows = [
            Row { name: "A name that is far too long for this window".into(), note: "On this computer".into() },
            Row { name: "Cursor".into(), note: "Connected".into() },
        ];
        for width in [12, 20, 39, 40, 60, 100] {
            for out in [Output::ascii(), Output::true_color()] {
                for line in view(&out, "Which AI app do you want to connect?", &rows, 0, width) {
                    assert!(visible_len(&line) < width, "{width}: {line:?}");
                }
            }
        }
    }

    #[test]
    fn the_selected_row_stands_out_without_a_dot() {
        let shown = view(&Output::true_color(), "Connect an AI app", &rows(), 0, 80);
        assert!(shown[2].contains('\u{203a}'));
        assert_ne!(shown[2].replace("Claude", ""), shown[4].replace("Cursor", ""));
        assert!(shown.iter().all(|line| !line.contains(['\u{2726}', '\u{25cf}', '\u{2022}'])));
    }
}
