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

use crate::output::Output;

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
    fn read(&mut self, _typed: &[char]) -> Vec<Move> {
        self.unfinished.clear();
        Vec::new()
    }
}

fn step(_rows: &[Row], at: usize, _moved: Move) -> Step {
    Step::At(at)
}

fn view(_out: &Output, _question: &str, _rows: &[Row], _at: usize, _width: usize) -> Vec<String> {
    Vec::new()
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
