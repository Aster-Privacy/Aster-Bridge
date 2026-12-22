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
use std::io::{BufRead, IsTerminal, Write};

use crate::exit::{CliError, CliResult, CODE_TERMINAL_REQUIRED};
use crate::keyboard;

const TRIES: usize = 3;

pub fn confirm(question: &str) -> CliResult<bool> {
    keyboard::forget_typed();
    let answer = ask(&format!("{} [y/N] ", question))?.to_lowercase();
    Ok(answer == "y" || answer == "yes")
}

pub fn choose(question: &str, choices: &[String]) -> CliResult<usize> {
    keyboard::forget_typed();
    let mut listing = format!("  {}\n\n", question);
    for (index, choice) in choices.iter().enumerate() {
        listing.push_str(&format!("  {:>2}. {}\n", index + 1, choice));
    }
    show(&listing);
    let prompt = format!("Enter a number from 1 to {}: ", choices.len());
    for _ in 0..TRIES {
        let picked = ask(&prompt)?.parse::<usize>().unwrap_or(0);
        if (1..=choices.len()).contains(&picked) {
            return Ok(picked - 1);
        }
    }
    Err(CliError::usage("That isn't one of the numbers in the list."))
}

pub fn ask(prompt: &str) -> CliResult<String> {
    if let Some(answer) = test_answer() {
        return Ok(answer);
    }
    if !is_interactive() {
        return Err(CliError::coded(
            CODE_TERMINAL_REQUIRED,
            "This needs an answer from you, so it only works in a terminal window.",
        ));
    }
    show(&format!("\n  {}", prompt));
    let mut answer = String::new();
    let read = std::io::stdin()
        .lock()
        .read_line(&mut answer)
        .map_err(|e| CliError::usage(format!("Couldn't read your answer: {}", e)))?;
    if read == 0 {
        return Err(CliError::usage("No answer was given, so nothing changed."));
    }
    show("\n");
    Ok(answer.trim().to_string())
}

pub fn is_interactive() -> bool {
    test_answer().is_some() || (std::io::stdin().is_terminal() && std::io::stderr().is_terminal())
}

fn show(text: &str) {
    let mut stderr = std::io::stderr().lock();
    let _ = stderr.write_all(text.as_bytes());
    let _ = stderr.flush();
}

#[cfg(feature = "test-support")]
pub fn test_answer() -> Option<String> {
    std::env::var("ASTER_BRIDGE_TEST_ANSWER").ok()
}

#[cfg(not(feature = "test-support"))]
pub fn test_answer() -> Option<String> {
    None
}
