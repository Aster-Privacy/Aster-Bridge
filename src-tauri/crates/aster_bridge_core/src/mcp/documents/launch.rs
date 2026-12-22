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
use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::sync::{Condvar, Mutex, PoisonError};
use std::thread;
use std::time::Duration;

use super::{child, Budget, Problem, Reply, CHILD_ARGUMENT, MOST_BYTES, MOST_TEXT};

const LONGEST: Duration = Duration::from_secs(10);
const MOST_AT_ONCE: usize = 2;
const MOST_REPLY: u64 = 24 << 20;
#[cfg(windows)]
const NO_WINDOW: u32 = 0x0800_0000;

static TURNS: Turns = Turns::new(MOST_AT_ONCE);

pub(in super::super) struct Turns {
    most: usize,
    taken: Mutex<usize>,
    freed: Condvar,
}

pub(in super::super) struct Turn<'t>(&'t Turns);

impl Turns {
    pub(in super::super) const fn new(most: usize) -> Self {
        Self { most, taken: Mutex::new(0), freed: Condvar::new() }
    }

    pub(in super::super) fn take(&self, longest: Duration) -> Option<Turn<'_>> {
        let taken = self.taken.lock().unwrap_or_else(PoisonError::into_inner);
        let (mut taken, waited) = self
            .freed
            .wait_timeout_while(taken, longest, |taken| *taken >= self.most)
            .unwrap_or_else(PoisonError::into_inner);
        if waited.timed_out() {
            return None;
        }
        *taken += 1;
        Some(Turn(self))
    }
}

impl Drop for Turn<'_> {
    fn drop(&mut self) {
        *self.0.taken.lock().unwrap_or_else(PoisonError::into_inner) -= 1;
        self.0.freed.notify_one();
    }
}

fn own_program() -> Option<PathBuf> {
    match cfg!(target_os = "linux") {
        true => Some(PathBuf::from("/proc/self/exe")),
        false => std::env::current_exe().ok(),
    }
}

fn child_command() -> Option<Command> {
    let mut command = Command::new(own_program()?);
    command.arg(CHILD_ARGUMENT).env_clear();
    #[cfg(unix)]
    command.current_dir("/");
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        let system = std::env::var_os("SystemRoot")?;
        command.env("SystemRoot", &system).current_dir(&system).creation_flags(NO_WINDOW);
    }
    Some(command)
}

pub(super) fn ask(data: &[u8], budget: &mut Budget) -> Reply {
    if data.len() > MOST_BYTES {
        return Err(Problem::TooBig);
    }
    budget.begin_document()?;
    if cfg!(test) {
        return child::parse(data.to_vec());
    }
    ask_in_turn(&TURNS, child_command, data, budget)
}

pub(in super::super) fn ask_in_turn(
    turns: &Turns,
    command: impl FnOnce() -> Option<Command>,
    data: &[u8],
    budget: &Budget,
) -> Reply {
    let _turn = turns.take(budget.left()?).ok_or(Problem::OutOfTime)?;
    let reply = ask_with(command().ok_or(Problem::Failed)?, data, budget.left()?.min(LONGEST));
    match reply {
        Err(Problem::Failed) => budget.left().and(Err(Problem::Failed)),
        _ => reply,
    }
}

pub(in super::super) fn ask_with(mut command: Command, data: &[u8], longest: Duration) -> Reply {
    command.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null());
    let mut child = command.spawn().map_err(|_| Problem::Failed)?;
    let (Some(mut input), Some(output)) = (child.stdin.take(), child.stdout.take()) else {
        let _ = child.kill();
        let _ = child.wait();
        return Err(Problem::Failed);
    };
    let answer = thread::scope(|scope| {
        let (done, answer) = mpsc::channel();
        let feeder = thread::Builder::new().spawn_scoped(scope, move || {
            let _ = input.write_all(data);
        });
        let reader = thread::Builder::new().spawn_scoped(scope, move || {
            let mut bytes = Vec::new();
            if output.take(MOST_REPLY + 1).read_to_end(&mut bytes).is_ok() {
                let _ = done.send(bytes);
            }
        });
        let answer = match feeder.is_ok() && reader.is_ok() {
            true => answer.recv_timeout(longest).ok(),
            false => None,
        };
        let _ = child.kill();
        let _ = child.wait();
        answer
    });
    understood(&answer.ok_or(Problem::Failed)?)
}

fn understood(answer: &[u8]) -> Reply {
    if answer.len() as u64 > MOST_REPLY {
        return Err(Problem::Failed);
    }
    let reply: Reply = serde_json::from_slice(answer).map_err(|_| Problem::Failed)?;
    reply.and_then(|contents| match contents.text.len().max(contents.unseen.len()) <= MOST_TEXT {
        true => Ok(contents),
        false => Err(Problem::Failed),
    })
}
