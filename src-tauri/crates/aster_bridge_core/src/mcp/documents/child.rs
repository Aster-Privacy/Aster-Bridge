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
use std::ffi::OsString;
use std::io::{self, Read, Write};
use std::process::exit;
use std::sync::mpsc::{self, RecvTimeoutError};
use std::thread;
use std::time::{Duration, Instant};

use super::{limits, office, pdf, shape_of, Problem, Reply, Shape, MOST_BYTES, PDF_START_WITHIN};

pub const CHILD_ARGUMENT: &str = "read-document-text";

const STACK_BYTES: usize = 64 << 20;
const LONGEST: Duration = Duration::from_secs(12);
const LOOK_EVERY: Duration = Duration::from_millis(50);
const FAILED: i32 = 1;

pub fn asked(arguments: impl IntoIterator<Item = OsString>) -> bool {
    let mut arguments = arguments.into_iter().skip(1);
    arguments.next().is_some_and(|argument| argument == CHILD_ARGUMENT) && arguments.next().is_none()
}

fn is_locked_office(data: &[u8]) -> bool {
    let name: Vec<u8> = "EncryptedPackage".encode_utf16().flat_map(u16::to_le_bytes).collect();
    data.windows(name.len()).any(|part| part == name)
}

pub(super) fn parse(data: Vec<u8>) -> Reply {
    if data.len() > MOST_BYTES {
        return Err(Problem::TooBig);
    }
    match shape_of(&data, PDF_START_WITHIN) {
        Some(Shape::Pdf) => pdf::read(data),
        Some(Shape::Zip) => office::read(&data),
        Some(Shape::OldOffice) if is_locked_office(&data) => Err(Problem::Locked),
        Some(Shape::OldOffice) | None => Err(Problem::Unsupported),
    }
}

fn answer() -> io::Result<()> {
    let mut data = Vec::new();
    io::stdin().lock().take(MOST_BYTES as u64 + 1).read_to_end(&mut data)?;
    let reply = serde_json::to_vec(&parse(data))?;
    let mut output = io::stdout().lock();
    output.write_all(&reply)?;
    output.flush()
}

pub fn serve() -> ! {
    std::panic::set_hook(Box::new(|_| exit(FAILED)));
    let (go, may_go) = mpsc::channel::<()>();
    let (done, is_done) = mpsc::channel();
    let reader = thread::Builder::new().stack_size(STACK_BYTES).spawn(move || {
        if may_go.recv().is_ok() {
            let _ = done.send(answer().is_ok());
        }
    });
    if reader.is_err() || !limits::apply() || go.send(()).is_err() {
        exit(FAILED);
    }
    let deadline = Instant::now() + LONGEST;
    loop {
        match is_done.recv_timeout(LOOK_EVERY) {
            Ok(true) => exit(0),
            Err(RecvTimeoutError::Timeout) if Instant::now() < deadline && !limits::is_over_memory() => {}
            _ => exit(FAILED),
        }
    }
}
