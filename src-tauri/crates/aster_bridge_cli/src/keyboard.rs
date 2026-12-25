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

use std::io::{self, IsTerminal};
use std::time::{Duration, Instant};

use crate::prompt;

const SETTLE: Duration = Duration::from_millis(750);
const FIRST_REPEAT: Duration = Duration::from_millis(2200);
const NEXT_REPEAT: Duration = Duration::from_millis(600);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Press {
    Nothing,
    Key(char),
    Gone,
}

pub struct Keyboard {
    source: Source,
    guard: Guard,
}

struct Guard {
    ready_at: Instant,
    held: Option<Held>,
}

struct Held {
    key: char,
    until: Instant,
}

impl Guard {
    fn ready(now: Instant) -> Self {
        Self { ready_at: now, held: None }
    }

    fn restart(&mut self, typed: &[char], now: Instant) {
        self.ready_at = now + SETTLE;
        if let Some(held) = &mut self.held {
            if typed.iter().any(|key| key.eq_ignore_ascii_case(&held.key)) {
                held.until = now + NEXT_REPEAT;
            }
        }
    }

    fn is_repeat(&mut self, typed: &[char], now: Instant) -> bool {
        let Some(held) = &mut self.held else {
            return false;
        };
        let is_repeat = now < held.until
            && !typed.is_empty()
            && typed.iter().all(|key| key.eq_ignore_ascii_case(&held.key));
        if is_repeat {
            held.until = now + NEXT_REPEAT;
        }
        is_repeat
    }

    fn accept(&mut self, typed: &[char], now: Instant) -> Option<char> {
        if now < self.ready_at {
            if !typed.is_empty() {
                self.restart(typed, now);
            }
            return None;
        }
        if self.is_repeat(typed, now) {
            return None;
        }
        let key = single(typed)?;
        self.held = Some(Held { key, until: now + FIRST_REPEAT });
        Some(key)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CtrlC {
    Stops,
    IsAKey,
}

enum Source {
    Terminal(terminal::Terminal),
    Script(std::vec::IntoIter<char>),
}

impl Keyboard {
    pub fn open() -> Option<Self> {
        Self::open_with(CtrlC::Stops)
    }

    pub fn open_for_choosing() -> Option<Self> {
        Self::open_with(CtrlC::IsAKey)
    }

    fn open_with(ctrl_c: CtrlC) -> Option<Self> {
        let source = match prompt::test_answer() {
            Some(keys) => Source::Script(keys.chars().collect::<Vec<_>>().into_iter()),
            None if prompt::is_interactive() && io::stdout().is_terminal() => Source::Terminal(terminal::Terminal::open(ctrl_c).ok()?),
            None => return None,
        };
        Some(Self { source, guard: Guard::ready(Instant::now()) })
    }

    pub fn typed(&mut self) -> Option<Vec<char>> {
        match &mut self.source {
            Source::Terminal(terminal) => terminal.read().ok(),
            Source::Script(_) => None,
        }
    }

    pub fn settle(&mut self) {
        let typed = match &mut self.source {
            Source::Terminal(terminal) => terminal.read().unwrap_or_default(),
            Source::Script(_) => Vec::new(),
        };
        self.guard.restart(&typed, Instant::now());
    }

    pub fn pressed(&mut self) -> Press {
        match &mut self.source {
            Source::Script(keys) => keys.next().map_or(Press::Gone, Press::Key),
            Source::Terminal(terminal) => match terminal.read() {
                Err(_) => Press::Gone,
                Ok(typed) => self
                    .guard
                    .accept(&typed, Instant::now())
                    .map_or(Press::Nothing, Press::Key),
            },
        }
    }
}

pub fn forget_typed() {
    terminal::forget_typed();
}

fn single(typed: &[char]) -> Option<char> {
    match typed {
        [key] if key.is_ascii_alphabetic() => Some(key.to_ascii_lowercase()),
        _ => None,
    }
}

#[cfg(unix)]
mod terminal {
    use std::sync::OnceLock;

    use super::{io, CtrlC};

    const ENDINGS: [libc::c_int; 3] = [libc::SIGTERM, libc::SIGHUP, libc::SIGQUIT];
    const SHOW_CURSOR: &[u8] = b"\x1b[?25h";

    static AT_START: OnceLock<libc::termios> = OnceLock::new();

    pub struct Terminal {
        before: libc::termios,
        endings: Vec<(libc::c_int, libc::sigaction)>,
    }

    pub fn forget_typed() {
        unsafe { libc::tcflush(libc::STDIN_FILENO, libc::TCIFLUSH) };
    }

    extern "C" fn restore_and_end(ending: libc::c_int) {
        unsafe {
            if let Some(before) = AT_START.get() {
                libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, before);
            }
            libc::write(libc::STDOUT_FILENO, SHOW_CURSOR.as_ptr().cast(), SHOW_CURSOR.len());
            libc::raise(ending);
        }
    }

    fn restore_when_ended() -> Vec<(libc::c_int, libc::sigaction)> {
        let handler: extern "C" fn(libc::c_int) = restore_and_end;
        let mut replaced = Vec::new();
        for ending in ENDINGS {
            unsafe {
                let mut before: libc::sigaction = std::mem::zeroed();
                if libc::sigaction(ending, std::ptr::null(), &mut before) != 0 || before.sa_sigaction != libc::SIG_DFL {
                    continue;
                }
                let mut action: libc::sigaction = std::mem::zeroed();
                action.sa_sigaction = handler as libc::sighandler_t;
                action.sa_flags = libc::SA_RESETHAND;
                libc::sigemptyset(&mut action.sa_mask);
                libc::sigaddset(&mut action.sa_mask, libc::SIGTTOU);
                if libc::sigaction(ending, &action, std::ptr::null_mut()) == 0 {
                    replaced.push((ending, before));
                }
            }
        }
        replaced
    }

    impl Terminal {
        pub fn open(ctrl_c: CtrlC) -> io::Result<Self> {
            let mut before = std::mem::MaybeUninit::<libc::termios>::uninit();
            if unsafe { libc::tcgetattr(libc::STDIN_FILENO, before.as_mut_ptr()) } != 0 {
                return Err(io::Error::last_os_error());
            }
            let before = unsafe { before.assume_init() };
            let _ = AT_START.set(before);
            let endings = restore_when_ended();
            let terminal = Self { before, endings };
            let mut single_keys = before;
            single_keys.c_lflag &= !(libc::ICANON | libc::ECHO);
            if ctrl_c == CtrlC::IsAKey {
                single_keys.c_lflag &= !libc::ISIG;
            }
            single_keys.c_cc[libc::VMIN] = 0;
            single_keys.c_cc[libc::VTIME] = 0;
            if unsafe { libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &single_keys) } != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(terminal)
        }

        pub fn read(&mut self) -> io::Result<Vec<char>> {
            let mut typed = [0u8; 256];
            let count = unsafe {
                libc::read(libc::STDIN_FILENO, typed.as_mut_ptr().cast(), typed.len())
            };
            if count < 0 {
                let error = io::Error::last_os_error();
                return match error.kind() {
                    io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock => Ok(Vec::new()),
                    _ => Err(error),
                };
            }
            Ok(typed[..count as usize].iter().map(|byte| char::from(*byte)).collect())
        }
    }

    impl Drop for Terminal {
        fn drop(&mut self) {
            unsafe { libc::tcsetattr(libc::STDIN_FILENO, libc::TCSAFLUSH, &self.before) };
            for (ending, before) in &self.endings {
                unsafe { libc::sigaction(*ending, before, std::ptr::null_mut()) };
            }
        }
    }
}

#[cfg(windows)]
mod terminal {
    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::System::Console::{
        FlushConsoleInputBuffer, GetConsoleMode, GetNumberOfConsoleInputEvents, GetStdHandle,
        ReadConsoleInputW, SetConsoleMode, ENABLE_ECHO_INPUT, ENABLE_LINE_INPUT,
        ENABLE_PROCESSED_INPUT, INPUT_RECORD, KEY_EVENT, STD_INPUT_HANDLE,
    };

    use super::{io, CtrlC};

    const VK_END: u16 = 0x23;
    const VK_HOME: u16 = 0x24;
    const VK_UP: u16 = 0x26;
    const VK_DOWN: u16 = 0x28;

    pub fn forget_typed() {
        unsafe { FlushConsoleInputBuffer(GetStdHandle(STD_INPUT_HANDLE)) };
    }

    pub struct Terminal {
        input: HANDLE,
        before: u32,
    }

    impl Terminal {
        pub fn open(ctrl_c: CtrlC) -> io::Result<Self> {
            let mut before = 0;
            let input = unsafe { GetStdHandle(STD_INPUT_HANDLE) };
            worked(unsafe { GetConsoleMode(input, &mut before) })?;
            let mut cooked = ENABLE_LINE_INPUT | ENABLE_ECHO_INPUT;
            if ctrl_c == CtrlC::IsAKey {
                cooked |= ENABLE_PROCESSED_INPUT;
            }
            worked(unsafe { SetConsoleMode(input, before & !cooked) })?;
            Ok(Self { input, before })
        }

        pub fn read(&mut self) -> io::Result<Vec<char>> {
            let mut typed = Vec::new();
            loop {
                let mut waiting = 0;
                worked(unsafe { GetNumberOfConsoleInputEvents(self.input, &mut waiting) })?;
                if waiting == 0 {
                    return Ok(typed);
                }
                let mut records: [INPUT_RECORD; 64] = unsafe { std::mem::zeroed() };
                let mut count = 0;
                worked(unsafe {
                    ReadConsoleInputW(
                        self.input,
                        records.as_mut_ptr(),
                        records.len() as u32,
                        &mut count,
                    )
                })?;
                typed.extend(records[..count as usize].iter().flat_map(characters));
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn key(code: u16, unit: u16, down: i32) -> INPUT_RECORD {
            let mut record: INPUT_RECORD = unsafe { std::mem::zeroed() };
            record.EventType = KEY_EVENT as u16;
            record.Event.KeyEvent.bKeyDown = down;
            record.Event.KeyEvent.wRepeatCount = 1;
            record.Event.KeyEvent.wVirtualKeyCode = code;
            record.Event.KeyEvent.uChar.UnicodeChar = unit;
            record
        }

        #[test]
        fn arrow_keys_arrive_as_the_usual_sequences() {
            for (code, sequence) in [(0x26, "\x1b[A"), (0x28, "\x1b[B"), (0x24, "\x1b[H"), (0x23, "\x1b[F")] {
                assert_eq!(characters(&key(code, 0, 1)).into_iter().collect::<String>(), sequence);
                assert!(characters(&key(code, 0, 0)).is_empty());
            }
            assert!(characters(&key(0x10, 0, 1)).is_empty());
            assert_eq!(characters(&key(0x59, 0x79, 1)), ['y']);
        }
    }

    fn characters(record: &INPUT_RECORD) -> Vec<char> {
        if u32::from(record.EventType) != KEY_EVENT {
            return Vec::new();
        }
        let (down, code, unit, times) = unsafe {
            let key = record.Event.KeyEvent;
            (key.bKeyDown != 0, key.wVirtualKeyCode, key.uChar.UnicodeChar, key.wRepeatCount.max(1))
        };
        if !down {
            return Vec::new();
        }
        if unit == 0 {
            return arrow(code).repeat(usize::from(times)).chars().collect();
        }
        let typed = char::from_u32(u32::from(unit)).unwrap_or('\u{fffd}');
        vec![typed; usize::from(times)]
    }

    fn arrow(code: u16) -> &'static str {
        match code {
            VK_UP => "\x1b[A",
            VK_DOWN => "\x1b[B",
            VK_HOME => "\x1b[H",
            VK_END => "\x1b[F",
            _ => "",
        }
    }

    fn worked(result: i32) -> io::Result<()> {
        if result == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    impl Drop for Terminal {
        fn drop(&mut self) {
            unsafe {
                FlushConsoleInputBuffer(self.input);
                SetConsoleMode(self.input, self.before);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use super::{single, Guard};

    fn answered(key: char, now: Instant) -> Guard {
        let mut guard = Guard::ready(now);
        assert_eq!(guard.accept(&[key], now), Some(key));
        guard.restart(&[], now);
        guard
    }

    fn answers_while_held(starts_after: u64, every: u64) -> usize {
        let shown = Instant::now();
        let mut guard = answered('y', shown);
        let mut typed_until = 0;
        (1..=100)
            .filter(|frame| {
                let now = frame * 100;
                let typed = (typed_until..now)
                    .filter(|at| *at >= starts_after && (at - starts_after).is_multiple_of(every))
                    .map(|_| 'y')
                    .collect::<Vec<_>>();
                typed_until = now;
                guard.accept(&typed, shown + Duration::from_millis(now)).is_some()
            })
            .count()
    }

    #[test]
    fn a_key_held_since_the_last_request_never_answers_the_next_one() {
        for starts_after in [0, 100, 250, 500, 660, 1000, 1800, 2000] {
            for every in [15, 33, 90, 120, 400, 500] {
                assert_eq!(answers_while_held(starts_after, every), 0, "{starts_after} {every}");
            }
        }
    }

    #[test]
    fn a_new_press_after_a_pause_answers() {
        let shown = Instant::now();
        let mut guard = Guard::ready(shown);
        guard.restart(&[], shown);
        assert_eq!(guard.accept(&['y'], shown + Duration::from_millis(300)), None);
        assert_eq!(guard.accept(&['y'], shown + Duration::from_millis(1200)), Some('y'));
    }

    #[test]
    fn pressing_the_same_key_again_soon_needs_one_more_press_at_most() {
        let shown = Instant::now();
        let mut guard = answered('y', shown);
        assert_eq!(guard.accept(&['y'], shown + Duration::from_millis(1000)), None);
        assert_eq!(guard.accept(&['y'], shown + Duration::from_millis(1800)), Some('y'));
        let mut guard = answered('y', shown);
        assert_eq!(guard.accept(&['y'], shown + Duration::from_millis(2500)), Some('y'));
    }

    #[test]
    fn a_different_key_answers_without_the_longer_wait() {
        let shown = Instant::now();
        let mut guard = answered('y', shown);
        assert_eq!(guard.accept(&['n'], shown + Duration::from_millis(800)), Some('n'));
    }

    #[test]
    fn only_one_plain_letter_counts_as_an_answer() {
        let typed = |keys: &str| single(&keys.chars().collect::<Vec<_>>());
        assert_eq!(typed("y"), Some('y'));
        assert_eq!(typed("A"), Some('a'));
        for ignored in ["", "\u{1b}[A", "\u{1b}", "yes", "yy", "\n", " ", "\u{fc}"] {
            assert_eq!(typed(ignored), None, "{ignored:?}");
        }
    }
}
