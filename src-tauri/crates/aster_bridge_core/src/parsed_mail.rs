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

use mail_parser::{Message, MessageParser, PartType};
use std::ops::{Deref, DerefMut};

pub struct ParsedMail<'a>(Message<'a>);

pub fn parse_mail(bytes: &[u8]) -> Option<ParsedMail<'_>> {
    MessageParser::default().parse(bytes).map(ParsedMail)
}

impl<'a> Deref for ParsedMail<'a> {
    type Target = Message<'a>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl DerefMut for ParsedMail<'_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl Drop for ParsedMail<'_> {
    fn drop(&mut self) {
        let mut waiting = std::mem::take(&mut self.0.parts);
        while let Some(part) = waiting.pop() {
            if let PartType::Message(mut mail) = part.body {
                waiting.append(&mut mail.parts);
            }
        }
    }
}
