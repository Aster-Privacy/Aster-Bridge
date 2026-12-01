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
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use super::limits::{
    FOLD_OCTETS, MAX_BODY_BYTES, MAX_LINES, MAX_LINE_BYTES, MAX_NAME_BYTES, MAX_PARAMS,
    MAX_PARAM_VALUE_BYTES,
};
use super::IcsError;

#[derive(Clone, Debug, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub(crate) struct Param {
    pub name: String,
    pub values: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub(crate) struct ContentLine {
    pub name: String,
    pub params: Vec<Param>,
    pub value: String,
    pub raw: String,
}

impl ContentLine {
    pub(crate) fn param(&self, name: &str) -> Option<&str> {
        self.params
            .iter()
            .find(|p| p.name == name)
            .and_then(|p| p.values.first())
            .map(String::as_str)
    }

    pub(crate) fn param_upper(&self, name: &str) -> Option<String> {
        self.param(name).map(|v| v.trim().to_ascii_uppercase())
    }
}

pub(crate) fn split_lines(body: &[u8]) -> Result<Vec<Zeroizing<String>>, IcsError> {
    split_lines_with(body, MAX_BODY_BYTES, MAX_LINES)
}

pub(crate) fn split_lines_with(
    body: &[u8],
    max_body: usize,
    max_lines: usize,
) -> Result<Vec<Zeroizing<String>>, IcsError> {
    if body.len() > max_body {
        return Err(IcsError::MaxResourceSize);
    }
    let body = body.strip_prefix(&[0xEF, 0xBB, 0xBF][..]).unwrap_or(body);
    let mut out: Vec<Zeroizing<String>> = Vec::new();
    let mut current: Option<Zeroizing<Vec<u8>>> = None;
    let mut previous_empty = true;
    for physical in body.split(|b| *b == b'\n') {
        let physical = physical.strip_suffix(b"\r").unwrap_or(physical);
        if physical.contains(&b'\r') {
            return Err(IcsError::ValidCalendarData);
        }
        if physical.is_empty() {
            previous_empty = true;
            continue;
        }
        if physical[0] == b' ' || physical[0] == b'\t' {
            if previous_empty {
                return Err(IcsError::ValidCalendarData);
            }
            let Some(line) = current.as_mut() else {
                return Err(IcsError::ValidCalendarData);
            };
            if line.len() + physical.len() - 1 > MAX_LINE_BYTES {
                return Err(IcsError::MaxResourceSize);
            }
            line.extend_from_slice(&physical[1..]);
            continue;
        }
        previous_empty = false;
        if physical.len() > MAX_LINE_BYTES {
            return Err(IcsError::MaxResourceSize);
        }
        if let Some(done) = current.take() {
            out.push(finish_line(done)?);
            if out.len() >= max_lines {
                return Err(IcsError::MaxResourceSize);
            }
        }
        current = Some(Zeroizing::new(physical.to_vec()));
    }
    if let Some(done) = current.take() {
        out.push(finish_line(done)?);
    }
    Ok(out)
}

fn finish_line(mut bytes: Zeroizing<Vec<u8>>) -> Result<Zeroizing<String>, IcsError> {
    let taken = std::mem::take(&mut *bytes);
    match String::from_utf8(taken) {
        Ok(text) => Ok(Zeroizing::new(text)),
        Err(err) => {
            let mut raw = err.into_bytes();
            raw.zeroize();
            Err(IcsError::ValidCalendarData)
        }
    }
}

pub(crate) fn is_name_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'-'
}

pub(crate) fn is_xml_noncharacter(c: char) -> bool {
    matches!(c, '\u{fffe}' | '\u{ffff}')
}

pub(crate) fn has_bad_control(text: &str) -> bool {
    text.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7f) || text.chars().any(is_xml_noncharacter)
}

pub(crate) fn parse_content_line(line: &str) -> Result<ContentLine, IcsError> {
    if has_bad_control(line) {
        return Err(IcsError::ValidCalendarData);
    }
    let bytes = line.as_bytes();
    let mut i = 0;
    while i < bytes.len() && is_name_byte(bytes[i]) {
        i += 1;
    }
    if i == 0 {
        return Err(IcsError::ValidCalendarData);
    }
    if i > MAX_NAME_BYTES {
        return Err(IcsError::MaxResourceSize);
    }
    let name = line[..i].to_ascii_uppercase();
    let mut params: Vec<Param> = Vec::new();
    loop {
        match bytes.get(i) {
            Some(b':') => {
                i += 1;
                break;
            }
            Some(b';') => {
                i += 1;
                let start = i;
                while i < bytes.len() && is_name_byte(bytes[i]) {
                    i += 1;
                }
                if i == start || bytes.get(i) != Some(&b'=') {
                    return Err(IcsError::ValidCalendarData);
                }
                if i - start > MAX_NAME_BYTES {
                    return Err(IcsError::MaxResourceSize);
                }
                let param_name = line[start..i].to_ascii_uppercase();
                i += 1;
                let mut values = Vec::new();
                loop {
                    let value;
                    if bytes.get(i) == Some(&b'"') {
                        let open = i + 1;
                        let Some(close) = bytes[open..].iter().position(|b| *b == b'"') else {
                            return Err(IcsError::ValidCalendarData);
                        };
                        value = &line[open..open + close];
                        i = open + close + 1;
                    } else {
                        let open = i;
                        while i < bytes.len() && !matches!(bytes[i], b';' | b':' | b',') {
                            if bytes[i] == b'"' {
                                return Err(IcsError::ValidCalendarData);
                            }
                            i += 1;
                        }
                        value = &line[open..i];
                    }
                    if value.len() > MAX_PARAM_VALUE_BYTES {
                        return Err(IcsError::MaxResourceSize);
                    }
                    values.push(value.to_string());
                    if bytes.get(i) == Some(&b',') {
                        i += 1;
                        continue;
                    }
                    break;
                }
                if !matches!(bytes.get(i), Some(b';') | Some(b':')) {
                    return Err(IcsError::ValidCalendarData);
                }
                params.push(Param {
                    name: param_name,
                    values,
                });
                if params.len() > MAX_PARAMS {
                    return Err(IcsError::MaxResourceSize);
                }
            }
            _ => return Err(IcsError::ValidCalendarData),
        }
    }
    Ok(ContentLine {
        name,
        params,
        value: line[i..].to_string(),
        raw: line.to_string(),
    })
}

pub(crate) fn unescape_text(value: &str) -> Result<String, IcsError> {
    let mut out = String::with_capacity(value.len());
    let mut chars = value.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('\\') => out.push('\\'),
            Some(';') => out.push(';'),
            Some(',') => out.push(','),
            Some('n') | Some('N') => out.push('\n'),
            Some(other) => out.push(other),
            None => out.push('\\'),
        }
    }
    if out.bytes().any(|b| (b < 0x20 && b != b'\t' && b != b'\n') || b == 0x7f) || out.chars().any(is_xml_noncharacter) {
        out.zeroize();
        return Err(IcsError::ValidCalendarData);
    }
    Ok(out)
}

pub(crate) fn split_text_list(value: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let bytes = value.as_bytes();
    let mut start = 0;
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            i += 2;
            continue;
        }
        if bytes[i] == b',' {
            parts.push(&value[start..i]);
            start = i + 1;
        }
        i += 1;
    }
    parts.push(&value[start.min(value.len())..]);
    parts
}

pub(crate) fn escape_text(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 8);
    let mut chars = value.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\\' => out.push_str("\\\\"),
            ';' => out.push_str("\\;"),
            ',' => out.push_str("\\,"),
            '\r' => {
                if chars.peek() == Some(&'\n') {
                    chars.next();
                }
                out.push_str("\\n");
            }
            '\n' => out.push_str("\\n"),
            c if (c as u32) < 0x20 && c != '\t' => {}
            '\u{7f}' => {}
            c if is_xml_noncharacter(c) => {}
            c => out.push(c),
        }
    }
    out
}

pub(crate) fn quote_param_value(value: &str) -> String {
    let cleaned: String = value
        .chars()
        .filter(|c| *c != '"' && (*c as u32 >= 0x20 || *c == '\t') && *c != '\u{7f}' && !is_xml_noncharacter(*c))
        .collect();
    if cleaned.contains([';', ',', ':']) {
        format!("\"{cleaned}\"")
    } else {
        cleaned
    }
}

pub(crate) fn push_folded(out: &mut String, line: &str) {
    let mut budget = FOLD_OCTETS;
    let mut used = 0;
    for c in line.chars().filter(|c| !is_xml_noncharacter(*c)) {
        let width = c.len_utf8();
        if used + width > budget {
            out.push_str("\r\n ");
            budget = FOLD_OCTETS - 1;
            used = 0;
        }
        out.push(c);
        used += width;
    }
    out.push_str("\r\n");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xml_noncharacters_are_refused_on_input_and_dropped_on_output() {
        for bad in ['\u{fffe}', '\u{ffff}'] {
            let text = format!("a{bad}b");
            assert!(has_bad_control(&text));
            assert!(parse_content_line(&format!("SUMMARY:{text}")).is_err());
            assert!(unescape_text(&text).is_err());
            assert_eq!(escape_text(&text), "ab");
            assert_eq!(quote_param_value(&text), "ab");
            let mut out = String::new();
            push_folded(&mut out, &format!("X-A:{text}"));
            assert_eq!(out, "X-A:ab\r\n");
        }
        assert!(!has_bad_control("caf\u{e9} \u{fffd}\u{10000}"));
    }

    #[test]
    fn unfolds_across_utf8_boundary() {
        let text = "SUMMARY:caf\u{e9} \u{1F600}";
        let bytes = text.as_bytes();
        let cut = 12;
        let mut body = bytes[..cut].to_vec();
        body.extend_from_slice(b"\r\n ");
        body.extend_from_slice(&bytes[cut..]);
        let lines = split_lines(&body).expect("split");
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0].as_str(), text);
    }

    #[test]
    fn rejects_bad_continuations_and_bare_cr() {
        assert_eq!(split_lines(b" X:1\r\n"), Err(IcsError::ValidCalendarData));
        assert_eq!(split_lines(b"A:1\r\n\r\n B\r\n"), Err(IcsError::ValidCalendarData));
        assert_eq!(split_lines(b"A:1\rB:2\r\n"), Err(IcsError::ValidCalendarData));
        assert_eq!(split_lines(&[b'A', b':', 0xff]), Err(IcsError::ValidCalendarData));
    }

    #[test]
    fn line_and_body_caps() {
        let mut line = b"X-A:".to_vec();
        line.resize(MAX_LINE_BYTES, b'a');
        assert!(split_lines(&line).is_ok());
        line.push(b'a');
        assert_eq!(split_lines(&line), Err(IcsError::MaxResourceSize));
        let big = vec![b'a'; MAX_BODY_BYTES + 1];
        assert_eq!(split_lines(&big), Err(IcsError::MaxResourceSize));
        let mut many = Vec::new();
        for _ in 0..MAX_LINES + 1 {
            many.extend_from_slice(b"X:1\r\n");
        }
        assert_eq!(split_lines(&many), Err(IcsError::MaxResourceSize));
    }

    #[test]
    fn parses_params() {
        let line = parse_content_line("attendee;CN=\"Doe, J: x\";ROLE=CHAIR;X=a,b:mailto:a@b.c")
            .expect("line");
        assert_eq!(line.name, "ATTENDEE");
        assert_eq!(line.param("CN"), Some("Doe, J: x"));
        assert_eq!(line.params[2].values, vec!["a".to_string(), "b".to_string()]);
        assert_eq!(line.value, "mailto:a@b.c");
        assert!(parse_content_line("X;A=\"open:1").is_err());
        assert!(parse_content_line("X;A=b\"c:1").is_err());
        assert!(parse_content_line(":1").is_err());
        assert!(parse_content_line("X\u{1}:1").is_err());
        let many: String = (0..=MAX_PARAMS).map(|i| format!(";P{i}=1")).collect();
        assert_eq!(parse_content_line(&format!("X{many}:1")), Err(IcsError::MaxResourceSize));
        let long = "a".repeat(MAX_PARAM_VALUE_BYTES + 1);
        assert_eq!(parse_content_line(&format!("X;A={long}:1")), Err(IcsError::MaxResourceSize));
    }

    #[test]
    fn text_escapes_are_exact() {
        assert_eq!(unescape_text("a\\,b\\;c\\\\d\\ne\\Nf").as_deref(), Ok("a,b;c\\d\ne\nf"));
        assert_eq!(unescape_text("a\\:b\\tc").as_deref(), Ok("a:btc"));
        assert_eq!(unescape_text("a\\").as_deref(), Ok("a\\"));
        assert_eq!(unescape_text("a\\\u{7}"), Err(IcsError::ValidCalendarData));
        assert_eq!(escape_text("a,b;c\\d\r\ne\nf"), "a\\,b\\;c\\\\d\\ne\\nf");
        assert_eq!(split_text_list("a\\,b,c,"), vec!["a\\,b", "c", ""]);
    }

    #[test]
    fn folds_on_char_boundaries() {
        let line = format!("SUMMARY:{}", "\u{e9}".repeat(100));
        let mut out = String::new();
        push_folded(&mut out, &line);
        for physical in out.split("\r\n").filter(|l| !l.is_empty()) {
            assert!(physical.len() <= FOLD_OCTETS);
        }
        let lines = split_lines(out.as_bytes()).expect("split");
        assert_eq!(lines[0].as_str(), line);
    }
}
