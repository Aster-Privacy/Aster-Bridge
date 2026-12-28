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
use std::borrow::Cow;
use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use mail_parser::decoders::charsets::map::charset_decoder;
use mail_parser::{Message, MessagePart, MimeHeaders, PartType};

use super::documents::{self, Budget, Contents, Problem};
use super::text::{self, Seen};
use crate::parsed_mail::parse_mail;

const LONGEST_NAME: usize = 100;
const LONGEST_NAME_BYTES: usize = 180;
const LONGEST_ENDING: usize = 16;
const MOST_NESTED: usize = 10;
const LONGEST_FIELD_NAME: usize = 80;
const MOST_COPIES: usize = 1_000;
const NO_NAME: &str = "attachment";
const UNREAD_PART: &str = "[Part of this email couldn't be read, so it isn't shown.]";

const TEXT_ENDINGS: &[&str] = &[
    "txt", "text", "md", "markdown", "csv", "tsv", "log", "json", "jsonl", "ndjson", "xml", "yaml",
    "yml", "toml", "ini", "cfg", "conf", "ics", "vcf", "srt", "vtt", "tex", "rst", "diff", "patch",
    "sql", "css", "js", "ts", "py", "rs", "go", "java", "c", "h", "cpp", "sh", "bat", "ps1",
];
const PAGE_ENDINGS: &[&str] = &["html", "htm", "xhtml"];
const MAIL_ENDINGS: &[&str] = &["eml", "mbox"];
const PROGRAM_ENDINGS: &[&str] = &[
    "exe", "msi", "msix", "appx", "bat", "cmd", "com", "scr", "pif", "cpl", "ps1", "vbs", "vbe", "js",
    "jse", "wsf", "wsh", "hta", "jar", "reg", "lnk", "url", "scf", "chm", "iso", "img", "vhd", "vhdx",
    "app", "dmg", "pkg", "command", "sh", "run", "deb", "rpm", "appimage", "desktop", "apk", "docm",
    "xlsm", "pptm", "xll", "xlam", "msc", "msp", "vb", "ws", "wsc", "application", "pyw", "jnlp",
    "settingcontent-ms", "appref-ms", "msixbundle", "appxbundle", "appinstaller", "rdp", "psm1", "py",
    "xlsb", "dotm", "xltm", "potm", "ppam", "ppsm",
];
const ACTS_WHEN_SEEN: &[&str] = &[
    "lnk", "url", "website", "scf", "library-ms", "search-ms", "searchconnector-ms", "theme",
];
const TAKEN_NAMES: &[&str] = &[
    "con", "prn", "aux", "nul", "conin$", "conout$", "desktop.ini", "autorun.inf",
];

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Text,
    Page,
    Mail,
    Other,
}

struct Found<'b> {
    texts: Vec<String>,
    budget: &'b mut Budget,
}

fn ending(name: &str) -> String {
    let name = name.trim_end_matches(['.', ' ']);
    name.rsplit_once('.')
        .map(|(_, ending)| ending.to_ascii_lowercase())
        .unwrap_or_default()
}

fn kind_of(name: &str, content_type: &str) -> Kind {
    let ending = ending(name);
    let is_one_of = |endings: &[&str]| endings.contains(&ending.as_str());
    let content_type = content_type.to_ascii_lowercase();
    let essence = content_type.split(';').next().unwrap_or_default().trim();
    match essence {
        "message/rfc822" | "message/global" | "application/mbox" => Kind::Mail,
        _ if is_one_of(MAIL_ENDINGS) => Kind::Mail,
        "text/html" | "application/xhtml+xml" => Kind::Page,
        _ if is_one_of(PAGE_ENDINGS) => Kind::Page,
        "text/rtf" => Kind::Other,
        "application/json" | "application/xml" | "application/yaml" | "application/toml" => Kind::Text,
        _ if essence.starts_with("text/") => Kind::Text,
        _ if essence.ends_with("+json") || essence.ends_with("+xml") => Kind::Text,
        _ if is_one_of(TEXT_ENDINGS) => Kind::Text,
        _ => Kind::Other,
    }
}

pub(super) fn is_mail(name: &str, content_type: &str) -> bool {
    kind_of(name, content_type) == Kind::Mail
}

pub(super) fn can_run(name: &str) -> bool {
    PROGRAM_ENDINGS.contains(&ending(name).as_str()) || ACTS_WHEN_SEEN.contains(&ending(name).as_str())
}

fn is_taken(name: &str) -> bool {
    let name = name.to_lowercase();
    let first = name.split('.').next().unwrap_or_default().trim_end();
    let is_port = ["com", "lpt"].iter().any(|port| {
        first.strip_prefix(port).is_some_and(|rest| {
            let mut rest = rest.chars();
            matches!(rest.next(), Some('0'..='9' | '\u{b9}' | '\u{b2}' | '\u{b3}')) && rest.next().is_none()
        })
    });
    is_port || TAKEN_NAMES.contains(&first) || TAKEN_NAMES.contains(&name.as_str())
}

fn split_ending(name: &str) -> (&str, &str) {
    match name.rfind('.') {
        Some(at) if at > 0 && name.len() - at <= LONGEST_ENDING => name.split_at(at),
        _ => (name, ""),
    }
}

pub(super) fn safe_name(name: &str) -> String {
    let last = name.rsplit(['/', '\\']).next().unwrap_or_default();
    let shown: String = text::line(last, usize::MAX)
        .chars()
        .map(|ch| match ch {
            ':' | '*' | '?' | '"' | '<' | '>' | '|' => '_',
            _ => ch,
        })
        .collect();
    let bare = shown.trim_start_matches(['.', ' ']).trim_end_matches(['.', ' ']);
    let (stem, ending) = split_ending(bare);
    let mut kept = String::new();
    for ch in stem.chars().take(LONGEST_NAME) {
        if kept.len() + ch.len_utf8() + ending.len() > LONGEST_NAME_BYTES {
            break;
        }
        kept.push(ch);
    }
    let mut safe = format!("{kept}{ending}");
    safe.truncate(safe.trim_end_matches(['.', ' ']).len());
    if safe.is_empty() {
        return NO_NAME.to_string();
    }
    if is_taken(&safe) {
        safe.insert(0, '_');
    }
    if ACTS_WHEN_SEEN.contains(&self::ending(&safe).as_str()) {
        safe.push_str(".download");
    }
    safe
}

fn holds(path: &Path, data: &[u8]) -> bool {
    fs::symlink_metadata(path).is_ok_and(|found| found.is_file() && found.len() == data.len() as u64)
        && fs::read(path).is_ok_and(|found| found == data)
}

pub(super) fn save(folder: &Path, name: &str, data: &[u8]) -> io::Result<PathBuf> {
    fs::create_dir_all(folder)?;
    let name = safe_name(name);
    let (stem, ending) = split_ending(&name);
    for copy in 1..=MOST_COPIES {
        let path = match copy {
            1 => folder.join(&name),
            _ => folder.join(format!("{stem} ({copy}){ending}")),
        };
        match OpenOptions::new().write(true).create_new(true).open(&path) {
            Ok(mut file) => {
                if let Err(problem) = file.write_all(data).and_then(|()| file.sync_all()) {
                    drop(file);
                    let _ = fs::remove_file(&path);
                    return Err(problem);
                }
                drop(file);
                mark_as_downloaded(&path);
                return Ok(path);
            }
            Err(_) if holds(&path, data) => return Ok(path),
            Err(_) if fs::symlink_metadata(&path).is_ok() => {}
            Err(problem) => return Err(problem),
        }
    }
    Err(io::ErrorKind::AlreadyExists.into())
}

#[cfg(windows)]
fn mark_as_downloaded(path: &Path) {
    let mut mark = path.as_os_str().to_owned();
    mark.push(":Zone.Identifier");
    let _ = fs::write(mark, "[ZoneTransfer]\r\nZoneId=3\r\n");
}

#[cfg(target_os = "macos")]
fn mark_as_downloaded(path: &Path) {
    use std::os::unix::ffi::OsStrExt;
    let Ok(path) = std::ffi::CString::new(path.as_os_str().as_bytes()) else {
        return;
    };
    let mark = format!("0081;{:08x};Aster Bridge;", chrono::Utc::now().timestamp());
    unsafe {
        libc::setxattr(
            path.as_ptr(),
            c"com.apple.quarantine".as_ptr(),
            mark.as_ptr().cast(),
            mark.len(),
            0,
            libc::XATTR_NOFOLLOW,
        );
    }
}

#[cfg(not(any(windows, target_os = "macos")))]
fn mark_as_downloaded(_path: &Path) {}

fn charset(content_type: &str) -> Option<String> {
    content_type.split(';').skip(1).find_map(|part| {
        let (name, value) = part.split_once('=')?;
        name.trim()
            .eq_ignore_ascii_case("charset")
            .then(|| value.trim().trim_matches('"').to_ascii_lowercase())
    })
}

pub(super) fn decoded(content_type: &str, data: &[u8]) -> Option<String> {
    let wide = |rest: &[u8], unit: fn([u8; 2]) -> u16| {
        let units: Vec<u16> = rest.chunks_exact(2).map(|pair| unit([pair[0], pair[1]])).collect();
        String::from_utf16_lossy(&units)
    };
    if let Some(rest) = data.strip_prefix(b"\xff\xfe") {
        return Some(wide(rest, u16::from_le_bytes));
    }
    if let Some(rest) = data.strip_prefix(b"\xfe\xff") {
        return Some(wide(rest, u16::from_be_bytes));
    }
    let data = data.strip_prefix(b"\xef\xbb\xbf").unwrap_or(data);
    if data.contains(&0) {
        return None;
    }
    let declared = charset(content_type)
        .filter(|name| !matches!(name.as_str(), "utf-8" | "us-ascii") && !name.starts_with("utf-16"))
        .and_then(|name| charset_decoder(name.as_bytes()));
    if let Some(decode) = declared {
        return Some(decode(data));
    }
    if let Ok(text) = std::str::from_utf8(data) {
        return Some(text.to_string());
    }
    charset_decoder(b"windows-1252").map(|decode| decode(data))
}

fn is_mailbox(name: &str, content_type: &str, data: &[u8]) -> bool {
    let essence = content_type.split(';').next().unwrap_or_default().trim();
    data.starts_with(b"From ") || ending(name) == "mbox" || essence.eq_ignore_ascii_case("application/mbox")
}

fn starts_with_field(data: &[u8]) -> bool {
    let end = data.iter().take(LONGEST_FIELD_NAME).position(|byte| *byte == b':');
    end.is_some_and(|end| end > 0 && data[..end].iter().all(u8::is_ascii_graphic))
}

fn emails<'d>(name: &str, content_type: &str, data: &'d [u8]) -> Vec<&'d [u8]> {
    if !is_mailbox(name, content_type, data) {
        return vec![data];
    }
    let mut found = Vec::new();
    let (mut start, mut at) = (0, 0);
    while at < data.len() {
        let line_end = data[at..].iter().position(|byte| *byte == b'\n');
        let next = line_end.map_or(data.len(), |end| at + end + 1);
        if data[at..].starts_with(b"From ") && starts_with_field(&data[next..]) {
            found.push(&data[start..at]);
            start = next;
        }
        at = next;
    }
    found.push(&data[start..]);
    found.retain(|email| !email.trim_ascii().is_empty());
    found
}

fn together(parts: impl Iterator<Item = Seen>) -> Option<Seen> {
    let mut texts = Vec::new();
    let (mut hides_text, mut unchecked, mut colors_unchecked) = (false, false, false);
    for part in parts {
        hides_text |= part.hides_text;
        unchecked |= part.unchecked;
        colors_unchecked |= part.colors_unchecked;
        texts.push(part.text);
    }
    let is_found = !texts.is_empty();
    texts.retain(|text| !text.is_empty());
    is_found.then(|| Seen { text: texts.join("\n\n"), hides_text, unchecked, colors_unchecked, omits_quotes: false })
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Holds {
    Nothing,
    Unread,
    Words,
    Page,
}

enum Body<'m> {
    Unread,
    Words(Cow<'m, str>),
    Page(Cow<'m, str>),
}

impl Body<'_> {
    fn holds(&self) -> Holds {
        match self {
            Self::Unread => Holds::Unread,
            Self::Words(_) => Holds::Words,
            Self::Page(_) => Holds::Page,
        }
    }

    fn seen(&self) -> Seen {
        match self {
            Self::Unread => Seen::plain(UNREAD_PART.to_string()),
            Self::Words(words) => Seen::plain(text::clean(words)),
            Self::Page(page) => Seen::of_html(page),
        }
    }
}

fn damaged_body<'m>(mail: &'m Message<'_>, part: &MessagePart<'_>) -> Option<Body<'m>> {
    let is_file = part.attachment_name().is_some()
        || part.content_disposition().is_some_and(|kind| kind.is_attachment());
    let inside = mail.raw_message.get(part.offset_body..part.offset_end).unwrap_or_default();
    if is_file || inside.trim_ascii().is_empty() {
        return None;
    }
    let kind = part.content_type().map(|kind| (kind.ctype().to_ascii_lowercase(), kind.subtype()));
    let is_body = match &kind {
        Some((kind, _)) if kind == "multipart" => return Some(Body::Unread),
        Some((kind, Some(subtype))) => {
            kind == "text" && ["plain", "html"].iter().any(|body| subtype.eq_ignore_ascii_case(body))
        }
        Some(_) => false,
        None => true,
    };
    (part.is_encoding_problem && is_body).then(|| read_alone(mail, part).unwrap_or(Body::Unread))
}

fn read_alone<'m>(mail: &'m Message<'_>, part: &MessagePart<'_>) -> Option<Body<'m>> {
    let alone = mail.raw_message.get(part.offset_header..part.offset_end)?;
    let mut mail = parse_mail(alone)?;
    let part = mail.parts.first_mut()?;
    match &mut part.body {
        _ if part.is_encoding_problem => None,
        PartType::Html(page) => Some(Body::Page(std::mem::take(page))),
        PartType::Text(words) => Some(Body::Words(std::mem::take(words))),
        _ => None,
    }
}

fn bodies<'m>(mail: &'m Message<'_>) -> Vec<Body<'m>> {
    let listed: HashSet<usize> = mail.html_body.iter().chain(&mail.text_body).copied().collect();
    let read = |(at, part): (usize, &'m MessagePart<'_>)| match &part.body {
        PartType::Html(page) if listed.contains(&at) => Some(Body::Page(Cow::Borrowed(page.as_ref()))),
        PartType::Text(words) if listed.contains(&at) => Some(Body::Words(Cow::Borrowed(words.as_ref()))),
        PartType::Text(_) => damaged_body(mail, part),
        _ => None,
    };
    let mut bodies: Vec<Option<Body<'m>>> = mail.parts.iter().enumerate().map(read).collect();
    let mut holds: Vec<Holds> =
        bodies.iter().map(|body| body.as_ref().map_or(Holds::Nothing, Body::holds)).collect();
    for (at, part) in mail.parts.iter().enumerate().rev() {
        if let PartType::Multipart(inner) = &part.body {
            holds[at] = inner.iter().filter_map(|at| holds.get(*at)).max().copied().unwrap_or(Holds::Nothing);
        }
    }
    let held = |at: usize| holds.get(at).copied().unwrap_or(Holds::Nothing);
    let mut found = Vec::new();
    let mut left = vec![0];
    while let Some(at) = left.pop() {
        if held(at) == Holds::Nothing {
            continue;
        }
        let part = &mail.parts[at];
        let is_choice = part
            .content_type()
            .and_then(|kind| kind.subtype())
            .is_some_and(|kind| kind.eq_ignore_ascii_case("alternative"));
        match &part.body {
            PartType::Multipart(inner) if is_choice => left.extend(inner.iter().max_by_key(|at| held(**at))),
            PartType::Multipart(inner) => left.extend(inner.iter().rev()),
            _ => found.extend(bodies[at].take()),
        }
    }
    found
}

fn seen_mail(mail: &Message<'_>) -> Seen {
    let people = |list: Option<&mail_parser::Address<'_>>| {
        let list: Vec<String> = list?
            .iter()
            .map(|one| match (one.name(), one.address()) {
                (Some(name), Some(address)) => format!("{name} <{address}>"),
                (name, address) => name.or(address).unwrap_or_default().to_string(),
            })
            .collect();
        Some(list.join(", "))
    };
    let head = [
        ("From", people(mail.from())),
        ("To", people(mail.to())),
        ("Cc", people(mail.cc())),
        ("Date", mail.date().map(|date| date.to_rfc3339())),
        ("Subject", mail.subject().map(str::to_string)),
    ];
    let mut shown: Vec<String> = head
        .into_iter()
        .filter_map(|(name, value)| Some(format!("{name}: {}", text::line(&value?, 1_000))))
        .collect();
    let body = together(bodies(mail).iter().map(Body::seen)).unwrap_or_default();
    shown.push(String::new());
    shown.push(body.text);
    Seen { text: shown.join("\n"), ..body }
}

fn gather_mail(mail: &Message<'_>, depth: usize, found: &mut Found<'_>) -> Result<(), Problem> {
    found.texts.push(seen_mail(mail).text);
    if depth == 0 {
        return Err(Problem::Failed);
    }
    mail.parts.iter().try_for_each(|part| match &part.body {
        PartType::Message(inner) => gather_mail(inner, depth - 1, found),
        PartType::Text(body) => {
            found.texts.push(text::clean(body));
            Ok(())
        }
        PartType::Html(page) => {
            found.texts.push(text::from_html(page));
            Ok(())
        }
        PartType::Binary(data) | PartType::InlineBinary(data) => {
            let name = part.attachment_name().unwrap_or_default();
            let content_type = part.content_type().map_or_else(String::new, |kind| {
                format!("{}/{}", kind.ctype(), kind.subtype().unwrap_or_default())
            });
            gather(name, &content_type, data, depth - 1, found)
        }
        PartType::Multipart(_) => Ok(()),
    })
}

fn gather_file(name: &str, content_type: &str, data: &[u8], found: &mut Found<'_>) -> Result<(), Problem> {
    found.budget.left()?;
    match document(name, content_type, data, found.budget) {
        Some(Err(Problem::Damaged)) if data.is_empty() => {}
        Some(Err(problem @ (Problem::OutOfTime | Problem::Failed | Problem::Damaged | Problem::TooBig))) => {
            return Err(problem);
        }
        Some(Ok(contents)) if contents.unchecked => return Err(Problem::Failed),
        Some(Ok(contents)) => found.texts.extend([contents.text, contents.unseen]),
        Some(Err(_)) | None => found.texts.extend(readable(name, content_type, data)),
    }
    Ok(())
}

fn gather(
    name: &str,
    content_type: &str,
    data: &[u8],
    depth: usize,
    found: &mut Found<'_>,
) -> Result<(), Problem> {
    if !is_mail(name, content_type) {
        return gather_file(name, content_type, data, found);
    }
    found.texts.extend(decoded(content_type, data));
    for email in emails(name, content_type, data) {
        found.budget.left()?;
        if let Some(mail) = parse_mail(email) {
            gather_mail(&mail, depth, found)?;
        }
    }
    Ok(())
}

pub(super) fn all_text(
    name: &str,
    content_type: &str,
    data: &[u8],
    budget: &mut Budget,
) -> Result<Vec<String>, Problem> {
    let mut found = Found { texts: Vec::new(), budget };
    gather(name, content_type, data, MOST_NESTED, &mut found)?;
    Ok(found.texts)
}

pub(super) fn document(
    name: &str,
    content_type: &str,
    data: &[u8],
    budget: &mut Budget,
) -> Option<documents::Reply> {
    let kind = kind_of(name, content_type);
    if kind == Kind::Mail {
        return None;
    }
    let reply = documents::read(&ending(name), content_type, kind != Kind::Other, data, budget)?;
    Some(reply.map(|contents| Contents {
        text: text::clean(&contents.text),
        unseen: text::clean(&contents.unseen),
        ..contents
    }))
}

pub(super) fn readable(name: &str, content_type: &str, data: &[u8]) -> Option<String> {
    seen(name, content_type, data).map(|seen| seen.text)
}

pub(super) fn seen(name: &str, content_type: &str, data: &[u8]) -> Option<Seen> {
    match kind_of(name, content_type) {
        Kind::Other => None,
        Kind::Text => decoded(content_type, data).map(|text| Seen::plain(text::clean(&text))),
        Kind::Page => decoded(content_type, data).map(|page| Seen::of_html(&page)),
        Kind::Mail => {
            let parsed = emails(name, content_type, data).into_iter().filter_map(parse_mail);
            together(parsed.map(|mail| seen_mail(&mail)))
        }
    }
}
