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
const GONE: &str = "[Quoted text not shown]";
const LONGEST_INTRO: usize = 3;
const FROM: &[&str] = &[
    "from", "von", "de", "da", "från", "fra", "van", "od", "от", "від", "mittente", "expéditeur",
    "remitente", "remetente", "feladó", "kimden", "gönderen", "από", "من", "מאת", "发件人",
    "寄件者", "寄件人", "差出人", "보낸 사람",
];

struct Line<'a> {
    whole: &'a str,
    depth: usize,
    text: &'a str,
}

impl<'a> Line<'a> {
    fn read(whole: &'a str) -> Self {
        let mut depth = 0;
        let mut text = whole.trim();
        while let Some(rest) = text.strip_prefix('>') {
            depth += 1;
            text = rest.trim_start();
        }
        Line { whole, depth, text }
    }

    fn introduces(&self) -> bool {
        self.text
            .trim_end_matches(['*', '_', ' '])
            .ends_with([':', '：'])
    }

    fn label(&self) -> Option<String> {
        let (label, _) = self.text.split_once([':', '：'])?;
        let label = label.trim_matches(['*', '_', ' ']).to_lowercase();
        (1..=20).contains(&label.chars().count()).then_some(label)
    }
}

fn is_address(text: &str) -> bool {
    let text = text.trim_matches(['*', '_', ' ']);
    let is_plain = !text.contains([':', '：']) || text.to_lowercase().contains("mailto:");
    text.contains('@') && !text.contains(char::is_whitespace) && is_plain
}

fn wrapped(lines: &[Line<'_>], depth: usize) -> usize {
    let is_same = |line: &&Line<'_>| line.depth == depth && !line.text.is_empty();
    let count = lines.iter().take(LONGEST_INTRO).take_while(is_same).take_while(|line| line.label().is_none()).count();
    let is_followed = lines.get(count).filter(is_same).is_some_and(|line| line.label().is_some());
    let is_open = count > 0 && lines[count - 1].text.ends_with(['>', ',', ';']);
    if is_followed && is_open { count } else { 0 }
}

fn header_field(lines: &[Line<'_>]) -> (String, usize) {
    let depth = lines[0].depth;
    let mut end = 1;
    if lines[0].introduces() {
        let gap = lines[1..].iter().take(1).filter(|line| line.text.is_empty()).count();
        let value = lines.get(1 + gap).filter(|line| line.depth == depth && !line.text.is_empty());
        if value.is_some_and(|line| line.label().is_none() || is_address(line.text)) {
            end = gap + 2;
        }
    }
    end += match lines.get(end) {
        Some(line) if line.depth == depth && is_address(line.text) => 1,
        _ => wrapped(&lines[end..], depth),
    };
    let texts: Vec<&str> = lines[..end].iter().map(|line| line.text).collect();
    (texts.join(" "), end)
}

fn labels_after(lines: &[Line<'_>], depth: usize) -> usize {
    let (mut labels, mut at) = (0, 0);
    while labels < LONGEST_INTRO && lines.get(at).is_some_and(|line| line.depth == depth && line.label().is_some()) {
        labels += 1;
        at += header_field(&lines[at..]).1;
    }
    labels
}

fn is_inside_header(lines: &[Line<'_>], at: usize) -> bool {
    let depth = lines[at].depth;
    (1..=LONGEST_INTRO + 1).filter_map(|back| Some((back, at.checked_sub(back)?))).any(|(back, start)| {
        let line = &lines[start];
        line.depth == depth && line.label().is_some() && header_field(&lines[start..]).1 == back
    })
}

fn quote_follows(lines: &[Line<'_>], depth: usize) -> bool {
    lines
        .iter()
        .find(|line| !line.text.is_empty())
        .is_some_and(|line| line.depth > depth)
}

fn intro_end(lines: &[Line<'_>], hidden: &impl Fn(&str) -> bool) -> Option<usize> {
    let first = lines.first()?;
    let mut joined = String::new();
    for (at, line) in lines.iter().take(LONGEST_INTRO).enumerate() {
        if line.text.is_empty() || line.depth != first.depth {
            return None;
        }
        joined.push_str(line.text);
        joined.push(' ');
        if line.introduces() {
            let dated = at == 0 || first.text.contains(char::is_numeric);
            let unnamed = !joined.contains('@') && quote_follows(&lines[at + 1..], first.depth);
            return (dated && (unnamed || hidden(&joined))).then_some(at + 1);
        }
    }
    None
}

fn starts_header(lines: &[Line<'_>], at: usize, hidden: &impl Fn(&str) -> bool) -> bool {
    let Some(label) = lines[at].label() else {
        return false;
    };
    let (field, length) = header_field(&lines[at..]);
    let labels = labels_after(&lines[at + length..], lines[at].depth);
    let from = FROM.contains(&label.as_str());
    if from && labels >= 2 && !field.contains('@') {
        return true;
    }
    if !hidden(&field) {
        return false;
    }
    from || (labels >= 2 && !is_inside_header(lines, at))
}

pub(super) fn without(text: &str, hidden: impl Fn(&str) -> bool) -> String {
    let lines: Vec<Line<'_>> = text.split('\n').map(Line::read).collect();
    let mut kept: Vec<&str> = Vec::new();
    let mut quoted_below: Option<usize> = None;
    let mut cut = false;
    let mut just_cut = false;
    let mut at = 0;
    while at < lines.len() {
        let line = &lines[at];
        let mut next = at + 1;
        let in_quote = quoted_below.is_some_and(|depth| line.depth > depth);
        if !in_quote {
            let intro = intro_end(&lines[at..], &hidden);
            let header = intro.is_none() && starts_header(&lines, at, &hidden);
            if intro.is_none() && !header {
                if line.introduces() && line.text.contains('@') {
                    quoted_below = None;
                }
                if !(just_cut && line.text.is_empty()) {
                    kept.push(line.whole);
                    just_cut = false;
                }
                at = next;
                continue;
            }
            next = at + intro.unwrap_or(1);
            let marked = !header && quote_follows(&lines[next..], line.depth);
            if marked {
                quoted_below = Some(line.depth);
            } else {
                next += lines[next..]
                    .iter()
                    .take_while(|next| next.depth >= line.depth || next.text.is_empty())
                    .count();
            }
        }
        if !just_cut {
            kept.push(GONE);
        }
        cut = true;
        just_cut = true;
        at = next;
    }
    if cut {
        kept.join("\n").trim_end().to_string()
    } else {
        text.to_string()
    }
}
