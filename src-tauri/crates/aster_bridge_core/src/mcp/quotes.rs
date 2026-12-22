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

fn starts_header(lines: &[Line<'_>], before: Option<&Line<'_>>, hidden: &impl Fn(&str) -> bool) -> bool {
    let Some((first, rest)) = lines.split_first() else {
        return false;
    };
    let Some(label) = first.label() else {
        return false;
    };
    let labels = rest
        .iter()
        .take(LONGEST_INTRO)
        .take_while(|line| line.depth == first.depth && line.label().is_some())
        .count();
    let from = FROM.contains(&label.as_str());
    if from && labels >= 2 && !first.text.contains('@') {
        return true;
    }
    if !hidden(first.text) {
        return false;
    }
    let inside = before.is_some_and(|line| line.depth == first.depth && line.label().is_some());
    from || (!inside && labels >= 2)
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
        let before = at.checked_sub(1).map(|at| &lines[at]);
        let mut next = at + 1;
        let in_quote = quoted_below.is_some_and(|depth| line.depth > depth);
        if !in_quote {
            let intro = intro_end(&lines[at..], &hidden);
            let header = intro.is_none() && starts_header(&lines[at..], before, &hidden);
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
