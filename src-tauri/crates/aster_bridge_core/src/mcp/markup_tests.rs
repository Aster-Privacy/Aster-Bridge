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
use html5ever::tendril::StrTendril;
use html5ever::tokenizer::{
    BufferQueue, Token, TokenSink, TokenSinkResult, Tokenizer, TokenizerOpts,
};
use html5ever::tree_builder::{QuirksMode, TreeBuilder, TreeBuilderOpts};
use html5ever::TokenizerResult;

use super::*;

const PIECES: &[&str] = &[
    "<p>", "</p>", "<div>", "</div>", "<div hidden>", "<b hidden>", "</b>", "<i>", "</i>", "<a href=x>", "</a>",
    "<span>", "</span>", "<table>", "</table>", "<tr>", "</tr>", "<td>", "</td>", "<th>", "<caption>", "</caption>",
    "<colgroup>", "<col>", "<tbody>", "<select>", "</select>", "<option>", "<optgroup>", "<button>", "</button>",
    "<ul>", "<li>", "</li>", "</ul>", "<dl>", "<dd>", "<dt>", "<h1>", "</h2>", "<form>", "</form>", "<br>", "</br>",
    "<svg>", "</svg>", "<foreignObject>", "</foreignObject>", "<desc>", "<path/>", "<title>", "</title>", "<math>",
    "</math>", "<mi>", "</mi>", "<mtext>", "<annotation-xml encoding=text/html>", "</annotation-xml>",
    "<annotation-xml>", "<template>", "</template>", "<style>", "</style>", "<script>", "</script>", "<script/x>",
    "<!--", "-->", "--!>", "<!>", "<!-->", "<?x>", "</>", "</ x>", "<textarea>", "</textarea>", "<iframe>",
    "</iframe>", "<noscript>", "</noscript>", "<xmp>", "</xmp>", "<noembed>", "</noembed>", "<noframes>",
    "</noframes>", "<body hidden>", "</body>", "<html class=x>", "</html>", "<head>", "</head>", "<![CDATA[", "]]>",
    "<font color=red>", "<font>", "</font>", "<nobr>", "</nobr>", "<marquee>", "</marquee>", "<object>", "</object>",
    "<input type=hidden>", "<input>", "<image>", "<hr>", "<ruby>", "<rt>", "<rp>", "<o:p>", "</o:p>", "<p =\">",
    "<div a='", "'>", "\">", "<div a=b/>", "<x", "</x", "<", ">", "=", "/", "\"", "'", " ", "one", "two", "\u{e9}",
];

struct Dice(u64);

impl Dice {
    fn roll(&mut self, sides: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        usize::try_from(self.0 % sides as u64).unwrap()
    }
}

fn shape(nodes: &[Node]) -> String {
    let mut shape = String::new();
    let mut steps = vec![(DOCUMENT, false)];
    while let Some((at, is_done)) = steps.pop() {
        match &nodes[at].kind {
            Kind::Text(text) => shape.extend(text.split_whitespace()),
            Kind::Element { name, .. } if at != DOCUMENT && name.local.is_empty() => {}
            Kind::Element { .. } if is_done => shape.push('}'),
            Kind::Element { name, .. } => {
                shape.push_str(&format!("{{{}:", name.local));
                steps.push((at, true));
                steps.extend(nodes[at].children.iter().rev().map(|child| (*child, false)));
            }
        }
    }
    shape
}

fn expected(html: &str) -> String {
    let options = TreeBuilderOpts {
        scripting_enabled: false,
        quirks_mode: QuirksMode::Quirks,
        ..TreeBuilderOpts::default()
    };
    let tokenizer = Tokenizer::new(TreeBuilder::new(Tree::default(), options), TokenizerOpts::default());
    let input = BufferQueue::default();
    input.push_back(StrTendril::from(html));
    while !matches!(tokenizer.feed(&input), TokenizerResult::Done) {}
    tokenizer.end();
    let nodes = tokenizer.sink.sink.nodes.borrow();
    shape(&nodes)
}

#[test]
fn broken_pages_are_built_the_way_a_browser_builds_them() {
    let mut dice = Dice(0x5eed_1234_abcd_9876);
    for _ in 0..30_000 {
        let len = 1 + dice.roll(20);
        let mut html: String = (0..len).map(|_| PIECES[dice.roll(PIECES.len())]).collect();
        html.push_str("<p>end</p>");
        assert_eq!(shape(&Page::of(&html).nodes), expected(&html), "{html}");
    }
}

#[derive(Default)]
struct FirstTag(RefCell<Option<Tag>>);

impl TokenSink for FirstTag {
    type Handle = ();

    fn process_token(&self, token: Token, _: u64) -> TokenSinkResult<()> {
        if let Token::TagToken(tag) = token {
            self.0.borrow_mut().get_or_insert(tag);
        }
        TokenSinkResult::Continue
    }
}

#[test]
fn broken_attributes_are_read_the_way_a_browser_reads_them() {
    let pieces = ["a", "B", "=", "\"", "'", "/", " ", "\n", "\t", "\u{c}", ">", "<", "\u{a0}", "\u{e9}", "`", "hidden"];
    let mut dice = Dice(0x1234_5678_9abc_def1);
    for _ in 0..50_000 {
        let len = dice.roll(14);
        let inside: String = (0..len).map(|_| pieces[dice.roll(pieces.len())]).collect();
        let inside = format!(" {inside}");
        let tokenizer = Tokenizer::new(FirstTag::default(), TokenizerOpts::default());
        let input = BufferQueue::default();
        input.push_back(StrTendril::from(format!("<x{inside}")));
        while !matches!(tokenizer.feed(&input), TokenizerResult::Done) {}
        tokenizer.end();

        let mut found: Vec<(String, String)> = Vec::new();
        let ending = scan_attributes(&inside, |name, value| {
            let name = name.to_ascii_lowercase();
            if found.iter().all(|(known, _)| *known != name) {
                found.push((name, value.to_string()));
            }
        });
        let tag = tokenizer.sink.0.into_inner();
        assert_eq!(ending.is_some(), tag.is_some(), "{inside:?}");
        let (Some(ending), Some(tag)) = (ending, tag) else {
            continue;
        };
        let wanted: Vec<(String, String)> =
            tag.attrs.iter().map(|known| (known.name.local.to_string(), known.value.to_string())).collect();
        assert_eq!(found, wanted, "{inside:?}");
        assert_eq!(ending.closes_itself, tag.self_closing, "{inside:?}");
    }
}
