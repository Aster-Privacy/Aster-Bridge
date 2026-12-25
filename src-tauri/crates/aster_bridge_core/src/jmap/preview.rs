//
// Aster Communications Inc.
//
// Copyright (c) 2026 Aster Communications Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later
//
use mail_parser::decoders::html::add_html_token;

pub const PREVIEW_MAX_CHARS: usize = 256;

const SKIPPED_ELEMENTS: &[&str] = &["script", "style", "title"];

const BLOCK_ELEMENTS: &[&str] = &[
    "address", "article", "aside", "blockquote", "body", "br", "caption", "center", "dd", "details",
    "div", "dl", "dt", "fieldset", "figcaption", "figure", "footer", "form", "h1", "h2", "h3", "h4",
    "h5", "h6", "header", "hr", "li", "main", "nav", "ol", "p", "pre", "section", "summary", "table",
    "tbody", "td", "tfoot", "th", "thead", "tr",
];

struct Collector {
    out: String,
    chars: usize,
    pending_space: bool,
    done: bool,
}

impl Collector {
    fn new() -> Self {
        Collector {
            out: String::new(),
            chars: 0,
            pending_space: false,
            done: false,
        }
    }

    fn gap(&mut self) {
        if self.chars > 0 {
            self.pending_space = true;
        }
    }

    fn push(&mut self, c: char) {
        if self.done {
            return;
        }
        if is_invisible(c) {
            return;
        }
        if c.is_whitespace() {
            self.gap();
            return;
        }
        if c.is_control() {
            return;
        }
        let needed = if self.pending_space { 2 } else { 1 };
        if self.chars + needed > PREVIEW_MAX_CHARS {
            self.done = true;
            return;
        }
        if self.pending_space {
            self.out.push(' ');
            self.chars += 1;
            self.pending_space = false;
        }
        self.out.push(c);
        self.chars += 1;
        if self.chars == PREVIEW_MAX_CHARS {
            self.done = true;
        }
    }

    fn push_str(&mut self, s: &str) {
        for c in s.chars() {
            if self.done {
                return;
            }
            self.push(c);
        }
    }

    fn text(&mut self, s: &str) {
        let mut rest = s;
        while !self.done {
            let Some(at) = rest.find('&') else {
                self.push_str(rest);
                return;
            };
            self.push_str(&rest[..at]);
            rest = &rest[at..];
            match entity_len(rest) {
                Some(n) => {
                    let mut decoded = String::new();
                    add_html_token(&mut decoded, &rest.as_bytes()[..n], false);
                    self.push_str(&decoded);
                    rest = &rest[n..];
                }
                None => {
                    self.push('&');
                    rest = &rest[1..];
                }
            }
        }
    }
}

pub(crate) fn is_invisible(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}' | '\u{034F}' | '\u{200B}' | '\u{200C}' | '\u{200E}' | '\u{200F}' | '\u{2060}'..='\u{2064}' | '\u{FEFF}'
    )
}

pub(crate) fn entity_len(s: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    let end = bytes.iter().take(33).position(|&b| b == b';')?;
    if end < 2 {
        return None;
    }
    bytes[1..end]
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || *b == b'#')
        .then_some(end + 1)
}

const PLAIN: u8 = 1;
const VALUE_NEXT: u8 = 2;
const DOUBLE_QUOTED: u8 = 4;
const SINGLE_QUOTED: u8 = 8;

pub(crate) struct TagEnds {
    seen: Vec<u8>,
}

impl TagEnds {
    pub(crate) fn new(html: &str) -> Self {
        TagEnds { seen: vec![0; html.len()] }
    }

    pub(crate) fn find(&mut self, rest: &str) -> Option<usize> {
        let from = self.seen.len().checked_sub(rest.len())?;
        let mut state = PLAIN;
        for (i, (&b, seen)) in rest.as_bytes().iter().zip(&mut self.seen[from..]).enumerate() {
            if *seen & state != 0 {
                break;
            }
            *seen |= state;
            state = match (state, b) {
                (DOUBLE_QUOTED, b'"') | (SINGLE_QUOTED, b'\'') => PLAIN,
                (DOUBLE_QUOTED | SINGLE_QUOTED, _) => state,
                (_, b'>') => return Some(i),
                (_, b'=') => VALUE_NEXT,
                (VALUE_NEXT, b'"') => DOUBLE_QUOTED,
                (VALUE_NEXT, b'\'') => SINGLE_QUOTED,
                (_, b' ' | b'\t' | b'\n' | b'\r' | 0x0c) => state,
                _ => PLAIN,
            };
        }
        rest.find('>')
    }
}

pub(crate) fn find_closing_tag(s: &str, name: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    let needle = name.as_bytes();
    let mut from = 0;
    while let Some(at) = s[from..].find("</") {
        let start = from + at + 2;
        let candidate = bytes.get(start..start + needle.len())?;
        let name_ends = bytes
            .get(start + needle.len())
            .is_none_or(|b| !b.is_ascii_alphanumeric());
        if candidate.eq_ignore_ascii_case(needle) && name_ends {
            return Some(start);
        }
        from = start;
    }
    None
}

pub(crate) fn tag_name(s: &str) -> &str {
    let end = s
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '-'))
        .unwrap_or(s.len());
    &s[..end]
}

pub(crate) fn in_list(name: &str, list: &[&str]) -> bool {
    list.iter().any(|e| name.eq_ignore_ascii_case(e))
}

fn markup<'a>(rest: &'a str, out: &mut Collector, ends: &mut TagEnds) -> &'a str {
    if let Some(body) = rest.strip_prefix("<!--") {
        return match body.find("-->") {
            Some(at) => &body[at + 3..],
            None => "",
        };
    }
    let after = &rest[1..];
    let Some(first) = after.chars().next() else {
        out.push('<');
        return "";
    };
    if first == '!' || first == '?' {
        return match after.find('>') {
            Some(at) => &after[at + 1..],
            None => "",
        };
    }
    let (closing, named) = match after.strip_prefix('/') {
        Some(tail) => (true, tail),
        None => (false, after),
    };
    if !named.starts_with(|c: char| c.is_ascii_alphabetic()) {
        out.push('<');
        return after;
    }
    let name = tag_name(named);
    let Some(end) = ends.find(named) else {
        return "";
    };
    let tail = &named[end + 1..];
    if closing {
        if in_list(name, BLOCK_ELEMENTS) {
            out.gap();
        }
        return tail;
    }
    if in_list(name, SKIPPED_ELEMENTS) {
        return match find_closing_tag(tail, name) {
            Some(at) => match tail[at..].find('>') {
                Some(close) => &tail[at + close + 1..],
                None => "",
            },
            None => "",
        };
    }
    if in_list(name, BLOCK_ELEMENTS) {
        out.gap();
    }
    tail
}

pub fn from_html(html: &str) -> String {
    let mut out = Collector::new();
    let mut ends = TagEnds::new(html);
    let mut rest = html;
    while !out.done {
        let Some(at) = rest.find('<') else {
            out.text(rest);
            break;
        };
        out.text(&rest[..at]);
        rest = markup(&rest[at..], &mut out, &mut ends);
    }
    out.out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tag_ends_match_a_fresh_scan_for_every_short_input() {
        let letters = ['a', '=', '"', '\'', '>', ' '];
        for length in 1..=7u32 {
            for mut number in 0..letters.len().pow(length) {
                let mut html = String::new();
                for _ in 0..length {
                    html.push(letters[number % letters.len()]);
                    number /= letters.len();
                }
                let mut shared = TagEnds::new(&html);
                let mut at = 0;
                while at < html.len() {
                    let found = shared.find(&html[at..]);
                    assert_eq!(found, TagEnds::new(&html).find(&html[at..]), "{html:?} at {at}");
                    let Some(end) = found else { break };
                    at += end + 1;
                }
            }
        }
        assert_eq!(TagEnds::new("a b=\"x>y\" c>d").find("a b=\"x>y\" c>d"), Some(11));
        assert_eq!(TagEnds::new("a b=\"x>y").find("a b=\"x>y"), Some(6));
        assert_eq!(TagEnds::new("a b\">y").find("a b\">y"), Some(4));
        assert_eq!(TagEnds::new("a b= 'x>").find("a b= 'x>"), Some(7));
        assert_eq!(TagEnds::new("a b").find("a b"), None);
    }

    #[test]
    fn simple_html_becomes_readable_text() {
        assert_eq!(
            from_html("<html><body><p>Hello <b>there</b>,</p><p>your order shipped.</p></body></html>"),
            "Hello there, your order shipped."
        );
    }

    #[test]
    fn inline_tags_do_not_split_words() {
        assert_eq!(from_html("<p>Hel<b>lo</b> <a href=\"x\">wor</a>ld</p>"), "Hello world");
    }

    #[test]
    fn block_tags_and_line_breaks_separate_words() {
        assert_eq!(from_html("<div>one</div><div>two</div>three<br>four<br/>five"), "one two three four five");
        assert_eq!(from_html("<table><tr><td>a</td><td>b</td></tr></table>"), "a b");
        assert_eq!(from_html("<ul><li>x</li><li>y</li></ul>"), "x y");
    }

    #[test]
    fn source_whitespace_collapses() {
        assert_eq!(from_html("<p>\n   Hello\n\t world \r\n</p>\n\n<p>  bye  </p>"), "Hello world bye");
    }

    #[test]
    fn entities_decode() {
        assert_eq!(from_html("<p>Fish &amp; chips &lt;3 &quot;quoted&quot; &#39;single&#39;</p>"), "Fish & chips <3 \"quoted\" 'single'");
        assert_eq!(from_html("caf&eacute; &#233; &#xE9; &#x1F389;"), "caf\u{e9} \u{e9} \u{e9} \u{1F389}");
        assert_eq!(from_html("a&nbsp;&nbsp;b"), "a b");
        assert_eq!(from_html("&copy; 2026 &mdash; Aster"), "\u{a9} 2026 \u{2014} Aster");
    }

    #[test]
    fn escaped_markup_stays_text_and_is_not_reparsed() {
        assert_eq!(from_html("&lt;script&gt;alert(1)&lt;/script&gt;"), "<script>alert(1)</script>");
        assert_eq!(from_html("&lt;b&gt;bold&lt;/b&gt;"), "<b>bold</b>");
    }

    #[test]
    fn unknown_or_unterminated_entities_stay_literal() {
        assert_eq!(from_html("AT&T and R&D"), "AT&T and R&D");
        assert_eq!(from_html("fish &amp chips"), "fish &amp chips");
        assert_eq!(from_html("a & b &; c &#; d"), "a & b &; c &#; d");
        assert_eq!(from_html("&#99999999999; &#xD800;"), "&#99999999999; \u{FFFD}");
    }

    #[test]
    fn unicode_text_is_kept() {
        assert_eq!(from_html("<p>\u{65e5}\u{672c}\u{8a9e} \u{3053}\u{3093}\u{306b}\u{3061}\u{306f} \u{1F389} \u{645}\u{631}\u{62d}\u{628}\u{627}</p>"), "\u{65e5}\u{672c}\u{8a9e} \u{3053}\u{3093}\u{306b}\u{3061}\u{306f} \u{1F389} \u{645}\u{631}\u{62d}\u{628}\u{627}");
        assert_eq!(from_html("<p>family \u{1F468}\u{200D}\u{1F469}\u{200D}\u{1F467}</p>"), "family \u{1F468}\u{200D}\u{1F469}\u{200D}\u{1F467}");
    }

    #[test]
    fn invisible_padding_characters_are_dropped() {
        let padding = "&#847;&zwnj;&nbsp;".repeat(200);
        assert_eq!(from_html(&format!("<div>{}</div><p>Your code is 123456</p>", padding)), "Your code is 123456");
        assert_eq!(from_html("soft&shy;hyphen \u{200B}zero\u{FEFF}width"), "softhyphen zerowidth");
    }

    #[test]
    fn document_metadata_is_not_visible_text() {
        let html = "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width\"><title>Page title</title><link rel=\"stylesheet\" href=\"https://cdn.example.com/a.css\"></head><body>Visible text</body></html>";
        assert_eq!(from_html(html), "Visible text");
    }

    #[test]
    fn styles_and_scripts_are_skipped_wherever_they_appear() {
        let html = "<html><head><style>body { color: red; } .a > .b { margin: 0 }</style><script>var x = '<p>not text</p>';</script></head><body><style type=\"text/css\">p { font-size: 12px }</style>Hello<script>document.write('boom')</script> world<SCRIPT>1 < 2</SCRIPT>!</body></html>";
        assert_eq!(from_html(html), "Hello world!");
    }

    #[test]
    fn comments_and_conditional_comments_are_skipped() {
        assert_eq!(from_html("a<!-- hidden <b>x</b> -->b"), "ab");
        assert_eq!(from_html("<!--[if mso]><table><tr><td>Outlook only</td></tr></table><![endif]-->Everyone else"), "Everyone else");
        assert_eq!(from_html("<![if !mso]>Not Outlook<![endif]>"), "Not Outlook");
        assert_eq!(from_html("<?xml version=\"1.0\"?><p>x</p>"), "x");
    }

    #[test]
    fn long_head_before_a_short_body_still_shows_the_body() {
        let css = ".rule { color: #123456; padding: 0 0 0 0; }\n".repeat(400);
        let metas = "<meta name=\"x-priority\" content=\"1\">".repeat(100);
        let html = format!(
            "<!DOCTYPE html PUBLIC \"-//W3C//DTD XHTML 1.0 Transitional//EN\"><html xmlns=\"http://www.w3.org/1999/xhtml\"><head>{}<style>{}</style></head><body><p>Short message.</p></body></html>",
            metas, css
        );
        assert!(html.len() > 20_000);
        assert_eq!(from_html(&html), "Short message.");
    }

    #[test]
    fn attribute_values_may_contain_angle_brackets() {
        assert_eq!(from_html("<a title=\"a > b\" href='x>y'>link</a> text"), "link text");
        assert_eq!(from_html("<img alt=\"<b>\" src=\"https://example.com/p.png\">After"), "After");
    }

    #[test]
    fn images_and_links_make_no_text_and_are_never_fetched() {
        assert_eq!(from_html("<img src=\"https://tracker.example/p.gif\" alt=\"pixel\"><a href=\"https://example.com\"><img src=\"cid:logo\"></a>"), "");
    }

    #[test]
    fn many_unfinished_quotes_are_read_quickly() {
        let started = std::time::Instant::now();
        let shown = from_html(&"<a =\">\"".repeat(20_000));
        assert!(!shown.is_empty() && shown.chars().all(|c| c == '"'), "{shown}");
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
    }

    #[test]
    fn malformed_html_is_handled() {
        assert_eq!(from_html("<p><b>Hi <i>there"), "Hi there");
        assert_eq!(from_html("a < b and c > d"), "a < b and c > d");
        assert_eq!(from_html("1<2"), "1<2");
        assert_eq!(from_html("text<"), "text<");
        assert_eq!(from_html("text <div class=\"cut"), "text");
        assert_eq!(from_html("text <div"), "text");
        assert_eq!(from_html("before<!-- never closed <p>x</p>"), "before");
        assert_eq!(from_html("before<style>p { x"), "before");
        assert_eq!(from_html("before<script>never closed"), "before");
        assert_eq!(from_html("<<p>>x"), "< >x");
        assert_eq!(from_html("</p></div></nonsense>y"), "y");
        assert_eq!(from_html("<p>a</p ><p>b</p\n>"), "a b");
        assert_eq!(from_html("<style>a{}</styles>kept?</style>done"), "done");
    }

    #[test]
    fn empty_input_gives_an_empty_preview() {
        assert_eq!(from_html(""), "");
        assert_eq!(from_html("   \n\t "), "");
        assert_eq!(from_html("<html><head></head><body></body></html>"), "");
        assert_eq!(from_html("<p>&nbsp;</p><br><br>"), "");
        assert_eq!(from_html("<!-- only a comment -->"), "");
    }

    #[test]
    fn non_ascii_next_to_markup_never_splits_a_character() {
        assert_eq!(from_html("\u{e9}<b>\u{e9}</b>\u{e9}&amp;\u{e9}"), "\u{e9}\u{e9}\u{e9}&\u{e9}");
        assert_eq!(from_html("<p \u{e9}=\"\u{e9}\">\u{1F389}</p\u{1F389}>"), "\u{1F389}");
        assert_eq!(from_html("<\u{1F389}>x"), "<\u{1F389}>x");
    }

    #[test]
    fn truncates_to_the_limit_in_characters() {
        let html = format!("<p>{}</p>", "abc ".repeat(200));
        let p = from_html(&html);
        assert_eq!(p.chars().count(), PREVIEW_MAX_CHARS - 1);
        assert!(!p.ends_with(' '));
        assert!(p.starts_with("abc abc"));
        let words = from_html(&format!("<p>{}</p>", "word ".repeat(200)));
        assert_eq!(words.chars().count(), PREVIEW_MAX_CHARS);
    }

    #[test]
    fn truncation_lands_on_character_boundaries() {
        for glyph in ["\u{65e5}", "\u{e9}", "\u{1F389}", "a\u{301}"] {
            let html = format!("<p>{}</p>", glyph.repeat(400));
            let p = from_html(&html);
            assert_eq!(p.chars().count(), PREVIEW_MAX_CHARS, "glyph {:?}", glyph);
            assert!(std::str::from_utf8(p.as_bytes()).is_ok());
            assert!(p.len() >= PREVIEW_MAX_CHARS);
        }
    }

    #[test]
    fn truncation_is_exact_when_the_text_fits_precisely() {
        let exact = "x".repeat(PREVIEW_MAX_CHARS);
        assert_eq!(from_html(&format!("<p>{}</p>", exact)), exact);
        let over = "x".repeat(PREVIEW_MAX_CHARS + 1);
        assert_eq!(from_html(&format!("<p>{}</p>", over)), exact);
        let with_space = format!("{} y", "x".repeat(PREVIEW_MAX_CHARS - 1));
        assert_eq!(from_html(&with_space), "x".repeat(PREVIEW_MAX_CHARS - 1));
    }

    #[test]
    fn decoded_entities_count_as_one_character_each() {
        let html = "&eacute;".repeat(400);
        let p = from_html(&html);
        assert_eq!(p.chars().count(), PREVIEW_MAX_CHARS);
        assert!(p.chars().all(|c| c == '\u{e9}'));
    }

    #[test]
    fn a_huge_body_is_only_read_as_far_as_needed() {
        let mut html = String::from("<html><body><p>Start of the message that is long enough to fill the preview with real words, again and again, so the extractor has plenty to take before the end. ");
        html.push_str(&"filler words go here and keep going ".repeat(50));
        html.push_str("</p>");
        html.push_str(&"<div>never needed</div>".repeat(200_000));
        html.push_str("</body></html>");
        let p = from_html(&html);
        assert_eq!(p.chars().count(), PREVIEW_MAX_CHARS);
        assert!(p.starts_with("Start of the message"));
        assert!(!p.contains("never needed"));
    }

    #[test]
    fn every_prefix_of_awkward_input_is_handled_without_panicking() {
        let input = "<!doctype html><HTML><head><title>t\u{e9}</title><style>a{}</style></head><body a=\"\u{1F389}>\" b='x'>\u{65e5}&eacute;&#x1F389;&#xZZ;&amp<!-- c --><![if x]><?p?><script>1</script></body></html></ <\u{e9} &";
        for end in 0..=input.len() {
            if input.is_char_boundary(end) {
                let p = from_html(&input[..end]);
                assert!(p.chars().count() <= PREVIEW_MAX_CHARS);
            }
        }
    }

    #[test]
    fn output_never_contains_markup_from_hostile_input() {
        let html = "<scr<script>ipt>alert(1)</script>x<img src=x onerror=alert(1)>y<svg/onload=alert(1)>z";
        let p = from_html(html);
        assert!(!p.contains("onerror"));
        assert!(!p.contains("onload"));
        assert!(!p.contains("<img"));
    }
}
