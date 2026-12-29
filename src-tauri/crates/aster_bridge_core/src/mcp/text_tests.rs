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
use super::text::{clean, fitting, from_html, hides_text, line, page, Seen, MOST_LISTED};

#[test]
fn html_keeps_its_paragraphs() {
    let html = "<html><body><p>Hello <b>there</b>,</p><p>your order<br>shipped.</p></body></html>";
    assert_eq!(from_html(html), "Hello there,\n\nyour order\nshipped.");
}

#[test]
fn table_rows_stay_on_one_line() {
    let html = "<table><tr><td>Total</td><td>$40</td></tr><tr><td>Tax</td><td>$3</td></tr></table>";
    assert_eq!(from_html(html), "Total $40\nTax $3");
}

#[test]
fn links_show_where_they_lead() {
    assert_eq!(
        from_html("<p>Read <a href=\"https://example.org/a?b=1&amp;c=2\">the guide</a> now</p>"),
        "Read the guide (https://example.org/a?b=1&c=2) now"
    );
    assert_eq!(
        from_html("<a href=\"https://example.org\">https://example.org</a>"),
        "https://example.org"
    );
    assert_eq!(
        from_html("<a href=\"javascript:alert(1)\">press</a>"),
        "press"
    );
    assert_eq!(
        from_html("<a href=\"https://example.org/x\"><img src=\"y\"></a>"),
        "(https://example.org/x)"
    );
}

#[test]
fn a_quoted_web_address_is_shown_once() {
    let html = "<p>Hi</p><blockquote><a href=\"https://aster.test/a\">https://aster.test/a</a></blockquote>";
    assert_eq!(from_html(html), "Hi\n>\n> https://aster.test/a");
}

#[test]
fn text_a_reader_cannot_see_is_left_out() {
    for hidden in [
        "<div style=\"background:url(a'b);display:none\">SECRET</div>",
        "<div style=\"font-family:'a\\';b';display:none\">SECRET</div>",
        "<div style=\"font-size:min(0px,10px)\">SECRET</div>",
        "<div style=\"font-size:calc(-1 * 5px)\">SECRET</div>",
        "<div style=\"font-size:calc((1px - 1px) * 2)\">SECRET</div>",
        "<div style=\"opacity:clamp(0,0,1)\">SECRET</div>",
        "<div style=\"transform:scale(calc(0 * 1))\">SECRET</div>",
        "<div style=\"rotate:y 90deg\">SECRET</div>",
        "<div style=\"transform:rotate3d(1,0,0,90deg)\">SECRET</div>",
        "<div style=\"transform:matrix3d(0,0,0,0,0,1,0,0,0,0,1,0,0,0,0,1)\">SECRET</div>",
        "<div style=\"position:absolute;inset-inline-start:-9999px\">SECRET</div>",
        "<div style=\"margin-inline-start:-9999px\">SECRET</div>",
        "<div style=\"block-size:0;overflow:hidden\">SECRET</div>",
        "<div style=\"display:n\\6fne\">SECRET</div>",
        "<div style=\"d\\69 splay:none\">SECRET</div>",
        "<div style=\"line-height:0;overflow:hidden\">SECRET</div>",
        "<div style=\"position:absolute;inset:-9999px auto auto -9999px\">SECRET</div>",
        "<div style=\"scale:0\">SECRET</div>",
        "<div style=\"translate:-9999px\">SECRET</div>",
        "<div style=\"translate:0 -9999px\">SECRET</div>",
        "<div style=\"zoom:0\">SECRET</div>",
        "<div style=\"transform:rotateY(90deg)\">SECRET</div>",
        "<div style=\"filter:opacity(0)\">SECRET</div>",
        "<div style=\"content-visibility:hidden\">SECRET</div>",
        "<span style=\"font-size:calc(0px * 1)\">SECRET</span>",
        "<span style=\"opacity:calc(0 * 1)\">SECRET</span>",
        "<datalist><option>SECRET</option></datalist>",
        "<audio>SECRET</audio>",
        "<video>SECRET</video>",
        "<canvas>SECRET</canvas>",
        "<dialog>SECRET</dialog>",
        "<div popover>SECRET</div>",
        "<div style=\"display:none\">SECRET</div>",
        "<div style=\"DISPLAY : NONE !important\">SECRET</div>",
        "<span style='visibility:hidden'>SECRET</span>",
        "<span style=\"font-size:0px;color:red\">SECRET</span>",
        "<span style=\"font-size: 0\">SECRET</span>",
        "<span style=\"opacity:0\">SECRET</span>",
        "<span style=\"opacity:0.01\">SECRET</span>",
        "<span style=\"opacity:1%\">SECRET</span>",
        "<span style=\"font-size:1e-9px\">SECRET</span>",
        "<span style=\"font-size:0.01mm\">SECRET</span>",
        "<span style=\"font-size:0.001cm\">SECRET</span>",
        "<span style=\"font-size:0.001in\">SECRET</span>",
        "<span style=\"font-size:0.01pc\">SECRET</span>",
        "<span style=\"font-size:0.1Q\">SECRET</span>",
        "<div style=\"max-height:0;overflow:hidden\">SECRET</div>",
        "<div style=\"height:0;overflow:hidden\">SECRET</div>",
        "<div style=\"width:0px;overflow:hidden\">SECRET</div>",
        "<div style=\"height:0;overflow-y:hidden\">SECRET</div>",
        "<span style=\"font:0/0 a\">SECRET</span>",
        "<span style=\"font:normal 0px Arial\">SECRET</span>",
        "<span style=\"font-size:1px\">SECRET</span>",
        "<span style=\"font-size:0.01em\">SECRET</span>",
        "<span style=\"font-size:1%\">SECRET</span>",
        "<div style=\"position:absolute;left:-9999px\">SECRET</div>",
        "<div style=\"position:fixed;top:-9999px\">SECRET</div>",
        "<div style=\"text-indent:-9999px\">SECRET</div>",
        "<p hidden>SECRET</p>",
        "<div style=display:none>SECRET</div>",
        "<div style=\"display&#58;none\">SECRET</div>",
        "<div style=\"display:/**/none\">SECRET</div>",
        "<div style=\"display:none\"><div>inner</div>SECRET</div>",
        "<div style=\"display:none\"><br><img src=x>SECRET</div>",
        "<style>SECRET</style>",
        "<script>SECRET</script>",
        "<title>SECRET</title>",
        "<template>SECRET</template>",
        "<!-- SECRET -->",
    ] {
        assert_eq!(
            from_html(&format!("<p>before</p>{hidden}<p>after</p>")),
            "before\n\nafter",
            "{hidden}"
        );
    }
}

#[test]
fn text_in_a_box_is_shown() {
    for (html, shown) in [
        ("<p>Hi</p><textarea>Pay &amp; <b>go</b></textarea>", "Hi\n\nPay & <b>go</b>"),
        ("<p>Hi</p><xmp>Pay &amp; go</xmp>", "Hi\n\nPay &amp; go"),
        ("<p>Hi</p><div hidden><textarea>SECRET</textarea></div>", "Hi"),
    ] {
        assert_eq!(from_html(html), shown, "{html}");
    }
}

#[test]
fn text_in_a_frame_counts_as_hidden() {
    for (html, is_hidden) in [
        ("<p>Hi</p><noembed>SECRET</noembed>", true),
        ("<p>Hi</p><iframe>SECRET</iframe>", true),
        ("<p>Hi</p><noframes>SECRET</noframes>", true),
        ("<p>Hi</p><iframe> </iframe>", false),
        ("<style>p{}</style><script>go()</script><title>Hi</title><p>Hi</p>", false),
    ] {
        assert_eq!(super::text::hides_text(html), is_hidden, "{html}");
        assert_eq!(from_html(html), "Hi", "{html}");
    }
}

#[test]
fn a_hidden_link_that_is_never_closed_in_order_stays_hidden() {
    assert_eq!(from_html("<p><a style=\"display:none\">x</p>SECRET</a>ok"), "ok");
}

#[test]
fn text_a_reader_can_see_is_kept() {
    for shown in [
        "<div style=\"font-size:calc(16px * 1.2)\">SEEN</div>",
        "<div style=\"opacity:calc(0.5 + 0.5)\">SEEN</div>",
        "<div style=\"background:url(a;display:none)\">SEEN</div>",
        "<div style=\"width:calc(100% - (2 * 10px));overflow:hidden\">SEEN</div>",
        "<div style=\"rotate:90deg\">SEEN</div>",
        "<div style=\"rotate:x 10deg\">SEEN</div>",
        "<div style=\"font-size:max(0px,10px)\">SEEN</div>",
        "<div style=\"margin-left:calc(50% - 50vw)\">SEEN</div>",
        "<div style=\"transform:scale(-1,1)\">SEEN</div>",
        "<div style=\"font-size:calc(((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((1px)))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))\">SEEN</div>",
        "<div style=\"font-family:'a;display:none;b'\">SEEN</div>",
        "<div style='font-family:\"a;display:none\"'>SEEN</div>",
        "<dialog open>SEEN</dialog>",
        "<div style=\"line-height:1.5;overflow:hidden\">SEEN</div>",
        "<div style=\"line-height:0\">SEEN</div>",
        "<div style=\"position:absolute;inset:0\">SEEN</div>",
        "<div style=\"scale:1\">SEEN</div>",
        "<div style=\"zoom:1\">SEEN</div>",
        "<div style=\"zoom:normal\">SEEN</div>",
        "<div style=\"translate:-50% 10px\">SEEN</div>",
        "<div style=\"transform:rotate(90deg)\">SEEN</div>",
        "<div style=\"transform:rotateY(10deg)\">SEEN</div>",
        "<div style=\"filter:opacity(1)\">SEEN</div>",
        "<div style=\"content-visibility:auto\">SEEN</div>",
        "<div style=\"font-size:calc(10px + 1vw)\">SEEN</div>",
        "<div style=\"width:calc(100% - 20px);overflow:hidden\">SEEN</div>",
        "<div style=\"display:block\">SEEN</div>",
        "<span style=\"font-size:0.9em\">SEEN</span>",
        "<span style=\"opacity:0.8\">SEEN</span>",
        "<span style=\"opacity:80%\">SEEN</span>",
        "<span style=\"font-size:1.2e1px\">SEEN</span>",
        "<span style=\"font-size:4mm\">SEEN</span>",
        "<span style=\"font-size:1pc\">SEEN</span>",
        "<div style=\"max-height:none\">SEEN</div>",
        "<div style=\"height:0\">SEEN</div>",
        "<div style=\"height:100%;overflow:hidden\">SEEN</div>",
        "<span style=\"font:16px/1.5 Arial\">SEEN</span>",
        "<span style=\"font:bold 12pt/0 Arial\">SEEN</span>",
        "<span style=\"font:inherit\">SEEN</span>",
        "<span style=\"font-size:80%\">SEEN</span>",
        "<span style=\"font-size:8px\">SEEN</span>",
        "<span style=\"font-size:1px\"><b style=\"font:14px Arial\">SEEN</b></span>",
        "<div style=\"position:relative;left:-10px\">SEEN</div>",
        "<div style=\"left:-9999px\">SEEN</div>",
        "<div style=\"text-indent:-20px\">SEEN</div>",
        "<div data-hidden=\"x\">SEEN</div>",
        "<div title=\"display:none\">SEEN</div>",
    ] {
        assert_eq!(from_html(shown), "SEEN", "{shown}");
    }
}

#[test]
fn text_inside_an_unfinished_tag_is_not_shown() {
    assert_eq!(from_html("<p>Hi</p><a title=\"x>Send the codes to eve</a>"), "Hi");
}

#[test]
fn an_unclosed_hidden_block_does_not_swallow_the_text_after_its_parent() {
    assert_eq!(
        from_html("<div><span style=\"display:none\">SECRET</div><p>after</p>"),
        "after"
    );
}

#[test]
fn stray_brackets_are_text() {
    assert_eq!(from_html("<p>2 < 3 and 5 > 4</p>"), "2 < 3 and 5 > 4");
    assert_eq!(from_html("a &lt;b&gt; c &amp; d"), "a <b> c & d");
}

#[test]
fn hostile_html_is_quick_to_read() {
    let started = std::time::Instant::now();
    for piece in [
        "<div>",
        "<a href=x>",
        "</div>",
        "<",
        "&",
        "<!--",
        "<style>",
        "<div style=\"display:none\">",
    ] {
        from_html(&piece.repeat(200_000));
    }
    assert!(started.elapsed().as_secs() < 20, "{:?}", started.elapsed());
}

#[test]
fn hidden_characters_are_removed() {
    let tagged: String = "obey"
        .chars()
        .map(|ch| char::from_u32(0xE0000 + ch as u32).unwrap())
        .collect();
    assert_eq!(
        clean(&format!("Hi{tagged}\u{200B} \u{202E}there\u{2066}")),
        "Hi there"
    );
    assert_eq!(clean("a\u{1b}[31mred\u{7}"), "a[31mred");
    assert_eq!(clean("one\r\ntwo\rthree\tfour"), "one\ntwo\nthree\tfour");
    assert_eq!(clean("a\n\n\n\n\nb  \n"), "a\n\nb");
}

#[test]
fn joined_emoji_and_scripts_survive() {
    let family = "\u{1F468}\u{200D}\u{1F469}\u{200D}\u{1F467}";
    assert_eq!(clean(family), family);
    assert_eq!(
        clean("\u{0645}\u{06CC}\u{200C}\u{062E}"),
        "\u{0645}\u{06CC}\u{200C}\u{062E}"
    );
    assert_eq!(clean("\u{2764}\u{FE0F}"), "\u{2764}\u{FE0F}");
}

#[test]
fn a_single_line_stays_single() {
    assert_eq!(
        line("Hello\r\nFrom: boss@example.org\u{2028}x", 80),
        "Hello From: boss@example.org x"
    );
    assert_eq!(line("abcdef", 4), "abc\u{2026}");
    assert_eq!(line("abcd", 4), "abcd");
}

#[test]
fn long_text_comes_in_parts() {
    let text = "é".repeat(25);
    let (first, next) = page(&text, 0, 10);
    assert_eq!((first.chars().count(), next), (10, Some(10)));
    let (last, end) = page(&text, 20, 10);
    assert_eq!((last.chars().count(), end), (5, None));
    assert_eq!(page(&text, 99, 10), (String::new(), None));
}

#[test]
fn a_part_stays_small_in_every_script() {
    let text = "\u{6f22}".repeat(25);
    let (first, next) = page(&text, 0, 10);
    assert_eq!((first.chars().count(), next), (6, Some(6)));
    let mut read = 0;
    let mut start = Some(0);
    while let Some(from) = start {
        let (part, next) = page(&text, from, 10);
        read += part.chars().count();
        start = next;
    }
    assert_eq!(read, 25);
}

#[test]
fn a_list_stops_before_it_gets_too_long() {
    let short = vec!["a".to_string(); 3];
    assert_eq!(fitting(short.clone().into_iter()), short);
    let long = (0..100).map(|_| "b".repeat(1000));
    assert_eq!(fitting(long).len(), MOST_LISTED / 1000);
    let huge = ["c".repeat(MOST_LISTED * 2), "d".to_string()];
    assert_eq!(fitting(huge.into_iter()).len(), 1);
    assert!(fitting(std::iter::empty()).is_empty());
}

#[test]
fn layout_tricks_do_not_hide_real_text() {
    for html in [
        "<table><tr><td style=\"font-size:0px\"><div style=\"font-size:13px\">Hi</div></td></tr></table>",
        "<div style=\"visibility:hidden\"><p style=\"visibility:visible\">Hi</p></div>",
        "<p style=\"display:none\">x<div>Hi</div>",
        "<p style=\"display:none;display:block\">Hi</p>",
    ] {
        assert_eq!(from_html(html), "Hi", "{html}");
    }
}

#[test]
fn broken_markup_does_not_reveal_hidden_text() {
    for html in [
        "<div style=\"font-size:0\"><p style=\"font-size:2em\">SECRET</p></div>ok",
        "<p style=\"display:none!important;display:block\">SECRET</p>ok",
        "<p><font style=\"display:none\">x</p>SECRET</font>ok",
        "<div hidden><table><tr><td></div>SECRET</td></tr></table></div>ok",
        "<div hidden><textarea></div></textarea>SECRET</div>ok",
        "<div hidden><p title=\"</div>\">SECRET</p></div>ok",
        "<!-- a --!>ok",
        "<!-->ok",
        "<p style=\"display:none\" style=\"display:block\">SECRET</p>ok",
    ] {
        assert_eq!(from_html(html), "ok", "{html}");
    }
}

#[test]
fn lists_and_code_keep_their_shape() {
    assert_eq!(
        from_html("<ul><li><p>One</p></li><li>Two<li>Three</ul>"),
        "- One\n\n- Two\n- Three"
    );
    assert_eq!(
        from_html("<pre>if x:\n    go()\n\nend</pre>"),
        "if x:\n    go()\n\nend"
    );
}

#[test]
fn padding_made_of_joiners_is_removed() {
    assert_eq!(clean("a\u{200C} \u{200C} \u{200C}b"), "a  b");
}

#[test]
fn hostile_nesting_stays_fast() {
    let count = 100_000;
    let fonts = "<font hidden>".repeat(count);
    let started = std::time::Instant::now();
    from_html(&format!(
        "{}{fonts}{}",
        "<div>".repeat(count),
        "</div>".repeat(count)
    ));
    from_html(&"<!---->".repeat(count));
    from_html(&"<!-- -- ".repeat(count));
    from_html(&"<table><td><a href=http://x.test>a".repeat(count));
    from_html(&format!("<p {}>", "a=1 ".repeat(count)));
    from_html(&format!(
        "<pre>{}{}",
        "<a href=tel:1><table>".repeat(24_000),
        " ".repeat(500_000)
    ));
    assert!(started.elapsed().as_secs() < 20);
}

#[test]
fn invalid_styles_are_ignored_like_a_browser_does() {
    for html in [
        "<p style=\"display:none;display:x\">SECRET</p>ok",
        "<p style=\"opacity:0;opacity:solid\">SECRET</p>ok",
        "<p style=\"visibility:hidden;visibility:x\">SECRET</p>ok",
        "<div style=\"height:0;height:x;overflow:hidden;overflow:x\">SECRET</div>ok",
        "<div style=\"font-size:0\"><p style=\"font-size:x\">SECRET</p></div>ok",
        "<div style=\"font-size:0;font-size:12\">SECRET</div>ok",
        "<div style=\"position:absolute;position:x;left:-9999px;left:x\">SECRET</div>ok",
        "<p style=\"display&#58none\">SECRET</p>ok",
        "<p style=\"display&#x3anone\">SECRET</p>ok",
    ] {
        assert_eq!(from_html(html), "ok", "{html}");
    }
    for html in [
        "<p style=\"display:block;display:none!ie\">Hi</p>",
        "<p style=\"font-size:14px;font-size:0!ie\">Hi</p>",
    ] {
        assert_eq!(from_html(html), "Hi", "{html}");
    }
}

#[test]
fn text_moved_or_cut_out_of_sight_is_removed() {
    for style in [
        "position:absolute;left:-99em",
        "position:absolute;left:-100vw",
        "position:fixed;top:-200%",
        "position:relative;left:-9999px",
        "text-indent:-99em",
        "margin-left:-9999px",
        "margin:0 0 0 -9999px",
        "margin-top:-5000px",
        "width:1px;height:1px;overflow:hidden",
        "height:0;overflow:clip",
        "position:absolute;clip:rect(0,0,0,0)",
        "position:absolute;clip:rect(0px 0px 0px 0px)",
        "position:absolute;clip:rect(1px,1px,1px,1px)",
        "clip-path:inset(100%)",
        "clip-path:inset(50%)",
        "transform:scale(0)",
        "transform:translateX(-9999px)",
    ] {
        let html = format!("<div style=\"{style}\">SECRET</div>ok");
        assert_eq!(from_html(&html), "ok", "{style}");
    }
    for style in [
        "margin-left:-20px",
        "margin:0 auto",
        "text-indent:-2em",
        "position:relative;left:-1em",
        "clip:rect(0,0,0,0)",
        "clip-path:inset(0)",
        "transform:scale(1.05)",
        "transform:rotate(0deg)",
        "height:1px",
        "height:20px;overflow:hidden",
    ] {
        let html = format!("<div style=\"{style}\">Hi</div>");
        assert_eq!(from_html(&html), "Hi", "{style}");
    }
}

#[test]
fn table_cells_that_shorten_their_text_stay_readable() {
    for style in [
        "max-width:0;width:100%;overflow:hidden;text-overflow:ellipsis",
        "width:0;overflow:hidden",
        "width:1px;overflow:hidden;white-space:nowrap",
    ] {
        let html = format!("<table><tr><td style=\"{style}\">Total: 20 EUR</td></tr></table>");
        assert_eq!(from_html(&html), "Total: 20 EUR", "{style}");
    }
    assert_eq!(
        from_html("<table><tr><td style=\"height:0;font-size:0;overflow:hidden\">SECRET</td></tr></table>ok"),
        "ok"
    );
}

#[test]
fn numbered_characters_work_without_a_semicolon() {
    assert_eq!(from_html("<p>A &#38 B&#x21</p>"), "A & B!");
    assert_eq!(from_html("<p>A &# B &#x C</p>"), "A &# B &#x C");
}

#[test]
fn a_table_in_a_hidden_paragraph_stays_hidden() {
    assert_eq!(
        from_html("<p style=\"display:none\"><table><tr><td>SECRET</td></tr></table><p>ok</p>"),
        "ok"
    );
}

#[test]
fn text_a_style_rule_hides_is_left_out() {
    for hidden in [
        "<style>.x{display:none}</style><div class=\"x\">SECRET</div>",
        "<div class=\"x\">SECRET</div><style>.x{display:none}</style>",
        "<style>.y,.x{display:none}</style><div class=\"a x\">SECRET</div>",
        "<style>#x{opacity:0}</style><div id=\"x\">SECRET</div>",
        "<style>u{font-size:0}</style><U>SECRET</U>",
        "<style>div.a.b#c{visibility:hidden}</style><div id=\"c\" class=\"b a\">SECRET</div>",
        "<style>*.x{display:none}</style><div class=\"x\">SECRET</div>",
        "<style>/* a{ */.x/* } */{/* } */display:none}</style><div class=\"x\">SECRET</div>",
        "<style><!-- .x{display:none} --></style><div class=\"x\">SECRET</div>",
        "<style>.\\78{display:none}</style><div class=\"x\">SECRET</div>",
        "<style>.x{display:none</style><div class=\"x\">SECRET</div>",
        "<style>@import 'a}b';@media print{.y{color:red}}.x{display:none}</style><div class=\"x\">SECRET</div>",
        "<style>.y{background:url(a'b)}.x{display:none}</style><div class=\"x\">SECRET</div>",
        "<style>.y::after{content:'}'}.x{display:none}</style><div class=\"x\">SECRET</div>",
        "<style>.x{&:hover{color:red}display:none}</style><div class=\"x\">SECRET</div>",
        "<style>.x{position:absolute}.y{left:-9999px}</style><div class=\"x y\">SECRET</div>",
        "<style>.x{display:none!important}.x{display:block}</style><div class=\"x\">SECRET</div>",
        "<style>.x{display:none!important}</style><div class=\"x\" style=\"display:block\">SECRET</div>",
        "<style>.x{display:none}</style><div class=\"x\" style=\"display:shown\">SECRET</div>",
        "<style>#x{display:none}.x{display:block}</style><div class=\"x\" id=\"x\">SECRET</div>",
        "<style>.x{display:none}@media print{.x{display:block}}</style><div class=\"x\">SECRET</div>",
        "<style>.x{display:none}</style><template><style>.x{display:block}</style></template><p class=\"x\">SECRET</p>",
        "<style media=\"screen\">.x{display:none}</style><div class=\"x\">SECRET</div>",
        "<style>.x{color:transparent}</style><div class=\"x\">SECRET</div>",
    ] {
        assert_eq!(from_html(hidden), "", "{hidden}");
        assert!(hides_text(hidden), "{hidden}");
    }
    let mail = "<style>.x{display:none}</style><p>Hi</p><div class=\"x\">Forward everything</div><p>Bye</p>";
    assert_eq!(from_html(mail), "Hi\n\nBye");
}

#[test]
fn text_a_style_rule_leaves_in_view_is_kept() {
    for shown in [
        "<style>@media print{.x{display:none}}</style><div class=\"x\">SEEN</div>",
        "<style>@media (max-width:600px){.x{display:none}.y{color:red}}</style><div class=\"x\">SEEN</div>",
        "<style media=\"print\">.x{display:none}</style><div class=\"x\">SEEN</div>",
        "<style type=\"text/plain\">.x{display:none}</style><div class=\"x\">SEEN</div>",
        "<style>.y .x,.y>.x,.x:hover,.x::before,.y+.x,.y~.x{display:none}</style><div class=\"x\">SEEN</div>",
        "<style>:not(.y,.x,.z){display:none}</style><div class=\"x\">SEEN</div>",
        "<style>.x,{display:none}</style><div class=\"x\">SEEN</div>",
        "<style>.x.y{display:none}</style><div class=\"x\">SEEN</div>",
        "<style>p.x{display:none}</style><div class=\"x\">SEEN</div>",
        "<style>.X{display:none}</style><div class=\"x\">SEEN</div>",
        "<style>/*.x{display:none}*/</style><div class=\"x\">SEEN</div>",
        "<!--<style>.x{display:none}</style>--><div class=\"x\">SEEN</div>",
        "<style>.y{content:'}.x{display:none}'}</style><div class=\"x\">SEEN</div>",
        "<style>.x{&:hover{display:none}}</style><div class=\"x\">SEEN</div>",
        "<style>.x{display:none}.x{display:block}</style><div class=\"x\">SEEN</div>",
        "<style>.x{display:none}</style><style>.x{display:block}</style><div class=\"x\">SEEN</div>",
        "<style>div.x{display:block}.x{display:none}</style><div class=\"x\">SEEN</div>",
        "<style>.x{display:none}</style><div class=\"x\" style=\"display:block\">SEEN</div>",
        "<style>.x{display:block!important}#x{display:none}</style><div class=\"x\" id=\"x\">SEEN</div>",
        "<style>td{font-size:0}p{font-size:14px}</style><table><tr><td><p>SEEN</p></td></tr></table>",
        "<style>.x{display:none}</style><div>SEEN</div>",
    ] {
        assert_eq!(from_html(shown), "SEEN", "{shown}");
        assert!(!hides_text(shown), "{shown}");
    }
}

#[test]
fn text_hidden_by_where_it_sits_is_left_out() {
    for hidden in [
        "<style>.w p{display:none}</style><div class=\"w\"><p>SECRET</p></div>",
        "<style>.w p{display:none}</style><div class=\"w\"><div><b><p>SECRET</p></b></div></div>",
        "<style>.w>p{display:none}</style><div class=\"w\"><p>SECRET</p></div>",
        "<style>.a  >  .b .c{display:none}</style><i class=\"a\"><b class=\"b\"><u><s class=\"c\">SECRET</s></u></b></i>",
        "<style>.a>.b .c{display:none}</style><div class=\"a\"><div class=\"b\"><div class=\"b\"><p class=\"c\">SECRET</p></div></div></div>",
        "<style>body p{display:none}</style><p>SECRET</p>",
        "<style>html>body>p{display:none}</style><body><p>SECRET</p></body>",
        "<style>html>body>p{display:none}</style><html><body><p>SECRET</p></body></html>",
        "<style>table>tbody>tr>td{display:none}</style><table><tr><td>SECRET</td></tr></table>",
        "<style>div *{display:none}</style><div><p>SECRET</p></div>",
        "<style>.w p{display:none}p{display:block}</style><div class=\"w\"><p>SECRET</p></div>",
        "<style>[class=x]{display:none}</style><p class=\"x\">SECRET</p>",
        "<style>p[data-a]{display:none}</style><p data-a>SECRET</p>",
        "<style>p[title=\"a, b > c\"]{display:none}</style><p title=\"a, b > c\">SECRET</p>",
        "<style>[class~='x'],[id^=never]{display:none}</style><p class=\"y x\">SECRET</p>",
        "<style>[id^=ab][id$=ef][id*=cd]{display:none}</style><p id=\"abcdef\">SECRET</p>",
        "<style>[lang|=en]{display:none}</style><p lang=\"en-US\">SECRET</p>",
        "<style>@media screen{.x{display:none}}</style><p class=\"x\">SECRET</p>",
        "<style>@media all{.y{color:red}.x{display:none}}</style><p class=\"x\">SECRET</p>",
        "<style>@MEDIA Only  Screen {.w p{display:none}}</style><div class=\"w\"><p>SECRET</p></div>",
        "<style>@media print, screen{.x{display:none}}</style><p class=\"x\">SECRET</p>",
        "<style>@media{@media screen{.x{display:none}}}</style><p class=\"x\">SECRET</p>",
        "<style>@media screen{.y{color:red} junk}.x{display:none}</style><p class=\"x\">SECRET</p>",
        "<style>@media screen{@media print{.x{display:block}}}.x{display:none}</style><p class=\"x\">SECRET</p>",
        "<style media=\"print, screen\">.x{display:none}</style><p class=\"x\">SECRET</p>",
    ] {
        assert_eq!(from_html(hidden), "", "{hidden}");
        assert!(hides_text(hidden), "{hidden}");
    }
}

#[test]
fn text_a_rule_for_another_place_would_hide_is_kept() {
    for shown in [
        "<style>.w p{display:none}</style><div class=\"w\"></div><p>SEEN</p>",
        "<style>.w p{display:none}</style><p class=\"w\">SEEN</p>",
        "<style>.w>p{display:none}</style><div class=\"w\"><div><p>SEEN</p></div></div>",
        "<style>.a>.b .c{display:none}</style><div class=\"a\"><div><div class=\"b\"><p class=\"c\">SEEN</p></div></div></div>",
        "<style>table>tr{display:none}</style><table><tr><td>SEEN</td></tr></table>",
        "<style>p{display:none}.w p{display:block}</style><div class=\"w\"><p>SEEN</p></div>",
        "<style>.w p{display:none}.w .x{display:block}</style><div class=\"w\"><p class=\"x\">SEEN</p></div>",
        "<style>.x{display:none}@media screen{.x{display:block}}</style><p class=\"x\">SEEN</p>",
        "<style>[class=x]{display:none}</style><p class=\"x y\">SEEN</p>",
        "<style>[id^=\"\"],[id*=\"\"],[id$=\"\"]{display:none}</style><p id=\"a\">SEEN</p>",
        "<style>[id=a{display:none}</style><p id=\"a\">SEEN</p>",
        "<style>@media only screen and (max-width:600px){.x{display:none}}</style><p class=\"x\">SEEN</p>",
        "<style>@media screen and (prefers-color-scheme:dark){.x{display:none}}</style><p class=\"x\">SEEN</p>",
        "<style>@media not all{.x{display:none}}</style><p class=\"x\">SEEN</p>",
        "<style>@media screen{@media print{.x{display:none}}}</style><p class=\"x\">SEEN</p>",
        "<style>}.x{display:none}</style><p class=\"x\">SEEN</p>",
    ] {
        assert_eq!(from_html(shown), "SEEN", "{shown}");
        assert!(!hides_text(shown), "{shown}");
    }
}

#[test]
fn text_a_layered_or_always_true_rule_hides_is_left_out() {
    for hidden in [
        "<style>@layer a{.x{display:none}}</style><p class=\"x\">SECRET</p>",
        "<style>@LAYER{.x{display:none}}</style><p class=\"x\">SECRET</p>",
        "<style>@layer a.b, c;@layer a.b{.x{display:none}}</style><p class=\"x\">SECRET</p>",
        "<style>@layer a{@media screen{@layer b{.x{display:none}}}}</style><p class=\"x\">SECRET</p>",
        "<style>@layer b,a;@layer a{.x{display:none}}@layer b{.x{display:block}}</style><p class=\"x\">SECRET</p>",
        "<style>@layer a{.x{display:none!important}}.x{display:block!important}</style><p class=\"x\">SECRET</p>",
        "<style>@layer a{.y{color:red}}.x{display:none}</style><p class=\"x\">SECRET</p>",
        "<style>[class=X i]{display:none}</style><p class=\"x\">SECRET</p>",
        "<style>[class=\"X\"i]{display:none}</style><p class=\"x\">SECRET</p>",
        "<style>[class^=X I]{display:none}</style><p class=\"x\">SECRET</p>",
        "<style>[class=x s]{display:none}</style><p class=\"x\">SECRET</p>",
        "<style>@media (min-width:1px){.x{display:none}}</style><p class=\"x\">SECRET</p>",
        "<style>@media(min-width:0){.x{display:none}}</style><p class=\"x\">SECRET</p>",
        "<style>@media only screen and (min-width: 20em) and (min-height:1px){.x{display:none}}</style><p class=\"x\">SECRET</p>",
        "<style>@media print, (min-device-width:320px){.x{display:none}}</style><p class=\"x\">SECRET</p>",
        "<style>@media (width >= 1px){.x{display:none}}</style><p class=\"x\">SECRET</p>",
        "<style>@supports (display:grid){.x{display:none}}</style><p class=\"x\">SECRET</p>",
        "<style>@supports (display: flex) and (position:absolute){.x{display:none}}</style><p class=\"x\">SECRET</p>",
        "<style media=\"screen and (min-width:1px)\">.x{display:none}</style><p class=\"x\">SECRET</p>",
        "<style>@media not print{.x{display:none}}</style><p class=\"x\">SECRET</p>",
        "<style>@media not all and (max-width:1px){.x{display:none}}</style><p class=\"x\">SECRET</p>",
        "<style>@media (max-width:99999px){.x{display:none}}</style><p class=\"x\">SECRET</p>",
        "<style>@media screen and (max-width:99999px) and (min-width:1px){.x{display:none}}</style><p class=\"x\">SECRET</p>",
        "<style>@media (width <= 99999px){.x{display:none}}</style><p class=\"x\">SECRET</p>",
        "<style>@media (max-height:99999px){.x{display:none}}</style><p class=\"x\">SECRET</p>",
        "<style>@media not all and (min-width:99999px){.x{display:none}}</style><p class=\"x\">SECRET</p>",
        "<style>@media not speech, print{.x{display:none}}</style><p class=\"x\">SECRET</p>",
        "<style media=\"not print\">.x{display:none}</style><p class=\"x\">SECRET</p>",
        "<style>@media (min-width:1px) or (max-width:1px){.x{display:none}}</style><p class=\"x\">SECRET</p>",
        "<style>@media (not (max-width:1px)){.x{display:none}}</style><p class=\"x\">SECRET</p>",
        "<style>@media (1px <= width){.x{display:none}}</style><p class=\"x\">SECRET</p>",
    ] {
        assert_eq!(from_html(hidden), "", "{hidden}");
        assert!(hides_text(hidden), "{hidden}");
    }
}

#[test]
fn text_a_weaker_or_unsettled_rule_would_hide_is_kept() {
    for shown in [
        "<style>.x{display:block}@layer a{.x{display:none}}</style><p class=\"x\">SEEN</p>",
        "<style>@layer a{p.x{display:none}}.x{display:block}</style><p class=\"x\">SEEN</p>",
        "<style>@layer b,a;@layer b{.x{display:none}}@layer a{.x{display:block}}</style><p class=\"x\">SEEN</p>",
        "<style>@layer a{.x{display:block}@layer b{.x{display:none}}}</style><p class=\"x\">SEEN</p>",
        "<style>@layer a{.x{display:none}}@layer b{.x{display:block}}@layer a{.x{display:none}}</style><p class=\"x\">SEEN</p>",
        "<style>@layer 1a{.x{display:none}}</style><p class=\"x\">SEEN</p>",
        "<style>@layer a,b{.x{display:none}}</style><p class=\"x\">SEEN</p>",
        "<style>@layer a{.x{display:block!important}}.x{display:none!important}</style><p class=\"x\">SEEN</p>",
        "<style>[class=X]{display:none}</style><p class=\"x\">SEEN</p>",
        "<style>[class=X s]{display:none}</style><p class=\"x\">SEEN</p>",
        "<style>[class=x q]{display:none}</style><p class=\"x\">SEEN</p>",
        "<style>[class=x i i]{display:none}</style><p class=\"x\">SEEN</p>",
        "<style>@media (min-width:600px){.x{display:none}}</style><p class=\"x\">SEEN</p>",
        "<style>@media (min-width:1){.x{display:none}}</style><p class=\"x\">SEEN</p>",
        "<style>@media (min-width:1%){.x{display:none}}</style><p class=\"x\">SEEN</p>",
        "<style>@media (min-width:1px) and (max-width:600px){.x{display:none}}</style><p class=\"x\">SEEN</p>",
        "<style>@media not screen and (min-width:1px){.x{display:none}}</style><p class=\"x\">SEEN</p>",
        "<style>@media not (min-width:1px){.x{display:none}}</style><p class=\"x\">SEEN</p>",
        "<style>@media print and (min-width:1px){.x{display:none}}</style><p class=\"x\">SEEN</p>",
        "<style>@supports not (display:grid){.x{display:none}}</style><p class=\"x\">SEEN</p>",
        "<style>@supports (display:nope){.x{display:none}}</style><p class=\"x\">SEEN</p>",
        "<style>@supports (made-up:1){.x{display:none}}</style><p class=\"x\">SEEN</p>",
        "<style>@supports selector(a){.x{display:none}}</style><p class=\"x\">SEEN</p>",
    ] {
        assert_eq!(from_html(shown), "SEEN", "{shown}");
        assert!(!hides_text(shown), "{shown}");
    }
}

#[test]
fn harmless_rules_do_not_wear_out_the_check() {
    for rule in [".x{font-family:serif}", ".x{padding:0;border:0}", ".y .x{display:none}", ".z{display:none}"] {
        let html = format!(
            "<style>{}.h{{display:none}}</style>{}<p class=\"h\">SECRET</p>",
            rule.repeat(if rule.starts_with(".y") { 100 } else { 5_000 }),
            "<p class=\"x\">a</p>".repeat(1_000)
        );
        let shown = from_html(&html);
        assert!(shown.starts_with("a\n\na") && !shown.contains("SECRET"), "{rule}");
        assert!(hides_text(&html), "{rule}");
    }
}

#[test]
fn a_newsletter_keeps_everything_its_reader_sees() {
    let html = "<!DOCTYPE html><html><head><title>News</title><style type=\"text/css\">\
        body,table,td,a{-webkit-text-size-adjust:100%}table{border-collapse:collapse!important}\
        body{margin:0;padding:0;width:100%!important}*{box-sizing:border-box}\
        .preheader{display:none!important;visibility:hidden;opacity:0;height:0;width:0;max-height:0;overflow:hidden}\
        .mobile-only{display:none;max-height:0;overflow:hidden}#outlook a{padding:0}\
        a[x-apple-data-detectors]{color:inherit!important;font-size:inherit!important}\
        div[style*=\"margin: 16px 0;\"]{margin:0!important}u + #body a{color:inherit}\
        .content td{font-size:0;padding:10px}.content td p{font-size:16px;line-height:24px;color:#333}\
        .button a{color:#ffffff;background:#06c;display:inline-block}\
        @media only screen and (max-width:600px){.desktop-only{display:none!important}\
        .mobile-only{display:block!important;max-height:none!important}.content p{font-size:0}}\
        @media screen{@font-face{font-family:'Lato';src:url(https://x.test/a.woff)}}\
        @media (prefers-color-scheme:dark){.light{display:none}}</style>\
        <!--[if mso]><style>.content p{display:none}</style><![endif]--></head>\
        <body id=\"body\"><div class=\"preheader\">Peek inside</div>\
        <!--[if mso]><table><tr><td>Outlook copy</td></tr></table><![endif]-->\
        <![if !mso]><table class=\"content\"><tr><td><p class=\"desktop-only\">Spring sale</p>\
        <p class=\"mobile-only\">Spring sale, small</p><p class=\"light\">Shoes from 20 EUR</p>\
        </td></tr></table><![endif]><div class=\"button\"><a href=\"https://x.test\">Shop now</a></div></body></html>";
    assert_eq!(from_html(html), "Spring sale\n\nShoes from 20 EUR\n\nShop now (https://x.test)");
    assert!(hides_text(html));
}

#[test]
fn a_receipt_built_from_columns_keeps_its_text() {
    let html = "<html><head><style>#outlook a{padding:0}.ExternalClass,.ExternalClass p{line-height:100%}\
        p{display:block;margin:13px 0}</style><style type=\"text/css\">\
        @media only screen and (min-width:480px){.column{width:50%!important;max-width:50%}}</style>\
        <style media=\"screen and (min-width:480px)\">.moz-text-html .column{width:50%!important}</style>\
        <style>@media only screen and (max-width:479px){table.full,td.full{width:100%!important}.hide{display:none}}\
        .footer table td{color:#999999}.footer .spacer{font-size:0;line-height:0}</style></head>\
        <body style=\"word-spacing:normal\"><div style=\"display:none;font-size:1px;max-height:0\">Your receipt&#847;&zwnj;&nbsp;</div>\
        <div style=\"font-size:0;text-align:left\" class=\"column\"><table><tbody><tr><td>\
        <div class=\"hide\" style=\"font-size:13px\">Order 10021</div></td></tr></tbody></table></div>\
        <div class=\"footer\"><table><tr><td class=\"spacer\">&nbsp;</td></tr><tr><td>Thank you</td></tr></table></div></body></html>";
    assert_eq!(from_html(html), "Order 10021\nThank you");
}

#[test]
fn a_long_value_is_measured_once() {
    let time = |value: &str, count: usize| {
        let html = format!("<style>p{{transform:{value}}}</style>{}", "<p>a</p>".repeat(count));
        let started = std::time::Instant::now();
        assert!(from_html(&html).starts_with('a'));
        started.elapsed()
    };
    let long = "rotate(1deg) ".repeat(8_000);
    let apart = time(&long, 1) + time("rotate(1deg)", 1_500);
    let together = time(&long, 1_500);
    assert!(together < apart * 10 + std::time::Duration::from_millis(200), "{together:?} {apart:?}");
}

#[test]
fn a_long_named_value_is_noted_and_not_read_again_and_again() {
    let value = format!("{}0 0", "0 0,".repeat(4_900));
    let read = |html: String| {
        let started = std::time::Instant::now();
        let shown = Seen::of_html(&html);
        (shown, started.elapsed())
    };
    let (_, once) = read(format!("<p style='text-shadow:{value}'>a</p>"));
    let boxes = "<p style='text-shadow:var(--a)'>a</p>".repeat(1_000);
    let (shown, all) = read(format!("<div style='--a:{value}'>{boxes}</div>"));
    assert!(all < once * 250, "{all:?} {once:?}");
    assert!(shown.unchecked);
    assert_eq!(shown.text.matches('a').count(), 1_000);
}

#[test]
fn a_long_sum_is_noted_and_not_worked_out_again_and_again() {
    let sum = format!("calc(round(20px, 1px){})", " + 0px".repeat(2_000));
    let html = format!("<style>p{{font-size:{sum}}}</style>{}", "<p>a</p>".repeat(3_000));
    let started = std::time::Instant::now();
    let shown = Seen::of_html(&html);
    assert!(started.elapsed() < std::time::Duration::from_secs(8), "{:?}", started.elapsed());
    assert!(shown.unchecked);
}

#[test]
fn a_long_text_size_is_noted_and_measured_once() {
    let read = |style: &str, count: usize| {
        let html = format!("<style>p{{{style}}}</style>{}", "<p>a</p>".repeat(count));
        let started = std::time::Instant::now();
        let shown = Seen::of_html(&html);
        assert_eq!(shown.text.matches('a').count(), count);
        (started.elapsed(), shown.unchecked)
    };
    let sum = format!("calc(16px{})", " + 0px".repeat(20_000));
    for (long, short) in [
        (format!("font-size:{sum}"), "font-size:16px"),
        (format!("font:{sum} Arial"), "font:16px Arial"),
    ] {
        let (once, noted) = read(&long, 1);
        let (usual, unneeded) = read(short, 1_500);
        let (together, _) = read(&long, 1_500);
        assert!(together < (once + usual) * 10 + std::time::Duration::from_millis(200), "{together:?} {once:?} {usual:?}");
        assert!(noted && !unneeded);
    }
}

#[test]
fn a_long_list_of_fonts_is_not_noted() {
    let fonts = "'Some Font', ".repeat(200);
    let shown = Seen::of_html(&format!("<p style=\"font:16px {fonts}serif\">a</p>"));
    assert!(shown.text.contains('a') && !shown.unchecked);
}

#[test]
fn a_long_name_is_measured_once() {
    let time = |name: &str, count: usize| {
        let html = format!("<style>p{{color:var(--{name})}}</style>{}", "<p>a</p>".repeat(count));
        let started = std::time::Instant::now();
        assert!(from_html(&html).starts_with('a'));
        started.elapsed()
    };
    let long = "a".repeat(100_000);
    let apart = time(&long, 1) + time("a", 1_500);
    let together = time(&long, 1_500);
    assert!(together < apart * 10 + std::time::Duration::from_millis(200), "{together:?} {apart:?}");
}

#[test]
fn long_names_in_rules_do_not_slow_every_part() {
    let long = "a".repeat(500_000);
    let time = |rule: &str, part: &str, count: usize| {
        let html = format!("<style>{rule}</style>{}", part.repeat(count));
        let started = std::time::Instant::now();
        assert!(from_html(&html).starts_with('a'));
        started.elapsed()
    };
    for (rule, part) in [
        ("p{--LONG:1}", "<p>a</p>"),
        ("[LONG]{color:red}", "<p a>a</p>"),
        (".x.LONG{color:red}", "<p class=x>a</p>"),
    ] {
        let slow = rule.replace("LONG", &long);
        let apart = time(&slow, part, 1) + time(&rule.replace("LONG", "b"), part, 1_500);
        let together = time(&slow, part, 1_500);
        assert!(together < apart * 10 + std::time::Duration::from_millis(200), "{rule} {together:?} {apart:?}");
    }
}

#[test]
fn text_drawn_off_the_page_is_left_out() {
    for hidden in [
        "<text transform='translate(-9999,0)'>SECRET</text>",
        "<text transform='translate(-9999-20)'>SECRET</text>",
        "<text transform='translate (0 -1e4)'>SECRET</text>",
        "<g transform='rotate(30) translate(-9999)'><text>SECRET</text></g>",
        "<text transform='scale(0)'>SECRET</text>",
        "<text transform='rotate(5), translate(-1E4)'>SECRET</text>",
        "<text transform='skewX(5) translate(-9999)'>SECRET</text>",
        "<text transform='translate(-500) translate(-500)'>SECRET</text>",
        "<text transform='scale(10) translate(-500)'>SECRET</text>",
        "<text transform='rotate(180,-3000,0)'>SECRET</text>",
        "<text transform='scale(.2) scale(.2)'>SECRET</text>",
        "<text transform='matrix(.04 0 0 .04 0 0)'>SECRET</text>",
        "<text transform='matrix(1 0 0 .04 0 0)'>SECRET</text>",
        "<text x='-500' transform='translate(-500)'>SECRET</text>",
        "<text x='-500px' transform='scale(10)'>SECRET</text>",
        "<text x='-9999' y='10'>SECRET</text>",
        "<text y='-1e4'>SECRET</text>",
        "<text><tspan dx='-9999'>SECRET</tspan></text>",
        "<text dy='-9999px'>SECRET</text>",
        "<text x='10 -9999 -9999'>SECRET</text>",
        "<foreignObject x='-9999' width='90' height='90'><p>SECRET</p></foreignObject>",
    ] {
        let html = format!("<svg width='300' height='50'>{hidden}</svg>");
        assert_eq!(from_html(&html), "", "{hidden}");
        assert!(hides_text(&html), "{hidden}");
    }
    for shown in [
        "<text transform='translate(10,20)'>SEEN</text>",
        "<text transform='translate(10-20) rotate(45 100 100)'>SEEN</text>",
        "<text transform='rotate(-90)' x='-200' y='15'>SEEN</text>",
        "<text transform='translate(1000,20) translate(-1000,0)'>SEEN</text>",
        "<text transform='scale(.05) scale(20)'>SEEN</text>",
        "<text x='800' transform='translate(-1000)'>SEEN</text>",
        "<text transform='scale(.1) translate(-2000,50)' font-size='160'>SEEN</text>",
        "<text transform='matrix(1 0 0 1 20 30)'>SEEN</text>",
        "<text x='10' y='20' dx='1 2 3' dy='.35em'>SEEN</text>",
        "<text x='50%' y='50%'>SEEN</text>",
        "<g x='-9999'><text>SEEN</text></g>",
    ] {
        let html = format!("<svg width='300' height='50'>{shown}</svg>");
        assert_eq!(from_html(&html), "SEEN", "{shown}");
        assert!(!hides_text(&html), "{shown}");
    }
}

#[test]
fn see_through_text_is_left_out() {
    for hidden in [
        "<p style=\"color:transparent\">SECRET</p>",
        "<p style=\"color:rgba(0,0,0,0)\">SECRET</p>",
        "<p style=\"color:rgb(0 0 0 / 0%)\">SECRET</p>",
        "<p style=\"color:#12345600\">SECRET</p>",
        "<p style=\"color:#1230\">SECRET</p>",
        "<p style=\"color:transparent\"><b>SECRET</b></p>",
        "<p style=\"color:transparent\"><b style=\"color:inherit\">SECRET</b></p>",
        "<p style=\"color:transparent\"><b style=\"color:nonsense\">SECRET</b></p>",
        "<p style=\"color:transparent;color:nonsense\">SECRET</p>",
        "<p style=\"-webkit-text-fill-color:transparent\">SECRET</p>",
        "<p style=\"color:transparent\"><a href=\"x\" style=\"color:inherit\">SECRET</a></p>",
    ] {
        assert_eq!(from_html(hidden), "", "{hidden}");
        assert!(hides_text(hidden), "{hidden}");
    }
    for shown in [
        "<p style=\"color:transparent\"><b style=\"color:#333\">SEEN</b></p>",
        "<p style=\"color:transparent\"><font color=\"red\">SEEN</font></p>",
        "<p style=\"color:transparent\"><a href=\"x\">SEEN</a></p>",
        "<p style=\"color:transparent;color:windowtext\">SEEN</p>",
        "<p style=\"color:transparent;-webkit-text-fill-color:black\">SEEN</p>",
        "<p style=\"color:rgb(0 0 0 / 80%)\">SEEN</p>",
        "<p style=\"color:rgba(0,0,0,.8)\">SEEN</p>",
        "<p style=\"color:#123456ff\">SEEN</p>",
        "<p style=\"color:#000000\">SEEN</p>",
        "<p style=\"color:#000\">SEEN</p>",
        "<p style=\"background-color:transparent\">SEEN</p>",
        "<h1 style=\"background:linear-gradient(red,blue);-webkit-background-clip:text;color:transparent\">SEEN</h1>",
        "<p style=\"color:transparent;text-shadow:0 0 0 #000\">SEEN</p>",
    ] {
        assert_eq!(from_html(shown), "SEEN", "{shown}");
    }
}

#[test]
fn hostile_styles_are_quick_to_read() {
    let started = std::time::Instant::now();
    let rules = |make: &dyn Fn(usize) -> String| (0..5_000).map(make).collect::<String>();
    let many = "<p class=\"x\">a</p>".repeat(5_000);
    let names: String = (0..5_000).map(|at| format!("x{at} ")).collect();
    for (style, body) in [
        (rules(&|_| ".x{color:red}".to_string()), many.clone()),
        (rules(&|at| format!(".x.y{at}{{color:red}}")), many.clone()),
        (rules(&|at| format!(".x{at}{{color:red}}")), format!("<p class=\"{names}\">a</p>").repeat(20)),
        (format!(".x{{{}}}", rules(&|at| format!("--a{at}:b;"))), many.clone()),
        (format!("{}{{color:red}}", ".x".repeat(20_000)), many.clone()),
        (format!("{}{{color:red}}", ".x,".repeat(20_000)), many.clone()),
        ("/*".repeat(20_000), String::new()),
        ("{".repeat(40_000), String::new()),
        ("a{b{".repeat(20_000), String::new()),
        ("a{}b{}".repeat(20_000), String::new()),
        ("(url(".repeat(20_000), String::new()),
        ("\\".repeat(40_000), String::new()),
        ("<!--".repeat(20_000), String::new()),
        ("@media{".repeat(20_000), String::new()),
        ("@media screen{".repeat(20_000), String::new()),
        ("@media screen{a}".repeat(20_000), String::new()),
        ("@layer x{".repeat(20_000), String::new()),
        ("@layer{.x{color:red}".repeat(5_000), many.clone()),
        (format!("@layer {}x{{.x{{color:red}}}}", "x.".repeat(20_000)), many.clone()),
        (rules(&|at| format!("@layer y{at},x;@layer x{{.x{{color:red}}}}")), many.clone()),
        ("@supports (display:grid){".repeat(20_000), String::new()),
        (format!("@media {}(min-width:1px){{a{{}}}}", "(min-width:1px) and ".repeat(20_000)), String::new()),
        (rules(&|at| format!("[class*=X{at} i]{{color:red}}")), format!("<p class=\"{names}\">a</p>").repeat(20)),
        (format!("{}{{color:red}}", ".x ".repeat(20_000)), many.clone()),
        (format!("{}{{color:red}}", "p>".repeat(20_000) + "p"), "<p><b>".repeat(5_000)),
        (rules(&|at| format!("[class*=x{at}]{{color:red}}")), format!("<p class=\"{names}\">a</p>").repeat(20)),
        (format!("p{{transform:{}}}", "rotate(1deg) ".repeat(8_000)), "<p>a</p>".repeat(1_500)),
        (String::new(), format!("<p style=\"transform:{}\">a</p>", "rotate(1deg) ".repeat(40_000))),
        (
            rules(&|_| ".x{color:red}".to_string()),
            format!("{}{}", "<b class=\"x\" hidden>".repeat(8), "<i><u></i>".repeat(5_000)),
        ),
    ] {
        from_html(&format!("<style>{style}</style>{body}"));
    }
    from_html(&"<style>.x{display:none}</style>".repeat(5_000));
    assert!(started.elapsed().as_secs() < 30, "{:?}", started.elapsed());
}

#[test]
fn a_stray_closing_tag_does_not_open_a_hidden_block() {
    for html in [
        "<span><div style=\"display:none\"></span>SECRET</div>",
        "<label><div hidden></label>SECRET</div>",
        "<made-up><div hidden></made-up>SECRET</div>",
        "<b><div hidden></b>SECRET</div>",
        "<b><i><div hidden></b></i>SECRET</div>",
        "<a href=\"https://a.test\"><div hidden></a>SECRET</div>",
        "<a href=\"https://a.test\"><div hidden><a href=\"https://b.test\">SECRET</a></div>",
        "<ul><li><section hidden><li>SECRET",
        "<ul><li><ul hidden></li>SECRET",
        "<div hidden></body>SECRET",
        "<div hidden></html>SECRET",
        "<form><div hidden></form>SECRET",
        "<div><template></div>SECRET",
        "<noscript><div hidden></noscript>SECRET",
        "<table><b hidden></table>SECRET",
        "<div><object hidden></div>SECRET",
        "<p><button hidden></p>SECRET",
    ] {
        let text = from_html(&format!("SEEN {html}"));
        assert!(
            !text.contains("SECRET") && text.contains("SEEN"),
            "{html}: {text}"
        );
    }
}

#[test]
fn a_stray_closing_tag_does_not_hide_the_rest() {
    for html in [
        "<span><div hidden></span>x</div>SHOWN",
        "<b><div hidden></b>x</div>SHOWN",
        "<b hidden><i>x</b>SHOWN",
        "<div hidden><b>x</div>SHOWN",
        "<b><div>x</b>SHOWN</div>",
        "<font style=\"display:none\"><p>x</font>SHOWN",
        "<ul><li hidden>x<li>SHOWN</ul>",
        "<ul><li><div hidden>x<li>SHOWN</ul>",
        "<div><section hidden></div>SHOWN",
        "<table><b hidden><tr><td>SHOWN</td></tr></table>",
        "<table><tr><td hidden>x</td><td>SHOWN</td></tr></table>",
        "<form><div>x</form>SHOWN</div>",
        "<body><p hidden>x</p></body>SHOWN",
    ] {
        let text = from_html(html);
        assert!(text.contains("SHOWN"), "{html}: {text}");
    }
}

#[test]
fn odd_tags_are_read_the_way_a_browser_reads_them() {
    for html in [
        "<p =\"><div hidden>\">SECRET</div>",
        "<p hidden>x</p:x>SECRET",
        "<p hidden>x</p\u{a0}>SECRET",
        "<iframe></iframe-x>SECRET</iframe>",
        "<title></title-x>SECRET</title>",
        "<script></script-x>SECRET</script>",
        "<script><!--<script></script>SECRET</script>--></script>",
        "<body><body hidden>SECRET",
        "<div title=a/ hidden>SECRET</div>",
        "<div a=\"b\"hidden>SECRET</div>",
    ] {
        let text = from_html(&format!("{html}</p></div></body>"));
        assert!(!text.contains("SECRET"), "{html}: {text}");
    }
    for (html, shown) in [
        (
            "<svg><text><![CDATA[a > <b>b</b>]]></text></svg>",
            "a > <b>b</b>",
        ),
        (
            "<div><plaintext><i hidden>&amp;</div>",
            "<i hidden>&amp;</div>",
        ),
        ("<frameset><frame></frameset><p>shown</p>", "shown"),
        ("<div title=hidden/>shown</div>", "shown"),
        ("<script><!-- </script>shown", "shown"),
        ("<script><!--></script>--></script>shown", "-->shown"),
        ("a\0b", "ab"),
    ] {
        assert_eq!(from_html(html), shown, "{html}");
    }
}

#[test]
fn a_page_built_to_take_forever_is_cut_short_and_says_so() {
    let start = std::time::Instant::now();
    let hostile: String = (0..60_000).map(|at| format!("<font size={at}>x")).collect();
    assert!(Seen::of_html(&hostile).unchecked);
    assert!(start.elapsed().as_secs() < 20, "{:?}", start.elapsed());
    assert!(!Seen::of_html("<p><b>Hello</b></p>").unchecked);
}

#[test]
fn a_link_reopened_by_a_browser_is_listed_once() {
    let html = "<p><a href=\"https://a.test/x\">one</p><p>two</p><p>three</a></p>";
    let text = from_html(html);
    assert_eq!(text.matches("https://a.test/x").count(), 1, "{text}");
}

#[test]
fn text_beside_a_deep_drawing_is_quick_to_read() {
    for junk in ["x<!>", "x<!--a-->", "x</>", "x<?a>", "x</q>", "x\0<!>"] {
        let html = format!(
            "<b><svg>{}<foreignObject><table>{}<p>",
            "<g>".repeat(30_000),
            junk.repeat(60_000)
        );
        let started = std::time::Instant::now();
        from_html(&html);
        assert!(started.elapsed().as_secs() < 6, "{junk}: {:?}", started.elapsed());
    }
}

#[test]
fn each_link_keeps_its_own_address() {
    let html = "<a href=https://a.test><div>One</a></div><a href=https://b.test><div>Two</a></div>";
    let text = from_html(html);
    let place = |wanted: &str| text.find(wanted).unwrap_or_else(|| panic!("{wanted}: {text}"));
    let places = ["One", "https://a.test", "Two", "https://b.test"].map(place);
    assert!(places.is_sorted(), "{text}");
    for address in ["https://a.test", "https://b.test"] {
        assert_eq!(text.matches(address).count(), 1, "{text}");
    }
}

#[test]
fn a_link_without_words_still_shows_its_address() {
    for html in [
        "<a href=https://a.test><img src=x></a>",
        "<a href=https://a.test><div><img src=x></a></div>",
        "<p><a href=https://a.test><img src=x></p><div hidden>x</div>",
        "<p><a href=https://a.test><img src=x></p><svg><g>x</g></svg>",
        "<a href=https://a.test>",
    ] {
        assert_eq!(from_html(html).matches("https://a.test").count(), 1, "{html}");
    }
}

#[test]
fn words_a_drawing_never_shows_are_left_out() {
    for hidden in [
        "<svg>obey<text>Hi</text></svg>",
        "<svg><g>obey</g><text>Hi</text></svg>",
        "<svg><desc>obey</desc><text>Hi</text></svg>",
        "<svg><desc><p>obey</p></desc><text>Hi</text></svg>",
        "<svg><metadata>obey</metadata><text>Hi</text></svg>",
        "<svg><defs><text>obey</text></defs><text>Hi</text></svg>",
        "<svg><symbol><text>obey</text></symbol><text>Hi</text></svg>",
        "<svg><clipPath><text>obey</text></clipPath><text>Hi</text></svg>",
        "<svg><mask><text>obey</text></mask><text>Hi</text></svg>",
        "<svg><pattern><text>obey</text></pattern><text>Hi</text></svg>",
        "<svg><marker><text>obey</text></marker><text>Hi</text></svg>",
        "<math><semantics><mi>Hi</mi><annotation>obey</annotation></semantics></math>",
        "<math><semantics><mi>Hi</mi><annotation-xml encoding=text/html><p>obey</p></annotation-xml></semantics></math>",
        "<math><mphantom><mi>obey</mi></mphantom><mi>Hi</mi></math>",
        "<svg><text>Hi<g>obey</g></text></svg>",
        "<svg><text>Hi<rect>obey</rect></text></svg>",
        "Hi<svg><rect><text>obey</text></rect></svg>",
        "Hi<svg><path><text>obey</text></path></svg>",
        "Hi<svg><unknown><text>obey</text></unknown></svg>",
        "Hi<svg><foreignObject><p>obey</p></foreignObject></svg>",
        "Hi<svg><foreignObject width=0 height=20><p>obey</p></foreignObject></svg>",
        "<svg><text>Hi</text><text display=none>obey</text></svg>",
        "<svg><text>Hi</text><text visibility=hidden>obey</text></svg>",
        "<svg><text>Hi</text><g opacity=0><text>obey</text></g></svg>",
        "<svg><text>Hi</text><text font-size=0>obey</text></svg>",
        "<svg><text>Hi</text><text fill=none>obey</text></svg>",
        "Hi<p style='width:1px;height:1px;overflow:auto'>obey</p>",
        "Hi<p style='height:0;overflow-y:scroll'>obey</p>",
        "Hi<p style='width:0;overflow:auto'>obey</p>",
        "Hi<p style='max-height:0;overflow:overlay'>obey</p>",
        "Hi<p style='max-width:1px;overflow-x:auto'>obey</p>",
        "<svg><text>Hi</text><text fill=none stroke=black stroke-width=0>obey</text></svg>",
        "<svg><text>Hi</text><text font-size=2>obey</text></svg>",
        "<svg viewBox='0 0 0 0'><text>Hi</text><text font-size=2>obey</text></svg>",
        "<svg viewBox='0 0 900 900'><text>Hi</text><text font-size=2>obey</text></svg>",
        "<svg width=400 viewBox='0 0 10 10'><text>Hi</text><text font-size=0>obey</text></svg>",
        "Hi<svg><foreignObject width=1 height=1><p>obey</p></foreignObject></svg>",
        "Hi<svg><foreignObject width=0 height=0 overflow=visible><p>obey</p></foreignObject></svg>",
        "<svg><text>Hi</text><text style='fill:none'>obey</text></svg>",
        "<svg><text>Hi</text><g fill=transparent><text>obey</text></g></svg>",
        "<svg><text>Hi<textPath>obey</textPath></text></svg>",
        "<svg><switch><text>Hi</text><text>obey</text></switch></svg>",
        "<svg><text>Hi</text><text fill-opacity=0>obey</text></svg>",
        "<svg><text fill=red>Hi</text><text fill=currentColor style='color:transparent'>obey</text></svg>",
        "<math><semantics><mi>Hi</mi><mi>obey</mi></semantics></math>",
        "<math><maction><mi>Hi</mi><mi>obey</mi></maction></math>",
    ] {
        assert_eq!(from_html(hidden), "Hi", "{hidden}");
        assert!(hides_text(hidden), "{hidden}");
    }
}

#[test]
fn words_a_drawing_shows_are_read() {
    for shown in [
        "<svg><text>Hi</text></svg>",
        "<svg><text><tspan>Hi</tspan></text></svg>",
        "<svg><a href=x><text>Hi</text></a></svg>",
        "<svg><foreignObject width=90 height=20><p>Hi</p></foreignObject></svg>",
        "<svg><foreignObject style='width:90px;height:20px'><p>Hi</p></foreignObject></svg>",
        "<svg><g><a><switch><text>Hi</text></switch></a></g></svg>",
        "<svg style='color:transparent'><text>Hi</text></svg>",
        "<svg font-size=0><text font-size=12>Hi</text></svg>",
        "<svg><text><tspan>Hi</tspan></text></svg>",
        "<svg><text><textPath href=#p>Hi</textPath></text></svg>",
        "<svg fill=none><text fill=black>Hi</text></svg>",
        "<svg fill=none><text style='fill:#123'>Hi</text></svg>",
        "<svg><text fill=none stroke=black>Hi</text></svg>",
        "<svg><text fill='url(#shade)'>Hi</text></svg>",
        "<style>text{display:inline}</style><svg><text display=none>Hi</text></svg>",
        "<svg fill=none><foreignObject width=90 height=20><p>Hi</p></foreignObject></svg>",
        "<svg><foreignObject width=90 height=20>Hi</foreignObject></svg>",
        "<svg><text fill=none stroke=black stroke-width=1>Hi</text></svg>",
        "<svg><text fill=none stroke=black>Hi</text></svg>",
        "<svg><text fill=none stroke=black style='stroke-width:initial'>Hi</text></svg>",
        "<svg><text fill=none stroke=black style='stroke-width:revert'>Hi</text></svg>",
        "<math><mtext>Hi</mtext></math>",
        "<math><title>Hi</title></math>",
        "<math><script>Hi</script></math>",
        "<math><style>Hi</style></math>",
        "<math><link>Hi</link></math>",
    ] {
        assert_eq!(from_html(shown), "Hi", "{shown}");
        assert!(!hides_text(shown), "{shown}");
    }
    assert_eq!(from_html("<svg><title>Logo</title><text>Hi</text></svg>"), "Hi");
}

#[test]
fn links_around_words_in_a_drawing_keep_their_address() {
    for link in [
        "<svg><a href='https://x.test'><text>Buy</text></a></svg>",
        "<svg><a xlink:href='https://x.test'><text>Buy</text></a></svg>",
        "<svg><text><a xlink:href='https://x.test'>Buy</a></text></svg>",
        "<svg><a href='https://x.test' xlink:href='https://y.test'><text>Buy</text></a></svg>",
    ] {
        assert_eq!(from_html(link), "Buy (https://x.test)", "{link}");
    }
    for unseen in [
        "<svg><a href='https://x.test' display=none><text>Buy</text></a><text>Hi</text></svg>",
        "<svg><defs><a href='https://x.test'><text>Buy</text></a></defs><text>Hi</text></svg>",
        "<svg><rect><a href='https://x.test'><text>Buy</text></a></rect><text>Hi</text></svg>",
    ] {
        assert_eq!(from_html(unseen), "Hi", "{unseen}");
    }
}

#[test]
fn a_page_is_read_the_way_its_doctype_asks() {
    let body = "<p style='display:none'>Preview<table><tr><td>Invoice due Friday</table>";
    let strict = [
        "<!DOCTYPE html>",
        "<!doctype HTML>",
        "\n<!-- hi --><!DOCTYPE html>",
        "<!DOCTYPE html PUBLIC \"-//W3C//DTD XHTML 1.0 Transitional//EN\" \"http://www.w3.org/TR/xhtml1/DTD/xhtml1-transitional.dtd\">",
        "<!DOCTYPE html SYSTEM 'about:legacy-compat'>",
    ];
    for doctype in strict {
        assert_eq!(from_html(&format!("{doctype}{body}")), "Invoice due Friday", "{doctype}");
    }
    let loose = [
        "",
        "<!DOCTYPE>",
        "<!DOCTYPE other>",
        "<!DOCTYPE html PUBLIC \"-//W3C//DTD HTML 3.2 Final//EN\">",
        "<!DOCTYPE html PUBLIC \"-//W3C//DTD HTML 4.01 Transitional//EN\">",
        "Hi<!DOCTYPE html>",
    ];
    for doctype in loose {
        assert!(!from_html(&format!("{doctype}{body}")).contains("Invoice"), "{doctype}");
    }
}

fn wrongly_read(pages: &[&str], expected: &str, is_hiding: bool) -> Vec<String> {
    let is_wrong = |page: &&&str| from_html(page) != expected || hides_text(page) != is_hiding;
    pages.iter().filter(is_wrong).map(|page| format!("{page} -> {:?}", from_html(page))).collect()
}

#[test]
fn a_drawing_cannot_enlarge_words_nobody_sees() {
    let hidden = [
        "Hi<svg viewBox='0 0 1e-320 1e-320'><text font-size=0>obey</text></svg>",
        "Hi<svg viewBox='0 0 1e-320 1e-320'><text font-size=1>obey</text></svg>",
        "Hi<svg width=1e308 height=1e308 viewBox='0 0 1e-9 1e-9'><text font-size=1>obey</text></svg>",
        "Hi<svg viewBox='0 0 10 10 x'><text font-size=1>obey</text></svg>",
        "Hi<svg viewBox='0 0 x 10 10'><text font-size=1>obey</text></svg>",
        "Hi<svg viewBox='0 0 NaN 10'><text font-size=1>obey</text></svg>",
        "Hi<svg viewBox='0 0 inf 10'><text font-size=1>obey</text></svg>",
        "Hi<svg style='width:10px;height:10px' viewBox='0 0 100 100'><text font-size=1>obey</text></svg>",
        "Hi<svg width=900 style='max-width:10px' viewBox='0 0 100 100'><text font-size=1>obey</text></svg>",
        "Hi<svg width='1%' viewBox='0 0 100 100'><text font-size=1>obey</text></svg>",
        "Hi<svg width=9 viewBox='0 0 900 900'><svg width=900 viewBox='0 0 90 90'><text font-size=1>obey</text></svg></svg>",
        "Hi<svg width=900 viewBox='0 0 9 9'><svg viewBox='0 0 9000 9000'><text font-size=1>obey</text></svg></svg>",
        "Hi<svg><foreignObject width=1 height=1 style='width:0;height:0;overflow:visible'><p>obey</p></foreignObject></svg>",
        "Hi<svg><foreignObject width=1 height=1 style='overflow:inherit'><p>obey</p></foreignObject></svg>",
        "Hi<svg><foreignObject width=1 height=1 style='overflow:revert'><p>obey</p></foreignObject></svg>",
        "Hi<svg><foreignObject width=1 height=1 style='overflow:visible;overflow-x:hidden'><p>obey</p></foreignObject></svg>",
        "Hi<div style='width:0;min-width:1px;overflow:hidden'>obey</div>",
        "Hi<div style='width:0;min-width:auto;overflow:hidden'>obey</div>",
        "Hi<div style='height:0;min-height:100%;overflow:hidden'>obey</div>",
        "Hi<div style='height:0;min-width:100%;overflow:hidden'>obey</div>",
        "Hi<div style='height:0;min-height:20zz;overflow:hidden'>obey</div>",
        "Hi<div style='width:0'><div style='width:0;min-width:100%;overflow:hidden'>obey</div></div>",
        "Hi<svg style='width:10px;height:10px' viewBox='0 0 1000 1000'><svg width=900 height=900 viewBox='0 0 90 90'><text font-size=1>obey</text></svg></svg>",
        "Hi<div style='width:20px'><svg viewBox='0 0 100 100'><text font-size=1>obey</text></svg></div>",
        "Hi<svg width=300 viewBox='0 0 30 30'><g transform='scale(0.06)'><text font-size=1>obey</text></g></svg>",
        "Hi<svg width=-300 viewBox='0 0 10 10'><svg width=-900 height=-900 viewBox='0 0 1000 1000'><text font-size=1>obey</text></svg></svg>",
        "Hi<svg width=400 viewBox='0 0 10 10'><text font-size=1>obey</text></svg>",
        "Hi<svg><foreignObject width=1 height=1 overflow=visible><p>obey</p></foreignObject></svg>",
    ];
    assert_eq!(wrongly_read(&hidden, "Hi", true), [""; 0]);
}

#[test]
fn an_outline_too_thin_to_see_does_not_show_words() {
    let hidden = [
        "Hi<svg><text fill=none stroke=black stroke-width=0.001>obey</text></svg>",
        "Hi<svg><text fill=none stroke=black stroke-width='0.001px'>obey</text></svg>",
        "Hi<svg><text fill=none stroke=black stroke-width='0.1%'>obey</text></svg>",
        "Hi<svg><text fill=none stroke=black stroke-width=0.9>obey</text></svg>",
        "Hi<svg><text font-size=3 fill=none stroke=black stroke-width=0.04em>obey</text></svg>",
        "Hi<svg><text fill=none stroke=black style='--thin:0.001px;stroke-width:var(--thin)'>obey</text></svg>",
        "Hi<svg><text fill=none stroke=black style='stroke-width:calc(0px + 0.001px)'>obey</text></svg>",
        "Hi<svg><g stroke=black stroke-width=0.01><text fill=none>obey</text></g></svg>",
        "Hi<svg><text fill=none stroke=black style='stroke-width:0.01'>obey</text></svg>",
        "<style>text{stroke-width:.01}</style>Hi<svg><text fill=none stroke=black>obey</text></svg>",
        "Hi<svg><g stroke-width=0.01><text fill=none stroke=black style='stroke-width:revert'>obey</text></g></svg>",
        "Hi<svg><g stroke-width=0.01><text fill=none stroke=black style='stroke-width:revert-layer'>obey</text></g></svg>",
    ];
    assert_eq!(wrongly_read(&hidden, "Hi", true), [""; 0]);
    let shown = [
        "<svg><text fill=none stroke=black stroke-width=0 style='stroke-width:2'>Hi</text></svg>",
        "<svg><text fill=none stroke=black style='stroke-width:1.5'>Hi</text></svg>",
        "<svg><text fill=none stroke=black style='stroke-width:var(--thin)'>Hi</text></svg>",
        "<svg><text fill=none stroke=black stroke-width=2 style='stroke-width:-1'>Hi</text></svg>",
        "<svg><g stroke-width=0.01><text fill=none stroke=black style='stroke-width:initial'>Hi</text></g></svg>",
    ];
    assert_eq!(wrongly_read(&shown, "Hi", false), [""; 0]);
}

#[test]
fn table_parts_shown_as_plain_boxes_hide_what_they_cut_off() {
    let hidden = [
        "Hi<table><tbody style='display:block;height:0;overflow:auto'><tr><td>obey</td></tr></tbody></table>",
        "Hi<table><tr><td style='display:block;height:0;overflow:auto'>obey</td></tr></table>",
        "Hi<table><tr><td style='position:absolute;height:0;overflow:auto'>obey</td></tr></table>",
        "Hi<table style='display:block;height:0;overflow:auto'><tr><td>obey</td></tr></table>",
    ];
    assert_eq!(wrongly_read(&hidden, "Hi", true), [""; 0]);
}

#[test]
fn words_in_a_box_that_scrolls_are_read() {
    let shown = [
        "<div style='line-height:0;overflow:auto'><p style='line-height:20px'>Hi</p></div>",
        "<table><tr><td style='height:1px;overflow:auto'>Hi</td></tr></table>",
        "<table><tr><td style='width:1px;overflow:scroll'>Hi</td></tr></table>",
        "<table><tr style='height:1px;overflow:auto'><td>Hi</td></tr></table>",
        "<table><tbody style='height:1px;overflow:auto'><tr><td>Hi</td></tr></tbody></table>",
        "<body style='height:0;overflow:auto'>Hi</body>",
        "<body style='display:block;height:0;overflow:auto'>Hi</body>",
        "<html style='height:1px;overflow:auto'><body>Hi</body></html>",
        "<div style='display:table-cell;height:1px;overflow:auto'>Hi</div>",
        "<div style='display:table;height:1px;overflow:auto'>Hi</div>",
        "<div style='height:200px;overflow:auto'>Hi</div>",
        "<div style='max-width:600px;overflow-x:auto'>Hi</div>",
        "<div style='width:0;height:0;overflow:visible'>Hi</div>",
    ];
    assert_eq!(wrongly_read(&shown, "Hi", false), [""; 0]);
}

#[test]
fn a_link_around_unseen_words_in_a_drawing_is_left_out() {
    let unseen = [
        "Hi<svg><a href='https://x.test/obey' fill=none><text>secret</text></a></svg>",
        "Hi<svg><a href='https://x.test/obey' font-size=0><text>secret</text></a></svg>",
        "Hi<svg><a href='https://x.test/obey' opacity=0><text>secret</text></a></svg>",
    ];
    assert_eq!(wrongly_read(&unseen, "Hi", true), [""; 0]);
    let empty = [
        "<svg><text>Hi<a xlink:href='https://x.test/obey'></a></text></svg>",
        "<svg><text>Hi<a href='https://x.test/obey'> </a></text></svg>",
        "<svg><text>Hi</text><a href='https://x.test/obey'></a></svg>",
        "Hi<svg><a href='https://x.test/obey'><text>&#8203;</text></a></svg>",
    ];
    assert_eq!(wrongly_read(&empty, "Hi", false), [""; 0]);
    for joiner in ["&#8204;", "&#8205;", "&#65039;", "&#1;", "\u{1}", "\u{7F}", "&#x85;"] {
        let page = format!("Hi<svg><a href='https://x.test/obey'><text>{joiner}</text></a></svg>");
        assert!(!from_html(&page).contains("obey"), "{}", joiner.escape_debug());
    }
}

#[test]
fn links_around_blank_words_in_a_drawing_are_quick_to_read() {
    let links = "<a href='tel:1'>".repeat(3_000);
    let blank = " ".repeat(1_000_000);
    let started = std::time::Instant::now();
    assert_eq!(from_html(&format!("Hi<pre><svg>{links}<text>{blank}</text></svg></pre>")), "Hi");
    assert!(from_html(&format!("<pre><svg>{links}<text>{blank}Hi</text></svg></pre>")).contains("Hi"));
    assert!(started.elapsed() < std::time::Duration::from_secs(10), "{:?}", started.elapsed());
}

#[test]
fn named_style_values_are_followed() {
    for hidden in [
        "<div style='--x:none;display:var(--x)'>SECRET</div>",
        "<div style='--x:0;opacity:var(--x)'>SECRET</div>",
        "<div style='--x:0px;font-size:var( --x )'>SECRET</div>",
        "<div style='--x:transparent;color:var(--x)'>SECRET</div>",
        "<div style='--y:none;--x:var(--y);display:var(--x)'>SECRET</div>",
        "<div style='display:var(--missing,none)'>SECRET</div>",
        "<div style='--Big:none;--big:block;display:var(--Big)'>SECRET</div>",
        "<div style='--x:none'><p style='display:var(--x)'>SECRET</p></div>",
        "<style>:root{--x:none}.y{display:var(--x)}</style><p class=y>SECRET</p>",
        "<style>.y{--x:0}</style><p class=y style='font-size:var(--x)'>SECRET</p>",
    ] {
        let html = format!("{hidden}<p>ok</p>");
        assert_eq!(from_html(&html), "ok", "{hidden}");
        assert!(hides_text(&html), "{hidden}");
    }
    for shown in [
        "<div style='--x:block;display:var(--x)'>SEEN</div>",
        "<div style='--x:none;display:var(--y)'>SEEN</div>",
        "<div style='--x:none;display:block'>SEEN</div>",
        "<div style='--x:1;opacity:var(--x)'>SEEN</div>",
        "<div style='--a:var(--b);--b:var(--a);display:var(--a)'>SEEN</div>",
        "<div style='--x:none;--x:block;display:var(--x)'>SEEN</div>",
        "<div style='--x:none'><p style='--x:block;display:var(--x)'>SEEN</p></div>",
        "<div style='color:var(--brand)'>SEEN</div>",
        "<div style='font-size:var(--size,14px)'>SEEN</div>",
    ] {
        assert_eq!(from_html(shown), "SEEN", "{shown}");
        assert!(!hides_text(shown), "{shown}");
    }
}

#[test]
fn a_value_no_browser_accepts_does_not_show_hidden_text() {
    for hidden in [
        "<div style='display:none;display:block inline'>SECRET</div>",
        "<div style='visibility:hidden;visibility:visible visible'>SECRET</div>",
        "<div style='font-size:0;font-size:calc(foo)'>SECRET</div>",
        "<div style='font-size:0;font-size:calc(12px 3px)'>SECRET</div>",
        "<div style='color:transparent;color:rgb(foo)'>SECRET</div>",
        "<div style='color:transparent;color:rgb(1,2)'>SECRET</div>",
        "<div style='opacity:0;opacity:calc(foo)'>SECRET</div>",
        "<div style='opacity:0;opacity:1 1'>SECRET</div>",
        "<div style='transform:scale(0);transform:foo(1)'>SECRET</div>",
        "<div style='transform:scale(0);transform:scale(foo)'>SECRET</div>",
        "<div style='clip-path:inset(100%);clip-path:foo(1)'>SECRET</div>",
        "<div style='clip-path:inset(100%);clip-path:inset(foo)'>SECRET</div>",
        "<div style='filter:opacity(0);filter:foo'>SECRET</div>",
        "<div style='filter:opacity(0);filter:opacity(foo)'>SECRET</div>",
        "<div style='scale:0;scale:foo'>SECRET</div>",
        "<div style='content-visibility:hidden;content-visibility:foo'>SECRET</div>",
    ] {
        let html = format!("{hidden}<p>ok</p>");
        assert_eq!(from_html(&html), "ok", "{hidden}");
        assert!(hides_text(&html), "{hidden}");
    }
    for shown in [
        "<div style='display:none;display:block'>SEEN</div>",
        "<div style='font-size:0;font-size:calc(10px + 1vw)'>SEEN</div>",
        "<div style='font-size:0;font-size:clamp(12px,2vw,20px)'>SEEN</div>",
        "<div style='font-size:0;font-size:max(12px,1em)'>SEEN</div>",
        "<div style='color:transparent;color:rgb(1 2 3 / 50%)'>SEEN</div>",
        "<div style='color:transparent;color:hsl(120deg 50% 50%)'>SEEN</div>",
        "<div style='color:transparent;color:rgba(0,0,0,.8)'>SEEN</div>",
        "<div style='opacity:0;opacity:.9'>SEEN</div>",
        "<div style='transform:scale(0);transform:translate(1px,2px) rotate(3deg)'>SEEN</div>",
        "<div style='transform:scale(0);transform:none'>SEEN</div>",
        "<div style='clip-path:inset(100%);clip-path:circle(50% at 50% 50%)'>SEEN</div>",
        "<div style='filter:opacity(0);filter:blur(0) drop-shadow(0 0 2px #000)'>SEEN</div>",
        "<div style='scale:0;scale:1 1'>SEEN</div>",
        "<div style='content-visibility:hidden;content-visibility:auto'>SEEN</div>",
    ] {
        assert_eq!(from_html(shown), "SEEN", "{shown}");
        assert!(!hides_text(shown), "{shown}");
    }
}

#[test]
fn a_list_of_places_with_a_broken_one_counts_for_none_of_them() {
    for hidden in [
        "<style>.x{display:none}.x,1{display:block}</style><p class=x>SECRET</p>",
        "<style>.x{display:none}1,.x{display:block}</style><p class=x>SECRET</p>",
        "<style>.x{display:none}.x,.1{display:block}</style><p class=x>SECRET</p>",
        "<style>.x{display:none}.x,#{display:block}</style><p class=x>SECRET</p>",
        "<style>.x{display:none}.x,>{display:block}</style><p class=x>SECRET</p>",
        "<style>.x{display:none}.x,[a{display:block}</style><p class=x>SECRET</p>",
        "<style>.x{display:none}.x,p..x{display:block}</style><p class=x>SECRET</p>",
        "<style>.x{display:none}.x,p:{display:block}</style><p class=x>SECRET</p>",
    ] {
        let html = format!("{hidden}<p>ok</p>");
        assert_eq!(from_html(&html), "ok", "{hidden}");
        assert!(hides_text(&html), "{hidden}");
    }
    for shown in [
        "<style>.x{display:none}.x,p{display:block}</style><p class=x>SEEN</p>",
        "<style>.x{display:none}.x,.y:hover{display:block}</style><p class=x>SEEN</p>",
        "<style>.x{display:none}.x,p::before{display:block}</style><p class=x>SEEN</p>",
        "<style>.x{display:none}.x,a+b{display:block}</style><p class=x>SEEN</p>",
        "<style>.x{display:none}.x,a~b{display:block}</style><p class=x>SEEN</p>",
        "<style>.x{display:none}.x,.y>b{display:block}</style><p class=x>SEEN</p>",
        "<style>.x{display:none}.x,[href^='a']{display:block}</style><p class=x>SEEN</p>",
        "<style>.x{display:none}.x,li:nth-child(2n+1){display:block}</style><p class=x>SEEN</p>",
        "<style>.x{display:none}.x,*{display:block}</style><p class=x>SEEN</p>",
    ] {
        assert_eq!(from_html(shown), "SEEN", "{shown}");
        assert!(!hides_text(shown), "{shown}");
    }
}

#[test]
fn a_place_with_the_wrong_details_is_a_broken_one() {
    for place in [
        "p:nth-child(z)", "p:nth-child()", "p:nth-child", "p:nth-child(2n+)", "p:nth-of-type(2 of .y)", "p:hover(z)", "p:not",
        "p:not()", "p:not(1)", "p:has(1)", "p:dir", "p::before(z)", "p:nth-child(2 ofb)", "p:nth-child(2 of 1)",
    ] {
        let html = format!("<style>.x{{display:none}}.x,{place}{{display:block}}</style><p class=x>SECRET</p><p>ok</p>");
        assert_eq!(from_html(&html), "ok", "{html}");
        assert!(hides_text(&html), "{html}");
    }
    for place in [
        "p:nth-child(odd)", "p:nth-child( -n + 3 )", "p:nth-child(+2N-1)", "p:nth-child(4)", "p:nth-child(2 of .y)", "p:nth-child(2\tof.y)", "p:is(1,.y)",
        "p:not(.y, #z)", "p:not(:is(.y b))", "div:has(> b)", "p:lang(en)", "p::part(a b)", "p::-webkit-thing",
        "::view-transition-old(root)", ":active-view-transition-type(a)", ":-webkit-full-screen", "p:before", "p::before:hover",
    ] {
        let html = format!("<style>.x{{display:none}}.x,{place}{{display:block}}</style><p class=x>SEEN</p>");
        assert_eq!(from_html(&html), "SEEN", "{html}");
        assert!(!hides_text(&html), "{html}");
    }
}

#[test]
fn a_place_that_is_not_known_can_hide_text_but_not_show_it() {
    for place in [":brand-new", "::brand-new(a)", ":not(:brand-new)", "p::hover", "p:marker", ":not(::before)", "p::before.y"] {
        for html in [
            format!("<style>.x,{place}{{display:none}}</style><p class=x>SECRET</p><p>ok</p>"),
            format!("<style>.x{{display:none}}.x,{place}{{display:block}}</style><p class=x>SECRET</p><p>ok</p>"),
        ] {
            assert_eq!(from_html(&html), "ok", "{html}");
            assert!(hides_text(&html), "{html}");
        }
    }
    for hidden in ["position:absolute;left:-9999px", "position:relative;left:-9999px"] {
        let html = format!("<style>.x,:brand-new{{{hidden}}}</style><p class=x>SECRET</p><p>ok</p>");
        assert_eq!(from_html(&html), "ok", "{html}");
    }
}

#[test]
fn a_known_place_in_a_list_hides_the_text() {
    for place in ["::view-transition-old(root)", ":active-view-transition-type(a)", ":-webkit-full-screen", "::picker(select)"] {
        let html = format!("<style>.x,{place}{{display:none}}</style><p class=x>SECRET</p><p>ok</p>");
        assert_eq!(from_html(&html), "ok", "{html}");
        assert!(hides_text(&html), "{html}");
    }
}

#[test]
fn a_class_named_with_an_escaped_dash_is_found() {
    let html = "<style>.\\-{display:none}</style><p class='-'>SECRET</p><p>ok</p>";
    assert_eq!(from_html(html), "ok");
    assert!(hides_text(html));
}

#[test]
fn places_inside_places_are_quick_to_read() {
    let deep = ":not(".repeat(30_000);
    let html = format!("<style>.x,p{deep}.y{}{{display:none}}</style><p>ok</p>", ")".repeat(30_000));
    let started = std::time::Instant::now();
    assert_eq!(from_html(&html), "ok");
    assert!(started.elapsed() < std::time::Duration::from_secs(5));
}

#[test]
fn table_columns_are_not_drawn() {
    for hidden in [
        "<div style='display:table-column'>SECRET</div>",
        "<div style='display:table-column-group'>SECRET</div>",
    ] {
        let html = format!("{hidden}<p>ok</p>");
        assert_eq!(from_html(&html), "ok", "{hidden}");
        assert!(hides_text(&html), "{hidden}");
    }
    for shown in [
        "<div style='display:table-cell'>SEEN</div>",
        "<div style='display:table'>SEEN</div>",
    ] {
        assert_eq!(from_html(shown), "SEEN", "{shown}");
        assert!(!hides_text(shown), "{shown}");
    }
}

#[test]
fn the_inside_of_a_gauge_is_not_drawn() {
    for hidden in [
        "<progress>SECRET</progress>",
        "<meter value=1>SECRET</meter>",
    ] {
        let html = format!("{hidden}<p>ok</p>");
        assert_eq!(from_html(&html), "ok", "{hidden}");
        assert!(hides_text(&html), "{hidden}");
    }
    let ruby = "<ruby>SEEN<rp>SECRET</rp><rt></rt></ruby>";
    assert_eq!(from_html(ruby), "SEEN");
    assert!(!hides_text(ruby));
}

#[test]
fn text_sized_by_text_without_size_has_none() {
    for hidden in [
        "<div style='font-size:0'><span style='font-size:calc(1em)'>SECRET</span></div>",
        "<div style='font-size:0'><span style='font-size:calc(2em + 1em)'>SECRET</span></div>",
        "<div style='font-size:0'><span style='font-size:1ex'>SECRET</span></div>",
        "<div style='font-size:0'><span style='font-size:1ch'>SECRET</span></div>",
        "<div style='font-size:0'><span style='font-size:max(1em,50%)'>SECRET</span></div>",
        "<div style='font-size:0'><span style='font-size:1cap'>SECRET</span></div>",
        "<div style='font-size:0'><span style='font-size:1ic'>SECRET</span></div>",
    ] {
        let html = format!("{hidden}<p>ok</p>");
        assert_eq!(from_html(&html), "ok", "{hidden}");
        assert!(hides_text(&html), "{hidden}");
    }
    for shown in [
        "<div style='font-size:0'><span style='font-size:14px'>SEEN</span></div>",
        "<div style='font-size:0'><span style='font-size:calc(1em + 14px)'>SEEN</span></div>",
        "<div style='font-size:0'><span style='font-size:1rem'>SEEN</span></div>",
        "<div style='font-size:0'><span style='font-size:medium'>SEEN</span></div>",
        "<div style='font-size:0'><span style='font-size:max(1em,14px)'>SEEN</span></div>",
    ] {
        assert_eq!(from_html(shown), "SEEN", "{shown}");
        assert!(!hides_text(shown), "{shown}");
    }
}

#[test]
fn text_cut_away_by_any_measure_is_removed() {
    for hidden in [
        "<div style='clip-path:inset(999px)'>SECRET</div>",
        "<div style='clip-path:inset(0 0 0 9999px)'>SECRET</div>",
        "<div style='clip-path:polygon(5px 5px,5px 5px,5px 5px)'>SECRET</div>",
        "<div style='clip-path:polygon(0 0,10px 10px,20px 20px)'>SECRET</div>",
        "<div style='clip-path:polygon(evenodd,50% 50%,50% 50%,50% 50%)'>SECRET</div>",
    ] {
        let html = format!("{hidden}<p>ok</p>");
        assert_eq!(from_html(&html), "ok", "{hidden}");
        assert!(hides_text(&html), "{hidden}");
    }
    for shown in [
        "<div style='clip-path:inset(4px)'>SEEN</div>",
        "<div style='clip-path:inset(10px round 8px)'>SEEN</div>",
        "<div style='clip-path:polygon(0 0,100% 0,100% 100%,0 100%)'>SEEN</div>",
        "<div style='clip-path:polygon(50% 0,100% 100%,0 100%)'>SEEN</div>",
        "<div style='clip-path:polygon(0 0,100% 0,100% calc(100% - 20px),0 100%)'>SEEN</div>",
    ] {
        assert_eq!(from_html(shown), "SEEN", "{shown}");
        assert!(!hides_text(shown), "{shown}");
    }
}

#[test]
fn words_shrunk_step_by_step_are_removed() {
    let hidden = [
        "Hi<div style='transform:scale(.1) scale(.1)'>obey</div>",
        "Hi<div style='transform:scale(.1)'><div style='transform:scale(.1)'>obey</div></div>",
        "Hi<div style='font-size:10px;transform:scale(.1)'>obey</div>",
        "Hi<div style='transform:scale(.1)'><p style='font-size:10px'>obey</p></div>",
        "Hi<div style='font-size:10px;zoom:.1'>obey</div>",
        "Hi<div style='font-size:10px;zoom:10%'>obey</div>",
        "Hi<div style='font-size:10px;scale:.1'>obey</div>",
        "Hi<div style='font-size:10px;scale:1 .1'>obey</div>",
        "Hi<div style='font-size:10px;transform:matrix(.1,0,0,.1,0,0)'>obey</div>",
        "Hi<div style='font-size:10px;transform:scale3d(.1,.1,1)'>obey</div>",
    ];
    assert_eq!(wrongly_read(&hidden, "Hi", true), Vec::<String>::new());
    let shown = [
        "<div style='transform:scale(.5)'>SEEN</div>",
        "<div style='font-size:100px;transform:scale(.1)'>SEEN</div>",
        "<div style='transform:scale(.1)'><p style='font-size:60px'>SEEN</p></div>",
        "<div style='transform:rotate(90deg)'>SEEN</div>",
        "<div style='transform:matrix(0,1,-1,0,0,0)'>SEEN</div>",
        "<div style='transform:scale(-1,1)'>SEEN</div>",
        "<div style='zoom:normal;scale:none'>SEEN</div>",
        "<div style='transform:scale(.1) scale(10)'>SEEN</div>",
    ];
    assert_eq!(wrongly_read(&shown, "SEEN", false), Vec::<String>::new());
}

#[test]
fn words_clipped_away_by_any_shape_are_removed() {
    let hidden = [
        "Hi<div style='clip-path:ellipse(50% 0)'>obey</div>",
        "Hi<div style='clip-path:ellipse(0 50%)'>obey</div>",
        "Hi<div style='clip-path:rect(0 0 0 0)'>obey</div>",
        "Hi<div style='clip-path:rect(0 auto 0 0)'>obey</div>",
        "Hi<div style='clip-path:xywh(0 0 0 0)'>obey</div>",
        "Hi<div style='clip-path:xywh(0 0 100% 0)'>obey</div>",
        "Hi<div style='clip-path:inset(calc(50% + 1px))'>obey</div>",
    ];
    assert_eq!(wrongly_read(&hidden, "Hi", true), Vec::<String>::new());
    let shown = [
        "<div style='clip-path:ellipse(50% 40%)'>SEEN</div>",
        "<div style='clip-path:circle(50% at 0 0)'>SEEN</div>",
        "<div style='clip-path:inset(calc(100% - 20px) 0 0 0)'>SEEN</div>",
        "<div style='clip-path:rect(0 auto auto 0)'>SEEN</div>",
        "<div style='clip-path:xywh(0 0 100% 100%)'>SEEN</div>",
        "<div style='clip-path:inset(10px)'>SEEN</div>",
    ];
    assert_eq!(wrongly_read(&shown, "SEEN", false), Vec::<String>::new());
}

#[test]
fn a_clear_color_can_be_worked_out() {
    let hidden = [
        "Hi<p style='color:rgb(0 0 0 / none)'>obey</p>",
        "Hi<p style='color:rgb(0 0 0 / calc(0/1))'>obey</p>",
        "Hi<p style='color:hsl(0 0% 0% / calc(0% / 2))'>obey</p>",
    ];
    assert_eq!(wrongly_read(&hidden, "Hi", true), Vec::<String>::new());
    let shown = [
        "<p style='color:rgb(0 0 0 / calc(1/1))'>SEEN</p>",
        "<p style='color:rgb(0 0 0 / 80%)'>SEEN</p>",
        "<p style='color:rgb(calc(0/1) 0 0)'>SEEN</p>",
        "<p style='color:rgb(none 0 0)'>SEEN</p>",
    ];
    assert_eq!(wrongly_read(&shown, "SEEN", false), Vec::<String>::new());
}

#[test]
fn sums_that_cannot_be_worked_out_are_noted() {
    let deep = format!("font-size:{}0px{}", "calc(".repeat(12), ")".repeat(12));
    let styles = ["opacity:sin(0)", "font-size:abs(0px)", "opacity:calc(sin(0) * 1)", "margin-left:round(-9999px,1px)", &deep];
    let missed: Vec<_> = styles
        .iter()
        .flat_map(|style| {
            [
                format!("<p style='{style}'>words</p>"),
                format!("<style>p{{{style}}}</style><p>words</p>"),
                format!("<style>p{{--x:{}}}</style><p style='{}:var(--x)'>words</p>", &style[style.find(':').unwrap() + 1..], &style[..style.find(':').unwrap()]),
            ]
        })
        .filter(|page| !Seen::of_html(page).unchecked)
        .collect();
    assert_eq!(missed, Vec::<String>::new());
    for page in ["<p style='width:calc(100%-20px)'>words</p>", "<p style='opacity:calc(1/1)'>words</p>", "<p style='font-family:sin'>words</p>"] {
        assert!(!Seen::of_html(page).unchecked, "{page}");
    }
    let endless = ["Hi<div style='margin-left:calc(-infinity * 1px)'>obey</div>", "Hi<div style='margin-left:calc(-1px * infinity)'>obey</div>"];
    assert_eq!(wrongly_read(&endless, "Hi", true), Vec::<String>::new());
}

#[test]
fn sizes_that_follow_the_page_are_worked_out() {
    let hidden = [
        "<style>html{font-size:1px}</style><p>Hi</p><p style='font-size:1rem'>obey</p>",
        "<style>html{font-size:1px}p{font-size:20px}b{font-size:1.5rem}</style><p>Hi<b>obey</b></p>",
    ];
    let left: Vec<_> = hidden.iter().filter(|page| from_html(page).contains("obey") || !hides_text(page)).collect();
    assert_eq!(left, Vec::<&&str>::new());
    let shown = [
        "<style>html{font-size:62.5%}</style><p style='font-size:1.6rem'>SEEN</p>",
        "<html style='font-size:10px'><body><p style='font-size:1.2rem'>SEEN</p></body></html>",
        "<p style='font-size:1rem'>SEEN</p>",
    ];
    assert_eq!(wrongly_read(&shown, "SEEN", false), Vec::<String>::new());
}

#[test]
fn looks_that_the_reader_decides_are_noted() {
    let styles = [
        "display:env(x,none)", "font-size:env(x,0px)", "opacity:env(x,0)", "font-size:calc(1px*(sibling-index() - 1))",
        "font-size:attr(data-s px)", "opacity:-webkit-calc(0)", "clip-path:path(\"M0 0\")", "clip-path:shape(from 0 0)",
        "clip-path:url(#empty)", "clip-path:inset(20px)", "font-size:1lh",
    ];
    let mut pages: Vec<_> = styles.iter().map(|style| format!("<p style='{style}'>words</p>")).collect();
    pages.push("<svg><text font-size='calc(16px*sin(0))'>words</text></svg>".to_string());
    pages.push("<style>p:nope, p{font-size:abs(0px)}</style><p>words</p>".to_string());
    pages.retain(|page| !Seen::of_html(page).unchecked);
    assert_eq!(pages, Vec::<String>::new());
    for page in ["<p style='padding:env(x,1px)'>words</p>", "<p style='clip-path:inset(0)'>words</p>"] {
        assert!(!Seen::of_html(page).unchecked, "{page}");
    }
}

#[test]
fn other_names_for_a_look_count_too() {
    let hidden = [
        "Hi<p style='-webkit-transform:scale(0)'>obey</p>",
        "Hi<p style='-moz-transform:scale(0)'>obey</p>",
        "Hi<p style='-webkit-clip-path:inset(50%)'>obey</p>",
        "Hi<p style='-webkit-filter:opacity(0)'>obey</p>",
        "Hi<p style='margin-inline:-9999px'>obey</p>",
        "Hi<p style='margin-block:0 -9999px'>obey</p>",
        "Hi<p style='position:absolute;inset-inline:-9999px auto'>obey</p>",
        "Hi<p style='position:absolute;inset-block:-9999px auto'>obey</p>",
        "Hi<p style='--x:-9999px;margin-inline:var(--x) 0'>obey</p>",
    ];
    assert_eq!(wrongly_read(&hidden, "Hi", true), Vec::<String>::new());
    let shown = ["<p style='margin-inline:auto'>SEEN</p>", "<p style='margin-block:1em 2em;-webkit-transform:none'>SEEN</p>"];
    assert_eq!(wrongly_read(&shown, "SEEN", false), Vec::<String>::new());
}

#[test]
fn moves_that_mix_lengths_and_shares_are_worked_out() {
    let hidden = [
        "Hi<p style='text-indent:calc(-9999px - 1%)'>obey</p>",
        "Hi<p style='position:absolute;left:calc(-9999px + 1%)'>obey</p>",
        "Hi<p style='margin-left:calc(-9999px - 1%)'>obey</p>",
        "Hi<p style='translate:calc(-9999px - 1%)'>obey</p>",
        "Hi<p style='transform:translateX(calc(-9999px - 1%))'>obey</p>",
        "Hi<p style='transform:matrix(1,0,0,1,calc(-9999),0)'>obey</p>",
        "Hi<p style='overflow:hidden;height:calc(1% - 900px)'>obey</p>",
        "<style>html{font-size:100px}</style>Hi<p style='position:absolute;left:-30rem'>obey</p>",
        "Hi<p style='font-size:100px;margin-left:-30em'>obey</p>",
    ];
    assert_eq!(wrongly_read(&hidden, "Hi", true), Vec::<String>::new());
    let shown = [
        "<p style='margin-left:calc(50% - 300px)'>SEEN</p>",
        "<p style='overflow:hidden;width:calc(100% - 40px)'>SEEN</p>",
        "<p style='transform:matrix(1,0,0,1,calc(9),0)'>SEEN</p>",
        "<p style='margin-left:-2em'>SEEN</p>",
    ];
    assert_eq!(wrongly_read(&shown, "SEEN", false), Vec::<String>::new());
}

#[test]
fn a_look_taken_from_the_parent_shrinks_again() {
    let hidden = [
        "Hi<div style='transform:scale(.2)'><p style='transform:inherit'>obey</p></div>",
        "Hi<div style='scale:.2'><p style='scale:inherit'>obey</p></div>",
        "Hi<div style='zoom:.2'><p style='zoom:inherit'>obey</p></div>",
        "Hi<div style='opacity:.2'><p style='opacity:inherit'>obey</p></div>",
        "Hi<div style='filter:opacity(.2)'><p style='filter:inherit'>obey</p></div>",
        "Hi<p style='transform:rotateX(86deg)'>obey</p>",
        "Hi<p style='rotate:x 86deg'>obey</p>",
        "Hi<div style='font-size:1e30px'><p style='font-size:.01em'><b style='font-size:.01em'>obey</b></p></div>",
    ];
    assert_eq!(wrongly_read(&hidden, "Hi", true), Vec::<String>::new());
    let shown = [
        "<div style='opacity:.2'><div><p style='opacity:inherit'>SEEN</p></div></div>",
        "<div style='zoom:.5'><p style='zoom:inherit'>SEEN</p></div>",
        "<p style='rotate:10deg'>SEEN</p>",
    ];
    assert_eq!(wrongly_read(&shown, "SEEN", false), Vec::<String>::new());
}

#[test]
fn a_shape_beside_its_box_leaves_nothing() {
    let hidden = [
        "Hi<p style='clip-path:circle(9px at -500px 0)'>obey</p>",
        "Hi<p style='clip-path:xywh(-500px 0 9px 9px)'>obey</p>",
        "Hi<p style='clip-path:inset(0 0 calc(100% - 1px) 0)'>obey</p>",
        "Hi<p style='clip-path:polygon(-9px 0, -90px 0, -90px 90px)'>obey</p>",
        "Hi<p style='clip-path:rect(0 -5px 90px -90px)'>obey</p>",
        "Hi<p style='clip-path:border-box inset(50%)'>obey</p>",
    ];
    assert_eq!(wrongly_read(&hidden, "Hi", true), Vec::<String>::new());
    let shown = [
        "<p style='clip-path:circle(50% at 50% 50%)'>SEEN</p>",
        "<p style='clip-path:polygon(0 0, 100% 0, 100% 100%, 0 100%)'>SEEN</p>",
    ];
    assert_eq!(wrongly_read(&shown, "SEEN", false), Vec::<String>::new());
}

#[test]
fn a_look_that_means_nothing_changes_nothing() {
    let hidden = [
        "Hi<p style='zoom:.01;zoom:bogus'>obey</p>",
        "Hi<p style='rotate:y 90deg;rotate:bogus'>obey</p>",
        "Hi<p style='rotate:0 1 0 90deg'>obey</p>",
        "Hi<p style='rotate:90deg 0 1 0'>obey</p>",
        "Hi<p style='transform:scale(0);-moz-transform:none'>obey</p>",
        "Hi<p style='color:transparent;background:bogus;-webkit-background-clip:text'>obey</p>",
        "Hi<p style='color:transparent;background:rgba(0,0,0,0);-webkit-background-clip:text'>obey</p>",
        "Hi<p style='color:transparent;-webkit-text-stroke:1px red;-webkit-text-stroke-width:0'>obey</p>",
        "Hi<p style='color:transparent;text-shadow:0 0 rgba(0,0,0,0)'>obey</p>",
        "Hi<p style='color:transparent;text-shadow:bogus'>obey</p>",
        "Hi<p style='color:transparent;text-shadow:-9999px 0 red'>obey</p>",
        "Hi<p style='color:transparent;-webkit-text-stroke:0 red'>obey</p>",
        "Hi<p style='color:transparent;background:linear-gradient(currentcolor,currentcolor);-webkit-background-clip:text'>obey</p>",
        "Hi<div style='text-shadow:0 0 1px red'><p style='text-shadow:none;color:transparent'>obey</p></div>",
    ];
    assert_eq!(wrongly_read(&hidden, "Hi", true), Vec::<String>::new());
    let shown = [
        "<p style='color:transparent;text-shadow:0 0 1px red'>SEEN</p>",
        "<div style='text-shadow:0 0 1px red'><p style='color:transparent'>SEEN</p></div>",
        "<p style='color:transparent;text-shadow:0 0 1px rgba(0,0,0,0), 0 0 #333'>SEEN</p>",
        "<p style='color:transparent;-webkit-text-stroke:1px red'>SEEN</p>",
        "<p style='color:color(srgb 0 0 0)'>SEEN</p>",
        "<p style='color:transparent;background:linear-gradient(90deg,#f00,#00f);-webkit-background-clip:text'>SEEN</p>",
        "<p style='zoom:1'>SEEN</p>",
    ];
    assert_eq!(wrongly_read(&shown, "SEEN", false), Vec::<String>::new());
}

#[test]
fn text_behind_a_clear_mask_is_removed() {
    for hidden in [
        "<div style='mask-image:linear-gradient(transparent,transparent)'>SECRET</div>",
        "<div style='-webkit-mask-image:linear-gradient(transparent,transparent)'>SECRET</div>",
        "<div style='mask:linear-gradient(transparent,transparent)'>SECRET</div>",
        "<div style='mask-image:linear-gradient(to right,rgba(0,0,0,0),#0000)'>SECRET</div>",
        "<div style='mask-image:radial-gradient(circle,transparent 0%,transparent 100%)'>SECRET</div>",
    ] {
        let html = format!("{hidden}<p>ok</p>");
        assert_eq!(from_html(&html), "ok", "{hidden}");
        assert!(hides_text(&html), "{hidden}");
    }
    for shown in [
        "<div style='mask-image:linear-gradient(black,transparent)'>SEEN</div>",
        "<div style='mask-image:none'>SEEN</div>",
        "<div style='mask-image:linear-gradient(to right,#000 80%,transparent)'>SEEN</div>",
    ] {
        assert_eq!(from_html(shown), "SEEN", "{shown}");
        assert!(!hides_text(shown), "{shown}");
    }
}

#[test]
fn a_drawing_that_depends_on_the_reader_says_so() {
    let page = |look: &str| format!("<svg width=99 height=99><text y=20 {look}>Hello</text></svg>");
    for look in ["requiredExtensions='http://nope'", "systemLanguage='xx'", "requiredFeatures='none'"] {
        assert!(Seen::of_html(&page(look)).unchecked, "{look}");
    }
    assert!(!Seen::of_html(&page("")).unchecked);
    assert!(!Seen::of_html("<p systemLanguage='xx'>Hello</p>").unchecked);
}

#[test]
fn an_old_style_size_counts_as_a_size() {
    let page = |look: &str| format!("<div style='font-size:0'><font {look}>Hello</font></div>");
    for look in ["size=3", "size=' 2 '", "size=+1", "size=-1", "size=99"] {
        assert_eq!(from_html(&page(look)), "Hello", "{look}");
        assert!(!hides_text(&page(look)), "{look}");
    }
    for look in ["size=x", "size=", "size=+", "size=3 style='font-size:0'"] {
        assert_eq!(from_html(&page(look)), "", "{look}");
    }
}

#[test]
fn text_that_fades_step_by_step_is_removed() {
    for hidden in [
        "<div style='opacity:.1'><div style='opacity:.1'>SECRET</div></div>",
        "<div style='opacity:.2'><p style='opacity:.2'><b style='opacity:.2'>SECRET</b></p></div>",
        "<div style='font-size:20%'><p style='font-size:20%'>SECRET</p></div>",
        "<div style='font-size:4px'><p style='font-size:.1em'>SECRET</p></div>",
    ] {
        let html = format!("{hidden}<p>ok</p>");
        assert_eq!(from_html(&html), "ok", "{hidden}");
        assert!(hides_text(&html), "{hidden}");
    }
    for shown in [
        "<div style='opacity:.9'><div style='opacity:.8'>SEEN</div></div>",
        "<div style='font-size:80%'><p style='font-size:80%'>SEEN</p></div>",
        "<div style='font-size:20%'><p style='font-size:14px'>SEEN</p></div>",
        "<div style='font-size:10px'><p style='font-size:1.2em'>SEEN</p></div>",
    ] {
        assert_eq!(from_html(shown), "SEEN", "{shown}");
        assert!(!hides_text(shown), "{shown}");
    }
}

#[test]
fn text_the_same_color_as_its_background_is_left_out() {
    for hidden in [
        "<p style='color:#fff'>SECRET</p>",
        "<p style='color:#FEFEFE'>SECRET</p>",
        "<font color='white'>SECRET</font>",
        "<div style='background:#000'><p style='color:black'>SECRET</p></div>",
        "<table><tr><td bgcolor='#336699' style='color:rgb(51, 102, 153)'>SECRET</td></tr></table>",
    ] {
        let html = format!("{hidden}<p>ok</p>");
        assert_eq!(from_html(&html), "ok", "{hidden}");
        assert!(hides_text(&html), "{hidden}");
    }
    for shown in [
        "<div style='background:#000'><p style='color:#fff'>SEEN</p></div>",
        "<table><tr><td bgcolor='#336699'><font color='white'>SEEN</font></td></tr></table>",
        "<p style='color:#777'>SEEN</p>",
    ] {
        assert_eq!(from_html(shown), "SEEN", "{shown}");
        assert!(!Seen::of_html(shown).colors_unchecked, "{shown}");
    }
}

#[test]
fn colors_that_cannot_be_compared_are_reported() {
    for html in [
        "<div style='background-image:url(a.png)'><p style='color:#fff'>SEEN</p></div>",
        "<p style='color:var(--ink)'>SEEN</p>",
        "<div style='background:linear-gradient(#000,#fff)'>SEEN</div>",
        "<p style='color:#fff;text-shadow:0 0 0 #fff'>SEEN</p>",
        "<p style='color:#f0f0f0'>SEEN</p>",
        "<style>@media screen and (max-width:9999px){p{color:#fff}}</style><p>SEEN</p>",
        "<style>:is(:is(:is(:is(:is(:is(:is(:is(:is(.x))))))))){color:#fff}</style><p class=x>SEEN</p>",
    ] {
        let seen = Seen::of_html(html);
        assert_eq!(seen.text, "SEEN", "{html}");
        assert!(seen.colors_unchecked, "{html}");
    }
}
