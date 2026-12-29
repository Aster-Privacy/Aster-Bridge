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
use std::time::Duration;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use miniz_oxide::deflate::compress_to_vec;
use serde_json::json;

use super::blocks::{self, Target};
use super::changes::{files_on, Job};
use super::changes_tests::{carried_out_within, note_to_rosa, office, Office};
use super::documents::{
    ask_in_turn, asked, read, Budget, Contents, Family, Problem, Reply, Turns, CHILD_ARGUMENT, LONGEST_CALL,
};
use super::reading_tests::{LETTER, NOW};
use crate::db::CachedAttachment;

const WORD_TYPE: &str = "application/vnd.openxmlformats-officedocument.wordprocessingml.document";
const LINKS: &str = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
const OLE_START: &[u8] = &[0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1];
const DEFLATED: u16 = 8;
const LOCKED: u16 = 1;

struct Entry {
    name: String,
    flags: u16,
    size: u32,
    packed: Vec<u8>,
}

fn entry(name: &str, data: &[u8]) -> Entry {
    Entry { name: name.to_string(), flags: 0, size: data.len() as u32, packed: compress_to_vec(data, 6) }
}

fn zip(entries: &[Entry]) -> Vec<u8> {
    let (mut all, mut index) = (Vec::new(), Vec::new());
    for entry in entries {
        let at = all.len() as u32;
        let mut about = Vec::new();
        about.extend(20u16.to_le_bytes());
        about.extend(entry.flags.to_le_bytes());
        about.extend(DEFLATED.to_le_bytes());
        about.extend([0; 8]);
        about.extend((entry.packed.len() as u32).to_le_bytes());
        about.extend(entry.size.to_le_bytes());
        about.extend((entry.name.len() as u16).to_le_bytes());
        about.extend([0; 2]);
        all.extend(b"PK\x03\x04");
        all.extend(&about);
        all.extend(entry.name.as_bytes());
        all.extend(&entry.packed);
        index.extend(b"PK\x01\x02\x14\0");
        index.extend(&about);
        index.extend([0; 10]);
        index.extend(at.to_le_bytes());
        index.extend(entry.name.as_bytes());
    }
    let start = all.len() as u32;
    all.extend(&index);
    all.extend(b"PK\x05\x06\0\0\0\0");
    all.extend((entries.len() as u16).to_le_bytes());
    all.extend((entries.len() as u16).to_le_bytes());
    all.extend((index.len() as u32).to_le_bytes());
    all.extend(start.to_le_bytes());
    all.extend([0; 2]);
    all
}

fn package(parts: &[(&str, &str)]) -> Vec<u8> {
    let entries: Vec<_> = parts.iter().map(|(name, text)| entry(name, text.as_bytes())).collect();
    zip(&entries)
}

fn links(all: &[(&str, &str, &str)]) -> String {
    let each: String = all
        .iter()
        .map(|(id, kind, target)| format!(r#"<Relationship Id="{id}" Type="{LINKS}/{kind}" Target="{target}"/>"#))
        .collect();
    format!("<?xml version=\"1.0\"?><Relationships>{each}</Relationships>")
}

fn word_with(document: &str, extra: &[(&str, &str, &str)]) -> Vec<u8> {
    let root = links(&[("r1", "officeDocument", "word/document.xml")]);
    let names: Vec<_> = extra.iter().map(|(kind, _, _)| format!("i{kind}")).collect();
    let more: Vec<_> = extra.iter().zip(&names).map(|((kind, name, _), id)| (id.as_str(), *kind, *name)).collect();
    let more = links(&more);
    let paths: Vec<_> = extra.iter().map(|(_, name, _)| format!("word/{name}")).collect();
    let mut parts = vec![
        ("_rels/.rels", root.as_str()),
        ("word/document.xml", document),
        ("word/_rels/document.xml.rels", more.as_str()),
    ];
    parts.extend(paths.iter().zip(extra).map(|(path, (_, _, text))| (path.as_str(), *text)));
    package(&parts)
}

fn word_xml(body: &str) -> String {
    format!(r#"<w:document xmlns:w="w"><w:body>{body}</w:body></w:document>"#)
}

fn word(body: &str) -> Vec<u8> {
    word_with(&word_xml(body), &[])
}

fn line(text: &str) -> String {
    format!("<w:p><w:r><w:t>{text}</w:t></w:r></w:p>")
}

fn sheets(book: &str, strings: &str, styles: &str, all: &[&str]) -> Vec<u8> {
    sheets_with(book, strings, styles, all, &[])
}

fn sheets_with(book: &str, strings: &str, styles: &str, all: &[&str], extra: &[(&str, &str)]) -> Vec<u8> {
    let root = links(&[("r1", "officeDocument", "xl/workbook.xml")]);
    let names: Vec<_> = (1..=all.len()).map(|at| (format!("s{at}"), format!("worksheets/sheet{at}.xml"))).collect();
    let mut found: Vec<_> = names.iter().map(|(id, name)| (id.as_str(), "worksheet", name.as_str())).collect();
    found.push(("t", "sharedStrings", "sharedStrings.xml"));
    found.push(("y", "styles", "styles.xml"));
    let found = links(&found);
    let paths: Vec<_> = names.iter().map(|(_, name)| format!("xl/{name}")).collect();
    let mut parts = vec![
        ("_rels/.rels", root.as_str()),
        ("xl/workbook.xml", book),
        ("xl/_rels/workbook.xml.rels", found.as_str()),
        ("xl/sharedStrings.xml", strings),
        ("xl/styles.xml", styles),
    ];
    parts.extend(extra);
    parts.extend(paths.iter().zip(all).map(|(path, text)| (path.as_str(), *text)));
    package(&parts)
}

fn slides(order: &str, all: &[&str], notes: &str) -> Vec<u8> {
    slides_sized("", order, all, notes)
}

fn slides_sized(size: &str, order: &str, all: &[&str], notes: &str) -> Vec<u8> {
    let root = links(&[("r1", "officeDocument", "ppt/presentation.xml")]);
    let names: Vec<_> = (1..=all.len()).map(|at| (format!("s{at}"), format!("slides/slide{at}.xml"))).collect();
    let found: Vec<_> = names.iter().map(|(id, name)| (id.as_str(), "slide", name.as_str())).collect();
    let found = links(&found);
    let main = format!(r#"<p:presentation xmlns:p="p" xmlns:r="r"><p:sldIdLst>{order}</p:sldIdLst>{size}</p:presentation>"#);
    let paths: Vec<_> = names.iter().map(|(_, name)| format!("ppt/{name}")).collect();
    let note_link = links(&[("n", "notesSlide", "../notesSlides/notesSlide1.xml")]);
    let mut parts = vec![
        ("_rels/.rels", root.as_str()),
        ("ppt/presentation.xml", main.as_str()),
        ("ppt/_rels/presentation.xml.rels", found.as_str()),
        ("ppt/slides/_rels/slide1.xml.rels", note_link.as_str()),
        ("ppt/notesSlides/notesSlide1.xml", notes),
    ];
    parts.extend(paths.iter().zip(all).map(|(path, text)| (path.as_str(), *text)));
    package(&parts)
}

fn pdf_with(pages: &[&str], trailer: &str) -> Vec<u8> {
    let kids: String = (0..pages.len()).map(|at| format!("{} 0 R ", 4 + at * 2)).collect();
    let mut objects = vec![
        "<< /Type /Catalog /Pages 2 0 R >>".to_string(),
        format!("<< /Type /Pages /Count {} /Kids [ {kids}] >>", pages.len()),
        "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>".to_string(),
    ];
    for (at, page) in pages.iter().enumerate() {
        objects.push(format!(
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 600 800] /Contents {} 0 R \
             /Resources << /Font << /F1 3 0 R >> >> >>",
            5 + at * 2
        ));
        objects.push(format!("<< /Length {} >>\nstream\n{page}\nendstream", page.len()));
    }
    pdf_of(&objects, trailer)
}

#[derive(Default)]
struct Page<'a> {
    content: &'a str,
    catalog: &'a str,
    resources: &'a str,
    annotations: &'a str,
    extra: &'a [&'a str],
}

fn pdf_page(page: Page<'_>) -> Vec<u8> {
    let Page { content, catalog, resources, annotations, extra } = page;
    let mut objects = vec![
        format!("<< /Type /Catalog /Pages 2 0 R {catalog} >>"),
        "<< /Type /Pages /Count 1 /Kids [4 0 R] >>".to_string(),
        "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>".to_string(),
        format!(
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 600 800] /Contents 5 0 R /Annots [{annotations}] \
             /Resources << /Font << /F1 3 0 R >> {resources} >> >>"
        ),
        format!("<< /Length {} >>\nstream\n{content}\nendstream", content.len()),
    ];
    objects.extend(extra.iter().map(|object| object.to_string()));
    pdf_of(&objects, "")
}

fn pdf_of(objects: &[String], trailer: &str) -> Vec<u8> {
    let mut all = "%PDF-1.4\n".to_string();
    let mut places = Vec::new();
    for (at, object) in objects.iter().enumerate() {
        places.push(all.len());
        all.push_str(&format!("{} 0 obj\n{object}\nendobj\n", at + 1));
    }
    let start = all.len();
    all.push_str(&format!("xref\n0 {}\n0000000000 65535 f \n", objects.len() + 1));
    for place in places {
        all.push_str(&format!("{place:010} 00000 n \n"));
    }
    let count = objects.len() + 1;
    all.push_str(&format!("trailer\n<< /Size {count} /Root 1 0 R {trailer} >>\nstartxref\n{start}\n%%EOF"));
    all.into_bytes()
}

fn pdf(pages: &[&str]) -> Vec<u8> {
    pdf_with(pages, "")
}

fn at(x: u32, y: u32, text: &str) -> String {
    format!("BT /F1 12 Tf {x} {y} Td ({text}) Tj ET ")
}

fn read_once(ending: &str, content_type: &str, is_text: bool, data: &[u8]) -> Option<Reply> {
    read(ending, content_type, is_text, data, &mut Budget::within(LONGEST_CALL))
}

fn reply(ending: &str, data: &[u8]) -> Reply {
    read_once(ending, "application/octet-stream", false, data).expect("a document")
}

#[track_caller]
fn text(ending: &str, data: &[u8]) -> (String, bool) {
    let contents = reply(ending, data).unwrap();
    assert!(!contents.cut);
    (contents.text, contents.left_out)
}

#[track_caller]
fn problem(ending: &str, data: &[u8]) -> Problem {
    reply(ending, data).unwrap_err()
}

#[test]
fn a_word_file_is_read_in_order() {
    let row = |cells: &str| format!("<w:tbl><w:tr>{cells}</w:tr></w:tbl>");
    let cell = |text: &str| format!("<w:tc>{}</w:tc>", line(text));
    let body = format!("{}{}{}", line("Hello &amp; welcome &#33;"), row(&(cell("Tea") + &cell("4"))), line("Bye"));
    assert_eq!(text("docx", &word(&body)), ("Hello & welcome !\nTea\t4\nBye".to_string(), false));
}

#[test]
fn word_headers_notes_and_comments_are_labeled() {
    let part = |root: &str, text: &str| format!("<w:{root} xmlns:w=\"w\">{}</w:{root}>", line(text));
    let (header, notes, comments) = (part("hdr", "Top"), part("footnotes", "Small print"), part("comments", "Nice"));
    let data = word_with(
        &word_xml(&line("Body")),
        &[
            ("header", "header1.xml", &header),
            ("footnotes", "footnotes.xml", &notes),
            ("comments", "comments.xml", &comments),
        ],
    );
    let (text, _) = text("docx", &data);
    assert_eq!(text, "Body\n\nHeader:\nTop\n\nFootnotes:\nSmall print\n\nComments:\nNice");
}

#[test]
fn hidden_and_deleted_word_text_is_left_out() {
    let hidden = [
        "<w:p><w:r><w:rPr><w:vanish/></w:rPr><w:t>secret</w:t></w:r></w:p>",
        "<w:p><w:r><w:rPr><w:rStyle w:val=\"Gone\"/></w:rPr><w:t>secret</w:t></w:r></w:p>",
        "<w:p><w:pPr><w:pStyle w:val=\"Child\"/></w:pPr><w:r><w:t>secret</w:t></w:r></w:p>",
        "<w:p><w:del><w:r><w:t>secret</w:t></w:r></w:del></w:p>",
        "<w:p><w:moveFrom><w:r><w:t>secret</w:t></w:r></w:moveFrom></w:p>",
        "<w:tbl><w:tr><w:trPr><w:hidden/></w:trPr><w:tc><w:p><w:r><w:t>secret</w:t></w:r></w:p></w:tc></w:tr></w:tbl>",
    ];
    let styles = "<w:styles xmlns:w=\"w\"><w:style w:styleId=\"Gone\"><w:rPr><w:vanish/></w:rPr></w:style>\
                  <w:style w:styleId=\"Child\"><w:basedOn w:val=\"Gone\"/></w:style></w:styles>";
    for body in hidden {
        let data = word_with(&word_xml(&(line("Seen") + body)), &[("styles", "styles.xml", styles)]);
        assert_eq!(text("docx", &data), ("Seen".to_string(), true), "{body}");
    }
    let normal = "<w:styles xmlns:w=\"w\"><w:style w:type=\"paragraph\" w:default=\"1\" w:styleId=\"Normal\">\
                  <w:rPr><w:vanish/></w:rPr></w:style><w:style w:type=\"paragraph\" w:styleId=\"Shown\"><w:rPr>\
                  <w:vanish w:val=\"0\"/></w:rPr></w:style></w:styles>";
    let body = "<w:p><w:pPr><w:pStyle w:val=\"Shown\"/></w:pPr><w:r><w:t>Seen</w:t></w:r></w:p>".to_string()
        + &line("secret");
    let data = word_with(&word_xml(&body), &[("styles", "styles.xml", normal)]);
    assert_eq!(text("docx", &data), ("Seen".to_string(), true));
    let shown = "<w:p><w:r><w:rPr><w:vanish w:val=\"0\"/></w:rPr><w:t>Seen</w:t></w:r></w:p>";
    assert_eq!(text("docx", &word(shown)), ("Seen".to_string(), false));
}

const SHAPES: &str = "http://schemas.microsoft.com/office/word/2010/wordprocessingShape";

fn either(prefix: &str, address: &str, requires: &str, choice: &str, fallback: &str) -> Vec<u8> {
    let body = format!(
        "{}<w:p><w:r><mc:AlternateContent xmlns:mc=\"mc\"><mc:Choice Requires=\"{requires}\">{choice}</mc:Choice>\
         <mc:Fallback>{fallback}</mc:Fallback></mc:AlternateContent></w:r></w:p>",
        line("Seen")
    );
    let root = format!("<w:document xmlns:w=\"w\" xmlns:{prefix}=\"{address}\"><w:body>{body}</w:body></w:document>");
    word_with(&root, &[])
}

#[test]
fn the_version_an_office_app_shows_is_read() {
    let (new, old) = ("<w:t>New</w:t>", "<w:t>Old</w:t>");
    for (prefix, address, requires, shown, unseen) in [
        ("wps", SHAPES, "wps", "New", "Old"),
        ("any", SHAPES, "any", "New", "Old"),
        ("zz", "urn:nobody", "zz", "Old", "New"),
        ("wps", "urn:nobody", "wps", "Old", "New"),
        ("wps", SHAPES, "wps zz", "Old", "New"),
        ("wps", SHAPES, "", "Old", "New"),
    ] {
        let contents = reply("docx", &either(prefix, address, requires, new, old)).unwrap();
        assert_eq!(contents.text, format!("Seen\n{shown}"), "{prefix} {address} {requires}");
        assert!(contents.left_out && contents.unseen.contains(unseen), "{requires}: {contents:?}");
        assert!(!contents.unseen.contains(shown), "{requires}: {contents:?}");
    }
}

#[test]
fn a_second_version_with_the_same_text_needs_no_note() {
    let choice = "<wp:posOffset>120</wp:posOffset><w:t>Text </w:t><w:t>box</w:t>";
    let same = either("wps", SHAPES, "wps", choice, "<w:pict><w:t>Text box</w:t></w:pict>");
    assert_eq!(text("docx", &same), ("Seen\nText box".to_string(), false));
    let inner = format!(
        "<mc:AlternateContent><mc:Choice Requires=\"wps\">{choice}</mc:Choice>\
         <mc:Fallback><w:t>Text box</w:t></mc:Fallback></mc:AlternateContent>"
    );
    assert_eq!(text("docx", &either("wps", SHAPES, "wps", &inner, &inner)), ("Seen\nText box".to_string(), false));
    let picture = either("wps", SHAPES, "wps", choice, "<w:pict/>");
    assert_eq!(text("docx", &picture), ("Seen\nText box".to_string(), false));
}

#[test]
fn both_versions_inside_hidden_text_are_kept_for_checks() {
    let versions = "<w:p><w:del><mc:AlternateContent xmlns:mc=\"mc\"><mc:Choice Requires=\"zz\"><w:t>First</w:t></mc:Choice>\
                    <mc:Fallback><w:t>Second</w:t></mc:Fallback></mc:AlternateContent></w:del></w:p>";
    let contents = reply("docx", &word(&(line("Seen") + versions))).unwrap();
    assert_eq!(contents.text, "Seen");
    assert!(contents.unseen.contains("First") && contents.unseen.contains("Second"), "{contents:?}");
}

fn sheet_with_shapes(state: &str) -> Vec<u8> {
    let book = format!(r#"<workbook xmlns:r="r"><sheets><sheet name="Costs" {state} r:id="s1"/></sheets></workbook>"#);
    let sheet = r#"<worksheet><sheetData><row r="1"><c r="A1" t="str"><v>Tea</v></c></row></sheetData>
        <headerFooter><oddHeader>&amp;L&amp;"Arial,Bold"&amp;12&amp;K01+000Plan &amp;&amp; costs&amp;RPage &amp;P of &amp;N</oddHeader><oddFooter>&amp;CKeep safe</oddFooter></headerFooter>
        </worksheet>"#;
    let shape = |about: &str, text: &str| {
        format!(
            "<xdr:sp><xdr:nvSpPr><xdr:cNvPr {about}/></xdr:nvSpPr><xdr:txBody><a:p><a:r><a:t>{text}</a:t></a:r></a:p></xdr:txBody></xdr:sp>"
        )
    };
    let drawing = format!(
        "<xdr:wsDr xmlns:xdr=\"xdr\" xmlns:a=\"a\">{}{}</xdr:wsDr>",
        shape("", "Buy more"),
        shape("hidden=\"1\"", "secret")
    );
    let sheet_links = links(&[("d", "drawing", "../drawings/drawing1.xml")]);
    let drawing_links = links(&[("c", "chart", "../charts/chart1.xml")]);
    sheets_with(
        &book,
        "<sst/>",
        "<styleSheet/>",
        &[sheet],
        &[
            ("xl/worksheets/_rels/sheet1.xml.rels", &sheet_links),
            ("xl/drawings/drawing1.xml", &drawing),
            ("xl/drawings/_rels/drawing1.xml.rels", &drawing_links),
            ("xl/charts/chart1.xml", "<c:chart xmlns:c=\"c\"><c:v>Growth</c:v></c:chart>"),
        ],
    )
}

#[test]
fn text_boxes_and_page_headers_of_a_sheet_are_read() {
    let contents = reply("xlsx", &sheet_with_shapes("")).unwrap();
    let wanted = "Sheet Costs:\nTea\n\nHeader and footer of Costs:\nPlan & costs\nPage\u{20}of\nKeep safe\n\nText boxes in Costs:\nBuy more";
    assert_eq!(contents.text.replace("Page  of", "Page of"), wanted);
    assert!(contents.left_out && !contents.unchecked, "{contents:?}");
    assert!(contents.unseen.contains("secret") && contents.unseen.contains("Growth"), "{contents:?}");
}

#[test]
fn text_boxes_and_page_headers_of_a_hidden_sheet_stay_hidden() {
    let contents = reply("xlsx", &sheet_with_shapes("state=\"hidden\"")).unwrap();
    assert_eq!(contents.text, "");
    for part in ["Tea", "costs", "Keep safe", "Buy more", "secret", "Growth"] {
        assert!(contents.unseen.contains(part), "{part}: {contents:?}");
    }
}

#[test]
fn a_workbook_is_read_without_hidden_parts() {
    let book = r#"<workbook xmlns:r="r"><sheets><sheet name="Costs" r:id="s1"/><sheet name="Old" state="hidden" r:id="s2"/><sheet name="Older" state="veryHidden" r:id="s2"/></sheets></workbook>"#;
    let strings = "<sst><si><t>Item</t></si><si><r><t>Green </t></r><r><t>tea</t></r></si></sst>";
    let styles = r#"<styleSheet><cellXfs><xf numFmtId="0"/><xf numFmtId="14"/></cellXfs></styleSheet>"#;
    let first = r#"<worksheet><cols><col min="4" max="4" hidden="1"/></cols><sheetData>
        <row r="1"><c r="A1" t="s"><v>0</v></c><c r="C1" t="inlineStr"><is><t>Price</t></is></c><c r="D1"><v>99</v></c></row>
        <row r="2"><c r="A2" t="s"><v>1</v></c><c r="B2" s="1"><v>46000</v></c><c r="C2"><f>1+3</f><v>4</v></c></row>
        <row r="3" hidden="1"><c r="A3" t="str"><v>secret</v></c></row>
        </sheetData></worksheet>"#;
    let second = r#"<worksheet><sheetData><row r="1"><c r="A1" t="str"><v>secret</v></c></row></sheetData></worksheet>"#;
    let data = sheets(book, strings, styles, &[first, second]);
    let wanted = "Sheet Costs:\nItem\t\tPrice\nGreen tea\t2025-12-09\t4";
    assert_eq!(text("xlsx", &data), (wanted.to_string(), true));
}

#[test]
fn slides_are_read_in_order_without_hidden_ones() {
    let slide = |text: &str, show: &str| {
        format!(
            "<p:sld xmlns:p=\"p\" xmlns:a=\"a\"{show}><p:sp><p:nvSpPr><p:cNvPr/></p:nvSpPr>\
             <a:p><a:r><a:t>{text}</a:t></a:r></a:p></p:sp></p:sld>"
        )
    };
    let hidden_shape = "<p:sp><p:nvSpPr><p:cNvPr hidden=\"1\"/></p:nvSpPr><a:p><a:r><a:t>secret</a:t></a:r></a:p></p:sp></p:sld>";
    let first = slide("One", "").replace("</p:sld>", hidden_shape);
    let (second, third) = (slide("secret", " show=\"0\""), slide("Three", ""));
    let notes = "<p:notes xmlns:p=\"p\" xmlns:a=\"a\"><a:p><a:r><a:t>Smile</a:t></a:r></a:p></p:notes>";
    let order = r#"<p:sldId r:id="s3"/><p:sldId r:id="s2"/><p:sldId r:id="s1"/>"#;
    let data = slides(order, &[&first, &second, &third], notes);
    let wanted = "Slide 1:\nThree\n\nSlide 3:\nOne\n\nNotes for slide 3:\nSmile";
    assert_eq!(text("pptx", &data), (wanted.to_string(), true));
}

#[test]
fn a_pdf_is_read_page_by_page() {
    let first = at(50, 700, "Hello there") + &at(50, 680, "Second line");
    let data = pdf(&[&first, &at(50, 700, "Next page")]);
    let wanted = "Page 1:\nHello there\nSecond line\n\nPage 2:\nNext page";
    assert_eq!(text("pdf", &data), (wanted.to_string(), false));
}

#[test]
fn hidden_pdf_text_is_left_out() {
    let hidden = format!("BT 3 Tr ET {}", at(50, 600, "secret"));
    let data = pdf(&[&(at(50, 700, "Seen") + &hidden)]);
    assert_eq!(text("pdf", &data), ("Page 1:\nSeen".to_string(), true));
    let outside = at(50, 700, "Seen") + &at(5_000, 700, "secret");
    assert_eq!(text("pdf", &pdf(&[&outside])), ("Page 1:\nSeen".to_string(), true));
    for clip in ["0 0 10 10 re", "0 0 m 10 0 l 5 10 l h", "0 0 300 800 re W n 400 0 100 800 re"] {
        let clipped = format!("q {clip} W n {} Q {}", at(50, 600, "secret"), at(50, 700, "Seen"));
        let contents = reply("pdf", &pdf(&[&clipped])).unwrap();
        assert_eq!((contents.text.as_str(), contents.left_out), ("Page 1:\nSeen", true), "{clip}");
        assert!(contents.unseen.contains("secret"), "{clip}");
    }
}

#[test]
fn clipped_pdf_text_that_shows_is_read() {
    for clip in ["40 690 200 40 re", "0 0 m 600 0 l 600 800 l 0 800 l 0 0 l 300 0 l h", "55 0 500 800 re"] {
        let clipped = format!("q {clip} W n {} Q", at(50, 700, "Seen"));
        assert_eq!(text("pdf", &pdf(&[&clipped])), ("Page 1:\nSeen".to_string(), false), "{clip}");
    }
}

#[test]
fn pdf_text_behind_a_mask_is_noted() {
    let mask = "<< /Type /XObject /Subtype /Form /BBox [0 0 600 800] /Length 1 \
                /Group << /S /Transparency /CS /DeviceGray >> >>\nstream\n \nendstream";
    let form_text = at(50, 600, "Faint");
    let form = format!(
        "<< /Type /XObject /Subtype /Form /BBox [0 0 600 800] /Length {} /Group << /S /Transparency >> \
         /Resources << /Font << /F1 3 0 R >> >> >>\nstream\n{form_text}\nendstream",
        form_text.len()
    );
    for drawn in [form_text.as_str(), "/F Do"] {
        let contents = reply(
            "pdf",
            &pdf_page(Page {
                content: &format!("{} q /G gs {drawn} Q", at(50, 700, "Seen")),
                resources: "/ExtGState << /G << /SMask << /S /Luminosity /G 6 0 R >> >> >> /XObject << /F 7 0 R >>",
                extra: &[mask, &form],
                ..Default::default()
            }),
        )
        .unwrap();
        assert!(contents.left_out && contents.text.contains("Seen"), "{drawn}: {contents:?}");
    }
}

fn layered(state: &str) -> Vec<u8> {
    pdf_page(Page {
        content: &format!("{} /OC /L BDC {} EMC", at(50, 700, "Seen"), at(50, 600, "Extra")),
        catalog: &format!("/OCProperties << /OCGs [6 0 R] /D << {state} >> >>"),
        resources: "/Properties << /L 6 0 R >>",
        extra: &["<< /Type /OCG /Name (Extra) >>"],
        ..Default::default()
    })
}

fn annotated(annotation: &str) -> Vec<u8> {
    pdf_page(Page {
        content: &at(50, 700, "Seen"),
        annotations: annotation,
        extra: &[
            "<< /Type /XObject /Subtype /Form /BBox [0 0 100 20] /Length 0 >>\nstream\n\nendstream",
            "<< /FT /Tx /T (name) /V (secret) >>",
        ],
        ..Default::default()
    })
}

#[test]
fn an_ordinary_pdf_with_layers_or_fields_needs_no_note() {
    let files = [
        layered(""),
        layered("/BaseState /OFF /ON [6 0 R]"),
        annotated("<< /Subtype /Link /Rect [0 0 9 9] >>"),
        annotated("<< /Subtype /Link /Rect [0 0 9 9] /Contents ( ) >>"),
        annotated("<< /Subtype /Widget /FT /Btn /V /Off /Rect [0 0 9 9] >>"),
        annotated("<< /Subtype /Widget /FT /Tx /V (Ann) /Rect [0 0 100 20] /AP << /N 6 0 R >> >>"),
    ];
    for (at, data) in files.iter().enumerate() {
        let contents = reply("pdf", data).unwrap();
        assert!(!contents.left_out && !contents.unchecked, "{at}: {contents:?}");
    }
}

#[test]
fn text_under_a_scan_is_read() {
    let words = format!("BT 3 Tr ET {}", at(50, 600, "Found by a scanner"));
    let picture = "<< /Type /XObject /Subtype /Image /Width 1 /Height 1 /ColorSpace /DeviceGray \
                   /BitsPerComponent 8 /Length 1 >>\nstream\nA\nendstream";
    let scan = pdf_page(Page {
        content: &format!("q 600 0 0 800 0 0 cm /Scan Do Q {words}"),
        resources: "/XObject << /Scan 6 0 R >>",
        extra: &[picture],
        ..Default::default()
    });
    let note = "This page's text is invisible on the page. It may come from a scan.";
    assert_eq!(text("pdf", &scan).0, format!("Page 1:\n{note}\nFound by a scanner"));
}

#[test]
fn invisible_text_on_a_page_without_a_picture_is_left_out() {
    let words = format!("BT 3 Tr ET {}", at(50, 600, "secret"));
    let contents = reply("pdf", &pdf(&[&at(50, 700, "Seen"), &words])).unwrap();
    assert!(contents.text.contains("Seen") && !contents.text.contains("secret"), "{contents:?}");
    assert!(contents.left_out && contents.unseen.contains("secret"), "{contents:?}");
}

#[test]
fn cells_with_a_format_that_shows_nothing_are_left_out() {
    let book = r#"<workbook xmlns:r="r"><sheets><sheet name="Costs" r:id="s1"/></sheets></workbook>"#;
    let styles = r#"<styleSheet><numFmts><numFmt numFmtId="170" formatCode=";;;"/><numFmt numFmtId="171" formatCode=";;"/><numFmt numFmtId="172" formatCode="0;0;;@"/></numFmts><cellXfs><xf numFmtId="0"/><xf numFmtId="170"/><xf numFmtId="171"/><xf numFmtId="172"/></cellXfs></styleSheet>"#;
    let word = |style: u8, text: &str| format!("<c s=\"{style}\" t=\"inlineStr\"><is><t>{text}</t></is></c>");
    let number = |style: u8, value: &str| format!("<c s=\"{style}\"><v>{value}</v></c>");
    let cells = [word(0, "Seen"), word(1, "secret"), number(1, "4111"), word(2, "Words"), number(2, "4222"),
        number(3, "4333"), number(3, "0")];
    let sheet = format!("<worksheet><sheetData><row>{}</row></sheetData></worksheet>", cells.concat());
    let contents = reply("xlsx", &sheets(book, "<sst/>", styles, &[&sheet])).unwrap();
    for part in ["Seen", "Words", "4333"] {
        assert!(contents.text.contains(part), "{part}: {contents:?}");
    }
    for part in ["secret", "4111", "4222"] {
        assert!(!contents.text.contains(part) && contents.unseen.contains(part), "{part}: {contents:?}");
    }
    assert!(contents.left_out, "{contents:?}");
}

fn seen_in_sheet(before: &str) -> Contents {
    let book = r#"<workbook xmlns:r="r"><sheets><sheet name="Costs" r:id="s1"/></sheets></workbook>"#;
    let cell = |place: &str, text: &str| format!("<c r=\"{place}\" t=\"str\"><v>{text}</v></c>");
    let row = |more: &str, cells: &[String]| format!("<row {more}>{}</row>", cells.concat());
    let rows = row("r=\"1\"", &[cell("A1", "first"), cell("B1", "second"), cell("C1", "third")])
        + &row("r=\"2\" hidden=\"1\"", &[cell("B2", "fourth")])
        + &row("r=\"3\" hidden=\"0\"", &[cell("B3", "fifth")]);
    let sheet = format!("<worksheet>{before}<sheetData>{rows}</sheetData></worksheet>");
    reply("xlsx", &sheets(book, "<sst/>", "<styleSheet/>", &[&sheet])).unwrap()
}

#[test]
fn columns_with_no_width_unless_they_set_one_are_left_out() {
    let none = "<sheetFormatPr defaultRowHeight=\"15\" defaultColWidth=\"0\"/>";
    let with = |cols: &str| format!("{none}<cols>{cols}</cols>");
    let wide = "<col min=\"2\" max=\"2\" width=\"9\"/>";
    for (before, shown) in [
        (none.to_string(), vec![]),
        (with(wide), vec!["second", "fifth"]),
        (with("<col min=\"1\" max=\"16384\" width=\"9\"/>"), vec!["first", "second", "third", "fifth"]),
        (with("<col min=\"1\" max=\"1\" width=\"9\" hidden=\"1\"/><col min=\"3\" max=\"3\" width=\"9\"/>"), vec!["third"]),
        (with("<col min=\"1\" max=\"3\"/>"), vec![]),
        ("<sheetFormatPr defaultColWidth=\"9\"/>".to_string(), vec!["first", "second", "third", "fifth"]),
    ] {
        let contents = seen_in_sheet(&before);
        for word in ["first", "second", "third", "fourth", "fifth"] {
            assert_eq!(contents.text.contains(word), shown.contains(&word), "{word} {before}: {contents:?}");
            assert_eq!(contents.unseen.contains(word), !shown.contains(&word), "{word} {before}: {contents:?}");
        }
        assert!(contents.left_out, "{before}");
    }
}

#[test]
fn rows_written_in_a_sheet_that_hides_unused_rows_are_kept() {
    let contents = seen_in_sheet("<sheetFormatPr defaultRowHeight=\"15\" zeroHeight=\"1\"/>");
    assert_eq!(contents.text, "Sheet Costs:\nfirst\tsecond\tthird\n\n\tfifth", "{contents:?}");
    assert!(contents.unseen.contains("fourth") && contents.left_out, "{contents:?}");
}

fn text_box(place: &str, text: &str) -> String {
    format!(
        "<p:sp><p:nvSpPr><p:cNvPr id=\"2\"/></p:nvSpPr><p:spPr>{place}</p:spPr>\
         <p:txBody><a:p><a:r><a:t>{text}</a:t></a:r></a:p></p:txBody></p:sp>"
    )
}

fn spot(more: &str, x: i64, y: i64) -> String {
    format!("<a:xfrm{more}><a:off x=\"{x}\" y=\"{y}\"/><a:ext cx=\"100\" cy=\"50\"/></a:xfrm>")
}

fn one_slide(shapes: &str) -> Vec<u8> {
    let slide = format!("<p:sld xmlns:p=\"p\" xmlns:a=\"a\"><p:cSld><p:spTree>{shapes}</p:spTree></p:cSld></p:sld>");
    let notes = "<p:notes xmlns:p=\"p\" xmlns:a=\"a\"/>";
    slides_sized("<p:sldSz cx=\"1000\" cy=\"500\"/>", r#"<p:sldId r:id="s1"/>"#, &[&slide], notes)
}

#[test]
fn text_boxes_off_the_slide_are_left_out() {
    for (x, y) in [(-200, 10), (1_001, 10), (10, -60), (10, 501), (5_000_000_000, 10)] {
        let shapes = text_box(&spot("", 10, 10), "Seen") + &text_box(&spot("", x, y), "secret") + &text_box("", "After");
        let contents = reply("pptx", &one_slide(&shapes)).unwrap();
        assert!(contents.text.contains("Seen") && contents.text.contains("After"), "{x} {y}: {contents:?}");
        assert!(!contents.text.contains("secret") && contents.unseen.contains("secret"), "{x} {y}: {contents:?}");
        assert!(contents.left_out, "{x} {y}");
    }
    let table = "<p:graphicFrame><p:nvGraphicFramePr/><p:xfrm><a:off x=\"2000\" y=\"0\"/><a:ext cx=\"9\" cy=\"9\"/></p:xfrm>\
                 <a:graphic><a:p><a:r><a:t>secret</a:t></a:r></a:p></a:graphic></p:graphicFrame>";
    let contents = reply("pptx", &one_slide(&(table.to_string() + &text_box("", "After")))).unwrap();
    assert!(!contents.text.contains("secret") && contents.text.contains("After"), "{contents:?}");
}

fn group(x: i64, shapes: &str) -> String {
    format!(
        "<p:grpSp><p:nvGrpSpPr/><p:grpSpPr><a:xfrm><a:off x=\"{x}\" y=\"0\"/><a:ext cx=\"1000\" cy=\"500\"/>\
         <a:chOff x=\"5000\" y=\"0\"/><a:chExt cx=\"1000\" cy=\"500\"/></a:xfrm></p:grpSpPr>{shapes}</p:grpSp>"
    )
}

#[test]
fn text_boxes_that_touch_the_slide_are_read() {
    for shapes in [
        text_box(&spot("", -50, 10), "Seen"),
        text_box(&spot("", 990, 490), "Seen"),
        text_box(&spot(" rot=\"5400000\"", 10, -60), "Seen"),
        group(0, &text_box(&spot("", 5_100, 10), "Seen")),
    ] {
        assert_eq!(text("pptx", &one_slide(&shapes)), ("Slide 1:\nSeen".to_string(), false), "{shapes}");
    }
    let away = group(3_000, &text_box(&spot("", 5_100, 10), "secret")) + &text_box("", "After");
    let contents = reply("pptx", &one_slide(&away)).unwrap();
    assert!(!contents.text.contains("secret") && contents.text.contains("After"), "{contents:?}");
}

#[test]
fn files_without_text_say_so() {
    assert_eq!(problem("pdf", &pdf(&["0 0 100 100 re f"])), Problem::NoText);
    assert_eq!(problem("docx", &word("<w:p/>")), Problem::NoText);
}

#[test]
fn locked_files_are_told_apart() {
    let key = "41".repeat(32);
    let locked = format!(
        "/ID [<4141> <4141>] /Encrypt << /Filter /Standard /V 1 /R 2 /P -4 /O <{key}> /U <{key}> >>"
    );
    assert_eq!(problem("pdf", &pdf_with(&[&at(50, 700, "Hi")], &locked)), Problem::Locked);
    let mut old = OLE_START.to_vec();
    old.extend([0; 600]);
    assert_eq!(problem("xlsx", &old), Problem::Unsupported);
    old.extend("EncryptedPackage".encode_utf16().flat_map(u16::to_le_bytes));
    assert_eq!(problem("docx", &old), Problem::Locked);
    let mut entries = vec![entry("_rels/.rels", b"x")];
    entries[0].flags = LOCKED;
    assert_eq!(problem("docx", &zip(&entries)), Problem::Locked);
}

#[test]
fn a_name_that_does_not_match_is_refused() {
    let (word, pdf) = (word(&line("Hi")), pdf(&[&at(50, 700, "Hi")]));
    assert_eq!(problem("pdf", &word), Problem::Mismatch);
    assert_eq!(problem("xlsx", &word), Problem::Mismatch);
    assert_eq!(problem("docx", &pdf), Problem::Mismatch);
    assert_eq!(problem("docx", b"MZ\x90\0"), Problem::Mismatch);
    assert_eq!(problem("jpg", &pdf), Problem::Mismatch);
    assert_eq!(read_once("txt", "text/plain", true, &pdf), Some(Err(Problem::Mismatch)));
    assert_eq!(read_once("txt", "text/plain", true, b"about %PDF- files"), None);
    assert_eq!(read_once("zip", "application/zip", false, &word), None);
    assert_eq!(read_once("", WORD_TYPE, false, &word).unwrap().unwrap().family, Family::Word);
    assert_eq!(read_once("", "", false, &pdf).unwrap().unwrap().family, Family::Pdf);
}

#[test]
fn every_cut_short_file_ends_in_an_answer() {
    let files = [("docx", word(&line("Hello"))), ("pdf", pdf(&[&at(50, 700, "Hello")]))];
    for (ending, data) in &files {
        for size in 0..data.len() {
            if let Ok(contents) = reply(ending, &data[..size]) {
                assert_eq!((*ending, contents.text.as_str()), ("pdf", "Page 1:\nHello"), "{size}");
            }
        }
    }
}

#[test]
fn every_changed_byte_ends_in_an_answer() {
    for (ending, data) in [("docx", word(&line("Hello"))), ("pdf", pdf(&[&at(50, 700, "Hello")]))] {
        for place in 0..data.len() {
            for change in [0x01, 0x80, 0xff] {
                let mut data = data.clone();
                data[place] ^= change;
                let _ = reply(ending, &data);
            }
        }
    }
}

#[test]
fn malformed_office_files_are_damaged() {
    let same = [entry("_rels/.rels", b"a"), entry("_RELS/.rels", b"b")];
    assert_eq!(problem("docx", &zip(&same)), Problem::Damaged);
    for document in ["<w:document><w:p>", "<w:document></w:p></w:document>", "", "\u{1}"] {
        assert_eq!(problem("docx", &word_with(document, &[])), Problem::Damaged, "{document}");
    }
}

#[test]
fn entities_and_doctypes_are_refused() {
    let lol = "<!DOCTYPE d [<!ENTITY a SYSTEM \"file:///etc/passwd\">]>";
    let body = word_xml(&line("&a;"));
    assert_eq!(problem("docx", &word_with(&format!("{lol}{body}"), &[])), Problem::Damaged);
    assert_eq!(problem("docx", &word_with(&body, &[])), Problem::Damaged);
}

#[test]
fn outside_links_are_never_followed() {
    let root = format!(
        "<Relationships><Relationship Id=\"r1\" Type=\"{LINKS}/officeDocument\" \
         Target=\"http://example.test/a.xml\" TargetMode=\"External\"/></Relationships>"
    );
    assert_eq!(problem("docx", &package(&[("_rels/.rels", &root)])), Problem::Unsupported);
}

#[test]
fn deep_nesting_is_refused() {
    let deep = "<w:p>".repeat(100_000) + &"</w:p>".repeat(100_000);
    assert_eq!(problem("docx", &word(&deep)), Problem::Damaged);
    let deep = "[".repeat(200_000);
    let _ = reply("pdf", &pdf(&[&deep]));
}

fn word_bomb() -> Vec<u8> {
    let root = links(&[("r1", "officeDocument", "word/document.xml")]);
    let mut bomb = entry("word/document.xml", &vec![b' '; 60 << 20]);
    bomb.size = 10;
    zip(&[entry("_rels/.rels", root.as_bytes()), bomb])
}

#[test]
fn bombs_and_oversized_files_are_refused() {
    let data = word_bomb();
    assert!(data.len() < 1 << 20);
    assert_eq!(problem("docx", &data), Problem::TooBig);
    let mut big = b"%PDF-".to_vec();
    big.resize((32 << 20) + 1, b' ');
    assert_eq!(problem("pdf", &big), Problem::TooBig);
}

#[test]
fn very_long_text_is_cut_and_says_so() {
    let body = line(&"word ".repeat(1_000)).repeat(600);
    let contents = reply("docx", &word(&body)).unwrap();
    assert!(contents.cut);
    assert!(contents.text.len() <= 2_000_000);
}

#[test]
fn only_the_exact_hidden_argument_starts_the_reader() {
    let asks = |all: &[&str]| asked(all.iter().map(OsString::from));
    assert!(asks(&["bridge", CHILD_ARGUMENT]));
    assert!(!asks(&["bridge"]));
    assert!(!asks(&[CHILD_ARGUMENT]));
    assert!(!asks(&["bridge", CHILD_ARGUMENT, "more"]));
    assert!(!asks(&["bridge", "--verbose", CHILD_ARGUMENT]));
}

#[test]
fn only_so_many_files_are_read_at_once() {
    let turns = Turns::new(2);
    let first = turns.take(Duration::ZERO).unwrap();
    let _second = turns.take(Duration::ZERO).unwrap();
    assert!(turns.take(Duration::from_millis(20)).is_none());
    drop(first);
    assert!(turns.take(Duration::ZERO).is_some());
}

#[test]
fn waiting_for_a_turn_uses_up_the_time() {
    let (turns, budget) = (Turns::new(1), Budget::within(Duration::from_millis(30)));
    let ask = || ask_in_turn(&turns, || panic!("a reader was started"), b"", &budget);
    let taken = turns.take(Duration::ZERO).unwrap();
    assert_eq!(ask(), Err(Problem::OutOfTime));
    drop(taken);
    assert_eq!(ask(), Err(Problem::OutOfTime));
}

fn sheet_with_hidden_row(hidden: &str) -> Vec<u8> {
    let book = r#"<workbook xmlns:r="r"><sheets><sheet name="Costs" r:id="s1"/></sheets></workbook>"#;
    let row = |text: &str, more: &str| {
        format!("<row{more}><c t=\"inlineStr\"><is><t>{text}</t></is></c></row>")
    };
    let rows = row("Seen", "") + &row(hidden, " hidden=\"1\"");
    let sheet = format!("<worksheet><sheetData>{rows}</sheetData></worksheet>");
    sheets(book, "<sst/>", "<styleSheet/>", &[&sheet])
}

fn pdf_with_clear_text(hidden: &str) -> Vec<u8> {
    pdf(&[&format!("{}BT 3 Tr ET {}", at(50, 700, "Seen"), at(50, 600, hidden))])
}

#[test]
fn left_out_text_is_kept_apart_for_checks() {
    let cell = |more: &str| format!("<w:tbl><w:tr>{more}<w:tc>{}</w:tc></w:tr></w:tbl>", line("secret"));
    let slide = |text: &str, show: &str| {
        format!("<p:sld xmlns:p=\"p\" xmlns:a=\"a\"{show}><a:p><a:r><a:t>{text}</a:t></a:r></a:p></p:sld>")
    };
    let notes = "<p:notes xmlns:p=\"p\" xmlns:a=\"a\"><a:p><a:r><a:t>Smile</a:t></a:r></a:p></p:notes>";
    let order = r#"<p:sldId r:id="s1"/><p:sldId r:id="s2"/>"#;
    let run = "<w:p><w:r><w:rPr><w:vanish/></w:rPr><w:t>secret</w:t></w:r></w:p>";
    let deleted = "<w:p><w:del><w:r><w:delText>secret</w:delText></w:r></w:del></w:p>";
    let files = [
        ("docx", word(&(line("Seen") + run))),
        ("docx", word(&(line("Seen") + deleted))),
        ("docx", word(&(line("Seen") + &cell("<w:trPr><w:hidden/></w:trPr>")))),
        ("xlsx", sheet_with_hidden_row("secret")),
        ("pptx", slides(order, &[&slide("Seen", ""), &slide("secret", " show=\"0\"")], notes)),
        ("pdf", pdf_with_clear_text("secret")),
        ("pdf", pdf(&[&(at(50, 700, "Seen") + &at(5_000, 700, "secret"))])),
    ];
    for (place, (ending, data)) in files.iter().enumerate() {
        let contents = reply(ending, data).unwrap();
        assert!(contents.text.contains("Seen") && !contents.text.contains("secret"), "{place}: {contents:?}");
        assert_eq!(contents.unseen, "secret", "{place}");
        assert!(!contents.unchecked, "{place}");
    }
}

#[cfg(unix)]
mod reader {
    use std::process::Command;
    use std::time::{Duration, Instant};

    use super::super::documents::{ask_in_turn, ask_with, Budget, Problem, Reply, Turns};

    fn running(script: &str) -> Command {
        let mut command = Command::new("/bin/sh");
        command.args(["-c", script]);
        command
    }

    fn ask(script: &str, longest: Duration) -> Reply {
        ask_with(running(script), &vec![0; 1 << 20], longest)
    }

    #[test]
    fn files_share_one_time_limit() {
        let (turns, budget) = (Turns::new(1), Budget::within(Duration::from_millis(300)));
        let slow = ask_in_turn(&turns, || Some(running("exec sleep 60")), b"", &budget);
        assert_eq!(slow, Err(Problem::OutOfTime));
        let next = ask_in_turn(&turns, || panic!("another reader was started"), b"", &budget);
        assert_eq!(next, Err(Problem::OutOfTime));
    }

    #[test]
    fn a_crash_is_not_called_slow() {
        let (turns, budget) = (Turns::new(1), Budget::within(Duration::from_secs(20)));
        let reply = ask_in_turn(&turns, || Some(running("exit 3")), b"", &budget);
        assert_eq!(reply, Err(Problem::Failed));
    }

    #[test]
    fn an_answer_is_taken() {
        let answer = r#"cat > /dev/null; printf '{"Ok":{"family":"pdf","text":"Hi","unseen":"","left_out":false,"cut":false,"unchecked":false,"colors_unchecked":false}}'"#;
        assert_eq!(ask(answer, Duration::from_secs(10)).unwrap().text, "Hi");
        assert_eq!(ask(r#"printf '{"Err":"locked"}'"#, Duration::from_secs(10)), Err(Problem::Locked));
    }

    #[test]
    fn a_reader_that_never_answers_is_stopped() {
        let start = Instant::now();
        assert_eq!(ask("exec sleep 60", Duration::from_millis(300)), Err(Problem::Failed));
        assert!(start.elapsed() < Duration::from_secs(10));
    }

    #[test]
    fn a_reader_that_crashes_or_talks_nonsense_is_a_plain_error() {
        for script in ["kill -SEGV $$", "exit 3", "echo hello", "printf '{\"Ok\":{}}'", "exec cat /dev/zero"] {
            assert_eq!(ask(script, Duration::from_secs(20)), Err(Problem::Failed), "{script}");
        }
    }

    #[test]
    fn a_reader_that_cannot_start_is_a_plain_error() {
        let command = Command::new("/no/such/program");
        assert_eq!(ask_with(command, b"", Duration::from_secs(1)), Err(Problem::Failed));
    }
}

fn file(name: &str, content_type: &str, data: &[u8]) -> CachedAttachment {
    CachedAttachment {
        seq: 0,
        name: name.to_string(),
        content_type: content_type.to_string(),
        content_id: None,
        is_inline: false,
        size: data.len() as i64,
        data: data.to_vec(),
    }
}

async fn office_with(file: CachedAttachment) -> Office {
    let office = office().await;
    office.put(LETTER);
    office.db.replace_message_attachments("m1", &[file]).unwrap();
    office
}

#[tokio::test]
async fn a_document_is_shown_as_the_senders_words() {
    let office = office_with(file("plan.docx", WORD_TYPE, &word(&line("buried treasure")))).await;
    let text = office.ok("read_attachment", json!({"message_id": "m1"})).await;
    assert!(text.starts_with("The sender wrote the text below.") && text.contains("\nFile: plan.docx\n"), "{text}");
    assert!(text.contains("\nburied treasure\n--- end of file"), "{text}");
    assert!(!text.contains("isn't shown"), "{text}");
}

#[tokio::test]
async fn a_long_document_is_read_in_parts() {
    let body: String = (0..4_000).map(|at| line(&format!("line {at}"))).collect();
    let office = office_with(file("long.docx", WORD_TYPE, &word(&body))).await;
    let first = office.ok("read_attachment", json!({"message_id": "m1"})).await;
    assert!(first.contains("line 0\n") && first.contains("16000") && !first.contains("line 3999"), "{first}");
    let second = office.ok("read_attachment", json!({"message_id": "m1", "start": 32000})).await;
    assert!(second.contains("line 3999") && !second.contains("line 0\n"), "{second}");
}

#[tokio::test]
async fn left_out_text_is_told_but_not_shown() {
    let body = line("Seen") + "<w:p><w:r><w:rPr><w:vanish/></w:rPr><w:t>secret</w:t></w:r></w:p>";
    let office = office_with(file("plan.docx", WORD_TYPE, &word(&body))).await;
    let text = office.ok("read_attachment", json!({"message_id": "m1"})).await;
    assert!(text.contains("Some of this file isn't shown") && !text.contains("secret"), "{text}");
}

#[tokio::test]
async fn an_unreadable_document_says_why_and_what_to_do() {
    let cases = [
        (pdf(&["0 0 9 9 re f"]), "no text to read. It may be a scan"),
        (word(&line("Hi")), "isn't the kind of file its name says"),
        (b"%PDF-1.4 nothing".to_vec(), "is damaged"),
    ];
    for (data, reason) in cases {
        let office = office_with(file("a.pdf", "application/pdf", &data)).await;
        let text = office.refused("read_attachment", json!({"message_id": "m1"})).await;
        assert!(text.contains(reason) && text.contains("save_attachment"), "{text}");
    }
}

#[tokio::test]
async fn a_sign_in_code_in_a_document_is_hidden() {
    let hidden = "<w:p><w:r><w:rPr><w:vanish/></w:rPr><w:t>x</w:t></w:r></w:p>";
    let documents = [
        file("a.docx", WORD_TYPE, &word(&(line("Your code is 482913") + hidden))),
        file("a.pdf", "application/pdf", &pdf(&[&at(50, 700, "Your code is 482913")])),
    ];
    for document in documents {
        let mail = format!(
            "From: Ann <ann@friends.test>\r\nSubject: Fwd\r\nMIME-Version: 1.0\r\n\
             Content-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\nContent-Type: {}; name={}\r\n\
             Content-Transfer-Encoding: base64\r\n\r\n{}\r\n--b--\r\n",
            document.content_type,
            document.name,
            STANDARD.encode(&document.data)
        );
        for file in [document, file("fwd.eml", "message/rfc822", mail.as_bytes())] {
            let office = office_with(file).await;
            blocks::set_hides_codes(&office.db, false).unwrap();
            office.ok("read_attachment", json!({"message_id": "m1"})).await;
            blocks::set_hides_codes(&office.db, true).unwrap();
            for tool in ["read_attachment", "save_attachment"] {
                let text = office.refused(tool, json!({"message_id": "m1"})).await;
                assert!(!text.contains("482913"), "{text}");
            }
        }
    }
}

#[tokio::test]
async fn a_blocked_sender_stays_hidden_in_documents() {
    let body = line("From: Eve &lt;eve@blocked.test&gt;") + &line("Fine");
    let office = office_with(file("a.docx", WORD_TYPE, &word(&body))).await;
    blocks::add(&office.db, &Target::Sender("eve@blocked.test".into()), None, NOW).unwrap();
    let text = office.ok("read_attachment", json!({"message_id": "m1"})).await;
    assert!(!text.contains("eve@blocked.test"), "{text}");
    office.refused("save_attachment", json!({"message_id": "m1"})).await;
    blocks::add(&office.db, &Target::Sender("rosa@friends.test".into()), None, NOW).unwrap();
    office.refused("read_attachment", json!({"message_id": "m1"})).await;
}

const PLENTY: Duration = Duration::from_secs(300);
async fn office_with_all(files: &[CachedAttachment]) -> Office {
    let office = office().await;
    office.put(LETTER);
    let numbered: Vec<_> =
        files.iter().enumerate().map(|(at, file)| CachedAttachment { seq: at as i64, ..file.clone() }).collect();
    office.db.replace_message_attachments("m1", &numbered).unwrap();
    office
}

fn forward(office: &Office) -> Job {
    let files = files_on(&office.db, "m1", true).unwrap();
    Job::Forward { app_id: office.app_id.clone(), letter: note_to_rosa(), files }
}

fn save(office: &Office) -> Job {
    let files = files_on(&office.db, "m1", true).unwrap();
    Job::SaveFiles { app_id: office.app_id.clone(), files, folder: office.dir.path().join("saved") }
}

fn read_first(office: &Office) -> Job {
    let file = files_on(&office.db, "m1", true).unwrap().remove(0);
    Job::ReadFile { app_id: office.app_id.clone(), file, start: 0 }
}

#[tokio::test]
async fn left_out_text_is_checked_before_a_file_leaves() {
    let (code, sender) = ("Your code is 482913", "From: Eve eve@blocked.test");
    let files = |hidden: &str| {
        [
            file("a.xlsx", "application/octet-stream", &sheet_with_hidden_row(hidden)),
            file("a.pdf", "application/pdf", &pdf_with_clear_text(hidden)),
        ]
    };
    for (hidden, hides_codes) in [(code, true), (sender, false)] {
        for file in files(hidden) {
            let office = office_with(file).await;
            blocks::set_hides_codes(&office.db, false).unwrap();
            carried_out_within(&office, forward(&office), true, PLENTY).await.unwrap();
            assert_eq!(office.sent().len(), 1);
            match hides_codes {
                true => blocks::set_hides_codes(&office.db, true).unwrap(),
                false => {
                    blocks::add(&office.db, &Target::Sender("eve@blocked.test".into()), None, NOW).unwrap();
                }
            }
            for job in [forward(&office), save(&office)] {
                let refusal = carried_out_within(&office, job, true, PLENTY).await.unwrap_err();
                assert!(refusal.starts_with("Blocked") && !refusal.contains("482913"), "{refusal}");
            }
            assert_eq!(office.sent().len(), 1);
            assert!(!office.dir.path().join("saved").exists());
        }
    }
}

#[tokio::test]
async fn nothing_leaves_when_the_time_runs_out() {
    let document = file("a.docx", WORD_TYPE, &word(&line("Hello")));
    let office = office_with_all(&[document.clone(), document]).await;
    blocks::set_hides_codes(&office.db, true).unwrap();
    for job in [read_first(&office), forward(&office), save(&office)] {
        let refusal = carried_out_within(&office, job, true, Duration::ZERO).await.unwrap_err();
        assert!(refusal.starts_with("Explain") && refusal.contains("took too long"), "{refusal}");
        assert!(!refusal.contains("block") && !refusal.contains("Hello"), "{refusal}");
    }
    assert!(office.sent().is_empty());
    assert!(!office.dir.path().join("saved").exists());
}

#[tokio::test]
async fn files_share_one_document_limit() {
    let document = file("a.docx", WORD_TYPE, &word(&line("Hello")));
    let mut files = vec![document.clone(); 10];
    files.extend(vec![file("a.txt", "text/plain", b"Hello"); 3]);
    let office = office_with_all(&files).await;
    blocks::set_hides_codes(&office.db, true).unwrap();
    carried_out_within(&office, forward(&office), true, PLENTY).await.unwrap();
    files.push(document);
    let office = office_with_all(&files).await;
    blocks::set_hides_codes(&office.db, true).unwrap();
    for job in [forward(&office), save(&office)] {
        let refusal = carried_out_within(&office, job, true, PLENTY).await.unwrap_err();
        assert!(refusal.starts_with("Explain") && refusal.contains("couldn't be checked"), "{refusal}");
    }
    assert!(office.sent().is_empty());
    assert!(!office.dir.path().join("saved").exists());
}

const CODE: &str = "Your code is 482913";

fn long_line() -> String {
    "word ".repeat(405_000)
}

fn long_word_file() -> Vec<u8> {
    word(&(line(&long_line()) + &line(CODE)))
}

fn slides_with_hidden(hidden: &str) -> Vec<u8> {
    let slide = |text: &str, show: &str| {
        format!("<p:sld xmlns:p=\"p\" xmlns:a=\"a\"{show}><a:p><a:r><a:t>{text}</a:t></a:r></a:p></p:sld>")
    };
    let notes = "<p:notes xmlns:p=\"p\" xmlns:a=\"a\"><a:p><a:r><a:t>Smile</a:t></a:r></a:p></p:notes>";
    let order = r#"<p:sldId r:id="s1"/><p:sldId r:id="s2"/>"#;
    slides(order, &[&slide("Seen", ""), &slide(hidden, " show=\"0\"")], notes)
}

fn word_with_long_deletion() -> Vec<u8> {
    let deleted = |text: &str| format!("<w:p><w:del><w:r><w:delText>{text}</w:delText></w:r></w:del></w:p>");
    word(&(line("Seen") + &deleted(&long_line()) + &deleted(CODE)))
}

fn field_without_a_place() -> Vec<u8> {
    pdf_page(Page {
        content: &at(50, 700, "Seen"),
        catalog: "/AcroForm << /Fields [6 0 R] >>",
        extra: &["<< /FT /Tx /T (name) /V (secret) >>"],
        ..Default::default()
    })
}

#[test]
fn text_that_was_not_checked_is_noted() {
    let far: String = (0..51).map(|row| at(5_000, 700 - row * 12, &"abcdefghij".repeat(1_000))).collect();
    let long_cell = "word ".repeat(7_000) + CODE;
    let chunk = line("Seen") + r#"<w:altChunk r:id="c"/>"#;
    let files = [
        ("a long file", "docx", long_word_file()),
        ("long deleted text", "docx", word_with_long_deletion()),
        ("a long hidden slide", "pptx", slides_with_hidden(&(long_line() + CODE))),
        ("a broken hidden slide", "pptx", slides_with_hidden(&format!("</wrong>{CODE}"))),
        ("a long cell", "xlsx", sheet_with_hidden_row(&long_cell)),
        ("another file inside", "docx", word(&chunk)),
        ("a layer that is off", "pdf", layered("/OFF [6 0 R]")),
        ("layers that start off", "pdf", layered("/BaseState /OFF")),
        ("a field that is not drawn", "pdf", annotated("<< /Subtype /Widget /FT /Tx /V (secret) /Rect [0 0 9 9] >>")),
        ("a field with a shared value", "pdf", annotated("<< /Subtype /Widget /Parent 7 0 R /Rect [0 0 9 9] >>")),
        ("a hidden field", "pdf", annotated("<< /Subtype /Widget /FT /Tx /V (secret) /F 2 /Rect [0 0 9 9] /AP << /N 6 0 R >> >>")),
        ("a note that is not drawn", "pdf", annotated("<< /Subtype /Text /Contents (secret) /Rect [0 0 9 9] >>")),
        ("a field without a place", "pdf", field_without_a_place()),
        ("far too many letters off the page", "pdf", pdf(&[&(at(50, 700, "Seen") + &far)])),
    ];
    let missed: Vec<_> =
        files.iter().filter(|(_, ending, data)| !reply(ending, data).unwrap().unchecked).map(|file| file.0).collect();
    assert!(missed.is_empty(), "{missed:?}");
    for (name, ending, data) in files.iter().filter(|(_, ending, _)| *ending == "pdf") {
        assert!(reply(ending, data).unwrap().left_out, "{name}");
    }
}

#[track_caller]
fn assert_kept(office: &Office, outcome: Result<String, String>, case: &str) {
    let refusal = outcome.expect_err(case);
    assert!(refusal.starts_with("Explain") && refusal.contains("couldn't be checked"), "{case}: {refusal}");
    assert!(!refusal.contains("482913"), "{case}: {refusal}");
    assert_eq!(office.sent().len(), 1, "{case}");
    assert!(!office.dir.path().join("saved").exists(), "{case}");
}

async fn assert_stays_when_not_checked(name: &str, data: &[u8]) {
    let office = office_with(file(name, "application/octet-stream", data)).await;
    blocks::set_hides_codes(&office.db, false).unwrap();
    carried_out_within(&office, forward(&office), true, PLENTY).await.unwrap();
    assert_eq!(office.sent().len(), 1);
    blocks::set_hides_codes(&office.db, true).unwrap();
    for job in [forward(&office), save(&office)] {
        let outcome = carried_out_within(&office, job, true, PLENTY).await;
        assert_kept(&office, outcome, name);
    }
}

#[tokio::test]
async fn a_code_past_the_shown_limit_does_not_leave() {
    assert_stays_when_not_checked("long.docx", &long_word_file()).await;
}

#[tokio::test]
async fn a_code_past_the_hidden_limit_does_not_leave() {
    assert_stays_when_not_checked("deleted.docx", &word_with_long_deletion()).await;
    assert_stays_when_not_checked("slides.pptx", &slides_with_hidden(&(long_line() + CODE))).await;
}

#[tokio::test]
async fn a_hidden_part_that_cannot_be_read_does_not_leave() {
    assert_stays_when_not_checked("broken.pptx", &slides_with_hidden(&format!("</wrong>{CODE}"))).await;
}

#[tokio::test]
async fn a_document_that_cannot_be_read_does_not_leave() {
    let broken_slide = one_slide(&(text_box("", CODE) + "</wrong>"));
    assert!(matches!(problem("pptx", &broken_slide), Problem::Damaged));
    assert_stays_when_not_checked("broken.pptx", &broken_slide).await;
}

#[tokio::test]
async fn a_document_too_big_to_read_does_not_leave() {
    let bomb = word_bomb();
    assert_eq!(problem("docx", &bomb), Problem::TooBig);
    assert_stays_when_not_checked("big.docx", &bomb).await;
}

#[tokio::test]
async fn an_empty_file_still_leaves_while_codes_are_hidden() {
    let office = office_with(file("empty.docx", WORD_TYPE, b"")).await;
    blocks::set_hides_codes(&office.db, true).unwrap();
    carried_out_within(&office, forward(&office), true, PLENTY).await.unwrap();
    assert_eq!(office.sent().len(), 1);
}

fn slide_number(text: &str) -> String {
    format!(
        "<p:sp><p:nvSpPr><p:cNvPr id=\"3\"/><p:nvPr><p:ph type=\"sldNum\"/></p:nvPr></p:nvSpPr><p:spPr/>\
         <p:txBody><a:p><a:r><a:t>{text}</a:t></a:r></a:p></p:txBody></p:sp>"
    )
}

#[test]
fn text_in_place_of_a_slide_number_is_read() {
    for (text, is_shown) in [(CODE, true), ("482913", true), ("12", false), ("\u{2039}#\u{203a}", false)] {
        let shapes = text_box("", "Seen") + &slide_number(text) + &text_box("", "7");
        let contents = reply("pptx", &one_slide(&shapes)).unwrap();
        assert_eq!(contents.text.contains(text), is_shown, "{contents:?}");
        assert_eq!(contents.unseen.contains(text), !is_shown, "{contents:?}");
        assert!(contents.text.contains('7') && !contents.left_out && !contents.unchecked, "{contents:?}");
    }
}

fn table(cells: &[&str]) -> String {
    let cells: String = cells
        .iter()
        .map(|cell| format!("<a:tc><a:txBody><a:p><a:r><a:t>{cell}</a:t></a:r></a:p></a:txBody></a:tc>"))
        .collect();
    format!("<p:graphicFrame><a:graphic><a:graphicData><a:tbl><a:tr>{cells}</a:tr></a:tbl></a:graphicData></a:graphic></p:graphicFrame>")
}

#[test]
fn numbers_in_a_table_after_a_slide_number_are_read() {
    let away = holder("type=\"sldNum\"", &spot("", 5_000, 10), "12");
    for before in [slide_number("12"), away] {
        let shapes = before + &table(&["2024", "15", "500"]);
        let contents = reply("pptx", &one_slide(&shapes)).unwrap();
        for number in ["2024", "15", "500"] {
            assert!(contents.text.contains(number), "{number}: {contents:?}");
        }
        assert!(!contents.text.contains("12"), "{contents:?}");
    }
}

#[test]
fn a_table_after_a_box_placed_off_the_slide_by_its_layout_is_read() {
    let body = "type=\"body\" idx=\"1\"";
    let shapes = holder(body, "", "secret") + &table(&["Seen"]);
    let contents = reply("pptx", &deck(("", &shapes), ("", &holder(body, &spot("", 5_000, 10), "")), "")).unwrap();
    assert!(contents.text.contains("Seen") && !contents.text.contains("secret"), "{contents:?}");
}

#[test]
fn a_sentence_in_place_of_a_slide_number_keeps_its_numbers() {
    let runs = "Pay </a:t></a:r><a:r><a:t>500</a:t></a:r><a:r><a:t> today";
    let contents = reply("pptx", &one_slide(&slide_number(runs))).unwrap();
    assert!(contents.text.contains("Pay 500 today") && !contents.left_out, "{contents:?}");
}

#[test]
fn hidden_text_of_an_unused_background_is_checked() {
    let layout = text_box(&spot("", 5_000, 10), CODE);
    let slide = ("showMasterSp=\"0\"", text_box("", "Seen"));
    let contents = reply("pptx", &deck((slide.0, &slide.1), ("", &layout), "")).unwrap();
    assert!(!contents.text.contains(CODE) && contents.unseen.contains(CODE), "{contents:?}");
}

#[test]
fn slides_with_very_many_boxes_are_quick_to_read() {
    let many = |from: usize| -> String {
        (from..from + 80_000).map(|at| format!("<p:sp><p:nvPr><p:ph type=\"dt\" idx=\"{at}\"/></p:nvPr></p:sp>")).collect()
    };
    let data = deck(("", &(many(0) + &text_box("", "Seen"))), ("", &many(100_000)), &many(200_000));
    let start = std::time::Instant::now();
    assert!(reply("pptx", &data).unwrap().text.contains("Seen"));
    assert!(start.elapsed().as_secs() < 20, "{:?}", start.elapsed());
}

#[test]
fn reading_hints_in_a_sheet_are_checked() {
    let book = r#"<workbook xmlns:r="r"><sheets><sheet name="Costs" r:id="s1"/></sheets></workbook>"#;
    let hint = format!("<t>Seen</t><rPh sb=\"0\" eb=\"1\"><t>{CODE}</t></rPh>");
    let shared = format!("<sst><si>{hint}</si></sst>");
    let sheet = |cell: &str| format!("<worksheet><sheetData><row r=\"1\">{cell}</row></sheetData></worksheet>");
    let in_cell = sheet(&format!("<c r=\"A1\" t=\"inlineStr\"><is>{hint}</is></c>"));
    let in_list = sheet("<c r=\"A1\" t=\"s\"><v>0</v></c>");
    for (case, strings, sheet) in [("cell", "<sst/>", &in_cell), ("list", shared.as_str(), &in_list)] {
        let contents = reply("xlsx", &sheets(book, strings, "<styleSheet/>", &[sheet])).unwrap();
        assert!(contents.text.contains("Seen") && !contents.text.contains("482913"), "{case}: {contents:?}");
        assert!(contents.unseen.contains(CODE) && !contents.left_out, "{case}: {contents:?}");
    }
}

#[tokio::test]
async fn a_long_file_is_still_read_while_codes_are_hidden() {
    let office = office_with(file("long.docx", WORD_TYPE, &long_word_file())).await;
    blocks::set_hides_codes(&office.db, true).unwrap();
    let shown = carried_out_within(&office, read_first(&office), true, PLENTY).await.unwrap();
    assert!(shown.contains("word word") && shown.contains("Only the first part"));
}

#[test]
fn text_under_merged_cells_of_a_sheet_is_left_out() {
    let book =
        r#"<workbook xmlns:r="r"><sheets><sheet name="Costs" r:id="s1"/></sheets></workbook>"#;
    let cell = |place: &str, text: &str| format!("<c r=\"{place}\" t=\"str\"><v>{text}</v></c>");
    let first = cell("A1", "Seen") + &cell("B1", "secret") + &cell("C1", "beside");
    let second = cell("A2", "secret") + &cell("B2", "secret") + &cell("C2", "below");
    let sheet = format!(
        "<worksheet><sheetData><row r=\"1\">{first}</row><row r=\"2\">{second}</row></sheetData>\
         <mergeCells count=\"1\"><mergeCell ref=\"A1:B2\"/></mergeCells></worksheet>"
    );
    let contents = reply("xlsx", &sheets(book, "<sst/>", "<styleSheet/>", &[&sheet])).unwrap();
    assert_eq!(
        contents.text, "Sheet Costs:\nSeen\t\tbeside\n\t\tbelow",
        "{contents:?}"
    );
    assert!(
        contents.left_out && contents.unseen.contains("secret"),
        "{contents:?}"
    );
}

#[test]
fn text_under_merged_cells_of_a_slide_is_left_out() {
    for merged in ["hMerge=\"1\"", "vMerge=\"1\"", "vMerge=\"true\""] {
        let cell = |more: &str, text: &str| {
            format!(
                "<a:tc {more}><a:txBody><a:p><a:r><a:t>{text}</a:t></a:r></a:p></a:txBody></a:tc>"
            )
        };
        let row = cell("gridSpan=\"2\"", "Seen") + &cell(merged, "secret") + &cell("", "beside");
        let table = format!("<p:graphicFrame><a:graphic><a:tbl><a:tr>{row}</a:tr></a:tbl></a:graphic></p:graphicFrame>");
        let contents = reply("pptx", &one_slide(&table)).unwrap();
        assert!(
            contents.text.contains("Seen") && contents.text.contains("beside"),
            "{merged}: {contents:?}"
        );
        assert!(
            !contents.text.contains("secret") && contents.unseen.contains("secret"),
            "{merged}: {contents:?}"
        );
        assert!(contents.left_out, "{merged}");
    }
}

#[test]
fn text_under_merged_cells_of_a_word_table_is_left_out() {
    let cell =
        |more: &str, text: &str| format!("<w:tc><w:tcPr>{more}</w:tcPr>{}</w:tc>", line(text));
    let row = |cells: String| format!("<w:tr>{cells}</w:tr>");
    for merged in ["<w:vMerge/>", "<w:vMerge w:val=\"continue\"/>"] {
        let first = row(cell("<w:vMerge w:val=\"restart\"/>", "Seen") + &cell("", "beside"));
        let second = row(cell(merged, "secret") + &cell("", "below"));
        let body = format!("<w:tbl>{first}{second}</w:tbl>{}", line("After"));
        let contents = reply("docx", &word(&body)).unwrap();
        for shown in ["Seen", "beside", "below", "After"] {
            assert!(contents.text.contains(shown), "{merged}: {contents:?}");
        }
        assert!(
            !contents.text.contains("secret") && contents.unseen.contains("secret"),
            "{merged}: {contents:?}"
        );
        assert!(contents.left_out, "{merged}");
    }
}

#[test]
fn word_headers_that_no_page_shows_are_left_out() {
    let header = format!("<w:hdr xmlns:w=\"w\">{}</w:hdr>", line("Top"));
    let used = |kind: &str| format!("<w:headerReference w:type=\"{kind}\" r:id=\"iheader\"/>");
    let both = "<w:settings xmlns:w=\"w\"><w:evenAndOddHeaders/></w:settings>";
    let off = "<w:settings xmlns:w=\"w\"><w:evenAndOddHeaders w:val=\"0\"/></w:settings>";
    let none = "<w:settings xmlns:w=\"w\"/>";
    for (section, settings, is_shown) in [
        (used("default"), none, true),
        (used("first") + "<w:titlePg/>", none, true),
        (used("even"), both, true),
        (used("first"), none, false),
        (used("first") + "<w:titlePg w:val=\"0\"/>", none, false),
        (used("even"), none, false),
        (used("even"), off, false),
        (String::new(), none, false),
    ] {
        let body = line("Body") + &format!("<w:sectPr>{section}</w:sectPr>");
        let extra = [
            ("header", "header1.xml", header.as_str()),
            ("settings", "settings.xml", settings),
        ];
        let contents = reply("docx", &word_with(&word_xml(&body), &extra)).unwrap();
        assert_eq!(
            contents.text.contains("Top"),
            is_shown,
            "{section} {settings}: {contents:?}"
        );
        assert_eq!(
            contents.unseen.contains("Top"),
            !is_shown,
            "{section} {settings}: {contents:?}"
        );
        assert_eq!(
            contents.left_out, !is_shown,
            "{section} {settings}: {contents:?}"
        );
    }
}

#[test]
fn a_text_box_in_hidden_text_is_left_out() {
    let boxed = |look: &str| {
        let inner = format!("<w:drawing><w:txbxContent>{}</w:txbxContent></w:drawing>", line(CODE));
        format!("<w:p><w:r><w:rPr>{look}</w:rPr>{inner}</w:r></w:p>") + &line("After")
    };
    let contents = reply("docx", &word(&boxed("<w:vanish/>"))).unwrap();
    assert!(contents.text.contains("After") && !contents.text.contains("482913"), "{contents:?}");
    assert!(contents.unseen.contains(CODE) && contents.left_out, "{contents:?}");
    for look in ["", "<w:sz w:val=\"2\"/>"] {
        let contents = reply("docx", &word(&boxed(look))).unwrap();
        assert!(contents.text.contains(CODE) && !contents.left_out, "{look}: {contents:?}");
    }
}

#[test]
fn text_too_small_to_read_is_left_out_of_word_files() {
    let run = |look: &str| format!("<w:p><w:r><w:rPr>{look}</w:rPr><w:t>{CODE}</w:t></w:r></w:p>");
    let paragraph = format!("<w:p><w:pPr><w:pStyle w:val=\"Small\"/></w:pPr><w:r><w:t>{CODE}</w:t></w:r></w:p>");
    let styles = "<w:styles xmlns:w=\"w\"><w:style w:type=\"paragraph\" w:styleId=\"Small\"><w:rPr><w:sz w:val=\"2\"/></w:rPr></w:style>\
                  <w:style w:type=\"character\" w:styleId=\"Tiny\"><w:rPr><w:sz w:val=\"1\"/></w:rPr></w:style></w:styles>";
    for (body, is_shown) in [
        (run("<w:sz w:val=\"2\"/>"), false),
        (run("<w:sz w:val=\"12\"/>"), true),
        (run("<w:rStyle w:val=\"Tiny\"/>"), false),
        (run("<w:rStyle w:val=\"Tiny\"/><w:sz w:val=\"22\"/>"), true),
        (run("<w:vanish w:val=\"0\"/><w:sz w:val=\"2\"/>"), false),
        (run("<w:vanish/><w:sz w:val=\"22\"/>"), false),
        (run("<w:sz w:val=\"0.5pt\"/>"), false),
        (run("<w:sz w:val=\"0.1mm\"/>"), false),
        (run("<w:sz w:val=\"11pt\"/>"), true),
        (run("<w:sz w:val=\"4mm\"/>"), true),
        (paragraph, false),
    ] {
        let extra = [("styles", "styles.xml", styles)];
        let contents = reply("docx", &word_with(&word_xml(&(line("Seen") + &body)), &extra)).unwrap();
        assert_eq!(contents.text.contains(CODE), is_shown, "{body}: {contents:?}");
        assert_eq!(contents.unseen.contains(CODE), !is_shown, "{body}: {contents:?}");
        assert_eq!(contents.left_out, !is_shown, "{body}: {contents:?}");
    }
}

#[test]
fn hidden_text_in_word_styles_is_combined_the_way_word_does() {
    let style = |kind: &str, look: &str| format!("<w:style w:type=\"{kind}\" w:styleId=\"{kind}\"><w:rPr>{look}</w:rPr></w:style>");
    let (on, off) = ("<w:vanish/>", "<w:vanish w:val=\"0\"/>");
    for (default, paragraph, character, own, is_shown) in [
        ("", on, "", "", false),
        ("", "", on, "", false),
        ("", on, off, "", false),
        ("", on, on, "", true),
        ("", off, off, "", true),
        (on, off, "", "", false),
        (on, off, off, "", false),
        ("", on, off, off, true),
        (on, "", "", off, true),
        ("", on, on, on, false),
    ] {
        let styles = format!(
            "<w:styles xmlns:w=\"w\"><w:docDefaults><w:rPrDefault><w:rPr>{default}</w:rPr></w:rPrDefault></w:docDefaults>{}{}</w:styles>",
            style("paragraph", paragraph), style("character", character)
        );
        let body = format!(
            "<w:p><w:pPr><w:pStyle w:val=\"paragraph\"/></w:pPr><w:r><w:rPr><w:rStyle w:val=\"character\"/>{own}</w:rPr><w:t>{CODE}</w:t></w:r></w:p>"
        );
        let file = word_with(&word_xml(&(line("Seen") + &body)), &[("styles", "styles.xml", &styles)]);
        let contents = reply("docx", &file).unwrap();
        let case = [default, paragraph, character, own];
        assert_eq!(contents.text.contains(CODE), is_shown, "{case:?}: {contents:?}");
        assert_eq!(contents.unseen.contains(CODE), !is_shown, "{case:?}: {contents:?}");
    }
}

#[test]
fn text_shrunk_to_nothing_is_left_out_of_slides() {
    for (scale, is_shown) in [("1000", false), ("1%", false), ("25000", true), ("62.5%", true)] {
        let shrunk = format!("<a:bodyPr><a:normAutofit fontScale=\"{scale}\"/></a:bodyPr>");
        let small = text_box("", CODE).replacen("<a:p>", &format!("{shrunk}<a:p>"), 1);
        assert!(small.contains(&shrunk), "{small}");
        let contents = reply("pptx", &one_slide(&(small + &text_box("", "After")))).unwrap();
        assert!(contents.text.contains("After"), "{scale}: {contents:?}");
        assert_eq!(contents.text.contains(CODE), is_shown, "{scale}: {contents:?}");
        assert_eq!(contents.left_out, !is_shown, "{scale}: {contents:?}");
    }
}

#[test]
fn small_text_in_place_of_a_slide_number_is_left_out() {
    let number = holder("type=\"sldNum\"", "", CODE).replacen("<a:r>", "<a:r><a:rPr sz=\"100\"/>", 1);
    let contents = reply("pptx", &one_slide(&(number + &text_box("", "After")))).unwrap();
    assert!(contents.text.contains("After") && !contents.text.contains(CODE), "{contents:?}");
    assert!(contents.unseen.contains(CODE) && contents.left_out, "{contents:?}");
}

#[test]
fn slide_text_shrunk_to_almost_nothing_is_left_out() {
    for (size, scale, is_shown) in [("900", "10000", false), ("200", "12000", false), ("1800", "25000", true)] {
        let shrunk = format!("<a:bodyPr><a:normAutofit fontScale=\"{scale}\"/></a:bodyPr><a:p>");
        let shape = text_box("", CODE)
            .replacen("<a:p>", &shrunk, 1)
            .replacen("<a:r>", &format!("<a:r><a:rPr sz=\"{size}\"/>"), 1);
        assert!(shape.contains("fontScale") && shape.contains("sz="), "{shape}");
        let contents = reply("pptx", &one_slide(&(text_box("", "Seen") + &shape))).unwrap();
        assert!(contents.text.contains("Seen"), "{contents:?}");
        assert_eq!(contents.text.contains(CODE), is_shown, "{size} at {scale}: {contents:?}");
        assert_eq!(contents.left_out, !is_shown, "{size} at {scale}: {contents:?}");
    }
}

#[test]
fn a_style_that_does_not_exist_keeps_the_usual_look() {
    let styles = "<w:styles xmlns:w=\"w\"><w:style w:type=\"paragraph\" w:default=\"1\" w:styleId=\"Normal\">\
                  <w:rPr><w:vanish/></w:rPr></w:style></w:styles>";
    let body = format!(
        "<w:p><w:r><w:rPr><w:vanish w:val=\"0\"/></w:rPr><w:t>Seen</w:t></w:r></w:p>\
         <w:p><w:pPr><w:pStyle w:val=\"Nope\"/></w:pPr><w:r><w:t>{CODE}</w:t></w:r></w:p>"
    );
    let contents = reply("docx", &word_with(&word_xml(&body), &[("styles", "styles.xml", styles)])).unwrap();
    assert!(contents.text.contains("Seen") && !contents.text.contains(CODE), "{contents:?}");
    assert!(contents.left_out, "{contents:?}");
}

#[test]
fn text_too_small_to_read_is_left_out_of_slides() {
    for (size, is_shown) in [("100", false), ("800", true)] {
        let run = format!("</a:t></a:r><a:r><a:rPr sz=\"{size}\"/><a:t>{CODE}</a:t></a:r><a:r><a:t>After");
        let contents = reply("pptx", &one_slide(&text_box("", &format!("Seen{run}")))).unwrap();
        assert!(contents.text.contains("Seen") && contents.text.contains("After"), "{contents:?}");
        assert_eq!(contents.text.contains(CODE), is_shown, "{contents:?}");
        assert_eq!(contents.left_out, !is_shown, "{contents:?}");
    }
}

#[test]
fn charts_in_word_files_are_checked() {
    let chart = format!("<c:chart xmlns:c=\"c\" xmlns:a=\"a\"><a:p><a:r><a:t>{CODE}</a:t></a:r></a:p></c:chart>");
    for kind in ["chart", "chartEx", "diagramData"] {
        let name = format!("{kind}1.xml");
        let direct = [(kind, name.as_str(), chart.as_str())];
        let from_header = links(&[("c", kind, &name)]);
        let header = format!("<w:hdr xmlns:w=\"w\">{}</w:hdr>", line("Top"));
        let in_header = [
            ("header", "header1.xml", header.as_str()),
            ("other", "_rels/header1.xml.rels", from_header.as_str()),
            ("another", name.as_str(), chart.as_str()),
        ];
        for extra in [&direct[..], &in_header[..]] {
            let contents = reply("docx", &word_with(&word_xml(&line("Seen")), extra)).unwrap();
            assert!(contents.text.contains("Seen") && !contents.text.contains("482913"), "{contents:?}");
            assert!(contents.unseen.contains(CODE) && contents.left_out, "{kind}: {contents:?}");
        }
    }
}

#[test]
fn symbols_and_word_art_in_word_files_are_checked() {
    let symbols: String = "482913".chars().map(|digit| format!("<w:sym w:font=\"Arial\" w:char=\"F0{:02X}\"/>", digit as u32)).collect();
    let contents = reply("docx", &word(&(line("Seen") + &format!("<w:p><w:r>{symbols}</w:r></w:p>")))).unwrap();
    assert!(contents.text.contains("Seen") && contents.unseen.contains("482913"), "{contents:?}");
    assert!(contents.left_out, "{contents:?}");
    let art = |look: &str| format!("<w:p><w:r><w:rPr>{look}</w:rPr><w:pict><v:shape xmlns:v=\"v\"><v:textpath string=\"DRAFT\"/></v:shape></w:pict></w:r></w:p>");
    let contents = reply("docx", &word(&(line("Seen") + &art("")))).unwrap();
    assert!(contents.text.contains("DRAFT") && !contents.left_out, "{contents:?}");
    let contents = reply("docx", &word(&(line("Seen") + &art("<w:vanish/>")))).unwrap();
    assert!(!contents.text.contains("DRAFT") && contents.unseen.contains("DRAFT"), "{contents:?}");
}

fn holder(look: &str, place: &str, text: &str) -> String {
    format!(
        "<p:sp><p:nvSpPr><p:cNvPr id=\"4\"/><p:nvPr><p:ph {look}/></p:nvPr></p:nvSpPr><p:spPr>{place}</p:spPr>\
         <p:txBody><a:p><a:r><a:t>{text}</a:t></a:r></a:p></p:txBody></p:sp>"
    )
}

fn deck(slide: (&str, &str), layout: (&str, &str), master: &str) -> Vec<u8> {
    let part = |name: &str, (look, shapes): (&str, &str)| {
        format!("<p:{name} xmlns:p=\"p\" xmlns:a=\"a\" {look}><p:cSld><p:spTree>{shapes}</p:spTree></p:cSld></p:{name}>")
    };
    package(&[
        ("_rels/.rels", &links(&[("r1", "officeDocument", "ppt/presentation.xml")])),
        (
            "ppt/presentation.xml",
            "<p:presentation xmlns:p=\"p\" xmlns:r=\"r\"><p:sldIdLst><p:sldId r:id=\"s1\"/><p:sldId r:id=\"s2\"/></p:sldIdLst>\
             <p:sldSz cx=\"1000\" cy=\"500\"/></p:presentation>",
        ),
        (
            "ppt/_rels/presentation.xml.rels",
            &links(&[("s1", "slide", "slides/slide1.xml"), ("s2", "slide", "slides/slide2.xml")]),
        ),
        ("ppt/slides/slide1.xml", &part("sld", slide)),
        ("ppt/slides/slide2.xml", &part("sld", ("", &text_box("", "Second")))),
        ("ppt/slides/_rels/slide1.xml.rels", &links(&[("l", "slideLayout", "../slideLayouts/slideLayout1.xml")])),
        ("ppt/slideLayouts/slideLayout1.xml", &part("sldLayout", layout)),
        (
            "ppt/slideLayouts/_rels/slideLayout1.xml.rels",
            &links(&[("m", "slideMaster", "../slideMasters/slideMaster1.xml")]),
        ),
        ("ppt/slideMasters/slideMaster1.xml", &part("sldMaster", ("", master))),
    ])
}

#[test]
fn a_box_placed_off_the_slide_by_its_layout_is_left_out() {
    let off = spot("", 5_000, 10);
    let on = spot("", 10, 10);
    let body = "type=\"body\" idx=\"1\"";
    let prompt = |place: &str| holder(body, place, "Add text");
    let master = |place: &str| holder("type=\"body\"", place, "Edit text");
    for (case, slide_place, layout, master, is_shown) in [
        ("layout", "", prompt(&off), master(&on), false),
        ("master", "", prompt(""), master(&off), false),
        ("layout wins", "", prompt(&on), master(&off), true),
        ("slide wins", on.as_str(), prompt(&off), master(&off), true),
        ("ordinary", "", prompt(&on), master(&on), true),
    ] {
        let shapes = holder(body, slide_place, CODE) + &text_box("", "After");
        let contents = reply("pptx", &deck(("", &shapes), ("", &layout), &master)).unwrap();
        assert!(contents.text.contains("After") && contents.text.contains("Second"), "{case}: {contents:?}");
        assert_eq!(contents.text.contains(CODE), is_shown, "{case}: {contents:?}");
        assert_eq!(contents.unseen.contains(CODE), !is_shown, "{case}: {contents:?}");
        assert_eq!(contents.left_out, !is_shown, "{case}: {contents:?}");
        assert!(!contents.text.contains("Add text") && !contents.text.contains("Edit text"), "{case}: {contents:?}");
    }
}

#[test]
fn text_on_the_slide_background_is_read() {
    let layout = text_box("", "From the layout") + &holder("type=\"title\"", "", "Add a title");
    let master = text_box("", "From the master");
    let hides = "showMasterSp=\"0\"";
    for (slide_look, layout_look, shows_layout, shows_master) in
        [("", "", true, true), ("", hides, true, false), (hides, "", false, false)]
    {
        let slide = text_box("", "Seen");
        let contents = reply("pptx", &deck((slide_look, &slide), (layout_look, &layout), &master)).unwrap();
        for (text, is_shown) in [("From the layout", shows_layout), ("From the master", shows_master)] {
            assert_eq!(contents.text.contains(text), is_shown, "{contents:?}");
            assert_eq!(contents.unseen.contains(text), !is_shown, "{contents:?}");
        }
        assert!(contents.text.contains("Seen") && !contents.text.contains("Add a title"), "{contents:?}");
        assert!(!contents.left_out && !contents.unchecked, "{contents:?}");
    }
}

#[test]
fn a_font_that_cannot_be_read_is_reported() {
    let form = "<< /Type /XObject /Subtype /Form /BBox [0 0 600 800] /Resources << /Font << /F2 7 0 R >> >> /Length 43 >>\n\
                stream\nBT /F2 12 Tf 50 600 Td (Odd letters) Tj ET  \nendstream";
    for (font, is_read) in [
        ("<< /Type /Font /Subtype /Type0 /BaseFont /Odd /Encoding /Identity-H >>", false),
        ("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>", true),
    ] {
        let contents = reply(
            "pdf",
            &pdf_page(Page {
                content: &format!("{} /X1 Do", at(50, 700, "Seen")),
                resources: "/XObject << /X1 6 0 R >>",
                extra: &[form, font],
                ..Default::default()
            }),
        )
        .unwrap();
        assert!(contents.text.contains("Seen"), "{contents:?}");
        assert_eq!(contents.left_out, !is_read, "{font}: {contents:?}");
        assert_eq!(contents.unchecked, !is_read, "{font}: {contents:?}");
    }
}

#[test]
fn a_part_that_is_missing_is_reported() {
    let header = links(&[("h", "header", "header1.xml")]);
    let document = word_xml(&line("Seen"));
    let root = links(&[("r1", "officeDocument", "word/document.xml")]);
    let word = package(&[("_rels/.rels", &root), ("word/document.xml", &document), ("word/_rels/document.xml.rels", &header)]);
    let slide = format!("<p:sld xmlns:p=\"p\" xmlns:a=\"a\">{}</p:sld>", text_box("", "Seen"));
    let order = r#"<p:sldId r:id="s1"/><p:sldId r:id="s9"/>"#;
    let slides = slides(order, &[&slide], "<p:notes xmlns:p=\"p\"/>");
    let sheet = "<worksheet><sheetData><row r=\"1\"><c r=\"A1\" t=\"inlineStr\"><is><t>Seen</t></is></c></row></sheetData></worksheet>";
    let book = |more: &str| format!("<workbook xmlns:r=\"r\"><sheets><sheet name=\"A\" r:id=\"s1\"/>{more}</sheets></workbook>");
    let sheets = sheets(&book("<sheet name=\"B\" r:id=\"s9\"/>"), "<sst/>", "<styleSheet/>", &[sheet]);
    let without_strings = package(&[
        ("_rels/.rels", &links(&[("r1", "officeDocument", "xl/workbook.xml")])),
        ("xl/workbook.xml", &book("")),
        ("xl/_rels/workbook.xml.rels", &links(&[("s1", "worksheet", "sheet1.xml"), ("t", "sharedStrings", "strings.xml")])),
        ("xl/sheet1.xml", sheet),
    ]);
    for (case, ending, data) in
        [("header", "docx", word), ("slide", "pptx", slides), ("sheet", "xlsx", sheets), ("strings", "xlsx", without_strings)]
    {
        let contents = reply(ending, &data).unwrap();
        assert!(contents.text.contains("Seen"), "{case}: {contents:?}");
        assert!(contents.left_out && contents.unchecked, "{case}: {contents:?}");
    }
}

#[test]
fn word_text_the_same_color_as_its_background_is_left_out() {
    let run = |look: &str, text: &str| format!("<w:p><w:r><w:rPr>{look}</w:rPr><w:t>{text}</w:t></w:r></w:p>");
    let body = line("Seen")
        + &run("<w:color w:val=\"FFFFFF\"/>", "secret")
        + &run("<w:color w:val=\"FFFFFF\"/><w:shd w:val=\"clear\" w:fill=\"000000\"/>", "Reversed");
    let contents = reply("docx", &word(&body)).unwrap();
    assert_eq!(contents.text, "Seen\n\nReversed", "{contents:?}");
    assert!(contents.unseen.contains("secret") && contents.left_out, "{contents:?}");
    assert!(!contents.colors_unchecked, "{contents:?}");
    let themed = run("<w:shd w:val=\"clear\" w:themeFill=\"text1\"/>", "Words");
    assert!(reply("docx", &word(&themed)).unwrap().colors_unchecked);
}

#[test]
fn sheet_cells_the_same_color_as_their_fill_are_left_out() {
    let styles = "<styleSheet><fonts><font/><font><color rgb=\"FFFFFFFF\"/></font></fonts>\
                  <fills><fill/><fill><patternFill patternType=\"solid\"><fgColor rgb=\"FF000000\"/></patternFill></fill></fills>\
                  <cellXfs><xf/><xf fontId=\"1\"/><xf fontId=\"1\" fillId=\"1\"/></cellXfs></styleSheet>";
    let book = r#"<workbook xmlns:r="r"><sheets><sheet name="Costs" r:id="s1"/></sheets></workbook>"#;
    let cell = |style: usize, text: &str| format!("<c s=\"{style}\" t=\"str\"><v>{text}</v></c>");
    let cells = cell(0, "Seen") + &cell(1, "secret") + &cell(2, "Reversed");
    let sheet = format!("<worksheet><sheetData><row>{cells}</row></sheetData></worksheet>");
    let contents = reply("xlsx", &sheets(book, "<sst/>", styles, &[&sheet])).unwrap();
    assert!(contents.text.contains("Seen") && contents.text.contains("Reversed"), "{contents:?}");
    assert!(!contents.text.contains("secret") && contents.unseen.contains("secret"), "{contents:?}");
    assert!(!contents.colors_unchecked, "{contents:?}");
}

#[test]
fn sheet_words_the_same_color_as_their_cell_are_left_out() {
    let styles = "<styleSheet><fonts><font/></fonts><fills><fill/></fills><cellXfs><xf/></cellXfs></styleSheet>";
    let book = r#"<workbook xmlns:r="r"><sheets><sheet name="Costs" r:id="s1"/></sheets></workbook>"#;
    let runs = |first: &str, second: &str| {
        format!("<r><t>{first} </t></r><r><rPr><color rgb=\"FFFFFFFF\"/></rPr><t>{second}</t></r>")
    };
    let strings = format!("<sst><si>{}</si></sst>", runs("Seen", "secret"));
    let cells = format!("<c t=\"s\"><v>0</v></c><c t=\"inlineStr\"><is>{}</is></c>", runs("Shown", "hidden"));
    let sheet = format!("<worksheet><sheetData><row>{cells}</row></sheetData></worksheet>");
    let contents = reply("xlsx", &sheets(book, &strings, styles, &[&sheet])).unwrap();
    assert!(contents.text.contains("Seen") && contents.text.contains("Shown"), "{contents:?}");
    assert!(!contents.text.contains("secret") && !contents.text.contains("hidden"), "{contents:?}");
    assert!(contents.unseen.contains("secret") && contents.unseen.contains("hidden"), "{contents:?}");
}

#[test]
fn word_table_shading_is_the_background_of_its_cells() {
    let run = |color: &str, text: &str| {
        format!("<w:p><w:r><w:rPr><w:color w:val=\"{color}\"/></w:rPr><w:t>{text}</w:t></w:r></w:p>")
    };
    let cells = format!("<w:tr><w:tc>{}{}</w:tc></w:tr>", run("FFFFFF", "Reversed"), run("000000", "secret"));
    let table = format!("<w:tbl><w:tblPr><w:shd w:val=\"clear\" w:fill=\"000000\"/></w:tblPr>{cells}</w:tbl>");
    let contents = reply("docx", &word(&table)).unwrap();
    assert!(contents.text.contains("Reversed") && !contents.text.contains("secret"), "{contents:?}");
    assert!(contents.unseen.contains("secret"), "{contents:?}");
}

#[test]
fn slide_text_the_same_color_as_its_shape_is_left_out() {
    let fill = |color: &str| format!("<a:solidFill><a:srgbClr val=\"{color}\"/></a:solidFill>");
    let shape = |ink: &str, text: &str| {
        format!(
            "<p:sp><p:spPr>{}</p:spPr><p:txBody><a:p><a:r><a:rPr>{}</a:rPr><a:t>{text}</a:t></a:r></a:p></p:txBody></p:sp>",
            fill("FFFFFF"),
            fill(ink)
        )
    };
    let contents = reply("pptx", &one_slide(&(shape("000000", "Seen") + &shape("FFFFFF", "secret")))).unwrap();
    assert!(contents.text.contains("Seen") && !contents.text.contains("secret"), "{contents:?}");
    assert!(contents.unseen.contains("secret") && contents.left_out, "{contents:?}");
    assert!(contents.colors_unchecked, "{contents:?}");
}

#[test]
fn word_colors_that_depend_on_the_theme_or_page_are_reported() {
    let run = |look: &str| format!("<w:p><w:r><w:rPr>{look}</w:rPr><w:t>Words</w:t></w:r></w:p>");
    let themed = run("<w:color w:val=\"000000\" w:themeColor=\"background1\"/>");
    assert!(reply("docx", &word(&themed)).unwrap().colors_unchecked);
    let filled = run("<w:color w:val=\"000000\"/><w:shd w:val=\"clear\" w:fill=\"000000\" w:themeFill=\"background1\"/>");
    let contents = reply("docx", &word(&filled)).unwrap();
    assert!(contents.text.contains("Words") && contents.colors_unchecked, "{contents:?}");
}

#[test]
fn sheet_number_colors_are_reported() {
    let styles = "<styleSheet><numFmts><numFmt numFmtId=\"170\" formatCode=\"[Color2]0\"/></numFmts><fonts><font/></fonts>\
                  <fills><fill/></fills><cellXfs><xf numFmtId=\"170\"/></cellXfs></styleSheet>";
    let book = r#"<workbook xmlns:r="r"><sheets><sheet name="Costs" r:id="s1"/></sheets></workbook>"#;
    let sheet = "<worksheet><sheetData><row><c s=\"0\"><v>5</v></c></row></sheetData></worksheet>";
    assert!(reply("xlsx", &sheets(book, "<sst/>", styles, &[sheet])).unwrap().colors_unchecked);
}

#[test]
fn nearly_transparent_pdf_text_is_left_out() {
    let faint = format!("/Faint gs {}", at(50, 600, "secret"));
    let data = pdf_page(Page {
        content: &(at(50, 700, "Seen") + &faint),
        resources: "/ExtGState << /Faint << /ca 0.01 >> >>",
        ..Page::default()
    });
    let contents = reply("pdf", &data).unwrap();
    assert!(contents.text.contains("Seen") && !contents.text.contains("secret"), "{contents:?}");
}

#[test]
fn white_pdf_text_on_a_plain_page_is_left_out() {
    let white = format!("1 g {}", at(50, 600, "secret"));
    let data = pdf(&[&(at(50, 700, "Seen") + &white)]);
    let contents = reply("pdf", &data).unwrap();
    assert_eq!(contents.text, "Page 1:\nSeen", "{contents:?}");
    assert!(contents.unseen.contains("secret") && contents.left_out, "{contents:?}");
    assert!(!contents.colors_unchecked, "{contents:?}");
    let painted = format!("0 g 0 0 600 800 re f 1 g {}", at(50, 600, "Reversed"));
    let contents = reply("pdf", &pdf(&[&painted])).unwrap();
    assert_eq!(contents.text, "Page 1:\nReversed", "{contents:?}");
    assert!(contents.colors_unchecked, "{contents:?}");
}

#[test]
fn slide_colors_with_modifiers_are_not_compared() {
    let fill = |color: &str| format!("<a:solidFill>{color}</a:solidFill>");
    let shape = format!(
        "<p:sp><p:spPr>{}</p:spPr><p:txBody><a:p><a:r><a:rPr>{}</a:rPr><a:t>Seen</a:t></a:r></a:p></p:txBody></p:sp>",
        fill("<a:srgbClr val=\"000000\"><a:alpha val=\"0\"/></a:srgbClr>"),
        fill("<a:srgbClr val=\"000000\"/>")
    );
    let contents = reply("pptx", &one_slide(&shape)).unwrap();
    assert!(contents.text.contains("Seen") && contents.colors_unchecked, "{contents:?}");
}

#[test]
fn word_text_effect_colors_are_reported() {
    let look = "<w14:textFill><w14:solidFill><w14:srgbClr w14:val=\"FFFFFF\"/></w14:solidFill></w14:textFill>";
    let body = format!("<w:p><w:r><w:rPr>{look}</w:rPr><w:t>Words</w:t></w:r></w:p>");
    assert!(reply("docx", &word(&body)).unwrap().colors_unchecked);
}
