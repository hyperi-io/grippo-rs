// Project:   grippo
// File:      crates/grippo/src/sub/text/html/tests.rs
// Purpose:   Tests for stripping HTML markup
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

use std::borrow::Cow;

use super::strip_html;

#[test]
fn fragments_strip_to_their_text() {
    let cases: &[(&str, &str)] = &[
        ("<p>one</p><p>two</p>", "\none\n\ntwo\n"),
        ("<b>bold</b> and <SPAN class=x>span</SPAN>", "bold and span"),
        ("a<br/>b", "a\nb"),
        ("<ul><li>a</li></ul>", "\n\na\n\n"),
        ("<pre>a\n  b</pre>", "\na\n  b\n"),
        ("<P>x</P >", "\nx\n"),
        ("< div >x</ div>", "\nx\n"),
        ("x<!-- note -->y", "xy"),
        ("x<!-- unclosed >", "x"),
        ("a<![CDATA[<b>&amp;</b>]]>z", "a<b>&</b>z"),
        ("a<![CDATA[open >", "aopen >"),
        ("<!DOCTYPE html><?xml v?>t", "t"),
        ("<script>if (a<b) x()</script>after", "\nafter"),
        ("<style>p>a{}</style>z", "\nz"),
        ("<script>never closed", ""),
        (r#"<script>x</script a=">">after"#, "\nafter"),
        ("<style>x</STYLE a='>' b>after", "\nafter"),
        (r#"<script>x</script a=">after"#, "\nafter"),
        ("<ScRiPt type=x>a</SCRIPT >b", "\nb"),
        ("<script>a</scripts>b</script>c", "\nc"),
        ("1 < 2 > 0", "1 < 2 > 0"),
        ("a <3 b >", "a <3 b >"),
        ("<a href='x>y'>t</a>", "t"),
        ("<a href = \"x>y\" b=c>t</a>", "t"),
        ("<a title=\"it's\">t</a>", "t"),
        ("<a b=\"open>t</a>", "t"),
        ("<a b=\"x>y\" c=\"open>t</a>", "t"),
        ("<a b='x>y' c=\"open>t</a>", "t"),
        ("<a x\">y>t</a>", "y>t"),
        ("<script src=\"a>b\">if (a<b) x()</script>c", "\nc"),
        ("<script>x</script a=\">visible\"", ""),
        ("> <div unclosed", "> <div unclosed"),
        ("> <div x &amp;", "> <div x &"),
        ("> <!unclosed", "> <!unclosed"),
        ("</>x", "</>x"),
        ("<p>caf\u{e9} &eacute;</p>", "\ncaf\u{e9} \u{e9}\n"),
    ];
    for &(input, want) in cases {
        assert_eq!(strip_html(input), want, "{input:?}");
    }
}

#[test]
fn character_references_decode_once() {
    let cases: &[(&str, &str)] = &[
        ("<i>&amp;lt;</i>", "&lt;"),
        ("<i>&lt;b&gt;</i>", "<b>"),
        ("<i>&AMP;&QUOT;&apos;&COPY;</i>", "&\"'\u{a9}"),
        ("<i>a&nbsp;b&ne;</i>", "a b\u{2260}"),
        ("<i>&#65;&#x42;&#X43;</i>", "ABC"),
        ("<i>&#xD800;&#55296;</i>", "\u{fffd}\u{fffd}"),
        ("<i>&#x10FFFF;&#1114111;</i>", "&#x10FFFF;\u{10ffff}"),
        ("<i>&#xFFFFF;&#x0041;</i>", "\u{fffff}A"),
        // Lucene's own surrogate cases.
        ("<i>x</i>&#xD86C;&#XdC01;three", "x\u{2b001}three"),
        ("<i>x</i>&#55404;&#56321;", "x\u{2b001}"),
        ("<i>x</i>&#55404;&#57999;", "x\u{fffd}\u{e28f}"),
        ("<i>x</i>&#55002;&#XdC01;", "x\u{d6da}\u{fffd}"),
        ("<i>x</i>&#x0D86C;&#xDC01;", "x\u{fffd}\u{fffd}"),
        ("<i>x</i>&#xD86C;&#xDC01", "x\u{fffd}\u{fffd}"),
        // Decoding follows tag removal, as the consumers do, so a removed tag
        // splits nothing.
        ("<i>x</i>&#xD800;<i></i>&#xDC00;", "x\u{10000}"),
        ("<i>&am<b></b>p;</i>", "&"),
        // A reference that ends the text needs no `;`.
        ("<i>x</i> &#Xd921", "x \u{fffd}"),
        ("<i>x</i>&amp", "x&"),
        ("<i>x</i>&#65", "xA"),
        ("<i>x</i>&#65 ", "x&#65 "),
        ("<i>&#65</i>", "&#65"),
        ("<i></i>&l<b>t", "&lt"),
        ("<i>&#x110000;&#1114112;</i>", "&#x110000;&#1114112;"),
        ("<i>&#x1234567;&#12345678;</i>", "&#x1234567;&#12345678;"),
        ("<i>&#;&#x;&unknown;&amp</i>", "&#;&#x;&unknown;&amp"),
        ("<i>&&amp;</i>", "&&"),
        ("<i>&Amp;</i>", "&Amp;"),
        ("<i>&thetasym;&#x1F600;</i>", "\u{3d1}\u{1f600}"),
        // Text with no tag decodes too, as Lucene's HTMLStripCharFilter does.
        ("plain &amp; text", "plain & text"),
        ("a &lt; b", "a < b"),
        ("&lt;b&gt;", "<b>"),
        ("&amp;lt;", "&lt;"),
        ("x &amp", "x &"),
        ("&ne;", "\u{2260}"),
        ("1 &lt; 2 > 0", "1 < 2 > 0"),
        ("a <b &amp;", "a <b &"),
        ("a & b &zz; &amp; c", "a & b &zz; & c"),
    ];
    for &(input, want) in cases {
        assert_eq!(strip_html(input), want, "{input:?}");
    }
}

#[test]
fn text_without_a_tag_is_borrowed() {
    for input in [
        "a & b",
        "&unknown;",
        "&amp x",
        "a < b",
        "a > b",
        "",
        "a & b &zz; &#; &",
    ] {
        assert!(
            matches!(strip_html(input), Cow::Borrowed(s) if s == input),
            "{input:?}"
        );
    }
}

/// Inputs that cost a rescan per `<` in a naive scanner finish in one pass.
#[test]
fn worst_cases_stay_linear() {
    let open_tags = format!(">{}", "<a".repeat(100_000));
    assert_eq!(strip_html(&open_tags), open_tags);
    let scripts = format!("{}>", "<script>x".repeat(50_000));
    assert_eq!(strip_html(&scripts), "");
    let close_tries = format!("<script>{}", "</x>".repeat(100_000));
    assert_eq!(strip_html(&close_tries), "");
    let quotes = "<a b=\"x>".repeat(100_001);
    assert_eq!(strip_html(&quotes), "");
    let unclosed = format!("<a b=\"x>{}", "<a c='y>".repeat(100_001));
    assert_eq!(strip_html(&unclosed), "");
    let amps = "&".repeat(100_000);
    assert_eq!(strip_html(&format!("<i>{amps}</i>")), amps);
}

/// An inline element writes no break in any ASCII case, and one that is
/// longer than the longest inline name, or only folds to a short one under
/// Unicode rules, writes one.
#[test]
fn inline_names_are_read_in_ascii_case_up_to_their_longest() {
    let cases: &[(&str, &str)] = &[
        ("<b>x</b>", "x"),
        ("<StRoNg>x</sTrOnG>", "x"),
        ("<TEXTAREA>x</TEXTAREA>", "x"),
        ("<textareas>x</textareas>", "\nx\n"),
        ("<DIV>x</DIV>", "\nx\n"),
        ("<sp\u{e4}n>x</sp\u{e4}n>", "\nx\n"),
        ("<\u{212a}bd>x</\u{212a}bd>", "\nx\n"),
        ("<\u{17f}pan>x</\u{17f}pan>", "\nx\n"),
    ];
    for &(input, want) in cases {
        assert_eq!(strip_html(input), want, "{input:?}");
    }
    for len in [63, 64, 65, 200] {
        let name = "S".repeat(len);
        assert_eq!(strip_html(&format!("<{name}>x</{name}>")), "\nx\n", "{len}");
    }
}
