// Project:   grippo
// File:      crates/grippo/src/sub/core/fp/tests.rs
// Purpose:   The estimate tables read, print, and match their docs
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

use std::fmt::Write as _;

use super::*;

/// Each table file with the kinds its rows may name.
const KINDS: [(&str, &[&str]); 3] = [
    ("field.tsv", &["field"]),
    ("parser.tsv", &["parser", "auto"]),
    ("scrub.tsv", &["scrub"]),
];

/// The corpus list: id, records, note.
const CORPORA: &str = include_str!("corpora.tsv");

/// The cross-confusion counts: parser, format, lines, claimed, accepted.
const CONFUSION: &str = include_str!("confusion.tsv");

/// A cell as the docs table holds it: a bar is escaped, so it stays in its cell.
fn cell(text: &str) -> String {
    text.replace('|', "\\|")
}

/// A corpus id as a table shows it: the tiers and the first 8 hex digits of
/// its hash. The corpus list shows it whole.
fn shown(id: &str) -> &str {
    id.split_once('@').map_or(id, |(tiers, hash)| {
        &id[..tiers.len() + 1 + hash.len().min(8)]
    })
}

/// The rows of a tab-separated file after its header, split into cells.
fn cells(file: &str) -> impl Iterator<Item = Vec<&str>> {
    file.lines().skip(1).map(|l| l.split('\t').collect())
}

/// The longest reason a table cell takes. A longer one goes under the table.
const WHY_CELL: usize = 150;

/// The rows from which a table is folded.
const FOLD_ROWS: usize = 16;

/// `table` as it is, or shut behind `summary` when it is long.
fn folded(summary: &str, rows: usize, table: String) -> String {
    if rows < FOLD_ROWS {
        return table;
    }
    format!("<details><summary>{summary}</summary>\n\n{table}\n</details>\n")
}

/// The method, and what the check relies on when it relies on anything.
fn found_by(e: &FpEstimate) -> String {
    let basis = e.basis.to_string();
    if basis.is_empty() {
        e.method.name().to_owned()
    } else {
        format!("{}, {basis}", e.method.name())
    }
}

/// Whether `note` names a format's version, which the docs' age rule would
/// otherwise read as one of ours.
fn names_a_version(note: &str) -> bool {
    note.split("version ")
        .skip(1)
        .any(|after| after.starts_with(|c: char| c.is_ascii_digit()))
}

/// One row of a counted table.
fn counted_row(name: &str, e: &FpEstimate) -> String {
    let note = if e.note.is_empty() { "-" } else { e.note };
    format!(
        "| `{}` | {} | {} | {} of {} | {} |\n",
        cell(name),
        e.value,
        found_by(e),
        grouped(e.wrong),
        grouped(e.counted),
        cell(note)
    )
}

/// One row of a table of reasons, `why` already escaped.
fn reasoned_row(name: &str, e: &FpEstimate, why: &str) -> String {
    format!(
        "| `{}` | {} | {} | {why} |\n",
        cell(name),
        e.value,
        found_by(e)
    )
}

/// The counted rows: one table a corpus, with the corpus named above it.
fn counted_tables(kind: &str, rows: &[(&str, FpEstimate)]) -> String {
    let mut corpora: Vec<&str> = rows.iter().map(|(_, e)| e.corpus).collect();
    corpora.sort_unstable();
    corpora.dedup();
    let mut out = String::new();
    for corpus in corpora {
        let mut table = String::from(
            "| Check | Estimate | Found by | Wrong of counted | Note |\n\
             | --- | ---: | --- | --- | --- |\n",
        );
        let mut held = 0;
        for (name, e) in rows.iter().filter(|(_, e)| e.corpus == corpus) {
            held += 1;
            table.push_str(&counted_row(name, e));
        }
        let _ = writeln!(out, "Counted over corpus `{}`:\n", shown(corpus));
        out.push_str(&folded(
            &format!("The counted {kind} estimates"),
            held,
            table,
        ));
    }
    out
}

/// The rows nothing was counted for, each with its reason.
fn reasoned_table(kind: &str, rows: &[(&str, FpEstimate)]) -> String {
    let mut table = String::from(
        "| Check | Estimate | Found by | Why |\n\
         | --- | ---: | --- | --- |\n",
    );
    let mut long = String::new();
    let mut versioned = false;
    for (name, e) in rows {
        let note = cell(e.note);
        let why = if note.len() > WHY_CELL {
            let _ = write!(long, "\n`{name}`: {}.\n", e.note);
            "under the table"
        } else {
            versioned |= names_a_version(e.note);
            &note
        };
        table.push_str(&reasoned_row(name, e, why));
    }
    if versioned {
        table = format!(
            "<!-- doclint-disable-start DOC-AGE-1 -->\n{table}<!-- doclint-disable-end -->\n"
        );
    }
    let summary = format!("The {kind} estimates set without a count");
    format!(
        "Set without a count, each for the reason given:\n\n{}{long}",
        folded(&summary, rows.len(), table)
    )
}

/// The docs' tables for the checks named `kind.`, as the docs write them.
fn rendered(kind: &str) -> String {
    let (counted, reasoned): (Vec<_>, Vec<_>) = all()
        .filter(|(name, _)| name.split_once('.').is_some_and(|(k, _)| k == kind))
        .partition(|(_, e)| matches!(e.method, Method::Labelled | Method::Reviewed));
    let mut parts = Vec::new();
    if !counted.is_empty() {
        parts.push(counted_tables(kind, &counted));
    }
    if !reasoned.is_empty() {
        parts.push(reasoned_table(kind, &reasoned));
    }
    if parts.is_empty() {
        return format!("No {kind} check has an estimate.\n");
    }
    parts.join("\n")
}

/// The page's count of how each figure was found.
fn summary() -> String {
    let (mut counted, mut worked, mut judged, mut total) = (0, 0, 0, 0);
    for (_, e) in all() {
        total += 1;
        match e.method {
            Method::Labelled | Method::Reviewed => counted += 1,
            Method::Worked => worked += 1,
            Method::Judged => judged += 1,
        }
    }
    format!("{counted} of {total} figures are counted, {worked} worked, {judged} judged.\n")
}

/// The corpus list: each id with the records it holds.
fn corpora() -> String {
    let mut out = String::from("| Corpus | Records | Note |\n| --- | ---: | --- |\n");
    for row in cells(CORPORA) {
        if let [id, records, note] = row[..] {
            let records: u32 = records.parse().unwrap_or(0);
            let _ = writeln!(
                out,
                "| `{}` | {} | {} |",
                cell(id),
                grouped(records),
                cell(note)
            );
        }
    }
    out
}

/// The share of `of` in `lines`, rounded, as a percentage.
fn percent(of: u32, lines: u32) -> u32 {
    if lines == 0 {
        return 0;
    }
    (200 * of + lines) / (2 * lines)
}

/// What each stock parser accepts of each labelled format, with its
/// signature's claim beside it. A pair that rounds to 0 on both is left out.
fn confusion() -> String {
    let mut table = String::from(
        "| Parser on format | Accepted % | Claimed % |\n\
         | --- | ---: | ---: |\n",
    );
    let mut parsers: Vec<(&str, bool)> = Vec::new();
    let mut held = 0;
    for row in cells(CONFUSION) {
        let [parser, format, lines, claimed, accepted] = row[..] else {
            continue;
        };
        let (Ok(lines), Ok(claimed), Ok(accepted)) =
            (lines.parse(), claimed.parse(), accepted.parse())
        else {
            continue;
        };
        if parsers.last().is_none_or(|(p, _)| *p != parser) {
            parsers.push((parser, false));
        }
        let (accepted, claimed) = (percent(accepted, lines), percent(claimed, lines));
        if accepted == 0 && claimed == 0 {
            continue;
        }
        if let Some((_, listed)) = parsers.last_mut() {
            *listed = true;
        }
        held += 1;
        let _ = writeln!(
            table,
            "| `{parser}` on `{format}` | {accepted} | {claimed} |"
        );
    }
    let silent: Vec<String> = parsers
        .iter()
        .filter(|(_, listed)| !listed)
        .map(|(p, _)| format!("`{p}`"))
        .collect();
    let mut out = String::from("A pair that isn't listed is 0 in both columns, rounded.");
    if !silent.is_empty() {
        let _ = write!(out, " No pair of {} is listed.", silent.join(" or "));
    }
    out.push_str("\n\n");
    out.push_str(&folded(
        "What each parser accepts of each format",
        held,
        table,
    ));
    out
}

/// Every generated block of `docs/false-positives.md` with what it holds.
fn blocks() -> Vec<(&'static str, String)> {
    vec![
        ("summary", summary()),
        ("field", rendered("field")),
        ("parser", rendered("parser")),
        ("auto", rendered("auto")),
        ("confusion", confusion()),
        ("scrub", rendered("scrub")),
        ("corpora", corpora()),
    ]
}

/// Each row holds a figure the docs can print, a date, a corpus the docs list,
/// and a reason where nothing was counted.
#[test]
fn every_row_reads() {
    let listed: Vec<&str> = cells(CORPORA).filter_map(|r| r.first().copied()).collect();
    let mut seen = std::collections::HashSet::new();
    let mut rows = 0;
    for ((file, kinds), text) in KINDS.iter().zip(FILES) {
        assert_eq!(
            text.lines().next(),
            Some("check\tvalue\tmethod\tbasis\twrong\tcounted\tcorpus\tdate\tdefinition\tnote"),
            "{file}: header"
        );
        for line in text.lines().skip(1) {
            let r = row(line).unwrap_or_else(|| panic!("{file}: a row that doesn't read: {line}"));
            rows += 1;
            let kind = r.name.split_once('.').map_or("", |(k, _)| k);
            assert!(kinds.contains(&kind), "{file} holds {}", r.name);
        }
    }
    assert_eq!(all().count(), rows);
    for (name, e) in all() {
        assert!(seen.insert(name), "{name} is in the table twice");
        assert!(e.value <= 100, "{name}: {}", e.value);
        assert!(e.wrong <= e.counted, "{name}: {} of {}", e.wrong, e.counted);
        let date: Vec<&str> = e.date.split('-').collect();
        let numbers: Vec<u32> = date.iter().filter_map(|d| d.parse().ok()).collect();
        assert!(
            numbers.len() == 3
                && date[0].len() == 4
                && (1..=12).contains(&numbers[1])
                && (1..=31).contains(&numbers[2]),
            "{name}: date {}",
            e.date
        );
        match e.method {
            Method::Worked | Method::Judged => {
                assert!(!e.note.is_empty(), "{name} has no reason");
                assert_eq!((e.wrong, e.counted, e.corpus), (0, 0, ""), "{name}");
            }
            Method::Labelled | Method::Reviewed => {
                assert!(
                    listed.contains(&e.corpus),
                    "{name}: corpus {:?} isn't listed",
                    e.corpus
                );
            }
        }
        if e.method == Method::Labelled && e.wrong == 0 && e.counted > 0 {
            assert!(
                u32::from(e.value) >= percent(3, e.counted + 3),
                "{name}: 0 wrong of {} rules out no more than {}",
                e.counted,
                percent(3, e.counted + 3)
            );
        }
        assert_eq!(of(name), Some(e), "{name}");
    }
    assert_eq!(of("field.no-such-scanner"), None);
    assert_eq!(of("no kind"), None);
}

/// A table with any row has a recount beside it: a `.counts.tsv` its lane's
/// normal test writes and checks. It names the generation of the pair as it
/// stands, the sha256 of the table, a zero byte and its own text without that
/// line, and holds one 32-hex-digit decision digest for each row and nothing
/// else. So a row added by hand, a stale or malformed digest, or counts from
/// another write fail here.
#[test]
fn every_published_row_has_its_recount() {
    use sha2::{Digest, Sha256};
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/sub/core/fp");
    for ((file, _), text) in KINDS.iter().zip(FILES) {
        let names: Vec<&str> = cells(text).filter_map(|r| r.first().copied()).collect();
        if names.is_empty() {
            continue;
        }
        let sidecar = file.replace(".tsv", ".counts.tsv");
        let counts = std::fs::read_to_string(dir.join(&sidecar)).unwrap_or_else(|e| {
            panic!("{file} publishes rows with no recount beside it, {sidecar}: {e}")
        });
        let mut generation = None;
        let mut payload = String::new();
        for line in counts.split_inclusive('\n') {
            match line.strip_prefix("table\t") {
                Some(g) => generation = Some(g.trim_end_matches('\n')),
                None => payload.push_str(line),
            }
        }
        let mut h = Sha256::new();
        h.update(text.as_bytes());
        h.update([0]);
        h.update(payload.as_bytes());
        let want = h.finalize()[..8].iter().fold(String::new(), |mut out, b| {
            let _ = write!(out, "{b:02x}");
            out
        });
        assert_eq!(
            generation,
            Some(want.as_str()),
            "{sidecar} isn't from the write of {file}"
        );
        let mut decided = Vec::new();
        for line in counts
            .lines()
            .skip_while(|l| *l != "check\tdecisions")
            .skip(1)
        {
            let cells: Vec<&str> = line.split('\t').collect();
            let [name, digest] = cells[..] else {
                panic!("{sidecar}: a decision line that isn't a name and a digest: {line:?}");
            };
            assert!(
                digest.len() == 32 && digest.bytes().all(|b| b.is_ascii_hexdigit()),
                "{sidecar}: {name} has a malformed digest {digest:?}"
            );
            decided.push(name);
        }
        let mut published = names.clone();
        published.sort_unstable();
        decided.sort_unstable();
        assert_eq!(
            decided, published,
            "{sidecar} holds decisions for other rows than {file}"
        );
    }
}

#[test]
fn an_estimate_prints_as_one_line() {
    let counted = FpEstimate::new(
        75,
        (Method::Labelled, Basis::FORMAT),
        (4008, 4235),
        "t1@9f3a2c1e",
        "2026-12-06",
        "status codes and byte counts",
    );
    assert_eq!(
        counted.to_string(),
        "fp 75 (labelled, format, 4,008 of 4,235, 6 Dec 2026): status codes and byte counts"
    );
    let worked = FpEstimate::new(
        8,
        (Method::Worked, Basis::CHECKSUM | Basis::KEYWORD),
        (0, 0),
        "",
        "2026-12-06",
        "mod 11",
    );
    assert_eq!(
        worked.to_string(),
        "fp 8 (worked, checksum + keyword, 6 Dec 2026): mod 11"
    );
    let judged = FpEstimate::new(
        100,
        (Method::Judged, Basis::NONE),
        (0, 0),
        "",
        "2026-01-31",
        "any text",
    );
    assert_eq!(judged.to_string(), "fp 100 (judged, 31 Jan 2026): any text");
    let bare = FpEstimate::new(
        3,
        (Method::Reviewed, Basis::NONE),
        (0, 1_000_000),
        "",
        "unknown",
        "",
    );
    assert_eq!(bare.to_string(), "fp 3 (reviewed, 0 of 1,000,000, unknown)");
    for (n, want) in [
        (0, "0"),
        (999, "999"),
        (1000, "1,000"),
        (12_345_678, "12,345,678"),
    ] {
        assert_eq!(grouped(n), want);
    }
}

/// A basis reads back from the cell it writes, and a name it doesn't know
/// leaves the row out.
#[test]
fn a_basis_reads_back() {
    for basis in (0..16).map(Basis) {
        let cell: Vec<&str> = basis.names().collect();
        let cell = if cell.is_empty() {
            "-".to_owned()
        } else {
            cell.join("+")
        };
        assert_eq!(Basis::from_cell(&cell), Some(basis), "{cell}");
    }
    assert_eq!(Basis::from_cell("checksum+guess"), None);
    assert_eq!(Basis::from_cell(""), None);
    assert_eq!(
        (Basis::FORMAT | Basis::KEYWORD).to_string(),
        "format + keyword"
    );
    assert!((Basis::FORMAT | Basis::KEYWORD).contains(Basis::KEYWORD));
    assert!(!Basis::FORMAT.contains(Basis::KEYWORD));
}

/// The hash a row keeps is xxh3 64, so a definition counted once keeps its
/// hash on every build and every target.
#[test]
fn the_definition_hash_is_fixed() {
    const AT_BUILD: u64 = definition_hash("IPV4");
    assert_eq!(definition_hash(""), 0x2d06_8005_38d3_94c2);
    assert_ne!(definition_hash("[0-9]+"), definition_hash("[0-9]*"));
    assert_eq!(AT_BUILD, definition_hash("IPV4"));
}

/// Each lookup is counted, so a test can show a path made none.
#[test]
fn every_lookup_is_counted() {
    let before = lookups();
    let _ = of("field.NOTSPACE");
    let _ = of_in("field", "WORD");
    let _ = definition("field", "WORD");
    assert!(lookups() >= before + 3);
}

/// Each block of `docs/false-positives.md` is what the tables render. With
/// `GRIPPO_FP_DOCS=write` it writes them first.
#[test]
fn the_docs_hold_the_table() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/false-positives.md");
    let mut docs = std::fs::read_to_string(path).expect("docs/false-positives.md");
    let write = std::env::var("GRIPPO_FP_DOCS").is_ok_and(|v| v == "write");
    for (name, want) in blocks() {
        let begin = format!("<!-- fp:{name}:begin -->\n");
        let end = format!("<!-- fp:{name}:end -->");
        let from = docs
            .find(&begin)
            .unwrap_or_else(|| panic!("no {name} block"))
            + begin.len();
        let to = from
            + docs[from..]
                .find(&end)
                .unwrap_or_else(|| panic!("no end of the {name} block"));
        if write {
            docs.replace_range(from..to, &want);
            continue;
        }
        assert_eq!(
            docs[from..to],
            want,
            "the {name} block is stale: run with GRIPPO_FP_DOCS=write"
        );
    }
    if write {
        std::fs::write(path, docs).expect("write docs/false-positives.md");
    }
}

/// A row has exactly ten cells, so a stray tab or a missing cell leaves the row
/// out, where `every_row_reads` names it.
#[test]
fn a_row_reads_only_with_ten_cells() {
    let row_of = |cells: &[&'static str]| -> Option<Row> {
        let line: &'static str = Box::leak(cells.join("\t").into_boxed_str());
        row(line)
    };
    let ten = [
        "field.X",
        "7",
        "labelled",
        "format",
        "1",
        "10",
        "t1@00000000",
        "2026-12-06",
        "2d06800538d394c2",
        "note",
    ];
    let read = row_of(&ten).expect("ten cells");
    assert_eq!(read.definition, Some(definition_hash("")));
    assert!(row_of(&ten[..9]).is_none(), "nine cells");
    let mut eleven = ten.to_vec();
    eleven.push("extra");
    assert!(row_of(&eleven).is_none(), "eleven cells");
    let mut split_note = ten.to_vec();
    split_note[9] = "a\tb";
    assert!(row_of(&split_note).is_none(), "a tab in the note");
    for (at, bad) in [
        (1, "x"),
        (1, "-1"),
        (2, "guessed"),
        (3, "vibes"),
        (4, "x"),
        (5, ""),
        (8, "2d06"),
        (8, "zz06800538d394c2"),
    ] {
        let mut cells = ten.to_vec();
        cells[at] = bad;
        assert!(row_of(&cells).is_none(), "cell {at} is {bad:?}");
    }
}

/// The docs tables keep every cell of a row, a bar in a note included.
#[test]
fn the_docs_row_keeps_every_cell() {
    let e = FpEstimate::new(
        5,
        (Method::Labelled, Basis::NONE),
        (1, 1000),
        "a",
        "2026-12-06",
        "x | y",
    );
    let counted = counted_row("field.X", &e);
    assert_eq!(
        counted,
        "| `field.X` | 5 | labelled | 1 of 1,000 | x \\| y |\n"
    );
    let reasoned = reasoned_row("field.X", &e, &cell(e.note));
    assert_eq!(reasoned, "| `field.X` | 5 | labelled | x \\| y |\n");
    for (line, edges) in [(counted, 6), (reasoned, 5)] {
        let bars = line.matches('|').count() - line.matches("\\|").count();
        assert_eq!(bars, edges, "{line}");
    }
    let full = format!("t1+t2@{}", "0123456789abcdef".repeat(4));
    assert_eq!(shown(&full), "t1+t2@01234567");
    assert_eq!(shown("t1@abc"), "t1@abc");
}

/// An estimate is over a threshold only when higher: equal keeps the check.
#[test]
fn over_estimate_is_strictly_higher() {
    let at = |value| {
        FpEstimate::new(
            value,
            (Method::Judged, Basis::NONE),
            (0, 0),
            "",
            "2026-12-07",
            "x",
        )
    };
    for (value, threshold, over) in [
        (0, 0, false),
        (1, 0, true),
        (20, 20, false),
        (21, 20, true),
        (19, 20, false),
        (100, 99, true),
        (100, NO_THRESHOLD, false),
    ] {
        assert_eq!(
            at(value).over_estimate(threshold),
            over,
            "{value} over {threshold}"
        );
    }
}

/// The grid puts each parser on a row and each format in a column.
#[test]
fn the_confusion_grid_rounds_each_share() {
    assert_eq!(percent(1, 3), 33);
    assert_eq!(percent(2, 3), 67);
    assert_eq!(percent(0, 0), 0);
    assert_eq!(percent(3, 303), 1);
}
