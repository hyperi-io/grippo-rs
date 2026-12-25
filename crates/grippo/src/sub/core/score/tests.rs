// Project:   grippo
// File:      crates/grippo/src/sub/core/score/tests.rs
// Purpose:   Every mark worked out from the evidence, and every reader in one job
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

use std::collections::{BTreeMap, BTreeSet};

use super::*;

/// A text of the repo, by its path from the root.
fn repo(path: &str) -> String {
    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../../");
    std::fs::read_to_string(format!("{root}{path}")).expect("a file of the repo")
}

/// One row of the evidence by column name.
type Evidence = BTreeMap<String, String>;

/// The evidence's named header lines as numbers, and its rows.
fn evidence() -> (BTreeMap<String, Vec<f64>>, Vec<Evidence>) {
    let text = repo("docs/data/scores.tsv");
    let named = text.lines().filter_map(|line| {
        let (name, cells) = line.strip_prefix("# ")?.split_once('\t')?;
        let cells = cells.split('\t').map(|n| n.parse().expect("a number"));
        Some((name.to_owned(), cells.collect()))
    });
    let mut rows = text
        .lines()
        .filter(|line| !line.starts_with('#'))
        .map(|line| line.split('\t').map(str::to_owned).collect::<Vec<_>>());
    let columns = rows.next().expect("the columns");
    let rows = rows.map(|row| {
        assert_eq!(row.len(), columns.len(), "{row:?}");
        columns.iter().cloned().zip(row).collect()
    });
    (named.collect(), rows.collect())
}

/// The geometric mean of a bench cell's rivals over grippo, `None` for `-`.
fn ratio(cell: &str) -> Option<f64> {
    if cell == "-" {
        return None;
    }
    let ratios = cell.split(';').map(|case| {
        let counts = case
            .trim()
            .split(' ')
            .nth(1)
            .and_then(|c| c.split_once('/'));
        let (ours, rival) = counts.expect("a case, grippo/rival and the rival's name");
        let number = |n: &str| n.parse::<f64>().expect("a count");
        number(rival) / number(ours)
    });
    let ratios: Vec<f64> = ratios.collect();
    let cases = u32::try_from(ratios.len()).expect("a few cases");
    Some(
        ratios
            .iter()
            .product::<f64>()
            .powf(f64::from(cases).recip()),
    )
}

/// A row's score, worked out from its figures and the bands.
fn worked(bands: &BTreeMap<String, Vec<f64>>, row: &Evidence) -> Score {
    let mark = |name: &str, reached: &dyn Fn(f64) -> bool| {
        let reached = bands[name].iter().filter(|band| reached(**band)).count();
        u8::try_from(reached).expect("ten bands")
    };
    let projects: Option<f64> = row["projects"].parse().ok();
    let share = projects.map(|n| 100.0 * n / bands["projects"][0]);
    let ratios = [ratio(&row["rust"]), ratio(&row["python"])];
    let slower = ratios.into_iter().flatten().reduce(f64::min);
    let lines: f64 = row["lines"].parse().expect("a line count");
    Score::new(
        share.map(|share| mark("common", &|band| share >= band)),
        slower.map(|ratio| mark("faster", &|band| ratio >= band)),
        Some(mark("small", &|band| lines <= band)),
    )
}

#[test]
fn every_mark_is_what_the_evidence_gives() {
    let (bands, rows) = evidence();
    for name in ["common", "faster", "small"] {
        assert_eq!(bands[name].len(), 10, "{name}");
    }
    let jobs: Vec<&Evidence> = rows.iter().filter(|r| r["readers"] != "-").collect();
    for job in all() {
        let row = jobs.iter().find(|row| row["job"] == job.name);
        let row = row.unwrap_or_else(|| panic!("{} has no evidence", job.name));
        assert_eq!(job.score, worked(&bands, row), "{}", job.name);
        assert!(
            job.readers
                .iter()
                .all(|r| row["readers"].split(' ').any(|n| n == *r))
        );
    }
    if cfg!(all(
        feature = "convert",
        feature = "format-kv",
        feature = "html",
        feature = "time",
        feature = "ua",
        feature = "windows"
    )) {
        assert_eq!(all().count(), jobs.len());
    }
}

/// The parts tried before there were marks, some kept and some left out.
#[test]
fn the_bands_agree_with_what_was_decided_without_them() {
    let (bands, rows) = evidence();
    let mut decided = [0, 0];
    for row in rows.iter().filter(|row| row["decided"] != "-") {
        let kept = row["decided"] == "kept";
        assert_eq!(worked(&bands, row).passes(), Some(kept), "{}", row["job"]);
        decided[usize::from(kept)] += 1;
    }
    assert_eq!(decided, [3, 3]);
}

#[test]
fn a_pass_needs_every_floor_and_the_overall() {
    let score = |common, faster, small| Score::new(common, faster, small);
    let least = |mark: Option<u8>| mark.expect("a floor");
    let (common, faster, small) = (least(FLOOR.common), least(FLOOR.faster), least(FLOOR.small));
    assert!(common > faster && common > small);
    for (marks, overall, passes) in [
        (score(None, None, None), None, None),
        (score(Some(10), None, None), Some(10), None),
        (score(Some(10), Some(10), Some(10)), Some(10), Some(true)),
        (score(Some(3), Some(3), Some(3)), Some(3), Some(false)),
        (FLOOR, Some(3), Some(false)),
        (
            score(Some(common - 1), Some(10), Some(10)),
            Some(8),
            Some(false),
        ),
        (
            score(Some(common - 1), None, None),
            Some(common - 1),
            Some(false),
        ),
        (
            score(Some(10), Some(faster - 1), Some(10)),
            Some(7),
            Some(false),
        ),
        (
            score(Some(10), Some(10), Some(small - 1)),
            Some(7),
            Some(false),
        ),
        (score(Some(5), Some(4), Some(4)), Some(4), Some(false)),
        (score(Some(5), Some(5), Some(4)), Some(5), Some(true)),
        (score(Some(1), Some(2), None), Some(2), Some(false)),
        (score(Some(0), Some(0), Some(0)), Some(0), Some(false)),
        (
            score(Some(u8::MAX), Some(u8::MAX), Some(u8::MAX)),
            Some(u8::MAX),
            Some(true),
        ),
    ] {
        assert_eq!(
            (marks.overall(), marks.passes()),
            (overall, passes),
            "{marks}"
        );
    }
}

/// The names `module` of the crate root re-exports.
fn reexports<'a>(root: &'a str, module: &str) -> impl Iterator<Item = &'a str> {
    let open = format!("pub mod {module} {{\n");
    let (_, body) = root.split_once(&open).expect("the module");
    let (body, _) = body.split_once("\n}\n").expect("the module's end");
    body.split("pub use ").skip(1).flat_map(|list| {
        let path = list.split(';').next().expect("a path");
        let names = path.rsplit("::").next().expect("a name");
        names.trim_matches(['{', '}']).split(',').map(str::trim)
    })
}

/// The functions each value module re-exports in the crate root, as `module.name`.
fn exported() -> BTreeSet<String> {
    let root = repo("crates/grippo/src/lib.rs");
    let modules = [
        "convert", "domain", "html", "number", "text", "time", "uri", "windows",
    ];
    let mut found = BTreeSet::new();
    for module in modules {
        // `jiff::tz` is a type's own module, and its types start with a capital.
        let calls =
            reexports(&root, module).filter(|n| n.starts_with(|c: char| c.is_ascii_lowercase()));
        found.extend(calls.map(|name| format!("{module}.{name}")));
    }
    found
}

#[test]
fn every_reader_is_in_one_job_and_every_job_names_real_ones() {
    let table = include_str!("marks.tsv");
    let listed = table
        .lines()
        .skip(1)
        .filter_map(|row| row.split('\t').nth(1));
    let listed: Vec<String> = listed
        .flat_map(|names| names.split(' '))
        .map(str::to_owned)
        .collect();
    let once: BTreeSet<String> = listed.iter().cloned().collect();
    assert_eq!(once.len(), listed.len(), "a reader is in two jobs");

    #[cfg(feature = "field")]
    let fields = crate::sub::field::field::every()
        .filter(|f| f.name != "SEMVER")
        .map(|f| format!("field.{}", f.name));
    #[cfg(not(feature = "field"))]
    let fields = std::iter::empty();
    let want: BTreeSet<String> = exported().into_iter().chain(fields).collect();
    let missing: Vec<_> = want.difference(&once).collect();
    assert!(missing.is_empty(), "in no row of marks.tsv: {missing:?}");

    let root = repo("crates/grippo/src/lib.rs");
    for name in once.difference(&want) {
        let (module, name) = name.split_once('.').expect("a module and a name");
        assert!(module != "field" || cfg!(not(feature = "field")), "{name}");
        // A build without the fields can't name them.
        assert!(
            module == "field" || reexports(&root, module).any(|n| n == name),
            "{module}.{name} isn't in the crate root"
        );
    }
}

#[test]
fn a_build_lists_only_what_it_has() {
    assert!(of("text.expand_vars").is_some());
    assert_eq!(of("field.IPV4").is_some(), cfg!(feature = "field"));
    assert_eq!(of("uri.whatwg").is_some(), cfg!(feature = "uri-whatwg"));
    assert_eq!(of("ua.UaParser").is_some(), cfg!(feature = "ua"));
    for name in [
        "",
        "field",
        "field.",
        "IPV4",
        "field.ipv4",
        "text.expand_vars.x",
    ] {
        assert_eq!(of(name), None, "{name}");
    }
}

#[cfg(feature = "field")]
#[test]
fn a_field_has_its_job_s_score_and_a_developer_s_own_has_what_it_was_given() {
    use crate::sub::field::field::{Field, Scan, every, field};

    // The semver crate reads `SEMVER`, so it has no row.
    for stock in every().filter(|f| f.name != "SEMVER") {
        let score = stock.score();
        assert!(score.is_some(), "{}", stock.name);
        assert_eq!(score, of(&format!("field.{}", stock.name)));
        let copy = *stock;
        assert_eq!(copy.score(), score);
    }
    let mine = |line: &[u8], at: usize| field("IPV4").map_or(Scan::NoMatch, |f| (f.scan)(line, at));
    let ip = field("IPV4").expect("a stock field");
    // A replacement under grippo's name and regex doesn't pass for grippo's.
    let own = Field::new("IPV4", ip.regex, mine);
    assert_eq!(own.score(), None);
    assert_eq!(own.fp_estimate(), None);
    let score = Score::new(Some(2), None, Some(9));
    assert_eq!(own.with_score(score).score(), Some(score));
    assert_eq!(
        (own.with_score(score).scan)(b"10.0.0.1", 0),
        (own.scan)(b"10.0.0.1", 0)
    );
}
