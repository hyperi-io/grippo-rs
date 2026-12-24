// Project:   grippo
// File:      crates/grippo/src/sub/field/field/fp_tests.rs
// Purpose:   Every field's false-positive estimate: the count and the coverage
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

use crate::sub::core::fp::{self, Basis, Method};
use grippo_testkit::fp::{self as count, CorpusSet, Counts, Decisions, Item, Row, Shares};

use super::*;

/// The value labels each field names. A field takes a value right when the
/// value's label is one of these.
const NAMES: &[(&str, &[&str])] = &[
    (
        "INT",
        &["int", "count", "port", "status", "epoch", "interval"],
    ),
    (
        "NUMBER",
        &[
            "int", "count", "port", "status", "double", "epoch", "interval",
        ],
    ),
    (
        "POSINT",
        &["int", "count", "port", "status", "epoch", "interval"],
    ),
    (
        "NONNEGINT",
        &["int", "count", "port", "status", "epoch", "interval"],
    ),
    ("PORT", &["port"]),
    ("USERNAME", &["username"]),
    ("IPV4", &["addr4"]),
    ("IPV6", &["addr6"]),
    ("IP", &["addr4", "addr6"]),
    ("HOSTNAME", &["hostname"]),
    ("IPORHOST", &["addr4", "addr6", "hostname"]),
    ("MAC", &["mac"]),
    ("TIME", &["clock"]),
    ("TIMESTAMP_ISO8601", &["iso8601"]),
    ("HTTPDATE", &["httpdate"]),
    (
        "BASE10NUM",
        &[
            "int", "count", "port", "status", "double", "epoch", "interval",
        ],
    ),
    ("URIPATH", &["uripath"]),
    ("EMAILADDRESS", &["email"]),
];

/// A note shared by the fields that name a character class.
const CLASS: &str = "names a character class, so a match says nothing of what the value is";

/// What a field makes of an input from an offset: a match of a length,
/// an empty match, no match, or a hand-off to the regex.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Out {
    /// A match of this many bytes, more than none.
    M(usize),
    /// A match of no bytes.
    Empty,
    /// No match.
    No,
    /// The regex decides.
    Defer,
}

impl Out {
    /// The outcome of scanning `input` from `at` with `f`.
    fn of(f: &Field, input: &[u8], at: usize) -> Self {
        match (f.scan)(input, at) {
            Scan::Match(end) if end == at => Self::Empty,
            Scan::Match(end) => Self::M(end - at),
            Scan::NoMatch => Self::No,
            Scan::Defer => Self::Defer,
        }
    }
}

/// One clause of a judged reason with its evidence: inputs, the offset each
/// is scanned from, and what the field must make of it.
type Clause = (&'static str, &'static [(&'static str, usize, Out)]);

/// The figure of a field the corpus has no label for, or too few values of
/// its label, with its reason as clauses, each proven by its evidence. The
/// note is the clauses joined.
type Judged = (&'static str, u8, &'static [Clause]);

/// Fields whose scanner matches the empty string, so a clause's other side
/// is an empty match rather than none.
const ZERO_LENGTH: &[&str] = &["GREEDYDATA", "SPACE"];

const JUDGED: &[Judged] = &[
    (
        "GREEDYDATA",
        100,
        &[(CLASS, &[("any text", 0, Out::M(8)), ("\nx", 0, Out::Empty)])],
    ),
    (
        "NOTSPACE",
        100,
        &[(CLASS, &[("ab!@#", 0, Out::M(5)), (" a", 0, Out::No)])],
    ),
    (
        "SPACE",
        100,
        &[(CLASS, &[("   x", 0, Out::M(3)), ("x", 0, Out::Empty)])],
    ),
    (
        "WORD",
        100,
        &[(CLASS, &[("hello_1 x", 0, Out::M(7)), ("-x", 0, Out::No)])],
    ),
    (
        "QUOTEDSTRING",
        100,
        &[(
            CLASS,
            &[("\"any words\"", 0, Out::M(11)), ("\"open", 0, Out::No)],
        )],
    ),
    (
        "INT",
        5,
        &[
            (
                "a run of digits",
                &[("42", 0, Out::M(2)), ("x1", 0, Out::No)],
            ),
            (
                "after one optional `+` or `-`",
                &[
                    ("-42", 0, Out::M(3)),
                    ("+7", 0, Out::M(2)),
                    ("--42", 0, Out::No),
                ],
            ),
        ],
    ),
    (
        "NUMBER",
        5,
        &[
            (
                "an optional sign, then digits with an optional fraction, or a fraction alone",
                &[
                    ("3.14", 0, Out::M(4)),
                    ("-2", 0, Out::M(2)),
                    (".5", 0, Out::M(2)),
                    ("3.", 0, Out::M(1)),
                    ("--2", 0, Out::No),
                    ("x", 0, Out::No),
                ],
            ),
            (
                "not right after a digit, `.`, `+` or `-`",
                &[
                    ("7", 0, Out::M(1)),
                    ("a7", 1, Out::M(1)),
                    ("a-7", 1, Out::M(2)),
                    ("17", 1, Out::No),
                    (".7", 1, Out::No),
                    ("+7", 1, Out::No),
                    ("-7", 1, Out::No),
                ],
            ),
        ],
    ),
    (
        "POSINT",
        5,
        &[
            (
                "a run of digits not starting with 0",
                &[("42", 0, Out::M(2)), ("042", 0, Out::No)],
            ),
            (
                "with no word character on either side",
                &[("7.", 0, Out::M(1)), ("a7", 1, Out::No), ("7a", 0, Out::No)],
            ),
        ],
    ),
    (
        "NONNEGINT",
        5,
        &[
            (
                "a run of digits",
                &[("007", 0, Out::M(3)), ("-1", 0, Out::No)],
            ),
            (
                "with no word character on either side",
                &[("7.", 0, Out::M(1)), ("a7", 1, Out::No), ("7a", 0, Out::No)],
            ),
        ],
    ),
    (
        "PORT",
        75,
        &[(
            "a run of digits, with no range check",
            &[("99999", 0, Out::M(5)), ("x", 0, Out::No)],
        )],
    ),
    (
        "USERNAME",
        90,
        &[(
            "a run of letters, digits, `.`, `_` and `-`",
            &[
                ("john.doe-1_x", 0, Out::M(12)),
                ("ab@c", 0, Out::M(2)),
                ("@x", 0, Out::No),
            ],
        )],
    ),
    (
        "IPV4",
        1,
        &[
            (
                "a dotted quad",
                &[("10.0.0.1", 0, Out::M(8)), ("10.0.1", 0, Out::No)],
            ),
            (
                "with each octet up to 255",
                &[
                    ("255.255.255.255", 0, Out::M(15)),
                    ("256.1.1.1", 0, Out::No),
                ],
            ),
        ],
    ),
    (
        "IPV6",
        1,
        &[
            (
                "eight groups of hex",
                &[
                    ("1:2:3:4:5:6:7:8", 0, Out::M(15)),
                    ("1:2:3:4:5:6:7", 0, Out::No),
                ],
            ),
            (
                "or fewer around `::`",
                &[("2001:db8::1", 0, Out::M(11)), ("2001:db8:1", 0, Out::No)],
            ),
        ],
    ),
    (
        "IP",
        1,
        &[
            (
                "an IPv4 address",
                &[("10.0.0.1", 0, Out::M(8)), ("256.1.1.1", 0, Out::No)],
            ),
            (
                "or an IPv6 address",
                &[("::1", 0, Out::M(3)), ("1:2:3:4:5:6:7", 0, Out::No)],
            ),
        ],
    ),
    (
        "HOSTNAME",
        95,
        &[(
            "dot-joined labels of letters, digits and `-`, each led by a letter or digit, so any plain word",
            &[
                ("my-host.example.com", 0, Out::M(19)),
                ("server", 0, Out::M(6)),
                ("-x", 0, Out::No),
            ],
        )],
    ),
    (
        "IPORHOST",
        95,
        &[(
            "an IP address or a host name as HOSTNAME",
            &[
                ("10.0.0.1", 0, Out::M(8)),
                ("2001:db8::1", 0, Out::M(11)),
                ("server", 0, Out::M(6)),
                (":1::2", 0, Out::No),
                ("-x", 0, Out::No),
            ],
        )],
    ),
    (
        "URIPROTO",
        90,
        &[
            ("a letter", &[("https", 0, Out::M(5)), ("1x", 0, Out::No)]),
            (
                "then one or more letters, digits, `+`, `-` or `.`",
                &[
                    ("x+.-1", 0, Out::M(5)),
                    ("x1_", 0, Out::M(2)),
                    ("x", 0, Out::No),
                    ("x_", 0, Out::No),
                ],
            ),
        ],
    ),
    (
        "MAC",
        1,
        &[
            (
                "six hex pairs joined by `:` or `-`",
                &[
                    ("00:1a:2b:3c:4d:5e", 0, Out::M(17)),
                    ("00-1a-2b-3c-4d-5e", 0, Out::M(17)),
                    ("00:1a:2b:3c:4d", 0, Out::No),
                ],
            ),
            (
                "or three hex quads joined by dots, a form little else takes",
                &[("001a.2b3c.4d5e", 0, Out::M(14)), ("001a.2b3c", 0, Out::No)],
            ),
        ],
    ),
    (
        "UUID",
        1,
        &[(
            "five hex groups of 8, 4, 4, 4 and 12, a form little else takes",
            &[
                ("123e4567-e89b-12d3-a456-426614174000", 0, Out::M(36)),
                ("ABCDEF01-2345-6789-abcd-ef0123456789", 0, Out::M(36)),
                ("123e456-e89b-12d3-a456-426614174000", 0, Out::No),
                ("123e4567-e89b-12d3-a456", 0, Out::No),
            ],
        )],
    ),
    (
        "LOGLEVEL",
        20,
        &[(
            "a word starting with a level name in any case, as `ERROR`, `Warn` or `errorless`",
            &[
                ("ERROR", 0, Out::M(5)),
                ("Warn", 0, Out::M(4)),
                ("errorless", 0, Out::M(9)),
                ("errorless!tail", 0, Out::M(9)),
                ("terror", 0, Out::No),
                ("quiet", 0, Out::No),
            ],
        )],
    ),
    (
        "MONTH",
        10,
        &[(
            "a capitalised month name or its first 3 letters, so `Mar` in `Mark`",
            &[
                ("March", 0, Out::M(5)),
                ("Mark", 0, Out::M(3)),
                ("may", 0, Out::No),
                ("Foo", 0, Out::No),
            ],
        )],
    ),
    (
        "MONTHDAY",
        95,
        &[(
            "any 1 or 2 digits",
            &[
                ("7", 0, Out::M(1)),
                ("99", 0, Out::M(2)),
                ("123", 0, Out::M(2)),
                ("x", 0, Out::No),
            ],
        )],
    ),
    (
        "YEAR",
        90,
        &[(
            "any 4 digits, else any 2",
            &[
                ("1999", 0, Out::M(4)),
                ("99", 0, Out::M(2)),
                ("123", 0, Out::M(2)),
                ("7", 0, Out::No),
            ],
        )],
    ),
    (
        "HOUR",
        95,
        &[(
            "1 or 2 digits up to 23 at the front of any number, so `2` from `24` and `12` from `123`",
            &[
                ("23", 0, Out::M(2)),
                ("7", 0, Out::M(1)),
                ("24", 0, Out::M(1)),
                ("123", 0, Out::M(2)),
                ("x", 0, Out::No),
            ],
        )],
    ),
    (
        "MINUTE",
        90,
        &[(
            "2 digits from 00 to 59",
            &[("59", 0, Out::M(2)), ("60", 0, Out::No), ("5", 0, Out::No)],
        )],
    ),
    (
        "SECOND",
        90,
        &[(
            "1 or 2 digits up to 59 and an optional fraction after `:`, `.` or `,`, so `6` from `60`",
            &[
                ("07", 0, Out::M(2)),
                ("59.5", 0, Out::M(4)),
                ("59:30", 0, Out::M(5)),
                ("59,5", 0, Out::M(4)),
                ("59.", 0, Out::M(2)),
                ("59:", 0, Out::M(2)),
                ("59,", 0, Out::M(2)),
                ("60", 0, Out::M(1)),
                ("x", 0, Out::No),
            ],
        )],
    ),
    (
        "TIME",
        10,
        &[(
            "1 or 2 digits, a colon and 2 digits, then optional seconds and a fraction, with no range check",
            &[
                ("12:34:56", 0, Out::M(8)),
                ("1:23", 0, Out::M(4)),
                ("99:99", 0, Out::M(5)),
                ("99:99:99", 0, Out::M(8)),
                ("12:34:56.789", 0, Out::M(12)),
                ("12:3", 0, Out::No),
                ("12-34", 0, Out::No),
            ],
        )],
    ),
    (
        "ISO8601_TIMEZONE",
        30,
        &[
            ("`Z`", &[("Z", 0, Out::M(1)), ("z", 0, Out::No)]),
            (
                "or a sign, an hour of 1 or 2 digits up to 23, an optional colon and minutes from 00 to 59",
                &[
                    ("+05:00", 0, Out::M(6)),
                    ("+23:59", 0, Out::M(6)),
                    ("05:00", 0, Out::No),
                    ("-0800", 0, Out::M(5)),
                    ("+5:30", 0, Out::M(5)),
                    ("+530", 0, Out::M(4)),
                    ("+24:00", 0, Out::No),
                    ("+05:60", 0, Out::No),
                    ("+05", 0, Out::No),
                ],
            ),
        ],
    ),
    (
        "TIMESTAMP_ISO8601",
        1,
        &[(
            "a date, `T` or a space, and a clock",
            &[
                ("2024-01-02T03:04:05Z", 0, Out::M(20)),
                ("2024-01-02 03:04", 0, Out::M(16)),
                ("2024-01-02X03:04", 0, Out::No),
                ("2024-01-02", 0, Out::No),
            ],
        )],
    ),
    (
        "SYSLOGTIMESTAMP",
        1,
        &[(
            "a month name, a day and a clock",
            &[("Jan  2 03:04:05", 0, Out::M(15)), ("Jan  2", 0, Out::No)],
        )],
    ),
    (
        "HTTPDATE",
        1,
        &[(
            "a day, a month name, a year, a clock and a zone offset",
            &[
                ("10/Oct/2000:13:55:36 -0700", 0, Out::M(26)),
                ("10/Oct/2000:13:55:36", 0, Out::No),
            ],
        )],
    ),
    (
        "BASE10NUM",
        5,
        &[
            (
                "an optional sign, then digits with an optional fraction, or a fraction alone",
                &[
                    ("3.14", 0, Out::M(4)),
                    ("-2", 0, Out::M(2)),
                    (".5", 0, Out::M(2)),
                    ("3.", 0, Out::M(1)),
                    ("--2", 0, Out::No),
                    ("x", 0, Out::No),
                ],
            ),
            (
                "not right after a digit, `.`, `+` or `-`",
                &[
                    ("7", 0, Out::M(1)),
                    ("a7", 1, Out::M(1)),
                    ("a-7", 1, Out::M(2)),
                    ("17", 1, Out::No),
                    (".7", 1, Out::No),
                    ("+7", 1, Out::No),
                    ("-7", 1, Out::No),
                ],
            ),
        ],
    ),
    (
        "BASE16NUM",
        90,
        &[
            (
                "a run of hex digits, so every decimal integer, words such as `face`, and `3` from `3.14`",
                &[
                    ("deadbeef", 0, Out::M(8)),
                    ("12345", 0, Out::M(5)),
                    ("face", 0, Out::M(4)),
                    ("3.14", 0, Out::M(1)),
                    ("xyz", 0, Out::No),
                ],
            ),
            (
                "after an optional sign",
                &[
                    ("-1f", 0, Out::M(3)),
                    ("+7", 0, Out::M(2)),
                    ("--1", 0, Out::No),
                ],
            ),
            (
                "and an optional `0x`",
                &[
                    ("0xff", 0, Out::M(4)),
                    ("-0x1f", 0, Out::M(5)),
                    ("0Xff", 0, Out::M(1)),
                    ("x1f", 0, Out::No),
                ],
            ),
        ],
    ),
    (
        "URIPATH",
        10,
        &[(
            "slash-led segments of URI characters, ending at `?`",
            &[
                ("/index.html", 0, Out::M(11)),
                ("/a/b?c", 0, Out::M(4)),
                ("a/b", 0, Out::No),
            ],
        )],
    ),
    (
        "URIPARAM",
        10,
        &[(
            "a `?` then URI characters",
            &[
                ("?a=1&b=2", 0, Out::M(8)),
                ("?a=1 b", 0, Out::M(4)),
                ("a=1", 0, Out::No),
            ],
        )],
    ),
    (
        "UNIXPATH",
        30,
        &[
            (
                "slash-led segments of letters, digits and `_%!$@:.,+~-`, ending at `?`, `#`, `=` or a space",
                &[
                    ("/usr/bin", 0, Out::M(8)),
                    ("/a_%!$@:.,+~-b", 0, Out::M(14)),
                    ("/a?b", 0, Out::M(2)),
                    ("/a#b", 0, Out::M(2)),
                    ("/a=b", 0, Out::M(2)),
                    ("/a b", 0, Out::M(2)),
                    ("usr", 0, Out::No),
                ],
            ),
            (
                "and left to the regex at a byte past ASCII",
                &[("/cafe", 0, Out::M(5)), ("/caf\u{e9}", 0, Out::Defer)],
            ),
        ],
    ),
    (
        "WINPATH",
        20,
        &[
            (
                "letters and a colon, or a backslash",
                &[
                    ("C:\\x", 0, Out::M(4)),
                    ("\\\\srv", 0, Out::M(5)),
                    ("1:\\x", 0, Out::No),
                ],
            ),
            (
                "then segments, each a backslash and any characters but `\\`, `?` and `*`",
                &[
                    ("C:\\Windows\\System32", 0, Out::M(19)),
                    ("C:\\caf\u{e9} b", 0, Out::M(10)),
                    ("C:\\a b?c", 0, Out::M(6)),
                    ("C:\\a*b", 0, Out::M(4)),
                    ("\\srv", 0, Out::No),
                    ("C:", 0, Out::No),
                ],
            ),
        ],
    ),
    (
        "JAVACLASS",
        95,
        &[(
            "dotted identifiers of ASCII letters, digits, `$` and `_`, not led by a digit",
            &[
                ("com.example.Foo", 0, Out::M(15)),
                ("word", 0, Out::M(4)),
                ("$x_1", 0, Out::M(4)),
                ("1x", 0, Out::No),
            ],
        )],
    ),
    (
        "EMAILLOCALPART",
        95,
        &[
            (
                "dot-separated runs of letters, digits and the 19 symbols of RFC 5322 `atext`",
                &[
                    ("john.doe", 0, Out::M(8)),
                    ("a", 0, Out::M(1)),
                    ("1a", 0, Out::M(2)),
                    ("o'brien", 0, Out::M(7)),
                    ("a!#$%&*+-/=?^_`{}~b", 0, Out::M(19)),
                    ("ab@c", 0, Out::M(2)),
                    ("a..b", 0, Out::M(1)),
                    ("a.", 0, Out::M(1)),
                    ("a;b", 0, Out::M(1)),
                    ("a<b", 0, Out::M(1)),
                    (".a", 0, Out::No),
                    ("(a", 0, Out::No),
                ],
            ),
            (
                "the first at most 64 long, each after at most 62, any number of runs",
                &[
                    (
                        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                        0,
                        Out::M(64),
                    ),
                    (
                        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.b",
                        0,
                        Out::M(66),
                    ),
                    (
                        "a.bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb.c",
                        0,
                        Out::M(64),
                    ),
                    (
                        "a.a.a.a.a.a.a.a.a.a.a.a.a.a.a.a.a.a.a.a.a.a.a.a.a.a.a.a.a.a.a.a.a.a.a.a.a.a.a.a.a.a.a.a.a.a.a.a.a.a.a.a.a.a.a.a.a.a.a.a.a.a.a.a.a",
                        0,
                        Out::M(129),
                    ),
                    (".", 0, Out::No),
                ],
            ),
        ],
    ),
    (
        "EMAILADDRESS",
        5,
        &[(
            "an EMAILLOCALPART, an at sign and a HOSTNAME",
            &[
                ("ab@example.com", 0, Out::M(14)),
                ("a@example.com", 0, Out::M(13)),
                ("o'brien@example.ie", 0, Out::M(18)),
                ("ab@-x", 0, Out::No),
                ("a.@example.com", 0, Out::No),
            ],
        )],
    ),
];

/// The note of a judged row: its clauses, joined.
fn note(clauses: &[Clause]) -> String {
    clauses
        .iter()
        .map(|(text, _)| *text)
        .collect::<Vec<_>>()
        .join(", ")
}

/// Every evidence row of every judged clause with the offsets it runs at:
/// its own, and after a space and an `=` where its own is the start.
fn evidence() -> Vec<(&'static str, &'static str, Vec<u8>, usize, Out)> {
    let mut out = Vec::new();
    for (name, _, clauses) in JUDGED {
        for (text, rows) in *clauses {
            for (input, at, want) in *rows {
                out.push((*name, *text, input.as_bytes().to_vec(), *at, *want));
                if *at == 0 {
                    for before in [&b" "[..], b"="] {
                        out.push((*name, *text, [before, input.as_bytes()].concat(), 1, *want));
                    }
                }
            }
        }
    }
    out
}

/// Every judged clause holds: each evidence input scans as its row says, at
/// its own offset and after a space and an `=`. Every clause has a match and
/// a row on its other side: no match, an empty match for a field that matches
/// the empty string, or a hand-off to the regex for a clause about one.
#[test]
fn every_judged_reason_holds() {
    let mut wrong = Vec::new();
    for (name, _, clauses) in JUDGED {
        for (text, rows) in *clauses {
            let other = if ZERO_LENGTH.contains(name) {
                Out::Empty
            } else {
                Out::No
            };
            let matched = rows.iter().any(|(_, _, o)| matches!(o, Out::M(_)));
            let refused = rows.iter().any(|(_, _, o)| *o == other || *o == Out::Defer);
            if !matched || !refused {
                wrong.push(format!(
                    "{name} ({text}): the clause needs a match and a row where it doesn't match"
                ));
            }
        }
    }
    for (name, text, input, at, want) in evidence() {
        let f = field(name).unwrap_or_else(|| panic!("{name}"));
        let got = Out::of(f, &input, at);
        if got != want {
            wrong.push(format!(
                "{name} ({text}): {:?} at {at} scans {got:?}, the row says {want:?}",
                String::from_utf8_lossy(&input)
            ));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// The bytes the random probes are drawn from: what fields read, and the
/// characters next to them.
const PROBE_BYTES: &[u8] = b"0123456789abcdefxyzABCDEFXYZ .:-/_@+T,%?=\\\"[]#";

/// Probes each field must match, at least, before its digest publishes.
const MIN_ACCEPTED: usize = 20;

/// Random probes a field's results are digested on.
const RANDOM_PROBES: usize = 4_000;

/// Distinct corpus values, at most, cut and set in context as probes.
const PROBED_VALUES: usize = 2_000;

/// What a probe is scanned after, as well as from its own start: a field
/// scans from an offset inside a line, and a scanner can treat the byte
/// before that offset apart.
const BEFORE: &[&[u8]] = &[b" ", b"=", b"\"", b"a", b"7"];

/// What `f` makes of `input` from offset `at`, as [`Decisions::note_result`]
/// codes it.
fn scanned(f: &Field, input: &[u8], at: usize) -> u64 {
    match (f.scan)(input, at) {
        Scan::Match(n) => u64::try_from(n).unwrap_or(u64::MAX - 1) + 1,
        Scan::NoMatch => 0,
        Scan::Defer => u64::MAX,
    }
}

/// Whether `f` takes `value` whole.
fn takes(f: &Field, value: &[u8]) -> bool {
    (f.scan)(value, 0) == Scan::Match(value.len())
}

/// What a field relies on: a character class relies on nothing.
fn basis(name: &str) -> &'static str {
    if JUDGED
        .iter()
        .any(|(n, _, clauses)| *n == name && clauses.iter().any(|(text, _)| *text == CLASS))
    {
        ""
    } else {
        "format"
    }
}

/// Every field in [`FIELDS`] has a row, counted on its regex as it stands, and
/// its accessor reads that row.
#[test]
fn every_field_has_an_estimate() {
    for f in FIELDS {
        let e = f
            .fp_estimate()
            .unwrap_or_else(|| panic!("field.{} has no row in fp/field.tsv", f.name));
        assert_eq!(fp::of(&format!("field.{}", f.name)), Some(e));
        assert_eq!(
            fp::definition("field", f.name),
            Some(fp::definition_hash(f.regex)),
            "field.{}'s regex moved: count it again",
            f.name
        );
        let want = if basis(f.name).is_empty() {
            Basis::NONE
        } else {
            Basis::FORMAT
        };
        assert_eq!(e.basis, want, "field.{}", f.name);
    }
    for v in CHECKED.iter().chain(&WIDE_ZONE).chain(&WIDE_ZONE_CHECKED) {
        assert!(
            v.fp_estimate().is_some(),
            "{} takes its default's figure",
            v.name
        );
    }
    for (name, _) in fp::all().filter(|(n, _)| n.starts_with("field.")) {
        assert!(
            field(&name["field.".len()..]).is_some(),
            "{name} names no field"
        );
    }
}

/// Every field named in a table here exists, and each has a judged figure for
/// when the corpus can't count it.
#[test]
fn the_tables_name_every_field() {
    for (name, _) in NAMES {
        assert!(field(name).is_some(), "{name}");
    }
    for f in FIELDS {
        assert!(
            JUDGED.iter().any(|(n, ..)| *n == f.name),
            "{} has no judged figure: add it to JUDGED in this file",
            f.name
        );
    }
}

/// The row of `f` from what it took of each label.
fn row_of(f: &Field, shares: &Shares, corpus: &str, date: &str) -> Row {
    let names = NAMES
        .iter()
        .find(|(n, _)| *n == f.name)
        .map_or(&[][..], |(_, l)| *l);
    let (_, value, clauses) = JUDGED
        .iter()
        .find(|(n, ..)| *n == f.name)
        .unwrap_or_else(|| panic!("field.{} has no judged figure", f.name));
    let mut row = Row {
        name: format!("field.{}", f.name),
        value: *value,
        method: Method::Judged.name(),
        basis: basis(f.name),
        wrong: 0,
        counted: 0,
        corpus: String::new(),
        date: date.to_owned(),
        definition: Some(fp::definition_hash(f.regex)),
        note: note(clauses),
    };
    if let Some(mix) = count::even_mix(shares, names) {
        row.value = mix.value;
        row.method = Method::Labelled.name();
        row.wrong = mix.wrong;
        row.counted = mix.counted;
        row.corpus = corpus.to_owned();
        row.note = mix.worst.map_or_else(
            || format!("point {}", mix.point),
            |l| format!("point {}, most wrong on `{l}` values", mix.point),
        );
    }
    row
}

/// What every field decided over every labelled value of the committed
/// corpus: the published table and the counts it is a function of.
fn recount(date: &str) -> (Vec<Row>, Counts) {
    let mut shares: Vec<Shares> = vec![Shares::default(); FIELDS.len()];
    let mut decisions = vec![Decisions::default(); FIELDS.len()];
    let mut seen = std::collections::BTreeSet::new();
    let values = count::for_each_value(CorpusSet::Committed, |label, value, record| {
        let item = Item::new(record, value, label);
        for ((f, s), d) in FIELDS.iter().zip(&mut shares).zip(&mut decisions) {
            let taken = takes(f, value);
            s.count(label, taken);
            d.note(&item, taken);
        }
        seen.insert(value.to_vec());
    });
    println!("{values} labelled values");
    let step = seen.len().div_ceil(PROBED_VALUES).max(1);
    let evidence = evidence();
    let mut sample: Vec<&[u8]> = seen.iter().step_by(step).map(Vec::as_slice).collect();
    sample.extend(evidence.iter().map(|(.., input, _, _)| input.as_slice()));
    let mut accepted = vec![0_usize; FIELDS.len()];
    for probe in count::probes(&sample, PROBE_BYTES, RANDOM_PROBES) {
        for before in std::iter::once(&b""[..]).chain(BEFORE.iter().copied()) {
            let input = [before, &probe].concat();
            let item = Item::made(&input, &format!("probe@{}", before.len()));
            for ((f, d), n) in FIELDS.iter().zip(&mut decisions).zip(&mut accepted) {
                let code = scanned(f, &input, before.len());
                let start = u64::try_from(before.len()).unwrap_or(0) + 1;
                *n += usize::from(code > start && code != u64::MAX);
                d.note_result(&item, code);
            }
        }
    }
    for (_, _, input, at, _) in &evidence {
        let item = Item::made(input, &format!("evidence@{at}"));
        for (f, d) in FIELDS.iter().zip(&mut decisions) {
            d.note_result(&item, scanned(f, input, *at));
        }
    }
    for (f, n) in FIELDS.iter().zip(&accepted) {
        assert!(
            *n >= MIN_ACCEPTED,
            "field.{} matches only {n} probes, under {MIN_ACCEPTED}: its digest would say nothing",
            f.name
        );
    }
    let corpus = count::corpus_id(CorpusSet::Committed);
    let mut counts = Counts {
        corpus: corpus.clone(),
        ..Counts::default()
    };
    let mut rows = Vec::new();
    for ((f, s), d) in FIELDS.iter().zip(&shares).zip(&decisions) {
        let name = format!("field.{}", f.name);
        for (label, &(taken, total)) in &s.0 {
            counts.set(&name, label, taken, total);
        }
        counts.decided(&name, *d);
        rows.push(row_of(f, s, &corpus, date));
    }
    (rows, counts)
}

/// Every published field row is what a recount of the committed corpus gives,
/// from the same values taken. A scanner change that moves any decision, or a
/// hand-edited row, fails here until `by_hand_count_the_fields` runs again.
#[test]
fn the_field_table_is_the_recount() {
    let (rows, counts) = recount("");
    count::assert_published("field.tsv", &rows, &counts);
}

/// Counts each field over every labelled value of the corpus and writes
/// `fp/field.tsv` and `fp/field.counts.tsv`.
#[test]
#[ignore = "a count run: GRIPPO_FP_OUT=field.tsv writes the table and its counts"]
fn by_hand_count_the_fields() {
    let (rows, counts) = recount(&count::today());
    count::write_published("field.tsv", &rows, &counts);
}
