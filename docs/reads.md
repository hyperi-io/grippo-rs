# Reading many paths

A reader that asks one record for many paths builds a `Reads` once and a `Stage` for each record:

```rust
use grippo::Value;
use grippo::record::{Found, Json, Reads, Record};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut builder = Reads::builder();
    let host = builder.path(&["host", "name"]);
    let user = builder.path(&["user"]);
    let reads = builder.build(); // shared by every worker

    let json = Json::new(br#"{"host":{"name":"h1"},"user":"bob"}"#);
    let mut frame: [Found<&str>; 2] = [None; 2]; // one per record, on the stack
    let mut stage = reads.stage(json, &mut frame);
    assert_eq!(json.text(stage.at(host)?)?, "h1");
    assert_eq!(stage.scalar(user)?, Some(Value::from("bob")));
    Ok(())
}
```

`Stage::at(slot)` finds a path once and keeps it in the frame. A slot past the end of the frame is found each time it is asked for, so the frame's length changes no answer. A slot belongs to the set that made it, and another set's slot is `MissingRoot`.

`Record::find_all(&reads, out)` is the one-pass form: it calls `out(i, found)` once for each path. A source with a cheaper read of many paths than of each one overrides it.

A stage reads the whole set with its first ask, once for a record, only where the source reads it in one pass (`Record::ONE_PASS`) and sets `Record::EAGER_MIN`, and answers every slot as `find_all` does. Raw JSON doesn't set it: asked for 1 of 2 to 512 paths, a pass costs 1.4 to 2,700 times a stage's own lookup, and asked for every path it takes from 32 percent less to 12 percent more. A caller that will ask for every path calls `Stage::fill` first. It reads the slots with no answer yet in one pass where the source has one, and else finds each. An answer the frame holds is final: nothing reads that path again or writes the cell. A pass reads only the slots with no answer, and none where the frame holds them all.

`Stage::at_alone(slot)` finds one slot as `find` does, with no one-pass read of the set, and keeps it in the frame. Raw JSON reads it through the set's compiled form: each root key's finder is built once with the set, and a path whose first member is the root key's starts its lookup inside that member's object. A path below a scalar is named by a one-path set the compiled form builds once and keeps. That costs 7,712 instructions on a record of 15 fields where a bare `find` takes 13,999. `Stage::reads()` is the set the stage reads.

A stage borrows the record, so a write to it ends the stage.

## Agreeing with find

`find_all` gives each path what `find` gives for it alone, on both JSON backends, whatever else the record holds, whole or broken. A miss on a record that isn't UTF-8, or a path below a value of the wrong type in a record that doesn't end as an object does, is `Malformed` from both.

The compiled path reader passes over a bad escape, a control character or stray punctuation in a value no path reads, and sonic-rs refuses most of it. So on sonic-rs the one-pass read stands only when `find` of the path whose value ends last gives the same value, and each path is found alone when it doesn't. One pass beats a lookup of each only for 8 paths or more in 1,024 to 4,095 bytes, so any other set is read with a lookup each.

A shortcut only accepts: the lone read and the batch return a value they have shown whole, the lone read names a miss only once it has read the record to its end, and anything else goes to `find`. A fault sonic-rs meets is `Malformed`, and the compiled reader names a miss only after a clean lookup, so bad bytes never read as a missing field. sonic-rs skips the digits of a `\u` escape unread, so `find` checks the bytes before the value it found, and the bytes it read on a miss. It reads past a stray comma, as in `{,"k":1}`, and only `Json::is_valid` sees it. A value's own text is checked when it is read, so `find` of a string with a bad escape is `Ok`.

A differential test mutates the corpus's records and holds every read to `find`. A second check holds `find` to `serde_json`: where `serde_json` refuses what the walk reads, `find` is `Malformed`, or `MissingRoot` for a key no byte spells. `PROPTEST_CASES` sets its case count.

From `instr_find_agree` on 6 Dec 2026: a hit costs 5,331 instructions on 15 fields and 45,198 on over 100. A miss on a key only a nested object holds costs 22,464 against 27,866 and 83,684 against 134,258. A path below a scalar costs 15,352 against 7,941, since a one-path set is built to name it. A one-pass read of 3 root keys costs 6,276 to 34,014 instructions from under 256 to over 8,192 bytes, against 7,427 to 35,173 for a `find` each.
