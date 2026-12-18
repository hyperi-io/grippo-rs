# Reading many paths

`Reads` is a set of paths you build once and share across workers. It lives in `grippo::record`, behind the `record` feature. A `Stage` reads that set from one record and finds each path the first time you ask for it. Each path has a slot, and the stage keeps what it finds in a frame, a slice of cells you hold:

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

`Stage::at(slot)` finds a path once and keeps it in the frame. A slot past the end of the frame is found each time it is asked for, so the frame's length changes no answer. A slot belongs to the set that made it. Another set's slot is `Miss::MissingRoot`.

`Record::find_all(&reads, out)` is the one-pass form. It calls `out(i, found)` once for each path. A source with a cheaper read of many paths than of each one overrides it.

## When a stage reads the whole set

On its first lookup a stage reads its set in one pass where the source reads it in one pass (`Record::ONE_PASS`) and the set holds at least `Record::EAGER_MIN` paths. It reads once for a record, fills the slots the frame has room for and answers the slot asked as `find_all` does. Raw JSON keeps the default `EAGER_MIN`, which never reads eagerly, because a pass costs more than a lookup of each path when a caller asks for few.

A caller that will ask for every path calls `Stage::fill` first. It reads the slots with no answer yet and room in the frame in one pass where the source has one, and otherwise finds each. An answer the frame holds is final: nothing reads that path again or writes the cell. A pass reads only the slots with no answer, and none where the frame holds them all.

`Stage::at_alone(slot)` finds one slot as `find` does, with no one-pass read of the set, and keeps it in the frame. On raw JSON it reads through the set's compiled form, which is built once with the set. `Stage::reads()` is the set the stage reads.

A stage borrows the record, so a write to it ends the stage.

## Agreeing with find

`find_all` gives each path what `find` gives for it alone. That holds on both JSON backends, the sonic-rs one and the portable one, and whatever else the record holds, whole or broken. A non-empty root key of plain characters (no `"`, `\`, `/` or control character) that the record never spells between quotes is `Miss::MissingRoot` without a read, as long as the record holds no `\u` escape. Any other miss on an object record that isn't UTF-8 is `Miss::Malformed` from both. So is a path below a value of the wrong type in a record that doesn't end as an object does.

The one-pass reader passes over a bad escape, a control character or stray punctuation in a value no path reads, and sonic-rs rejects most of it. Where the two could differ on sonic-rs, each path is found alone, so the answer is `find`'s. A set that a single pass wouldn't speed up is read with a lookup each.

A fault sonic-rs meets is `Miss::Malformed`, and the compiled reader names a miss only after a clean lookup. Neither backend reads the digits of a `\u` escape, so `find` checks the bytes before the value it found and the bytes it read on a miss. `find` reads past a stray comma, as in `{,"k":1}`, and `Json::is_valid` rejects it. A value's own text is checked when it is read, so `find` of a string with a bad escape is `Ok`.

On sonic-rs, where `serde_json` rejects what a lookup reads, `find` is `Miss::Malformed`, or `Miss::MissingRoot` for a key the record never spells between quotes. A stray comma, nesting past the depth grippo reads and a number out of range are outside that.

See [records](record.md) for the paths and `find` that a stage builds on.
