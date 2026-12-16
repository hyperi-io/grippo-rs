# Threads and async

grippo is sync. It takes bytes and a sink and returns, with no runtime, no I/O and no task. So it runs inside tokio, rayon or a plain thread as a function call.

| What | Which |
| --- | --- |
| Built once and shared | `ParsePlan`, `FramingPlan`, `Grok`, `Scrubber`, `StrMatcher`, every stock parser |
| One a task or thread | `ScanScratch`, `FrameState`, `ScrubScratch`, `Report`, your sink |
| The check | `crates/grippo/src/shared_tests.rs` asserts `Send + Sync` on each public type it lists, at compile time |

## What to share

Build an engine once and share it: an `Arc`, a `static`, or a borrow into scoped threads. Building is the slow part: the stock scrub rules build in about 130 ms. An engine never changes after it.

The scratch is the other half. A `ScanScratch`, a `ScrubScratch` and a `Report` each belong to one task or thread and are reused from record to record. A `FrameState` belongs to one connection or stream. All four are `Send`, so a task that holds one across an `.await` still spawns on a multi-thread runtime. The plain scrub calls (`scrub_text`, `scrub_json`, `scrub_value`) and a plain `parse` take theirs from a pool the engine holds and give it back before they return.

<!-- doctest: ignored, a fragment: `parsers` and `lines` are the caller's, and it needs a tokio runtime -->
```rust,ignore
let plan = Arc::new(ParsePlan::from_chain("syslog > auto", &parsers)?);

tokio::spawn({
    let plan = Arc::clone(&plan);
    async move {
        let mut scratch = plan.scratch();
        while let Some(line) = lines.recv().await {
            let mut out = Fields::new();
            let outcome = plan.parse_with(&line, &mut scratch, &mut out);
            // `out` borrows from `line`: use it or copy it before the next recv.
        }
    }
});
```

A thread pool's closure has nowhere to keep a scratch. `plan.parse(input, &mut sink)` takes none: the plan lends it a scan buffer from a pool, which a thread allocates once. A worker that keeps its own scratch skips the pool's lookup, and rayon's `map_init(|| plan.scratch(), ...)` gives it one.

The JSON reads that take no scratch borrow the thread's. That is `Paths::read`, `read_keys`, `LiteralRowSet::matching` and `first`, a record walk, and a grok parse. A thread holds one buffer of each of six kinds however many engines it runs: JSON path slots, the key index, the record walk, and grok's steps, capture slots and group starts. So no engine owns one and no thread waits on another for it. A worker loop that wants its own passes it in: `Paths::read_with` and `LiteralRowSet::matching_with` take a `Slots`, and `KeyIndex::read` is the call on your own index.

What a thread keeps is bounded. A buffer goes back to the thread only when its room is 64 KiB or less, so a thread holds at most 6 x 64 KiB, 384 KiB. A bigger one is freed as the call returns, the record reads the same, and the thread starts that kind again from empty. Room after one read of a generated record (6 Dec 2026, the buffer's capacity):

| Buffer | The read | Room, bytes |
| --- | --- | --- |
| Key index, `read_keys` | 20 keys, 811 bytes | 1,280 |
| | 300 keys, 15 KB | 20,480 |
| | 1,700 keys, 89 KB | 81,920, freed |
| Path slots, `Paths::read` | 10 paths | 504 |
| | 500 paths | 24,024 |
| | 2,000 paths | 96,024, freed |
| Record walk | 40 values | 320 |
| | 4,004 values | 16,512 |
| | 40,004 values | 262,272, freed |
| Grok steps | a 5-field line pattern | 192 |
| Grok capture slots | a repeated group, 2 captures | 48 |

Dropping an engine frees none of it, because no engine owns it. It goes when the thread ends, so a pool's workers keep theirs for the life of the pool. The CEL entry points that take bytes keep one more `Slots` a thread in the expr module, outside this budget.

## Where to run it

A common rule for async code is 10 to 100 us of work between two `.await` points. Parsing one record is well under that, and scrubbing one sits at the bottom of it. Bench host, PGO and BOLT, parsing from 28 Nov 2026 and scrubbing from 29 Nov ([benchmarks.md](benchmarks.md) has each run):

| Work | A record |
| --- | --- |
| `syslog` | 85 ns |
| `syslog > ndjson`, a 240-byte JSON message | 417 ns |
| scrub a generated 256-byte line with nothing to redact, stock rules | 1.8 to 3.3 us, by the keywords it names |
| scrub a real log line, 623 bytes on average, stock rules | about 10 us |

So parse or scrub a record inline, in the task that read it. A big record, an engine build and a batch are past that rule. A shared build host, release build, fastest of N runs, so read each within 2x (7 Dec 2026):

| Work | Cost | Run it with |
| --- | --- | --- |
| scrub a big record, generated log lines | 31 us at 4 KiB, 577 us at 64 KiB, 9.9 ms at 1 MiB, 175 ms at 16 MiB | `sized(Work::Scrub, ..)` |
| parse a big XML record | 34 us at 2.2 KiB, 1.1 ms at 64 KiB, 18 ms at 1 MiB | `sized(Work::Xml, ..)` |
| parse a big NDJSON record | 193 us at 64 KiB, 3.4 ms at 1 MiB | `sized(Work::Json, ..)` |
| decode, by output | gzip 99 us for 64 KiB, 25 ms for 15 MiB. zstd 4.3 ms and snappy 6.8 ms for 15 MiB | `sized(Work::Decode, ..)` on the input's length |
| build an engine | `Scrubber::bundled()` 130 ms, `UaParser` on uap-core 236 ms, the 200 stock grok composites 664 ms, one grok 5.3 ms, 986 CEL filters as a `ProgramSet` 1.2 ms, a `ParsePlan` 11 us | `build` |
| a batch, 1,000 real lines scrubbed | about 10 ms | your pool |
| a loop over `frames()` | no yield between frames a read buffered | `consume_budget().await` a record |

## On a tokio worker

The `tokio` feature adds `grippo::tokio` for the first five rows above. `sized(kind, bytes, work)` calls `work` in place up to `kind.inline_bytes()` and through `off_worker` past it. Each size is a heuristic, the input size where that work measured under 100 us on one host, not a bound: a dense record costs more a byte.

On a multi-thread runtime's worker, the only worker of a 1-worker runtime included, `off_worker` is `block_in_place`. It hands the worker's other tasks to a new thread for 0.02 to 0.2 us, against 15 to 30 us for a `spawn_blocking` round trip. tokio starts that thread on the blocking pool, so with the pool full the tasks wait as if the call ran in place. Bound the big calls with a semaphore.

`sized` improves a waiting task's median lateness. Under CPU oversubscription it can raise the p99 and lower throughput, so bound concurrency. One run beside four 1 MiB scrubs, 4 cores of a loaded host (7 Dec 2026): a 1 ms ticker's median lateness fell from 28 ms to 4.6 ms, its p99 rose from 119 ms to 453 ms, and the scrubs fell from 168 to 66.

`build` is `spawn_blocking`. It returns a `JoinError` only when the runtime shut down before the build ran, and a panic in the build resumes in the caller. A build dropped before it starts is skipped, and one already running finishes, so bound how many run.

| `Work` | Runs in place up to |
| --- | --- |
| `Scrub` | 4 KiB |
| `Xml` | 8 KiB |
| `Decode`, its input, at 10 times compression. Output is unbounded, so call `off_worker` for each decode, or size a bounded output over 10 | 8 KiB |
| `Json` | 32 KiB |

A record, any size. The closure borrows the record, the scratch and the report, so nothing is copied. A big one takes a permit first:

<!-- doctest: ignored, a fragment: `record`, `scrubber` and `big_calls` are the caller's, and it needs a tokio runtime -->
```rust,ignore
use grippo::tokio::{Work, sized};

let permit = if record.len() > Work::Scrub.inline_bytes() {
    Some(big_calls.acquire().await?)
} else {
    None
};
let changed = sized(Work::Scrub, record.len(), || {
    scrubber.scrub_in_place_with(&mut record, &mut scratch, &mut report)
});
drop(permit);
```

An engine, once at start:

<!-- doctest: ignored, a fragment: it runs inside an async function -->
```rust,ignore
let scrubber = Arc::new(grippo::tokio::build(Scrubber::bundled).await??);
```

A socket. tokio makes a task yield after 128 socket reads, and one 8 KiB read of 200-byte lines holds about 40 frames, so a loop can run 5,000 records between yields. One line a record gives the runtime its turn, at 9.3 ns:

<!-- doctest: ignored, a fragment: `socket` and `config` are the caller's, and it runs inside an async function -->
```rust,ignore
let mut frames = grippo::framing::tokio::frames(socket, &config);
while let Some(frame) = frames.next().await {
    tokio::task::coop::consume_budget().await;
    // parse the frame
}
```

A batch goes to your pool, such as rayon, with the result back on a oneshot channel. `spawn_blocking` is the wrong pool for it: it is sized for blocking I/O.

## Where a call runs in place

`off_worker` runs the call in place on a current-thread runtime, in a `LocalSet` driven by `block_on`, on the blocking pool, and on a worker with a current-thread handle entered, which `block_in_place` would move to that runtime's pool. A caller that must never hold a worker wraps the call in `tokio::task::spawn_blocking`. A `LocalSet`'s tasks and the calling task's `join!` or `select!` branches wait for the call, even after a hand-off.

tokio can't tell which runtime owns a thread, so two cases go wrong. A current-thread runtime's thread with a multi-thread handle entered panics, as `block_in_place` does. A worker with another multi-thread runtime's handle entered moves to that runtime's pool, so drop that runtime after the worker's own.

## The clock

The plan never reads a clock. `frame` and `flush` take `now` from you, so one read serves a batch, and a test or a paused runtime clock sets the time:

<!-- doctest: ignored, a fragment: `plan`, `line`, `state` and `frames` are the caller's -->
```rust,ignore
let now = tokio::time::Instant::now().into_std();
plan.frame(&line, &mut state, now, &mut frames)?;
```

- Pass times that never go back. An earlier one reads as no time passed.
- Call `flush` on an interval to release a joined record that has waited its `timeout_ms`.
- Call `finish` before the task ends, and handle the `FrameError` it can return. A task dropped mid-record drops the lines it had joined.

One clock read is left. A `Grok` in shadow mode times the lines it samples, to compare its two paths. Shadow mode is off unless you turn it on.

## What sharing costs

A stock parser and a chain of them share data nobody writes. Three things are written to by every thread that uses a shared engine:

- Regex scratch. A `Grok` pattern that runs on the regex, a `StrMatcher` on its regex tier and a scrub rule's regex each borrow a cache from a pool inside the regex. The thread that used it first keeps a slot, and every other thread takes a short lock for each borrow.
- A `Grok`'s first-try score: one number, written when it changes, so a steady source writes nothing.
- Counters, with the `metrics` feature and a recorder installed. Each parser that takes a record adds one to a counter all threads share.

`crates/grippo/benches/threads.rs` measures what each costs. Every case runs with one engine for all threads and with an engine a thread, and the figure is the first time over the second, so 1.00 is free (29 Nov 2026, bench host, PGO and BOLT, pinned to its 8 like cores, medians of 3 rounds):

| Shared by | 1 thread | 2 | 4 | 8 |
| --- | --- | --- | --- | --- |
| a plan, `syslog > cef` | 1.00 | 1.00 | 1.10 | 1.04 |
| a plan, `syslog > auto` | 1.00 | 1.00 | 1.02 | 1.11 |
| a `Scrubber`, clean line | 1.01 | 1.00 | 1.00 | 1.02 |
| a `Scrubber`, a secret found | 1.05 | 1.12 | 1.07 | 1.08 |
| `syslog > cef`, counters recorded | 1.00 | 1.20 | 1.33 | 1.30 |
| the same through `plan.batch()` | 1.00 | 1.00 | 1.08 | 1.04 |
| `syslog > auto`, counters recorded | 1.00 | 1.22 | 1.23 | 1.42 |
| the same through `plan.batch()` | 0.99 | 1.00 | 1.12 | 1.10 |
| a `Grok` on native steps, a short line | 1.02 | 1.03 | 1.02 | 1.04 |
| the same, first parsed on a worker | 1.00 | 1.00 | 0.98 | 1.01 |
| a `Grok` on native steps, an access-log line | 1.02 | 1.02 | 1.00 | 0.94 |
| a `Grok` on the regex, a repeated group | 1.02 | 1.03 | 1.02 | 1.05 |
| the same, first parsed on a worker | 1.00 | 1.18 | 1.09 | 1.10 |
| a `Grok` on native steps, counters recorded | 1.00 | 1.23 | 1.24 | 1.91 |
| a plan of that `Grok`, counters recorded | 0.99 | 1.40 | 1.43 | 1.56 |
| the same through `plan.batch()` | 1.00 | 1.00 | 1.00 | 1.01 |

- A plan and a scrubber are shared for nothing. A figure up to 1.1 at 4 and 8 threads is this bench's spread.
- Counters cost 20 to 40% from two threads up, with a recorder that keeps each as one atomic, and a short grok line up to 90% at 8. `plan.batch()` takes that back: it parses as the plan does, adds to the counters once when the batch ends, and reads as a plan with no counters does.
- A grok pattern on native steps is shared for nothing too. Its steps and capture slots are a buffer each thread keeps, where a pool inside the parser cost a short line 7 to 12%, and 35 to 64% once a worker had parsed first. A pattern on the regex still borrows the regex's own cache from a pool, 9 to 18% in that case. A plan's batch holds a `Grok`'s tier counts with its own. A `Grok` you call directly adds at once, and so does shadow mode's disagreement counter.

A thread's time with an engine to itself still rises with the count, 323 ns to 727 ns for `syslog > cef` from 1 thread to 8, whatever is shared. That is why the figure is a ratio.
