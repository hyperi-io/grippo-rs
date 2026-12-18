# Threads and async

Parsing and scrubbing are sync. A call takes bytes and a sink and returns, with no runtime, no I/O and no task. So it runs inside tokio, rayon or a plain thread as a function call. Only the framing readers over a `BufRead` or a socket and the `tokio` feature touch I/O or spawn a task.

- Build once and share: `ParsePlan`, `FramingPlan`, `Grok`, `Scrubber`, `StrMatcher` and every stock parser.
- Keep one a task or thread: `ScanScratch`, `FrameState`, `ScrubScratch`, `Report` and your sink.

## What to share

Build an engine once and share it: an `Arc`, a `static`, or a borrow into scoped threads. Building is the slow part, and an engine never changes after it.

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

The JSON reads that take no scratch borrow the thread's. Those are `Paths::read`, `read_keys`, `LiteralRowSet::matching` and `first`, a record walk and a grok parse. A thread holds one buffer of each kind however many engines it runs: JSON path slots, the key index, the record walk, and grok's steps, capture slots and group starts. So no engine owns one and no thread waits on another for it. A worker loop that wants its own passes it in. `Paths::read_with` and `LiteralRowSet::matching_with` take a `Slots`, and `KeyIndex::read` is the call on your own index.

What a thread keeps is bounded. A buffer goes back to the thread only when its room is 64 KiB or less, so a thread holds at most 64 KiB of each kind. A bigger one is freed as the call returns. The record reads the same, and the thread starts that kind again from empty.

Dropping an engine frees none of it, because no engine owns it. It goes when the thread ends, so a pool's workers keep theirs for the life of the pool. The CEL entry points that take bytes keep one more `Slots` a thread in the expr module, outside this budget.

## Where to run it

Parse or scrub a record inline, in the task that read it. tokio's rule of thumb for async code is 10 to 100 us of work between two `.await` points, and one record parsed or scrubbed fits inside it. A big record, an engine build and a batch don't, so each goes off the worker:

| Work | Run it with |
| --- | --- |
| Scrub a big record | `sized(Work::Scrub, ..)` |
| Parse a big XML record | `sized(Work::Xml, ..)` |
| Parse a big NDJSON record | `sized(Work::Json, ..)` |
| Decode | `sized(Work::Decode, ..)` on the input's length |
| Build an engine | `build` |
| A batch of records | your pool |
| A loop over `frames()` | `consume_budget().await` a record |

## On a tokio worker

The `tokio` feature adds `grippo::tokio` for the scrub, XML, JSON, decode and build rows of the table above. `sized(kind, bytes, work)` calls `work` in place up to `kind.inline_bytes()` and through `off_worker` past it. Each size is a heuristic, the input size where that work took under 100 us on one host. A dense record costs more a byte.

On a multi-thread runtime's worker, the only worker of a 1-worker runtime included, `off_worker` is `block_in_place`. It hands the worker's other tasks to a new thread, which costs far less than a `spawn_blocking` round trip. tokio starts that thread on the blocking pool, so with the pool full the tasks wait as if the call ran in place. Bound the big calls with a semaphore.

`sized` improves a waiting task's median lateness. Under CPU oversubscription it can raise the p99 and lower throughput, so bound concurrency.

`build` is `spawn_blocking`. It returns a `JoinError` when the runtime shut down before the build ran, and a panic in the build resumes in the caller. A build dropped before it starts is skipped, and one already running finishes, so bound how many run.

`Decode` sizes by its input at 10x compression. Its output is unbounded, so call `off_worker` for each decode, or size a bounded output over 10.

`sized` runs a call in place up to these sizes:

| `Work` | Up to [KiB] |
| --- | ---: |
| `Scrub` | 4 |
| `Xml` | 8 |
| `Decode` | 8 |
| `Json` | 32 |

A record, any size. The closure borrows the record, the scratch and the report, so nothing is copied. A big one takes a permit first:

<!-- doctest: ignored, a fragment: `record` is a `TextBytes`, `scrubber` and `big_calls` are the caller's, and it needs a tokio runtime -->
```rust,ignore
use grippo::tokio::{Work, sized};

let permit = if record.0.len() > Work::Scrub.inline_bytes() {
    Some(big_calls.acquire().await?)
} else {
    None
};
let changed = sized(Work::Scrub, record.0.len(), || {
    scrubber.scrub_in_place_with(&mut record, &mut scratch, &mut report)
});
drop(permit);
```

An engine, once at start:

<!-- doctest: ignored, a fragment: it runs inside an async function -->
```rust,ignore
let scrubber = Arc::new(grippo::tokio::build(Scrubber::bundled).await??);
```

A socket. tokio makes a task yield after 128 socket reads, and one 8 KiB read of 200-byte lines holds about 40 frames, so a loop can run about 5,000 records between yields. One line a record gives the runtime its turn:

<!-- doctest: ignored, a fragment: `socket` and `config` are the caller's, and it runs inside an async function -->
```rust,ignore
let mut frames = grippo::framing::tokio::frames(socket, &config);
while let Some(frame) = frames.next().await {
    tokio::task::coop::consume_budget().await;
    // parse the frame
}
```

A batch goes to your pool, such as rayon, with the result back on a oneshot channel. `spawn_blocking` is the wrong pool for it, because it is sized for blocking I/O.

## Where a call runs in place

`off_worker` runs the call in place on a current-thread runtime, in a `LocalSet` driven by `block_on`, on the blocking pool, and on a worker with a current-thread handle entered, which `block_in_place` would move to that runtime's pool. A caller that must never hold a worker wraps the call in `tokio::task::spawn_blocking`. A `LocalSet`'s tasks and the calling task's `join!` or `select!` branches wait for the call, even after a hand-off.

tokio can't tell which runtime owns a thread, so two cases go wrong. A current-thread runtime's thread with a multi-thread handle entered panics, as `block_in_place` does. A worker with another multi-thread runtime's handle entered moves to that runtime's pool, so drop that runtime after the worker's own.

## The clock

A `FramingPlan` never reads a clock. `frame` and `flush` take `now` from you, so one read serves a batch, and a test or a paused runtime clock sets the time:

<!-- doctest: ignored, a fragment: `plan`, `line`, `state` and `frames` are the caller's -->
```rust,ignore
let now = tokio::time::Instant::now().into_std();
plan.frame(&line, &mut state, now, &mut frames)?;
```

- Pass times that never go back. An earlier one reads as no time passed.
- Call `flush` on an interval to release a joined record that has waited its `timeout_ms`.
- Call `finish` before the task ends, and handle the `FrameError` it can return. A task dropped mid-record drops the lines it had joined.

One clock read is left. A `Grok` in shadow mode, which compares its two paths on a sample of lines, times those lines. Shadow mode is off unless you turn it on.

## What sharing costs

Given a scratch of your own, a plan, a scrubber and a grok pattern on native steps cost nothing to share. A stock parser and a chain of them share data nobody writes. Three things are written to by every thread that uses a shared engine:

- Regex scratch. A `Grok` pattern that runs on the regex, a `StrMatcher` on its regex [tier](strmatch.md#tiers) and a scrub rule's regex each borrow a cache from a pool inside the regex. The thread that used it first keeps a slot, and every other thread takes a short lock for each borrow.
- A `Grok`'s first-try score: one number, written when it changes, so a steady source writes nothing.
- Counters, with the `metrics` feature and a recorder installed. Each parser that takes a record adds one to a counter all threads share.

Counters are the cost that shows, from two threads up. `plan.batch()` takes it back: it parses as the plan does, adds to the counters once when the batch ends, and reads as a plan with no counters does. A plan's batch holds a `Grok`'s tier counts with its own. A `Grok` you call directly adds at once, and so does shadow mode's disagreement counter.

A grok pattern on native steps shares for nothing because its steps and capture slots are a buffer each thread keeps. A pattern on the regex still borrows the regex's own cache from a pool, so it costs a little when several threads share it.

See [framing on tokio](framing.md#tokio) for the socket side.
