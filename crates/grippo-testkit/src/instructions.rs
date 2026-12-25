// Project:   grippo
// File:      crates/grippo-testkit/src/instructions.rs
// Purpose:   User-space instruction counts, for tests that measure work
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The instructions a closure retires in user space, the same on a quiet
//! machine and a loaded CI runner, so a test can check how work grows without
//! timing it.

/// Notes that `what` went uncounted.
///
/// # Panics
///
/// With `GRIPPO_REQUIRE_PMU` set, where a count is required.
pub fn not_counted(what: &str, why: &str) {
    assert!(
        std::env::var_os("GRIPPO_REQUIRE_PMU").is_none(),
        "{what}: no instruction count under GRIPPO_REQUIRE_PMU, {why}"
    );
    eprintln!("SKIPPED {what}: {why}");
}

/// The user-space instructions `f` retires on this thread.
///
/// Kernel and hypervisor instructions are excluded.
///
/// # Errors
///
/// Why no count was taken: not Linux, a kernel that refuses the counter
/// (`perf_event_paranoid` above 2, or no PMU in a VM), or a counter that ran
/// for only part of `f`. A hybrid CPU's generic counter stops while the thread
/// is on the other core type, so its count is partial and can't be compared.
pub fn user_instructions(f: impl FnOnce()) -> Result<u64, String> {
    #[cfg(target_os = "linux")]
    {
        use perf_event::Builder;
        use perf_event::events::Hardware;

        let refused =
            |e: std::io::Error| format!("the kernel refused the instruction counter: {e}");
        let mut builder = Builder::new().kind(Hardware::INSTRUCTIONS);
        builder.exclude_kernel(true).exclude_hv(true);
        let mut counter = builder.build().map_err(refused)?;
        counter.enable().map_err(refused)?;
        f();
        counter.disable().map_err(refused)?;
        let read = counter.read_count_and_time().map_err(refused)?;
        if read.time_running < read.time_enabled {
            return Err(format!(
                "the instruction counter ran {} of {} ns, so its count is partial",
                read.time_running, read.time_enabled
            ));
        }
        Ok(read.count)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = f;
        Err("instruction counts need Linux".to_owned())
    }
}
