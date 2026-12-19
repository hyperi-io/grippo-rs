// Project:   grippo
// File:      grippo-py/src/buffers.rs
// Purpose:   The field buffers a thread keeps between parses
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! A record's field buffers, kept per thread so the next parse allocates none once they have grown.

use std::cell::RefCell;

use grippo::parse::{FieldBuffers, Fields};

thread_local! {
    static BUFFERS: RefCell<Option<FieldBuffers>> = const { RefCell::new(None) };
}

/// The buffers this thread parsed its last record in, or empty ones.
pub fn take_buffers() -> FieldBuffers {
    BUFFERS
        .with(|slot| slot.borrow_mut().take())
        .unwrap_or_default()
}

/// Keeps `fields`' buffers, cleared, for this thread's next parse.
pub fn give_back(fields: Fields<'_>) {
    let buffers = fields.close();
    BUFFERS.with(|slot| *slot.borrow_mut() = Some(buffers));
}
