// SPDX-FileCopyrightText: 2027 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)
//
// SPDX-License-Identifier: MIT

//! The room a blob takes (spec 0031, spec 0054 S5, spec 0066 S3.5): the
//! objects it needs, and the memory of a token that reports it.  The
//! session layer's `room_for` and yb's checks before a write use them.

use crate::store::constants::MAX_NAME_LEN;
use crate::store::Store;

/// Room kept in the token's memory beyond the new copies: the token's
/// transient and one-time allocations (spec 0054 S5).
pub const MEMORY_MARGIN: usize = 1_024;

/// Bytes a blob's new copy takes on the token, as the memory check counts
/// them (an upper bound): its payload with the overheads of
/// [`objects_for`], plus a head's headers in every object.
pub fn bytes_for(store: &Store, name: &str, payload_len: usize, encrypted: bool) -> usize {
    let objects = objects_for(store, name, payload_len, encrypted);
    let name_len = name.len().min(MAX_NAME_LEN);
    let overhead = if encrypted {
        crate::crypto::GCM_OVERHEAD.max(256)
    } else {
        0
    };
    payload_len + overhead + 256 + objects * (crate::store::constants::BLOB_NAME_O + name_len)
}

/// Objects a blob needs, as the capacity check counts them: the payload
/// before compression, encryption overhead and trailer included (an upper
/// bound).  `yb self-test` uses it to check a "store full".
pub fn objects_for(store: &Store, name: &str, payload_len: usize, encrypted: bool) -> usize {
    let name_len = name.len().min(MAX_NAME_LEN);
    #[cfg(not(windows))]
    if store.kind.is_post_quantum() {
        use crate::orchestrator::post_quantum::{
            PQ_ENCRYPTION_OVERHEAD, PQ_TRAILER_LEN_ENCRYPTED, PQ_TRAILER_LEN_PLAIN,
        };
        let len = if encrypted {
            payload_len + PQ_ENCRYPTION_OVERHEAD + PQ_TRAILER_LEN_ENCRYPTED
        } else {
            payload_len + PQ_TRAILER_LEN_PLAIN
        };
        return crate::orchestrator::chunks_needed(len, name_len, store.layout.max_object_size);
    }
    let enc_len = if encrypted {
        // Approximate: actual encrypted size = payload + GCM overhead.
        payload_len + crate::crypto::GCM_OVERHEAD
    } else {
        payload_len
    };
    crate::orchestrator::objects_needed(enc_len, name_len, store.layout.max_object_size)
}
