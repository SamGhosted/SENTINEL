// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

//! Conversation history in the encrypted store (SQLCipher), bounded and
//! deduplicated. It feeds the UI and the catch-up of a newly linked device
//! (sent to it end-to-end encrypted by the messenger).

use sentinel_crypto::sign::{hex, unhex};
use sentinel_msg::messenger::HistoryEntry;
use sentinel_store::Store;

const NS: &str = "history";
const META: &str = "history-meta";
/// Messages kept on the device (oldest dropped first).
pub const MAX_ENTRIES: usize = 10_000;
/// Pruning runs once this many extra messages accumulated (keeps inserts
/// cheap on modest phones); the store never holds more than the sum.
pub const PRUNE_SLACK: usize = 256;

fn count(store: &Store) -> crate::Result<usize> {
    Ok(match store.get(META, b"count").map_err(err)? {
        Some(b) if b.len() == 8 => u64::from_be_bytes(b.try_into().unwrap_or_default()) as usize,
        _ => store.keys(NS).map_err(err)?.len(),
    })
}

fn set_count(store: &Store, n: usize) -> crate::Result<()> {
    store
        .put(META, b"count", &(n as u64).to_be_bytes())
        .map_err(err)
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Row {
    p: String,
    id: String,
    o: bool,
    t: u64,
    b: String,
}

/// Key: time (big-endian, for ordering), peer, id, direction — the same
/// message recorded twice maps to the same key.
fn key(e: &HistoryEntry) -> Vec<u8> {
    let mut k = Vec::with_capacity(8 + 32 + 16 + 1);
    k.extend_from_slice(&e.at.to_be_bytes());
    k.extend_from_slice(&e.peer);
    k.extend_from_slice(&e.id);
    k.push(u8::from(e.outgoing));
    k
}

fn err(_: impl core::fmt::Debug) -> crate::CoreError {
    crate::CoreError::Invalid("history store")
}

/// Records a message; returns `false` if it was already known.
pub fn record(store: &Store, e: &HistoryEntry) -> crate::Result<bool> {
    let k = key(e);
    if store.get(NS, &k).map_err(err)?.is_some() {
        return Ok(false);
    }
    let before = count(store)?;
    let row = Row {
        p: hex(&e.peer),
        id: hex(&e.id),
        o: e.outgoing,
        t: e.at,
        b: e.body.clone(),
    };
    store
        .put(NS, &k, &serde_json::to_vec(&row).map_err(err)?)
        .map_err(err)?;
    let n = before + 1;
    if n > MAX_ENTRIES + PRUNE_SLACK {
        let keys = store.keys(NS).map_err(err)?;
        let extra = keys.len().saturating_sub(MAX_ENTRIES);
        for old in &keys[..extra] {
            store.delete(NS, old).map_err(err)?;
        }
        set_count(store, keys.len() - extra)?;
    } else {
        set_count(store, n)?;
    }
    Ok(true)
}

/// Records several messages; returns how many were new.
pub fn record_all(store: &Store, entries: &[HistoryEntry]) -> crate::Result<u32> {
    let mut n = 0;
    for e in entries {
        if record(store, e)? {
            n += 1;
        }
    }
    Ok(n)
}

/// Messages in time order, optionally with one person only, the `limit`
/// most recent.
pub fn list(
    store: &Store,
    peer: Option<&[u8; 32]>,
    limit: usize,
) -> crate::Result<Vec<HistoryEntry>> {
    let mut out = Vec::new();
    for k in store.keys(NS).map_err(err)?.iter().rev() {
        if out.len() >= limit {
            break;
        }
        if peer.is_some_and(|p| k.len() < 40 || &k[8..40] != p) {
            continue;
        }
        let Some(v) = store.get(NS, k).map_err(err)? else {
            continue;
        };
        let r: Row = serde_json::from_slice(&v).map_err(err)?;
        let (Some(p), Some(id)) = (
            unhex(&r.p).ok().and_then(|v| <[u8; 32]>::try_from(v).ok()),
            unhex(&r.id).ok().and_then(|v| <[u8; 16]>::try_from(v).ok()),
        ) else {
            continue;
        };
        out.push(HistoryEntry {
            peer: p,
            id,
            outgoing: r.o,
            body: r.b,
            at: r.t,
        });
    }
    out.reverse();
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn e(peer: u8, id: u8, at: u64, body: &str) -> HistoryEntry {
        HistoryEntry {
            peer: [peer; 32],
            id: [id; 16],
            outgoing: id.is_multiple_of(2),
            body: body.into(),
            at,
        }
    }

    #[test]
    fn deduplicated_ordered_filtered_and_bounded() {
        let s = Store::open_in_memory().unwrap();
        assert!(record(&s, &e(1, 1, 20, "b")).unwrap());
        assert!(record(&s, &e(2, 2, 10, "a")).unwrap());
        assert!(
            !record(&s, &e(1, 1, 20, "b")).unwrap(),
            "same message twice"
        );
        assert_eq!(
            list(&s, None, 10)
                .unwrap()
                .iter()
                .map(|x| x.body.as_str())
                .collect::<Vec<_>>(),
            ["a", "b"]
        );
        assert_eq!(list(&s, Some(&[1; 32]), 10).unwrap().len(), 1);
        assert_eq!(list(&s, None, 1).unwrap()[0].body, "b", "most recent kept");
        let many: Vec<_> = (0..(MAX_ENTRIES as u64 + 5))
            .map(|i| e(3, (i % 200) as u8, 100 + i, "x"))
            .collect();
        record_all(&s, &many).unwrap();
        let kept = s.keys(NS).unwrap().len();
        assert!(
            (MAX_ENTRIES..=MAX_ENTRIES + PRUNE_SLACK).contains(&kept),
            "{kept}"
        );
        assert_eq!(count(&s).unwrap(), kept);
        // The most recent messages are the ones kept.
        assert_eq!(
            list(&s, None, 1).unwrap()[0].at,
            100 + MAX_ENTRIES as u64 + 4
        );
    }
}
