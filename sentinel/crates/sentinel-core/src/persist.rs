// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

//! Persistence of the messenger in the encrypted store (SQLCipher).

use sentinel_crypto::aead::SymmetricKey;
use sentinel_msg::messenger::Messenger;
use sentinel_store::Store;

const NS: &str = "messenger";

fn state_key(store: &Store) -> Option<SymmetricKey> {
    match store.get(NS, b"state-key").ok()? {
        Some(k) => SymmetricKey::from_slice(&k).ok(),
        None => {
            let k = SymmetricKey::generate().ok()?;
            store.put(NS, b"state-key", k.expose()).ok()?;
            Some(k)
        }
    }
}

/// Saves the identity and the messenger state.
pub fn save(store: &Store, m: &Messenger) -> crate::Result<()> {
    let key = state_key(store).ok_or(crate::CoreError::Invalid("state key"))?;
    store
        .save_identity(m.identity())
        .map_err(|_| crate::CoreError::Invalid("store"))?;
    let st = m
        .export_state(&key)
        .map_err(|_| crate::CoreError::Invalid("export"))?;
    store
        .put(NS, b"state", &st)
        .map_err(|_| crate::CoreError::Invalid("store"))
}

/// Loads the messenger, or `None` on first launch.
pub fn load(store: &Store) -> crate::Result<Option<Messenger>> {
    let Some(id) = store
        .load_identity()
        .map_err(|_| crate::CoreError::Invalid("store"))?
    else {
        return Ok(None);
    };
    let key = state_key(store).ok_or(crate::CoreError::Invalid("state key"))?;
    match store
        .get(NS, b"state")
        .map_err(|_| crate::CoreError::Invalid("store"))?
    {
        Some(st) => Messenger::import_state(id, &st, &key)
            .map(Some)
            .map_err(|_| crate::CoreError::Unauthorized("state")),
        None => Messenger::new(id)
            .map(Some)
            .map_err(|_| crate::CoreError::Invalid("identity")),
    }
}

/// Saves the MLS state of this device and the ids of its groups.
pub fn save_groups(
    store: &Store,
    member: &sentinel_msg::group::GroupMember,
    group_ids: &[Vec<u8>],
) -> crate::Result<()> {
    let key = state_key(store).ok_or(crate::CoreError::Invalid("state key"))?;
    let st = member
        .export_state(&key)
        .map_err(|_| crate::CoreError::Invalid("export"))?;
    let ids = serde_json::to_vec(
        &group_ids
            .iter()
            .map(|g| sentinel_crypto::sign::hex(g))
            .collect::<Vec<_>>(),
    )
    .map_err(|_| crate::CoreError::Invalid("encode"))?;
    store
        .put(NS, b"mls-state", &st)
        .and_then(|_| store.put(NS, b"mls-groups", &ids))
        .map_err(|_| crate::CoreError::Invalid("store"))
}

/// Restores the MLS device and its groups (`None` if never saved).
#[allow(clippy::type_complexity)]
pub fn load_groups(
    store: &Store,
    identity: &sentinel_crypto::identity::Identity,
) -> crate::Result<
    Option<(
        sentinel_msg::group::GroupMember,
        Vec<sentinel_msg::group::FamilyGroup>,
    )>,
> {
    let key = state_key(store).ok_or(crate::CoreError::Invalid("state key"))?;
    let err = |_| crate::CoreError::Invalid("store");
    let (Some(st), Some(ids)) = (
        store.get(NS, b"mls-state").map_err(err)?,
        store.get(NS, b"mls-groups").map_err(err)?,
    ) else {
        return Ok(None);
    };
    let member = sentinel_msg::group::GroupMember::import_state(identity, &st, &key)
        .map_err(|_| crate::CoreError::Unauthorized("mls state"))?;
    let ids: Vec<String> =
        serde_json::from_slice(&ids).map_err(|_| crate::CoreError::Invalid("groups"))?;
    let mut groups = Vec::new();
    for h in ids.iter().take(256) {
        let id =
            sentinel_crypto::sign::unhex(h).map_err(|_| crate::CoreError::Invalid("group id"))?;
        if let Some(g) = sentinel_msg::group::FamilyGroup::load(&member, &id)
            .map_err(|_| crate::CoreError::Invalid("group"))?
        {
            groups.push(g);
        }
    }
    Ok(Some((member, groups)))
}
