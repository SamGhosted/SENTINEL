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
