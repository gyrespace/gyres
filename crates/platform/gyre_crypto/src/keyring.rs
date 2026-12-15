//! The keys in memory: one to encrypt with, any number to decrypt with.

use std::{collections::BTreeMap, fmt};

use aes_gcm::{Aes256Gcm, KeyInit};

/// AES-256: 32-byte keys.
pub const KEY_LEN: usize = 32;

/// Names a key in each stored value, so the right one decrypts it.
pub type KeyId = u32;

/// One current key, used to encrypt, and older ones still used to decrypt
/// values written with them. The key bytes themselves aren't kept: each
/// key is held as a ready cipher, which wipes its key from memory when
/// dropped.
#[derive(Clone)]
pub struct Keyring {
    current: KeyId,
    keys: BTreeMap<KeyId, Aes256Gcm>,
}

impl Keyring {
    /// A keyring whose only key, `key`, is also the current one.
    pub fn new(id: KeyId, key: &[u8; KEY_LEN]) -> Self {
        let mut keys = BTreeMap::new();
        keys.insert(id, cipher(key));
        Self { current: id, keys }
    }

    /// Adds an older key, kept only to decrypt what it encrypted. Replaces
    /// any key with the same id, except the current one.
    pub fn with_retired(mut self, id: KeyId, key: &[u8; KEY_LEN]) -> Self {
        if id != self.current {
            self.keys.insert(id, cipher(key));
        }
        self
    }

    /// The key new values are encrypted with.
    pub(crate) fn current(&self) -> (KeyId, &Aes256Gcm) {
        (self.current, &self.keys[&self.current])
    }

    pub(crate) fn get(&self, id: KeyId) -> Option<&Aes256Gcm> {
        self.keys.get(&id)
    }
}

fn cipher(key: &[u8; KEY_LEN]) -> Aes256Gcm {
    Aes256Gcm::new(key.into())
}

// Names the keys, never shows them.
impl fmt::Debug for Keyring {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Keyring")
            .field("current", &self.current)
            .field("key_ids", &self.keys.keys().collect::<Vec<_>>())
            .finish()
    }
}
