//! Loading the keyring from settings.
//!
//! | Variable | |
//! |---|---|
//! | `ENCRYPTION_KEY` | Required. The current key: 32 random bytes, in base64. Make one with `openssl rand -base64 32`. |
//! | `ENCRYPTION_KEY_ID` | Its id, default 1. Give each new key the next number. |
//! | `ENCRYPTION_RETIRED_KEYS` | Older keys, still needed to read what they encrypted: `id:key,id:key`. |
//!
//! To rotate: move the current key to `ENCRYPTION_RETIRED_KEYS` under its
//! id, then set a new `ENCRYPTION_KEY` with the next `ENCRYPTION_KEY_ID`.
//!
//! Keep a copy of every key somewhere other than the database's backups:
//! a value whose key is lost can't be read again.

use base64::{Engine, engine::general_purpose::STANDARD};
use zeroize::Zeroizing;

use crate::{
    cipher::Cipher,
    keyring::{KEY_LEN, KeyId, Keyring},
};

/// The keys from settings. Its `Debug` names them without showing them.
#[derive(Clone, Debug)]
pub struct CryptoConfig {
    keys: Keyring,
}

/// Every problem found in the encryption settings. None quotes a key.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("invalid encryption settings: {}", .0.join("; "))]
pub struct CryptoConfigError(pub Vec<String>);

impl CryptoConfig {
    /// Reads the keys from the environment.
    pub fn from_env() -> Result<Self, CryptoConfigError> {
        Self::from_lookup(|name| std::env::var(name).ok())
    }

    /// Reads the keys through `get`, which returns a variable's value.
    /// Reports every problem at once, so they can all be fixed together.
    pub fn from_lookup(get: impl Fn(&str) -> Option<String>) -> Result<Self, CryptoConfigError> {
        let mut problems = Vec::new();

        let id: KeyId = match get("ENCRYPTION_KEY_ID") {
            None => 1,
            Some(raw) => raw.trim().parse().unwrap_or_else(|_| {
                problems.push(format!(
                    "ENCRYPTION_KEY_ID={raw:?} is not a key id (a whole number)"
                ));
                1
            }),
        };

        let encoded = Zeroizing::new(get("ENCRYPTION_KEY").unwrap_or_default());
        let key = if encoded.trim().is_empty() {
            problems.push(
                "ENCRYPTION_KEY is required (make one with: openssl rand -base64 32)".to_owned(),
            );
            None
        } else {
            decode_key(encoded.trim())
                .map_err(|problem| problems.push(format!("ENCRYPTION_KEY {problem}")))
                .ok()
        };

        let mut retired = Vec::new();
        if let Some(list) = get("ENCRYPTION_RETIRED_KEYS") {
            let list = Zeroizing::new(list);
            for entry in list.split(',').map(str::trim).filter(|e| !e.is_empty()) {
                match retired_key(entry, id) {
                    Ok(pair) => retired.push(pair),
                    Err(problem) => problems.push(format!("ENCRYPTION_RETIRED_KEYS: {problem}")),
                }
            }
        }

        match key {
            Some(key) if problems.is_empty() => {
                let keys = retired
                    .iter()
                    .fold(Keyring::new(id, &key), |keys, (retired_id, key)| {
                        keys.with_retired(*retired_id, key)
                    });
                Ok(Self { keys })
            }
            _ => Err(CryptoConfigError(problems)),
        }
    }

    /// The cipher apps encrypt and decrypt with.
    pub fn cipher(&self) -> Cipher {
        Cipher::new(self.keys.clone())
    }
}

/// One `id:key` entry. Problems never quote the key.
fn retired_key(entry: &str, current: KeyId) -> Result<(KeyId, Zeroizing<[u8; KEY_LEN]>), String> {
    let (id, encoded) = entry
        .split_once(':')
        .ok_or("each entry must be id:key, separated by commas")?;
    let id: KeyId = id
        .trim()
        .parse()
        .map_err(|_| format!("{:?} is not a key id (a whole number)", id.trim()))?;
    if id == current {
        return Err(format!("key {id} is the current key (ENCRYPTION_KEY_ID)"));
    }
    let key = decode_key(encoded.trim()).map_err(|problem| format!("key {id} {problem}"))?;
    Ok((id, key))
}

/// A base64 key of exactly [`KEY_LEN`] bytes. The decoded bytes are wiped
/// from memory when dropped.
fn decode_key(encoded: &str) -> Result<Zeroizing<[u8; KEY_LEN]>, String> {
    let bytes = Zeroizing::new(
        STANDARD
            .decode(encoded)
            .map_err(|_| "must be base64 (make one with: openssl rand -base64 32)".to_owned())?,
    );
    let key: [u8; KEY_LEN] = bytes.as_slice().try_into().map_err(|_| {
        format!(
            "must be {KEY_LEN} bytes, but is {} (make one with: openssl rand -base64 32)",
            bytes.len()
        )
    })?;
    Ok(Zeroizing::new(key))
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;
    use crate::DecryptError;

    // base64 of 32 bytes of 0x07 and of 0x09.
    const KEY_A: &str = "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=";
    const KEY_B: &str = "CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk=";

    fn load(pairs: &[(&str, &str)]) -> Result<CryptoConfig, CryptoConfigError> {
        let vars: HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        CryptoConfig::from_lookup(|name| vars.get(name).cloned())
    }

    fn problems(pairs: &[(&str, &str)]) -> Vec<String> {
        load(pairs).expect_err("the settings should be refused").0
    }

    #[test]
    fn a_key_alone_is_enough_and_gets_id_1() {
        let cipher = load(&[("ENCRYPTION_KEY", KEY_A)]).unwrap().cipher();
        let sealed = cipher.encrypt_str("hello", "ctx");
        assert_eq!(&sealed[1..5], &1u32.to_be_bytes());
        assert_eq!(cipher.decrypt_string(&sealed, "ctx").unwrap(), "hello");
    }

    #[test]
    fn the_key_is_required() {
        let found = problems(&[]);
        assert_eq!(found.len(), 1);
        assert!(
            found[0].starts_with("ENCRYPTION_KEY is required"),
            "{found:?}"
        );
        assert_eq!(problems(&[("ENCRYPTION_KEY", "  ")]).len(), 1);
    }

    #[test]
    fn a_key_that_is_not_base64_is_refused_without_being_shown() {
        let found = problems(&[("ENCRYPTION_KEY", "not base64 at all!")]);
        assert_eq!(found.len(), 1);
        assert!(
            found[0].starts_with("ENCRYPTION_KEY must be base64"),
            "{found:?}"
        );
        assert!(!found[0].contains("not base64 at all"), "{found:?}");
    }

    #[test]
    fn a_key_of_the_wrong_length_is_refused() {
        // 16 bytes: an AES-128 key.
        let found = problems(&[("ENCRYPTION_KEY", "BwcHBwcHBwcHBwcHBwcHBw==")]);
        assert_eq!(found.len(), 1);
        assert!(
            found[0].starts_with("ENCRYPTION_KEY must be 32 bytes, but is 16"),
            "{found:?}"
        );
    }

    #[test]
    fn rotation_reads_old_values_and_writes_with_the_new_key() {
        let before = load(&[("ENCRYPTION_KEY", KEY_A)]).unwrap().cipher();
        let old_value = before.encrypt_str("before", "ctx");

        let after = load(&[
            ("ENCRYPTION_KEY", KEY_B),
            ("ENCRYPTION_KEY_ID", "2"),
            ("ENCRYPTION_RETIRED_KEYS", &format!(" 1:{KEY_A} , ")),
        ])
        .unwrap()
        .cipher();
        assert_eq!(after.decrypt_string(&old_value, "ctx").unwrap(), "before");
        assert_eq!(
            &after.encrypt_str("after", "ctx")[1..5],
            &2u32.to_be_bytes()
        );

        // Without the retired key, the old value names the key it needs.
        let forgetful = load(&[("ENCRYPTION_KEY", KEY_B), ("ENCRYPTION_KEY_ID", "2")])
            .unwrap()
            .cipher();
        assert_eq!(
            forgetful.decrypt(&old_value, "ctx"),
            Err(DecryptError::UnknownKey(1))
        );
    }

    #[test]
    fn bad_retired_keys_are_each_reported_without_being_shown() {
        let found = problems(&[
            ("ENCRYPTION_KEY", KEY_A),
            (
                "ENCRYPTION_RETIRED_KEYS",
                &format!("nocolon,x:{KEY_B},1:{KEY_B},3:not*base64,4:BwcHBw=="),
            ),
        ]);
        assert_eq!(
            found,
            [
                "ENCRYPTION_RETIRED_KEYS: each entry must be id:key, separated by commas",
                "ENCRYPTION_RETIRED_KEYS: \"x\" is not a key id (a whole number)",
                "ENCRYPTION_RETIRED_KEYS: key 1 is the current key (ENCRYPTION_KEY_ID)",
                "ENCRYPTION_RETIRED_KEYS: key 3 must be base64 (make one with: openssl rand -base64 32)",
                "ENCRYPTION_RETIRED_KEYS: key 4 must be 32 bytes, but is 4 (make one with: openssl rand -base64 32)",
            ]
        );
    }

    #[test]
    fn a_bad_key_id_is_reported() {
        let found = problems(&[("ENCRYPTION_KEY", KEY_A), ("ENCRYPTION_KEY_ID", "first")]);
        assert_eq!(found.len(), 1);
        assert!(
            found[0].starts_with("ENCRYPTION_KEY_ID=\"first\""),
            "{found:?}"
        );
    }

    #[test]
    fn debug_output_never_shows_a_key() {
        let config = load(&[
            ("ENCRYPTION_KEY", KEY_A),
            ("ENCRYPTION_KEY_ID", "2"),
            ("ENCRYPTION_RETIRED_KEYS", &format!("1:{KEY_B}")),
        ])
        .unwrap();
        let shown = format!("{config:?}");
        assert!(shown.contains("current: 2"), "{shown}");
        assert!(!shown.contains("Bwc") && !shown.contains("CQk"), "{shown}");
    }

    #[test]
    fn errors_never_show_a_key() {
        let err = load(&[("ENCRYPTION_KEY", KEY_A), ("ENCRYPTION_KEY_ID", "x")]).unwrap_err();
        assert!(!err.to_string().contains("Bwc"), "{err}");
    }
}
