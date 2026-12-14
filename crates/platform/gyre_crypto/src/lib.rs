#![deny(missing_docs)]
//! Encrypting values before they are stored, so a copy of the database
//! (a dump, a backup, a stolen disk) can't be read without the key.
//!
//! Apps call two methods on [`Cipher`]: [`Cipher::encrypt`] and
//! [`Cipher::decrypt`]. They never see keys, nonces or the algorithm.
//! Long text can go in with [`Cipher::encrypt_compressed`] instead, which
//! compresses it first; [`Cipher::decrypt`] reads both.
//!
//! ## The stored format
//!
//! ```text
//! [version: 1 byte][key id: 4 bytes][nonce: 12 bytes][ciphertext + 16-byte tag]
//! ```
//!
//! Version 1 encrypts the value itself; version 2, the value compressed
//! with zstd.
//!
//! Every value says how, and with which key, it was encrypted. So new keys
//! (rotation) and new formats (a KMS, say) can arrive alongside old values:
//! decryption reads the header and picks the way. A format is never
//! changed once released; a new one gets a new version.
//!
//! ## The context
//!
//! Each value is bound to where it is stored by a context string such as
//! `"chat.message:42"`, passed to both methods. A value copied to another
//! row or column then fails to decrypt instead of showing the wrong data.
//! The header is bound in the same way, so it can't be altered either.
//!
//! ## Keys
//!
//! Keys live in a [`Keyring`] in memory: one current key, used to encrypt,
//! and any older ones still needed to decrypt. Today the keyring is
//! loaded from settings ([`CryptoConfig`]). A key management service can
//! later fill the same keyring at startup, so apps don't change.
//!
//! AES-256-GCM, from RustCrypto's `aes-gcm`, with a fresh random nonce for
//! every value. Random 96-bit nonces are safe for about 2^32 values per
//! key; rotate keys well before that.

mod cipher;
mod config;
mod keyring;

pub use cipher::{Cipher, DecryptError};
pub use config::{CryptoConfig, CryptoConfigError};
pub use keyring::{KEY_LEN, KeyId, Keyring};
