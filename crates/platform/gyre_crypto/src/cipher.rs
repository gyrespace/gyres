//! Encrypting and decrypting one value.

use std::{fmt, io::Read};

use crate::keyring::{KeyId, Keyring};
use aes_gcm::{
    Nonce,
    aead::{Aead, Payload},
};

/// Format 1: AES-256-GCM with a key from the keyring.
const VERSION_1: u8 = 1;
/// Format 2: as format 1, of the plaintext compressed with zstd first.
/// Encrypted bytes don't compress, so this is the only point where a long
/// text can be made smaller. The version is in the authenticated header,
/// so a value can't be passed off as the other format.
const VERSION_2: u8 = 2;
/// zstd's level 3, its default: most of the saving, at little cost.
const COMPRESSION_LEVEL: i32 = 3;
/// The most a format 2 value may grow back to. What decrypts was written
/// by this server, so this only guards against a bug ever making one
/// unbounded.
const MAX_DECOMPRESSED: u64 = 256 * 1024 * 1024;
const VERSION_LEN: usize = 1;
const KEY_ID_LEN: usize = 4;
const HEADER_LEN: usize = VERSION_LEN + KEY_ID_LEN;
const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;

/// The shortest value format 1 can make: an empty plaintext.
const MIN_LEN: usize = HEADER_LEN + NONCE_LEN + TAG_LEN;

/// Encrypts values for storage and decrypts them again. Cheap to clone:
/// share one between the parts of the app that need it.
#[derive(Clone, Debug)]
pub struct Cipher {
    keys: Keyring,
}

/// Why a stored value couldn't be decrypted. None of these say anything
/// about the plaintext.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecryptError {
    /// Too short to be an encrypted value.
    Truncated,
    /// Written in a format this build doesn't know: written by a newer one?
    UnknownVersion(u8),
    /// Encrypted with a key that isn't in the keyring.
    UnknownKey(KeyId),
    /// The wrong key, the wrong context, or the value has been altered.
    Rejected,
    /// [`Cipher::decrypt_string`] only: decrypted, but not UTF-8 text.
    NotText,
    /// Format 2: decrypted, but it doesn't decompress.
    NotCompressed,
}

impl fmt::Display for DecryptError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => write!(f, "too short to be an encrypted value"),
            Self::UnknownVersion(v) => write!(f, "unknown encryption format version {v}"),
            Self::UnknownKey(id) => write!(f, "encrypted with key {id}, which isn't loaded"),
            Self::Rejected => write!(
                f,
                "rejected: the wrong key or context, or the value was altered"
            ),
            Self::NotText => write!(f, "decrypted value isn't UTF-8 text"),
            Self::NotCompressed => write!(f, "decrypted value doesn't decompress"),
        }
    }
}

impl std::error::Error for DecryptError {}

impl Cipher {
    /// A cipher over `keys`.
    pub fn new(keys: Keyring) -> Self {
        Self { keys }
    }

    /// Encrypts `plaintext` with the current key, bound to `context` (where
    /// it will be stored, such as `"notes.body:17"`). Each call gives
    /// different bytes, even for the same input.
    pub fn encrypt(&self, plaintext: &[u8], context: &str) -> Vec<u8> {
        self.seal(VERSION_1, plaintext, context)
    }

    /// [`Cipher::encrypt`], compressing `plaintext` first: for long text,
    /// such as an email's body, which then takes a fraction of the room.
    /// Kept as it is if compressing wouldn't make it smaller (a short or
    /// already compressed value). [`Cipher::decrypt`] reads either.
    pub fn encrypt_compressed(&self, plaintext: &[u8], context: &str) -> Vec<u8> {
        match zstd::bulk::compress(plaintext, COMPRESSION_LEVEL) {
            Ok(compressed) if compressed.len() < plaintext.len() => {
                self.seal(VERSION_2, &compressed, context)
            }
            _ => self.seal(VERSION_1, plaintext, context),
        }
    }

    fn seal(&self, version: u8, plaintext: &[u8], context: &str) -> Vec<u8> {
        let (key_id, key) = self.keys.current();
        let header = header(version, key_id);
        let mut nonce = [0u8; NONCE_LEN];
        // A fresh random nonce per value. Without the OS's random source
        // nothing can be encrypted safely, so stop rather than reuse one.
        getrandom::fill(&mut nonce).expect("the OS random number generator");

        let sealed = key
            .encrypt(
                &Nonce::from(nonce),
                Payload {
                    msg: plaintext,
                    aad: &associated_data(&header, context),
                },
            )
            // Fails only for inputs of 64 GiB and more.
            .expect("AES-GCM encryption of an in-memory value");

        let mut out = Vec::with_capacity(HEADER_LEN + NONCE_LEN + sealed.len());
        out.extend_from_slice(&header);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&sealed);
        out
    }

    /// Decrypts a value from [`Cipher::encrypt`], given the same context.
    pub fn decrypt(&self, value: &[u8], context: &str) -> Result<Vec<u8>, DecryptError> {
        let Some(&version) = value.first() else {
            return Err(DecryptError::Truncated);
        };
        if version != VERSION_1 && version != VERSION_2 {
            return Err(DecryptError::UnknownVersion(version));
        }
        if value.len() < MIN_LEN {
            return Err(DecryptError::Truncated);
        }

        let (header, rest) = value.split_at(HEADER_LEN);
        let (nonce, sealed) = rest.split_at(NONCE_LEN);
        let key_id = KeyId::from_be_bytes(
            header[VERSION_LEN..]
                .try_into()
                .expect("the header holds a 4-byte key id"),
        );
        let key = self
            .keys
            .get(key_id)
            .ok_or(DecryptError::UnknownKey(key_id))?;
        let nonce: [u8; NONCE_LEN] = nonce.try_into().expect("split at the nonce length");

        let plaintext = key
            .decrypt(
                &Nonce::from(nonce),
                Payload {
                    msg: sealed,
                    aad: &associated_data(header, context),
                },
            )
            .map_err(|_| DecryptError::Rejected)?;
        match version {
            VERSION_2 => decompress(&plaintext),
            _ => Ok(plaintext),
        }
    }

    /// [`Cipher::encrypt`] for text.
    pub fn encrypt_str(&self, plaintext: &str, context: &str) -> Vec<u8> {
        self.encrypt(plaintext.as_bytes(), context)
    }

    /// [`Cipher::encrypt_compressed`] for text.
    pub fn encrypt_str_compressed(&self, plaintext: &str, context: &str) -> Vec<u8> {
        self.encrypt_compressed(plaintext.as_bytes(), context)
    }

    /// [`Cipher::decrypt`] for text encrypted with [`Cipher::encrypt_str`]
    /// or [`Cipher::encrypt_str_compressed`].
    pub fn decrypt_string(&self, value: &[u8], context: &str) -> Result<String, DecryptError> {
        String::from_utf8(self.decrypt(value, context)?).map_err(|_| DecryptError::NotText)
    }
}

/// A format 2 plaintext, as it was before it was compressed.
fn decompress(compressed: &[u8]) -> Result<Vec<u8>, DecryptError> {
    let decoder =
        zstd::stream::read::Decoder::new(compressed).map_err(|_| DecryptError::NotCompressed)?;
    let mut out = Vec::new();
    decoder
        .take(MAX_DECOMPRESSED + 1)
        .read_to_end(&mut out)
        .map_err(|_| DecryptError::NotCompressed)?;
    if out.len() as u64 > MAX_DECOMPRESSED {
        return Err(DecryptError::NotCompressed);
    }
    Ok(out)
}

fn header(version: u8, key_id: KeyId) -> [u8; HEADER_LEN] {
    let mut header = [0u8; HEADER_LEN];
    header[0] = version;
    header[VERSION_LEN..].copy_from_slice(&key_id.to_be_bytes());
    header
}

/// Authenticated but not encrypted: the header (fixed length, so it can't
/// run into the context), then the context.
fn associated_data(header: &[u8], context: &str) -> Vec<u8> {
    let mut aad = Vec::with_capacity(header.len() + context.len());
    aad.extend_from_slice(header);
    aad.extend_from_slice(context.as_bytes());
    aad
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY_A: [u8; 32] = [7; 32];
    const KEY_B: [u8; 32] = [9; 32];

    fn cipher_with(id: KeyId, key: &[u8; 32]) -> Cipher {
        Cipher::new(Keyring::new(id, key))
    }

    #[test]
    fn what_goes_in_comes_back_out() {
        let cipher = cipher_with(1, &KEY_A);
        for plaintext in ["", "hello", "naïve café ☕", &"x".repeat(48 * 1024)] {
            let sealed = cipher.encrypt_str(plaintext, "notes.body:1");
            assert_eq!(
                cipher.decrypt_string(&sealed, "notes.body:1").unwrap(),
                plaintext
            );
        }
    }

    #[test]
    fn the_same_text_encrypts_differently_each_time() {
        let cipher = cipher_with(1, &KEY_A);
        let a = cipher.encrypt_str("same", "ctx");
        let b = cipher.encrypt_str("same", "ctx");
        assert_ne!(a, b, "each value needs a fresh nonce");
    }

    #[test]
    fn the_plaintext_is_not_in_the_output() {
        let cipher = cipher_with(1, &KEY_A);
        let sealed = cipher.encrypt_str("a secret message", "ctx");
        assert!(!sealed.windows(6).any(|w| w == b"secret"));
    }

    #[test]
    fn layout_is_header_nonce_then_sealed_text() {
        let cipher = cipher_with(0x0102_0304, &KEY_A);
        let sealed = cipher.encrypt(b"abc", "ctx");
        assert_eq!(sealed[0], VERSION_1);
        assert_eq!(&sealed[1..5], &[1, 2, 3, 4]);
        assert_eq!(sealed.len(), MIN_LEN + 3);
    }

    #[test]
    fn another_context_is_rejected() {
        let cipher = cipher_with(1, &KEY_A);
        let sealed = cipher.encrypt_str("hello", "chat.message:1");
        assert_eq!(
            cipher.decrypt(&sealed, "chat.message:2"),
            Err(DecryptError::Rejected)
        );
    }

    #[test]
    fn another_key_with_the_same_id_is_rejected() {
        let sealed = cipher_with(1, &KEY_A).encrypt_str("hello", "ctx");
        assert_eq!(
            cipher_with(1, &KEY_B).decrypt(&sealed, "ctx"),
            Err(DecryptError::Rejected)
        );
    }

    #[test]
    fn changing_any_byte_is_rejected() {
        let cipher = cipher_with(1, &KEY_A);
        let sealed = cipher.encrypt_str("hello", "ctx");
        for i in 0..sealed.len() {
            let mut altered = sealed.clone();
            altered[i] ^= 0x01;
            let result = cipher.decrypt(&altered, "ctx");
            assert!(result.is_err(), "byte {i} changed, yet it decrypted");
        }
    }

    #[test]
    fn an_unloaded_key_is_named() {
        let sealed = cipher_with(5, &KEY_A).encrypt_str("hello", "ctx");
        assert_eq!(
            cipher_with(6, &KEY_A).decrypt(&sealed, "ctx"),
            Err(DecryptError::UnknownKey(5))
        );
    }

    #[test]
    fn an_unknown_version_is_named() {
        let cipher = cipher_with(1, &KEY_A);
        let mut sealed = cipher.encrypt_str("hello", "ctx");
        sealed[0] = 3;
        assert_eq!(
            cipher.decrypt(&sealed, "ctx"),
            Err(DecryptError::UnknownVersion(3))
        );
    }

    /// Long, repetitive text, as an email's HTML is.
    fn html() -> String {
        "<tr><td style=\"padding:8px;font-family:Arial\">Your order has shipped</td></tr>\n"
            .repeat(400)
    }

    #[test]
    fn compressed_text_comes_back_out_and_takes_less_room() {
        let cipher = cipher_with(1, &KEY_A);
        let html = html();
        let compressed = cipher.encrypt_str_compressed(&html, "email.html:1");
        let plain = cipher.encrypt_str(&html, "email.html:1");
        assert_eq!(compressed[0], VERSION_2);
        assert!(
            compressed.len() * 10 < plain.len(),
            "{} bytes compressed, {} not",
            compressed.len(),
            plain.len()
        );
        assert_eq!(
            cipher.decrypt_string(&compressed, "email.html:1").unwrap(),
            html
        );
    }

    #[test]
    fn what_compressing_would_not_shrink_is_kept_as_it_is() {
        let cipher = cipher_with(1, &KEY_A);
        let mut random = vec![0u8; 4096];
        getrandom::fill(&mut random[..]).unwrap();
        for plaintext in [&b""[..], b"hi", &random] {
            let sealed = cipher.encrypt_compressed(plaintext, "ctx");
            assert_eq!(sealed[0], VERSION_1, "{} bytes", plaintext.len());
            assert_eq!(sealed.len(), MIN_LEN + plaintext.len());
            assert_eq!(cipher.decrypt(&sealed, "ctx").unwrap(), plaintext);
        }
    }

    #[test]
    fn compressed_values_are_bound_and_checked_like_the_others() {
        let cipher = cipher_with(1, &KEY_A);
        let sealed = cipher.encrypt_str_compressed(&html(), "email.html:1");
        assert_eq!(
            cipher.decrypt(&sealed, "email.html:2"),
            Err(DecryptError::Rejected)
        );
        assert_eq!(
            cipher_with(1, &KEY_B).decrypt(&sealed, "email.html:1"),
            Err(DecryptError::Rejected)
        );
        // The version is authenticated: neither format passes as the other.
        let mut as_plain = sealed.clone();
        as_plain[0] = VERSION_1;
        assert_eq!(
            cipher.decrypt(&as_plain, "email.html:1"),
            Err(DecryptError::Rejected)
        );
        let mut as_compressed = cipher.encrypt_str("hello", "ctx");
        as_compressed[0] = VERSION_2;
        assert_eq!(
            cipher.decrypt(&as_compressed, "ctx"),
            Err(DecryptError::Rejected)
        );
        for i in [0, HEADER_LEN, sealed.len() - 1] {
            let mut altered = sealed.clone();
            altered[i] ^= 0x01;
            assert!(
                cipher.decrypt(&altered, "email.html:1").is_err(),
                "byte {i}"
            );
        }
    }

    #[test]
    fn a_compressed_value_that_does_not_decompress_says_so() {
        let cipher = cipher_with(1, &KEY_A);
        // Format 2's header over bytes that were never compressed.
        let sealed = cipher.seal(VERSION_2, b"not zstd at all", "ctx");
        assert_eq!(
            cipher.decrypt(&sealed, "ctx"),
            Err(DecryptError::NotCompressed)
        );
    }

    #[test]
    fn plain_and_compressed_values_read_side_by_side() {
        let cipher = cipher_with(1, &KEY_A);
        let before = cipher.encrypt_str(&html(), "ctx");
        let after = cipher.encrypt_str_compressed(&html(), "ctx");
        assert_eq!(cipher.decrypt_string(&before, "ctx").unwrap(), html());
        assert_eq!(cipher.decrypt_string(&after, "ctx").unwrap(), html());
    }

    #[test]
    fn short_values_are_truncated() {
        let cipher = cipher_with(1, &KEY_A);
        let sealed = cipher.encrypt(b"", "ctx");
        for len in [0, 1, HEADER_LEN, MIN_LEN - 1] {
            assert_eq!(
                cipher.decrypt(&sealed[..len], "ctx"),
                Err(DecryptError::Truncated),
                "{len} bytes"
            );
        }
    }

    #[test]
    fn after_rotation_old_values_still_decrypt_and_new_ones_use_the_new_key() {
        let old = cipher_with(1, &KEY_A);
        let written_before = old.encrypt_str("before", "ctx");

        let rotated = Cipher::new(Keyring::new(2, &KEY_B).with_retired(1, &KEY_A));
        assert_eq!(
            rotated.decrypt_string(&written_before, "ctx").unwrap(),
            "before"
        );
        let written_after = rotated.encrypt_str("after", "ctx");
        assert_eq!(&written_after[1..5], &2u32.to_be_bytes());
        assert_eq!(
            old.decrypt(&written_after, "ctx"),
            Err(DecryptError::UnknownKey(2))
        );
    }

    #[test]
    fn a_retired_key_cannot_replace_the_current_one() {
        let cipher = Cipher::new(Keyring::new(1, &KEY_A).with_retired(1, &KEY_B));
        let sealed = cipher.encrypt_str("hello", "ctx");
        assert_eq!(
            cipher_with(1, &KEY_A)
                .decrypt_string(&sealed, "ctx")
                .unwrap(),
            "hello"
        );
    }

    #[test]
    fn bytes_that_are_not_text_say_so() {
        let cipher = cipher_with(1, &KEY_A);
        let sealed = cipher.encrypt(&[0xff, 0xfe], "ctx");
        assert_eq!(
            cipher.decrypt_string(&sealed, "ctx"),
            Err(DecryptError::NotText)
        );
    }

    #[test]
    fn debug_output_names_keys_but_never_shows_them() {
        let cipher = Cipher::new(Keyring::new(2, &KEY_B).with_retired(1, &KEY_A));
        let shown = format!("{cipher:?}");
        assert!(shown.contains("current: 2"), "{shown}");
        assert!(!shown.contains('9') && !shown.contains('7'), "{shown}");
    }
}
