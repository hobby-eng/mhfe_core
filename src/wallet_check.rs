//! The optional source profile MHFE-WALLET-CHECK-SEED-1 (specification: "Optional source profile:
//! a recovery check for new 24-word phrases"): every recovery evaluates the check for its 24-word
//! readings, [`Seed::passes`]. The crate draws no new phrases: a host that draws one until its
//! BIP39 seed passes the check does so itself. It changes nothing in suite 3.
//!
//! The check, byte for byte: `T` is the SHA-256 digest of
//!
//! - the ASCII tag `MHFE-WALLET-CHECK-SEED-1`, 24 bytes, with no terminating NUL;
//! - `BE32(256)`, the bits of the entropy as a 4-byte big-endian number, `00 00 01 00`;
//! - the 64-byte BIP39 seed: PBKDF2-HMAC-SHA512 with 2,048 iterations of the phrase, its words in
//!   lower case one space apart, with the salt `mnemonic` followed by the BIP39 passphrase `Q` in
//!   NFKD, Unicode 18.0.0;
//!
//! and the phrase passes when the first 16 bits of `T` are zero.
//!
//! A pass is statistical evidence, not proof. A random phrase passes with a given passphrase once
//! in about 65,536, so a wrong MHFE password or passphrase passes at that rate, and a passphrase
//! that passes with a given phrase is found by anyone who searches about 65,536 of them. A drawn
//! phrase keeps about 240 of its 256 bits of entropy for a given passphrase. A pass never
//! identifies the wallet: only a reference such as an address does. Without a passphrase the seed
//! is a function of the phrase alone, so anyone who sees the phrase can test the check.

use std::fmt;

use secret_protection_core::{Nfkd, equal_bytes};
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

use crate::packing::{STATE_BYTES, STATE_WORDS};
use crate::protect::{self, Secret};
use crate::{Error, Phrase, stack};

/// The domain tag, which keeps the check apart from every other hash of the seed.
const DOMAIN: &[u8] = b"MHFE-WALLET-CHECK-SEED-1";
/// `ENT` of a 24-word phrase, which `T` holds as `BE32(256)`.
const ENTROPY_BITS: u32 = 8 * STATE_BYTES as u32;
/// The leading bits of `T` that must be zero: a wrong phrase passes once in 2^16.
const CHECK_BITS: usize = 16;
/// The length of a BIP39 seed.
const SEED_BYTES: usize = 64;

/// The BIP39 seed of a phrase and a passphrase, and the profile's check on it.
pub struct Seed {
    bytes: Secret,
    /// Whether the phrase has 24 words, the only length the check is defined for.
    twenty_four_words: bool,
}

impl Seed {
    /// The BIP39 seed of `phrase` with `passphrase`, which is used in Unicode 18.0.0 NFKD: any
    /// passphrase, the empty one included, without the limits of an MHFE password. Its NFKD takes
    /// time and memory linear in its length, so a host bounds a passphrase it reads from a file or
    /// the clipboard. Errors: [`Error::PassphraseTooLong`] when the NFKD is longer than any buffer
    /// of this system can be (`isize::MAX` bytes, 2 GiB in WebAssembly), counted before anything is
    /// written; [`Error::OutOfMemory`] where the system gives no memory for the `Secret` of its
    /// length or, when combining marks need reordering, for a second one as long, both asked for
    /// before anything is written, or for that of the seed.
    ///
    /// A passphrase with a code point that an earlier Unicode left unassigned, and that BIP39
    /// software then kept unchanged, may normalize otherwise under Unicode 18.0.0 (U+209D now
    /// becomes `w`), and give another seed and another wallet: recovering such a wallet needs
    /// software with its original normalization (specification, "Optional source profile").
    pub fn derive(phrase: &Phrase, passphrase: &str) -> Result<Self, Error> {
        stack::cleared(|| {
            let normalized = Nfkd::of(passphrase);
            if normalized.bytes() > isize::MAX.unsigned_abs() {
                return Err(Error::PassphraseTooLong {
                    bytes: normalized.bytes(),
                });
            }
            let normalized = normalized.write().map_err(|_| Error::OutOfMemory)?;
            Self::of(phrase, &normalized)
        })
    }

    /// The 64 bytes of the seed.
    #[expect(
        clippy::expect_used,
        reason = "Seed::of writes a seed of 64 bytes, never another length"
    )]
    pub fn as_bytes(&self) -> &[u8; SEED_BYTES] {
        self.bytes
            .as_bytes()
            .try_into()
            .expect("a seed has 64 bytes")
    }

    /// Whether the seed passes the check, `Trunc_16(T) = 0`; `None` unless the phrase has 24
    /// words. A pass does not confirm the wallet, so a 24-word reading stays not verified.
    pub fn passes(&self) -> Option<bool> {
        stack::cleared(|| {
            self.twenty_four_words
                .then(|| seed_passes(self.bytes.as_bytes()))
        })
    }

    /// The seed of `phrase` with `normalized`, the passphrase in NFKD. Errors:
    /// [`Error::OutOfMemory`].
    #[expect(
        clippy::expect_used,
        reason = "the NFKD of text, which Nfkd writes, is UTF-8"
    )]
    fn of(phrase: &Phrase, normalized: &Secret) -> Result<Self, Error> {
        let passphrase = normalized.as_str().expect("the NFKD of text is UTF-8");
        let mut bytes = protect::zeroed(SEED_BYTES)?;
        let mut seed = phrase.mnemonic().to_seed_normalized(passphrase);
        bytes.as_mut_bytes().copy_from_slice(&seed);
        seed.zeroize();
        Ok(Self {
            bytes,
            twenty_four_words: phrase.words() == STATE_WORDS,
        })
    }
}

impl fmt::Debug for Seed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Seed(hidden)")
    }
}

/// `T = SHA-256(DOMAIN || BE32(256) || seed)`.
fn digest(seed: &[u8]) -> [u8; 32] {
    Sha256::new()
        .chain_update(DOMAIN)
        .chain_update(ENTROPY_BITS.to_be_bytes())
        .chain_update(seed)
        .finalize()
        .into()
}

/// Whether `seed` passes: `T` starts with [`CHECK_BITS`] zero bits. `T`, derived from the seed,
/// is wiped.
fn seed_passes(seed: &[u8]) -> bool {
    let mut digest = digest(seed);
    let passes = equal_bytes(&digest[..CHECK_BITS / 8], &[0; CHECK_BITS / 8]);
    digest.zeroize();
    passes
}

#[cfg(test)]
mod tests {
    // The profile's digests are replayed here, not in tests/ (RUST-08): the public API gives only
    // whether `T` passes, not `T` itself.

    use serde_json::Value;

    use super::*;
    use crate::test_support::{WALLET_CHECK_VECTORS, hex, profile_vectors, text};

    /// The seed of a case of the profile vectors.
    fn seed(case: &Value) -> Seed {
        let phrase = Phrase::read(text(case, "mnemonic")).unwrap();
        Seed::derive(&phrase, text(case, "bip39_passphrase")).unwrap()
    }

    /// Whether `T` fails the check: its first 16 bits are not all zero.
    fn fails(digest: &[u8]) -> bool {
        digest[..CHECK_BITS / 8] != [0; CHECK_BITS / 8]
    }

    /// vectors/profiles/wallet-check.json: the whole `T` of each case, passing or failing, and of
    /// the control, which leaves `BE32(256)` out and must not pass.
    #[test]
    fn the_digests_are_the_profile_vectors() {
        let cases = profile_vectors(WALLET_CHECK_VECTORS, "cases");
        for case in &cases {
            let id = text(case, "id");
            let digest = digest(seed(case).as_bytes());
            assert_eq!(digest[..], hex(text(case, "digest_hex")), "{id}");
            assert_eq!(case["passes"], !fails(&digest), "{id}");
        }
        let controls = profile_vectors(WALLET_CHECK_VECTORS, "controls");
        let [control] = &controls[..] else {
            panic!("one control");
        };
        // The first case, with `BE32(256)` left out of `T`.
        for field in ["counter", "entropy_hex", "mnemonic", "bip39_passphrase"] {
            assert_eq!(control[field], cases[0][field], "{field}");
        }
        assert_eq!(text(control, "omits"), "BE32(256)");
        let seed = seed(control);
        let without_length = Sha256::new()
            .chain_update(DOMAIN)
            .chain_update(seed.as_bytes())
            .finalize();
        assert_eq!(without_length[..], hex(text(control, "digest_hex")));
        assert!(fails(&without_length));
        assert_eq!(control["passes"], false);
        assert_eq!(format!("{seed:?}"), "Seed(hidden)");
    }
}
