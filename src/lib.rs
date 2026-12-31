//! MHFE: Memory-Hard Feistel Encryption for BIP39 mnemonics, suites
//! `MHFE-BIP39-256-EXPERIMENTAL-3` and `MHFE-BIP39-LP-EXPERIMENTAL-4` of the MHFE specification
//! 0.7.0, with Unicode 18.0.0 for passwords.
//!
//! A container is itself a valid BIP39 phrase: suite 3 turns an English phrase of 12 to 24 words
//! into a 24-word container, suite 4 a 12- to 21-word phrase into one of its own length. Each of
//! the twelve Feistel rounds runs Argon2id, with 2 GiB of memory by default. [`Mhfe::encrypt`]
//! creates a container and checks it; [`Mhfe::decrypt`] recovers its state, which
//! [`Recovery::readings`] reads under the specification's length rules.
//!
//! Three optional profiles of the specification have modules of their own: [`wallet_check`], the
//! check of a 24-word phrase's BIP39 seed; [`repair`], repair words for a container; and
//! [`password_check`], a password of EFF words with a check word.
//!
//! Native builds compute Argon2id with RustCrypto's `argon2` on four threads of their own,
//! `NativeArgon2`, at every memory level from 0 to 21, and only on 64-bit targets; each runs on a
//! protected stack of secret-protection-core's. A WebAssembly build has no engine of its own: the
//! host implements [`Argon2Engine`] and refuses the levels it cannot reach when it is made, as a
//! 32-bit WebAssembly host does above level 0.
//!
//! The crate reads no input. It holds its secrets in buffers of secret-protection-core. Most lie in
//! a [`protect::Secret`]: on Unix and Windows memory pages of its own, locked and kept out of core
//! dumps where the system allows it, and overwritten when dropped once anything was written to
//! them, as pages never written still hold the zeros the system gave; in WebAssembly an ordinary
//! heap buffer, wiped when dropped. The encoded password's `Secret` is held by a `ClosedSecret`,
//! which also closes its pages to every access between reads where the system allows, as
//! [`Password`] says; the word numbers of a repair or a card lie in `SecretVec`s, kept as a
//! `Secret` is, and the native engine's Argon2id memory in a `WorkArea`, pages of its own wiped
//! after every call.
//! [`protect::Isolation::enter`] applies the default protections of the system against a secret
//! leaving the process and reports what holds, and in a native build `protect::write_secret` shows
//! a secret past the standard library's output buffer. After each call that computes with a
//! secret, but [`repair::Repaired::changes`] and those of [`protect`] and the engine, the crate
//! overwrites 128 KiB of the stack below the caller's frame, in WebAssembly too. On Linux,
//! Android, Apple's systems, Windows and WebAssembly the clearing stops 20 KiB above the end of the
//! stack, so on a smaller one, such as musl's default of 128 KiB, it covers less rather than
//! ending the process, and where it cannot find that end it clears nothing; a whole clearing needs
//! about 150 KiB of free stack in an optimized build. SECURITY.md says more.
//!
//! The construction is experimental and has not been independently reviewed.
//!
//! A host isolates itself while it has one thread, before it reads a secret or makes a native
//! engine, whose threads inherit the isolation; on Linux it lets every `Secret` try the kernel's
//! secret memory. It does the creation duties the crate leaves to it: it reads the password twice,
//! warns about other lengths, checks free memory, and shows the suite:
//!
//! ```no_run
//! use std::ops::ControlFlow;
//! use mhfe_core::{protect, Mhfe, Password, Phrase, Suite, WorkFactor};
//! # fn read_hidden(_prompt: &str) -> protect::Secret { unimplemented!() }
//! fn main() -> Result<(), Box<dyn std::error::Error>> {
//!     // Read before the isolation, which may refuse the files that tell it.
//!     let free = mhfe_core::secret_protection_core::available_memory();
//!     let isolation = protect::Isolation::enter(); // before any secret is read
//!     eprintln!("{isolation:?}");
//!     // The program's own decision on what it requires; this one stops when other programs could
//!     // read its memory, as on macOS without the hardened runtime.
//!     if !isolation.no_memory_reading {
//!         return Err("other programs could read the memory of this process".into());
//!     }
//!     let typed = read_hidden("Phrase: ");
//!     let phrase = Phrase::read(typed.as_str().ok_or("not UTF-8")?)?;
//!     let first = read_hidden("Password: ");
//!     let second = read_hidden("Password again: ");
//!     if first.as_bytes() != second.as_bytes() {
//!         return Err("the two entries differ".into()); // creation step 1
//!     }
//!     let password = Password::new(first.as_str().ok_or("not UTF-8")?)?;
//!     let others = phrase.other_detected_lengths()?; // creation step 2
//!     if !others.is_empty() {
//!         eprintln!("Recovery will also match {others:?} words: note that the phrase has {} \
//!                    words and keep the note apart from the container.", phrase.words());
//!     }
//!     let suite = Suite::TwentyFourWords;
//!     // The core only reserves: with less memory free, the system could end the program in the
//!     // middle of a round (the specification's "Resources").
//!     let work = WorkFactor::default();
//!     if free.is_some_and(|bytes| bytes < u64::from(work.memory_kib()) * 1024) {
//!         return Err("too little free memory".into());
//!     }
//!     let mut cipher = Mhfe::new(work)?;
//!     let ControlFlow::Continue(container) = cipher.encrypt(&phrase, &password, suite,
//!         &mut |_, _| ControlFlow::Continue(()), &mut |_| ControlFlow::Continue(()))?
//!     else {
//!         return Ok(()); // what `Break` from a callback gives; these two never stop
//!     };
//!     println!("Suite: {}", suite.id()); // shown at creation
//!     protect::write_secret(container.as_str())?;
//!     protect::write_secret("\n")?;
//!     Ok(())
//! }
//! ```

// Unsafe code is allowed for the view of the work area as Argon2 blocks in `engine/native.rs`
// only: the operating system is secret-protection-core's.
#![deny(unsafe_code)]

mod cipher;
mod engine;
mod error;
mod feistel;
mod packing;
mod password;
pub mod password_check;
mod phrase;
pub mod protect;
mod recovery;
pub mod repair;
mod stack;
mod suite;
// The unit tests include the integration tests' corpus helpers, which name the crate so.
#[cfg(test)]
extern crate self as mhfe_core;
#[cfg(test)]
mod test_support;
pub mod wallet_check;

pub use cipher::Mhfe;
pub use engine::Argon2Engine;
#[cfg(not(target_arch = "wasm32"))]
pub use engine::NativeArgon2;
pub use error::Error;
pub use password::Password;
pub use phrase::Phrase;
pub use recovery::{Reading, Recovery};
/// The protection crate itself, in exactly the version this crate uses, so that a program needs no
/// dependency of its own on it, which would have to name the same source: the options of the
/// isolation, strict work, a worker process, hidden terminal input, free memory and the rest.
/// A new version of it that breaks code comes only with a version of this crate that may.
pub use secret_protection_core;
pub use suite::{Suite, WorkFactor};
