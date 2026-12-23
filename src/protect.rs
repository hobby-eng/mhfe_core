//! Protection of secrets, by the secret-protection-core crate: [`Secret`], the buffer of most
//! secrets of this crate (the crate's documentation names the others), which a host uses for its
//! own secrets too, such as a typed line or a row of output, and [`SecretError`], its refusal;
//! [`Isolation`], what the process does against a secret leaving it; and, in a native build,
//! `write_secret`, the output of a secret. What each does on each system, and the rest of that
//! crate, such as the options of isolation, a worker process and hidden terminal input, is in its
//! own documentation; a host that needs the rest takes it from exactly the source this crate names.

#[cfg(not(target_arch = "wasm32"))]
pub use secret_protection_core::write_secret;
pub use secret_protection_core::{Isolation, Secret, SecretError};
