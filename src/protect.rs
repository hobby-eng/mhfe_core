//! Protection of secrets, by the secret-protection-core crate: [`Secret`], the buffer of most
//! secrets of this crate (the crate's documentation names the others), which a host uses for its
//! own secrets too, such as a typed line or a row of output, and [`SecretError`], its refusal;
//! [`Isolation`], what the process does against a secret leaving it; and, in a native build,
//! `write_secret`, the output of a secret. What each does on each system, and the rest of that
//! crate, such as the options of isolation, strict work, a worker process and hidden terminal
//! input, is in its own documentation; a host takes the rest from
//! [`crate::secret_protection_core`], the one copy that this crate uses.

use crate::Error;

#[cfg(not(target_arch = "wasm32"))]
pub use secret_protection_core::write_secret;
pub use secret_protection_core::{Isolation, Secret, SecretError};

/// `bytes` zeros in a [`Secret`], to be written in place. Errors: [`Error::OutOfMemory`] where the
/// system gives no pages, or, in strict work, none protected as that work requires. An error and
/// not the end of the process, which would leave the caller's other secrets unwiped.
pub(crate) fn zeroed(bytes: usize) -> Result<Secret, Error> {
    Secret::try_zeroed(bytes).map_err(|_| Error::OutOfMemory)
}
