# mhfe-core API

Every public item of mhfe-core, with its documentation and its declaration as the source writes it: the fields, variants and trait items it shows, the items of its inherent `impl` blocks and the traits it implements. `cargo xtask public-api --write` writes this file from the sources, and `cargo xtask check` refuses it when it differs from them, so it is never edited by hand. Links in the documentation are rustdoc's; [docs.rs](https://docs.rs/mhfe-core) shows them followed, for the versions on crates.io.

## Module `mhfe_core`

MHFE: Memory-Hard Feistel Encryption for BIP39 mnemonics, suites
`MHFE-BIP39-256-EXPERIMENTAL-3` and `MHFE-BIP39-LP-EXPERIMENTAL-4` of the MHFE specification
0.7.0, with Unicode 18.0.0 for passwords.

A container is itself a valid BIP39 phrase: suite 3 turns an English phrase of 12 to 24 words
into a 24-word container, suite 4 a 12- to 21-word phrase into one of its own length. Each of
the twelve Feistel rounds runs Argon2id, with 2 GiB of memory by default. [`Mhfe::encrypt`]
creates a container and checks it; [`Mhfe::decrypt`] recovers its state, which
[`Recovery::readings`] reads under the specification's length rules.

Three optional profiles of the specification have modules of their own: [`wallet_check`], the
check of a 24-word phrase's BIP39 seed; [`repair`], repair words for a container; and
[`password_check`], a password of EFF words with a check word.

Native builds compute Argon2id with RustCrypto's `argon2` on four threads of their own,
`NativeArgon2`, at every memory level from 0 to 21, and only on 64-bit targets; each runs on a
protected stack of secret-protection-core's. A WebAssembly build has no engine of its own: the
host implements [`Argon2Engine`] and refuses the levels it cannot reach when it is made, as a
32-bit WebAssembly host does above level 0.

The crate reads no input. It holds its secrets in buffers of secret-protection-core. Most lie in
a [`protect::Secret`]: on Unix and Windows memory pages of its own, locked and kept out of core
dumps where the system allows it, and overwritten when dropped once anything was written to
them, as pages never written still hold the zeros the system gave; in WebAssembly an ordinary
heap buffer, wiped when dropped. The encoded password's `Secret` is held by a `ClosedSecret`,
which also closes its pages to every access between reads where the system allows, as
[`Password`] says; the word numbers of a repair or a card lie in `SecretVec`s, kept as a
`Secret` is, and the native engine's Argon2id memory in a `WorkArea`, pages of its own wiped
after every call.
[`protect::Isolation::enter`] applies the default protections of the system against a secret
leaving the process and reports what holds, and in a native build `protect::write_secret` shows
a secret past the standard library's output buffer. After each call that computes with a
secret, but [`repair::Repaired::changes`] and those of [`protect`] and the engine, the crate
overwrites 128 KiB of the stack below the caller's frame, in WebAssembly too. On Linux,
Android, Apple's systems, Windows and WebAssembly the clearing stops 20 KiB above the end of the
stack, so on a smaller one, such as musl's default of 128 KiB, it covers less rather than
ending the process, and where it cannot find that end it clears nothing; a whole clearing needs
about 150 KiB of free stack in an optimized build. SECURITY.md says more.

The construction is experimental and has not been independently reviewed.

A host isolates itself while it has one thread, before it reads a secret or makes a native
engine, whose threads inherit the isolation; on Linux it lets every `Secret` try the kernel's
secret memory. It does the creation duties the crate leaves to it: it reads the password twice,
warns about other lengths, checks free memory, and shows the suite:

```rust
use std::ops::ControlFlow;
use mhfe_core::{protect, Mhfe, Password, Phrase, Suite, WorkFactor};
fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Read before the isolation, which may refuse the files that tell it.
    let free = mhfe_core::secret_protection_core::available_memory();
    let isolation = protect::Isolation::enter(); // before any secret is read
    eprintln!("{isolation:?}");
    // The program's own decision on what it requires; this one stops when other programs could
    // read its memory, as on macOS without the hardened runtime.
    if !isolation.no_memory_reading {
        return Err("other programs could read the memory of this process".into());
    }
    let typed = read_hidden("Phrase: ");
    let phrase = Phrase::read(typed.as_str().ok_or("not UTF-8")?)?;
    let first = read_hidden("Password: ");
    let second = read_hidden("Password again: ");
    if first.as_bytes() != second.as_bytes() {
        return Err("the two entries differ".into()); // creation step 1
    }
    let password = Password::new(first.as_str().ok_or("not UTF-8")?)?;
    let others = phrase.other_detected_lengths()?; // creation step 2
    if !others.is_empty() {
        eprintln!("Recovery will also match {others:?} words: note that the phrase has {} \
                   words and keep the note apart from the container.", phrase.words());
    }
    let suite = Suite::TwentyFourWords;
    // The core only reserves: with less memory free, the system could end the program in the
    // middle of a round (the specification's "Resources").
    let work = WorkFactor::default();
    if free.is_some_and(|bytes| bytes < u64::from(work.memory_kib()) * 1024) {
        return Err("too little free memory".into());
    }
    let mut cipher = Mhfe::new(work)?;
    let ControlFlow::Continue(container) = cipher.encrypt(&phrase, &password, suite,
        &mut |_, _| ControlFlow::Continue(()), &mut |_| ControlFlow::Continue(()))?
    else {
        return Ok(()); // what `Break` from a callback gives; these two never stop
    };
    println!("Suite: {}", suite.id()); // shown at creation
    protect::write_secret(container.as_str())?;
    protect::write_secret("\n")?;
    Ok(())
}
```

### Struct `Mhfe`

MHFE at one work factor, with the Argon2id engine that computes its rounds.

```rust
pub struct Mhfe<E: Argon2Engine> {
    /* private fields */
}
```

#### `Mhfe::new`

```rust
// impl Mhfe<NativeArgon2>
#[cfg(not(target_arch = "wasm32"))]
pub fn new(work: WorkFactor) -> Result<Self, Error>
```

`Mhfe::with_engine(work, NativeArgon2::new(work.memory_kib())?)`: reserves the memory of
`work` once, for every round. Encode the password and check free memory first, as for
[`NativeArgon2::new`], which also says what comes before it. Errors:
[`Error::OutOfMemory`] and [`Error::Argon2Failed`].

#### `Mhfe::with_engine`

```rust
// impl<E: Argon2Engine> Mhfe<E>
pub fn with_engine(work: WorkFactor, engine: E) -> Self
```

MHFE at `work` on `engine`, which gets the memory and passes of `work` with every call:
the constructor where the crate has no engine of its own, as in WebAssembly.

#### `Mhfe::engine`

```rust
// impl<E: Argon2Engine> Mhfe<E>
pub fn engine(&self) -> &E
```

The engine, such as a host's, whose own checks the host runs again after an operation.

#### `Mhfe::work_factor`

```rust
// impl<E: Argon2Engine> Mhfe<E>
pub fn work_factor(&self) -> WorkFactor
```

The PIM and memory level every round runs at.

#### `Mhfe::encrypt`

```rust
// impl<E: Argon2Engine> Mhfe<E>
pub fn encrypt(
    &mut self,
    original: &Phrase,
    password: &Password,
    suite: Suite,
    on_round: &mut dyn FnMut(u32, u32) -> ControlFlow<()>,
    on_unchecked: &mut dyn FnMut(&Phrase) -> ControlFlow<()>,
) -> Result<ControlFlow<(), Phrase>, Error>
```

Creation from the packing of step 2 to step 6: [`Suite::TwentyFourWords`] turns an
original of 12 to 24 words into a 24-word container, [`Suite::SameLength`], which only the
user's own choice selects, a 12- to 21-word original into a container of its own length.
Asking for the password twice (step 1), the check of other lengths (step 2,
[`Phrase::other_detected_lengths`]) and showing [`Suite::id`] are the host's.

`on_round(round, 24)` comes before each of rounds 1 to 24, the last twelve those of the
check of step 6. `on_unchecked(container)` comes once, after step 5 and before round 13, so
that a person can write the container down, marked as not yet verified, during the check.
`Break` from either stops there and comes back as the result, which is otherwise
`Continue` with the container, after the check passed. After `Break` the container shown to
`on_unchecked` stays unchecked: a host gives it out, and its repair card, only after
`Continue`. The same holds after an error, which can come once the container was shown:
[`Error::CreationCheckFailed`] says that it did not pass the check, any other that the check
did not end.

Errors: [`Error::SameLengthNeedsShortPhrase`] before any Argon2id work, those of the engine,
[`Error::FixedPoint`], [`Error::CreationCheckFailed`], and [`Error::OutOfMemory`] where the
system gives no pages for a secret.

#### `Mhfe::decrypt`

```rust
// impl<E: Argon2Engine> Mhfe<E>
pub fn decrypt(
    &mut self,
    container: &Phrase,
    password: &Password,
    stated_words: Option<usize>,
    suite: Option<Suite>,
    on_round: &mut dyn FnMut(u32, u32) -> ControlFlow<()>,
) -> Result<ControlFlow<(), Recovery>, Error>
```

Recovery steps 1 and 2, twelve rounds: the state `X` of `container`, whose word count
selects the suite, for [`Recovery::readings`]. `stated_words` and `suite`, as the user
supplied them with the container, are checked against it before any Argon2id work (the
specification's admission table), so a container is never recovered under another suite.
`on_round(round, 12)` comes before each round; its `Break` stops there and comes back as the
result.

Errors, before any Argon2id work: [`Error::SuiteNotAdmitted`], then those of
[`Recovery::readings`] for `stated_words`, [`Error::InvalidWordCount`] and
[`Error::LengthNotAdmitted`]; then those of the engine, and [`Error::OutOfMemory`] where the
system gives no pages for a secret.

### Trait `Argon2Engine`

Computes Argon2id version 0x13 with four lanes, an empty secret and empty associated data and a
32-byte tag. A host implements it where the crate has no engine of its own, as in WebAssembly,
and a test to stand in for Argon2id.

```rust
pub trait Argon2Engine {
    /// Writes the tag of `password` and `salt` at `memory_kib` KiB and `passes` passes into `key`,
    /// which lies in the core's own secret memory. An engine that cannot compute it returns
    /// [`Error::OutOfMemory`] or [`Error::Argon2Failed`], never a tag of another cost.
    fn argon2id(
        &mut self,
        password: &[u8],
        salt: &[u8; SALT_BYTES],
        memory_kib: u32,
        passes: u32,
        key: &mut [u8; KEY_BYTES],
    ) -> Result<(), Error>;
}
```

### Struct `NativeArgon2`

RustCrypto's Argon2id, its four lanes on four threads of its own, the engine of every native
build. Its work area lies on memory pages of its own, kept out of core dumps and out of a child
process where the system allows it. Each thread runs on a protected stack of
secret-protection-core's, as protected as the system allows: on Unix pages of its own, wiped
when the thread ends; on Windows a stack that the thread commits, locks and keeps out of error
reports before its lane runs and overwrites when it ends. No process may `fork` while an engine
lives, also through `std::process::Command`, which forks on Android and elsewhere on Unix where
`posix_spawn` cannot do what the command asks, such as `pre_exec`, another user or a `PATH` of
its own. After every call the area is wiped and each thread overwrites its stack.

```rust
#[cfg(not(target_arch = "wasm32"))]
pub struct NativeArgon2 {
    /* private fields */
}
```

Implements `Argon2Engine`.

#### `NativeArgon2::new`

```rust
// impl NativeArgon2
pub fn new(memory_kib: u32) -> Result<Self, Error>
```

Reserves `memory_kib` KiB once, for every call, and starts the four threads; a call with
more memory is [`Error::OutOfMemory`], as are 0 KiB and a reservation the system refuses,
and a thread it refuses is [`Error::Argon2Failed`]. The host encodes the password first, so
that a refused one costs no reservation. It estimates no free memory: a reservation the
system grants can still end the process when it is used (overcommit; the OOM or low-memory
killer, jetsam), so the host checks free memory before (the specification's "Resources").

The threads start here, so a host calls [`crate::protect::Isolation::enter`] first: it
needs a process of one thread to hold for the whole process, and the threads inherit it
from the thread that makes the engine, not from the one that calls `argon2id`. So where it
holds for the calling thread only (Android, or Linux with other threads), that thread makes
the engine. The engine's drop waits until they have ended and their stacks are wiped.

The area is locked where the system lets all of it be locked, which also commits it: on
Linux, Android, macOS and iOS when RLIMIT_MEMLOCK is at least its size, on Windows when
`VirtualLock` takes it after the working set was asked to grow by its size. Each lane's
stack of 512 KiB is locked where the limit holds it too, and asked to be out of core dumps,
on Windows out of error reports, and out of child processes; a stack the system protects
less still runs its lane, and the queries below say so. In secret-protection-core's strict
work, the area and every stack have at least what that work requires, else the engine is
refused: for the area as a reservation the system refused, for a stack as a thread it
refused.

#### `NativeArgon2::is_locked`

```rust
// impl NativeArgon2
pub fn is_locked(&self) -> bool
```

Whether the system keeps the work area and the stacks of the threads in memory, never in
swap.

#### `NativeArgon2::is_out_of_dumps`

```rust
// impl NativeArgon2
pub fn is_out_of_dumps(&self) -> bool
```

Whether all of the work area and the stacks of the threads are left out of core dumps: on
Linux and Android, and on Windows out of error reports, as far as the 512 registrations a
process has reach. Apple's systems leave out no single pages.

#### `NativeArgon2::is_out_of_children`

```rust
// impl NativeArgon2
pub fn is_out_of_children(&self) -> bool
```

Whether a child process gets none of the work area and of the stacks of the threads: zeros
or no pages on Unix, and always on Windows, where a new process has an address space of its
own.

### Enum `Error`

Why an operation of the suites stopped. A variant carries counts, positions, settings and return
codes only, never text that was passed in.

```rust
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The password is empty.
    EmptyPassword,
    /// The password is longer than [`Password::MAX_BYTES`] after NFKD normalization.
    PasswordTooLong {
        /// Its length in bytes after normalization, saturating at `usize::MAX`. That value is
        /// a lower bound when normalization exceeds the target's address space.
        bytes: usize,
    },
    /// The password contains a control character (General_Category Cc), U+2028 or U+2029.
    ForbiddenCharacter,
    /// The password contains a code point that Unicode 18.0.0 does not assign, a noncharacter
    /// included.
    UnassignedCharacter,
    /// The PIM is above [`WorkFactor::MAX_PIM`].
    InvalidPim {
        /// The PIM given.
        pim: u32,
    },
    /// The memory level is above [`WorkFactor::MAX_MEMORY_LEVEL`].
    InvalidMemoryLevel {
        /// The level given.
        level: u32,
    },
    /// A phrase or a stated length of another number of words than 12, 15, 18, 21 or 24.
    InvalidWordCount {
        /// The number of words.
        words: usize,
    },
    /// A token is neither a word of the English list nor the beginning, four letters or more, of
    /// exactly one.
    UnknownWord {
        /// Its place in the phrase, from 1.
        position: usize,
    },
    /// The words do not carry their BIP39 checksum.
    InvalidChecksum,
    /// Entropy of another length than 16 to 32 bytes in steps of 4.
    InvalidEntropyLength {
        /// The length given.
        bytes: usize,
    },
    /// Suite 4 was asked for a 24-word phrase; it takes 12 to 21 words.
    SameLengthNeedsShortPhrase,
    /// The length stated with a container does not admit its word count.
    LengthNotAdmitted {
        /// The words of the container.
        container_words: usize,
    },
    /// The suite stated with a container does not admit its word count.
    SuiteNotAdmitted {
        /// The words of the container.
        container_words: usize,
    },
    /// The stated short length does not pass its verifier, and no other length does.
    VerifierMismatch,
    /// The container would equal the original (`Y = X`).
    FixedPoint,
    /// The new container did not decrypt to the original: nothing was released.
    CreationCheckFailed,
    /// Not enough memory: the work area of Argon2id could not be reserved or is smaller than a
    /// call asks, or the system gave no pages for a secret of the operation, such as the password,
    /// a phrase or the state of the rounds, or, in secret-protection-core's strict work, none
    /// protected as that work requires.
    OutOfMemory,
    /// A BIP39 passphrase whose NFKD is longer than any buffer of this system can be.
    PassphraseTooLong {
        /// The length of its NFKD in bytes, as counted; the most a count holds where it is more.
        bytes: usize,
    },
    /// The Argon2id engine failed.
    Argon2Failed {
        /// A return value of the reference implementation, whose numbering the native engine
        /// reports too, or the host engine's own code.
        code: i32,
    },
}
```

Implements `fmt::Display`, `std::error::Error`.

### Struct `Password`

The encoded password `P_enc`, as every Argon2id call of an operation receives it. It lies on
pages of its own that are closed to every access between its uses where the system allows: on
Unix, and on Windows where the pages could not be locked, as Windows unlocks a page it closes
and a locked page is kept out of the page file. Each password asks for its pages to be closed
again when its own read returns or unwinds; reads of different passwords may overlap, and each
is open for its own read.

```rust
pub struct Password {
    /* private fields */
}
```

Implements `fmt::Debug`.

#### `Password::MAX_BYTES`

```rust
// impl Password
pub const MAX_BYTES: usize = 1024;
```

The longest `P_enc`, in bytes.

#### `Password::new`

```rust
// impl Password
pub fn new(text: &str) -> Result<Self, Error>
```

Encodes `text`, the password as typed, without case folding, trimming or any other change.
Errors, in this order: [`Error::ForbiddenCharacter`], [`Error::UnassignedCharacter`],
[`Error::EmptyPassword`], [`Error::PasswordTooLong`]; a password is never truncated, and one
that is too long is refused before it is written. [`Error::OutOfMemory`] where the system
gives no memory for its NFKD or for the page that then holds it, or, in
secret-protection-core's strict work, none protected as that work requires.

A host whose input is UTF-16 or bytes converts it strictly, an unpaired surrogate or
invalid UTF-8 refused rather than replaced by U+FFFD or `?`, into a
[`crate::protect::Secret`] and passes its `as_str()`: a lossy conversion gives another
password.

#### `Password::read`

```rust
// impl Password
pub fn read<R>(&self, use_bytes: impl FnOnce(&[u8]) -> R) -> R
```

Passes `P_enc` to `use_bytes`, with its pages open for that call alone: they are asked to
close again when it returns or unwinds, and the password stays whole for the next read. On
Windows a locked page stays open, as the type says. A read from another thread meanwhile
waits for this one to return. Not reentrant: no `read` or [`Password::is_closed`] of the
same password may be made inside `use_bytes`, as the lock it would take may deadlock or
panic. A read of another password may nest; code that nests reads on several threads takes
them in one order.

#### `Password::is_closed`

```rust
// impl Password
pub fn is_closed(&self) -> bool
```

Whether the system last confirmed that the pages of `P_enc` allow no access: false where
they are locked on Windows, where the system refused to close them, and in WebAssembly,
which has no access rights for single pages. Not inside a [`Password::read`] of the same
password (see there).

### Struct `Phrase`

An English BIP39 phrase of 12 to 24 words with a valid checksum: every phrase that goes into or
comes out of an operation. Its canonical text, every word written out in lower case and one
space apart, lives in the pages of a [`Secret`].

```rust
pub struct Phrase {
    /* private fields */
}
```

Implements `fmt::Debug`.

#### `Phrase::read`

```rust
// impl Phrase
pub fn read(text: &str) -> Result<Self, Error>
```

Reads `text` as a person writes a phrase down: any whitespace between words, any letter case
and words cut to four letters or more, each token as [`Phrase::read_word`] reads it. Errors,
in this order: [`Error::InvalidWordCount`], [`Error::UnknownWord`] with the first token that
is no word, [`Error::OutOfMemory`], [`Error::InvalidChecksum`].

#### `Phrase::read_word`

```rust
// impl Phrase
pub fn read_word(token: &str) -> Option<&'static str>
```

One token, ASCII letters in any case: the word of the English list it equals, else the only
word it begins with four letters or more. A token longer than 8 bytes or with a byte outside
ASCII is `None`: it is never copied or truncated, so `abstracts` is not `abstract`.

#### `Phrase::from_entropy`

```rust
// impl Phrase
pub fn from_entropy(entropy: &[u8]) -> Result<Self, Error>
```

The phrase of `entropy`, 16 to 32 bytes in steps of 4. Errors:
[`Error::InvalidEntropyLength`], [`Error::OutOfMemory`].

#### `Phrase::as_str`

```rust
// impl Phrase
pub fn as_str(&self) -> &str
```

The canonical text: lower-case words, one space apart.

#### `Phrase::words`

```rust
// impl Phrase
pub fn words(&self) -> usize
```

The number of words.

#### `Phrase::other_detected_lengths`

```rust
// impl Phrase
pub fn other_detected_lengths(&self) -> Result<Vec<usize>, Error>
```

Creation step 2: the other 12- to 21-word lengths whose verifier this phrase's suite 3 state
passes, ascending, which a recovery without a stated length would also give. Empty for
almost every phrase, which meets it with probability about 2^-32; otherwise the owner
should record the word count. Errors: [`Error::OutOfMemory`].

### Struct `Reading`

One reading of a recovery: a phrase and whether its verifier matched. Every 24-word reading
must also go through the wallet check, [`crate::wallet_check::Seed`], with the BIP39 passphrase
the user gives or the empty one: the container does not show whether the phrase was drawn to
pass it.

```rust
pub struct Reading {
    /* private fields */
}
```

Implements `fmt::Debug`.

#### `Reading::phrase`

```rust
// impl Reading
pub fn phrase(&self) -> &Phrase
```

The phrase, with its BIP39 checksum and word count.

#### `Reading::into_phrase`

```rust
// impl Reading
pub fn into_phrase(self) -> Phrase
```

The phrase alone, for a host that keeps it.

#### `Reading::is_verified`

```rust
// impl Reading
pub fn is_verified(&self) -> bool
```

Whether the verifier of its length matched: never for 24 words or suite 4, which have none.
A match is never a confirmation of the wallet: only a reference the user supplies, such as
a receiving address, identifies it.

### Struct `Recovery`

The recovered state `X` of a container, which [`Recovery::readings`] reads under the length
rules as often as needed without new rounds, as a rehearsal or a re-encryption does.

```rust
pub struct Recovery {
    /* private fields */
}
```

Implements `fmt::Debug`.

#### `Recovery::suite`

```rust
// impl Recovery
pub fn suite(&self) -> Suite
```

The suite of the container, which its word count selected.

#### `Recovery::detected_lengths`

```rust
// impl Recovery
pub fn detected_lengths(&self) -> &[usize]
```

The 12- to 21-word lengths whose verifier matched, ascending; empty in suite 4. When a
stated length is among several, its reading comes alone and these name the others.

#### `Recovery::readings`

```rust
// impl Recovery
pub fn readings(&self, stated_words: Option<usize>) -> Result<Vec<Reading>, Error>
```

The readings of the length rules for `stated_words`, in their order, without new rounds.
A suite 4 container gives one, of its own length. In suite 3, without a stated length: the
one length that matches, else each length that matches and then the 24-word reading. A
stated length that matches gives its reading alone; a short one that does not is set aside
when others match, and 24 stated words add the 24-word reading after the short ones.
Errors: [`Error::InvalidWordCount`] and [`Error::LengthNotAdmitted`] for `stated_words`
against the container, [`Error::VerifierMismatch`] for a short length stated when nothing
matches: no reading; [`Error::OutOfMemory`].

### Re-export `secret_protection_core`

The protection crate itself, in exactly the version this crate uses, so that a program needs no
dependency of its own on it, which would have to name the same source: the options of the
isolation, strict work, a worker process, hidden terminal input, free memory and the rest.
A new version of it that breaks code comes only with a version of this crate that may.

```rust
pub use secret_protection_core;
```

secret-protection-core defines it; its own documentation describes it.

### Enum `Suite`

The suite of a container. Suite 3 is the default for every original; suite 4 is used only when
the user chooses it ("Choosing the suite").

```rust
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Suite {
    /// Suite 3: every original of 12 to 24 words becomes a 24-word container, and every container
    /// looks the same. A 12- to 21-word original carries a verifier of 32 to 128 bits, which a
    /// wrong password passes only by chance, about once in 2^32 at worst; a 24-word reading has
    /// none and stays unverified.
    #[default]
    TwentyFourWords,
    /// Suite 4: a 12-, 15-, 18- or 21-word original becomes a container of its own length. Nothing
    /// detects a wrong password, the container shows the original's length, and a word copied
    /// wrongly passes the shorter checksum more often.
    SameLength,
}
```

#### `Suite::id`

```rust
// impl Suite
pub const fn id(self) -> &'static str
```

The identifier, which an application shows when it creates a container.

#### `Suite::of_container`

```rust
// impl Suite
pub const fn of_container(words: usize) -> Option<Self>
```

The suite of a container of `words` words inside the MHFE recovery workflow: 24 words are
suite 3, 12 to 21 words suite 4, any other count none. The word count does not show that a
phrase is a container, nor tell suite 3 from another 24-word suite.

### Struct `WorkFactor`

The two settings a user may choose: the PIM multiplies the Argon2id passes and the memory level
sets the Argon2id memory. Both default to 0: 12 passes and 2 GiB.

```rust
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WorkFactor {
    /* private fields */
}
```

#### `WorkFactor::MAX_PIM`

```rust
// impl WorkFactor
pub const MAX_PIM: u32 = 1023;
```

The highest PIM. A factor of 1,024 already adds only ten bits while it turns a one- to
two-minute recovery into roughly 17 to 34 hours.

#### `WorkFactor::MAX_MEMORY_LEVEL`

```rust
// impl WorkFactor
pub const MAX_MEMORY_LEVEL: u32 = 21;
```

The highest memory level. Level 22 would need 2^32 KiB, one more than Argon2 accepts.

#### `WorkFactor::new`

```rust
// impl WorkFactor
pub fn new(pim: u32, memory_level: u32) -> Result<Self, Error>
```

Accepts a PIM up to [`WorkFactor::MAX_PIM`] and a memory level up to
[`WorkFactor::MAX_MEMORY_LEVEL`]. Errors: [`Error::InvalidPim`], then
[`Error::InvalidMemoryLevel`]. Nothing is reserved: that is the engine's work.

#### `WorkFactor::pim`

```rust
// impl WorkFactor
pub const fn pim(self) -> u32
```

The PIM, 0 to [`WorkFactor::MAX_PIM`], which multiplies the passes ([`WorkFactor::passes`]).

#### `WorkFactor::memory_level`

```rust
// impl WorkFactor
pub const fn memory_level(self) -> u32
```

The memory level, 0 to [`WorkFactor::MAX_MEMORY_LEVEL`], which sets the memory
([`WorkFactor::memory_kib`]).

#### `WorkFactor::passes`

```rust
// impl WorkFactor
pub const fn passes(self) -> u32
```

The Argon2id passes `t(PIM) = 12 * (PIM + 1)`.

#### `WorkFactor::memory_kib`

```rust
// impl WorkFactor
pub const fn memory_kib(self) -> u32
```

The Argon2id memory `m(MEM) = (2 + MEM mod 2) * 2^(20 + floor(MEM / 2))` in KiB: 2, 3, 4,
6, 8, 12 GiB and so on, up to 3 TiB at level 21. Integers only, as the specification
requires; level 21 gives 3 * 2^30, which fits a `u32`.

## Module `mhfe_core::password_check`

The optional password check word, the profile MHFE-PASSWORD-CHECK-1 (specification: "Optional
password check word"). Five words drawn independently and uniformly from the EFF large
wordlist, [`EFF_WORDS`], get a sixth, [`check_word`], and the six words are the MHFE password.
The check word lets a host notice and repair a typing error before any Argon2id work: one word
erased at a known place, the check word included, is restored uniquely; one wrong word is
noticed, but not where it is ([`Check::of`]).

The profile's canonical form, which a host composes in a [`crate::protect::Secret`]: the five
drawn words and then the check word, in lower case as the list writes them, with one U+0020
space between words and nothing else.

The five drawn words carry about 64.6 bits; the check word adds none and is as secret as the
rest. A check word that fits shows only that the six words belong together, never that the
password opens a given container.

### Static `EFF_WORDS`

The EFF large wordlist (`vendor/eff-large-wordlist/`, SHA-256 `addd3553…`), the words as
written, hyphens included, in the order of its lines and so in byte order. The index of a word
is its line number minus one: five dice rolls `r1` to `r5` select
`(r1 - 1) * 6^4 + (r2 - 1) * 6^3 + (r3 - 1) * 6^2 + (r4 - 1) * 6 + (r5 - 1)`.

```rust
pub static EFF_WORDS: [&str; LIST_SIZE] = …;
```

### Function `check_word`

The index of the check word for the indexes of the five drawn words,
`(d1 + 5 d2 + 7 d3 + 11 d4 + 13 d5) mod 7776`; `None` when an index is 7,776 or more.

The indexes are borrowed and read one at a time, so the call makes no copy of them all; the
caller wipes its own array.

```rust
pub fn check_word(drawn: &[u16; DRAWN_WORDS]) -> Option<u16>
```

### Enum `Check`

What six words are under the profile.

```rust
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Check {
    /// Six words of the list whose check word fits.
    Fits,
    /// One token is not on the list, such as `?` for a word that cannot be read; the five others
    /// give the only word that fits there.
    OneErased {
        /// Its place, from 1; 6 is the check word.
        position: usize,
        /// The word that fits.
        word: &'static str,
    },
    /// Six words of the list that do not fit: at least one is wrong, at a place that cannot be
    /// told. Each place admits exactly one repair, so there are six candidates.
    Mismatch {
        /// The word that would fit at each place, the first place first, with the five others as
        /// given.
        candidates: [&'static str; WORDS],
    },
    /// Not six tokens, or two or more of them off the list: the profile gives no repair.
    NotApplicable,
}
```

Implements `fmt::Debug`.

#### `Check::of`

```rust
// impl Check
pub fn of(password: &str) -> Self
```

Reads `password` under the profile: split at each U+0020 space, every token compared with
the list exactly as written, hyphens included. The rules of reading BIP39 words do not
apply, since the list holds both `yo-yo` and `yoyo`, and an extra space makes an empty
token. A host shows any repair and asks before using it, and a password that does not fit
is still a valid MHFE password as typed.

## Module `mhfe_core::protect`

Protection of secrets, by the secret-protection-core crate: [`Secret`], the buffer of most
secrets of this crate (the crate's documentation names the others), which a host uses for its
own secrets too, such as a typed line or a row of output, and [`SecretError`], its refusal;
[`Isolation`], what the process does against a secret leaving it; and, in a native build,
`write_secret`, the output of a secret. What each does on each system, and the rest of that
crate, such as the options of isolation, strict work, a worker process and hidden terminal
input, is in its own documentation; a host takes the rest from
[`crate::secret_protection_core`], the one copy that this crate uses.

### Re-export `write_secret`

```rust
#[cfg(not(target_arch = "wasm32"))]
pub use secret_protection_core::write_secret;
```

secret-protection-core defines it; its own documentation describes it.

### Re-export `Isolation`

```rust
pub use secret_protection_core::Isolation;
```

secret-protection-core defines it; its own documentation describes it.

### Re-export `Secret`

```rust
pub use secret_protection_core::Secret;
```

secret-protection-core defines it; its own documentation describes it.

### Re-export `SecretError`

```rust
pub use secret_protection_core::SecretError;
```

secret-protection-core defines it; its own documentation describes it.

## Module `mhfe_core::repair`

Repair words for a finished container: the optional profile MHFE-REPAIR-1 (specification:
"Optional repair words"), which changes neither suite.

A written container phrase can fade, rust, be scratched or be copied with a wrong word. A few
extra English BIP39 words on a card of their own, [`Card`], let a host repair it without the
password and without Argon2id, [`Repaired::of`]. They are the parity of a Reed–Solomon code over
the container's words: the BIP39 list has 2,048 words, exactly the elements of GF(2^11), so
each word is a field element and each repair word is a word of the same list.

The code, byte for byte:

- the field GF(2^11) with the primitive polynomial x^11 + x^2 + 1, and alpha = x;
- the data: the container's word numbers d_0 to d_(n-1) in the list, the first word first, as
  the coefficients of m(x) from x^(n-1) down to x^0;
- k repair words, 2, 4, 6 or 8: the remainder r(x) of m(x) * x^k divided by
  g(x) = (x + alpha) (x + alpha^2) ... (x + alpha^k), its coefficients from x^(k-1) down to x^0.

The container's words followed by the repair words are then a codeword. Any `e` wrong words at
unknown places and `s` unreadable words with 2e + s <= k are repaired, words of the card
included. A host releases a card only after the container's creation check passed: it makes
the card inside the `on_unchecked` of [`crate::Mhfe::encrypt`] and gives it out once `encrypt`
returns `Ok(ControlFlow::Continue(_))`. After `Break` the container and its card stay unchecked.

A card adds nothing for someone who holds the whole container phrase, but it completes a
damaged or partial copy for whoever has both, as it does for the owner: it is kept apart from
the container phrase and guarded like it. On its own it leaves about 2^(11(n - k) - n/3)
candidate containers: 2^168 for 24 words and 8 repair words, only 2^40 for 12 words.

### Struct `Card`

The repair words of a container, written out as a person copies them onto a card.

```rust
pub struct Card {
    /* private fields */
}
```

Implements `fmt::Debug`.

#### `Card::SIZES`

```rust
// impl Card
pub const SIZES: [usize; 4] = [2, 4, 6, 8];
```

The numbers of repair words a card can have: each repairs one unreadable word, and two
repair one wrong word.

#### `Card::new`

```rust
// impl Card
pub fn new(container: &Phrase, words: usize) -> Result<Self, Error>
```

The `words` repair words of `container`, a container of 12 to 24 words. Errors:
[`Error::CardWordCount`] unless `words` is one of [`Card::SIZES`], [`Error::OutOfMemory`].

#### `Card::as_str`

```rust
// impl Card
pub fn as_str(&self) -> &str
```

The repair words in their order, lower case, one space apart. The card should also carry
the profile's name and number its words, such as `1/4` to `4/4`, which a host leaves out
again before [`Repaired::of`].

### Struct `Repaired`

A container repaired with its card, and what was repaired.

```rust
pub struct Repaired {
    /* private fields */
}
```

Implements `fmt::Debug`.

#### `Repaired::of`

```rust
// impl Repaired
pub fn of(written: &str, card: &str) -> Result<Self, Error>
```

Repairs a container from `written`, its words as read from the container phrase, and
`card`, its repair words as read from the card. Each token is read as
[`Phrase::read_word`] reads it; a token that is no word, such as `?` for a word that cannot
be read, is unreadable at its place. A word left out without a mark moves the words after
it to other places, which the code does not guarantee to repair.

Errors, in this order: [`Error::ContainerWordCount`], [`Error::CardWordCount`],
[`Error::OutOfMemory`],
[`Error::NotPossible`] when no repair within 2e + s <= k gives a container that passes its
BIP39 checksum. Beyond that bound, or with the card of another container phrase, a repair
can also give another container that passes the checksum: a repair does not show that the
container is the original, which only a rehearsal of the recovery does.

#### `Repaired::container`

```rust
// impl Repaired
pub fn container(&self) -> &Phrase
```

The repaired container, which has a valid checksum.

#### `Repaired::changes`

```rust
// impl Repaired
pub fn changes(&self) -> impl Iterator<Item = Change> + '_
```

Every repaired word, those of the container phrase first, then those of the card, each in
its order. A host shows each with its place and what was read there before any recovery:
a repair is never silent.

### Struct `Change`

One repaired word, as [`Repaired::changes`] gives them: where it is, what was read there and
what it is now.

```rust
#[derive(Clone, Copy)]
pub struct Change {
    /* private fields */
}
```

Implements `fmt::Debug`.

#### `Change::on_card`

```rust
// impl Change
pub fn on_card(self) -> bool
```

Whether the word is one of the card rather than of the container phrase.

#### `Change::position`

```rust
// impl Change
pub fn position(self) -> usize
```

Its place on the container phrase or on the card, from 1.

#### `Change::read`

```rust
// impl Change
pub fn read(self) -> Option<&'static str>
```

The word read there, or `None` when the token was no word.

#### `Change::word`

```rust
// impl Change
pub fn word(self) -> &'static str
```

The word it is now.

### Enum `Error`

Why a card or a repair was refused.

```rust
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The container phrase as written has another number of words than 12, 15, 18, 21 or 24.
    ContainerWordCount {
        /// The number of words.
        words: usize,
    },
    /// A card of another number of words than [`Card::SIZES`].
    CardWordCount {
        /// The number of words.
        words: usize,
    },
    /// No repair within the code's bound gives a container that passes its BIP39 checksum.
    NotPossible,
    /// The system gave no pages for the words, or, in strict work, none protected as that work
    /// requires.
    OutOfMemory,
}
```

Implements `fmt::Display`, `std::error::Error`.

## Module `mhfe_core::wallet_check`

The optional source profile MHFE-WALLET-CHECK-SEED-1 (specification: "Optional source profile:
a recovery check for new 24-word phrases"): every recovery evaluates the check for its 24-word
readings, [`Seed::passes`]. The crate draws no new phrases: a host that draws one until its
BIP39 seed passes the check does so itself. It changes nothing in suite 3.

The check, byte for byte: `T` is the SHA-256 digest of

- the ASCII tag `MHFE-WALLET-CHECK-SEED-1`, 24 bytes, with no terminating NUL;
- `BE32(256)`, the bits of the entropy as a 4-byte big-endian number, `00 00 01 00`;
- the 64-byte BIP39 seed: PBKDF2-HMAC-SHA512 with 2,048 iterations of the phrase, its words in
  lower case one space apart, with the salt `mnemonic` followed by the BIP39 passphrase `Q` in
  NFKD, Unicode 18.0.0;

and the phrase passes when the first 16 bits of `T` are zero.

A pass is statistical evidence, not proof. A random phrase passes with a given passphrase once
in about 65,536, so a wrong MHFE password or passphrase passes at that rate, and a passphrase
that passes with a given phrase is found by anyone who searches about 65,536 of them. A drawn
phrase keeps about 240 of its 256 bits of entropy for a given passphrase. A pass never
identifies the wallet: only a reference such as an address does. Without a passphrase the seed
is a function of the phrase alone, so anyone who sees the phrase can test the check.

### Struct `Seed`

The BIP39 seed of a phrase and a passphrase, and the profile's check on it.

```rust
pub struct Seed {
    /* private fields */
}
```

Implements `fmt::Debug`.

#### `Seed::derive`

```rust
// impl Seed
pub fn derive(phrase: &Phrase, passphrase: &str) -> Result<Self, Error>
```

The BIP39 seed of `phrase` with `passphrase`, which is used in Unicode 18.0.0 NFKD: any
passphrase, the empty one included, without the limits of an MHFE password. Its NFKD takes
time and memory linear in its length, so a host bounds a passphrase it reads from a file or
the clipboard. Errors: [`Error::PassphraseTooLong`] when the NFKD is longer than any buffer
of this system can be (`isize::MAX` bytes, 2 GiB in WebAssembly), counted before anything is
written; [`Error::OutOfMemory`] where the system gives no memory for the `Secret` of its
length or, when combining marks need reordering, for a second one as long, both asked for
before anything is written, or for that of the seed.

A passphrase with a code point that an earlier Unicode left unassigned, and that BIP39
software then kept unchanged, may normalize otherwise under Unicode 18.0.0 (U+209D now
becomes `w`), and give another seed and another wallet: recovering such a wallet needs
software with its original normalization (specification, "Optional source profile").

#### `Seed::as_bytes`

```rust
// impl Seed
pub fn as_bytes(&self) -> &[u8; SEED_BYTES]
```

The 64 bytes of the seed.

#### `Seed::passes`

```rust
// impl Seed
pub fn passes(&self) -> Option<bool>
```

Whether the seed passes the check, `Trunc_16(T) = 0`; `None` unless the phrase has 24
words. A pass does not confirm the wallet, so a 24-word reading stays not verified.
