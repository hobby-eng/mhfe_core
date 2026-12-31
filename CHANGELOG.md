# Changelog

## 0.6.0 (2026-12-31)

Same specification 0.7.0, same containers, readings, repair words and check words as 0.5.0.

### Library

- `protect` is secret-protection-core 0.5.0 as released on 2026-12-30. The 0.5 line changes
  types that a program uses with this crate: `Protection::ALL` is four entries longer, so code that
  names its type, `[Protection; 21]`, no longer compiles, and `Options::limit_memory` takes a `u32`
  where it took a `u16`. So this version is 0.6.0. The changelog of
  secret-protection-core has the rest.
- `mhfe_core::secret_protection_core` is the whole of that crate. A program that needs more of it
  than `protect` has, such as the options of the isolation, strict work or hidden terminal input,
  no longer names it as a dependency of its own.
- Where the system has no memory for the pages of a secret, reading or making a phrase, a card, a
  repair, a seed, a container and a recovery return `OutOfMemory`. Before, that ended the program,
  and the other secrets it held were not wiped. `repair::Error::OutOfMemory` is new, and
  `Phrase::other_detected_lengths` returns a `Result`: an API change.
- `password_check::Check::of` keeps no list of the words' numbers any more, so it needs no memory
  for one.
- On Linux on x86-64 and AArch64, making a buffer could take away memory that the system had just
  given to another thread, so that the program crashed or lost data. It took a process whose buffers
  lie in the kernel's secret memory, more of them than the lock limit allows (`ulimit -l`), and
  another thread that asked for memory at the same moment. secret-protection-core 0.5.0 mends it.
- The repair words come from reed-solomon-core 0.5.1.
- Both crates come from their signed tags on GitHub. Until they are on crates.io, this one cannot be
  published there. A program that uses secret-protection-core itself shares the copy only when it
  names the same repository and `tag`. The tag `v0.5.0` stood on earlier commits before 2026-12-30:
  a `Cargo.lock` that has one of them needs `cargo update secret-protection-core`.
- The native engine has four threads where it had eight: a lane's stack no longer needs a thread that
  waits for it. Dropping the engine now waits until the four have ended and their stacks are wiped.
- `Password::new` returns `Error::OutOfMemory` where the system has no memory for the page the
  password is held on. Before, that ended the program.
- The verifier, the wallet check's digest and the cipher's states are compared with
  secret-protection-core's `equal_bytes`. This crate's own comparisons, on `ctutils`, are gone.
- The documents of the native engine say when `std::process::Command` counts as a `fork` while an
  engine lives, and that strict work of secret-protection-core holds the work area to its guarantees
  as it does the threads' stacks.
- The documents say that the clearing of the stack stops 20 KiB above its end, as it does since
  0.5.0, where they still said 16 KiB.

### Repository

- New tests make the engine and every operation in strict work, take away all memory for secrets
  before each operation and give it back page by page, and refuse the closing of a password's page.
- While a dependency comes from GitHub, a release holds an attested archive of the source in place of
  the package, which Cargo cannot make then.
- The RustSec workflow looks up secret-protection-core and reed-solomon-core too: `cargo audit` skips
  a crate that comes from GitHub.
- `docs/API.md` lists every public item with its documentation and declaration, its fields,
  variants or trait items, the items of its `impl` blocks and the traits it implements.
  `cargo xtask public-api --write` writes it from the sources, and `cargo xtask check`, which CI
  runs, refuses it when it differs from them. It replaces `docs/public-api.txt`, which named the
  items alone.
- The three lockfiles take the newest versions of the other dependencies: serde 1.0.230, as 1.0.229
  was withdrawn, block-buffer 0.12.3, cpufeatures 0.3.2, hybrid-array 0.4.16 and libc 0.2.192 among
  them. CI takes dprint 0.67.2 with its newest plugins, and the release's fuzz runs
  nightly-2026-12-19.

## 0.5.0 (2026-12-07)

Same specification 0.7.0, same containers, readings, repair words and check words as 0.4.0.

### Library

- `protect` is secret-protection-core 0.4.0, which this crate requires exactly, and Rust 1.100 or
  newer is needed. Its changelog says what changed in the types `protect` passes on.
- The NFKD of a password and of a BIP39 passphrase is secret-protection-core's `Nfkd` (its feature
  `nfkd`), the code this crate had, which now also clears the stack after it. This crate keeps
  `unicode-normalization` at 0.1.26, so both use Unicode 18.0.0's tables.
- On Windows the four threads of the native Argon2id engine run on secret-protection-core's
  protected stacks too: committed, locked and kept out of error reports before a lane runs, and
  overwritten when it ends. `NativeArgon2::is_locked` and `is_out_of_dumps` can now be true there.
- Inside the strict work of secret-protection-core (`strict`), every stack of the engine has at
  least what that work requires; an engine that cannot have one is refused.
- The repair words come from reed-solomon-core 0.4.0, which computes a card's words in numbers
  (`CyclicWords::encode_word`): the word numbers no longer pass through a copy in bytes.
- A `Password` lies on a page closed to every access between its uses (secret-protection-core's
  `ClosedSecret`), on Unix and on Windows where the page could not be locked. `Password::as_bytes`
  gives way to `Password::read`, which opens it for one call, and `Password::is_closed` says
  whether the system closed it. An API change: a program that read the bytes reads them in a
  closure now.

### Repository

- Rust 1.100.1, and `windows-sys` 0.101 in the Windows tests, the version secret-protection-core
  uses.
- The tests and the checks built for a browser's target use `serde_json` 1.0.157, which fixes
  RUSTSEC-2026-0649 and RUSTSEC-2026-0650; a program built on this crate does not compile it.
- The full-cost replay refuses a `MHFE_VECTOR_SHARE` that takes none of its items, or that is not
  Unicode, and says how many items it reproduced.
- The lock-limit tests lower the hard limit too, as secret-protection-core raises the soft one to
  it, and the allocation test lets secret-protection-core reserve its list of kept pages first.
- The `phrase` fuzz target also passes every input to `Phrase::from_entropy`, which must make a
  phrase at the five lengths alone. The native tests and the module built for a browser's target
  check each profile vector with the same code, `tests/support/profile_cases.rs`, so the browser's
  build now also compares every repaired word and the wallet check's entropy.

## 0.4.0 (2026-11-30)

Same specification 0.7.0, same containers, readings, repair words and check words as 0.3.0.

### Library

- `protect` is secret-protection-core 0.3.1, which this crate requires exactly. Its 0.3 line
  changes types a program uses with this crate: `Protection::ALL` is two entries longer,
  `SecretError` has the variant `NotGuaranteed` and is `#[non_exhaustive]`, `Worker` is neither
  `Send` nor `Sync`, and the isolation report has the fields `memory_limited` and
  `no_controlling_terminal`. So this crate's version moves to 0.4.0. A program that also uses
  secret-protection-core itself takes 0.3.1.
- The repair words come from reed-solomon-core 0.3.0, the same code, cards and repairs. It wipes
  the copy of a word number that 0.2.0 left in a step of its arithmetic.
- `Password::new` and `wallet_check::Seed::derive` ask the system for the memory of the NFKD, and
  of the second buffer that reordering combining marks needs, before they write a byte, and return
  `Error::OutOfMemory` where it gives none. Before, the program ended. `Error::OutOfMemory` now
  reads "not enough memory for the operation".
- The stack is cleared after each call in WebAssembly too, on the main stack. On Linux, Android,
  Apple's systems, Windows and WebAssembly the clearing stops 16 KiB above the end of the stack, so
  a smaller stack, such as musl's default of 128 KiB, gets a shorter clearing rather than an
  overflow, and where that end cannot be found, nothing is cleared, where 128 KiB were before. The
  four calls measured on Linux x86-64 ran on threads of 16 KiB, where they needed up to 144 KiB
  before. The clearing writes its frames twice, as one pass left a few bytes of each on 32-bit x86,
  Apple's AArch64 and Windows.
- The native engine wipes its work area with secret-protection-core's `WorkArea::wipe`, in the same
  time as its own loop did, and refuses a call that asks for more memory than it reserved before
  it lends the area for writing, so that an area no call has used is not made resident to be
  wiped.
- On Unix the engine's four threads run on secret-protection-core's protected stacks of 512 KiB:
  locked where the lock limit holds them, out of core dumps (not on Apple's systems) and out of
  child processes, and wiped when the engine ends. A thread of its own starts each of them and
  waits for it, so the engine has eight threads there. Before, they ran on ordinary stacks of 2 MiB,
  where H0 and the blocks of the compression could reach swap or a core dump while Argon2 ran.
  `NativeArgon2::is_locked` and `is_out_of_dumps` now answer for the stacks too, and the new
  `is_out_of_children` for the area and the stacks. Windows has no protected stack, so its threads
  keep ordinary ones and `is_locked` and `is_out_of_dumps` are false there. No process may `fork`
  while an engine lives.
- A repair and a card keep the word numbers, and what they compute from them, in
  secret-protection-core's `SecretVec`s instead of arrays on the stack: pages of their own,
  locked, out of core dumps and out of child processes where the system allows, wiped when they
  are dropped.
- From secret-protection-core 0.3.1: a `Secret` never written to is given back untouched, so a
  buffer refused or left unused is not made resident to be wiped; on Linux up to 4,096 secrets of
  the process lie in the kernel's secret memory at a time, beyond them ordinary pages; on Windows
  each `Secret` grows the working set by its own pages.

### Repository

- `tests/secret_memory.rs` gives `Seed::derive`, in a child process whose address space is limited
  to 16 MiB above what it uses, a passphrase of 64 MiB and one of 10 MiB of combining marks out of
  order, whose second buffer does not fit: each call returns `Error::OutOfMemory`, and a short
  passphrase still gives its seed.
- A unit test reads the stack of each of the engine's threads in `/proc/self/smaps`: out of core
  dumps and child processes, and locked where the engine says so. The child process of the
  lock-limit test runs the engine at a limit that holds its work area and not its stacks, where it
  reports itself unlocked because of the stacks alone, and at a limit of 0, where it still gives the
  right tag on its fallback stacks.
- `docs/audits/TARGETS.md` gives the command of a release audit's AddressSanitizer run. Its
  `MHFE_CORE_SANITIZER` leaves out the checks of the lock state, as the sanitizer's `mlock` reports
  success without locking, and its options turn off the fake stack, which moves locals to the heap.
- The documents say that a `Secret` is overwritten when it is dropped once anything was written to
  it, as secret-protection-core 0.3.1 gives pages never written back untouched.

## 0.3.0 (2026-11-26)

Same specification 0.7.0, same containers, readings, repair words and check words as 0.2.0.

### Library

- The repair words are computed and repaired by reed-solomon-core 0.2.0, the same code over
  GF(2^11) with the first root alpha and a step of 1: cards and repairs are unchanged. Its decoder
  finds wrong words algebraically, where the crate's own tried every set of places, which took a
  time that depended on where the damage was; the field's tables are no longer on the heap.
- In WebAssembly, where nothing clears the stack, the repair profile wipes the word numbers it
  holds on the stack before it returns; no test sees whether an optimized build keeps another copy.
- `password_check::check_word` borrows the five indexes and reads them one at a time, making no
  copy of them all; the caller wipes its array.
- `wallet_check::Seed::derive` returns a `Result`: `Error::PassphraseTooLong` refuses a passphrase
  whose NFKD is longer than any buffer of the system can be, counted before anything is written. A
  shorter one the system has no memory for still ends the program, as secret-protection-core 0.2.0
  makes a `Secret` that cannot fail.
- The verifier, the wallet check's digest and the cipher's states are compared with ctutils, with
  no exit at the first difference: on x86-64 and AArch64 in assembly that branches only on the
  length, elsewhere, WebAssembly included, with portable code that ctutils calls best effort.
- A call that clears the stack needs more than 128 KiB of free stack: the four measured on Linux
  x86-64 took up to 144 KiB, the repair calls the most, as reed-solomon-core clears inside them
  too. Other systems were not measured.
- `wallet_check::draw` is gone: the crate draws no new seed phrases. A host that draws a phrase
  until it passes the wallet check does so itself and checks it with `Seed::passes`.
- A cancelled operation is no longer an error: `Mhfe::encrypt` and `Mhfe::decrypt` return
  `Result<ControlFlow<(), T>, Error>`, and `Break` from a callback comes back as the result.
  `Error::Cancelled` is gone.
- `NativeArgon2::is_out_of_dumps` says whether all of the work area is left out of core dumps, which
  on Windows holds only as far as a process's 512 exclusions reach.
- On a 32-bit target, a password whose NFKD passes 4 GiB is refused as too long instead of ending
  the process.
- `protect` is secret-protection-core 0.2: `Secret`, `Isolation` and `write_secret` are its own,
  re-exported, and this crate's copies of the system calls are gone. `Secret` also has that crate's
  `locked`, `zeroed`, `as_mut_bytes` and `is_out_of_children`. A program that needs more of it,
  such as `Isolation::enter_with`, depends on the same version.
- This crate requires secret-protection-core exactly at 0.2.0. A later 0.2 release, with its fixes,
  reaches programs through a release of this crate, and a program whose other dependencies need a
  later one cannot use this crate until then.
- `Secret::push` returns `protect::SecretError`, that crate's refusal, when the secret is full;
  `Error::SecretFull` is gone.
- On Linux secret-protection-core decides once whether a `Secret` may try the kernel's secret
  memory: at the first `Secret`, or at an earlier `Isolation::enter` made while the process has one
  thread, and only a process of one thread at that moment may. A `Secret` then gets it on x86-64 and
  AArch64 where the kernel offers it and lets the pages be charged. Otherwise it lies on anonymous
  pages, which root can read and which do not keep the system from hibernating.
  secret-protection-core tries to lock them with `mlock`, and a refusal, such as one over
  `RLIMIT_MEMLOCK`, leaves them unlocked. `Secret::is_locked` says whether a `Secret` is locked, and
  `Secret::locked` refuses one that is not. A program makes its first `Secret`, or isolates itself,
  before it starts a thread, `NativeArgon2::new` included.
- The isolation report confirms only what it reads back. On Windows `no_core_dumps` and
  `no_file_changes` are always false: error reports still hold the stacks, and low integrity writes
  where a low label allows it. A second `enter` on Windows may read `no_memory_reading` as false, as
  Windows can hide the threads it checks from a process that lowered itself. On Linux
  `no_memory_reading` is false in a nested PID namespace, such as a container's, where a tracer
  outside could hide, and `no_new_sockets` and `no_file_changes` are false on processors without
  the seccomp filter, all but x86-64 and little-endian AArch64. New fields report further
  protections, and two reports are equal only when the outcome of every protection is.
- `Isolation::enter` refuses more by default. On Linux and Android the filter refuses starting a
  program, System V IPC, message queues and kernel keyrings; `connect`, `bind`, `listen`, `accept`
  and `sendmmsg`, on a socket opened before too; and calls on a process or a thread named by its
  number, the process's own too, such as `pthread_setaffinity_np` and `pthread_setschedparam`.
  Linux enters an IPC namespace with the network one, and from Linux 6.12 its Landlock layer keeps
  signals and abstract UNIX sockets within the layer, so that a child started before the call can
  no longer be signalled. The macOS sandbox now denies all it does not allow: it writes only to
  /dev/null and the process's own terminal, reads no other terminal, and refuses every Mach
  service, such as the pasteboard and opening URLs, signals to other processes, starting a process
  and mapping code from outside /usr/lib and /System. Windows puts the process in a job that allows
  one process and keeps it from writing the clipboard, from other programs' windows, from global
  atoms and from changing the desktop; it refuses child processes and narrows where DLLs load from,
  extension points included. Where these hold, a program can no longer start another after
  isolating itself: on Linux and Android with the seccomp filter, on Windows under the
  child-process policy and the job, and on macOS under the sandbox.
- `Isolation::enter` also asks to limit speculation. On Linux and Android it asks the kernel to
  force speculative store bypass and indirect branch speculation off for the calling thread and the
  threads it starts afterwards, the engine's lanes included. On Windows it asks for the side-channel
  isolation policy: branch targets not shared with the core's other thread, a security domain of its
  own, no combined pages and speculative store bypass off. A limit the system applies cannot be
  undone and may cost speed. `speculation_limited`, the outcome of `Protection::SpeculationLimited`,
  says what came of it: on Linux and Android a processor that needs no limit counts as limited, and
  a limit refused or left unreported reads as refused or unknown; on Windows it is the policy as
  read back.
- On macOS `no_memory_reading` is true only for a program signed with the hardened runtime and
  without `get-task-allow`: refusing a debugger alone leaves `task_for_pid` open.
- In a child of `fork`, a `Secret` of the parent reports no protection, and the child ends at the
  first access to its bytes.
- In WebAssembly nothing clears the stack after a call, as clearing could run past the stack's end.
  What a computation leaves on it stays in the instance's memory until it is overwritten or the
  instance ends. Buffers are still wiped when they are dropped.

### Repository

- The release workflow packages the crate in a job that can neither write nor sign. Only the
  attestation and the release draft hold those rights, and they run no code of the repository.
- Fuzz targets read what a person gives the crate: a phrase, a password, a passphrase, a container
  with its card, a recovered state with a stated length, and a password under the password-check
  profile. The release workflow runs each for 90 seconds before it packages a tag.
- CI runs the tests on Intel macOS.
- CI runs the tests on Windows with the GNU toolchain.
- On macOS, CI runs the isolation tests again under the hardened runtime.
- CI runs the profiles built for wasm32-unknown-unknown, a browser's target, on the published
  vectors in Wasmtime.
- The public-API gate refuses a public item it cannot read, and `macro_export` or `doc(hidden)`
  under `cfg_attr`, an attribute over several lines included; the vendored gate refuses a document
  that records no digest.
- The recovery fuzz target checks every answer against the specification's length rules, and the
  password-check target checks made passwords with an erased or a wrong word.
- The RustSec check reads the lockfiles of the fuzz targets and of the WebAssembly checks too;
  both lockfiles hold the versions of the crate's own.
- The tests of the operations no longer expect a secret's pages to be locked, which depends on the
  lock limit; `tests/secret_memory.rs` checks locking against that limit.
- The code-rules gate reads every form of a dependency in `Cargo.toml`: a `[dependencies.<name>]`
  table, a header with a comment, an inline table over several lines, a literal string, and a
  quoted or dotted key.
- The fixture registry of AUD-002's harness serves only paths below its folder, and its package
  check says which two files Cargo writes itself and the blob comparison leaves out. AUD-002's
  records state decisions without naming who took them.

## 0.2.0 (2026-11-01)

Same specification 0.7.0, same containers, readings, repair words and check words as 0.1.0.

- The native engine is RustCrypto's `argon2` instead of vendored C, so a build needs no C compiler.
  It runs on four threads of its own, about 7% faster.
- Call `protect::Isolation::enter` before `NativeArgon2::new` or `Mhfe::new`, on the thread that
  makes the engine: its threads start there and inherit it.
- `new` can return `Error::Argon2Failed`: -33 for a refused thread. What `argon2` refuses is -25,
  where 0.1.0 gave -12, -14 or -5; no call through `Mhfe` reaches these.
- `NativeArgon2` and `Mhfe<NativeArgon2>` are no longer `UnwindSafe` or `RefUnwindSafe`.
- A debug build runs Argon2id unoptimized, about 16 times slower.
- Fixed: on Linux with kernel commit 97d34aa65c29, in Ubuntu from 7.0.0-39, a low `RLIMIT_MEMLOCK`
  ended the process at its first write to a `Secret`. It now takes anonymous pages.
- macOS: isolation also refuses file writes.
- The tests read specification 0.7.0's JSON vectors. A Windows clone no longer needs
  `core.autocrlf=false`.

A correction to 0.1.0: its cut point, commit `67e0b4c` of `mhfe`, is on no branch now; the same code
is at `3b58a02`, which differs only in `README.md`.

## 0.1.0 (2026-10-27)

This release implements the MHFE specification 0.7.0: suites `MHFE-BIP39-256-EXPERIMENTAL-3` and
`MHFE-BIP39-LP-EXPERIMENTAL-4` with Unicode 18.0.0 for passwords, and the profiles
MHFE-WALLET-CHECK-SEED-1, MHFE-REPAIR-1 and MHFE-PASSWORD-CHECK-1. Its tests replay the
specification's test vectors, which they read from the specification's repository.

It replaces an earlier 0.1.0 of this crate, which was withdrawn from crates.io.

The code was cut from the `mhfe` repository at commit `67e0b4c` (the code of mhfe 0.6.0, its
dependency update to Unicode 18.0.0 and the fixes that followed), and gives the same containers,
readings, repair words and check words. What came from where:

- The suites, from mhfe's `src/suite.rs`, `password.rs`, `phrase.rs`, `packing.rs`, `feistel.rs`,
  `mhfe.rs` and `detection.rs`. `Mhfe::encrypt` and `Mhfe::decrypt` each replace two steps, and
  the callbacks return `ControlFlow`.
- The Argon2id engine, from mhfe's `src/engine.rs`, `engine/ffi.rs`, `engine/native.rs` and
  `build.rs`, with the vendored Argon2 and EFF word list trees byte for byte. MHFE's wrapper
  `src/engine/argon2_wrap.c` replaces mhfe's `src/engine/argon2_simd.c` and clears the stack the
  vendored code leaves.
- The profiles, from mhfe's `src/wallet_check.rs`, `wallet.rs`, `repair.rs`, `check_word.rs` and
  `eff.rs`. The draw tries one phrase after another, where mhfe drew on several threads.
- The protections, from mhfe's `src/memory.rs`, the memory calls of its `src/engine/ffi.rs` and its
  `src/bin/mhfe/protect.rs`. New: secret memory on Linux, the filter's rules for file changes,
  other processes and `ioctl`s and its limit on newer calls, the protections of macOS and Windows,
  and `protect::write_secret`.
- The tests of the vectors, from mhfe's `tests/suite3_vectors.rs`, `suite4_vectors.rs`,
  `validation_cases.rs` and `vector_share/share.rs`, rewritten for this API without mhfe's vector
  generator. The workflows follow mhfe's; the gates, Node scripts in mhfe, are Rust here, as
  `cargo xtask` tasks, and dprint formats the documents instead of Prettier.
