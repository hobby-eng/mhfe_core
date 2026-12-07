//! Argon2id on RustCrypto's `argon2`, with one work area for every round and four threads of its
//! own, on protected stacks, which it leaves clean after every call. A thread of its own starts
//! each of the four and waits for it, eight threads in all.

use std::io;
use std::sync::{Mutex, PoisonError, mpsc};

use argon2::{Algorithm, Argon2, Block, Params, Version};
use rayon::{ThreadBuilder, ThreadPool, ThreadPoolBuildError, ThreadPoolBuilder};
use secret_protection_core::{
    Guarantee, StackError, StackProperties, WorkArea, run_on_protected_stack, strict_required,
};

use super::{Argon2Engine, KEY_BYTES, SALT_BYTES};
use crate::{Error, stack};

// A native 32-bit build cannot run even level 0: Rust refuses a slice of 2 GiB or more there (it
// may not exceed isize::MAX). Such a build is refused here rather than failing at the first
// operation. A WebAssembly build has no native engine: its host supplies Argon2id.
#[cfg(not(target_pointer_width = "64"))]
compile_error!("the native Argon2id engine needs a 64-bit target: suite 3 needs at least 2 GiB");
// The work area is pages of its own only on Unix and Windows; elsewhere it would be heap memory
// with nothing kept out of dumps or swap.
#[cfg(not(any(unix, windows)))]
compile_error!("the native Argon2id engine needs Unix or Windows");

/// Argon2id lanes, fixed by the specification, and as many threads to run them.
const LANES: u32 = 4;

/// The protected stack of each lane, locked where the system allows: far above what a lane and
/// the 128 KiB that [`secret_protection_core::clear_stack`] overwrites take, while the four of
/// them, 2 MiB, fit Linux's default lock limit of 8 MiB.
const LANE_STACK_BYTES: usize = 512 * 1024;
/// The stack of the thread that starts a lane's thread on its protected stack and then waits for
/// it: none of the work runs there.
const STARTER_STACK_BYTES: usize = 64 * 1024;
/// What a lane's stack is asked for first: locked, out of core dumps and out of child processes.
const EVERY_PROTECTION: StackProperties = StackProperties {
    locked: true,
    out_of_dumps: true,
    out_of_children: true,
};

/// A thread the system refuses, and whatever RustCrypto refuses, as [`Error::Argon2Failed`] reports
/// them: its code has the reference implementation's numbering whichever engine sets it, and these
/// are the values of argon2.h. RustCrypto's own errors have no numbers.
const ARGON2_THREAD_FAIL: i32 = -33;
const ARGON2_INCORRECT_PARAMETER: i32 = -25;

/// RustCrypto's Argon2id, its four lanes on four threads of its own, the engine of every native
/// build. Its work area lies on memory pages of its own, kept out of core dumps and out of a child
/// process where the system allows it. Each thread runs on a protected stack of
/// secret-protection-core's, as protected as the system allows: on Unix pages of its own, wiped
/// when the thread ends; on Windows a stack that the thread commits, locks and keeps out of error
/// reports before its lane runs and overwrites when it ends. A thread of its own that does none of
/// the work starts and waits for each, so that the engine has eight threads; no process may `fork`
/// while an engine lives. After every call the area is wiped and each thread overwrites its stack.
pub struct NativeArgon2 {
    work_area: WorkArea,
    threads: ThreadPool,
    /// What protects the stack of every thread, at least.
    stacks: StackProperties,
}

impl NativeArgon2 {
    /// Reserves `memory_kib` KiB once, for every call, and starts the eight threads, the four lanes
    /// and the four that start them; a call with more memory is [`Error::OutOfMemory`], as are
    /// 0 KiB and a reservation the system refuses, and a thread it refuses is
    /// [`Error::Argon2Failed`]. The host encodes the password first, so that a refused one costs no
    /// reservation. It estimates no free memory: a reservation the system grants can still end the
    /// process when it is used (overcommit; the OOM or low-memory killer, jetsam), so the host
    /// checks free memory before (the specification's "Resources").
    ///
    /// The threads start here, so a host calls [`crate::protect::Isolation::enter`] first: it
    /// needs a process of one thread to hold for the whole process, and the threads inherit it
    /// from the thread that makes the engine, not from the one that calls `argon2id`. So where it
    /// holds for the calling thread only (Android, or Linux with other threads), that thread makes
    /// the engine. They end soon after the engine is dropped, not by the time the drop returns.
    ///
    /// The area is locked where the system lets all of it be locked, which also commits it: on
    /// Linux, Android, macOS and iOS when RLIMIT_MEMLOCK is at least its size, on Windows when
    /// `VirtualLock` takes it after the working set was asked to grow by its size. Each lane's
    /// stack of 512 KiB is locked where the limit holds it too, and asked to be out of core dumps,
    /// on Windows out of error reports, and out of child processes; a stack the system protects
    /// less still runs its lane, and the queries below say so. In secret-protection-core's strict
    /// work, every stack has at least what that work requires, else the engine is refused as a
    /// thread the system refused.
    pub fn new(memory_kib: u32) -> Result<Self, Error> {
        // An area of no memory is refused before anything is reserved or started.
        if memory_kib == 0 {
            return Err(Error::OutOfMemory);
        }
        let bytes = memory_kib as usize * 1024;
        let work_area = WorkArea::new(bytes).ok_or(Error::OutOfMemory)?;
        // The cast in `blocks` needs a Block's alignment of 64. Pages give it, but
        // secret-protection-core does not promise where in its pages a later release puts the area.
        if !work_area.as_slice().as_ptr().cast::<Block>().is_aligned() {
            return Err(Error::OutOfMemory);
        }
        let (threads, stacks) = lanes().map_err(|_| Error::Argon2Failed {
            code: ARGON2_THREAD_FAIL,
        })?;
        Ok(Self {
            work_area,
            threads,
            stacks,
        })
    }

    /// Whether the system keeps the work area and the stacks of the threads in memory, never in
    /// swap.
    pub fn is_locked(&self) -> bool {
        self.work_area.is_locked() && self.stacks.locked
    }

    /// Whether all of the work area and the stacks of the threads are left out of core dumps: on
    /// Linux and Android, and on Windows out of error reports, as far as the 512 registrations a
    /// process has reach. Apple's systems leave out no single pages.
    pub fn is_out_of_dumps(&self) -> bool {
        self.work_area.is_out_of_dumps() && self.stacks.out_of_dumps
    }

    /// Whether a child process gets none of the work area and of the stacks of the threads: zeros
    /// or no pages on Unix, and always on Windows, where a new process has an address space of its
    /// own.
    pub fn is_out_of_children(&self) -> bool {
        self.work_area.is_out_of_children() && self.stacks.out_of_children
    }

    /// One call of Argon2id, on the threads, so that the lanes and the first and last hash run
    /// there and the caller's stack stays out of it. What it leaves is [`NativeArgon2::argon2id`]'s
    /// to clear.
    fn compute(
        &mut self,
        password: &[u8],
        salt: &[u8; SALT_BYTES],
        memory_kib: u32,
        passes: u32,
        key: &mut [u8; KEY_BYTES],
    ) -> Result<(), Error> {
        let refused = |_| Error::Argon2Failed {
            code: ARGON2_INCORRECT_PARAMETER,
        };
        // Refused before the area is lent for writing, so that an area no call has used stays as
        // the system made it and its wipe writes nothing. A block is 1 KiB.
        if memory_kib as usize > self.work_area.as_slice().len() / Block::SIZE {
            return Err(Error::OutOfMemory);
        }
        let params = Params::new(memory_kib, passes, LANES, Some(KEY_BYTES)).map_err(refused)?;
        let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
        let blocks = blocks(&mut self.work_area);
        // In a frame of its own, so that the clearing of the thread that holds H0 and the tag
        // starts above everything the hash wrote.
        self.threads
            .install(|| {
                stack::cleared(|| {
                    argon2.hash_password_into_with_memory(password, salt, key, blocks)
                })
            })
            .map_err(refused)
    }
}

// A deliberate copy of the trait's signature, which an implementation repeats.
impl Argon2Engine for NativeArgon2 {
    fn argon2id(
        &mut self,
        password: &[u8],
        salt: &[u8; SALT_BYTES],
        memory_kib: u32,
        passes: u32,
        key: &mut [u8; KEY_BYTES],
    ) -> Result<(), Error> {
        let result = self.compute(password, salt, memory_kib, passes, key);
        // RustCrypto wipes neither the area nor the stacks, where it leaves its hashes and the
        // blocks of its compression. A pool thread lives on, so nothing else ever clears them.
        self.threads.broadcast(|_| stack::overwrite());
        // The whole area, with writes the compiler keeps, though nothing reads it again.
        self.work_area.wipe();
        result
    }
}

/// The pool of the four lanes, and what protects the stack of every thread, at least. A pool of its
/// own: the global one would take a thread per processor and outlive the engine. An explicit
/// number of threads and their own stacks leave RAYON_NUM_THREADS and RUST_MIN_STACK without a say.
fn lanes() -> Result<(ThreadPool, StackProperties), ThreadPoolBuildError> {
    let floor = strict_floor();
    let mut stacks = EVERY_PROTECTION;
    let threads = ThreadPoolBuilder::new()
        .num_threads(LANES as usize)
        .spawn_handler(|lane| {
            let has = start_lane(lane, floor)?;
            stacks = StackProperties {
                locked: stacks.locked && has.locked,
                out_of_dumps: stacks.out_of_dumps && has.out_of_dumps,
                out_of_children: stacks.out_of_children && has.out_of_children,
            };
            Ok(())
        })
        .build()?;
    Ok((threads, stacks))
}

/// What every lane's stack must have: what the strict work of secret-protection-core that makes
/// the engine requires, nothing outside such work. A lane's thread is not part of that work, so the
/// thread that makes the engine reads it for them.
fn strict_floor() -> StackProperties {
    let required = strict_required();
    StackProperties {
        locked: required.contains(&Guarantee::Locked),
        out_of_dumps: required.contains(&Guarantee::OutOfDumps),
        out_of_children: required.contains(&Guarantee::OutOfChildren),
    }
}

/// Starts `lane` on a protected stack that has at least `floor`, from a thread that waits for it
/// to end, and returns what protects that stack once the lane runs, so that the pool is built only
/// on lanes that run.
fn start_lane(lane: ThreadBuilder, floor: StackProperties) -> io::Result<StackProperties> {
    let (started, start) = mpsc::channel();
    std::thread::Builder::new()
        .stack_size(STARTER_STACK_BYTES)
        .spawn(move || run_lane(lane, floor, &started))?;
    start
        .recv()
        .unwrap_or_else(|_| Err(io::Error::other("a lane ended before it ran")))
}

/// Runs `lane` on a stack with every protection, else with those the system gave the first one,
/// else with `floor` alone, never with less than `floor`, and sends what was required, which the
/// stack has, before the lane runs; an error is sent instead when there is no such stack or thread.
fn run_lane(
    lane: ThreadBuilder,
    floor: StackProperties,
    started: &mpsc::Sender<io::Result<StackProperties>>,
) {
    // A refused stack hands the work back unrun, and the lane goes to the next one.
    let lane = Mutex::new(Some(lane));
    let run = |required: StackProperties| {
        run_on_protected_stack(LANE_STACK_BYTES, required, || {
            let lane = lane.lock().unwrap_or_else(PoisonError::into_inner).take();
            // The one message the receiver waits for: only one run gets this far.
            let _ = started.send(Ok(required));
            if let Some(lane) = lane {
                lane.run();
            }
        })
    };
    let ran = match run(EVERY_PROTECTION) {
        Err(StackError::NotProtected(has)) => match run(StackProperties {
            locked: has.locked || floor.locked,
            out_of_dumps: has.out_of_dumps || floor.out_of_dumps,
            out_of_children: has.out_of_children || floor.out_of_children,
        }) {
            Err(StackError::NotProtected(_)) => run(floor),
            ran => ran,
        },
        ran => ran,
    };
    if let Err(refused) = ran {
        let _ = started.send(Err(io::Error::other(refused)));
    }
}

// `blocks` counts a Block as exactly its 1 KiB of words.
const _: () = assert!(size_of::<Block>() == Block::SIZE);

/// The work area as Argon2 blocks.
#[allow(
    unsafe_code,
    reason = "RustCrypto takes its memory as Blocks, and bytes become Blocks through a raw pointer"
)]
fn blocks(work_area: &mut WorkArea) -> &mut [Block] {
    let area = work_area.as_mut_slice();
    let count = area.len() / Block::SIZE;
    // SAFETY: `new` refused an area that does not start on a Block's alignment of 64; `count`
    // Blocks fit in the area; a Block is 128 u64, of which every bit pattern is valid; and the
    // result borrows the pages exclusively, as `area` did.
    unsafe { std::slice::from_raw_parts_mut(area.as_mut_ptr().cast::<Block>(), count) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::hex;

    const PASSWORD: &[u8] = b"public test password";
    const SALT: &[u8; SALT_BYTES] = b"0123456789abcdef";

    /// MHFE's call at small costs, which the host passes with each call, on one engine that
    /// reserved the most of them. The longest password is there because H0's input takes a second
    /// BLAKE2b block from 73 bytes on, and no published vector is that long. The tags were computed
    /// with OpenSSL through Python cryptography 46.0.5, an implementation independent of
    /// RustCrypto's.
    #[test]
    fn gives_the_openssl_tags_at_small_costs() {
        let mut engine = NativeArgon2::new(1024).unwrap();
        for (password, memory_kib, passes, tag) in [
            (
                PASSWORD,
                1024,
                1,
                "e0e8eba33f1404a83c911a324d9b49db83dae755f2bdfb4b63043ca5b7125df2",
            ),
            (
                PASSWORD,
                64,
                3,
                "7f73efe06ad313d2fc8e9b7405e79d9afc5e9ced5647136b4675d1df181bc3fe",
            ),
            (
                &[b'a'; crate::Password::MAX_BYTES],
                64,
                1,
                "70fa34245ee10261113e742cac80b1a5f80fb28a72dd40f184dd9547750053fb",
            ),
        ] {
            let mut key = [0u8; KEY_BYTES];
            engine
                .argon2id(password, SALT, memory_kib, passes, &mut key)
                .unwrap();
            assert_eq!(key[..], hex(tag));
        }
    }

    #[test]
    fn an_engine_of_no_memory_is_refused() {
        assert!(matches!(NativeArgon2::new(0), Err(Error::OutOfMemory)));
    }

    #[test]
    fn a_call_with_more_memory_than_reserved_is_refused() {
        let mut engine = NativeArgon2::new(64).unwrap();
        let mut key = [0u8; KEY_BYTES];
        assert_eq!(
            engine.argon2id(PASSWORD, SALT, 128, 1, &mut key),
            Err(Error::OutOfMemory)
        );
        assert_eq!(engine.argon2id(PASSWORD, SALT, 64, 1, &mut key), Ok(()));
    }

    #[test]
    fn a_call_leaves_the_work_area_wiped_and_the_next_gives_the_same_tag() {
        let mut engine = NativeArgon2::new(64).unwrap();
        let mut first = [0u8; KEY_BYTES];
        let mut second = [0u8; KEY_BYTES];
        engine.argon2id(PASSWORD, SALT, 64, 1, &mut first).unwrap();
        assert!(engine.work_area.as_slice().iter().all(|&byte| byte == 0));
        engine.argon2id(PASSWORD, SALT, 64, 1, &mut second).unwrap();
        assert_eq!(first, second);
    }

    #[test]
    fn a_refused_call_carries_the_reference_code_and_leaves_the_work_area_wiped() {
        let mut engine = NativeArgon2::new(64).unwrap();
        engine.work_area.as_mut_slice().fill(0xff);
        let mut key = [0u8; KEY_BYTES];
        assert_eq!(
            engine.argon2id(PASSWORD, SALT, 64, 0, &mut key),
            // ARGON2_INCORRECT_PARAMETER in the reference code's argon2.h.
            Err(Error::Argon2Failed { code: -25 })
        );
        assert!(engine.work_area.as_slice().iter().all(|&byte| byte == 0));
    }

    /// Whether the stack below this frame holds one of `words`, down to twice what a thread clears,
    /// so that a block written below the cleared part counts too. It is read through the kernel,
    /// since Rust may not read memory that no value was written to.
    #[cfg(target_os = "linux")]
    #[inline(never)]
    fn stack_holds_one_of(words: &std::collections::HashSet<u64>) -> bool {
        use std::os::unix::fs::FileExt;

        let frame = 0u64;
        let end = std::hint::black_box(&raw const frame) as u64;
        let mut stack = vec![0u8; 2 * stack::CLEARED_BYTES];
        let start = end - stack.len() as u64;
        std::fs::File::open("/proc/self/mem")
            .unwrap()
            .read_exact_at(&mut stack, start)
            .unwrap();
        let (stack_words, _) = stack.as_chunks();
        stack_words
            .iter()
            .any(|word| words.contains(&u64::from_ne_bytes(*word)))
    }

    /// The VmFlags of the mapping that holds `address`, as /proc/self/smaps names them.
    #[cfg(target_os = "linux")]
    fn flags_of(address: usize) -> Vec<String> {
        let smaps = std::fs::read_to_string("/proc/self/smaps").unwrap();
        let mut holds = false;
        for line in smaps.lines() {
            if let Some(flags) = line.strip_prefix("VmFlags:") {
                if holds {
                    return flags.split_whitespace().map(str::to_owned).collect();
                }
                continue;
            }
            let range = line
                .split_whitespace()
                .next()
                .and_then(|range| range.split_once('-'));
            if let Some((start, end)) = range
                && let (Ok(start), Ok(end)) = (
                    usize::from_str_radix(start, 16),
                    usize::from_str_radix(end, 16),
                )
            {
                holds = (start..end).contains(&address);
            }
        }
        panic!("no mapping holds {address:#x}");
    }

    /// Each lane runs on a protected stack: out of core dumps (`dd`) and child processes (`wf`,
    /// zeros, or `dc`, nothing), and locked (`lo`) where the engine says so, which the lock limit
    /// decides, as tests running beside this one lock memory too. Under AddressSanitizer, whose
    /// `mlock` reports success without locking, the lock goes unchecked (docs/audits/TARGETS.md).
    #[cfg(target_os = "linux")]
    #[test]
    fn each_thread_runs_on_a_protected_stack() {
        let lock_is_real = std::env::var_os("MHFE_CORE_SANITIZER").is_none();
        let engine = NativeArgon2::new(64).unwrap();
        assert!(engine.stacks.out_of_dumps && engine.stacks.out_of_children);
        let flags = engine.threads.broadcast(|_| {
            let frame = 0u8;
            flags_of(std::hint::black_box(&raw const frame) as usize)
        });
        let has = |flags: &[String], flag: &str| flags.iter().any(|own| own == flag);
        for flags in flags {
            assert!(has(&flags, "dd"), "{flags:?}");
            assert!(has(&flags, "wf") || has(&flags, "dc"), "{flags:?}");
            assert!(
                !engine.stacks.locked || !lock_is_real || has(&flags, "lo"),
                "{flags:?}"
            );
        }
        assert_eq!(
            engine.is_locked(),
            engine.work_area.is_locked() && engine.stacks.locked
        );
    }

    /// How many of the engine's threads hold one of `words` on their stacks.
    #[cfg(target_os = "linux")]
    fn threads_holding(engine: &NativeArgon2, words: &std::collections::HashSet<u64>) -> usize {
        let held = engine.threads.broadcast(|_| stack_holds_one_of(words));
        held.into_iter().filter(|&held| held).count()
    }

    /// The words of the blocks stand for all that RustCrypto leaves on a stack: at one pass the
    /// area holds each block as the compression left it. The stacks are searched for these words
    /// and not for any byte that is not zero, because a thread's idle loop writes below the frame
    /// between two broadcasts, in a debug build deeper than the compression does in a release one.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_threads_do_the_work_and_keep_no_block_on_their_stacks() {
        let mut engine = NativeArgon2::new(8192).unwrap();
        let mut key = [0u8; KEY_BYTES];
        engine.compute(PASSWORD, SALT, 8192, 1, &mut key).unwrap();
        let area = blocks(&mut engine.work_area);
        let words = area.iter().flat_map(Block::as_ref).copied().collect();
        // The thread that runs the hash clears its own stack, and a thread that wakes late may
        // miss a call, though not a hundred.
        let worked = (0..100).any(|_| {
            engine.compute(PASSWORD, SALT, 8192, 1, &mut key).unwrap();
            threads_holding(&engine, &words) >= LANES as usize - 2
        });
        assert!(worked);
        engine.argon2id(PASSWORD, SALT, 8192, 1, &mut key).unwrap();
        assert_eq!(threads_holding(&engine, &words), 0);
    }
}
