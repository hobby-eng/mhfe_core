//! Where the pages of a secret and the work area of Argon2id lie, as the system reports them, and
//! that encoding a password and deriving a BIP39 seed take nothing from the heap. The program has a
//! `main` of its own (`harness = false`), so that the counting allocator sees no allocation of
//! another thread; a process under a low lock limit, which may end by a signal, is a child process
//! that it starts again in a role.
#![allow(
    unsafe_code,
    reason = "a global allocator, and the system calls that tell where pages lie and set the lock \
              limit"
)]
#![allow(
    clippy::unwrap_used,
    reason = "a test program with a main of its own, which clippy does not see as a test: a failed \
              check ends it, as in a test harness"
)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};

#[cfg(not(target_arch = "wasm32"))]
use mhfe_core::NativeArgon2;
use mhfe_core::protect::Secret;
#[cfg(any(unix, windows))]
use mhfe_core::{Password, Phrase, wallet_check::Seed};

/// The system's allocator, counting the allocations it makes.
struct Counting;

static ALLOCATIONS: AtomicUsize = AtomicUsize::new(0);

// SAFETY: every call goes to the system's allocator unchanged; reallocation and zeroed allocation
// go through `alloc`, so they are counted too.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOCATIONS.fetch_add(1, Ordering::Relaxed);
        // SAFETY: the caller keeps the contract of `GlobalAlloc::alloc`, which `System` needs.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: as for `alloc`.
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

fn main() {
    #[cfg(target_os = "linux")]
    if std::env::var_os(linux::ROLE).is_some() {
        linux::secrets_under_every_lock_limit();
        return;
    }
    #[cfg(target_os = "linux")]
    if std::env::var_os(linux::NO_MEMORY_ROLE).is_some() {
        // On a thread, whose stack is mapped whole: the main thread's grows as the clearing after a
        // call goes deeper, which a limit on the address space refuses by a signal.
        let child = std::thread::spawn(linux::operations_under_a_low_memory_limit);
        child.join().unwrap();
        return;
    }
    // WebAssembly has no pages of its own to give a secret: it is a heap buffer there.
    #[cfg(any(unix, windows))]
    run(
        "encoding a password and deriving a seed take nothing from the heap",
        encoding_a_password_and_deriving_a_seed_take_nothing_from_the_heap,
    );
    #[cfg(any(target_os = "linux", windows))]
    run(
        // Windows tells no other code whether a page is left out of error reports.
        if cfg!(windows) {
            "a secret lies on pages kept out of swap"
        } else {
            "a secret lies on pages kept out of swap and core dumps"
        },
        a_secret_lies_on_pages_kept_out_of_swap_and_core_dumps,
    );
    #[cfg(target_os = "linux")]
    if lock_is_real() {
        run(
            "a secret works under every lock limit and says whether it is locked",
            linux::a_secret_works_under_every_lock_limit,
        );
    }
    #[cfg(target_os = "linux")]
    run(
        "in strict work the engine and every operation have what the work requires",
        linux::strict_work_holds_the_engine_and_every_operation,
    );
    #[cfg(target_os = "linux")]
    run(
        "an operation the system has no memory for is refused, and the program goes on",
        linux::an_operation_the_system_has_no_memory_for_is_refused,
    );
    #[cfg(not(target_arch = "wasm32"))]
    run(
        // Only on Linux does this test look where the pages lie.
        if cfg!(target_os = "linux") {
            "the work area lies on pages of its own, locked where the limit allows"
        } else {
            "the work area is locked where the limit allows"
        },
        the_work_area_lies_on_pages_of_its_own,
    );
    run(
        "six hundred secrets made one after another each report their core-dump exclusion",
        six_hundred_secrets_made_one_after_another_report_their_core_dump_exclusion,
    );
}

/// Whether `mlock` locks: AddressSanitizer's reports success without locking, and its run sets
/// `MHFE_CORE_SANITIZER` (docs/audits/TARGETS.md), which leaves out the checks of the lock state.
#[cfg(not(target_arch = "wasm32"))]
fn lock_is_real() -> bool {
    std::env::var_os("MHFE_CORE_SANITIZER").is_none()
}

fn run(name: &str, check: fn()) {
    check();
    println!("test {name} ... ok");
}

#[cfg(any(unix, windows))]
fn encoding_a_password_and_deriving_a_seed_take_nothing_from_the_heap() {
    let phrase = Phrase::from_entropy(&[0; 32]).unwrap();
    // secret-protection-core keeps the wiped page of a dropped secret for the next one, in a list
    // of page addresses it reserves on the heap once, at the first such drop: no secret byte. A
    // secret made and dropped first takes that reservation out of the count.
    drop(Secret::with_capacity(1));
    // An ASCII text, and one that NFKD decomposes (a ligature, a Hangul syllable, a starter that
    // decomposes into non-starters) and puts in canonical order, as a password and as a BIP39
    // passphrase.
    for text in [
        "public test password",
        "\u{FB01}x \u{AC01} a\u{0F72}\u{0F73}\u{0301}\u{0316}",
    ] {
        let before = ALLOCATIONS.load(Ordering::Relaxed);
        let password = Password::new(text).unwrap();
        assert_eq!(
            ALLOCATIONS.load(Ordering::Relaxed),
            before,
            "password {text:?}"
        );
        let seed = Seed::derive(&phrase, text).unwrap();
        assert_eq!(
            ALLOCATIONS.load(Ordering::Relaxed),
            before,
            "passphrase {text:?}"
        );
        drop((password, seed));
    }
}

/// What the system reports of the pages; the unit tests check what `Secret` reports itself.
#[cfg(any(target_os = "linux", windows))]
fn a_secret_lies_on_pages_kept_out_of_swap_and_core_dumps() {
    let mut secret = Secret::with_capacity(16);
    secret.push(b"public").unwrap();
    #[cfg(target_os = "linux")]
    linux::secret_pages_are_marked(&secret);
    #[cfg(windows)]
    assert!(windows::locked(secret.as_bytes().as_ptr()));
}

#[cfg(not(target_arch = "wasm32"))]
fn the_work_area_lies_on_pages_of_its_own() {
    #[cfg(unix)]
    let bytes = (AREA_KIB as usize * 1024).next_multiple_of(page_size());
    #[cfg(target_os = "linux")]
    let (before, threads) = (linux::mappings(), linux::threads());
    let engine = NativeArgon2::new(AREA_KIB).unwrap();
    // A thread for each lane and none beside them.
    #[cfg(target_os = "linux")]
    assert_eq!(linux::threads(), threads + 4);
    // Unix locks the area when RLIMIT_MEMLOCK holds all of its pages, and then each thread's stack
    // of 512 KiB while it holds that too: the engine is locked when the limit holds all of them.
    // Windows locks the area and each stack once the working set grew by their size, which the
    // process of a user may ask for.
    #[cfg(unix)]
    let area = u64::try_from(bytes).unwrap();
    #[cfg(unix)]
    let lockable = lock_limit() >= area + 4 * (512 << 10);
    #[cfg(not(unix))]
    let lockable = true;
    if lock_is_real() {
        assert_eq!(engine.is_locked(), lockable);
    }
    #[cfg(target_os = "linux")]
    linux::work_area_is_marked(&before, bytes, lock_is_real().then(|| lock_limit() >= area));
}

/// Just over 1 MiB: a size that no other mapping of this program has, also once rounded up to whole
/// pages of 16 or 64 KiB.
#[cfg(not(target_arch = "wasm32"))]
const AREA_KIB: u32 = 1028;

fn six_hundred_secrets_made_one_after_another_report_their_core_dump_exclusion() {
    // More than the 512 error-report exclusions that Windows holds for a process: each secret
    // gives its own back. Longer than a page of any system here, as secret-protection-core keeps
    // the page of a shorter one, with its exclusion, for the next.
    let out_of_dumps = cfg!(any(target_os = "linux", target_os = "android", windows));
    for _ in 0..600 {
        assert_eq!(
            Secret::with_capacity((64 << 10) + 1).is_out_of_dumps(),
            out_of_dumps
        );
    }
}

/// The size of the system's pages, to which a mapping's length is rounded up.
#[cfg(unix)]
fn page_size() -> usize {
    // SAFETY: sysconf takes an integer and only reports the page size.
    let size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    usize::try_from(size).unwrap()
}

/// RLIMIT_MEMLOCK, the most memory this process may lock.
#[cfg(unix)]
fn lock_limit() -> u64 {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: getrlimit writes the struct, which lives for the call.
    let read = unsafe { libc::getrlimit(libc::RLIMIT_MEMLOCK, &mut limit) };
    assert_eq!(read, 0);
    limit.rlim_cur
}

#[cfg(target_os = "linux")]
mod linux {
    use std::ops::{ControlFlow, Range};
    use std::process::Command;

    use mhfe_core::protect::Secret;
    use mhfe_core::repair::{self, Card, Repaired};
    use mhfe_core::secret_protection_core::{Guarantee, strict};
    use mhfe_core::{
        Argon2Engine, Error, Mhfe, NativeArgon2, Password, Phrase, Suite, WorkFactor,
        wallet_check::Seed,
    };

    /// The variable that starts this program as the child of the lock-limit test.
    pub(super) const ROLE: &str = "MHFE_CORE_TEST_LOCK_LIMITS";
    /// The variable that starts this program as the child of the memory-limit test.
    pub(super) const NO_MEMORY_ROLE: &str = "MHFE_CORE_TEST_NO_MEMORY";

    const SALT: &[u8; 16] = b"0123456789abcdef";
    /// The tag of `public test password` and [`SALT`] at 64 KiB and three passes, computed with
    /// OpenSSL (src/engine/native.rs).
    const TAG: [u8; 32] = *b"\x7f\x73\xef\xe0\x6a\xd3\x13\xd2\xfc\x8e\x9b\x74\x05\xe7\x9d\x9a\
          \xfc\x5e\x9c\xed\x56\x47\x13\x6b\x46\x75\xd1\xdf\x18\x1b\xc3\xfe";

    /// The highest lock limit tried, Linux's default: a higher one, or none, only makes the way
    /// down longer.
    const HIGHEST_LOCK_LIMIT: u64 = 8 << 20;

    /// One mapping of /proc/self/smaps: its addresses, its name and its VmFlags.
    pub(super) struct Mapping {
        range: Range<usize>,
        name: String,
        flags: Vec<String>,
    }

    impl Mapping {
        fn has(&self, flag: &str) -> bool {
            self.flags.iter().any(|own| own == flag)
        }
    }

    pub(super) fn mappings() -> Vec<Mapping> {
        let smaps = std::fs::read_to_string("/proc/self/smaps").unwrap();
        let mut mappings: Vec<Mapping> = Vec::new();
        for line in smaps.lines() {
            if let Some(flags) = line.strip_prefix("VmFlags:") {
                let mapping = mappings.last_mut().unwrap();
                mapping.flags = flags.split_whitespace().map(str::to_owned).collect();
                continue;
            }
            let mut fields = line.split_whitespace();
            let range = fields.next().and_then(|range| range.split_once('-'));
            let Some((Ok(start), Ok(end))) = range.map(|(start, end)| {
                (
                    usize::from_str_radix(start, 16),
                    usize::from_str_radix(end, 16),
                )
            }) else {
                continue;
            };
            // After the range: permissions, offset, device and inode, then the name, which may
            // hold a space.
            let name = fields.skip(4).collect::<Vec<_>>().join(" ");
            mappings.push(Mapping {
                range: start..end,
                name,
                flags: Vec::new(),
            });
        }
        mappings
    }

    /// Out of core dumps (`dd`) on pages of either kind. Anonymous pages are locked (`lo`) and give
    /// a child process zeros (`wf`) where the kernel can. Secret memory is shared, so a child gets
    /// none of it (`dc`), and its kind keeps it out of swap: since Linux commit 97d34aa65c29 its
    /// folios are unevictable and the mapping has no `lo`, which an older kernel's has.
    pub(super) fn secret_pages_are_marked(secret: &Secret) {
        let address = secret.as_bytes().as_ptr() as usize;
        let mappings = mappings();
        let mapping = mappings
            .iter()
            .find(|mapping| mapping.range.contains(&address))
            .unwrap();
        let flags: &[&str] = if mapping.name.starts_with("/secretmem") {
            &["dd", "dc"]
        } else {
            assert_eq!(
                mapping.has("wf"),
                wipe_on_fork_available(),
                "{:?}",
                mapping.flags
            );
            assert_eq!(
                mapping.has("wf"),
                secret.is_out_of_children(),
                "{:?}",
                mapping.flags
            );
            &["dd", "lo"]
        };
        assert!(
            flags.iter().all(|flag| mapping.has(flag)),
            "{} {:?}",
            mapping.name,
            mapping.flags
        );
    }

    /// The one new mapping of `bytes` bytes is out of core dumps and gives a child zeros, and it
    /// is locked exactly when `locked` says so, where it says anything.
    pub(super) fn work_area_is_marked(before: &[Mapping], bytes: usize, locked: Option<bool>) {
        let mappings = mappings();
        let new: Vec<&Mapping> = mappings
            .iter()
            .filter(|mapping| mapping.range.len() == bytes)
            .filter(|mapping| before.iter().all(|old| old.range != mapping.range))
            .collect();
        assert_eq!(new.len(), 1);
        let area = new[0];
        assert!(area.has("dd"), "{:?}", area.flags);
        assert_eq!(area.has("wf"), wipe_on_fork_available(), "{:?}", area.flags);
        if let Some(locked) = locked {
            assert_eq!(area.has("lo"), locked, "{:?}", area.flags);
        }
    }

    /// Whether the kernel gives a child zeros for a page (Linux 4.14 and later), asked of a page of
    /// this test's own, so that the flags above are checked against the kernel, not against the
    /// crate's own answer alone.
    fn wipe_on_fork_available() -> bool {
        let bytes = super::page_size();
        // SAFETY: reserves one private anonymous page, with no file and no address asked for.
        let page = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                bytes,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        assert_ne!(page, libc::MAP_FAILED);
        // SAFETY: both calls take the page just reserved, which nothing else uses; the second
        // gives it back.
        unsafe {
            let available = libc::madvise(page, bytes, libc::MADV_WIPEONFORK) == 0;
            assert_eq!(libc::munmap(page, bytes), 0);
            available
        }
    }

    /// The lock limit that holds the work area and one page more, not the threads' stacks.
    fn area_lock_limit(page: u64) -> u64 {
        (u64::from(super::AREA_KIB) * 1024).next_multiple_of(page) + page
    }

    /// At [`area_lock_limit`], the engine says it is not locked because of its stacks alone, as
    /// its area's mapping is locked.
    fn engine_unlocked_by_its_stacks(page: u64) {
        let area = (super::AREA_KIB as usize * 1024).next_multiple_of(page as usize);
        let before = mappings();
        let engine = mhfe_core::NativeArgon2::new(super::AREA_KIB).unwrap();
        work_area_is_marked(&before, area, Some(true));
        assert!(!engine.is_locked());
    }

    /// In a child process, whose limit on its address space stays its own: a passphrase pasted
    /// from a large file on a system short of memory ended the program before.
    pub(super) fn an_operation_the_system_has_no_memory_for_is_refused() {
        let status = Command::new(std::env::current_exe().unwrap())
            .env(NO_MEMORY_ROLE, "child")
            .status()
            .unwrap();
        assert!(status.success(), "{status}");
    }

    /// The child's part, under a limit 16 MiB above the address space in use: a passphrase of
    /// 64 MiB, its NFKD as long, and one of 10 MiB of combining marks out of canonical order,
    /// whose NFKD fits but not the second buffer that orders them, are refused with
    /// `OutOfMemory`, and a short one still gives its seed. Then with no address space left and one
    /// page that a dropped secret left behind: a password's NFKD takes it, and the page the
    /// password is then held on is refused; and so with the operations on phrases.
    pub(super) fn operations_under_a_low_memory_limit() {
        let phrase = Phrase::from_entropy(&[0; 32]).unwrap();
        let passphrase = "a".repeat(64 << 20);
        // U+0301 (class 230) before U+0316 (class 220): every pair is out of order.
        let unordered = format!("a{}", "\u{301}\u{316}".repeat(10 << 18));
        leave_address_space(16 << 20);
        for passphrase in [&passphrase, &unordered] {
            assert_eq!(
                Seed::derive(&phrase, passphrase).err(),
                Some(Error::OutOfMemory)
            );
        }
        assert!(Seed::derive(&phrase, "public").is_ok());

        // Room for more secrets than pages left behind, and more pages than an operation needs, made
        // before no more can be; and the operations once with room for all.
        let mut taken = Vec::with_capacity(4096);
        operations_refused_until_there_is_room(&phrase, None);
        taken.extend((0..64).map(|_| Secret::with_capacity(1)));
        leave_address_space(0);
        while let Ok(secret) = Secret::try_with_capacity(1) {
            assert!(taken.len() < taken.capacity(), "no end of pages");
            taken.push(secret);
        }
        drop(taken.pop().unwrap());
        assert_eq!(Password::new("public").err(), Some(Error::OutOfMemory));
        drop(taken.pop().unwrap());
        assert!(Password::new("public").is_ok());
        operations_refused_until_there_is_room(&phrase, Some(&mut taken));
    }

    /// Every operation on a phrase: with `taken`, which holds every page there is, by way of
    /// [`refused_until_there_is_room`]; without it, once each with room for all.
    fn operations_refused_until_there_is_room(
        phrase: &Phrase,
        mut taken: Option<&mut Vec<Secret>>,
    ) {
        let words = format!("{}art", "abandon ".repeat(23));
        assert_eq!(phrase.as_str(), words);
        // The pages of the password stay with it, so it comes before any page is counted.
        if let Some(taken) = &mut taken {
            taken.truncate(taken.len() - 2);
        }
        let password = Password::new("public").unwrap();
        let mut each = |operation: &dyn Fn() -> Result<(), Refusal>| match &mut taken {
            Some(taken) => refused_until_there_is_room(taken, operation),
            None => assert_eq!(operation(), Ok(())),
        };
        each(&|| Ok(Phrase::read(&words).map(drop)?));
        each(&|| Ok(phrase.other_detected_lengths().map(drop)?));
        each(&|| Ok(Seed::derive(phrase, "").map(drop)?));
        each(&|| {
            let card = Card::new(phrase, 8)?;
            Ok(Repaired::of(&words, card.as_str()).map(drop)?)
        });
        each(&|| {
            let mut cipher = Mhfe::with_engine(WorkFactor::default(), SaltEngine);
            let go = &mut |_, _| ControlFlow::Continue(());
            let shown = &mut |_: &Phrase| ControlFlow::Continue(());
            let made = cipher.encrypt(phrase, &password, Suite::TwentyFourWords, go, shown)?;
            let container = made.continue_value().unwrap();
            let recovery = cipher.decrypt(&container, &password, None, None, go)?;
            let readings = recovery.continue_value().unwrap().readings(None)?;
            assert_eq!(readings[0].phrase().as_str(), words);
            Ok(())
        });
    }

    /// The refusal of an operation of the suites or of a card.
    #[derive(Debug, PartialEq)]
    enum Refusal {
        Suite(Error),
        Card(repair::Error),
    }

    impl From<Error> for Refusal {
        fn from(error: Error) -> Self {
            Self::Suite(error)
        }
    }

    impl From<repair::Error> for Refusal {
        fn from(error: repair::Error) -> Self {
            Self::Card(error)
        }
    }

    /// Runs `operation` with no page to spare, then with one more each time, which a secret of
    /// `taken` gives up, until it is whole: each time before, it is refused with `OutOfMemory`,
    /// never the end of the program.
    fn refused_until_there_is_room(
        taken: &mut Vec<Secret>,
        operation: &dyn Fn() -> Result<(), Refusal>,
    ) {
        while let Ok(secret) = Secret::try_with_capacity(1) {
            taken.push(secret);
        }
        let mut refused = 0;
        while let Err(refusal) = operation() {
            assert!(
                matches!(
                    refusal,
                    Refusal::Suite(Error::OutOfMemory) | Refusal::Card(repair::Error::OutOfMemory)
                ),
                "{refusal:?}"
            );
            refused += 1;
            drop(taken.pop().unwrap());
        }
        assert!(refused > 0, "no page was lacking");
    }

    /// A stand-in for Argon2id that takes no memory: a key of the salt alone.
    struct SaltEngine;

    impl Argon2Engine for SaltEngine {
        fn argon2id(
            &mut self,
            _: &[u8],
            salt: &[u8; 16],
            _: u32,
            _: u32,
            key: &mut [u8; 32],
        ) -> Result<(), Error> {
            key[..16].copy_from_slice(salt);
            Ok(())
        }
    }

    /// The protected stack of the strict work in these tests.
    const STRICT_STACK_BYTES: usize = 512 << 10;

    /// Strict work that requires what Linux gives at every lock limit: the engine is made in it,
    /// its area and stacks have both guarantees, and every operation on a phrase is made there.
    /// The lock, which the limit decides, is `strict_work_refuses_an_engine_of_unlocked_stacks`'s.
    pub(super) fn strict_work_holds_the_engine_and_every_operation() {
        let required = [Guarantee::OutOfDumps, Guarantee::OutOfChildren];
        let key = strict(&required, STRICT_STACK_BYTES, || {
            let mut engine = NativeArgon2::new(64)?;
            assert!(engine.is_out_of_dumps() && engine.is_out_of_children());
            let phrase = Phrase::from_entropy(&[0; 32])?;
            operations_refused_until_there_is_room(&phrase, None);
            let mut key = [0; 32];
            Password::new("public test password")?
                .read(|password| engine.argon2id(password, SALT, 64, 3, &mut key))?;
            Ok::<_, Error>(key)
        });
        assert_eq!(key.unwrap().unwrap(), TAG);
    }

    /// At a limit that holds the strict work's stack, the engine's area and one lane's stack, but
    /// not all four: strict work that requires the lock gets no engine, where other work gets one
    /// that says it is not locked.
    fn strict_work_refuses_an_engine_of_unlocked_stacks() {
        let engine = strict(&[Guarantee::Locked], STRICT_STACK_BYTES, || {
            NativeArgon2::new(super::AREA_KIB).err()
        });
        // ARGON2_THREAD_FAIL in the reference code's argon2.h.
        assert_eq!(engine.unwrap(), Some(Error::Argon2Failed { code: -33 }));
        assert!(!NativeArgon2::new(super::AREA_KIB).unwrap().is_locked());
    }

    /// The lock limit of `strict_work_refuses_an_engine_of_unlocked_stacks`.
    fn strict_lock_limit(page: u64) -> u64 {
        area_lock_limit(page) + 2 * STRICT_STACK_BYTES as u64 + (64 << 10)
    }

    /// How many threads this process has.
    pub(super) fn threads() -> usize {
        std::fs::read_dir("/proc/self/task").unwrap().count()
    }

    /// Lowers the limit on the address space to `bytes` above what is in use.
    fn leave_address_space(bytes: u64) {
        let statm = std::fs::read_to_string("/proc/self/statm").unwrap();
        let pages: u64 = statm.split(' ').next().unwrap().parse().unwrap();
        // SAFETY: sysconf takes an integer and touches no memory of this process.
        let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as u64;
        let bytes = pages * page + bytes;
        let limit = libc::rlimit {
            rlim_cur: bytes,
            rlim_max: bytes,
        };
        // SAFETY: setrlimit reads the struct, which lives for the call.
        assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_AS, &limit) }, 0);
    }

    /// In a child process: the limit stays its own, and so does a SIGBUS at a write to a page
    /// beyond the limit.
    pub(super) fn a_secret_works_under_every_lock_limit() {
        let status = Command::new(std::env::current_exe().unwrap())
            .env(ROLE, "child")
            .status()
            .unwrap();
        assert!(status.success(), "{status}");
    }

    /// The child's part: a secret of two pages is written and read back under each limit, down to
    /// 0. The limit comes down a page at a time because secret memory is charged to the user's
    /// count, which other programs add to, so that only one limit, unknown here, falls between the
    /// two pages. They are locked exactly when the limit holds them, on anonymous pages if the
    /// count leaves no room for secret memory; `mlock` lets a process with CAP_IPC_LOCK past any
    /// limit, so this needs one without it.
    pub(super) fn secrets_under_every_lock_limit() {
        // SAFETY: sysconf takes an integer and touches no memory of this process.
        let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as u64;
        let public = vec![0x5a; page as usize + 1];
        let highest = super::lock_limit().min(HIGHEST_LOCK_LIMIT);
        assert!(
            highest >= strict_lock_limit(page),
            "the lock limit holds no work area and two stacks"
        );
        for pages in (0..=highest / page).rev() {
            // The hard limit comes down too: secret-protection-core raises a soft one to it.
            let limit = libc::rlimit {
                rlim_cur: pages * page,
                rlim_max: pages * page,
            };
            // SAFETY: setrlimit reads the struct, which lives for the call.
            assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &limit) }, 0);
            if pages * page == strict_lock_limit(page) {
                strict_work_refuses_an_engine_of_unlocked_stacks();
            }
            if pages * page == area_lock_limit(page) {
                engine_unlocked_by_its_stacks(page);
            }
            let mut secret = Secret::with_capacity(public.len());
            secret.push(&public).unwrap();
            assert_eq!(secret.as_bytes(), public, "{pages} pages");
            assert_eq!(
                secret.is_locked(),
                limit.rlim_cur >= public.len() as u64,
                "{pages} pages"
            );
        }
        // At a limit of 0 the threads' stacks are not locked, and the engine still gives its tag
        // on stacks kept out of core dumps and child processes.
        let mut engine = mhfe_core::NativeArgon2::new(64).unwrap();
        let mut key = [0; 32];
        engine
            .argon2id(b"public test password", SALT, 64, 3, &mut key)
            .unwrap();
        assert_eq!(key, TAG);
        assert!(!engine.is_locked());
        assert!(engine.is_out_of_dumps() && engine.is_out_of_children());
    }
}

#[cfg(windows)]
mod windows {
    use std::mem::size_of;

    use windows_sys::Win32::System::ProcessStatus::{
        K32QueryWorkingSetEx, PSAPI_WORKING_SET_EX_INFORMATION,
    };
    use windows_sys::Win32::System::Threading::GetCurrentProcess;

    /// Valid (bit 0) and Locked (bit 22) of PSAPI_WORKING_SET_EX_BLOCK.
    const VALID_AND_LOCKED: usize = 1 | 1 << 22;

    /// Whether the page that holds `address` lies in the working set, locked there.
    pub(super) fn locked(address: *const u8) -> bool {
        let mut page = PSAPI_WORKING_SET_EX_INFORMATION {
            VirtualAddress: address.cast_mut().cast(),
            ..Default::default()
        };
        // SAFETY: the query fills the attributes of the one page that `page` names; the pseudo
        // handle of this process needs no closing.
        let read = unsafe {
            K32QueryWorkingSetEx(
                GetCurrentProcess(),
                (&raw mut page).cast(),
                size_of::<PSAPI_WORKING_SET_EX_INFORMATION>() as u32,
            )
        } != 0;
        // SAFETY: the attributes are one word, which the query wrote.
        read && unsafe { page.VirtualAttributes.Flags } & VALID_AND_LOCKED == VALID_AND_LOCKED
    }
}
