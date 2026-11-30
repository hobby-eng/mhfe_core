//! AUD-013: whether the engine's threads keep the protection of their stacks when the engine is
//! made after the process isolated itself, as a program does. Run once as `before` and once as
//! `after`; each prints what `NativeArgon2` reports, and `after` exits with 1 when it reports less
//! than `before` did in the same environment, passed as the second argument. `threads` prints
//! how many threads the process has with an engine alive, from /proc/self/status (Linux).

use mhfe_core::NativeArgon2;
use mhfe_core::protect::Isolation;

fn report() -> String {
    let engine = NativeArgon2::new(64).expect("an engine of 64 KiB");
    format!(
        "locked={} out_of_dumps={} out_of_children={}",
        engine.is_locked(),
        engine.is_out_of_dumps(),
        engine.is_out_of_children()
    )
}

fn main() {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    match arguments.first().map(String::as_str) {
        Some("before") => println!("{}", report()),
        Some("threads") => {
            let threads = |status: &str| {
                status
                    .lines()
                    .find_map(|line| line.strip_prefix("Threads:"))
                    .map(|count| count.trim().to_owned())
            };
            let read = || std::fs::read_to_string("/proc/self/status").expect("/proc/self/status");
            let alone = threads(&read());
            let engine = NativeArgon2::new(64).expect("an engine of 64 KiB");
            println!("threads without an engine {alone:?}, with one {:?}", threads(&read()));
            drop(engine);
        }
        Some("after") => {
            let isolation = Isolation::enter();
            let after = report();
            println!("whole_process={} {after}", isolation.whole_process);
            if arguments.get(1).is_some_and(|before| *before != after) {
                eprintln!("after the isolation: {after}; before: {}", arguments[1]);
                std::process::exit(1);
            }
        }
        _ => {
            eprintln!("usage: before | after <the output of before> | threads");
            std::process::exit(2);
        }
    }
}
