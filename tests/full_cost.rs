//! The corpora at full cost: every transcript of both suites through `Mhfe` on the native Argon2id
//! engine at its recorded settings, 2 or 3 GiB per call, with each salt and key compared with the
//! recorded ones, then every recovery case on the same engine.
//!
//! Expensive, hours for both suites: run at a release or on request with
//! `cargo test --locked --release --test full_cost -- --ignored --nocapture`, shared among
//! processes with `MHFE_VECTOR_SHARE=k/n` (tests/vector_share/share.rs).

// The whole file is test code. Saying so lets it unwrap and panic as tests do (clippy.toml), since
// clippy recognises test code by this attribute, alone, or by #[test].
#![cfg(test)]
// WebAssembly has no native engine.
#![cfg(not(target_arch = "wasm32"))]

#[path = "support/corpus.rs"]
mod corpus;
// In a folder, so that Cargo does not build it as a test of its own; named by its path, since
// there are no mod.rs files (RUST-03).
#[path = "vector_share/share.rs"]
mod vector_share;

use corpus::{RecordedKeys, text};
use mhfe_core::{Argon2Engine, Error, NativeArgon2, Suite};

const SUITES: [(&str, Suite); 2] = [
    ("spec/vectors/suite3", Suite::TwentyFourWords),
    ("spec/vectors/suite4", Suite::SameLength),
];

/// The native engine, whose every key must be the one the transcript records for its salt.
struct Compared {
    native: NativeArgon2,
    recorded: RecordedKeys,
}

impl Argon2Engine for Compared {
    fn argon2id(
        &mut self,
        password: &[u8],
        salt: &[u8; 16],
        memory_kib: u32,
        passes: u32,
        key: &mut [u8; 32],
    ) -> Result<(), Error> {
        self.native
            .argon2id(password, salt, memory_kib, passes, key)?;
        assert_eq!(
            key[..],
            *self.recorded.key(password, salt, memory_kib, passes)
        );
        Ok(())
    }
}

/// The engine for the settings of a transcript's inputs or of a recovery case.
fn native(record: &serde_json::Value) -> NativeArgon2 {
    NativeArgon2::new(corpus::work_of(record).memory_kib()).unwrap()
}

/// An item of the replay: a transcript with its suite, or a recovery case.
enum Item {
    Transcript(serde_json::Value, Suite),
    RecoveryCase(serde_json::Value),
}

/// The items of the replay in their order: the transcripts of both suites, then their recovery
/// cases.
fn items() -> Vec<Item> {
    let mut items = Vec::new();
    for (folder, suite) in SUITES {
        let transcripts = corpus::transcripts(folder).into_iter();
        items.extend(transcripts.map(|transcript| Item::Transcript(transcript, suite)));
    }
    for (folder, _) in SUITES {
        items.extend(
            corpus::recovery_cases(folder)
                .into_iter()
                .map(Item::RecoveryCase),
        );
    }
    items
}

#[test]
#[ignore = "full-size Argon2id: hours for both suites"]
fn every_transcript_and_recovery_case_is_reproduced_at_full_cost() {
    let items = items();
    // This process's share of the items, which is refused when it takes none.
    let mine = vector_share::mine(items.len());
    for &index in &mine {
        match &items[index] {
            Item::Transcript(transcript, suite) => {
                let engine = Compared {
                    native: native(&transcript["inputs"]),
                    recorded: RecordedKeys::of(transcript),
                };
                corpus::replay(transcript, *suite, engine);
                println!("{}: reproduced", text(transcript, "name"));
            }
            Item::RecoveryCase(case) => {
                corpus::recover(case, native(case));
                println!("{}: reproduced", text(case, "name"));
            }
        }
    }
    println!("{} of the {} items reproduced", mine.len(), items.len());
}

/// The two shares that vectors.yml runs at once each take half of the items, and together every
/// item once.
#[test]
fn the_shares_of_the_vector_workflow_take_every_item_once() {
    let items = items().len();
    let first = vector_share::chosen(Ok("0/2".to_owned()), items);
    let second = vector_share::chosen(Ok("1/2".to_owned()), items);
    assert_eq!((first.len(), second.len()), (items.div_ceil(2), items / 2));
    let mut taken = [first, second].concat();
    taken.sort_unstable();
    assert_eq!(taken, (0..items).collect::<Vec<_>>());
}
