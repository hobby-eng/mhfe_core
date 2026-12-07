//! The public vectors of the three optional profiles through the public API: the JSON files of the
//! specification's `vectors/profiles/`, checked against their `SHA256SUMS`, and the containers of
//! its corpus that the repair vectors name, read from its repository, the submodule `tests/spec`.

// The whole file is test code. Saying so lets it unwrap and panic as tests do (clippy.toml), since
// clippy recognises test code by this attribute or by #[test].
#![cfg(test)]

#[path = "support/corpus.rs"]
mod corpus;
// The checks of each case, which the module built for a browser's target runs too.
#[path = "support/profile_cases.rs"]
mod profile_cases;

use corpus::{WALLET_CHECK_VECTORS, profile_vectors, text};
use mhfe_core::Phrase;
use mhfe_core::password_check::{self, Check, EFF_WORDS};
use mhfe_core::wallet_check::Seed;
use sha2::{Digest, Sha256};

/// The profile vectors of MHFE-PASSWORD-CHECK-1.
const CHECK_WORD_VECTORS: &str = "password-check-word.json";
/// The profile vectors of MHFE-REPAIR-1.
const REPAIR_VECTORS: &str = "repair-words.json";

/// Each case's counter gives its recorded entropy and phrase, and the phrase with its passphrase
/// passes or fails as recorded: two cases pass, and the counter of each with the passphrase of the
/// other fails.
#[test]
fn the_wallet_check_cases_pass_and_fail_as_published() {
    let cases = profile_vectors(WALLET_CHECK_VECTORS, "cases");
    cases.iter().for_each(profile_cases::wallet_check);
    assert_eq!(cases.len(), 4);
    // The check is defined for 24 words only.
    let twelve = Phrase::from_entropy(&[0; 16]).unwrap();
    assert_eq!(Seed::derive(&twelve, "TREZOR").unwrap().passes(), None);
}

/// Each case's card of every size is the published one, and a case that names its transcript holds
/// that transcript's container.
#[test]
fn the_cards_are_the_published_repair_words() {
    let cases = profile_vectors(REPAIR_VECTORS, "cases");
    for case in &cases {
        if let Some(path) = case["container_vector"].as_str() {
            let transcript = corpus::read("spec", path);
            assert_eq!(transcript["container"], case["container"], "{path}");
        }
        profile_cases::cards(case);
    }
    assert_eq!(cases.len(), 4);
}

/// The specification's three repairs of a case's container with its card of `k` words: each
/// restores the container and names every repaired word in the order of the places, with its place
/// and what was read there.
#[test]
fn the_published_repairs_restore_the_container_and_name_every_word() {
    let cases = profile_vectors(REPAIR_VECTORS, "cases");
    let repairs = profile_vectors(REPAIR_VECTORS, "repairs");
    for repair in &repairs {
        profile_cases::repair(&cases, repair);
    }
    assert_eq!(repairs.len(), 3);
}

/// The list file rebuilt from the words, each index's five dice digits from 1 in base 6, a tab,
/// the word and a line feed, is the published file; its order is byte order.
#[test]
fn the_words_rebuild_the_published_list() {
    let mut file = Sha256::new();
    for (index, word) in EFF_WORDS.iter().enumerate() {
        let dice: String = (0..5u32)
            .rev()
            .map(|place| char::from(b'1' + (index / 6usize.pow(place) % 6) as u8))
            .collect();
        file.update(format!("{dice}\t{word}\n"));
    }
    let digest: String = file
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    // EFF's file, as vendor/eff-large-wordlist.md records it.
    assert_eq!(
        digest,
        "addd35536511597a02fa0a9ff1e5284677b8883b83e986e43f15a3db996b903e"
    );
    assert!(EFF_WORDS.is_sorted());
}

/// Each case's check word and password, and the specification's erased word, which is recovered.
#[test]
fn the_check_words_are_the_published_ones() {
    let cases = profile_vectors(CHECK_WORD_VECTORS, "cases");
    cases.iter().for_each(profile_cases::check_word_case);
    assert_eq!(cases.len(), 4);
    let erasures = profile_vectors(CHECK_WORD_VECTORS, "erasures");
    erasures.iter().for_each(profile_cases::erasure);
    assert_eq!(erasures.len(), 1);
    assert_eq!(password_check::check_word(&[0, 0, 7776, 0, 0]), None);
}

#[test]
fn one_missing_word_is_restored_at_any_place() {
    for case in profile_vectors(CHECK_WORD_VECTORS, "cases") {
        let password = text(&case, "password");
        for position in 0..6 {
            let mut words: Vec<&str> = password.split(' ').collect();
            let missing = std::mem::replace(&mut words[position], "unreadable");
            let Check::OneErased { position: at, word } = Check::of(&words.join(" ")) else {
                panic!("{password}, {position}: not recovered");
            };
            assert_eq!((at, word), (position + 1, missing), "{password}");
        }
    }
}

#[test]
fn one_wrong_word_leaves_six_repairs_with_the_right_one_among_them() {
    let cases = profile_vectors(CHECK_WORD_VECTORS, "cases");
    let password = text(&cases[0], "password");
    // The fourth word replaced by another word of the list.
    let mut typed: Vec<&str> = password.split(' ').collect();
    typed[3] = "zoom";
    let typed = typed.join(" ");
    let Check::Mismatch { candidates } = Check::of(&typed) else {
        panic!("a wrong word is a mismatch");
    };
    let mut right = Vec::new();
    for (position, candidate) in candidates.into_iter().enumerate() {
        let mut words: Vec<&str> = typed.split(' ').collect();
        words[position] = candidate;
        let repaired = words.join(" ");
        // Every one of the six makes the words fit.
        assert_eq!(Check::of(&repaired), Check::Fits, "{repaired}");
        if repaired == password {
            right.push(position + 1);
        }
    }
    assert_eq!(right, [4]);
}
