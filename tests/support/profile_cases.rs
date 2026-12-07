//! The checks of one published case of each optional profile, which the native tests
//! (`tests/profiles.rs`) and the module built for a browser's target (`wasm/src/lib.rs`) both run,
//! so that both assert the same. It reads no file: each caller passes the cases it read.

use mhfe_core::Phrase;
use mhfe_core::password_check::{Check, EFF_WORDS, check_word};
use mhfe_core::repair::{Card, Repaired};
use mhfe_core::wallet_check::Seed;
use serde_json::Value;

fn text<'a>(value: &'a Value, field: &str) -> &'a str {
    value[field].as_str().unwrap()
}

/// A place or an index that a vector records as a number.
fn index(value: &Value) -> usize {
    usize::try_from(value.as_u64().unwrap()).unwrap()
}

/// A wallet-check case: its counter, the last 64 bits of 256 zero bits, gives its recorded entropy
/// and phrase, and the phrase with its passphrase passes or fails as recorded.
pub(crate) fn wallet_check(case: &Value) {
    let id = text(case, "id");
    let mut entropy = [0u8; 32];
    entropy[24..].copy_from_slice(&case["counter"].as_u64().unwrap().to_be_bytes());
    let written: String = entropy.iter().map(|byte| format!("{byte:02x}")).collect();
    assert_eq!(written, text(case, "entropy_hex"), "{id}");
    let phrase = Phrase::from_entropy(&entropy).unwrap();
    assert_eq!(phrase.as_str(), text(case, "mnemonic"), "{id}");
    let seed = Seed::derive(&phrase, text(case, "bip39_passphrase")).unwrap();
    assert_eq!(seed.passes(), case["passes"].as_bool(), "{id}");
}

/// The cards of every size of a repair case, each the published one; how many there are.
pub(crate) fn cards(case: &Value) -> usize {
    let container = Phrase::read(text(case, "container")).unwrap();
    let cards = &case["repair_words"];
    assert_eq!(cards.as_object().unwrap().len(), Card::SIZES.len());
    for words in Card::SIZES {
        let card = Card::new(&container, words).unwrap();
        assert_eq!(card.as_str(), text(cards, &words.to_string()));
    }
    Card::SIZES.len()
}

/// A published repair of a case's container with its card of `k` words: it restores the container
/// and names every repaired word in the order of the places, with its place and what was read
/// there.
pub(crate) fn repair(cases: &[Value], repair: &Value) {
    let case = cases
        .iter()
        .find(|case| case["id"] == repair["case"])
        .unwrap();
    let container = text(case, "container");
    let mut written: Vec<&str> = container.split(' ').collect();
    for position in repair["unreadable"].as_array().unwrap() {
        written[index(position) - 1] = "?";
    }
    let replaced = &repair["replaced"];
    for (position, typed) in replaced.as_object().unwrap() {
        written[position.parse::<usize>().unwrap() - 1] = typed.as_str().unwrap();
    }
    let mut expected: Vec<(usize, Option<&str>, &str)> = repair["restored"]
        .as_object()
        .unwrap()
        .iter()
        .map(|(position, word)| {
            let place = position.parse().unwrap();
            (place, replaced[position].as_str(), word.as_str().unwrap())
        })
        .collect();
    expected.sort_unstable();
    assert!(!expected.is_empty());
    let written = written.join(" ");
    let card = text(&case["repair_words"], &repair["k"].to_string());
    let repaired = Repaired::of(&written, card).unwrap();
    assert_eq!(repaired.container().as_str(), container);
    let changes: Vec<_> = repaired
        .changes()
        .map(|change| {
            assert!(!change.on_card());
            (change.position(), change.read(), change.word())
        })
        .collect();
    assert_eq!(changes, expected, "{written}");
}

/// A published check word: the five dice rolls give the words and its index, and the password they
/// make fits.
pub(crate) fn check_word_case(case: &Value) {
    let password = text(case, "password");
    let rolls = case["dice"].as_array().unwrap();
    // The index five dice digits select: base 6, each digit less one.
    let drawn: [u16; 5] = std::array::from_fn(|word| {
        rolls[word]
            .as_str()
            .unwrap()
            .bytes()
            .fold(0, |index, digit| index * 6 + u16::from(digit - b'1'))
    });
    let check = check_word(&drawn).unwrap();
    assert_eq!(
        index(&case["check_index"]),
        usize::from(check),
        "{password}"
    );
    let words: Vec<&str> = drawn
        .iter()
        .chain([&check])
        .map(|&index| EFF_WORDS[usize::from(index)])
        .collect();
    assert_eq!(words.join(" "), password);
    assert_eq!(Check::of(password), Check::Fits);
}

/// A published erasure: the erased word is recovered at its place.
pub(crate) fn erasure(erasure: &Value) {
    let Check::OneErased { position, word } = Check::of(text(erasure, "input")) else {
        panic!("an erased word is recovered");
    };
    assert_eq!(position, index(&erasure["position"]));
    assert_eq!(word, text(erasure, "recovered"));
}
