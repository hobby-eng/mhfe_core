//! The profiles of mhfe-core built for `wasm32-unknown-unknown`, the target of a browser, checked
//! on the specification's published vectors, which are built into the module. `checks` returns how
//! many checks passed; a check that fails stops the module with a trap. The module imports
//! nothing, as a browser gives it nothing; CI calls it with `wasmtime run --invoke checks`.
//! Argon2id needs a host engine there, so the suites are left to the WASI tests.
#![allow(
    clippy::unwrap_used,
    clippy::panic,
    reason = "a check answers by stopping the module: its unwraps and assertions are its checks"
)]

use serde_json::Value;

// The checks of each case, which the native tests run too.
#[path = "../../tests/support/profile_cases.rs"]
mod profile_cases;

const REPAIR: &str = include_str!("../../tests/spec/vectors/profiles/repair-words.json");
const CHECK_WORD: &str = include_str!("../../tests/spec/vectors/profiles/password-check-word.json");
const WALLET_CHECK: &str = include_str!("../../tests/spec/vectors/profiles/wallet-check.json");

fn list(json: &str, key: &str) -> Vec<Value> {
    let value: Value = serde_json::from_str(json).unwrap();
    value[key].as_array().unwrap().clone()
}

/// Every card of every case, and every published repair.
fn repair(passed: &mut u32) {
    let cases = list(REPAIR, "cases");
    for case in &cases {
        *passed += u32::try_from(profile_cases::cards(case)).unwrap();
    }
    for repair in &list(REPAIR, "repairs") {
        profile_cases::repair(&cases, repair);
        *passed += 1;
    }
}

/// Every published check word and erasure.
fn password_check(passed: &mut u32) {
    for case in &list(CHECK_WORD, "cases") {
        profile_cases::check_word_case(case);
        *passed += 1;
    }
    for erasure in &list(CHECK_WORD, "erasures") {
        profile_cases::erasure(erasure);
        *passed += 1;
    }
}

/// Every published wallet-check case.
fn wallet_check(passed: &mut u32) {
    for case in &list(WALLET_CHECK, "cases") {
        profile_cases::wallet_check(case);
        *passed += 1;
    }
}

/// Runs every check and returns how many passed.
#[allow(
    unsafe_code,
    reason = "no_mangle exports the function under its own name, which the engine calls"
)]
#[unsafe(no_mangle)]
pub extern "C" fn checks() -> u32 {
    let mut passed = 0;
    repair(&mut passed);
    password_check(&mut passed);
    wallet_check(&mut passed);
    passed
}
