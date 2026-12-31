# Test coverage

The Linux x86-64 run on 2026-12-31 covered **96.54%** (2,202 of 2,281 measured source lines). All
110 checks passed: 75 unit tests, 6 checks of the vector shares, 3 isolation checks, 7 secret-memory
checks, 3 password tests, 7 profile tests, 5 suite 3 tests, 3 suite 4 tests and the doctest. The
full-cost test, which takes hours, was left out as always.

## Measurement

Rust 1.100.1 and cargo-llvm-cov 0.9.1 measured the code of 0.6.0 before its commit, with `src/` as
the Git tree `50d740f2eadcffa8652990581c71edbfb41deee5`, secret-protection-core 0.5.0 and reed-solomon-core
0.5.1 from their tags as Cargo.lock names them. `git rev-parse v0.6.0:src` gives the tree of the
release to compare.

## Scope and exclusions

The percentage counts the library's source lines compiled for Linux x86-64 and its unit tests. The
integration test files, `xtask`, the fuzz targets, the dependencies, secret-protection-core and
reed-solomon-core among them, and the code of other systems are outside the denominator.
`test_support.rs`, a helper compiled only for the unit tests, is counted.

| File                | Measured lines | Covered | Coverage |
| ------------------- | -------------: | ------: | -------: |
| `cipher.rs`         |            284 |     260 |   91.55% |
| `engine/native.rs`  |            239 |     236 |   98.74% |
| `error.rs`          |             46 |      19 |   41.30% |
| `feistel.rs`        |            354 |     353 |   99.72% |
| `packing.rs`        |            101 |     101 |  100.00% |
| `password.rs`       |            215 |     214 |   99.53% |
| `password_check.rs` |             94 |      93 |   98.94% |
| `phrase.rs`         |            261 |     261 |  100.00% |
| `protect.rs`        |              3 |       3 |  100.00% |
| `recovery.rs`       |            226 |     223 |   98.67% |
| `repair.rs`         |            189 |     174 |   92.06% |
| `repair/code.rs`    |             82 |      82 |  100.00% |
| `suite.rs`          |             86 |      86 |  100.00% |
| `test_support.rs`   |             17 |      17 |  100.00% |
| `wallet_check.rs`   |             84 |      80 |   95.24% |
| Total               |          2,281 |   2,202 |   96.54% |

`error.rs` is mostly the `Display` texts of the refusals, and the tests compare the refusals as
values. CI also runs the tests on Linux ARM64, macOS and Windows, and in WebAssembly under WASI, and
builds them for Android and iOS.

## Reproduce on Linux

From the repository root, in bash, with the pinned toolchain:

```sh
mkdir -p target
export CARGO_TARGET_DIR="$(mktemp -d "$PWD/target/coverage.XXXXXXXX")"
export CARGO_LLVM_COV_TARGET_DIR="$CARGO_TARGET_DIR"
source <(cargo llvm-cov show-env --sh)
export RUSTFLAGS="-C llvm-args=-runtime-counter-relocation"
export LLVM_PROFILE_FILE="$CARGO_TARGET_DIR/mhfe-core-%p%c.profraw"
cargo test --locked --offline -p mhfe-core
cargo llvm-cov report --summary-only --ignore-filename-regex '(/tests/|/xtask/)'
```

`%p` gives each process its own profile, and `%c` lets a child process record its counters after
isolation has taken away its right to open files.
