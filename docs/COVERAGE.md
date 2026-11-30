# Test coverage

The Linux x86-64 run on 2026-11-30 covered **96.97%** (2,403 of 2,478 measured source lines). All
107 checks passed: 79 unit tests, 3 isolation checks, 6 secret-memory checks, 3 password tests, 7
profile tests, 5 suite 3 tests, 3 suite 4 tests and the doctest. The full-cost test, which takes
hours, was left out as always.

## Measurement

Rust 1.99.1 and cargo-llvm-cov 0.9.1 measured commit `e481a73`
(`e481a7396564721f69194182f0422b698d3767c8`), before the release of 0.4.0, with
secret-protection-core 0.3.1 and reed-solomon-core 0.3.0 from crates.io as Cargo.lock names them.
The commit that adds this report changes only documentation and audit records, so the measured
code is unchanged.

## Scope and exclusions

The percentage counts the library's source lines compiled for Linux x86-64 and its unit tests. The
integration test files, `xtask`, the fuzz targets, the dependencies, secret-protection-core and
reed-solomon-core among them, and the code of other systems are outside the denominator.
`test_support.rs`, a helper compiled only for the unit tests, is counted.

| File                | Measured lines | Covered | Coverage |
| ------------------- | -------------: | ------: | -------: |
| `cipher.rs`         |            291 |     269 |   92.44% |
| `engine/native.rs`  |            255 |     249 |   97.65% |
| `error.rs`          |             42 |      16 |   38.10% |
| `feistel.rs`        |            365 |     364 |   99.73% |
| `nfkd.rs`           |            162 |     162 |  100.00% |
| `packing.rs`        |            106 |     106 |  100.00% |
| `password.rs`       |            152 |     151 |   99.34% |
| `password_check.rs` |            105 |     104 |   99.05% |
| `phrase.rs`         |            267 |     267 |  100.00% |
| `recovery.rs`       |            235 |     232 |   98.72% |
| `repair.rs`         |            194 |     183 |   94.33% |
| `repair/code.rs`    |            100 |     100 |  100.00% |
| `same.rs`           |             19 |      19 |  100.00% |
| `suite.rs`          |             83 |      83 |  100.00% |
| `test_support.rs`   |             17 |      17 |  100.00% |
| `wallet_check.rs`   |             85 |      81 |   95.29% |
| Total               |          2,478 |   2,403 |   96.97% |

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
