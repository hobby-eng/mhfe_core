# mhfe-core agent instructions

This repository is part of the `bip_tools` workspace. Read the workspace `AGENTS.md` one directory
above first, and the coding guide it names in `.github/instructions/`: the CORE, RUST, TOOL, CI
and DOC rules apply here. The specification and its test vectors live in `../mhfe_spec`: a change
of the protocol or of a vector is checked against both. The crate keeps no vectors of its own: the
tests read the specification's vectors through the submodule `tests/spec`, which pins a commit of
the specification whose header names version 0.7.0, as a test checks. Clone with
`--recurse-submodules`, or run `git submodule update --init`. A new specification version moves the
submodule to its commit and the version in `tests/suite3.rs` with it. The specification alone
records this crate's releases. `tests/fixtures/unicode18-ucd/` is Unicode's
`NormalizationTest.txt` 18.0.0 with its README and `SHA256SUMS`.

## Commands

- Toolchain: Rust 1.100.1 from `rust-toolchain.toml`, and dprint 0.63.0 for the Markdown, JSON,
  TOML and YAML (CORE-21), with the plugins and their SHA-256 that `dprint.json` pins. No Node.js.
  The fuzz targets in `fuzz/`, a workspace with its own lockfile, run with `nightly-2026-12-06` and
  cargo-fuzz 0.13.2: `cargo +nightly-2026-12-06 fuzz run --fuzz-dir fuzz <target>`, with
  `--target x86_64-unknown-linux-gnu` where cargo-fuzz was built for musl. Their libfuzzer-sys
  compiles libFuzzer, so `cargo xtask check`, which lints them, needs a C++ compiler.
- The profiles built for the browser's target, `wasm/`, a workspace with its own lockfile:
  `cargo build --locked --release --manifest-path wasm/Cargo.toml --target wasm32-unknown-unknown`,
  then `wasmtime run --invoke checks` on the module, which must answer 28, as CI does.
- Tools (TOOL-01): the `xtask` crate of the workspace, run as `cargo xtask <task>`; it is not part
  of the package. Every new tool, gate or check is a task there, in Rust.
- Fast gates (CORE-43), as CI runs them: `cargo xtask check`.
- Targeted: `cargo test --locked <name>`;
  `cargo clippy --locked --workspace --all-targets -- -D warnings`, and for the crate alone
  `cargo clippy --locked -p mhfe-core --all-targets --target wasm32-unknown-unknown -- -D warnings`;
  `cargo fmt --all --check`; `dprint check`; `cargo xtask <gate>` for the code rules
  (`code-rules`), copies (`copies`), public API (`public-api`) and vendored files (`vendored`).
- The public API is `docs/API.md`: every public item with its documentation, its declaration,
  its fields, variants or trait items and the items of its `impl` blocks, generated from the
  sources by `cargo xtask public-api --write`. A change of the public API rewrites it in the same
  commit, since `cargo xtask public-api` refuses a file that differs from the sources.
- Full cost, announced first and run by hand:
  `cargo test --locked --release --test full_cost -- --ignored --nocapture`, shared among
  processes with `MHFE_VECTOR_SHARE=k/n`.
- Workflows: `.github/workflows/ci.yml` (every push), `vectors.yml` (on request and on version
  tags), `release.yml` (version tags; it calls ci.yml, runs each fuzz target for 90 seconds and
  drafts the release), `audit.yml` (RustSec for the three lockfiles, the crate's, `fuzz/` and
  `wasm/`, when a manifest or a lockfile changes, weekly and on request).

On the development computer, builds, tests, Clippy and fuzzing follow the workspace's machine-wide
resource policy, CORE-53 of the coding guide.

## Audits

An audit, a review of findings or a remediation follow-up of this repository follows the workspace's
audit procedure in `../.github/audits/`: `FULL_AUDIT_GUIDE_V2.md` (the checks and their order;
section 17 for Rust crates and every target they are built for), `AUDIT_STANDARD.md`,
`AUDIT_TEMPLATE.md`, `audit-report.schema.json` and its Rust profile
`audit-report-rust.schema.json`; before a major release, the major-release audit of
`FULL_AUDIT_GUIDE_V3.md`. `docs/audits/TARGETS.md` lists the targets, their runners and the fuzzing
budgets that section 17 asks for. Reports, their JSON twins and their
harnesses stay in this repository's `docs/audits/`.
