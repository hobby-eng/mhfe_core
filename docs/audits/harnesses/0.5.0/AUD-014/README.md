# AUD-014 verification harness

AUD-014 reviewed source `100171281fbb7f0cef7d6f6dbfaf8c57dee2149b`. The post-review squash
`e480ee2b325fd1dd25f624453ea01bc12484d49e` has tree
`3e23077b52fe9e8d278f964d5b29fe89cd5ce52c`, identical to the third-round source. Run from
the crate root with the workspace's pinned toolchain and Cargo cache. Each check returns
nonzero on error.

- Recheck the archived bytes recorded in all three lockfiles at a full Git commit:

  ```sh
  CARGO_TARGET_DIR=../tmp/aud014-harness-target cargo run --locked --offline \
    --manifest-path docs/audits/harnesses/0.5.0/AUD-014/Cargo.toml -- \
    locks 100171281fbb7f0cef7d6f6dbfaf8c57dee2149b ../workingspace/cargo/registry/cache
  ```

  The expected verified registry counts are 50, 54 and 50. Each graph prints the same SPC
  and RSC 0.4.0 SHA-256. Replace the commit with the full candidate SHA to recheck its own
  graph without checking it out.
- To check the synthetic callback error and unwind, use a small Cargo project in the workspace's
  ignored `tmp/` directory with a path dependency on the checkout under review. Cargo resolves and
  passes the target's dependency search paths. The command must print two passing cases.

  ```sh
  scratch=$(mktemp -d ../tmp/aud014-password.XXXXXXXX)
  cat > "$scratch/Cargo.toml" <<'TOML'
  [package]
  name = "audit-password-lifecycle"
  version = "0.0.0"
  edition = "2024"
  publish = false

  [[bin]]
  name = "audit-password-lifecycle"
  path = "../../mhfe_core/docs/audits/harnesses/0.5.0/AUD-014/password_lifecycle.rs"

  [dependencies]
  mhfe-core = { path = "../../mhfe_core" }
  TOML
  cargo generate-lockfile --offline --manifest-path "$scratch/Cargo.toml"
  cargo run --locked --offline --manifest-path "$scratch/Cargo.toml"
  ```

  The original debug run passed while the checkout advanced, so it is retained separately from the
  AUD-014 baseline proof. The subsequent candidate has a separate native unit test that includes
  these callback outcomes. This harness does not induce OS allocation/protection failures.
- Build the WASM profile artifact with
  `cargo build --locked --release --manifest-path wasm/Cargo.toml --target wasm32-unknown-unknown`.
  The Rust harness checks that it is a core module with zero imports and prints its SHA-256:

  ```sh
  CARGO_TARGET_DIR=../tmp/aud014-harness-target cargo run --locked --offline \
    --manifest-path docs/audits/harnesses/0.5.0/AUD-014/Cargo.toml -- \
    wasm wasm/target/wasm32-unknown-unknown/release/mhfe_core_wasm_checks.wasm
  ```

  Append the pinned Wasmtime executable from the repository's CI workflow to the same command
  to invoke `checks` and require the result 28. The original V8 result and the two original
  validation scripts are retained with the local command evidence.
