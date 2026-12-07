# AUD-016 verification commands

[AUD-016](../../../0.5.0.md#aud-016) reviewed
`f9c54fb7cf6b6f7fa93be64fae8028d5c53405b8` with tree
`df9a31961bf5f58d954b19ee4bae57186582dbca`. Run these checks from the crate root with
the workspace's pinned toolchain, cached dependencies and checked specification submodule.

- Run `cargo xtask check` and `cargo test --locked --release --workspace --no-fail-fast`.
  Expect 107 core checks and 62 xtask tests in each profile. The isolation and memory
  executables have custom output. The full-cost aggregate stays ignored by default.

- On this exact source, the 38-item corpus admits share `38/39` with zero cases.
  The following diagnostic performs zero Argon2 calls. Its one reported passing test
  and the absence of a per-vector result demonstrate [AUD-016-ARC001](../../../0.5.0.md#aud-016-arc001).

  ```sh
  MHFE_VECTOR_SHARE=38/39 cargo test --locked --release --test full_cost -- \
    --ignored --exact every_transcript_and_recovery_case_is_reproduced_at_full_cost --nocapture
  ```

- Reuse the [AUD-014 lock and WASM harness](../AUD-014/README.md) with the AUD-016 commit
  as the lock-check argument. Its registry archive counts must be 50, 54 and 50, each with
  the same SPC and RSC 0.4.0 digests. Build the WASM profile module with the committed
  manifest and run its export `checks` in a core WASM runtime. Expect 28 and zero imports.
  AUD-016 used Node/V8. The repository's target matrix separately requires the pinned
  Wasmtime run.

- Run `cargo package --locked` and use `tar -xOf` on the resulting archive to read
  `mhfe-core-0.5.0/.cargo_vcs_info.json`. The Git SHA must be the reviewed commit. Archive
  identity and local Cargo verification are recorded in the [JSON companion](../../../json/0.5.0.json).

- For the optimized Linux checks, select the core unit-test ELF named by the release test
  output. Use `nm -n -C` to locate `mhfe_core::same::same` and the non-inlined
  `WorkArea::wipe` implementation, then `objdump -d -C` at each symbol's address range.
  The redacted command record and original local log bind the instructions to the ELF
  hash. The check concerns byte-comparison branches and the retained zeroing call on this
  compiler and architecture.
