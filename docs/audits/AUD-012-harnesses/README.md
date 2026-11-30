# AUD-012 verification harness

`src/main.rs` starts the historical sparse-registry fixture used by the AUD-002 harnesses and checks the path boundary fixed by AUD-011-SEC001. It serves only synthetic files created in a caller-selected scratch directory. The requests cover ordinary index/package downloads and an absolute path, parent components, a double leading slash, a system path and a missing file. Ordinary downloads return 200; every disallowed or missing target returns 404. No real secret or repository file is read.

Run from the repository root:

```sh
cargo run --locked --offline --manifest-path docs/audits/AUD-012-harnesses/Cargo.toml -- /home/user/Documents/bip_tools/tmp/mhfe-aud-012-registry-probe
```

Expected output: no output and exit status 0. The scratch directory is created if needed and is left for inspection. The reviewed production snapshot is `effa2e14449e5e7463f66c40ae1b0162cd9aa5f7`; the registry implementation is shared unchanged from `AUD-002-harnesses/skeptic-bld-republish/src/registry.rs`.
