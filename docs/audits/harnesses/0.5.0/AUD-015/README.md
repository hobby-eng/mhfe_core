# AUD-015 public BIP39 boundary harness

AUD-015 reviewed commit `e480ee2b325fd1dd25f624453ea01bc12484d49e`, tree
`3e23077b52fe9e8d278f964d5b29fe89cd5ce52c`. This audit-only crate checks the public
`Phrase::from_entropy` boundary without changing production code or its tests. It uses synthetic
all-zero and all-`0xff` bytes only.

The five valid entropy widths are checked for their word count and canonical round trip. The
all-`0xff` 256-bit input is also compared with the independent BIP39 known answer, 23 `zoo` words
followed by `vote`, from `trezor/python-mnemonic` `vectors.json` at commit
`b57a5ad77a981e743f4167ab2f7927a55c1e82a8` (SHA-256
`fa3b937b7cff9c9b8ecd3aa011faeb8d6dd67993174b72326e83f4de8fdb30f8`). Ten short,
non-multiple-of-four and oversized lengths must be refused. The literal all-high answer is the
sixth of the 16 counted cases.

From the repository root, with Rust 1.100.1 and the workspace Cargo cache:

```sh
cargo generate-lockfile --offline \
  --manifest-path docs/audits/harnesses/0.5.0/AUD-015/Cargo.toml
cargo run --locked --offline \
  --manifest-path docs/audits/harnesses/0.5.0/AUD-015/Cargo.toml
```

Expected standard output: `16 public BIP39 boundary checks passed`. A wrong constructor result,
accepted invalid length or failed known answer exits nonzero. No network, vector submodule or
secret input is needed. Generate the lockfile only when the dependency graph changes; the checked-in
lockfile is the authoritative graph for the run.
