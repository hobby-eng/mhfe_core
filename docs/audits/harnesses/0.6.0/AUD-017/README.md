# AUD-017 verification harness

[AUD-017](../../../0.6.0.md#aud-017) reviewed the code of mhfe-core 0.6.0 before its commit: Git tree
`52f8e3253ed2d109397c8c41e90e9114e05f69cc` on top of `4d71a69f169279fe960b5e4e75e5793eefab9a20`.

`reference.py` is the protocol of specification 0.7.0 written from the specification alone, with
Python's `hashlib` and `hmac` and its own NFKD: BIP39, both suites, the length rules, the repair
code, the check words and the wallet check. `src/main.rs` is a probe that answers its questions with
the public API of the crate. The reference compares the two and exits 1 on any mismatch.

It needs Python 3 with the package `cryptography` (Argon2id of OpenSSL), the submodule `tests/spec`,
and `UnicodeData.txt.gz` of Unicode 18.0.0 at
`../multi-chain-wallet-tools/test/fixtures/unicode18/`, whose SHA-256 the script checks. Only public
vectors and synthetic data are used, and Argon2id takes at most 1 MiB.

Run from the root of the repository:

```sh
CARGO_TARGET_DIR=../tmp/aud017-probe cargo build --release --locked \
  --manifest-path docs/audits/harnesses/0.6.0/AUD-017/Cargo.toml
python3 docs/audits/harnesses/0.6.0/AUD-017/reference.py \
  --probe ../tmp/aud017-probe/release/aud017-probe
```

Expect the counts of each comparison, last `1224570  comparisons, 0 mismatches`, and exit code 0,
after about 40 seconds. Without `--probe` only the published vectors are compared with the reference.
