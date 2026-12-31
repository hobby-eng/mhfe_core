# mhfe-core audit records

These files record reviews of mhfe-core. Each one records a reviewed snapshot, its checks and its limits; it is an evidence report, not a certification or a proof that no other defect exists. Audit numbers run in one sequence for this repository, and a finding keeps its ID in every later reference.

Each version has a Markdown record with its audits and findings register. New records pair
`<version>.md` with `json/<version>.json` and keep rerunnable harnesses in
`harnesses/<version>/AUD-NNN/`. Earlier records retain their original companion and harness
paths. Raw evidence stays in the local, git-ignored `AUD-NNN-evidence/` folders.

AUD-001 reviewed the earlier mhfe-core 0.1.0, which was withdrawn from crates.io; its record is not in this repository's history. AUD-010 was withdrawn; [0.3.0](0.3.0.md) says why and keeps its two findings.

| Audit | Version | Completed (UTC) | Reviewed commit | Verdict |
| --- | --- | --- | --- | --- |
| [AUD-002](0.1.0.md#aud-002) | [0.1.0](0.1.0.md) | 2026-10-27 | `dec9c81` | — |
| [AUD-003](0.2.0.md#aud-003) | [0.2.0](0.2.0.md) | 2026-11-01 | `be64462` | — |
| [AUD-004](0.2.0.md#aud-004) | [0.2.0](0.2.0.md) | 2026-11-01 | `9ee7244` | — |
| [AUD-005](0.2.0.md#aud-005) | [0.2.0](0.2.0.md) | 2026-11-02 | `9e8cff9` | — |
| [AUD-006](0.3.0.md#aud-006) | [0.3.0](0.3.0.md) | 2026-11-26 | `2abcf47` | INCOMPLETE |
| [AUD-007](0.3.0.md#aud-007) | [0.3.0](0.3.0.md) | 2026-11-26 | `06d7d00` | FAIL |
| [AUD-008](0.3.0.md#aud-008) | [0.3.0](0.3.0.md) | 2026-11-26 | `0ad43e6` | FAIL |
| [AUD-009](0.3.0.md#aud-009) | [0.3.0](0.3.0.md) | 2026-11-26 | `bd41e4d` | FAIL |
| [AUD-011](0.3.0.md#aud-011) | [0.3.0](0.3.0.md) | 2026-11-26 | `aeefbdf` | FAIL |
| [AUD-012](0.4.0.md#aud-012) | [0.4.0](0.4.0.md) | 2026-11-30 | `b2be9eb` | FAIL |
| [AUD-013](0.4.0.md#aud-013) | [0.4.0](0.4.0.md) | 2026-11-30 | `b2be9eb` | INCOMPLETE |
| [AUD-014](0.5.0.md#aud-014) | [0.5.0](0.5.0.md) | 2026-12-07 | `1001712` | FAIL |
| [AUD-015](0.5.0.md#aud-015) | [0.5.0](0.5.0.md) | 2026-12-07 | `e480ee2` | FAIL |
| [AUD-016](0.5.0.md#aud-016) | [0.5.0](0.5.0.md) | 2026-12-07 | `f9c54fb` | FAIL |
| [AUD-017](0.6.0.md#aud-017) | [0.6.0](0.6.0.md) | 2026-12-31 | `4d71a69` and uncommitted changes | FAIL |
| [AUD-017-R1](0.6.0.md#aud-017-r1) | [0.6.0](0.6.0.md) | 2026-12-31 | `4d71a69` and uncommitted changes | FAIL |
| [AUD-017-R2](0.6.0.md#aud-017-r2) | [0.6.0](0.6.0.md) | 2026-12-31 | `4d71a69` and uncommitted changes | FAIL |
| [AUD-017-R3](0.6.0.md#aud-017-r3) | [0.6.0](0.6.0.md) | 2026-12-31 | `872ad85` | PASS |

Documentation-only privacy amendment of 2026-11-26 (AUD-011-DOC002): AUD-002's report and its JSON state decisions without naming who took them or where. Findings, statuses, results, counts, hashes and times are unchanged; the recorded command lines keep their text. The inventory of AUD-004 gives the SHA-256 of AUD-002's files as they were at its own reviewed commit.
