# mhfe-core audit records

These files record reviews of mhfe-core. Each one records a reviewed snapshot, its checks and its limits; it is an evidence report, not a certification or a proof that no other defect exists. Audit numbers run in one sequence for this repository, and a finding keeps its ID in every later reference.

Each version has one record, `<version>.md` with its JSON twin `<version>.json`: its audits in order, the register of its findings with their last recorded status, and each audit's report. The scripts an audit wrote, where a reader can rerun them, are in its folder `AUD-NNN-harnesses/`; its raw evidence (logs, command records, checksums and the validation of the report) stays on the auditor's machine, in `AUD-NNN-evidence/`, which git ignores.

AUD-001 reviewed the earlier mhfe-core 0.1.0, which was withdrawn from crates.io; its record is not in this repository's history. AUD-010 was withdrawn; [0.3.0](0.3.0.md) says why and keeps its two findings.

| Version | Completed (UTC) | Audits | Last reviewed commit | Findings |
| --- | --- | --- | --- | --- |
| [0.1.0](0.1.0.md) ([JSON](0.1.0.json)) | 2026-10-27 | AUD-002 | `dec9c81` | 9 findings (1 medium, 8 low); now 7 verified, 2 accepted. High and medium: Publishing other bytes as version 0.1.0 makes Cargo build the withdrawn 0.1.0 from its cache (AUD-002-BLD001, accepted). |
| [0.2.0](0.2.0.md) ([JSON](0.2.0.json)) | 2026-11-02 | AUD-003 to AUD-005 | `9e8cff9` | 16 findings (2 medium, 14 low); now 16 fixed. High and medium: Windows can leave Argon2 blocks outside error-report exclusion (AUD-005-SEC001, fixed); Cancellation guidance can release an unchecked container and repair card (AUD-005-DOC001, fixed). |
| [0.3.0](0.3.0.md) ([JSON](0.3.0.json)) | 2026-11-26 | AUD-006 to AUD-011 | `aeefbdf` | 43 findings (1 medium, 42 low); now 42 verified, 1 deferred. High and medium: The README example can print original and recovered mnemonics (AUD-008-SEC001, verified). |
| [0.4.0](0.4.0.md) ([JSON](0.4.0.json)) | 2026-11-30 | AUD-012, AUD-013 | `b2be9eb` | 4 findings (4 low); now 4 verified. |

Documentation-only privacy amendment of 2026-11-26 (AUD-011-DOC002): AUD-002's report and its JSON state decisions without naming who took them or where. Findings, statuses, results, counts, hashes and times are unchanged; the recorded command lines keep their text. The inventory of AUD-004 gives the SHA-256 of AUD-002's files as they were at its own reviewed commit.
