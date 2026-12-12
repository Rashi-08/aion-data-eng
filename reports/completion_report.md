# AION Data Engineering — Restructured Completion Report (OSV, CWE, MITRE; NVD Reserved)

- **Generated (UTC):** `2026-12-12T07:40:01Z`
- **Final Dataset Directories:** `osv/`, `nvd/` (reserved), `cwe/`, `mitre/` under `data/{raw,normalized,quarantine}/`
- **Independent GHSA Pipeline:** Removed (while preserving `GHSA-*` records/aliases/references inside OSV).

## 1. Per-Dataset Verification Summary

### OSV
- **Source & Snapshot:** `20261211T202925Z` (GCS `all.zip` gen `1797020366153789`, `Last-Modified`: `Fri, 11 Dec 2026 20:19:26 GMT`)
- **Retrieval (UTC):** `2026-12-11T20:29:25Z` to `2026-12-11T21:09:11Z`
- **Original archive records / unique index IDs:** `2,670,858` JSONs in `all.zip` (`3,106,652` CSV rows, `2,670,948` unique CSV IDs)
- **Parsed / Validated / Contract-compliant:** `2,670,858` / `2,670,858` (`contract_errors=0`)
- **Duplicates / Quarantined parse errors / Rejected markers:** `0` / `0` / `916` (informational marker; `160,462` withdrawn)
- **Unresolved index-skew records:** `90` (`data/quarantine/osv/20261211T202925Z/unresolved_index_skew.jsonl`)
- **Licensing & Redistribution:** Permissive/Attribution included (`950,568`), Share-Alike `CC-BY-SA-4.0` isolated (`92,316`), Excluded restricted/unverified (`1,627,974` = `1,562,602` `CC-BY-NC-ND-4.0` + `65,372` `UNVERIFIED`).
- **Normalized output / Manifest:** `data/normalized/osv/20261211T202925Z/records.jsonl.zst` | `manifests/osv_20261211T202925Z.manifest.json` (SHA-256 `PASS`)

### CWE
- **Source & Release:** `20261212T071640Z` (Official MITRE CWE XML v`5.0`, date `2026-10-28`)
- **Retrieval (UTC):** `2026-12-12T07:16:40Z` to `2026-12-12T07:16:54Z`
- **Original / Parsed / Validated:** `1,477` (`984` weaknesses, `431` groupings, `62` views) / `1,477` / `1,477` (`dangling_related_weakness_targets=0`)
- **Duplicates / Quarantined / Unresolved:** `0` / `0` / `0` (`67` Deprecated, `98` Obsolete preserved)
- **Licensing:** `MITRE-CWE-TOU` (MITRE CWE Terms of Use; copyright + ToU notice required on redistribution)
- **Normalized output / Manifest:** `data/normalized/cwe/20261212T071640Z/records.jsonl.zst` | `manifests/cwe_20261212T071640Z.manifest.json` (SHA-256 `PASS`)

### MITRE (ATT&CK STIX 2.1)
- **Source & Release:** `20261212T072502Z` (`mitre-attack/attack-stix-data` `v20.1`, commit `a8db2f52eb933c9c99060c123e088b3326d3a607`)
- **Retrieval (UTC):** `2026-12-12T07:25:02Z` to `2026-12-12T07:27:09Z`
- **Original / Parsed / Validated:** `31,975` STIX objects (`enterprise`: `26,699`, `mobile`: `2,706`, `ics`: `2,570`) / `31,975` / `31,975` (`dangling_relationship_endpoints=0`)
- **Duplicates / Quarantined / Unresolved:** `0` / `0` / `0` (`356` deprecated, `223` revoked preserved)
- **Licensing:** `MITRE-ATTACK-TOU` (MITRE ATT&CK License; copyright + license notice required)
- **Normalized output / Manifest:** `data/normalized/mitre/20261212T072502Z/records.jsonl.zst` | `manifests/mitre_20261212T072502Z.manifest.json` (SHA-256 `PASS`)

## 2. Explicit Cross-Dataset Mappings
- **OSV -> CWE (explicit `database_specific`):** `141,760` edges
- **CWE `Observed_Examples` -> OSV CVEs:** `1,195` edges
- **CWE <-> ATT&CK via explicit CAPEC bridge:** `69` edges (`27` shared CAPEC IDs)
- **Direct OSV <-> ATT&CK edges invented:** `0`

## 3. Downstream Contract & Limitations
- **D001 Contract Status:** No external `D001` schema file existed in the repository; all normalized OSV, CWE, and MITRE records conform to the local Common Provenance Contract (`src/normalization/common_contract.py`, `v2.0.0`) awaiting formal D001 schema alignment.
- **NVD Status:** Reserved empty folders (`data/{raw,normalized,quarantine}/nvd/`); no NVD ingestion started.
