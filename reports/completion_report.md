# AION Data Engineering — Complete Person 2 Verification & Handoff Report

- **Generated (UTC):** `2026-12-12T09:06:32Z`
- **Final Dataset Directories:** `osv/`, `nvd/`, `cwe/`, `mitre/` under `data/{raw,normalized,quarantine}/`
- **D001 & VERITAS Contract Alignment:** `https://aion.example/cybersecurity/v1` + `https://aion.example/cybersecurity/veritas-v1` + AION `v1`/`v2`/`v3` + `prevent.1`

## 1. Per-Dataset Verification Summary

### OSV
- **Source & Snapshot:** `20261211T202925Z` (GCS `all.zip` gen `1797020366153789`, `Last-Modified`: `Fri, 11 Dec 2026 20:19:26 GMT`)
- **Retrieval (UTC):** `2026-12-11T20:29:25Z` to `2026-12-11T21:09:11Z`
- **Original archive / Parsed / Validated:** `2,670,858` JSONs in `all.zip` (`2,670,948` unique CSV IDs) / `2,670,858` / `2,670,858` (`contract_errors=0`)
- **Duplicates / Quarantined parse errors / Rejected markers / Withdrawn:** `0` / `0` / `916` / `160,462`
- **Unresolved index-skew records:** `90` (`data/quarantine/osv/20261211T202925Z/unresolved_index_skew.jsonl`)
- **Licensing & Redistribution:** Permissive/Attribution included (`950,568`), Share-Alike `CC-BY-SA-4.0` isolated (`92,316`), Excluded restricted/unverified (`1,627,974` = `1,562,602` `CC-BY-NC-ND-4.0` + `65,372` `UNVERIFIED`).
- **Normalized output / Manifest:** `data/normalized/osv/20261211T202925Z/records.jsonl.zst` | `manifests/osv_20261211T202925Z.manifest.json` (SHA-256 `PASS`)
- **Frozen Snapshot Freshness Status:** `is_stale=True` (upstream continuously rolled forward `28,974` entries since frozen snapshot `Last-Modified` `Fri, 11 Dec 2026 20:19:26 GMT`; historical snapshot preserved intentionally per `DOMAIN_POLICY.md`)

### NVD
- **Source & Snapshot:** `20261212T080957Z` (Official NIST NVD CVE JSON 2.0 feeds `2002-2026` + `modified` + `recent`)
- **Retrieval (UTC):** `2026-12-12T08:09:57Z` to `2026-12-12T08:14:55Z`
- **Raw entries / Parsed / Normalized unique CVEs:** `465,439` / `465,439` / `444,546` (API 2.0 `totalResults`: `445487`)
- **Rejected / Disputed / CVSS / CWE / CPE configs:** `19,509` Rejected | `1,524` Disputed | `418,823` CVSS | `361,202` CWE | `329,467` CPE config trees
- **Feed overlaps resolved / Quarantined conflicts:** `20,676` exact overlaps, `118` newer revisions selected, `99` same-timestamp conflicts quarantined
- **Licensing:** `US-GOV-PUBLIC-DOMAIN` (17 U.S.C. 105 NIST U.S. Gov Public Domain; attribution requested)
- **Normalized output / Manifest:** `data/normalized/nvd/20261212T080957Z/records.jsonl.zst` | `manifests/nvd_20261212T080957Z.manifest.json` (SHA-256 `PASS`)

### CWE
- **Source & Release:** `20261212T071640Z` (Official MITRE CWE XML v`5.0`, date `2026-10-28`)
- **Retrieval (UTC):** `2026-12-12T07:16:40Z` to `2026-12-12T07:16:54Z`
- **Original / Parsed / Validated:** `1,477` (`984` weaknesses, `431` groupings, `62` views) / `1,477` / `1,477` (`dangling_related_weakness_targets=0`)
- **Duplicates / Quarantined / Unresolved:** `0` / `0` / `0` (`67` Deprecated, `98` Obsolete preserved)
- **Licensing:** `MITRE-CWE-TOU`
- **Normalized output / Manifest:** `data/normalized/cwe/20261212T071640Z/records.jsonl.zst` | `manifests/cwe_20261212T071640Z.manifest.json` (SHA-256 `PASS`)

### MITRE (ATT&CK STIX 2.1)
- **Source & Release:** `20261212T072502Z` (`mitre-attack/attack-stix-data` `v20.1`, commit `a8db2f52eb933c9c99060c123e088b3326d3a607`)
- **Retrieval (UTC):** `2026-12-12T07:25:02Z` to `2026-12-12T07:27:09Z`
- **Original / Parsed / Validated:** `31,975` STIX objects (`enterprise`: `26,699`, `mobile`: `2,706`, `ics`: `2,570`) / `31,975` / `31,975` (`dangling_relationship_endpoints=0`)
- **Duplicates / Quarantined / Unresolved:** `0` / `0` / `0` (`356` deprecated, `223` revoked, `222` with `revoked-by` target preserved)
- **Licensing:** `MITRE-ATTACK-TOU`
- **Normalized output / Manifest:** `data/normalized/mitre/20261212T072502Z/records.jsonl.zst` | `manifests/mitre_20261212T072502Z.manifest.json` (SHA-256 `PASS`)

## 2. Explicit Cross-Dataset Mappings
- **OSV -> CWE (explicit `database_specific`):** `141,760` edges
- **NVD -> CWE (explicit `weaknesses[]`):** `403,715` edges
- **OSV <-> NVD (explicit primary/alias CVE):** `223,914` edges (`8,139` with CWE differences preserved)
- **CWE `Observed_Examples` -> OSV CVEs:** `1,195` edges
- **CWE <-> ATT&CK via explicit CAPEC bridge:** `69` edges (`27` shared CAPEC IDs)
- **Direct OSV/NVD <-> ATT&CK edges invented:** `0`

## 3. AION D001 + VERITAS Handoff Acceptance Artifacts
- **Adapters / Batch Paths:** `data/bundles/aion_handoff_p2/d001_adapter` & `data/bundles/aion_handoff_p2/veritas_adapter` (`cortex-manifest.json`, `ontology.ttl`, `records.json`)
- **MNEMOSYNE v3 Transactions:** `7 ordered files` covering `6 scenarios` (Scenario 5 splits into `05a-veritas-baseline.json` + `05b-same-scope-contradiction.json`; strictly monotonic `08:30Z -> 09:25Z`)
- **PREVENT Catalog:** `data/bundles/aion_handoff_p2/prevent_catalog.json` (`schema_version=prevent.1`)
- **Data-to-Ontology Field Map:** `mappings/data_to_ontology_field_map.md` & `mappings/data_to_ontology_field_map.json`
