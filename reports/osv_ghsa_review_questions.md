# AION Data Engineering — OSV + GHSA Guide-Review Preparation Q&A

This document prepares for technical review of Batch 1 (**OSV + GHSA**), grounded strictly in verified files, counts, and code in `c:\Projects\aion-data-engineering`.

---

## Core Guide-Review Questions & Answers

### 1. How do you extract OSV data?
- **Answer:** We download the official Google Cloud Storage bulk export (`all.zip`, `3,333,640,271` bytes) and `modified_id.csv` (`177,791,325` bytes) via resumable HTTP streaming (`src/acquisition/acquire_osv.py`) into an immutable timestamped directory (`data/raw/osv/snapshots/20261211T202925Z/`), verifying `Content-Length`, GCS `x-goog-hash` MD5, and SHA-256. We **do not unpack `all.zip` onto disk** (`16.94 GB` uncompressed across `2,670,858` files); `src/parsers/osv_parser.py` streams JSON entries directly from `all.zip` via Python `zipfile`.
- **Example:** `all.zip` generation `1797020366153789` (`Fri, 11 Dec 2026 20:19:26 GMT`).
- **Common misconception:** Assuming `all.zip` must be unzipped to disk or contains `<ECOSYSTEM>/<ID>.json` folders.
- **Supported vs. not implemented:** Full offline `all.zip` ingestion is implemented; incremental REST hydration using `modified_id.csv` (`GET /v1/vulns/{id}` or per-file GCS fetches) is not yet implemented.
- **Never claim:** Never claim `all.zip` and `modified_id.csv` downloaded sequentially represent an exact zero-skew instant (ours had a 44-minute skew with 90 extra IDs in `modified_id.csv`).

### 2. What exactly does OSV `all.zip` contain?
- **Answer:** In our verified central-directory audit, the global `all.zip` contains **2,670,858 `.json` vulnerability/advisory files** stored flat at archive root (`[ROOT]`, `<ID>.json`), spanning **52 ID prefixes** (e.g., `CGA-*` `1,562,602`, `MAL-*` `243,398`, `MINI-*` `192,870`, `CVE-*` `158,238`, `UBUNTU-*` `71,121`, `DEBIAN-*` `68,085`, `GHSA-*` `38,573`), including both **active (`2,510,396`)** and **withdrawn (`160,462`)** records.
- **Example:** `CGA-2222-3fqf-h4px.json`, `MAL-2021-1.json`, `ALPINE-CVE-2006-20001.json`, `GHSA-2223-f22x-24cq.json`.
- **Common misconception:** Expecting `<ECOSYSTEM>/<ID>.json` directories inside the global `all.zip` (per-ecosystem paths appear in `modified_id.csv` and per-ecosystem GCS folders, not inside root `all.zip`) or expecting every record to share one license (`58.5%` are Chainguard `CC-BY-NC-ND-4.0`).

### 3. What is `modified_id.csv` used for?
- **Answer:** It is a **reverse-chronological modification index** (`<ISO_8601_UTC>,<ECOSYSTEM_DIR>/<ID>`) sorted newest-first so downstream mirrors can stream from the top and stop once they reach a previously processed timestamp. Our snapshot has **3,106,652 rows** across **49 ecosystem prefixes** covering **2,670,948 unique IDs** (multi-ecosystem records appear once per ecosystem).
- **Example:** `2026-12-11T21:01:09.824523067Z,GIT/CVE-2026-86468`.
- **Common misconception:** Treating `modified_id.csv` as a complete historical payload archive or assuming its row count equals the record count in `all.zip`.
- **Supported:** Used by `src/acquisition/check_freshness.py` to count modified entries since `all.zip`'s `Last-Modified` (`6,894` as of `2026-12-12T06:10:34Z`).

### 4. How do you extract GHSA data from GitHub?
- **Answer:** We clone `https://github.com/github/advisory-database.git` (`--depth 1`) into `data/raw/ghsa/snapshots/20261211T202935Z/advisory-database/`, pin and record the exact commit SHA (`c1b9e574eec90735d821b937473849306d4df6f8`), index all **423,819** committed files with SHA-256 via `git cat-file --batch`, and parse all **423,809** JSON advisories under `advisories/github-reviewed/` (`38,554`) and `advisories/unreviewed/` (`385,255`).
- **Windows-specific resilience:** Because Windows Defender quarantined 1 working-tree file containing a PHP webshell PoC (`GHSA-88xg-v53p-fpvf.json`), `ghsa_parser.py` reads committed bytes from the pinned Git pack (`git cat-file --batch`) without disabling Defender.
- **Common misconception:** Assuming `github/advisory-database` contains every advisory in GitHub's REST API (`type: malware` advisories like `GHSA-7pwq-f4pq-78gm` and some `reviewed` API records like `GHSA-2xcm-h7vv-g8m9` are served by `GET /advisories/{id}` but absent from the Git repo).

### 5. Why do we need both OSV and GHSA?
- **Answer:** Neither is a strict superset of the other:
  - **GHSA repo** holds **385,252 `unreviewed`** GHSA advisories that OSV does not import as `GHSA-*` records, plus GitHub-curated `cwe_ids` (`333,749` records), `github_reviewed_at`, and `nvd_published_at`.
  - **OSV** holds **2,632,285 non-GHSA records** (`MAL-*`, `PYSEC-*`, `GO-*`, `RUSTSEC-*`, `DEBIAN-*`, `UBUNTU-*`, `CGA-*`, `CVE-*`, etc.) AND sometimes has newer/enriched `aliases` or `purl` fields on `GHSA-*` records (`1,127` `cve_alias_mismatch` differences detected).
- **Never claim:** Never claim OSV is "just a mirror of GHSA" or that GHSA covers OS/distro packages or malware (`MAL-*`) feeds in full.

### 6. What is a GHSA ID?
- **Answer:** A GitHub Security Advisory identifier formatted `GHSA-xxxx-xxxx-xxxx` (base-32-like 4-4-4 alphanumeric groups). It identifies a **GitHub advisory record**—either GitHub-reviewed (curated package + version ranges), unreviewed (NVD-mirrored, usually empty `affected[]`), or malware (in REST API).

### 7. What is a CVE ID?
- **Answer:** A Common Vulnerabilities and Exposures identifier (`CVE-YYYY-NNNN+`) assigned by a CVE Numbering Authority (CNA) to identify a specific publicly disclosed security vulnerability across vendors/advisories. A CVE ID identifies the **vulnerability**, whereas GHSA/PYSEC/RHSA IDs identify **advisories** describing it.

### 8. Why do some records have no CVE?
- **Answer:** In our GHSA snapshot, **4,847** advisories have `aliases: []` (no CVE ID); in OSV, huge categories like `MAL-*` (`243,398` malicious packages), `OSV-*` (OSS-Fuzz bugs), and pre-CVE or package-maintainer-only advisories have no CVE. Reasons include: (a) malicious-package / spam reports outside traditional CVE scope, (b) maintainer advisories published before a CNA assigns a CVE (or never submitted to a CNA), or (c) fuzzing bugs fixed pre-CVE assignment.

### 9. What is a requirements file?
- **Answer:** In dependency engineering, it refers to a **package dependency manifest** (such as Python's `requirements.txt`, `pyproject.toml`, `package.json`, `Cargo.toml`, `go.mod`, `pom.xml`, `Gemfile`, `composer.json`), **not** natural-language product requirement text. A manifest declares direct package constraints (sometimes loose like `requests>=2.28`), and a repository without `requirements.txt` is **not** dependency-free (it may use `pyproject.toml`, `environment.yml`, vendored code, or another language).

### 10. Why do lockfiles matter?
- **Answer:** Manifests like `package.json` or `pyproject.toml` typically list only **direct** dependencies with **version ranges** (`^1.4.0`, `>=2.28`). **Lockfiles** (`package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`, `poetry.lock`, `Pipfile.lock`, `Cargo.lock`, `Gemfile.lock`, `composer.lock`) capture the **exact resolved version** of **both direct and transitive** dependencies at resolution time, which is essential for deterministic R01 version matching and R03 transitive analysis.

### 11. What are SBOM and CBOM?
- **Answer:**
  - **SBOM (Software Bill of Materials):** A standardized, cross-ecosystem machine-readable inventory of software components, exact versions, `purl`s, suppliers, hashes, licenses, and dependency graph edges (**SPDX** / **OWASP CycloneDX**). Unlike a lockfile, an SBOM can span multiple languages and OS/binary layers; unlike OSV/GHSA, an SBOM lists *what is in the software*, not advisories.
  - **CBOM (Cryptography Bill of Materials):** Standardized in **OWASP CycloneDX 1.6 / ECMA-424**, inventorying **cryptographic assets**—algorithms (`AES-256-GCM`, `RSA-2048`), certificates, keys, protocols (`TLS 1.3`), and the libraries implementing them—supporting crypto-agility and Post-Quantum Cryptography (PQC) migration. OSV and GHSA are **not** CBOM datasets.

### 12. Why do we need a scanner?
- **Answer:** OSV and GHSA are external advisory catalogs—they have zero visibility into a repository's files, manifests, lockfiles, resolved versions, or dependency trees. A repository/SCA scanner (e.g., **OSV-Scanner**, **Syft + Grype**, or **Trivy**) is required to discover manifests/lockfiles, extract exact package coordinates (`ecosystem`, `name`, `version`, `purl`), resolve transitive graphs, and link findings back to repository file/line evidence (R02/R03).
- **What we have NOT implemented:** We intentionally have **not** implemented a repository scanner or repository integration in Batch 1.

### 13. Doesn't GitHub already detect vulnerabilities?
- **Answer:** GitHub's **Dependency graph** and **Dependabot alerts** detect vulnerabilities in supported manifests/lockfiles on GitHub **only for `github-reviewed` advisories** (`38,554` records in our snapshot). They **ignore all `385,255` `unreviewed` advisories**, can be disabled/unconfigured, miss unsupported ecosystems, dynamic builds (without Dependency Submission API), vendored code, and non-GitHub/OSV-only feeds (`MAL-*`, `PYSEC-*`, Linux distros), and do not provide AION's normalized multi-source evidence trail.

### 14. How do we find transitive dependencies?
- **Answer:** From **lockfiles** (`package-lock.json`, `Cargo.lock`, `poetry.lock`, `composer.lock`, `Gemfile.lock`), **package-manager dependency resolution** (e.g., Maven/Gradle/Go MVS), or **generated SBOMs** containing `dependsOn` / `DEPENDS_ON` graph edges. Plain unpinned manifests (`package.json`, loose `requirements.txt`) only reveal direct dependencies.

### 15. How do we prove that a repository contains a vulnerable version?
- **Answer:** By combining three pieces of evidence:
  1. **Repository evidence (R02):** A scanner/SBOM extracts `(ecosystem, package_name, exact_version)` tied to a specific manifest/lockfile path and commit SHA.
  2. **Advisory range evidence (R01):** OSV/GHSA `affected[]` (`ranges` or `versions`) matched using ecosystem-aware version ordering (never lexicographical string sort, returning `MATCH` / `NO_MATCH` / `UNKNOWN` / `INVALID_RANGE` / `UNSUPPORTED_RANGE`).
  3. **Provenance:** Preserving the advisory snapshot ID/commit SHA and status (`active` vs `withdrawn`).
- **What our current implementation supports:** Step 2 for `SEMVER` and `PyPI` PEP 440 via `src/normalization/version_ranges.py` (with `GIT`/other OS ecosystems safely returning `UNSUPPORTED_RANGE`), plus Step 3. Step 1 (repository scanning) is future work.

### 16. How do we know whether that version is actually exploitable?
- **Answer:** **We don't—from OSV, GHSA, lockfiles, or SBOMs alone!** Presence in a lockfile or SBOM only proves **potential repository exposure**. Confirming runtime exploitability requires additional evidence we have **not** built: reachability/call-graph analysis (is the vulnerable function called?), build/feature flags, runtime deployment/configuration, network exposure, and mitigating controls.
- **Never claim:** Never claim an SBOM match or Dependabot/OSV match proves a vulnerability is reachable or exploitable.

### 17. How do we handle withdrawn advisories?
- **Answer:** Never delete them. Records with a `withdrawn` timestamp (`160,462` in OSV, `1,324` in GHSA) are preserved with `status: "withdrawn"` and `withdrawn_utc`. When OSV and GHSA disagree on withdrawn status (`896` alias overlaps, `3` same-GHSA-ID pairs), the conflict is logged in `conflicts_and_anomalies.jsonl` and routed to `unresolved_or_conflicting_candidates.jsonl.zst`. A record disappearing from a newer snapshot is **never** automatically labeled withdrawn.

### 18. How do we handle conflicting source records?
- **Answer:** Never silently overwrite or merge conflicting claims. We preserve each source's normalized record separately with full provenance and emit explicit conflict logs (`57,528` events across `57,537` reason occurrences in `conflicts_and_anomalies.jsonl`), including `cve_alias_mismatch` (`1,127`), `alias_overlap_withdrawn_status_mismatch` (`896`), `osv_alias_ghsa_missing_in_ghsa_repo` (`55,489`), and `osv_ghsa_id_missing_in_ghsa_repo` (`16`).

### 19. How do we avoid duplicate vulnerabilities?
- **Answer:** By keeping raw records separate per source and classifying cross-source links strictly by **evidence type** in `src/entity_resolution/cross_source_identity.py`:
  1. Source-record identity (`confirmed_same_ghsa_id.jsonl.zst`: `38,557`)
  2. Non-conflicting 1:1 explicit aliases (`explicit_alias_relationships.jsonl.zst`: `171,021`)
  3. Directed downstream-to-upstream links (`directed_upstream_relationships.jsonl.zst`: `1,913,816` — `is_identity_match: false`)
  4. Related links (`related_relationships.jsonl.zst`: `85,817` — `is_identity_match: false`)
  5. Unresolved/conflicting fanouts (`unresolved_or_conflicting_candidates.jsonl.zst`: `2,557`)
  We never deduplicate by description similarity or collapse `upstream`/`related` into confirmed duplicates.

### 20. How do we know our data is current?
- **Answer:** Run `python -m src.acquisition.check_freshness`. It checks GCS HTTP `x-goog-generation` / `ETag` and streams remote `modified_id.csv` down to our snapshot's `all_zip_last_modified_utc` (`2026-12-11T20:19:26Z`) and `modified_csv_latest_entry` (`2026-12-11T21:01:09Z`), and runs `git ls-remote` against `github/advisory-database` `HEAD`. On `2026-12-12T06:10:34Z`, it accurately detected both sources were stale (`6,894` new/modified OSV entries since `all.zip`; GHSA HEAD moved from `c1b9e574eec9` to `8b0ff40e519d`).

### 21. How do we reproduce the dataset?
- **Answer:** Run `python -m src.pipeline.run_batch1` (fresh acquisition + full pipeline) or `python -m src.pipeline.run_batch1 --skip-acquire` (re-process pinned snapshots from `manifests/latest_snapshots.json`), and verify with `python -m src.validation.verify_manifest`, `python -m src.validation.validate_outputs`, and `python -m unittest discover -s tests -v`. Exact historical reproduction relies on the preserved immutable local snapshots (`data/raw/`) because GCS `all.zip` overwrites in place and GHSA was shallow-cloned (`--depth 1`).

### 22. What does our current pipeline genuinely establish?
- **Genuinely established:**
  - Immutable, SHA-256-verified local acquisition of **2,670,858** OSV records and **423,809** GHSA records with exact source timestamps separated from retrieval timestamps.
  - Complete, lossless parsing & normalization with zero silent drops, preserving `reviewed`/`unreviewed` status, `withdrawn` status, `cwe_ids`, `original_*` fields, and conservative per-source license tagging (flagging `1,562,602` `CC-BY-NC-ND-4.0` and `65,372` `UNVERIFIED` records).
  - Reconciled 5-way cross-source relationship classification and conflict logging between OSV and GHSA.
  - Verified SemVer + PyPI PEP 440 OSV version-range evaluation (`MATCH`/`NO_MATCH`/`UNKNOWN`/`INVALID_RANGE`/`UNSUPPORTED_RANGE`).
- **Not yet established / not implemented:** NVD or CWE dataset acquisition, repository scanning/SBOM ingestion (R02/R03), non-SemVer/non-PyPI OS/ecosystem version comparators (`Debian`/`Alpine`/`RPM`/`Maven`/`GIT`), runtime reachability/exploitability, and AION graph/memory integration.
