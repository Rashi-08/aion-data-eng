# AION Data Engineering — Deep Technical Audit of OSV + GHSA (Batch 1)

- **Audit Date (UTC):** `2026-12-12T06:12:00Z`
- **Scope:** OSV and GitHub Security Advisory Database (GHSA) only. NVD and CWE are intentionally out of scope until OSV + GHSA are finalized.
- **Audited Snapshots:**
  - **OSV:** `20261211T202925Z` ([osv_20261211T202925Z.manifest.json](file:///c:/Projects/aion-data-engineering/manifests/osv_20261211T202925Z.manifest.json))
  - **GHSA:** `20261211T202935Z` ([ghsa_20261211T202935Z.manifest.json](file:///c:/Projects/aion-data-engineering/manifests/ghsa_20261211T202935Z.manifest.json), commit `c1b9e574eec90735d821b937473849306d4df6f8`)
  - **Post-Audit Cross-Source Bundle:** `osv_ghsa_20261212T061021Z` ([cross_source_summary.json](file:///c:/Projects/aion-data-engineering/data/bundles/osv_ghsa_20261212T061021Z/cross_source_summary.json))

---

## 1. Executive Summary

This technical audit examined the actual acquisition scripts, raw snapshots, manifests, parsers, normalizers, license mappings, freshness checks, validation outputs, and cross-source identity code in `c:\Projects\aion-data-engineering`.

**What is genuinely verified and working:**
- Both raw datasets are preserved immutably on local disk: **2** OSV raw files (`all.zip` = `3,333,640,271` bytes containing **2,670,858** JSON records; `modified_id.csv` = `177,791,325` bytes with **3,106,652** rows) and **423,819** committed GHSA files (**423,809** JSON advisories: `38,554` `github-reviewed`, `385,255` `unreviewed`; plus `10` repository/workflow files).
- Full SHA-256 integrity verification (`PASS` in [checksum_verification.json](file:///c:/Projects/aion-data-engineering/manifests/checksum_verification.json)) and end-to-end Zstandard stream validation ([output_validation.json](file:///c:/Projects/aion-data-engineering/reports/output_validation.json)) confirm all **2,670,858** normalized OSV records and **423,809** normalized GHSA records parse and decompress cleanly.
- Windows Defender quarantined/blocked working-tree reads on 1 GHSA advisory containing a PHP webshell PoC (`GHSA-88xg-v53p-fpvf.json`); the parser recovered exact raw bytes from the pinned Git commit object (`git cat-file --batch`) without disabling Defender or executing any PoC.

**Critical defects discovered during this audit (and corrected/documented):**
1. **Cross-source summary & bucket mismatch (`cross_source_identity.py`):** Previously reported `1,959,744` uncertain candidate matches and `171,803` confirmed explicit alias overlaps, which **did not reconcile** with the emitted `.jsonl.zst` line counts (`1,957,969` and `173,578`) due to `1,775` multi-target fanout records and `782` withdrawn-status-conflicting records. Worse, it conflated directed `upstream` links, `related` links, and multi-target alias fanout into one `"uncertain"` bucket. Fixed in this audit by separating outputs into **5 distinct relationship files** with `100%` line-count reconciliation.
2. **OSV freshness delta baseline bug (`check_freshness.py`):** Previously compared remote `modified_id.csv` against local `modified_csv_latest_entry` (`21:01:09Z`), reporting `0` modified entries even when `all.zip` (`Last-Modified: 20:19:26Z`) was stale. Fixed to report deltas from both `all.zip`'s timestamp (`6,894` entries) and `modified_id.csv` (`6,581` entries).
3. **Missing R01 version-range evaluation (`version_ranges.py`):** The normalized pipeline previously passed `ranges` and `versions` through without structural validation or version comparison. Added a pure OSV-schema `version_ranges.py` module (SemVer + PyPI PEP 440, explicit `MATCH` / `NO_MATCH` / `UNKNOWN` / `INVALID_RANGE` / `UNSUPPORTED_RANGE` states, avoiding naive string sorting) without adding any out-of-scope repository scanner.
4. **Remaining open constraints:** Non-SemVer/non-PyPI ecosystem comparators (`Debian`, `Alpine`, `RPM`, `Maven`, `NuGet`, `GIT`), `CC-BY-NC-ND-4.0` (`1,562,602` Chainguard records) + `UNVERIFIED` (`65,372` records) redistribution governance, `--finalize-existing` timestamp preservation in `acquire_ghsa.py`, and heuristic rejected/disputed text markers (`mentions_rejected_marker`).

**Final Decision:** **READY AFTER SPECIFIC CORRECTIONS** (see Section 17).

---

## 2. Existing Architecture and Actual Pipeline Flow

```
External Sources
 ├── OSV GCS: all.zip + modified_id.csv
 │     └─► src/acquisition/acquire_osv.py ──► data/raw/osv/snapshots/20261211T202925Z/
 │                                           └─► manifests/osv_20261211T202925Z.manifest.json
 └── GHSA Git: github/advisory-database.git (HEAD c1b9e574eec9)
       └─► src/acquisition/acquire_ghsa.py ──► data/raw/ghsa/snapshots/20261211T202935Z/
                                             └─► manifests/ghsa_20261211T202935Z.manifest.json + *.files.jsonl.zst

Parsing & Normalization
 ├── src/parsers/osv_parser.py ──► src/normalization/normalize_osv.py
 │     ├─► data/normalized/osv/<snap>/records.jsonl.zst (2,670,858) + identity_index.jsonl.zst
 │     └─► data/quarantine/osv/<snap>/quarantined.jsonl (0)
 └── src/parsers/ghsa_parser.py ──► src/normalization/normalize_ghsa.py
       ├─► data/normalized/ghsa/<snap>/records.jsonl.zst (423,809)
       └─► data/quarantine/ghsa/<snap>/quarantined.jsonl (0)

Cross-Source Assessment & Validation
 ├── src/entity_resolution/cross_source_identity.py ──► data/bundles/osv_ghsa_20261212T061021Z/
 ├── src/validation/verify_manifest.py ──► manifests/checksum_verification.json
 ├── src/validation/validate_outputs.py ──► reports/output_validation.json
 ├── src/acquisition/check_freshness.py ──► reports/freshness_check.json
 └── src/validation/generate_report.py ──► reports/batch1_report.{json,md}
```

Orchestration is defined in [run_batch1.py](file:///c:/Projects/aion-data-engineering/src/pipeline/run_batch1.py) and [common.py](file:///c:/Projects/aion-data-engineering/src/acquisition/common.py).

---

## 3. OSV Acquisition, Schema, Version Ranges, and Relationships (Part A)

### A1. Acquisition Audit
- **Official endpoints used** ([sources.json](file:///c:/Projects/aion-data-engineering/config/sources.json), [acquire_osv.py](file:///c:/Projects/aion-data-engineering/src/acquisition/acquire_osv.py)):
  - `https://storage.googleapis.com/osv-vulnerabilities/all.zip`
  - `https://storage.googleapis.com/osv-vulnerabilities/modified_id.csv`
  - Docs: `https://google.github.io/osv.dev/data/`
- **What `all.zip` contains & verified layout:** Inspecting the zip central directory (`inspect_osv_zip_central_directory`) across all **2,670,858** entries proves that **in the top-level `all.zip`, 100% of `.json` entries sit at archive root (`<ID>.json`, e.g. `ALBA-2019:0973.json`, `CGA-2222-3fqf-h4px.json`, `GHSA-2223-f22x-24cq.json`)**, NOT in `<ECOSYSTEM>/<ID>.json` subdirectories. Per-ecosystem subdirectories exist in the GCS bucket (`gs://osv-vulnerabilities/<ECOSYSTEM>/all.zip`) and in `modified_id.csv` (`<ECOSYSTEM>/<ID>`), whereas the global `all.zip` deduplicates multi-ecosystem advisories into one root JSON file per advisory `id` (`16,938,521,621` bytes declared uncompressed).
- **What `modified_id.csv` contains:** Reverse-chronological CSV (`<ISO_8601_UTC>,<ECOSYSTEM_DIR>/<ID>`) acting as an **incremental modification index**, NOT a historical archive of record payloads. Our snapshot's `modified_id.csv` has **3,106,652 rows** covering **2,670,948 unique IDs** across **49 ecosystem prefixes** (including `[EMPTY]` = `28,368` and `GIT` = `131,694`). Rows exceed JSON files (`3,106,652` vs `2,670,858`) primarily because an advisory affecting multiple ecosystems appears once per ecosystem in `modified_id.csv` (`dup_pairs = 0`). Additionally, **90 IDs** (e.g., `CLSA-2026-1796978448`) exist in `modified_id.csv` and NOT in `all.zip` (`in_zip_not_csv = 0`), caused by the **44-minute acquisition skew** between `all.zip` (`20:19:26 GMT`) and `modified_id.csv` (`21:03:39 GMT`).
- **Active vs. withdrawn records:** `all.zip` includes both (`2,510,396` active, `160,462` withdrawn).
- **Download safety & preservation:** `download_file_resumable()` writes to `.part`, uses HTTP `Range` resume, checks `x-goog-generation` changes mid-stream (restarting if upstream changes), verifies exact `Content-Length`, checks GCS `x-goog-hash` MD5, computes SHA-256, and atomically replaces the target. Raw `all.zip` is never modified or unpacked onto disk.

### A2. OSV Record Structure Audit
Verified against the [OSV Schema](https://ossf.github.io/osv-schema/) and a 10% sample + full-scan of `all.zip`:
- **Required fields (`id`, `modified`):** Both are validated in [normalize_osv.py](file:///c:/Projects/aion-data-engineering/src/normalization/normalize_osv.py); missing/unparseable `modified` or filename-vs-`id` mismatch triggers quarantine.
- **Optional fields (`schema_version`, `published`, `withdrawn`, `aliases`, `upstream`, `related`, `summary`, `details`, `affected`, `severity`, `references`, `credits`, `database_specific`):** Preserved without fabrication when absent (`None` or `[]`). Note that OSV `all.zip` spans schema versions `1.7.3` through `1.9.3` (1,687,524 records on `1.9.2`), and nanosecond timestamps (e.g. `2026-12-10T19:45:07.728440719Z`) are truncated to microsecond UTC in `modified_utc` while **preserving the exact nanosecond string in `modified_original`**.
- **Key conceptual distinctions:**
  1. **Vulnerability identifier vs. advisory identifier:** `CVE-2021-44228` identifies a vulnerability class/instance; `GHSA-jfh8-c2jp-5v3q`, `PYSEC-2021-1`, `RHSA-2021:5140` identify specific *advisories* issued by curation authorities (one CVE can have multiple advisories; one advisory like `CLSA-2020-1605798462` can bundle 65+ upstream CVEs).
  2. **Affected package vs. product:** OSV `affected[].package` names a package-manager artifact (`ecosystem` + `name` + optional `purl`), whereas a vendor product (e.g., an appliance or CPE-identified server) may bundle many packages or lack a package ecosystem altogether (`CVE-1999-0199` has `affected: []`).
  3. **Package ecosystem vs. Package URL (`purl`):** `ecosystem` is OSV's ecosystem string (possibly version-qualified like `Alpine:v3.17`, which `normalize_ecosystem` splits into `Alpine` + qualifier `v3.17`), whereas `purl` (`pkg:pypi/jinja2@3.1.4`) is an optional standardized URI per the Package URL spec (`affected[].package.purl`).
  4. **Explicit `versions` vs. `ranges`:** `versions` is an explicit enumerated list of affected version strings (`affected` had `449,646` with both `ranges`+`versions`, `496,405` `ranges`-only, `3,495` `versions`-only, `876` neither in a 10% sample of `all.zip`). `ranges` defines continuous intervals over `SEMVER`, `ECOSYSTEM`, or `GIT`.
  5. **Events (`introduced`, `fixed`, `last_affected`, `limit`):** `introduced` is inclusive start (`"0"` = all prior versions); `fixed` is exclusive upper bound (first safe version); `last_affected` is inclusive upper bound; `limit` caps open-ended ranges (primarily `GIT`). In our 10% sample (`955,259` ranges), `385,128` (~40.3%) were open-ended (no `fixed`, `last_affected`, or `limit`).
  6. **Timestamps:** `published` (first published by source), `modified` (last updated by source), `withdrawn` (retraction timestamp), vs. `retrieval_started_utc` / `retrieval_completed_utc` (when AION acquired the snapshot). Our pipeline keeps retrieval timestamps in manifests separate from record-level source timestamps.

### A3. Version-Range Interpretation (R01)
- **Prior state (defect):** `normalize_osv.py` and `normalize_ghsa.py` stored `ranges` and `versions` verbatim with zero range validation or evaluation capability.
- **Audit of `all.zip` 10% sample (`955,259` ranges):** `ECOSYSTEM`: `914,517`, `SEMVER`: `25,687`, `GIT`: `15,055`; events: `introduced`: `961,071`, `fixed`: `587,668`, `last_affected`: `7,555`, `limit`: `1,592`.
- **Correction implemented:** Added [version_ranges.py](file:///c:/Projects/aion-data-engineering/src/normalization/version_ranges.py) implementing:
  - SemVer 2.0.0 numeric + prerelease ordering (`SemVerKey`) for `SEMVER` and SemVer-governed ecosystems (`npm`, `crates.io`, `Go`, `Hex`, `Pub`, `SwiftURL`).
  - PEP 440 (`packaging.version.Version`) ordering for `PyPI`.
  - Strict epistemic states: `MATCH`, `NO_MATCH`, `UNKNOWN`, `INVALID_RANGE`, `UNSUPPORTED_RANGE`.
  - **Verified test results on real snapshot records & edge cases:**
    - `"2.10.0"` vs `fixed: "2.9.0"` -> `NO_MATCH` (avoiding lexicographical `"2.10" < "2.9"` bug).
    - `GHSA-229r-pqp6-8w6g` (`versions: ["0.7.246"]`): `"0.7.246"` -> `MATCH`, `"0.7.247"` -> `NO_MATCH`.
    - `CGA-2222-3fqf-h4px` (`Chainguard` APK `6.18.64-r0`) -> `UNSUPPORTED_RANGE` (never falsely `NO_MATCH`).
    - `MAL-2021-1` (open-ended `introduced: "0"`) -> `MATCH` for `"0.0.1"` and `"2.10.0"`.
    - `GIT` ranges -> `UNSUPPORTED_RANGE`; missing/unparseable version -> `UNKNOWN`; empty/malformed events -> `INVALID_RANGE`.

### A4. OSV Relationships (`aliases`, `upstream`, `related`)
Per the OSV Schema:
- `aliases`: Symmetric/transitive alternative IDs for the **same** vulnerability.
- `upstream`: **Directional** (`downstream_advisory -> upstream_vulnerability`) referencing upstream flaws fixed/bundled by a downstream distro/image advisory (e.g., `CLSA-2020-1605798462` bundles 65+ upstream CVEs; `CGA-*` bundles CVEs/GHSAs).
- `related`: Associated/similar vulnerabilities that are **not** the same vulnerability.
**Audit finding:** The original `cross_source_identity.py` conflated `upstream`, `related`, and multi-target `aliases` into `"uncertain_candidate_matches"` (`1,959,744`) and dropped directionality. Corrected in Section 13.

---

## 4. GHSA Acquisition, Schema, and Edge Cases (Part B)

### B1. GitHub Advisory Database Audit
- **What it is:** GitHub's public advisory repository (`https://github.com/github/advisory-database`) formatted in OSV JSON (`schema_version: "1.4.0"` across all `423,809` files).
- **Important architectural finding verified via GitHub REST API:** `github/advisory-database` (the Git repository) is **NOT** a complete mirror of `GET /advisories`! Specifically:
  - `type: malware` advisories (e.g., `GHSA-7pwq-f4pq-78gm`, returning `200 OK` on `/advisories/GHSA-7pwq-f4pq-78gm`) are **excluded from the Git repo**, accounting for `36,678` `MAL-*` -> `GHSA-*` missing aliases.
  - Even some `type: reviewed` API advisories (`GHSA-jwvw-v7c5-m82h`, `GHSA-xq62-62c9-22mg`, `GHSA-2xcm-h7vv-g8m9`) return `200 OK` via REST API and appear in OSV `all.zip`, yet are absent from `github/advisory-database` at commit `c1b9e574eec9`.
- **Repository layout & pinned commit:**
  - Advisories live under `advisories/github-reviewed/<YYYY>/<MM>/<GHSA-ID>/<GHSA-ID>.json` (`38,554` files) and `advisories/unreviewed/<YYYY>/<MM>/<GHSA-ID>/<GHSA-ID>.json` (`385,255` files).
  - Pinned commit: `c1b9e574eec90735d821b937473849306d4df6f8` (`2026-12-11T18:36:51Z`, `"Advisory Database Sync"`).
  - Shallow clone (`--depth 1`) preserves the exact snapshot state at `HEAD` and supports future `git ls-remote` staleness detection, **but cannot run `git diff <old> <new>` locally across historical commits** unless depth is deepened (`git fetch --unshallow` or fetching commit range).
- **`LICENSE.md` scope:** Specifies **CC-BY-4.0** for the repository compilation; `README.md` notes advisories originate from GitHub, NVD, npm, FriendsOfPHP, Go, PyPA, RubySec, RustSec, and community PRs, so upstream attribution/terms may still apply.

### B2. GHSA Native REST Representation vs. Repository OSV Format
| Native GitHub REST API (`GET /advisories/{id}`) | Repo OSV JSON (`advisories/**/*.json`) | Normalization Preservation |
|---|---|---|
| `ghsa_id` | `id` | Preserved (`source_record_id`) |
| `cve_id` | `aliases` (`CVE-*`) | Preserved (`identifiers.cves`, `raw_aliases`); `4,847` have none |
| `summary`, `description` | `summary`, `details` | Preserved (`38,601` have `summary`, `423,809` have `details`) |
| `severity` (`low`/`medium`/`high`/`critical`) | `database_specific.severity` | Preserved (`database_specific_severity`; `410,356` populated) |
| `cvss` (`vector_string`, `score`) | `severity[]` (`CVSS_V3`/`CVSS_V4`) | Preserved (`306,914` populated; `42,342` have both v3 & v4; repo omits numeric base score) |
| `cwes` (`cwe_id`, `name`) | `database_specific.cwe_ids` | Preserved as ID list (`333,749` populated; `23,695` multi-CWE; repo omits CWE names) |
| `vulnerabilities[]` (`package`, `vulnerable_version_range`, `first_patched_version`) | `affected[]` (`package`, `ranges`, `versions`) | Preserved; `unreviewed` advisories almost always have `affected: []` (only `3` had non-empty `affected`) |
| `published_at`, `updated_at`, `withdrawn_at` | `published`, `modified`, `withdrawn` | Preserved (`published_utc`, `modified_utc`, `withdrawn_utc`) |
| `github_reviewed_at`, `nvd_published_at`, `type` | `database_specific.{github_reviewed, github_reviewed_at, nvd_published_at}` + path bucket | Preserved (`review_status`, `github_reviewed`, timestamps) |

### B3. Reviewed vs. Unreviewed Advisories
Per GitHub Docs, **github-reviewed** advisories (`38,554`) are curated by GitHub/trusted ecosystem DBs with structured `affected[]` package names and version ranges and **drive Dependabot alerts**. **Unreviewed** advisories (`385,255`) are auto-ingested from NVD, lack package/ecosystem mapping (`385,252` have `affected: []`), and **do not trigger Dependabot alerts**. Our normalizer preserves both `review_status` (`"github-reviewed"` vs `"unreviewed"`) and `github_reviewed` boolean, and exposes `review_status` in cross-source outputs so downstream consumers never treat unreviewed NVD mirrors as curated package advisories.

### B4. Withdrawals, Rejected CVEs, Disputed Records & Disappearance
- **Withdrawn:** `1,324` GHSA (`1,323` reviewed, `1` unreviewed) and `160,462` OSV records carry an explicit `withdrawn` timestamp (`status = "withdrawn"`). All are preserved, never dropped.
- **Rejected & Disputed:** Detected heuristically via `mentions_rejected_marker` (`6,420` GHSA, `916` OSV) and `mentions_disputed_marker` (`772` GHSA, `212` OSV). **Audit caveat:** GHSA `unreviewed` records like `GHSA-fghm-67rm-fvph` and `GHSA-242g-8ghj-chq6` carry `** REJECT ** DO NOT USE THIS CANDIDATE NUMBER` in `details` while `status` remains `"active"` (no `withdrawn` field); meanwhile, prose mentions like `"rejected connections"` in `CVE-2003-0211` show why substring heuristics must remain informational flags rather than authoritative status overrides.
- **Missing records across snapshots:** A file disappearing between snapshot $t_1$ and $t_2$ is **not** marked withdrawn; disappearance can reflect repository deletion, file reorganization, malware removal (`type: malware`), or incomplete clone/acquisition. Historical snapshots remain immutable.

---

## 5. How Vulnerability Data Connects to a Real GitHub Repository (Part C & C1)

### End-to-End Connection Workflow (Concrete Example)
Suppose a Python service repository on GitHub uses `requests` and `urllib3`:
1. **Repository contains a dependency:** `pyproject.toml` declares `"requests>=2.28"`, and `poetry.lock` (or `requirements.txt` pinned via `pip-compile`) pins `urllib3==1.26.15` (transitive dependency of `requests`).
2. **Scanner discovers package & version:** A repository/SCA scanner parses `poetry.lock` and extracts `(ecosystem="PyPI", name="urllib3", version="1.26.15", file="poetry.lock", line=412, relationship="transitive")`.
3. **Ecosystem mapping:** Mapped to canonical OSV coordinates (`ecosystem="PyPI"`, `name="urllib3"`) or `pkg:pypi/urllib3@1.26.15`.
4. **OSV/GHSA query:** Advisory records matching `PyPI` / `urllib3` (e.g., `GHSA-g4mx-q9vg-27p4` / `PYSEC-2023-212` for `CVE-2023-45803`) are retrieved.
5. **Version-range evaluation (R01):** Range `[{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.26.17"}]}]` is evaluated using PEP 440 ordering -> `1.26.15` returns **`MATCH`**.
6. **Link to repository evidence (R02):** Advisory evidence is attached to `poetry.lock` (and dependency path `requests -> urllib3`).
7. **Distinguish exposure vs. exploitability:** AION reports **potential repository exposure** (vulnerable version declared/locked in `poetry.lock`), while explicitly noting **unknown runtime reachability/exploitability** unless static call-graph/runtime evidence exists.

**What OSV/GHSA provide vs. cannot establish:** OSV/GHSA provide steps 4–5 (advisory metadata, aliases, CWEs, affected package ranges). They **cannot** establish steps 1–3 or 6–8: they do not know what files, packages, lockfiles, build configurations, or reachable code paths exist in any given repository.

### C1. Repository Manifests, Lockfiles, and Dependency Truth
In dependency engineering, **"requirement files"** refers to package dependency manifests (such as Python's `requirements.txt`), **not** natural-language software requirement specs or READMEs.

| File | Ecosystem | Role & Direct vs. Transitive | Resolved Exact Versions? |
|---|---|---|---|
| `requirements.txt` | Python (`pip`) | Mixed: may list loose direct deps (`flask>=2.0`) OR pinned freeze output (`pip freeze` / `pip-compile`) including transitives | Only if pinned (`==`); ranges (`>=`) remain unresolved |
| `pyproject.toml` | Python (PEP 621 / Poetry / PDM / Hatch) | Manifest declaring direct dependencies & constraints | No (requires `poetry.lock`, `pdm.lock`, `uv.lock`) |
| `Pipfile` / `Pipfile.lock` | Python (`pipenv`) | `Pipfile` = direct constraints; `Pipfile.lock` = full resolved dependency graph + hashes | `Pipfile`: No; `Pipfile.lock`: **Yes** |
| `package.json` | JS/TS (`npm`/`yarn`/`pnpm`) | Manifest declaring direct `dependencies`, `devDependencies`, semver ranges (`^`, `~`) | No (ranges only) |
| `package-lock.json` / `yarn.lock` / `pnpm-lock.yaml` | JS/TS | Lockfiles recording full resolved direct + transitive tree, exact versions, integrity hashes | **Yes** |
| `pom.xml` | Java (`Maven`) | Build/manifest declaring direct dependencies (versions may come from `<parent>`, BOMs, or properties) | Partially (direct props resolved; full tree needs Maven resolution/build) |
| `build.gradle` / `build.gradle.kts` | Java/Kotlin (`Gradle`) | Dynamic build script declaring dependencies (Groovy/Kotlin code) | No (needs `gradle.lockfile` or build evaluation) |
| `Cargo.toml` / `Cargo.lock` | Rust (`Cargo`) | `Cargo.toml` = direct constraints; `Cargo.lock` = exact resolved direct + transitive graph | `Cargo.toml`: No; `Cargo.lock`: **Yes** |
| `go.mod` / `go.sum` | Go (`Go modules`) | `go.mod` = direct & indirect (`// indirect`) module versions (MVS); `go.sum` = cryptographic checksums (includes historical module versions) | `go.mod`: **Yes** (selected versions); `go.sum` is checksums, not active tree |
| `Gemfile` / `Gemfile.lock` | Ruby (`Bundler`) | `Gemfile` = direct constraints; `Gemfile.lock` = exact direct + transitive specs | `Gemfile`: No; `Gemfile.lock`: **Yes** |
| `composer.json` / `composer.lock` | PHP (`Composer`) | `composer.json` = direct constraints; `composer.lock` = exact resolved direct + transitive packages | `composer.json`: No; `composer.lock`: **Yes** |

- **Declared vs. Resolved vs. Installed vs. Runtime-used:**
  1. *Declared:* Constraint written in manifest (`requests>=2.28`).
  2. *Resolved:* Concrete version chosen by solver and recorded in lockfile (`urllib3==1.26.15`).
  3. *Installed:* Artifacts present in environment/container (`site-packages/`, `node_modules/`), which may differ if lockfiles are stale or `pip install` ran without lockfile.
  4. *Runtime-used:* Code/functions actually imported and executed in production under real inputs.
- **Why missing `requirements.txt` != dependency-free:** Projects may use `pyproject.toml`, `setup.py`, `setup.cfg`, `environment.yml`, Dockerfiles, vendored `vendor/`/`third_party/` copies, Git submodules, C/C++ system libraries, or dynamically downloaded runtime packages.

---

## 6. Software Bill of Materials (SBOM) (Part C2)

An **SBOM** is a formal, machine-readable inventory of software components, versions, suppliers, cryptographic hashes, licenses, and dependency relationships (`dependsOn`, `CONTAINS`, `DEPENDS_ON`) for a software artifact or build.
- **Primary Standards:**
  - **SPDX (ISO/IEC 5962:2021; SPDX 3.0+):** Models components, packages, files, and—starting in **SPDX 3.0 Security Profile**—decouples static software elements from dynamic `Vulnerability` elements using `hasAssociatedVulnerability` and VEX-aligned `VulnAssessmentRelationship` (`affected`, `notAffected`, `underInvestigation`).
  - **OWASP CycloneDX (ECMA-424; v1.5/v1.6):** Purpose-built security BOM supporting JSON/XML/Protobuf, component `purl`s, hierarchical `dependencies` graphs (`dependsOn`), embedded `vulnerabilities`, and VEX/SaaSBOM/CBOM profiles.
- **SBOM vs. Lockfile vs. Vulnerability DB:** A lockfile is an ecosystem-specific solver output; an SBOM is a standardized, cross-ecosystem inventory (often enriched with hashes, suppliers, build-time resolution, OS/container packages, and transitive graph edges). Neither an SBOM nor a lockfile contains vulnerability intelligence (that comes from OSV/GHSA), and **an SBOM never proves runtime reachability or exploitability**—only component presence.

---

## 7. Cryptography Bill of Materials (CBOM) (Part C3)

"CBOM" unambiguously refers to **Cryptography Bill of Materials** (standardized natively in **OWASP CycloneDX 1.6 / ECMA-424**, `cryptoProperties`).
- **What it inventories:**
  1. Cryptographic **algorithms** (e.g., `AES-256-GCM`, `RSA-2048`, `SHA-1`, `ECDSA P-256`) and modes/padding/key sizes.
  2. **Certificates & keys** (X.509 certificates, issuers, expiry, key storage).
  3. **Protocols & cipher suites** (`TLS 1.2/1.3`, `SSH`).
  4. **Related cryptographic implementation assets** (libraries/providers linked via `dependsOn` and `provides`).
- **Cybersecurity & PQC relevance:** Enables crypto-agility audits, weak-cipher detection, expiring-certificate tracking, and **Post-Quantum Cryptography (PQC)** migration planning (identifying quantum-vulnerable RSA/ECC before transitioning to NIST PQC standards).
- **Relevance to Batch 1:** OSV and GHSA are **vulnerability advisory databases, NOT CBOM datasets** (though some advisories reference cryptographic CWEs like CWE-327). CBOM scanning is a distinct future capability outside Batch 1.

---

## 8. Why a Scanner Is Needed & GitHub Built-In Security Comparison (Parts C4 & C5)

### Scanner Capabilities vs. R01–R05 Scope
1. *Manifest & lockfile discovery* -> **Required (R02/R03)**
2. *Package identification (name/ecosystem/purl)* -> **Required (R01/R02)**
3. *Direct dependency discovery* -> **Required (R03)**
4. *Transitive dependency resolution* -> **Required (R03)**
5. *Version extraction* -> **Required (R01)**
6. *SBOM generation (SPDX/CycloneDX)* -> **Supporting artifact for R01–R03**
7. *Vulnerability DB matching* -> **Required (R01)**
8. *Secret scanning* -> Separate capability (not R01–R05)
9. *Static analysis (SAST)* -> Separate capability (only relevant beyond R01–R05 if reachability is added later)
10. *Container & infrastructure scanning (IaC/OS packages)* -> Separate/future capability unless scanning container images

**Why OSV/GHSA alone cannot scan a repo:** Vulnerability databases index *advisories*, not repository files. They have no visibility into a repository's manifests, lockfiles, vendored directories, or build outputs. **Scanner limitations** remain important: missing manifests, unpinned ranges without lockfiles, unsupported ecosystems, vendored C/C++ copies (`third_party/`), dynamic runtime installs (`curl | sh`, `importlib`), generated dependencies, unavailable build toolchains, misidentified packages, and false positives/negatives.

### Evaluation of Established Tools (Official Docs)
- **Google OSV-Scanner (`osv-scanner` + OSV-Scalibr):** Lightweight SCA scanner natively querying OSV schema/data (or offline OSV dumps), supporting lockfiles, SBOMs (SPDX/CycloneDX), git commit matching, and guided remediation. *Best fit for AION's OSV+GHSA ecosystem alignment.*
- **Anchore Syft & Grype:** **Syft** generates high-fidelity SBOMs (manifests, binaries, JAR/WAR archives, OS packages); **Grype** matches SBOMs/images against vulnerability feeds enriched with distro feeds, EPSS, and CISA KEV. *Strongest separation between SBOM generation (Syft) and vulnerability matching (Grype).*
- **Aqua Trivy:** All-in-one scanner covering SCA, OS packages, container images, IaC misconfigurations, secrets, licenses, and SBOM/KBOM generation/ingestion.
- **Recommendation for future AION integration (not implemented here):** Use **Syft** (or OSV-Scalibr) to generate normalized CycloneDX/SPDX SBOMs with file/lockfile provenance (satisfying R02/R03) and match against AION's own local normalized OSV+GHSA intelligence + version-range engine (satisfying R01/R04/R05) rather than outsourcing truth to an opaque third-party SaaS API.

### C5. "GitHub already shows security advisories, so why do we need our own scanner?"
GitHub provides **Dependency graph**, **Dependabot alerts**, **Dependency review**, and the **Dependency Submission API**, backed by the **reviewed** subset of the GitHub Advisory Database. However:
1. **Unreviewed advisories (`385,255` records in GHSA) do not trigger Dependabot alerts.**
2. **Configuration & permissions:** Dependency graph / Dependabot alerts may be disabled, unsupported on non-GitHub hosts/air-gapped mirrors, or inaccessible without repo admin/security permissions.
3. **Ecosystem & resolution gaps:** Static manifest parsing cannot resolve dynamic build-time dependencies unless lockfiles exist or CI runs the Dependency Submission API; vendored binaries and many OS/C/C++ packages are missed.
4. **No cross-source provenance or OSV-only feeds:** GitHub alerts do not incorporate non-GHSA OSV feeds (`MAL-*`, `PYSEC-*`, `RUSTSEC-*` un-mirrored deltas, `CGA-*`, `DEBIAN-*`, `UBUNTU-*`) or AION's unified cross-source audit trail, nor do Dependabot alerts prove runtime reachability/exploitability.

---

## 9. R01–R05 Requirements Evidence Mapping (Part D)

| Req | Evidence Needed | What OSV Provides | What GHSA Provides | What a Repository Scanner Provides | What Remains Unknown | Final Decision Owner |
|---|---|---|---|---|---|---|
| **R01** Exact version matching | Canonical package ID, exact resolved version, parsed OSV range/events | `affected[].package`, `ranges` (`SEMVER`/`ECOSYSTEM`/`GIT`), `versions` | `affected[]` on `38,554` reviewed records (absent on `385,252` unreviewed) | Exact resolved/installed package version & ecosystem (`purl`) | `UNSUPPORTED_RANGE` schemes (`GIT`, Debian/APK without native comparator), unpinned manifests | AION R01 Version-Range Evaluator (`MATCH`/`NO_MATCH`/`UNKNOWN`/`INVALID_RANGE`/`UNSUPPORTED_RANGE`) |
| **R02** Link vulnerable version to repo evidence | File path, manifest/lockfile provenance, dependency path | None (external intelligence only) | None (external intelligence only) | Manifest/lockfile path, line/node, hash, commit SHA scanned | Undetected vendored/dynamic/runtime-fetched code | Repository Scanner + AION Evidence Linker |
| **R03** Direct & transitive dependency analysis | Full resolved dependency graph edges (`dependsOn`) | None | None | Lockfile/SBOM graph separating direct vs. transitive packages | Transitives if only unpinned manifest (`package.json` without lockfile) exists | Repository Scanner / SBOM Generator |
| **R04** Preserve official CWE classifications | Source-asserted CWE IDs with provenance | `database_specific.cwe_ids` (subset of feeds, e.g., `GHSA-*`, `OSEC-*`) | `database_specific.cwe_ids` on `333,749` records (`23,695` multi-CWE; `90,060` empty) | None (unless SAST) | CWEs for the `90,060` empty GHSA records & OSV records lacking CWEs (future NVD/CWE batch) | AION Provenance-Preserving Store (retains conflicting CWEs per source) |
| **R05** No unsupported ATT&CK associations | Explicit documented CVE/advisory -> ATT&CK mapping evidence | None (no native ATT&CK field) | None (no native ATT&CK field) | None | Adversary TTPs; CVSS/CWE/URLs do **not** establish ATT&CK techniques | AION Policy Gate (forbids inferred ATT&CK without verified mapping evidence) |

**Critical distinction:** Satisfying R01–R03 establishes **potential repository exposure** (a vulnerable version exists in declared/locked dependencies), **never runtime exploitability** (which requires reachability, configuration, privilege/input conditions, and execution context).

---

## 10. Cross-Source Identity Audit (Part E)

### Audit of Prior Counts (`osv_ghsa_20261211T214624Z`) vs. Corrected Counts (`osv_ghsa_20261212T061021Z`)
Inspecting the prior `cross_source_identity.py` and verifying actual `.jsonl.zst` lines uncovered concrete accounting & classification defects:
- **Prior reported totals:** `confirmed_same_ghsa_id_matches: 38,557`, `confirmed_explicit_alias_overlaps: 171,803`, `uncertain_candidate_matches: 1,959,744`, `conflicts_logged: 57,528`.
- **Actual prior file line counts:** `direct_alias_overlaps.jsonl.zst` had **173,578** lines (`126,653` `confirmed_explicit_cve_alias` + `44,368` `confirmed_explicit_ghsa_alias` + `2,557` `uncertain_multi_or_status_conflict`), while `uncertain_candidate_matches.jsonl.zst` had **1,957,969** lines!
  - **Root causes:** (1) `1,775` multi-target fanout records were counted in `uncertain_candidate_matches` (`1,957,969 + 1,775 = 1,959,744`) while written to `direct_alias_overlaps.jsonl.zst`. (2) `782` 1:1 alias records with a withdrawn-status conflict (`2,557 - 1,775 = 782`) were tagged `"uncertain_multi_or_status_conflict"` in the JSONL yet erroneously counted in `confirmed_explicit_alias_overlaps` (`171,021 + 782 = 171,803`). (3) `upstream` links, `related` links, and multi-target aliases were combined into one bucket without directionality. (4) `continue` skipped `upstream`/`related` extraction whenever `aliases` matched.

**Post-fix verified & 100% line-reconciled counts ([cross_source_summary.json](file:///c:/Projects/aion-data-engineering/data/bundles/osv_ghsa_20261212T061021Z/cross_source_summary.json)):**
- **`confirmed_same_ghsa_id.jsonl.zst`: `38,557` lines** (`38,554` `github-reviewed` + `3` `unreviewed` `GHSA-*` records present in both sources; `0` `github-reviewed` missing from OSV; `385,252` `unreviewed` GHSA records absent as `GHSA-*` in OSV).
- **`explicit_alias_relationships.jsonl.zst`: `171,021` lines** (`126,653` `explicit_shared_cve_alias` + `44,368` `explicit_ghsa_alias`; clean 1:1 non-status-conflicting assertions).
- **`directed_upstream_relationships.jsonl.zst`: `1,913,816` lines** (strictly directional `downstream_osv_id -> upstream_targets`, `is_identity_match: false`; dominated by `CGA` `1,344,679`, `MINI` `176,105`, `UBUNTU` `66,639`, `DEBIAN` `64,586`, `CLSA` `32,383`).
- **`related_relationships.jsonl.zst`: `85,817` lines** (`is_identity_match: false`; includes `269` records previously masked by `continue`).
- **`unresolved_or_conflicting_candidates.jsonl.zst`: `2,557` lines** (`1,775` multi-CVE/multi-GHSA fanout + `896` total `withdrawn_status_conflict` occurrences across `782` 1:1 and `114` multi-target records).
- **`conflicts_and_anomalies.jsonl`: `57,528` events (`57,537` reason occurrences):**
  - `osv_alias_ghsa_missing_in_ghsa_repo`: `55,489` (`MAL`: `36,678` malware advisories excluded from git repo; `CVE`: `16,622`; `BIT`: `1,391`; etc.)
  - `cve_alias_mismatch` on identical `GHSA-*` ID: `1,127` (e.g. `GHSA-2223-f22x-24cq`)
  - `alias_overlap_withdrawn_status_mismatch`: `896` (e.g. `BIT-airflow-2025-54550` active vs `GHSA-q2hg-643c-gw8h` withdrawn)
  - `osv_ghsa_id_missing_in_ghsa_repo`: `16` (e.g. `GHSA-2xcm-h7vv-g8m9`, live in GitHub REST API yet absent from git repo)
  - `withdrawn_status_mismatch` / `ecosystem_set_mismatch` / `osv_imported_unreviewed_ghsa`: `3` each (e.g. `GHSA-6v9v-3f4c-cjgx`).

---

## 11. Snapshot, Freshness, Provenance, and Licensing Audit (Part F)

- **F1 Snapshots:** A snapshot in our pipeline is an immutable timestamped directory + manifest. However, **OSV `all.zip` (`20:19:26 GMT`) and `modified_id.csv` (`21:03:39 GMT`) are NOT an atomic single-instant state**: downloading sequentially introduced a 44-minute skew producing `90` IDs in `modified_id.csv` not yet in `all.zip`.
- **F2 Freshness:** `check_freshness.py` compares GCS `x-goog-generation`/`ETag` + `modified_id.csv` timestamps (OSV) and `git ls-remote` HEAD SHA (GHSA), never overwriting existing snapshots. **Bug fixed:** OSV delta scanning now uses `all_zip_last_modified_utc` (`2026-12-11T20:19:26Z`) in addition to `modified_csv_latest_entry` (`2026-12-11T21:01:09Z`), accurately reporting `6,894` modified entries since `all.zip` and `6,581` since `modified_id.csv` (`2026-12-12T06:10:34Z`).
- **F3 Checksums & Integrity:** SHA-256 proves byte-level integrity against bit-rot/tampering since acquisition (and GCS MD5 proves transfer fidelity). It does **not** prove factual correctness, non-staleness, or completeness.
- **F4 Licensing:** Public accessibility != unrestricted redistribution. OSV aggregates incompatible/restrictive licenses: **1,562,602 `CGA-*` records (`58.5%`) are `CC-BY-NC-ND-4.0` / Chainguard License for Commercial Scanners** (prohibiting commercial redistribution and derivatives), **92,316** are `CC-BY-SA-4.0` (share-alike), and **65,372** are **`UNVERIFIED`** (`CLSA`, `ROOT`, `MGASA`, `UVI`, `LSN`, `OSEC`, `CAN`, `V8`). **Therefore, the combined normalized OSV dataset CANNOT be safely redistributed as a whole** without filtering or per-source legal review; internal research/engineering use must retain upstream attribution and respect license boundaries.

---

## 12. Implementation Defects and Risks (Part G)

1. **Cross-source summary vs. JSONL line-count mismatch & relationship conflation** ([cross_source_identity.py](file:///c:/Projects/aion-data-engineering/src/entity_resolution/cross_source_identity.py)): `1,775` and `782` mismatches + conflation of `upstream`, `related`, and ambiguous aliases + dead regexes `GHSA_URL_RE`/`NVD_URL_RE`. *(Fixed in Section 13.)*
2. **OSV freshness delta baseline mismatch** ([check_freshness.py](file:///c:/Projects/aion-data-engineering/src/acquisition/check_freshness.py)): Reported `0` delta when `all.zip` was stale because cutoff used `modified_id.csv` instead of `all.zip` `Last-Modified`. *(Fixed in Section 13.)*
3. **Absent R01 version-range validation/evaluation:** Pipeline previously had zero version comparison or range validation. *(Fixed for SemVer & PyPI in [version_ranges.py](file:///c:/Projects/aion-data-engineering/src/normalization/version_ranges.py); non-SemVer/non-PyPI ecosystem comparators remain `UNSUPPORTED_RANGE`.)*
4. **GHSA `--finalize-existing` timestamp loss** ([acquire_ghsa.py](file:///c:/Projects/aion-data-engineering/src/acquisition/acquire_ghsa.py#L184-L186)): Overwrote `retrieval_started_utc` and `retrieval_completed_utc` with finalization time (`20:54:51Z`) instead of the actual clone window (`20:29:35Z`–`20:43:29Z`). *(Documented; low blast radius for future fresh runs which don't pass `--finalize-existing`, should be patched before re-using `--finalize-existing`.)*
5. **Heuristic rejected/disputed text matching** ([rules.py](file:///c:/Projects/aion-data-engineering/src/normalization/rules.py#L224-L230)): Substring checks (`rejected reason`, `disputed:`) are informational only and can trigger on prose (`mentions_rejected_marker` / `mentions_disputed_marker`); must never override `status`.
6. **Non-atomic OSV acquisition skew:** Sequential `all.zip` + `modified_id.csv` capture leaves a ~44-minute window where `modified_id.csv` is slightly ahead of `all.zip`.
7. **Concurrent `ZstdCompressor` context pitfall:** Fixed earlier in Batch 1 by using one `ZstdCompressor` instance per `stream_writer`.

---

## 13. Exact Corrections Applied During This Audit

1. **Separated cross-source outputs & reconciled counts** in [cross_source_identity.py](file:///c:/Projects/aion-data-engineering/src/entity_resolution/cross_source_identity.py) and [generate_report.py](file:///c:/Projects/aion-data-engineering/src/validation/generate_report.py); re-ran across full OSV + GHSA (`osv_ghsa_20261212T061021Z`). Verified exact `.jsonl.zst` / `.jsonl` line-count reconciliation: `38,557`, `171,021`, `1,913,816`, `85,817`, `2,557`, `57,528` (`match=True` on all 6 files).
2. **Fixed OSV freshness delta baseline** in [check_freshness.py](file:///c:/Projects/aion-data-engineering/src/acquisition/check_freshness.py); re-ran live check confirming `new_or_modified_entries_since_all_zip: 6894` and `new_or_modified_entries_since_modified_csv: 6581`.
3. **Added R01 OSV version-range evaluator & validator** in [version_ranges.py](file:///c:/Projects/aion-data-engineering/src/normalization/version_ranges.py) with focused tests in [test_version_ranges.py](file:///c:/Projects/aion-data-engineering/tests/test_version_ranges.py) and real-snapshot probes (`GHSA-229r-pqp6-8w6g`, `PYSEC-2005-1`, `CGA-2222-3fqf-h4px`, `MAL-2021-1`).
4. **Updated & passed all unit tests:** `python -m unittest discover -s tests -v` -> **21/21 passed** (`0.079s`). *(Note: 21 unit tests validate helper logic on synthetic/sample cases; full-dataset verification relies on full-stream validation + line-count reconciliation, not unit tests alone.)*

---

## 14. Outstanding Questions and Limitations

- **Ecosystem version comparators:** `Maven`, `NuGet`, `Packagist`, `RubyGems`, `Debian`, `Alpine`, `Ubuntu`, `Red Hat`/`RPM`, and `GIT` commit ranges currently return `UNSUPPORTED_RANGE` in `version_ranges.py` until ecosystem-specific comparators (e.g., `univers` / OSV-Scalibr semantics) are approved.
- **License governance:** Legal/project decision required on whether `CC-BY-NC-ND-4.0` (`CGA-*`) and `UNVERIFIED` (`CLSA`, `ROOT`, `MGASA`, etc.) records remain excluded from any future redistributed bundles.
- **GHSA `type: malware` & API-only advisories:** GitHub's Git repo omits `type: malware` advisories (`36,678` referenced by OSV `MAL-*`). Decide whether OSV `MAL-*` suffices or GHSA REST API ingestion is needed later.

---

## 15. OSV + GHSA Finalization Checklist

- [x] Raw OSV (`all.zip`, `modified_id.csv`) and GHSA (`github/advisory-database` at pinned SHA) acquired locally and preserved immutably.
- [x] SHA-256 checksums and Zstd stream readability verified (`PASS`).
- [x] OSV (`2,670,858`) and GHSA (`423,809`) parsed/normalized with `original_*` preservation and `reviewed`/`unreviewed` retained.
- [x] Cross-source identity outputs cleanly separated (`same_id`, `explicit_alias`, `directed_upstream`, `related`, `unresolved_or_conflicting`, `conflicts`) with 100% reconciled line counts.
- [x] Freshness delta accurately tracks `all.zip` `Last-Modified` vs `modified_id.csv`.
- [x] R01 SemVer + PEP 440 evaluator returns explicit `MATCH`/`NO_MATCH`/`UNKNOWN`/`INVALID_RANGE`/`UNSUPPORTED_RANGE`.
- [ ] Decide downstream license filtering policy for `CC-BY-NC-ND-4.0` (`CGA-*`) and `UNVERIFIED` OSV feeds.
- [ ] Add/integrate ecosystem-specific version comparators beyond SemVer/PyPI (or delegate R01 evaluation for `Debian`/`Alpine`/`RPM`/`Maven`/`GIT` to a dedicated comparator).
- [ ] Fix `acquire_ghsa.py --finalize-existing` timestamp preservation and tighten `mentions_rejected_marker` vs structured CVEListV5 state.

---

## 16. Official References (Part H)

- OSV Data Dumps & Licensing: https://google.github.io/osv.dev/data/
- OSV Schema Specification (`ranges`, `events`, `aliases`, `upstream`, `related`): https://ossf.github.io/osv-schema/
- OSV REST API (`/v1/query`, `/v1/querybatch`): https://google.github.io/osv.dev/api/
- GitHub Advisory Database Repository & `LICENSE.md`: https://github.com/github/advisory-database
- GitHub Global Security Advisories REST API: https://docs.github.com/en/rest/security-advisories/global-advisories
- GitHub Reviewed vs. Unreviewed Advisories: https://docs.github.com/en/code-security/security-advisories/working-with-global-security-advisories-from-the-github-advisory-database
- GitHub Dependency Graph & Supported Ecosystems: https://docs.github.com/en/code-security/dependency-graph/understanding-the-dependency-graph/dependency-graph-supported-package-ecosystems
- SPDX 3.0 Security Profile: https://spdx.dev/use/security/
- OWASP CycloneDX & CBOM (ECMA-424): https://cyclonedx.org/capabilities/cbom/
- Google OSV-Scanner: https://google.github.io/osv-scanner/
- Anchore Syft / SBOM: https://anchore.com/sbom/
- Aqua Trivy: https://trivy.dev/
- MITRE CWE: https://cwe.mitre.org/
- MITRE ATT&CK & CTID CVE-to-ATT&CK Mapping: https://attack.mitre.org/

---

## 17. Final Decision

**READY AFTER SPECIFIC CORRECTIONS**

**Justification:** The OSV (`2,670,858` records) and GHSA (`423,809` records) acquisition, SHA-256 provenance, normalization, freshness checking, and 5-way cross-source relationship separation are verified and internally consistent after the fixes applied in this audit. However, before freezing the OSV + GHSA layer as completely finalized for downstream integration and advancing to NVD, three explicit gating items remain: (1) formalizing policy on `CC-BY-NC-ND-4.0` (`1,562,602` Chainguard records) and `UNVERIFIED` (`65,372` records) licenses, (2) deciding how non-SemVer/non-PyPI R01 ecosystems (`Debian`, `Alpine`, `RPM`, `Maven`, `NuGet`, `GIT`) will be evaluated beyond `UNSUPPORTED_RANGE`, and (3) tightening `acquire_ghsa.py --finalize-existing` timestamp preservation and `mentions_rejected_marker` precision.
