# AION — Cybersecurity Data Engineering

## Role
Person 2 — Data Engineering

## Objective
Acquire, preserve, normalize, validate, and prepare cybersecurity vulnerability, weakness, and adversary-behavior data for integration with the AION architecture.

## Dataset scope (4 canonical dataset directories + D001/VERITAS feeds)
1. **`osv/`** — Open Source Vulnerabilities (active, validated, reconciled, license-gated)
2. **`nvd/`** — NIST National Vulnerability Database CVE JSON 2.0 feeds (`2002–2026`, `modified`, `recent`; active & validated)
3. **`cwe/`** — MITRE Common Weakness Enumeration XML catalog (active, validated)
4. **`mitre/`** — MITRE ATT&CK STIX 2.1 Enterprise/ICS/Mobile bundles with `revoked_by_refs` preserved (active, validated)
5. **D001 & VERITAS feeds** — Scoped repository manifests/lockfiles/CycloneDX SBOMs (`requirements.txt`, `package-lock.json`), VERITAS controls/decisions/options, and `prevent.1` change catalogs

*Note: The earlier independent GitHub Security Advisory (`ghsa/`) acquisition/normalization pipeline was removed per the AION Data Engineering Restructure. Authoritative GHSA identifiers (`GHSA-*`), aliases, upstream references, and record-level `CC-BY-4.0` license rules embedded inside OSV records remain fully preserved.*

## Engineering principles
- Preserve original source records unmodified; keep raw archives/repos immutable.
- Never silently overwrite historical snapshots (`<snapshot_id>/`).
- Preserve source IDs, relationship direction/semantics (`aliases` vs `upstream` vs `related`; CWE `ChildOf`; ATT&CK STIX relationships & `revoked_by_refs`), and provenance.
- Keep source timestamps (`published`, `modified`, `withdrawn`, `catalog_date`, STIX `created`/`modified`) separate from retrieval/observation UTC timestamps.
- Do not invent missing information, D001 contracts, licenses, or cross-dataset ATT&CK links.
- Enforce license boundaries strictly: restricted/unverified records (e.g., Chainguard `CC-BY-NC-ND-4.0`, `UNVERIFIED`) are permitted for internal processing only and excluded from redistributable OSV bundles.

## Directory layout
- `config/` — Official source registry (`sources.json`), license registry (`licenses.json`), and pinned upstream contracts (`aion_contracts/`).
- `mappings/` — Data-to-ontology field map (`data_to_ontology_field_map.md` & `.json`).
- `data/raw/{osv,nvd,cwe,mitre}/snapshots/<snapshot_id>/` — Immutable raw source downloads/clones and `snapshot_metadata.json`.
- `data/normalized/{osv,nvd,cwe,mitre}/<snapshot_id>/` — Zstandard-compressed JSONL records (`records.jsonl.zst`), `summary.json`, and `identity_index.jsonl.zst` (OSV, NVD).
- `data/quarantine/{osv,nvd,cwe,mitre}/<snapshot_id>/` — Quarantined malformed/invalid/conflicting records (`quarantined.jsonl`), `unresolved_index_skew.jsonl`, and `quarantine_summary.json`.
- `data/bundles/` — Derived & handoff bundles:
  - `osv_redistributable/<snapshot_id>/` — License-gated bundles (`records_permissive_and_attribution.jsonl.zst`, `records_share_alike_cc_by_sa_4_0.jsonl.zst`, `redistribution_manifest.json`).
  - `cross_dataset_mappings_<run_id>/` — Provenance-backed explicit edges (`osv_to_cwe_explicit.jsonl.zst`, `nvd_to_cwe_explicit.jsonl.zst`, `osv_to_nvd_cve_explicit.jsonl.zst`, `cwe_observed_examples_to_osv.jsonl.zst`, `cwe_to_attack_via_capec.jsonl`, `cross_dataset_summary.json`).
  - `aion_handoff_p2/` — Reproducible CORTEX `v2` adapters (`d001_adapter/`, `veritas_adapter/`), chronological MNEMOSYNE `v3` `transactions/`, and `prevent.1` `prevent_catalog.json`.
- `manifests/` — Timestamped source manifests, `latest_snapshots.json`, and `checksum_verification.json`.
- `reports/` — `data_manifest.json`, `completion_report.md`, `aion_handoff_validation.json`, `osv_reconciliation.json`, `output_validation.json`, `freshness_check.json`, audit reports, and `reports/logs/`.
- `src/` — Modular pipeline code (`acquisition/`, `parsers/`, `normalization/`, `entity_resolution/`, `adapters/`, `validation/`, `pipeline/`).
- `tests/` — Automated unit and contract tests covering D001 identity/PURL, PEP 440 + SemVer ranges, licensing, OSV/NVD/CWE/MITRE/repo/VERITAS normalization, reconciliation, cross-dataset edges, and AION handoff validation.

## Reproducing the pipeline

### 1. Full end-to-end run (acquire OSV, NVD, CWE, MITRE + normalize + reconcile + cross-map + verify + build AION handoff bundle)
```bash
python -m src.pipeline.run_pipeline
```

### 2. Re-process existing snapshots without re-downloading
```bash
python -m src.pipeline.run_pipeline --skip-acquire
```

### 3. Run individual stages
```bash
python -m src.acquisition.acquire_osv
python -m src.acquisition.acquire_nvd
python -m src.acquisition.acquire_cwe
python -m src.acquisition.acquire_mitre

python -m src.normalization.normalize_osv
python -m src.validation.reconcile_osv
python -m src.normalization.normalize_nvd
python -m src.normalization.normalize_cwe
python -m src.normalization.normalize_mitre

python -m src.entity_resolution.cross_dataset_mappings
python -m src.adapters.build_handoff_bundle
python -m src.validation.verify_manifest --sources osv nvd cwe mitre
python -m src.acquisition.check_freshness
python -m src.validation.validate_outputs --sources osv nvd cwe mitre
python -m src.validation.validate_aion_handoff
python -m src.validation.generate_report
```

### 4. Run automated tests
```bash
python -m unittest discover -s tests -v
```

## Current progress
- [x] Remove independent GHSA acquisition/normalization/cross-source pipeline (retain OSV-embedded GHSA references)
- [x] Restructure data folders to exact 4 dataset names (`osv/`, `nvd/`, `cwe/`, `mitre/`)
- [x] Complete OSV reconciliation (`modified_id.csv` skew, contract v2.0.0, strict license gating, PEP 440 + SemVer D001 ranges)
- [x] Acquire and normalize full NIST NVD CVE JSON 2.0 feeds (`nvd/`)
- [x] Integrate and validate official MITRE CWE XML catalog (`cwe/`)
- [x] Integrate and validate MITRE ATT&CK STIX 2.1 bundles (`mitre/`, with `revoked_by_refs`)
- [x] Implement repo lockfile/SBOM & VERITAS normalizers + `mappings/data_to_ontology_field_map.{md,json}`
- [x] Build & validate Person 2 AION CORTEX `v2` + MNEMOSYNE `v3` + `prevent.1` acceptance bundle against JSON Schemas and live AION engine
