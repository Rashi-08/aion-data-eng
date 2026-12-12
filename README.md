# AION — Cybersecurity Data Engineering

## Role
Person 2 — Data Engineering

## Objective
Acquire, preserve, normalize, validate, and prepare cybersecurity vulnerability, weakness, and adversary-behavior data for integration with the AION architecture.

## Dataset scope (4 canonical dataset directories)
1. **`osv/`** — Open Source Vulnerabilities (active, validated, reconciled, license-gated)
2. **`cwe/`** — MITRE Common Weakness Enumeration XML catalog (active, validated)
3. **`mitre/`** — MITRE ATT&CK STIX 2.1 Enterprise/ICS/Mobile bundles (active, validated)
4. **`nvd/`** — National Vulnerability Database (reserved for final phase; no ingestion started)

*Note: The earlier independent GitHub Security Advisory (`ghsa/`) acquisition/normalization pipeline was removed per the AION Data Engineering Restructure. Authoritative GHSA identifiers (`GHSA-*`), aliases, upstream references, and record-level `CC-BY-4.0` license rules embedded inside OSV records remain fully preserved.*

## Engineering principles
- Preserve original source records unmodified; keep raw archives/repos immutable.
- Never silently overwrite historical snapshots (`<snapshot_id>/`).
- Preserve source IDs, relationship direction/semantics (`aliases` vs `upstream` vs `related`; CWE `ChildOf`; ATT&CK STIX relationships), and provenance.
- Keep source timestamps (`published`, `modified`, `withdrawn`, `catalog_date`, STIX `created`/`modified`) separate from retrieval/observation UTC timestamps.
- Do not invent missing information, D001 contracts, licenses, or cross-dataset ATT&CK links.
- Enforce license boundaries strictly: restricted/unverified records (e.g., Chainguard `CC-BY-NC-ND-4.0`, `UNVERIFIED`) are permitted for internal processing only and excluded from redistributable OSV bundles.

## Directory layout
- `config/` — Official source registry (`sources.json`) and documented license registry (`licenses.json`).
- `data/raw/{osv,cwe,mitre,nvd}/snapshots/<snapshot_id>/` — Immutable raw source downloads/clones and `snapshot_metadata.json` (`nvd/` reserved).
- `data/normalized/{osv,cwe,mitre,nvd}/<snapshot_id>/` — Zstandard-compressed JSONL records (`records.jsonl.zst`) conforming to Common Provenance Contract `v2.0.0`, plus `summary.json` (and `identity_index.jsonl.zst` for OSV).
- `data/quarantine/{osv,cwe,mitre,nvd}/<snapshot_id>/` — Quarantined malformed/invalid/duplicate records (`quarantined.jsonl`), `unresolved_index_skew.jsonl` (for OSV `modified_id.csv` snapshot skew), and `quarantine_summary.json`.
- `data/bundles/` — Derived bundles:
  - `osv_redistributable/<snapshot_id>/` — License-gated bundles (`records_permissive_and_attribution.jsonl.zst`, `records_share_alike_cc_by_sa_4_0.jsonl.zst`, `redistribution_manifest.json`).
  - `cross_dataset_mappings_<run_id>/` — Provenance-backed explicit edges (`osv_to_cwe_explicit.jsonl.zst`, `cwe_observed_examples_to_osv.jsonl.zst`, `cwe_to_attack_via_capec.jsonl`, `cross_dataset_summary.json`).
- `manifests/` — Timestamped source manifests, `latest_snapshots.json`, and `checksum_verification.json`.
- `reports/` — `data_manifest.json`, `completion_report.md`, `osv_reconciliation.json`, `output_validation.json`, `freshness_check.json`, audit reports, and `reports/logs/`.
- `src/` — Modular pipeline code (`acquisition/`, `parsers/`, `normalization/`, `entity_resolution/`, `validation/`, `pipeline/`).
- `tests/` — Automated unit and pipeline tests covering rules, version-range evaluation, licensing, CWE/MITRE/OSV normalization, reconciliation, cross-dataset edges, and manifest verification.

## Reproducing the pipeline

### 1. Full end-to-end run (acquire OSV, CWE, MITRE + normalize + reconcile + cross-map + verify)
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
python -m src.acquisition.acquire_cwe
python -m src.acquisition.acquire_mitre

python -m src.normalization.normalize_osv
python -m src.validation.reconcile_osv
python -m src.normalization.normalize_cwe
python -m src.normalization.normalize_mitre

python -m src.entity_resolution.cross_dataset_mappings
python -m src.validation.verify_manifest --sources osv cwe mitre
python -m src.acquisition.check_freshness
python -m src.validation.validate_outputs --sources osv cwe mitre
python -m src.validation.generate_report
```

### 4. Run automated tests
```bash
python -m unittest discover -s tests -v
```

## Current progress
- [x] Remove independent GHSA acquisition/normalization/cross-source pipeline (retain OSV-embedded GHSA references)
- [x] Restructure data folders to exact 4 dataset names (`osv/`, `cwe/`, `mitre/`, `nvd/`)
- [x] Complete OSV reconciliation (`modified_id.csv` skew, contract v2.0.0, strict license gating)
- [x] Integrate and validate official MITRE CWE XML catalog (`cwe/`)
- [x] Integrate and validate MITRE ATT&CK STIX 2.1 bundles (`mitre/`)
- [x] Build explicit, non-fabricated cross-dataset mappings (`OSV -> CWE`, `CWE Observed_Examples -> OSV`, `CWE <-> ATT&CK via CAPEC`)
- [ ] Align `common_contract.py` (`v2.0.0`) with formal upstream `D001` schema once provided
- [ ] Acquire and validate `nvd/` (reserved for next phase)
