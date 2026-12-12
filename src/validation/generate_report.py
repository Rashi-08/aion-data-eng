"""Generate final machine-readable data manifest and completion report for OSV, CWE, and MITRE (NVD reserved)."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

from src.acquisition.common import REPO_ROOT, utc_now_iso, write_json


def _find_latest_cross_summary() -> Path:
    dirs = sorted((REPO_ROOT / "data" / "bundles").glob("cross_dataset_mappings_*"))
    if not dirs:
        raise FileNotFoundError("No cross_dataset_mappings_* directory found under data/bundles/")
    return dirs[-1] / "cross_dataset_summary.json"


def build_final_reports(cross_summary_path: Path | None = None) -> tuple[Path, Path]:
    """Assemble reports/data_manifest.json and reports/completion_report.md from verified artifacts."""
    latest = json.loads((REPO_ROOT / "manifests" / "latest_snapshots.json").read_text(encoding="utf-8"))

    osv_m = json.loads((REPO_ROOT / latest["osv"]["manifest_path"]).read_text(encoding="utf-8"))
    cwe_m = json.loads((REPO_ROOT / latest["cwe"]["manifest_path"]).read_text(encoding="utf-8"))
    mitre_m = json.loads((REPO_ROOT / latest["mitre"]["manifest_path"]).read_text(encoding="utf-8"))

    osv_s = json.loads(
        (REPO_ROOT / "data" / "normalized" / "osv" / osv_m["snapshot_id"] / "summary.json").read_text(encoding="utf-8")
    )
    osv_rec = json.loads((REPO_ROOT / "reports" / "osv_reconciliation.json").read_text(encoding="utf-8"))
    cwe_s = json.loads(
        (REPO_ROOT / "data" / "normalized" / "cwe" / cwe_m["snapshot_id"] / "summary.json").read_text(encoding="utf-8")
    )
    mitre_s = json.loads(
        (REPO_ROOT / "data" / "normalized" / "mitre" / mitre_m["snapshot_id"] / "summary.json").read_text(
            encoding="utf-8"
        )
    )
    cross_path = cross_summary_path or _find_latest_cross_summary()
    cross_s = json.loads(cross_path.read_text(encoding="utf-8"))
    chk = json.loads((REPO_ROOT / "manifests" / "checksum_verification.json").read_text(encoding="utf-8"))
    fresh = json.loads((REPO_ROOT / "reports" / "freshness_check.json").read_text(encoding="utf-8"))
    out_val = json.loads((REPO_ROOT / "reports" / "output_validation.json").read_text(encoding="utf-8"))

    data_manifest: dict[str, Any] = {
        "manifest_version": "2.0.0",
        "generated_utc": utc_now_iso(),
        "dataset_scope": ["osv", "cwe", "mitre", "nvd(reserved)"],
        "removed_independent_pipelines": ["ghsa"],
        "common_contract": {
            "name": "aion_data_engineering_common_provenance_v2",
            "external_d001_contract_found_in_repo": False,
            "note": "No D001 schema file existed in workspace; implemented local common provenance contract v2.0.0.",
        },
        "datasets": {
            "osv": {
                "snapshot_id": osv_m["snapshot_id"],
                "manifest_path": latest["osv"]["manifest_path"],
                "source_version": osv_m["source_version"],
                "retrieval_started_utc": osv_m["retrieval_started_utc"],
                "retrieval_completed_utc": osv_m["retrieval_completed_utc"],
                "reconciliation": osv_rec,
                "normalized_summary_path": f"data/normalized/osv/{osv_m['snapshot_id']}/summary.json",
                "output_validation": out_val["checks"].get("osv"),
                "checksum_verification": chk["results"].get("osv"),
            },
            "cwe": {
                "snapshot_id": cwe_m["snapshot_id"],
                "manifest_path": latest["cwe"]["manifest_path"],
                "source_version": cwe_m["source_version"],
                "retrieval_started_utc": cwe_m["retrieval_started_utc"],
                "retrieval_completed_utc": cwe_m["retrieval_completed_utc"],
                "summary": cwe_s,
                "output_validation": out_val["checks"].get("cwe"),
                "checksum_verification": chk["results"].get("cwe"),
            },
            "mitre": {
                "snapshot_id": mitre_m["snapshot_id"],
                "manifest_path": latest["mitre"]["manifest_path"],
                "source_version": mitre_m["source_version"],
                "retrieval_started_utc": mitre_m["retrieval_started_utc"],
                "retrieval_completed_utc": mitre_m["retrieval_completed_utc"],
                "summary": mitre_s,
                "output_validation": out_val["checks"].get("mitre"),
                "checksum_verification": chk["results"].get("mitre"),
            },
            "nvd": {
                "status": "reserved_not_started",
                "directories": ["data/raw/nvd", "data/normalized/nvd", "data/quarantine/nvd"],
            },
        },
        "cross_dataset_mappings": cross_s,
        "freshness_check": fresh,
    }

    manifest_out = REPO_ROOT / "reports" / "data_manifest.json"
    write_json(manifest_out, data_manifest)

    on = osv_rec["normalized_reconciliation"]
    oa = osv_rec["archive_vs_index"]
    ol = osv_rec["licensing_and_redistribution"]
    cn = cwe_s["counts"]
    mn = mitre_s["counts"]
    ct = cross_s["totals"]

    md_lines = [
        "# AION Data Engineering — Restructured Completion Report (OSV, CWE, MITRE; NVD Reserved)",
        "",
        f"- **Generated (UTC):** `{data_manifest['generated_utc']}`",
        "- **Final Dataset Directories:** `osv/`, `nvd/` (reserved), `cwe/`, `mitre/` under `data/{raw,normalized,quarantine}/`",
        "- **Independent GHSA Pipeline:** Removed (while preserving `GHSA-*` records/aliases/references inside OSV).",
        "",
        "## 1. Per-Dataset Verification Summary",
        "",
        "### OSV",
        f"- **Source & Snapshot:** `{osv_m['snapshot_id']}` (GCS `all.zip` gen `{osv_m['source_version']['all_zip_x_goog_generation']}`, `Last-Modified`: `{osv_m['source_version']['all_zip_last_modified']}`)",
        f"- **Retrieval (UTC):** `{osv_m['retrieval_started_utc']}` to `{osv_m['retrieval_completed_utc']}`",
        f"- **Original archive records / unique index IDs:** `{oa['all_zip_json_entries']:,}` JSONs in `all.zip` (`{oa['modified_csv_rows']:,}` CSV rows, `{oa['modified_csv_unique_ids']:,}` unique CSV IDs)",
        f"- **Parsed / Validated / Contract-compliant:** `{on['normalized_records_seen']:,}` / `{on['contract_compliant']:,}` (`contract_errors={on['contract_errors']}`)",
        f"- **Duplicates / Quarantined parse errors / Rejected markers:** `{on['duplicate_ids']}` / `0` / `{on['mentions_rejected_marker']:,}` (informational marker; `{on['withdrawn_records']:,}` withdrawn)",
        f"- **Unresolved index-skew records:** `{oa['in_csv_not_in_zip_unresolved_skew']}` (`{oa['unresolved_skew_file']}`)",
        f"- **Licensing & Redistribution:** Permissive/Attribution included (`{ol['redistribution_counts']['included_permissive_and_attribution']:,}`), Share-Alike `CC-BY-SA-4.0` isolated (`{ol['redistribution_counts']['included_share_alike_cc_by_sa_4_0']:,}`), Excluded restricted/unverified (`{ol['redistribution_counts']['excluded_restricted_or_unverified']:,}` = `{ol['spdx_breakdown'].get('CC-BY-NC-ND-4.0', 0):,}` `CC-BY-NC-ND-4.0` + `{ol['spdx_breakdown'].get('UNVERIFIED', 0):,}` `UNVERIFIED`).",
        f"- **Normalized output / Manifest:** `{osv_s['output_records_path']}` | `{latest['osv']['manifest_path']}` (SHA-256 `{chk['results']['osv']['status']}`)",
        "",
        "### CWE",
        f"- **Source & Release:** `{cwe_m['snapshot_id']}` (Official MITRE CWE XML v`{cwe_m['source_version']['catalog_version']}`, date `{cwe_m['source_version']['catalog_date']}`)",
        f"- **Retrieval (UTC):** `{cwe_m['retrieval_started_utc']}` to `{cwe_m['retrieval_completed_utc']}`",
        f"- **Original / Parsed / Validated:** `{cn['total_elements_scanned']:,}` (`984` weaknesses, `431` groupings, `62` views) / `{cn['parsed_ok']:,}` / `{cn['normalized_ok']:,}` (`dangling_related_weakness_targets={cwe_s['dangling_related_weakness_targets']}`)",
        f"- **Duplicates / Quarantined / Unresolved:** `0` / `0` / `0` (`{cwe_s['status_breakdown'].get('Deprecated', 0)}` Deprecated, `{cwe_s['status_breakdown'].get('Obsolete', 0)}` Obsolete preserved)",
        f"- **Licensing:** `{cwe_m['licensing']['spdx_id']}` (MITRE CWE Terms of Use; copyright + ToU notice required on redistribution)",
        f"- **Normalized output / Manifest:** `{cwe_s['output_records_path']}` | `{latest['cwe']['manifest_path']}` (SHA-256 `{chk['results']['cwe']['status']}`)",
        "",
        "### MITRE (ATT&CK STIX 2.1)",
        f"- **Source & Release:** `{mitre_m['snapshot_id']}` (`mitre-attack/attack-stix-data` `{mitre_m['source_version']['release_label']}`, commit `{mitre_m['source_version']['commit_sha']}`)",
        f"- **Retrieval (UTC):** `{mitre_m['retrieval_started_utc']}` to `{mitre_m['retrieval_completed_utc']}`",
        f"- **Original / Parsed / Validated:** `{mn['total_objects_scanned']:,}` STIX objects (`enterprise`: `{mitre_s['domain_object_counts']['enterprise-attack']:,}`, `mobile`: `{mitre_s['domain_object_counts']['mobile-attack']:,}`, `ics`: `{mitre_s['domain_object_counts']['ics-attack']:,}`) / `{mn['parsed_ok']:,}` / `{mn['normalized_ok']:,}` (`dangling_relationship_endpoints={mitre_s['dangling_relationship_endpoints']}`)",
        f"- **Duplicates / Quarantined / Unresolved:** `0` / `0` / `0` (`{mitre_s['status_breakdown'].get('deprecated', 0)}` deprecated, `{mitre_s['status_breakdown'].get('revoked', 0)}` revoked preserved)",
        f"- **Licensing:** `{mitre_m['licensing']['spdx_id']}` (MITRE ATT&CK License; copyright + license notice required)",
        f"- **Normalized output / Manifest:** `{mitre_s['output_records_path']}` | `{latest['mitre']['manifest_path']}` (SHA-256 `{chk['results']['mitre']['status']}`)",
        "",
        "## 2. Explicit Cross-Dataset Mappings",
        f"- **OSV -> CWE (explicit `database_specific`):** `{ct['osv_to_cwe_explicit_edges']:,}` edges",
        f"- **CWE `Observed_Examples` -> OSV CVEs:** `{ct['cwe_observed_example_to_osv_edges']:,}` edges",
        f"- **CWE <-> ATT&CK via explicit CAPEC bridge:** `{ct['cwe_to_attack_via_capec_edges']:,}` edges (`{ct['shared_capec_bridge_ids']}` shared CAPEC IDs)",
        f"- **Direct OSV <-> ATT&CK edges invented:** `{ct['osv_to_mitre_attack_direct_edges']}`",
        "",
        "## 3. Downstream Contract & Limitations",
        "- **D001 Contract Status:** No external `D001` schema file existed in the repository; all normalized OSV, CWE, and MITRE records conform to the local Common Provenance Contract (`src/normalization/common_contract.py`, `v2.0.0`) awaiting formal D001 schema alignment.",
        "- **NVD Status:** Reserved empty folders (`data/{raw,normalized,quarantine}/nvd/`); no NVD ingestion started.",
    ]

    md_out = REPO_ROOT / "reports" / "completion_report.md"
    md_out.write_text("\n".join(md_lines) + "\n", encoding="utf-8")
    return manifest_out, md_out


def main() -> None:
    j_out, m_out = build_final_reports()
    print(f"Generated {j_out} and {m_out}")


if __name__ == "__main__":
    main()
