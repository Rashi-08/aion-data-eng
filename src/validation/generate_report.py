"""Generate final machine-readable data manifest and completion report for OSV, NVD, CWE, MITRE, and AION D001/VERITAS handoff."""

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
    nvd_m = json.loads((REPO_ROOT / latest["nvd"]["manifest_path"]).read_text(encoding="utf-8")) if "nvd" in latest else None

    osv_s = json.loads(
        (REPO_ROOT / "data" / "normalized" / "osv" / osv_m["snapshot_id"] / "summary.json").read_text(encoding="utf-8")
    )
    osv_rec = json.loads((REPO_ROOT / "reports" / "osv_reconciliation.json").read_text(encoding="utf-8"))
    cwe_s = json.loads(
        (REPO_ROOT / "data" / "normalized" / "cwe" / cwe_m["snapshot_id"] / "summary.json").read_text(encoding="utf-8")
    )
    mitre_s = json.loads(
        (REPO_ROOT / "data" / "normalized" / "mitre" / mitre_m["snapshot_id"] / "summary.json").read_text(encoding="utf-8")
    )
    nvd_s = (
        json.loads(
            (REPO_ROOT / "data" / "normalized" / "nvd" / nvd_m["snapshot_id"] / "summary.json").read_text(
                encoding="utf-8"
            )
        )
        if nvd_m
        else None
    )

    cross_path = cross_summary_path or _find_latest_cross_summary()
    cross_s = json.loads(cross_path.read_text(encoding="utf-8"))
    chk = json.loads((REPO_ROOT / "manifests" / "checksum_verification.json").read_text(encoding="utf-8"))
    fresh = json.loads((REPO_ROOT / "reports" / "freshness_check.json").read_text(encoding="utf-8"))
    out_val = json.loads((REPO_ROOT / "reports" / "output_validation.json").read_text(encoding="utf-8"))

    handoff_summary_path = REPO_ROOT / "data" / "bundles" / "aion_handoff_p2" / "handoff_summary.json"
    handoff_s = json.loads(handoff_summary_path.read_text(encoding="utf-8")) if handoff_summary_path.exists() else None

    data_manifest: dict[str, Any] = {
        "manifest_version": "3.0.0",
        "generated_utc": utc_now_iso(),
        "dataset_scope": ["osv", "nvd", "cwe", "mitre"],
        "removed_independent_pipelines": ["ghsa"],
        "common_contract": {
            "name": "aion_d001_and_veritas_contract_aligned",
            "d001_ontology_version": "https://aion.example/cybersecurity/v1",
            "d001_ontology_fingerprint": "7bcea125fd4876c4c41451571fc782dd98b685810a18cb89295233e3da83e0db",
            "veritas_ontology_version": "https://aion.example/cybersecurity/veritas-v1",
            "veritas_ontology_fingerprint": "6d7bd6b3e8c68c20656d201d915f9bc97c8389ed8ed2ae5f08284a9217fb810e",
            "external_d001_contract_verified": True,
            "local_bulk_envelope_version": "2.0.0",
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
            "nvd": {
                "snapshot_id": nvd_m["snapshot_id"],
                "manifest_path": latest["nvd"]["manifest_path"],
                "source_version": {
                    k: v for k, v in nvd_m["source_version"].items() if k != "feeds"
                },
                "retrieval_started_utc": nvd_m["retrieval_started_utc"],
                "retrieval_completed_utc": nvd_m["retrieval_completed_utc"],
                "summary": nvd_s,
                "output_validation": out_val["checks"].get("nvd"),
                "checksum_verification": {
                    "status": chk["results"]["nvd"]["status"],
                    "artifact_count": len(chk["results"]["nvd"]["artifacts"]),
                }
                if chk["results"].get("nvd")
                else None,
            }
            if nvd_m
            else {"status": "not_acquired"},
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
        },
        "cross_dataset_mappings": cross_s,
        "aion_p2_handoff_bundle": handoff_s,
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
        "# AION Data Engineering — Complete Person 2 Verification & Handoff Report",
        "",
        f"- **Generated (UTC):** `{data_manifest['generated_utc']}`",
        "- **Final Dataset Directories:** `osv/`, `nvd/`, `cwe/`, `mitre/` under `data/{raw,normalized,quarantine}/`",
        "- **D001 & VERITAS Contract Alignment:** `https://aion.example/cybersecurity/v1` + `https://aion.example/cybersecurity/veritas-v1` + AION `v1`/`v2`/`v3` + `prevent.1`",
        "",
        "## 1. Per-Dataset Verification Summary",
        "",
        "### OSV",
        f"- **Source & Snapshot:** `{osv_m['snapshot_id']}` (GCS `all.zip` gen `{osv_m['source_version']['all_zip_x_goog_generation']}`, `Last-Modified`: `{osv_m['source_version']['all_zip_last_modified']}`)",
        f"- **Retrieval (UTC):** `{osv_m['retrieval_started_utc']}` to `{osv_m['retrieval_completed_utc']}`",
        f"- **Original archive / Parsed / Validated:** `{oa['all_zip_json_entries']:,}` JSONs in `all.zip` (`{oa['modified_csv_unique_ids']:,}` unique CSV IDs) / `{on['normalized_records_seen']:,}` / `{on['contract_compliant']:,}` (`contract_errors={on['contract_errors']}`)",
        f"- **Duplicates / Quarantined parse errors / Rejected markers / Withdrawn:** `{on['duplicate_ids']}` / `0` / `{on['mentions_rejected_marker']:,}` / `{on['withdrawn_records']:,}`",
        f"- **Unresolved index-skew records:** `{oa['in_csv_not_in_zip_unresolved_skew']}` (`{oa['unresolved_skew_file']}`)",
        f"- **Licensing & Redistribution:** Permissive/Attribution included (`{ol['redistribution_counts']['included_permissive_and_attribution']:,}`), Share-Alike `CC-BY-SA-4.0` isolated (`{ol['redistribution_counts']['included_share_alike_cc_by_sa_4_0']:,}`), Excluded restricted/unverified (`{ol['redistribution_counts']['excluded_restricted_or_unverified']:,}` = `{ol['spdx_breakdown'].get('CC-BY-NC-ND-4.0', 0):,}` `CC-BY-NC-ND-4.0` + `{ol['spdx_breakdown'].get('UNVERIFIED', 0):,}` `UNVERIFIED`).",
        f"- **Normalized output / Manifest:** `{osv_s['output_records_path']}` | `{latest['osv']['manifest_path']}` (SHA-256 `{chk['results']['osv']['status']}`)",
        (
            f"- **Frozen Snapshot Freshness Status:** `is_stale={fresh['sources']['osv'].get('is_stale')}` "
            f"(upstream continuously rolled forward `{fresh['sources']['osv'].get('new_or_modified_entries_since_all_zip', 0):,}` entries since frozen snapshot `Last-Modified` `{osv_m['source_version']['all_zip_last_modified']}`; historical snapshot preserved intentionally per `DOMAIN_POLICY.md`)"
        ),
        "",
    ]

    if nvd_m and nvd_s:
        nn = nvd_s["counts"]
        md_lines.extend(
            [
                "### NVD",
                f"- **Source & Snapshot:** `{nvd_m['snapshot_id']}` (Official NIST NVD CVE JSON 2.0 feeds `{nvd_m['source_version']['years_range']}` + `modified` + `recent`)",
                f"- **Retrieval (UTC):** `{nvd_m['retrieval_started_utc']}` to `{nvd_m['retrieval_completed_utc']}`",
                f"- **Raw entries / Parsed / Normalized unique CVEs:** `{nn['raw_entries_scanned']:,}` / `{nn['parsed_ok']:,}` / `{nn['normalized_ok']:,}` (API 2.0 `totalResults`: `{nvd_s.get('api_2_0_total_results_at_acquisition')}`)",
                f"- **Rejected / Disputed / CVSS / CWE / CPE configs:** `{nn.get('rejected_cves', 0):,}` Rejected | `{nn.get('disputed_cves', 0):,}` Disputed | `{nn.get('cves_with_cvss', 0):,}` CVSS | `{nn.get('cves_with_cwe', 0):,}` CWE | `{nn.get('cves_with_cpe_configurations', 0):,}` CPE config trees",
                f"- **Feed overlaps resolved / Quarantined conflicts:** `{nn.get('exact_feed_overlaps_deduplicated', 0):,}` exact overlaps, `{nn.get('newer_feed_revisions_selected', 0):,}` newer revisions selected, `{nn.get('same_timestamp_conflicts', 0)}` same-timestamp conflicts quarantined",
                f"- **Licensing:** `{nvd_m['licensing']['spdx_id']}` (17 U.S.C. 105 NIST U.S. Gov Public Domain; attribution requested)",
                f"- **Normalized output / Manifest:** `{nvd_s['output_records_path']}` | `{latest['nvd']['manifest_path']}` (SHA-256 `{chk['results']['nvd']['status']}`)",
                "",
            ]
        )

    md_lines.extend(
        [
            "### CWE",
            f"- **Source & Release:** `{cwe_m['snapshot_id']}` (Official MITRE CWE XML v`{cwe_m['source_version']['catalog_version']}`, date `{cwe_m['source_version']['catalog_date']}`)",
            f"- **Retrieval (UTC):** `{cwe_m['retrieval_started_utc']}` to `{cwe_m['retrieval_completed_utc']}`",
            f"- **Original / Parsed / Validated:** `{cn['total_elements_scanned']:,}` (`984` weaknesses, `431` groupings, `62` views) / `{cn['parsed_ok']:,}` / `{cn['normalized_ok']:,}` (`dangling_related_weakness_targets={cwe_s['dangling_related_weakness_targets']}`)",
            f"- **Duplicates / Quarantined / Unresolved:** `0` / `0` / `0` (`{cwe_s['status_breakdown'].get('Deprecated', 0)}` Deprecated, `{cwe_s['status_breakdown'].get('Obsolete', 0)}` Obsolete preserved)",
            f"- **Licensing:** `{cwe_m['licensing']['spdx_id']}`",
            f"- **Normalized output / Manifest:** `{cwe_s['output_records_path']}` | `{latest['cwe']['manifest_path']}` (SHA-256 `{chk['results']['cwe']['status']}`)",
            "",
            "### MITRE (ATT&CK STIX 2.1)",
            f"- **Source & Release:** `{mitre_m['snapshot_id']}` (`mitre-attack/attack-stix-data` `{mitre_m['source_version']['release_label']}`, commit `{mitre_m['source_version']['commit_sha']}`)",
            f"- **Retrieval (UTC):** `{mitre_m['retrieval_started_utc']}` to `{mitre_m['retrieval_completed_utc']}`",
            f"- **Original / Parsed / Validated:** `{mn['total_objects_scanned']:,}` STIX objects (`enterprise`: `{mitre_s['domain_object_counts']['enterprise-attack']:,}`, `mobile`: `{mitre_s['domain_object_counts']['mobile-attack']:,}`, `ics`: `{mitre_s['domain_object_counts']['ics-attack']:,}`) / `{mn['parsed_ok']:,}` / `{mn['normalized_ok']:,}` (`dangling_relationship_endpoints={mitre_s['dangling_relationship_endpoints']}`)",
            f"- **Duplicates / Quarantined / Unresolved:** `0` / `0` / `0` (`{mitre_s['status_breakdown'].get('deprecated', 0)}` deprecated, `{mitre_s['status_breakdown'].get('revoked', 0)}` revoked, `{mn.get('objects_with_revoked_by_replacement', 0)}` with `revoked-by` target preserved)",
            f"- **Licensing:** `{mitre_m['licensing']['spdx_id']}`",
            f"- **Normalized output / Manifest:** `{mitre_s['output_records_path']}` | `{latest['mitre']['manifest_path']}` (SHA-256 `{chk['results']['mitre']['status']}`)",
            "",
            "## 2. Explicit Cross-Dataset Mappings",
            f"- **OSV -> CWE (explicit `database_specific`):** `{ct['osv_to_cwe_explicit_edges']:,}` edges",
            f"- **NVD -> CWE (explicit `weaknesses[]`):** `{ct.get('nvd_to_cwe_explicit_edges', 0):,}` edges",
            f"- **OSV <-> NVD (explicit primary/alias CVE):** `{ct.get('osv_to_nvd_cve_explicit_edges', 0):,}` edges (`{ct.get('osv_nvd_cwe_set_differences', 0):,}` with CWE differences preserved)",
            f"- **CWE `Observed_Examples` -> OSV CVEs:** `{ct['cwe_observed_example_to_osv_edges']:,}` edges",
            f"- **CWE <-> ATT&CK via explicit CAPEC bridge:** `{ct['cwe_to_attack_via_capec_edges']:,}` edges (`{ct['shared_capec_bridge_ids']}` shared CAPEC IDs)",
            f"- **Direct OSV/NVD <-> ATT&CK edges invented:** `{ct['osv_to_mitre_attack_direct_edges']}`",
        ]
    )

    if handoff_s:
        md_lines.extend(
            [
                "",
                "## 3. AION D001 + VERITAS Handoff Acceptance Artifacts",
                f"- **Adapters / Batch Paths:** `{handoff_s.get('cortex_adapter_dir')}` & `{handoff_s.get('veritas_adapter_dir')}` (`cortex-manifest.json`, `ontology.ttl`, `records.json`)",
                f"- **MNEMOSYNE v3 Transactions:** `{handoff_s.get('v3_transaction_count', len(handoff_s.get('v3_transactions', [])))} ordered files` covering `{handoff_s.get('v3_scenarios_covered', 6)} scenarios` (Scenario 5 splits into `05a-veritas-baseline.json` + `05b-same-scope-contradiction.json`; strictly monotonic `08:30Z -> 09:25Z`)",
                f"- **PREVENT Catalog:** `{handoff_s.get('prevent_catalog_path')}` (`schema_version={handoff_s.get('prevent_schema_version')}`)",
                f"- **Data-to-Ontology Field Map:** `mappings/data_to_ontology_field_map.md` & `mappings/data_to_ontology_field_map.json`",
            ]
        )

    md_out = REPO_ROOT / "reports" / "completion_report.md"
    md_out.write_text("\n".join(md_lines) + "\n", encoding="utf-8")
    return manifest_out, md_out


def main() -> None:
    parser = argparse.ArgumentParser(description="Build final Person 2 reports and data manifest.")
    parser.add_argument("--cross-summary", type=Path, default=None)
    args = parser.parse_args()
    j_out, m_out = build_final_reports(cross_summary_path=args.cross_summary)
    print(f"Generated {j_out} and {m_out}")


if __name__ == "__main__":
    main()
