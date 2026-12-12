"""Reproducible end-to-end runner for AION Data Engineering (OSV, NVD, CWE, MITRE ATT&CK)."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from src.acquisition.acquire_cwe import acquire_cwe
from src.acquisition.acquire_mitre import acquire_mitre
from src.acquisition.acquire_nvd import acquire_nvd
from src.acquisition.acquire_osv import acquire_osv
from src.acquisition.check_freshness import (
    check_cwe_freshness,
    check_mitre_freshness,
    check_nvd_freshness,
    check_osv_freshness,
)
from src.acquisition.common import REPO_ROOT, utc_now_iso, write_json
from src.entity_resolution.cross_dataset_mappings import build_cross_dataset_mappings
from src.normalization.normalize_cwe import process_cwe_snapshot
from src.normalization.normalize_mitre import process_mitre_snapshot
from src.normalization.normalize_nvd import process_nvd_snapshot
from src.normalization.normalize_osv import process_osv_snapshot
from src.validation.generate_report import build_final_reports
from src.validation.reconcile_osv import reconcile_and_gate_osv
from src.validation.verify_manifest import verify_manifest_artifacts


def main() -> None:
    parser = argparse.ArgumentParser(description="Run AION Data Engineering pipeline (OSV, NVD, CWE, MITRE).")
    parser.add_argument("--skip-acquire", action="store_true", help="Reuse latest existing snapshots.")
    args = parser.parse_args()

    if not args.skip_acquire:
        osv_m_path = acquire_osv()
        nvd_m_path = acquire_nvd()
        cwe_m_path = acquire_cwe()
        mitre_m_path = acquire_mitre()
    else:
        latest = json.loads((REPO_ROOT / "manifests" / "latest_snapshots.json").read_text(encoding="utf-8"))
        osv_m_path = REPO_ROOT / latest["osv"]["manifest_path"]
        nvd_m_path = REPO_ROOT / latest["nvd"]["manifest_path"]
        cwe_m_path = REPO_ROOT / latest["cwe"]["manifest_path"]
        mitre_m_path = REPO_ROOT / latest["mitre"]["manifest_path"]

    osv_s_path = process_osv_snapshot(osv_m_path)
    reconcile_and_gate_osv(osv_m_path, upgrade_contract=False)
    nvd_s_path = process_nvd_snapshot(nvd_m_path)
    cwe_s_path = process_cwe_snapshot(cwe_m_path)
    mitre_s_path = process_mitre_snapshot(mitre_m_path)

    cross_s_path = build_cross_dataset_mappings(
        osv_s_path.parent,
        cwe_s_path.parent,
        mitre_s_path.parent,
        nvd_norm_dir=nvd_s_path.parent,
    )

    chk_path = REPO_ROOT / "manifests" / "checksum_verification.json"
    write_json(
        chk_path,
        {
            "verified_utc": utc_now_iso(),
            "results": {
                "osv": verify_manifest_artifacts("osv", osv_m_path),
                "nvd": verify_manifest_artifacts("nvd", nvd_m_path),
                "cwe": verify_manifest_artifacts("cwe", cwe_m_path),
                "mitre": verify_manifest_artifacts("mitre", mitre_m_path),
            },
        },
    )

    fresh_path = REPO_ROOT / "reports" / "freshness_check.json"
    write_json(
        fresh_path,
        {
            "checked_utc": utc_now_iso(),
            "sources": {
                "osv": check_osv_freshness(json.loads(osv_m_path.read_text(encoding="utf-8"))),
                "nvd": check_nvd_freshness(json.loads(nvd_m_path.read_text(encoding="utf-8"))),
                "cwe": check_cwe_freshness(json.loads(cwe_m_path.read_text(encoding="utf-8"))),
                "mitre": check_mitre_freshness(json.loads(mitre_m_path.read_text(encoding="utf-8"))),
            },
        },
    )

    j_out, m_out = build_final_reports(cross_summary_path=cross_s_path)
    print(f"Pipeline complete. Reports: {j_out}, {m_out}")


if __name__ == "__main__":
    main()
