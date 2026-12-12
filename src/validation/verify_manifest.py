"""Verify snapshot manifests and SHA-256 checksums for OSV, CWE, and MITRE raw snapshots."""

from __future__ import annotations

import argparse
import json
import zipfile
from pathlib import Path
from typing import Any

from src.acquisition.common import REPO_ROOT, sha256_file, utc_now_iso, write_json


def verify_manifest_artifacts(source_name: str, manifest_path: Path, test_zip_crc: bool = False) -> dict[str, Any]:
    """Verify snapshot artifact existence, sizes, SHA-256 checksums, and zip readability."""
    with manifest_path.open("r", encoding="utf-8") as f:
        manifest = json.load(f)

    artifact_results: list[dict[str, Any]] = []
    all_ok = True

    for art in manifest.get("artifacts", []):
        fpath = REPO_ROOT / art["local_path"]
        exists = fpath.is_file()
        actual_size = fpath.stat().st_size if exists else None
        actual_sha256 = sha256_file(fpath) if exists else None
        size_match = exists and (actual_size == art["size_bytes"])
        sha_match = exists and (actual_sha256 == art["sha256"])
        zip_ok: bool | None = None
        if exists and fpath.suffix == ".zip":
            try:
                with zipfile.ZipFile(fpath, "r") as zf:
                    zip_ok = (zf.testzip() is None) if test_zip_crc else (len(zf.infolist()) > 0)
            except Exception:
                zip_ok = False
        ok = size_match and sha_match and (zip_ok is not False)
        if not ok:
            all_ok = False
        artifact_results.append(
            {
                "filename": art["filename"],
                "local_path": art["local_path"],
                "exists": exists,
                "expected_size_bytes": art["size_bytes"],
                "actual_size_bytes": actual_size,
                "size_match": size_match,
                "expected_sha256": art["sha256"],
                "actual_sha256": actual_sha256,
                "sha256_match": sha_match,
                "zip_valid": zip_ok,
                "ok": ok,
            }
        )

    return {
        "source": source_name,
        "snapshot_id": manifest.get("snapshot_id"),
        "manifest_path": str(manifest_path.relative_to(REPO_ROOT)).replace("\\", "/"),
        "verified_utc": utc_now_iso(),
        "status": "PASS" if all_ok else "FAIL",
        "artifacts": artifact_results,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Verify OSV, NVD, CWE, and MITRE snapshot manifests and checksums.")
    parser.add_argument("--sources", nargs="+", default=["osv", "nvd", "cwe", "mitre"])
    parser.add_argument("--test-zip-crc", action="store_true")
    parser.add_argument("--output", type=Path, default=REPO_ROOT / "manifests" / "checksum_verification.json")
    args = parser.parse_args()

    latest_ptr_path = REPO_ROOT / "manifests" / "latest_snapshots.json"
    latest_ptr = json.loads(latest_ptr_path.read_text(encoding="utf-8")) if latest_ptr_path.exists() else {}

    report: dict[str, Any] = {"verified_utc": utc_now_iso(), "results": {}}
    for src in args.sources:
        if src in latest_ptr:
            mpath = REPO_ROOT / latest_ptr[src]["manifest_path"]
            if mpath.exists():
                report["results"][src] = verify_manifest_artifacts(src, mpath, test_zip_crc=args.test_zip_crc)

    write_json(args.output, report)
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
