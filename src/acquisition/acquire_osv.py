"""Acquire an immutable, timestamped snapshot of OSV vulnerability data."""

from __future__ import annotations

import argparse
import csv
import io
import json
import zipfile
from collections import Counter
from pathlib import Path
from typing import Any

from src.acquisition.common import (
    REPO_ROOT,
    download_file_resumable,
    setup_logger,
    utc_now_iso,
    utc_snapshot_id,
    write_json,
)

OSV_ALL_ZIP_URL = "https://storage.googleapis.com/osv-vulnerabilities/all.zip"
OSV_MODIFIED_CSV_URL = "https://storage.googleapis.com/osv-vulnerabilities/modified_id.csv"
OSV_DOCS_URL = "https://google.github.io/osv.dev/data/"


def inspect_osv_zip_central_directory(zip_path: Path, run_full_crc: bool = False) -> dict[str, Any]:
    """Verify zip readability and summarize archive members without extracting."""
    ecosystem_counts: Counter[str] = Counter()
    total_entries = 0
    json_entries = 0
    non_json_entries: list[str] = []
    uncompressed_bytes = 0

    with zipfile.ZipFile(zip_path, "r") as zf:
        if run_full_crc:
            bad_member = zf.testzip()
            if bad_member is not None:
                raise zipfile.BadZipFile(f"CRC check failed inside {zip_path} at member {bad_member}")

        for info in zf.infolist():
            if info.is_dir():
                continue
            total_entries += 1
            uncompressed_bytes += info.file_size
            parts = info.filename.split("/", 1)
            eco = parts[0] if len(parts) > 1 else "[ROOT]"
            if info.filename.endswith(".json"):
                json_entries += 1
                ecosystem_counts[eco] += 1
            else:
                non_json_entries.append(info.filename)

    return {
        "total_file_entries": total_entries,
        "json_record_entries": json_entries,
        "non_json_entries": non_json_entries[:50],
        "non_json_entry_count": len(non_json_entries),
        "declared_uncompressed_bytes": uncompressed_bytes,
        "distinct_ecosystem_dirs": len(ecosystem_counts),
        "top_ecosystem_dirs": dict(ecosystem_counts.most_common(25)),
        "full_crc_tested": run_full_crc,
    }


def inspect_modified_csv_head(csv_path: Path, sample_rows: int = 5) -> dict[str, Any]:
    """Read header/first rows and line count of modified_id.csv without altering it."""
    row_count = 0
    first_rows: list[dict[str, str]] = []
    latest_modified: str | None = None
    earliest_modified: str | None = None

    with csv_path.open("r", encoding="utf-8", errors="replace", newline="") as f:
        reader = csv.reader(f)
        for row in reader:
            if not row:
                continue
            row_count += 1
            ts = row[0] if len(row) > 0 else ""
            rec = row[1] if len(row) > 1 else ""
            if row_count == 1:
                latest_modified = ts
            earliest_modified = ts
            if len(first_rows) < sample_rows:
                first_rows.append({"modified": ts, "record_path": rec})

    return {
        "row_count": row_count,
        "latest_modified_in_csv": latest_modified,
        "earliest_modified_in_csv": earliest_modified,
        "first_rows_sample": first_rows,
    }


def update_latest_manifest_pointer(source: str, snapshot_id: str, manifest_rel_path: str) -> None:
    """Update manifests/latest_snapshots.json without clobbering other sources."""
    latest_path = REPO_ROOT / "manifests" / "latest_snapshots.json"
    data: dict[str, Any] = {}
    if latest_path.exists():
        with latest_path.open("r", encoding="utf-8") as f:
            data = json.load(f)
    data[source] = {
        "snapshot_id": snapshot_id,
        "manifest_path": manifest_rel_path,
        "updated_utc": utc_now_iso(),
    }
    write_json(latest_path, data)


def acquire_osv(snapshot_id: str | None = None, full_crc: bool = False) -> Path:
    """Acquire OSV all.zip and modified_id.csv into a timestamped immutable snapshot."""
    snap_id = snapshot_id or utc_snapshot_id()
    log_path = REPO_ROOT / "reports" / "logs" / f"acquire_osv_{snap_id}.log"
    logger = setup_logger(f"acquire_osv.{snap_id}", log_path)

    snap_dir = REPO_ROOT / "data" / "raw" / "osv" / "snapshots" / snap_id
    snap_dir.mkdir(parents=True, exist_ok=True)

    acquisition_started_utc = utc_now_iso()
    logger.info("Starting OSV acquisition into %s", snap_dir)

    all_zip_path = snap_dir / "all.zip"
    modified_csv_path = snap_dir / "modified_id.csv"

    zip_meta = download_file_resumable(OSV_ALL_ZIP_URL, all_zip_path, logger)
    csv_meta = download_file_resumable(OSV_MODIFIED_CSV_URL, modified_csv_path, logger)

    logger.info("Inspecting OSV all.zip central directory...")
    zip_stats = inspect_osv_zip_central_directory(all_zip_path, run_full_crc=full_crc)
    csv_stats = inspect_modified_csv_head(modified_csv_path)

    # Reconcile any modified_id.csv entries that appeared during all.zip download window.
    with zipfile.ZipFile(all_zip_path, "r") as zf:
        zip_ids = {
            info.filename.rsplit("/", 1)[-1].removesuffix(".json")
            for info in zf.infolist()
            if not info.is_dir() and info.filename.endswith(".json")
        }
    csv_id_to_paths: dict[str, list[str]] = {}
    with modified_csv_path.open("r", encoding="utf-8", errors="replace", newline="") as f:
        for row in csv.reader(f):
            if len(row) >= 2:
                rid = row[1].rsplit("/", 1)[-1]
                csv_id_to_paths.setdefault(rid, []).append(row[1])
    skew_ids = sorted(set(csv_id_to_paths.keys()) - zip_ids)
    delta_fetched = 0
    delta_unresolved: list[dict[str, Any]] = []
    if skew_ids:
        logger.warning("Detected %d IDs in modified_id.csv absent from all.zip (acquisition skew); fetching delta records...", len(skew_ids))
        delta_dir = snap_dir / "delta_reconciliation"
        delta_dir.mkdir(parents=True, exist_ok=True)
        for rid in skew_ids:
            rel_path = csv_id_to_paths[rid][0]
            delta_url = f"https://storage.googleapis.com/osv-vulnerabilities/{rel_path}.json"
            try:
                download_file_resumable(delta_url, delta_dir / f"{rid}.json", logger, verify_gcs_md5=False)
                delta_fetched += 1
            except Exception as exc:
                delta_unresolved.append({"id": rid, "csv_path": rel_path, "error": str(exc)})
    skew_summary = {
        "in_csv_not_in_zip_count": len(skew_ids),
        "delta_records_fetched": delta_fetched,
        "delta_unresolved_count": len(delta_unresolved),
        "delta_unresolved": delta_unresolved[:50],
    }

    acquisition_completed_utc = utc_now_iso()

    manifest = {
        "source": "osv",
        "snapshot_id": snap_id,
        "snapshot_dir": str(snap_dir.relative_to(REPO_ROOT)).replace("\\", "/"),
        "acquisition_method": "https_streaming_resumable",
        "retrieval_started_utc": acquisition_started_utc,
        "retrieval_completed_utc": acquisition_completed_utc,
        "documentation_url": OSV_DOCS_URL,
        "source_version": {
            "all_zip_x_goog_generation": zip_meta["http_headers"].get("x_goog_generation"),
            "all_zip_last_modified": zip_meta["http_headers"].get("last_modified"),
            "all_zip_etag": zip_meta["http_headers"].get("etag"),
            "modified_csv_x_goog_generation": csv_meta["http_headers"].get("x_goog_generation"),
            "modified_csv_last_modified": csv_meta["http_headers"].get("last_modified"),
            "modified_csv_latest_entry": csv_stats.get("latest_modified_in_csv"),
        },
        "licensing": {
            "status": "mixed_upstream_licenses",
            "attribution_required": True,
            "notes": (
                "OSV aggregates advisories from multiple upstream sources with different licenses "
                "(e.g., CC-BY 4.0, CC0 1.0, MIT, Apache 2.0, BSD, CC-BY-SA 4.0, and Chainguard "
                "CC-BY-NC-ND 4.0 / Chainguard License for Commercial Scanners). "
                "Individual JSON records do not embed a license field; licensing must be tracked "
                "per upstream source/ecosystem prefix per https://google.github.io/osv.dev/data/."
            ),
            "reference_url": OSV_DOCS_URL,
        },
        "artifacts": [zip_meta, csv_meta],
        "archive_inspection": zip_stats,
        "modified_index_inspection": csv_stats,
        "snapshot_skew_reconciliation": skew_summary,
    }

    write_json(snap_dir / "snapshot_metadata.json", manifest)
    manifest_path = REPO_ROOT / "manifests" / f"osv_{snap_id}.manifest.json"
    write_json(manifest_path, manifest)
    update_latest_manifest_pointer(
        "osv",
        snap_id,
        str(manifest_path.relative_to(REPO_ROOT)).replace("\\", "/"),
    )
    logger.info("OSV acquisition complete. Manifest written to %s", manifest_path)
    return manifest_path


def main() -> None:
    parser = argparse.ArgumentParser(description="Acquire OSV vulnerability dataset snapshot.")
    parser.add_argument("--snapshot-id", default=None, help="Optional snapshot ID override (UTC timestamp).")
    parser.add_argument("--full-crc", action="store_true", help="Run full zipfile.testzip() CRC check after download.")
    args = parser.parse_args()
    acquire_osv(snapshot_id=args.snapshot_id, full_crc=args.full_crc)


if __name__ == "__main__":
    main()
