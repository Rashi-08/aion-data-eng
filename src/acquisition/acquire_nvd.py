"""Acquire official NIST NVD CVE JSON 2.0 feeds (.meta + .json.gz) into an immutable timestamped snapshot."""

from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import time
from pathlib import Path
from typing import Any

import requests

from src.acquisition.acquire_osv import update_latest_manifest_pointer
from src.acquisition.common import (
    DEFAULT_TIMEOUT,
    REPO_ROOT,
    download_file_resumable,
    setup_logger,
    sha256_file,
    utc_now_iso,
    utc_snapshot_id,
    write_json,
)

NVD_FEEDS_BASE_URL = "https://nvd.nist.gov/feeds/json/cve/2.0"
NVD_API_BASE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"


def parse_nvd_meta(text: str) -> dict[str, Any]:
    """Parse key:value pairs from an official NVD .meta file."""
    out: dict[str, Any] = {}
    for line in text.splitlines():
        if ":" not in line:
            continue
        k, v = line.split(":", 1)
        k = k.strip()
        v = v.strip()
        if k in {"size", "zipSize", "gzSize"} and v.isdigit():
            out[k] = int(v)
        elif k == "sha256":
            out[k] = v.lower()
        else:
            out[k] = v
    return out


def gunzip_sha256_and_size(gz_path: Path, chunk_size: int = 4 * 1024 * 1024) -> tuple[str, int]:
    """Stream-decompress a .json.gz feed without writing raw JSON to disk and return (sha256, byte_size)."""
    h = hashlib.sha256()
    total = 0
    with gzip.open(gz_path, "rb") as gz:
        while True:
            chunk = gz.read(chunk_size)
            if not chunk:
                break
            h.update(chunk)
            total += len(chunk)
    return h.hexdigest(), total


def acquire_nvd(
    snapshot_id: str | None = None,
    years_start: int = 2002,
    years_end: int = 2026,
    include_recent_and_modified: bool = True,
) -> Path:
    """Download official NVD JSON 2.0 yearly + modified/recent feeds and verify .meta SHA-256 digests."""
    sid = snapshot_id or utc_snapshot_id()
    snap_dir = REPO_ROOT / "data" / "raw" / "nvd" / "snapshots" / sid
    snap_dir.mkdir(parents=True, exist_ok=True)
    log_path = REPO_ROOT / "reports" / "logs" / f"acquire_nvd_{sid}.log"
    logger = setup_logger(f"acquire_nvd.{sid}", log_path)

    started_utc = utc_now_iso()
    feed_names = [f"nvdcve-2.0-{y}" for y in range(years_start, years_end + 1)]
    if include_recent_and_modified:
        feed_names.extend(["nvdcve-2.0-modified", "nvdcve-2.0-recent"])

    artifacts: list[dict[str, Any]] = []
    feed_versions: dict[str, Any] = {}

    for fname in feed_names:
        meta_url = f"{NVD_FEEDS_BASE_URL}/{fname}.meta"
        gz_url = f"{NVD_FEEDS_BASE_URL}/{fname}.json.gz"
        meta_path = snap_dir / f"{fname}.meta"
        gz_path = snap_dir / f"{fname}.json.gz"

        logger.info("Fetching %s...", meta_url)
        meta_resp = requests.get(meta_url, timeout=DEFAULT_TIMEOUT)
        meta_resp.raise_for_status()
        meta_path.write_bytes(meta_resp.content)
        meta_text = meta_resp.text
        meta = parse_nvd_meta(meta_text)

        artifacts.append(
            {
                "filename": meta_path.name,
                "local_path": str(meta_path.relative_to(REPO_ROOT)).replace("\\", "/"),
                "source_url": meta_url,
                "size_bytes": meta_path.stat().st_size,
                "sha256": sha256_file(meta_path),
            }
        )

        # Retry up to 3 times if decompressed SHA-256 does not match official .meta sha256
        gz_info: dict[str, Any] = {}
        decomp_sha256 = ""
        decomp_size = 0
        for attempt in range(1, 4):
            gz_info = download_file_resumable(gz_url, gz_path, logger, verify_gcs_md5=False)
            decomp_sha256, decomp_size = gunzip_sha256_and_size(gz_path)
            if meta.get("sha256") and decomp_sha256 != meta["sha256"]:
                logger.warning(
                    "Decompressed SHA-256 mismatch for %s (attempt %d): got %s expected %s",
                    fname,
                    attempt,
                    decomp_sha256,
                    meta.get("sha256"),
                )
                gz_path.unlink(missing_ok=True)
                time.sleep(2)
                continue
            break

        if meta.get("sha256") and decomp_sha256 != meta["sha256"]:
            raise RuntimeError(
                f"Official NVD .meta SHA-256 verification failed for {fname}: "
                f"actual={decomp_sha256} expected={meta.get('sha256')}"
            )
        if meta.get("gzSize") and gz_path.stat().st_size != meta["gzSize"]:
            raise RuntimeError(
                f"Official NVD .meta gzSize mismatch for {fname}: "
                f"actual={gz_path.stat().st_size} expected={meta['gzSize']}"
            )

        artifacts.append(
            {
                "filename": gz_path.name,
                "local_path": str(gz_path.relative_to(REPO_ROOT)).replace("\\", "/"),
                "source_url": gz_url,
                "size_bytes": gz_info["size_bytes"],
                "sha256": gz_info["sha256"],
                "decompressed_json_size_bytes": decomp_size,
                "decompressed_json_sha256": decomp_sha256,
                "meta_last_modified": meta.get("lastModifiedDate"),
            }
        )
        feed_versions[fname] = {
            "lastModifiedDate": meta.get("lastModifiedDate"),
            "meta_size": meta.get("size"),
            "meta_gzSize": meta.get("gzSize"),
            "meta_uncompressed_sha256": meta.get("sha256"),
            "gz_sha256": gz_info["sha256"],
        }

    # Query NVD API 2.0 header for live totalResults cross-check (no full API scrape)
    api_probe: dict[str, Any] = {}
    try:
        r = requests.get(f"{NVD_API_BASE_URL}?resultsPerPage=1&startIndex=0", timeout=DEFAULT_TIMEOUT)
        r.raise_for_status()
        payload = r.json()
        api_probe = {
            "api_url": f"{NVD_API_BASE_URL}?resultsPerPage=1&startIndex=0",
            "totalResults": payload.get("totalResults"),
            "format": payload.get("format"),
            "version": payload.get("version"),
            "timestamp": payload.get("timestamp"),
        }
        logger.info("NVD API 2.0 probe totalResults=%s at %s", api_probe["totalResults"], api_probe["timestamp"])
    except Exception as exc:
        api_probe = {"error": str(exc)}
        logger.warning("NVD API 2.0 header probe failed (feeds already verified): %s", exc)

    completed_utc = utc_now_iso()
    manifest = {
        "source": "nvd",
        "snapshot_id": sid,
        "snapshot_dir": str(snap_dir.relative_to(REPO_ROOT)).replace("\\", "/"),
        "acquisition_method": "https_streaming_resumable_nvd_json_2_0_feeds_with_meta_sha256",
        "retrieval_started_utc": started_utc,
        "retrieval_completed_utc": completed_utc,
        "source_version": {
            "format": "NVD_CVE_2.0",
            "years_range": f"{years_start}-{years_end}",
            "includes_modified_and_recent": include_recent_and_modified,
            "modified_last_modified": feed_versions.get("nvdcve-2.0-modified", {}).get("lastModifiedDate"),
            "recent_last_modified": feed_versions.get("nvdcve-2.0-recent", {}).get("lastModifiedDate"),
            "api_2_0_probe": api_probe,
            "feeds": feed_versions,
        },
        "licensing": {
            "spdx_id": "US-GOV-PUBLIC-DOMAIN",
            "license_status": "verified_us_gov_public_domain",
            "terms_url": "https://nvd.nist.gov/terms",
            "documentation_url": "https://nvd.nist.gov/developers/vulnerabilities",
        },
        "artifacts": artifacts,
    }

    write_json(snap_dir / "snapshot_metadata.json", manifest)
    manifest_path = REPO_ROOT / "manifests" / f"nvd_{sid}.manifest.json"
    write_json(manifest_path, manifest)
    update_latest_manifest_pointer(
        "nvd",
        sid,
        str(manifest_path.relative_to(REPO_ROOT)).replace("\\", "/"),
    )
    logger.info("NVD snapshot %s complete (%d artifacts). Manifest: %s", sid, len(artifacts), manifest_path)
    return manifest_path


def main() -> None:
    parser = argparse.ArgumentParser(description="Acquire official NVD CVE JSON 2.0 feeds snapshot.")
    parser.add_argument("--snapshot-id", default=None)
    parser.add_argument("--years-start", type=int, default=2002)
    parser.add_argument("--years-end", type=int, default=2026)
    args = parser.parse_args()
    acquire_nvd(snapshot_id=args.snapshot_id, years_start=args.years_start, years_end=args.years_end)


if __name__ == "__main__":
    main()
