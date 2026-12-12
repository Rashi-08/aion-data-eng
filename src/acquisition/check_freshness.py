"""Check snapshot freshness against upstream OSV, CWE, and MITRE ATT&CK sources."""

from __future__ import annotations

import argparse
import csv
import json
from datetime import timezone
from email.utils import parsedate_to_datetime
from pathlib import Path
from typing import Any

import requests

from src.acquisition.acquire_osv import OSV_ALL_ZIP_URL, OSV_MODIFIED_CSV_URL
from src.acquisition.common import DEFAULT_TIMEOUT, REPO_ROOT, utc_now_iso, write_json

CWE_LATEST_ZIP_URL = "https://cwe.mitre.org/data/xml/cwec_latest.xml.zip"
MITRE_ATTACK_INDEX_URL = "https://api.github.com/repos/mitre-attack/attack-stix-data/contents/index.json"
NVD_MODIFIED_META_URL = "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-modified.meta"
NVD_API_PROBE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0?resultsPerPage=1&startIndex=0"


def _http_date_to_iso_utc(http_date: str | None) -> str | None:
    if not http_date:
        return None
    try:
        return parsedate_to_datetime(http_date).astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except Exception:
        return None


def check_osv_freshness(osv_manifest: dict[str, Any], stream_delta: bool = True) -> dict[str, Any]:
    """Compare local OSV snapshot headers/index against remote GCS objects."""
    local_ver = osv_manifest.get("source_version", {})
    local_gen = local_ver.get("all_zip_x_goog_generation")
    local_etag = local_ver.get("all_zip_etag")
    local_last_mod = local_ver.get("all_zip_last_modified")
    local_zip_iso = _http_date_to_iso_utc(local_last_mod)
    local_csv_latest = local_ver.get("modified_csv_latest_entry")

    head_zip = requests.head(OSV_ALL_ZIP_URL, allow_redirects=True, timeout=DEFAULT_TIMEOUT)
    head_zip.raise_for_status()
    remote_gen = head_zip.headers.get("x-goog-generation")
    remote_etag = head_zip.headers.get("ETag")
    remote_last_mod = head_zip.headers.get("Last-Modified")
    remote_len = head_zip.headers.get("Content-Length")

    head_csv = requests.head(OSV_MODIFIED_CSV_URL, allow_redirects=True, timeout=DEFAULT_TIMEOUT)
    head_csv.raise_for_status()
    remote_csv_gen = head_csv.headers.get("x-goog-generation")

    is_stale = (remote_gen != local_gen) or (remote_etag != local_etag)

    delta_since_zip: int | None = None
    delta_since_csv: int | None = None
    latest_remote_entry: str | None = None
    delta_capped = False
    cutoff = min([c for c in (local_zip_iso, local_csv_latest) if c], default=None)
    if stream_delta and cutoff:
        cnt_zip = 0
        cnt_csv = 0
        scanned = 0
        max_scan = 200000
        with requests.get(OSV_MODIFIED_CSV_URL, stream=True, timeout=DEFAULT_TIMEOUT) as r:
            r.raise_for_status()
            lines = (line.decode("utf-8", errors="replace") for line in r.iter_lines())
            for row in csv.reader(lines):
                if not row:
                    continue
                ts = row[0]
                if latest_remote_entry is None:
                    latest_remote_entry = ts
                if ts <= cutoff:
                    break
                if local_zip_iso and ts > local_zip_iso:
                    cnt_zip += 1
                if local_csv_latest and ts > local_csv_latest:
                    cnt_csv += 1
                scanned += 1
                if scanned >= max_scan:
                    delta_capped = True
                    break
        delta_since_zip = cnt_zip if local_zip_iso else None
        delta_since_csv = cnt_csv if local_csv_latest else None

    return {
        "source": "osv",
        "snapshot_id": osv_manifest.get("snapshot_id"),
        "checked_utc": utc_now_iso(),
        "is_stale": is_stale,
        "local": {
            "x_goog_generation": local_gen,
            "etag": local_etag,
            "last_modified": local_last_mod,
            "all_zip_last_modified_utc": local_zip_iso,
            "modified_csv_latest_entry": local_csv_latest,
        },
        "remote": {
            "x_goog_generation": remote_gen,
            "etag": remote_etag,
            "last_modified": remote_last_mod,
            "content_length": remote_len,
            "modified_csv_x_goog_generation": remote_csv_gen,
            "modified_csv_latest_entry": latest_remote_entry,
        },
        "new_or_modified_entries_since_all_zip": delta_since_zip,
        "new_or_modified_entries_since_modified_csv": delta_since_csv,
        "delta_scan_capped": delta_capped,
    }


def check_cwe_freshness(cwe_manifest: dict[str, Any]) -> dict[str, Any]:
    """Compare local CWE archive HTTP headers (ETag/Last-Modified/Content-Length) against remote."""
    local_ver = cwe_manifest.get("source_version", {})
    head = requests.head(CWE_LATEST_ZIP_URL, allow_redirects=True, timeout=DEFAULT_TIMEOUT)
    head.raise_for_status()
    remote_etag = head.headers.get("ETag")
    remote_lm = head.headers.get("Last-Modified")
    remote_len = head.headers.get("Content-Length")
    is_stale = (
        (remote_etag and remote_etag != local_ver.get("http_etag"))
        or (remote_lm and remote_lm != local_ver.get("http_last_modified"))
        or (remote_len and str(local_ver.get("zip_size_bytes")) != str(remote_len))
    )
    return {
        "source": "cwe",
        "snapshot_id": cwe_manifest.get("snapshot_id"),
        "checked_utc": utc_now_iso(),
        "is_stale": bool(is_stale),
        "local": local_ver,
        "remote": {"etag": remote_etag, "last_modified": remote_lm, "content_length": remote_len},
    }


def check_mitre_freshness(mitre_manifest: dict[str, Any]) -> dict[str, Any]:
    """Compare local MITRE ATT&CK domain versions against remote attack-stix-data index.json."""
    local_versions = mitre_manifest.get("source_version", {}).get("domain_versions", {})
    resp = requests.get(
        MITRE_ATTACK_INDEX_URL,
        headers={"Accept": "application/vnd.github.raw"},
        timeout=DEFAULT_TIMEOUT,
    )
    resp.raise_for_status()
    idx = resp.json()
    remote_versions: dict[str, str] = {}
    for col in idx.get("collections", []):
        name = col.get("name", "")
        versions = col.get("versions", [])
        if versions:
            # First item in attack-stix-data index.json is the latest release
            remote_versions[col.get("id") or name] = versions[0].get("version")

    diffs: dict[str, Any] = {}
    for col_id, local_v in local_versions.items():
        rem_v = remote_versions.get(col_id)
        if rem_v != local_v:
            diffs[col_id] = {"local_version": local_v, "remote_latest_version": rem_v}

    return {
        "source": "mitre",
        "snapshot_id": mitre_manifest.get("snapshot_id"),
        "checked_utc": utc_now_iso(),
        "is_stale": bool(diffs),
        "local_domain_versions": local_versions,
        "remote_latest_versions": {k: remote_versions.get(k) for k in local_versions},
        "version_differences": diffs,
    }


def check_nvd_freshness(nvd_manifest: dict[str, Any]) -> dict[str, Any]:
    """Compare local NVD modified.meta digest/date and API 2.0 totalResults against remote."""
    local_ver = nvd_manifest.get("source_version", {})
    local_mod_meta = local_ver.get("feeds", {}).get("nvdcve-2.0-modified", {})
    local_sha = local_mod_meta.get("meta_uncompressed_sha256")
    local_mod_dt = local_mod_meta.get("lastModifiedDate")
    local_total = local_ver.get("api_2_0_probe", {}).get("totalResults")

    meta_resp = requests.get(NVD_MODIFIED_META_URL, timeout=DEFAULT_TIMEOUT)
    meta_resp.raise_for_status()
    rem_meta: dict[str, str] = {}
    for line in meta_resp.text.splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            rem_meta[k.strip()] = v.strip()

    rem_sha = (rem_meta.get("sha256") or "").lower()
    rem_mod_dt = rem_meta.get("lastModifiedDate")
    rem_total: int | None = None
    try:
        api_r = requests.get(NVD_API_PROBE_URL, timeout=DEFAULT_TIMEOUT)
        api_r.raise_for_status()
        rem_total = api_r.json().get("totalResults")
    except Exception:
        rem_total = None

    is_stale = (
        (bool(rem_sha) and rem_sha != local_sha)
        or (bool(rem_mod_dt) and rem_mod_dt != local_mod_dt)
        or (rem_total is not None and local_total is not None and rem_total != local_total)
    )
    return {
        "source": "nvd",
        "snapshot_id": nvd_manifest.get("snapshot_id"),
        "checked_utc": utc_now_iso(),
        "is_stale": is_stale,
        "local": {
            "modified_last_modified": local_mod_dt,
            "modified_sha256": local_sha,
            "api_total_results": local_total,
        },
        "remote": {
            "modified_last_modified": rem_mod_dt,
            "modified_sha256": rem_sha,
            "api_total_results": rem_total,
        },
    }


def load_manifest(path: Path) -> dict[str, Any]:
    with path.open("r", encoding="utf-8") as f:
        return json.load(f)


def main() -> None:
    parser = argparse.ArgumentParser(description="Check freshness of OSV, NVD, CWE, and MITRE snapshots.")
    parser.add_argument("--no-stream-delta", action="store_true", help="Skip streaming remote modified_id.csv delta.")
    parser.add_argument("--output", type=Path, default=REPO_ROOT / "reports" / "freshness_check.json")
    args = parser.parse_args()

    latest_ptr_path = REPO_ROOT / "manifests" / "latest_snapshots.json"
    latest_ptr = load_manifest(latest_ptr_path) if latest_ptr_path.exists() else {}

    results: dict[str, Any] = {"checked_utc": utc_now_iso(), "sources": {}}
    if "osv" in latest_ptr:
        mpath = REPO_ROOT / latest_ptr["osv"]["manifest_path"]
        if mpath.exists():
            results["sources"]["osv"] = check_osv_freshness(
                load_manifest(mpath), stream_delta=not args.no_stream_delta
            )
    if "nvd" in latest_ptr:
        mpath = REPO_ROOT / latest_ptr["nvd"]["manifest_path"]
        if mpath.exists():
            results["sources"]["nvd"] = check_nvd_freshness(load_manifest(mpath))
    if "cwe" in latest_ptr:
        mpath = REPO_ROOT / latest_ptr["cwe"]["manifest_path"]
        if mpath.exists():
            results["sources"]["cwe"] = check_cwe_freshness(load_manifest(mpath))
    if "mitre" in latest_ptr:
        mpath = REPO_ROOT / latest_ptr["mitre"]["manifest_path"]
        if mpath.exists():
            results["sources"]["mitre"] = check_mitre_freshness(load_manifest(mpath))

    write_json(args.output, results)
    print(json.dumps(results, indent=2))


if __name__ == "__main__":
    main()
