"""Acquire an immutable, timestamped snapshot of the official MITRE CWE XML catalog."""

from __future__ import annotations

import argparse
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path
from typing import Any

from src.acquisition.acquire_osv import update_latest_manifest_pointer
from src.acquisition.common import (
    REPO_ROOT,
    download_file_resumable,
    setup_logger,
    utc_now_iso,
    utc_snapshot_id,
    write_json,
)
from src.normalization.licensing import resolve_cwe_license

CWE_XML_ZIP_URL = "https://cwe.mitre.org/data/xml/cwec_latest.xml.zip"
CWE_XSD_URL = "https://cwe.mitre.org/data/xsd/cwe_schema_latest.xsd"
CWE_DOCS_URL = "https://cwe.mitre.org/data/downloads.html"


def inspect_cwe_zip_metadata(zip_path: Path) -> dict[str, Any]:
    """Read XML root attributes (Name, Version, Date) and element counts inside cwec_latest.xml.zip."""
    with zipfile.ZipFile(zip_path, "r") as zf:
        bad = zf.testzip()
        if bad is not None:
            raise zipfile.BadZipFile(f"CRC check failed inside {zip_path} at {bad}")
        xml_members = [i.filename for i in zf.infolist() if not i.is_dir() and i.filename.endswith(".xml")]
        if len(xml_members) != 1:
            raise RuntimeError(f"Expected 1 XML file inside {zip_path}, found: {xml_members}")
        xml_name = xml_members[0]
        with zf.open(xml_name, "r") as f:
            root = ET.parse(f).getroot()

    ns = root.tag.split("}")[0].lstrip("{") if "}" in root.tag else ""
    prefix = f"{{{ns}}}" if ns else ""

    def _count(section_tag: str, child_tag: str) -> int:
        sec = root.find(f"{prefix}{section_tag}")
        return len(sec.findall(f"{prefix}{child_tag}")) if sec is not None else 0

    return {
        "xml_member_filename": xml_name,
        "xml_namespace": ns,
        "catalog_name": root.attrib.get("Name"),
        "catalog_version": root.attrib.get("Version"),
        "catalog_date": root.attrib.get("Date"),
        "weaknesses_count": _count("Weaknesses", "Weakness"),
        "groupings_count": _count("Groupings", "Grouping"),
        "categories_count": _count("Categories", "Category"),
        "views_count": _count("Views", "View"),
        "external_references_count": _count("External_References", "External_Reference"),
    }


def acquire_cwe(snapshot_id: str | None = None) -> Path:
    """Acquire official MITRE CWE XML zip and XSD schema into an immutable snapshot."""
    snap_id = snapshot_id or utc_snapshot_id()
    log_path = REPO_ROOT / "reports" / "logs" / f"acquire_cwe_{snap_id}.log"
    logger = setup_logger(f"acquire_cwe.{snap_id}", log_path)

    snap_dir = REPO_ROOT / "data" / "raw" / "cwe" / "snapshots" / snap_id
    snap_dir.mkdir(parents=True, exist_ok=True)

    retrieval_started_utc = utc_now_iso()
    zip_path = snap_dir / "cwec_latest.xml.zip"
    xsd_path = snap_dir / "cwe_schema_latest.xsd"

    zip_meta = download_file_resumable(CWE_XML_ZIP_URL, zip_path, logger, verify_gcs_md5=False)
    xsd_meta = download_file_resumable(CWE_XSD_URL, xsd_path, logger, verify_gcs_md5=False)
    cwe_info = inspect_cwe_zip_metadata(zip_path)
    retrieval_completed_utc = utc_now_iso()

    manifest = {
        "source": "cwe",
        "snapshot_id": snap_id,
        "snapshot_dir": str(snap_dir.relative_to(REPO_ROOT)).replace("\\", "/"),
        "acquisition_method": "https_streaming_resumable",
        "retrieval_started_utc": retrieval_started_utc,
        "retrieval_completed_utc": retrieval_completed_utc,
        "documentation_url": CWE_DOCS_URL,
        "source_version": {
            "catalog_version": cwe_info["catalog_version"],
            "catalog_date": cwe_info["catalog_date"],
            "xml_member_filename": cwe_info["xml_member_filename"],
            "http_last_modified": zip_meta["http_headers"].get("last_modified"),
            "http_etag": zip_meta["http_headers"].get("etag"),
            "zip_size_bytes": zip_meta["size_bytes"],
        },
        "licensing": resolve_cwe_license(cwe_info["catalog_version"]),
        "artifacts": [zip_meta, xsd_meta],
        "archive_inspection": cwe_info,
    }

    write_json(snap_dir / "snapshot_metadata.json", manifest)
    manifest_path = REPO_ROOT / "manifests" / f"cwe_{snap_id}.manifest.json"
    write_json(manifest_path, manifest)
    update_latest_manifest_pointer(
        "cwe",
        snap_id,
        str(manifest_path.relative_to(REPO_ROOT)).replace("\\", "/"),
    )
    logger.info(
        "CWE acquisition complete (v%s, %d weaknesses). Manifest: %s",
        cwe_info["catalog_version"],
        cwe_info["weaknesses_count"],
        manifest_path,
    )
    return manifest_path


def main() -> None:
    parser = argparse.ArgumentParser(description="Acquire MITRE CWE XML snapshot.")
    parser.add_argument("--snapshot-id", default=None)
    args = parser.parse_args()
    acquire_cwe(snapshot_id=args.snapshot_id)


if __name__ == "__main__":
    main()
