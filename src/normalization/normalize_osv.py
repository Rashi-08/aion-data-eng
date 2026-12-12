"""Parse and normalize an OSV all.zip snapshot into traceable normalized and quarantined outputs."""

from __future__ import annotations

import argparse
import json
import os
from collections import Counter
from pathlib import Path
from typing import Any

import orjson
import zstandard as zstd

from src.acquisition.common import REPO_ROOT, setup_logger, utc_now_iso, write_json
from src.normalization.common_contract import (
    NORMALIZATION_VERSION,
    build_provenance_envelope,
)
from src.normalization.licensing import resolve_osv_record_license
from src.normalization.rules import (
    derive_status_flags,
    extract_cves_and_ghsas,
    normalize_ecosystem,
    normalize_identifier,
    normalize_references,
    normalize_timestamp_utc,
)
from src.parsers.osv_parser import RawOSVRecord, iter_osv_zip_records, parse_osv_json


def normalize_osv_record(
    raw_rec: RawOSVRecord,
    doc: dict[str, Any],
    snapshot_id: str,
    zip_generation: str | None,
    retrieval_timestamp_utc: str = "",
) -> tuple[dict[str, Any] | None, dict[str, Any] | None, list[str]]:
    """Normalize one parsed OSV record while preserving source fields and raw provenance."""
    quarantine_reasons: list[str] = []
    warnings: list[str] = []

    raw_id = doc.get("id")
    norm_id, orig_id, id_kind = normalize_identifier(raw_id)
    if not norm_id:
        quarantine_reasons.append("missing_or_invalid_id")

    expected_fname_id = raw_rec.zip_member_path.rsplit("/", 1)[-1].removesuffix(".json")
    if raw_id != expected_fname_id:
        quarantine_reasons.append("filename_id_mismatch")

    mod_norm, mod_orig, mod_warn = normalize_timestamp_utc(doc.get("modified"))
    pub_norm, pub_orig, pub_warn = normalize_timestamp_utc(doc.get("published"))
    if mod_warn:
        quarantine_reasons.append(f"modified_{mod_warn}")
    if doc.get("modified") is None:
        quarantine_reasons.append("missing_modified_timestamp")
    if pub_warn:
        warnings.append(f"published_{pub_warn}")

    status_info = derive_status_flags(doc)
    if status_info["withdrawn_warning"]:
        warnings.append(f"withdrawn_{status_info['withdrawn_warning']}")

    if quarantine_reasons:
        return (
            None,
            {
                "source": "osv",
                "snapshot_id": snapshot_id,
                "all_zip_x_goog_generation": zip_generation,
                "zip_member_path": raw_rec.zip_member_path,
                "raw_sha256": raw_rec.raw_sha256,
                "zip_crc32": raw_rec.zip_crc32,
                "quarantine_reasons": quarantine_reasons,
                "raw_id": raw_id,
                "raw_record": doc,
            },
            warnings,
        )

    id_bundle = extract_cves_and_ghsas(
        norm_id,
        doc.get("aliases") or [],
        doc.get("related"),
        doc.get("upstream"),
    )

    affected_norm: list[dict[str, Any]] = []
    norm_ecosystems: list[str] = []
    seen_ecos: set[str] = set()
    for aff in doc.get("affected") or []:
        if not isinstance(aff, dict):
            warnings.append("malformed_affected_entry")
            continue
        pkg = aff.get("package") if isinstance(aff.get("package"), dict) else {}
        eco_info = normalize_ecosystem(pkg.get("ecosystem"))
        if eco_info.get("warning"):
            warnings.append(eco_info["warning"])
        eco_norm = eco_info["normalized"]
        if eco_norm and eco_norm not in seen_ecos:
            seen_ecos.add(eco_norm)
            norm_ecosystems.append(eco_norm)
        affected_norm.append(
            {
                "package_ecosystem_normalized": eco_norm,
                "package_ecosystem_original": eco_info["original"],
                "package_ecosystem_qualifier": eco_info["qualifier"],
                "package_name": pkg.get("name"),
                "package_purl": pkg.get("purl"),
                "ranges": aff.get("ranges"),
                "versions": aff.get("versions"),
                "ecosystem_specific": aff.get("ecosystem_specific"),
                "database_specific": aff.get("database_specific"),
            }
        )

    refs_norm, malformed_refs = normalize_references(doc.get("references"))
    if malformed_refs:
        warnings.append(f"malformed_references:{malformed_refs}")

    lic = resolve_osv_record_license(norm_id, raw_rec.zip_ecosystem_dir)
    if lic["license_status"] == "unclear_or_unverified":
        warnings.append("license_unverified")

    db_specific = doc.get("database_specific") if isinstance(doc.get("database_specific"), dict) else None

    validation_outcome = "VALID_WITH_WARNINGS" if warnings else "VALID"
    source_rel_ref = f"https://storage.googleapis.com/osv-vulnerabilities/all.zip#{raw_rec.zip_member_path}"
    contract_env = build_provenance_envelope(
        source_dataset="osv",
        original_source_id=str(raw_id),
        normalized_source_id=norm_id,
        source_release_or_snapshot=f"{snapshot_id} (gcs_gen:{zip_generation or 'unknown'})",
        retrieval_timestamp_utc=retrieval_timestamp_utc or snapshot_id,
        original_record_hash=raw_rec.raw_sha256,
        licensing=lic,
        original_source_reference=source_rel_ref,
        validation_outcome=validation_outcome,
        normalization_version=NORMALIZATION_VERSION,
    )

    normalized = {
        "source": "osv",
        "contract": contract_env,
        "source_record_id": norm_id,
        "source_record_id_original": orig_id,
        "id_kind": id_kind,
        "schema_version": doc.get("schema_version"),
        "status": status_info["status"],
        "is_withdrawn": status_info["is_withdrawn"],
        "withdrawn_utc": status_info["withdrawn_utc"],
        "withdrawn_original": status_info["withdrawn_original"],
        "mentions_rejected_marker": status_info["mentions_rejected_marker"],
        "mentions_disputed_marker": status_info["mentions_disputed_marker"],
        "published_utc": pub_norm,
        "published_original": pub_orig,
        "modified_utc": mod_norm,
        "modified_original": mod_orig,
        "identifiers": {
            "primary_id": norm_id,
            "raw_aliases": doc.get("aliases") or [],
            "raw_related": doc.get("related") or [],
            "raw_upstream": doc.get("upstream") or [],
            "cves": id_bundle["cves"],
            "ghsas": id_bundle["ghsas"],
            "other_aliases": id_bundle["other_aliases"],
            "related_cves": id_bundle["related_cves"],
            "related_ghsas": id_bundle["related_ghsas"],
            "upstream_cves": id_bundle["upstream_cves"],
            "upstream_ghsas": id_bundle["upstream_ghsas"],
            "upstream_other": id_bundle["upstream_other"],
        },
        "summary": doc.get("summary"),
        "details": doc.get("details"),
        "severity": doc.get("severity") or [],
        "affected": affected_norm,
        "normalized_ecosystems": norm_ecosystems,
        "references": refs_norm,
        "credits": doc.get("credits"),
        "database_specific": db_specific,
        "licensing": lic,
        "provenance": {
            "snapshot_id": snapshot_id,
            "all_zip_x_goog_generation": zip_generation,
            "zip_member_path": raw_rec.zip_member_path,
            "zip_ecosystem_dir": raw_rec.zip_ecosystem_dir,
            "zip_crc32": raw_rec.zip_crc32,
            "raw_sha256": raw_rec.raw_sha256,
        },
        "quality_warnings": warnings,
    }
    return normalized, None, warnings


def to_identity_index_entry(norm: dict[str, Any]) -> dict[str, Any]:
    """Compact projection for fast cross-source identity and conflict analysis."""
    ids = norm["identifiers"]
    db_spec = norm.get("database_specific")
    return {
        "source_record_id": norm["source_record_id"],
        "id_kind": norm["id_kind"],
        "status": norm["status"],
        "is_withdrawn": norm["is_withdrawn"],
        "mentions_rejected_marker": norm["mentions_rejected_marker"],
        "mentions_disputed_marker": norm["mentions_disputed_marker"],
        "published_utc": norm["published_utc"],
        "modified_utc": norm["modified_utc"],
        "cves": ids["cves"],
        "ghsas": ids["ghsas"],
        "related_cves": ids["related_cves"],
        "related_ghsas": ids["related_ghsas"],
        "upstream_cves": ids["upstream_cves"],
        "upstream_ghsas": ids["upstream_ghsas"],
        "ecosystems": norm["normalized_ecosystems"],
        "summary": norm.get("summary"),
        "database_specific_source": db_spec.get("source") if isinstance(db_spec, dict) else None,
        "license_spdx": norm["licensing"]["spdx_id"],
        "zip_member_path": norm["provenance"]["zip_member_path"],
    }


def process_osv_snapshot(manifest_path: Path) -> Path:
    """Parse, normalize, and quarantine an entire OSV all.zip snapshot."""
    with manifest_path.open("r", encoding="utf-8") as f:
        manifest = json.load(f)

    snapshot_id = manifest["snapshot_id"]
    zip_generation = manifest.get("source_version", {}).get("all_zip_x_goog_generation")
    retrieval_utc = manifest.get("retrieval_completed_utc") or manifest.get("retrieval_started_utc") or snapshot_id
    all_zip_path = REPO_ROOT / manifest["snapshot_dir"] / "all.zip"

    log_path = REPO_ROOT / "reports" / "logs" / f"normalize_osv_{snapshot_id}.log"
    logger = setup_logger(f"normalize_osv.{snapshot_id}", log_path)

    out_dir = REPO_ROOT / "data" / "normalized" / "osv" / snapshot_id
    quar_dir = REPO_ROOT / "data" / "quarantine" / "osv" / snapshot_id
    out_dir.mkdir(parents=True, exist_ok=True)
    quar_dir.mkdir(parents=True, exist_ok=True)

    records_path = out_dir / "records.jsonl.zst"
    tmp_records_path = out_dir / "records.jsonl.zst.tmp"
    index_path = out_dir / "identity_index.jsonl.zst"
    tmp_index_path = out_dir / "identity_index.jsonl.zst.tmp"
    quarantine_path = quar_dir / "quarantined.jsonl"
    tmp_quarantine_path = quar_dir / "quarantined.jsonl.tmp"

    counts = Counter()
    id_prefixes = Counter()
    statuses = Counter()
    schema_versions = Counter()
    ecosystems = Counter()
    license_spdx_counts = Counter()
    license_status_counts = Counter()
    unverified_prefixes = Counter()
    warning_counts = Counter()
    quarantine_reason_counts = Counter()
    seen_ids: set[str] = set()

    started_utc = utc_now_iso()
    logger.info("Starting OSV parse & normalize for snapshot %s (%s)", snapshot_id, all_zip_path)

    cctx_records = zstd.ZstdCompressor(level=3)
    cctx_index = zstd.ZstdCompressor(level=3)
    with (
        tmp_records_path.open("wb") as raw_out,
        cctx_records.stream_writer(raw_out) as writer,
        tmp_index_path.open("wb") as idx_raw_out,
        cctx_index.stream_writer(idx_raw_out) as idx_writer,
        tmp_quarantine_path.open("wb") as quar_out,
    ):
        for raw_rec in iter_osv_zip_records(all_zip_path):
            counts["total_json_files_scanned"] += 1
            doc, parse_err = parse_osv_json(raw_rec.raw_bytes)
            if parse_err is not None or doc is None:
                counts["parse_failed"] += 1
                counts["quarantined"] += 1
                quarantine_reason_counts[parse_err or "parse_error"] += 1
                quar_out.write(
                    orjson.dumps(
                        {
                            "source": "osv",
                            "snapshot_id": snapshot_id,
                            "zip_member_path": raw_rec.zip_member_path,
                            "raw_sha256": raw_rec.raw_sha256,
                            "quarantine_reasons": [parse_err or "parse_error"],
                        }
                    )
                    + b"\n"
                )
                continue

            counts["parsed_ok"] += 1
            norm, quar, warns = normalize_osv_record(
                raw_rec, doc, snapshot_id, zip_generation, retrieval_timestamp_utc=retrieval_utc
            )

            if quar is not None or norm is None:
                counts["quarantined"] += 1
                for r in (quar or {}).get("quarantine_reasons", []):
                    quarantine_reason_counts[r] += 1
                quar_out.write(orjson.dumps(quar) + b"\n")
                continue

            sid = norm["source_record_id"]
            if sid in seen_ids:
                counts["duplicate_ids"] += 1
                counts["quarantined"] += 1
                quarantine_reason_counts["duplicate_source_record_id"] += 1
                quar_out.write(
                    orjson.dumps(
                        {
                            "source": "osv",
                            "snapshot_id": snapshot_id,
                            "zip_member_path": raw_rec.zip_member_path,
                            "raw_sha256": raw_rec.raw_sha256,
                            "quarantine_reasons": ["duplicate_source_record_id"],
                            "source_record_id": sid,
                        }
                    )
                    + b"\n"
                )
                continue

            seen_ids.add(sid)
            counts["normalized_ok"] += 1
            id_prefixes[norm["id_kind"]] += 1
            statuses[norm["status"]] += 1
            schema_versions[str(norm.get("schema_version"))] += 1
            if norm["mentions_rejected_marker"]:
                counts["mentions_rejected_marker"] += 1
            if norm["mentions_disputed_marker"]:
                counts["mentions_disputed_marker"] += 1
            if norm["identifiers"]["cves"]:
                counts["records_with_direct_cve"] += 1
            if norm["identifiers"]["ghsas"]:
                counts["records_with_direct_ghsa"] += 1
            if norm["identifiers"]["upstream_cves"] or norm["identifiers"]["upstream_ghsas"]:
                counts["records_with_upstream_links"] += 1
            for eco in norm["normalized_ecosystems"]:
                ecosystems[eco] += 1
            lic = norm["licensing"]
            license_spdx_counts[lic["spdx_id"]] += 1
            license_status_counts[lic["license_status"]] += 1
            if lic["license_status"] == "unclear_or_unverified":
                unverified_prefixes[norm["id_kind"]] += 1
            for w in warns:
                warning_counts[w] += 1

            writer.write(orjson.dumps(norm) + b"\n")
            idx_writer.write(orjson.dumps(to_identity_index_entry(norm)) + b"\n")

            if counts["total_json_files_scanned"] % 250000 == 0:
                logger.info("  Processed %d OSV records...", counts["total_json_files_scanned"])

    os.replace(tmp_records_path, records_path)
    os.replace(tmp_index_path, index_path)
    os.replace(tmp_quarantine_path, quarantine_path)

    summary = {
        "source": "osv",
        "snapshot_id": snapshot_id,
        "all_zip_x_goog_generation": zip_generation,
        "started_utc": started_utc,
        "completed_utc": utc_now_iso(),
        "output_records_path": str(records_path.relative_to(REPO_ROOT)).replace("\\", "/"),
        "identity_index_path": str(index_path.relative_to(REPO_ROOT)).replace("\\", "/"),
        "quarantine_records_path": str(quarantine_path.relative_to(REPO_ROOT)).replace("\\", "/"),
        "counts": dict(counts),
        "unique_normalized_ids": len(seen_ids),
        "status_breakdown": dict(statuses),
        "schema_version_breakdown": dict(schema_versions.most_common()),
        "id_kind_breakdown": dict(id_prefixes.most_common()),
        "top_normalized_ecosystems": dict(ecosystems.most_common(40)),
        "license_spdx_breakdown": dict(license_spdx_counts.most_common()),
        "license_resolution_status": dict(license_status_counts.most_common()),
        "unverified_license_id_prefixes": dict(unverified_prefixes.most_common()),
        "warning_counts": dict(warning_counts.most_common(30)),
        "quarantine_reason_counts": dict(quarantine_reason_counts),
    }
    summary_path = out_dir / "summary.json"
    write_json(summary_path, summary)
    write_json(
        quar_dir / "quarantine_summary.json",
        {
            "source": "osv",
            "snapshot_id": snapshot_id,
            "quarantined_count": counts["quarantined"],
            "quarantine_reason_counts": dict(quarantine_reason_counts),
            "quarantine_file": str(quarantine_path.relative_to(REPO_ROOT)).replace("\\", "/"),
        },
    )
    logger.info("OSV normalization complete: %s", dict(counts))
    return summary_path


def main() -> None:
    parser = argparse.ArgumentParser(description="Parse and normalize OSV snapshot.")
    parser.add_argument("--manifest", type=Path, default=None)
    args = parser.parse_args()

    manifest_path = args.manifest
    if manifest_path is None:
        latest = json.loads((REPO_ROOT / "manifests" / "latest_snapshots.json").read_text(encoding="utf-8"))
        manifest_path = REPO_ROOT / latest["osv"]["manifest_path"]
    process_osv_snapshot(manifest_path)


if __name__ == "__main__":
    main()
