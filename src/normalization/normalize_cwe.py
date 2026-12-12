"""Parse, validate, and normalize the official MITRE CWE XML catalog."""

from __future__ import annotations

import argparse
import json
import os
import xml.etree.ElementTree as ET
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
from src.normalization.licensing import resolve_cwe_license
from src.parsers.cwe_parser import RawCWEElement, parse_cwe_catalog_zip


def _text(el: ET.Element | None) -> str | None:
    if el is None:
        return None
    val = " ".join("".join(el.itertext()).split())
    return val if val else None


def _extract_members(el: ET.Element, p: str) -> list[dict[str, Any]]:
    members: list[dict[str, Any]] = []
    for tag_parent in ("Relationships", "Members"):
        sec = el.find(f"{p}{tag_parent}")
        if sec is None:
            continue
        for child in sec:
            tag = child.tag.replace(p, "")
            if "CWE_ID" in child.attrib:
                members.append(
                    {
                        "relation": tag,
                        "target_cwe_id": f"CWE-{child.attrib['CWE_ID']}",
                        "view_id": child.attrib.get("View_ID"),
                    }
                )
    return members


def normalize_cwe_element(
    raw_el: RawCWEElement,
    ext_refs: dict[str, dict[str, Any]],
    snapshot_id: str,
    retrieval_utc: str,
    licensing: dict[str, Any],
) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    """Validate and normalize one CWE Weakness, Grouping, Category, or View."""
    el = raw_el.element
    p = f"{{{raw_el.namespace}}}" if raw_el.namespace else ""
    raw_id = raw_el.raw_numeric_id.strip()
    name = el.attrib.get("Name", "").strip()
    status = el.attrib.get("Status", "").strip()

    quarantine_reasons: list[str] = []
    if not raw_id or not raw_id.isdigit():
        quarantine_reasons.append("missing_or_non_numeric_cwe_id")
    if not name:
        quarantine_reasons.append("missing_name")
    if not status:
        quarantine_reasons.append("missing_status")
    if raw_el.record_kind == "weakness" and not el.attrib.get("Abstraction"):
        quarantine_reasons.append("missing_weakness_abstraction")

    if quarantine_reasons:
        return (
            None,
            {
                "source": "cwe",
                "snapshot_id": snapshot_id,
                "record_kind": raw_el.record_kind,
                "raw_id": raw_id,
                "raw_element_sha256": raw_el.raw_element_sha256,
                "quarantine_reasons": quarantine_reasons,
            },
        )

    cwe_id = f"CWE-{raw_id}"
    warnings: list[str] = []

    mapping_notes_el = el.find(f"{p}Mapping_Notes")
    mapping_usage = _text(mapping_notes_el.find(f"{p}Usage")) if mapping_notes_el is not None else None
    mapping_rationale = _text(mapping_notes_el.find(f"{p}Rationale")) if mapping_notes_el is not None else None

    related_weaknesses: list[dict[str, Any]] = []
    parent_cwe_ids: list[str] = []
    rw_sec = el.find(f"{p}Related_Weaknesses")
    if rw_sec is not None:
        for rw in rw_sec.findall(f"{p}Related_Weakness"):
            target_num = rw.attrib.get("CWE_ID", "").strip()
            nature = rw.attrib.get("Nature", "").strip()
            if not target_num:
                warnings.append("related_weakness_missing_target_id")
                continue
            target_id = f"CWE-{target_num}"
            entry = {
                "nature": nature,
                "target_cwe_id": target_id,
                "view_id": rw.attrib.get("View_ID"),
                "ordinal": rw.attrib.get("Ordinal"),
            }
            related_weaknesses.append(entry)
            if nature == "ChildOf" and target_id not in parent_cwe_ids:
                parent_cwe_ids.append(target_id)

    observed_cves: list[dict[str, Any]] = []
    oe_sec = el.find(f"{p}Observed_Examples")
    if oe_sec is not None:
        for oe in oe_sec.findall(f"{p}Observed_Example"):
            ref = _text(oe.find(f"{p}Reference"))
            desc = _text(oe.find(f"{p}Description"))
            link = _text(oe.find(f"{p}Link"))
            if ref:
                observed_cves.append({"reference": ref, "description": desc, "link": link})

    related_capec_ids: list[str] = []
    rap_sec = el.find(f"{p}Related_Attack_Patterns")
    if rap_sec is not None:
        for rap in rap_sec.findall(f"{p}Related_Attack_Pattern"):
            capec_num = rap.attrib.get("CAPEC_ID", "").strip()
            if capec_num:
                related_capec_ids.append(f"CAPEC-{capec_num}")

    taxonomy_mappings: list[dict[str, Any]] = []
    tm_sec = el.find(f"{p}Taxonomy_Mappings")
    if tm_sec is not None:
        for tm in tm_sec.findall(f"{p}Taxonomy_Mapping"):
            taxonomy_mappings.append(
                {
                    "taxonomy_name": tm.attrib.get("Taxonomy_Name"),
                    "entry_id": _text(tm.find(f"{p}Entry_ID")),
                    "entry_name": _text(tm.find(f"{p}Entry_Name")),
                    "mapping_fit": _text(tm.find(f"{p}Mapping_Fit")),
                }
            )

    platforms: dict[str, list[dict[str, Any]]] = {"languages": [], "technologies": []}
    ap_sec = el.find(f"{p}Applicable_Platforms")
    if ap_sec is not None:
        for lang in ap_sec.findall(f"{p}Language"):
            platforms["languages"].append(dict(lang.attrib))
        for tech in ap_sec.findall(f"{p}Technology"):
            platforms["technologies"].append(dict(tech.attrib))

    consequences: list[dict[str, Any]] = []
    cc_sec = el.find(f"{p}Common_Consequences")
    if cc_sec is not None:
        for cc in cc_sec.findall(f"{p}Consequence"):
            consequences.append(
                {
                    "scopes": [_text(s) for s in cc.findall(f"{p}Scope") if _text(s)],
                    "impacts": [_text(i) for i in cc.findall(f"{p}Impact") if _text(i)],
                    "note": _text(cc.find(f"{p}Note")),
                }
            )

    references: list[dict[str, Any]] = []
    ref_sec = el.find(f"{p}References")
    if ref_sec is not None:
        for ref in ref_sec.findall(f"{p}Reference"):
            ext_id = ref.attrib.get("External_Reference_ID")
            ext_meta = ext_refs.get(ext_id, {}) if ext_id else {}
            references.append(
                {
                    "external_reference_id": ext_id,
                    "section": ref.attrib.get("Section"),
                    "title": ext_meta.get("title"),
                    "url": ext_meta.get("url"),
                }
            )

    description = (
        _text(el.find(f"{p}Description"))
        or _text(el.find(f"{p}Summary"))
        or _text(el.find(f"{p}Objective"))
    )
    extended_description = _text(el.find(f"{p}Extended_Description"))

    source_ref_url = f"https://cwe.mitre.org/data/definitions/{raw_id}.html"
    validation_outcome = "VALID_WITH_WARNINGS" if warnings else "VALID"
    contract = build_provenance_envelope(
        source_dataset="cwe",
        original_source_id=raw_id,
        normalized_source_id=cwe_id,
        source_release_or_snapshot=f"{raw_el.catalog_version} ({raw_el.catalog_date})",
        retrieval_timestamp_utc=retrieval_utc,
        original_record_hash=raw_el.raw_element_sha256,
        licensing=licensing,
        original_source_reference=source_ref_url,
        validation_outcome=validation_outcome,
        normalization_version=NORMALIZATION_VERSION,
    )

    normalized = {
        "source": "cwe",
        "contract": contract,
        "cwe_id": cwe_id,
        "numeric_id": int(raw_id),
        "record_kind": raw_el.record_kind,
        "name": name,
        "status": status,
        "abstraction": el.attrib.get("Abstraction"),
        "structure": el.attrib.get("Structure"),
        "view_type": el.attrib.get("Type"),
        "catalog_version": raw_el.catalog_version,
        "catalog_date": raw_el.catalog_date,
        "description": description,
        "extended_description": extended_description,
        "mapping_notes": {
            "usage": mapping_usage,
            "rationale": mapping_rationale,
        },
        "parent_cwe_ids": parent_cwe_ids,
        "related_weaknesses": related_weaknesses,
        "member_relationships": _extract_members(el, p) if raw_el.record_kind != "weakness" else [],
        "applicable_platforms": platforms,
        "common_consequences": consequences,
        "observed_examples": observed_cves,
        "related_attack_patterns_capec": related_capec_ids,
        "taxonomy_mappings": taxonomy_mappings,
        "references": references,
        "quality_warnings": warnings,
    }
    return normalized, None


def process_cwe_snapshot(manifest_path: Path) -> Path:
    """Parse, validate, and normalize an entire MITRE CWE XML snapshot."""
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    snapshot_id = manifest["snapshot_id"]
    snap_dir = REPO_ROOT / manifest["snapshot_dir"]
    zip_path = snap_dir / "cwec_latest.xml.zip"
    retrieval_utc = manifest.get("retrieval_completed_utc") or manifest.get("retrieval_started_utc") or snapshot_id

    log_path = REPO_ROOT / "reports" / "logs" / f"normalize_cwe_{snapshot_id}.log"
    logger = setup_logger(f"normalize_cwe.{snapshot_id}", log_path)

    out_dir = REPO_ROOT / "data" / "normalized" / "cwe" / snapshot_id
    quar_dir = REPO_ROOT / "data" / "quarantine" / "cwe" / snapshot_id
    out_dir.mkdir(parents=True, exist_ok=True)
    quar_dir.mkdir(parents=True, exist_ok=True)

    catalog_meta, ext_refs, el_iter = parse_cwe_catalog_zip(zip_path)
    licensing = resolve_cwe_license(catalog_meta["catalog_version"])

    records_path = out_dir / "records.jsonl.zst"
    tmp_records_path = out_dir / "records.jsonl.zst.tmp"
    quar_path = quar_dir / "quarantined.jsonl"
    tmp_quar_path = quar_dir / "quarantined.jsonl.tmp"

    counts = Counter()
    kind_counts = Counter()
    status_counts = Counter()
    abstraction_counts = Counter()
    mapping_usage_counts = Counter()
    quar_reasons = Counter()
    seen_ids: set[str] = set()
    all_records: list[dict[str, Any]] = []

    started_utc = utc_now_iso()
    logger.info("Starting CWE parse & normalize for %s (v%s)", snapshot_id, catalog_meta["catalog_version"])

    cctx = zstd.ZstdCompressor(level=3)
    with (
        tmp_records_path.open("wb") as raw_out,
        cctx.stream_writer(raw_out) as writer,
        tmp_quar_path.open("wb") as quar_out,
    ):
        for raw_el in el_iter:
            counts["total_elements_scanned"] += 1
            counts["parsed_ok"] += 1

            norm, quar = normalize_cwe_element(raw_el, ext_refs, snapshot_id, retrieval_utc, licensing)
            if quar is not None or norm is None:
                counts["quarantined"] += 1
                for r in (quar or {}).get("quarantine_reasons", []):
                    quar_reasons[r] += 1
                quar_out.write(orjson.dumps(quar) + b"\n")
                continue

            cid = norm["cwe_id"]
            if cid in seen_ids:
                counts["duplicate_ids"] += 1
                counts["quarantined"] += 1
                quar_reasons["duplicate_cwe_id"] += 1
                quar_out.write(
                    orjson.dumps(
                        {
                            "source": "cwe",
                            "snapshot_id": snapshot_id,
                            "cwe_id": cid,
                            "record_kind": norm["record_kind"],
                            "quarantine_reasons": ["duplicate_cwe_id"],
                        }
                    )
                    + b"\n"
                )
                continue

            seen_ids.add(cid)
            counts["normalized_ok"] += 1
            kind_counts[norm["record_kind"]] += 1
            status_counts[norm["status"]] += 1
            if norm.get("abstraction"):
                abstraction_counts[norm["abstraction"]] += 1
            if norm["mapping_notes"]["usage"]:
                mapping_usage_counts[norm["mapping_notes"]["usage"]] += 1
            if norm["observed_examples"]:
                counts["records_with_observed_cve_examples"] += 1
            if norm["related_attack_patterns_capec"]:
                counts["records_with_capec_links"] += 1
            all_records.append(norm)
            writer.write(orjson.dumps(norm) + b"\n")

    # Referential integrity check on Related_Weaknesses target IDs
    dangling_targets = 0
    for rec in all_records:
        for rw in rec["related_weaknesses"]:
            if rw["target_cwe_id"] not in seen_ids:
                dangling_targets += 1

    os.replace(tmp_records_path, records_path)
    os.replace(tmp_quar_path, quar_path)

    summary = {
        "source": "cwe",
        "snapshot_id": snapshot_id,
        "catalog_version": catalog_meta["catalog_version"],
        "catalog_date": catalog_meta["catalog_date"],
        "xml_sha256": catalog_meta["xml_sha256"],
        "started_utc": started_utc,
        "completed_utc": utc_now_iso(),
        "output_records_path": str(records_path.relative_to(REPO_ROOT)).replace("\\", "/"),
        "quarantine_records_path": str(quar_path.relative_to(REPO_ROOT)).replace("\\", "/"),
        "counts": dict(counts),
        "unique_cwe_ids": len(seen_ids),
        "dangling_related_weakness_targets": dangling_targets,
        "record_kind_breakdown": dict(kind_counts),
        "status_breakdown": dict(status_counts),
        "weakness_abstraction_breakdown": dict(abstraction_counts),
        "mapping_usage_breakdown": dict(mapping_usage_counts),
        "quarantine_reason_counts": dict(quar_reasons),
        "licensing": licensing,
    }
    summary_path = out_dir / "summary.json"
    write_json(summary_path, summary)
    logger.info("CWE normalization complete: %s (dangling_targets=%d)", dict(counts), dangling_targets)
    return summary_path


def main() -> None:
    parser = argparse.ArgumentParser(description="Parse and normalize MITRE CWE snapshot.")
    parser.add_argument("--manifest", type=Path, default=None)
    args = parser.parse_args()

    manifest_path = args.manifest
    if manifest_path is None:
        latest = json.loads((REPO_ROOT / "manifests" / "latest_snapshots.json").read_text(encoding="utf-8"))
        manifest_path = REPO_ROOT / latest["cwe"]["manifest_path"]
    process_cwe_snapshot(manifest_path)


if __name__ == "__main__":
    main()
