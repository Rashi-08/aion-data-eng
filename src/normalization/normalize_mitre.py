"""Parse, validate, and normalize MITRE ATT&CK STIX 2.1 domain bundles."""

from __future__ import annotations

import argparse
import json
import os
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

import orjson
import zstandard as zstd

from src.acquisition.common import REPO_ROOT, setup_logger, utc_now_iso, write_json
from src.normalization.common_contract import (
    NORMALIZATION_VERSION,
    build_provenance_envelope,
)
from src.normalization.licensing import resolve_mitre_attack_license
from src.normalization.rules import normalize_timestamp_utc
from src.parsers.mitre_parser import RawSTIXObject, iter_mitre_stix_bundles

MITRE_EXT_SOURCES = {"mitre-attack", "mitre-mobile-attack", "mitre-ics-attack"}


def _extract_attack_id_and_refs(obj: dict[str, Any]) -> tuple[str | None, str | None, list[str], list[dict[str, Any]]]:
    attack_id: str | None = None
    mitre_url: str | None = None
    capec_ids: list[str] = []
    ext_refs_clean: list[dict[str, Any]] = []

    for er in obj.get("external_references") or []:
        if not isinstance(er, dict):
            continue
        sn = er.get("source_name")
        eid = er.get("external_id")
        url = er.get("url")
        if sn in MITRE_EXT_SOURCES and eid and attack_id is None:
            attack_id = str(eid).strip()
            mitre_url = url
        elif sn == "capec" and eid:
            capec_norm = f"CAPEC-{eid}" if not str(eid).startswith("CAPEC-") else str(eid)
            if capec_norm not in capec_ids:
                capec_ids.append(capec_norm)
        ext_refs_clean.append(
            {
                "source_name": sn,
                "external_id": eid,
                "url": url,
                "description": er.get("description"),
            }
        )
    return attack_id, mitre_url, capec_ids, ext_refs_clean


def normalize_stix_object(
    raw: RawSTIXObject,
    snapshot_id: str,
    commit_sha: str,
    retrieval_utc: str,
    licensing: dict[str, Any],
) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    """Validate and normalize one STIX 2.1 object while preserving STIX semantics."""
    obj = raw.raw_obj
    quarantine_reasons: list[str] = []
    if raw.stix_type == "INVALID_NON_OBJECT":
        quarantine_reasons.append("stix_object_not_dict")
    if not raw.stix_id:
        quarantine_reasons.append("missing_stix_id")
    if not raw.stix_type:
        quarantine_reasons.append("missing_stix_type")
    if raw.stix_type == "relationship":
        if not obj.get("source_ref") or not obj.get("target_ref") or not obj.get("relationship_type"):
            quarantine_reasons.append("incomplete_stix_relationship")

    if quarantine_reasons:
        return (
            None,
            {
                "source": "mitre",
                "snapshot_id": snapshot_id,
                "domain": raw.domain,
                "stix_id": raw.stix_id,
                "stix_type": raw.stix_type,
                "raw_obj_sha256": raw.raw_obj_sha256,
                "quarantine_reasons": quarantine_reasons,
            },
        )

    warnings: list[str] = []
    created_norm, created_orig, c_warn = normalize_timestamp_utc(obj.get("created"))
    modified_norm, modified_orig, m_warn = normalize_timestamp_utc(obj.get("modified"))
    if c_warn:
        warnings.append(f"created_{c_warn}")
    if m_warn:
        warnings.append(f"modified_{m_warn}")

    attack_id, mitre_url, capec_ids, ext_refs = _extract_attack_id_and_refs(obj)
    source_ref = (
        mitre_url
        or f"https://github.com/mitre-attack/attack-stix-data/blob/{commit_sha}/{raw.domain}/{raw.bundle_filename}#{raw.stix_id}"
    )
    validation_outcome = "VALID_WITH_WARNINGS" if warnings else "VALID"

    contract = build_provenance_envelope(
        source_dataset="mitre",
        original_source_id=raw.stix_id,
        normalized_source_id=f"{raw.domain}:{raw.stix_id}",
        source_release_or_snapshot=f"{raw.domain}@v{raw.bundle_version} (commit:{commit_sha[:12]})",
        retrieval_timestamp_utc=retrieval_utc,
        original_record_hash=raw.raw_obj_sha256,
        licensing=licensing,
        original_source_reference=source_ref,
        validation_outcome=validation_outcome,
        normalization_version=NORMALIZATION_VERSION,
    )

    is_deprecated = bool(obj.get("x_mitre_deprecated", False))
    is_revoked = bool(obj.get("revoked", False))

    kill_chain = [
        {"kill_chain_name": kc.get("kill_chain_name"), "phase_name": kc.get("phase_name")}
        for kc in (obj.get("kill_chain_phases") or [])
        if isinstance(kc, dict)
    ]

    normalized = {
        "source": "mitre",
        "contract": contract,
        "domain": raw.domain,
        "bundle_version": raw.bundle_version,
        "stix_id": raw.stix_id,
        "stix_type": raw.stix_type,
        "attack_id": attack_id,
        "name": obj.get("name"),
        "description": obj.get("description"),
        "status": "revoked" if is_revoked else ("deprecated" if is_deprecated else "active"),
        "is_deprecated": is_deprecated,
        "is_revoked": is_revoked,
        "created_utc": created_norm,
        "created_original": created_orig,
        "modified_utc": modified_norm,
        "modified_original": modified_orig,
        "x_mitre_version": obj.get("x_mitre_version"),
        "x_mitre_domains": obj.get("x_mitre_domains") or [],
        "x_mitre_platforms": obj.get("x_mitre_platforms") or [],
        "x_mitre_is_subtechnique": obj.get("x_mitre_is_subtechnique"),
        "x_mitre_shortname": obj.get("x_mitre_shortname"),
        "kill_chain_phases": kill_chain,
        "capec_ids": capec_ids,
        "external_references": ext_refs,
        # Relationship-specific fields (None for non-relationship STIX objects)
        "relationship_type": obj.get("relationship_type") if raw.stix_type == "relationship" else None,
        "source_ref": obj.get("source_ref") if raw.stix_type == "relationship" else None,
        "target_ref": obj.get("target_ref") if raw.stix_type == "relationship" else None,
        "quality_warnings": warnings,
    }
    return normalized, None


def process_mitre_snapshot(manifest_path: Path) -> Path:
    """Parse, validate, and normalize pinned MITRE ATT&CK STIX 2.1 bundles."""
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    snapshot_id = manifest["snapshot_id"]
    commit_sha = manifest["source_version"]["commit_sha"]
    release_label = manifest["source_version"]["release_label"]
    retrieval_utc = manifest.get("retrieval_completed_utc") or manifest.get("retrieval_started_utc") or snapshot_id
    pinned_bundles = manifest["pinned_domain_bundles"]
    licensing = resolve_mitre_attack_license(release_label)

    log_path = REPO_ROOT / "reports" / "logs" / f"normalize_mitre_{snapshot_id}.log"
    logger = setup_logger(f"normalize_mitre.{snapshot_id}", log_path)

    out_dir = REPO_ROOT / "data" / "normalized" / "mitre" / snapshot_id
    quar_dir = REPO_ROOT / "data" / "quarantine" / "mitre" / snapshot_id
    out_dir.mkdir(parents=True, exist_ok=True)
    quar_dir.mkdir(parents=True, exist_ok=True)

    records_path = out_dir / "records.jsonl.zst"
    tmp_records_path = out_dir / "records.jsonl.zst.tmp"
    rels_path = out_dir / "relationships.jsonl.zst"
    tmp_rels_path = out_dir / "relationships.jsonl.zst.tmp"
    quar_path = quar_dir / "quarantined.jsonl"
    tmp_quar_path = quar_dir / "quarantined.jsonl.tmp"

    counts = Counter()
    domain_counts = Counter()
    type_counts = Counter()
    status_counts = Counter()
    rel_type_counts = Counter()
    quar_reasons = Counter()
    seen_domain_stix_ids: dict[str, set[str]] = defaultdict(set)
    relationships_by_domain: dict[str, list[tuple[str, str]]] = defaultdict(list)

    started_utc = utc_now_iso()
    logger.info("Starting MITRE ATT&CK STIX 2.1 parse & normalize for %s (%s)", snapshot_id, release_label)

    # First pass across lightweight STIX bundles (~66 MB) to capture explicit revoked-by replacement targets
    revoked_by_map: dict[tuple[str, str], list[str]] = defaultdict(list)
    for raw in iter_mitre_stix_bundles(pinned_bundles, REPO_ROOT):
        if raw.stix_type == "relationship" and raw.raw_obj.get("relationship_type") == "revoked-by":
            s_ref = str(raw.raw_obj.get("source_ref") or "").lower()
            t_ref = str(raw.raw_obj.get("target_ref") or "").lower()
            if s_ref and t_ref and t_ref not in revoked_by_map[(raw.domain, s_ref)]:
                revoked_by_map[(raw.domain, s_ref)].append(t_ref)

    cctx_rec = zstd.ZstdCompressor(level=3)
    cctx_rel = zstd.ZstdCompressor(level=3)

    with (
        tmp_records_path.open("wb") as f_rec,
        cctx_rec.stream_writer(f_rec) as w_rec,
        tmp_rels_path.open("wb") as f_rel,
        cctx_rel.stream_writer(f_rel) as w_rel,
        tmp_quar_path.open("wb") as w_quar,
    ):
        for raw in iter_mitre_stix_bundles(pinned_bundles, REPO_ROOT):
            counts["total_objects_scanned"] += 1
            counts["parsed_ok"] += 1

            norm, quar = normalize_stix_object(raw, snapshot_id, commit_sha, retrieval_utc, licensing)
            if quar is not None or norm is None:
                counts["quarantined"] += 1
                for r in (quar or {}).get("quarantine_reasons", []):
                    quar_reasons[r] += 1
                w_quar.write(orjson.dumps(quar) + b"\n")
                continue

            if norm["stix_id"] in seen_domain_stix_ids[norm["domain"]]:
                counts["duplicate_ids"] += 1
                counts["quarantined"] += 1
                quar_reasons["duplicate_stix_id_within_domain"] += 1
                w_quar.write(
                    orjson.dumps(
                        {
                            "source": "mitre",
                            "snapshot_id": snapshot_id,
                            "domain": norm["domain"],
                            "stix_id": norm["stix_id"],
                            "stix_type": norm["stix_type"],
                            "quarantine_reasons": ["duplicate_stix_id_within_domain"],
                        }
                    )
                    + b"\n"
                )
                continue

            seen_domain_stix_ids[norm["domain"]].add(norm["stix_id"])
            norm["revoked_by_refs"] = revoked_by_map.get((norm["domain"], norm["stix_id"].lower()), [])
            if norm["revoked_by_refs"]:
                counts["objects_with_revoked_by_replacement"] += 1
            counts["normalized_ok"] += 1
            domain_counts[norm["domain"]] += 1
            type_counts[norm["stix_type"]] += 1
            status_counts[norm["status"]] += 1
            if norm["attack_id"]:
                counts["objects_with_attack_id"] += 1
            if norm["capec_ids"]:
                counts["objects_with_capec_links"] += 1

            line = orjson.dumps(norm) + b"\n"
            w_rec.write(line)
            if norm["stix_type"] == "relationship":
                counts["relationship_edges"] += 1
                rel_type_counts[norm["relationship_type"] or "unknown"] += 1
                relationships_by_domain[norm["domain"]].append((norm["source_ref"], norm["target_ref"]))
                w_rel.write(line)

    # Check referential integrity of STIX relationships within each domain bundle
    dangling_refs = 0
    for dom, pairs in relationships_by_domain.items():
        valid_ids = seen_domain_stix_ids[dom]
        for s_ref, t_ref in pairs:
            if s_ref not in valid_ids or t_ref not in valid_ids:
                dangling_refs += 1

    os.replace(tmp_records_path, records_path)
    os.replace(tmp_rels_path, rels_path)
    os.replace(tmp_quar_path, quar_path)

    summary = {
        "source": "mitre",
        "dataset": "mitre_attack_stix_2_1",
        "snapshot_id": snapshot_id,
        "commit_sha": commit_sha,
        "release_label": release_label,
        "domain_versions": manifest["source_version"]["domain_versions"],
        "started_utc": started_utc,
        "completed_utc": utc_now_iso(),
        "output_records_path": str(records_path.relative_to(REPO_ROOT)).replace("\\", "/"),
        "output_relationships_path": str(rels_path.relative_to(REPO_ROOT)).replace("\\", "/"),
        "quarantine_records_path": str(quar_path.relative_to(REPO_ROOT)).replace("\\", "/"),
        "counts": dict(counts),
        "unique_stix_ids_per_domain": {d: len(s) for d, s in seen_domain_stix_ids.items()},
        "dangling_relationship_endpoints": dangling_refs,
        "domain_object_counts": dict(domain_counts),
        "stix_type_breakdown": dict(type_counts.most_common()),
        "status_breakdown": dict(status_counts),
        "relationship_type_breakdown": dict(rel_type_counts.most_common()),
        "quarantine_reason_counts": dict(quar_reasons),
        "licensing": licensing,
    }
    summary_path = out_dir / "summary.json"
    write_json(summary_path, summary)
    logger.info("MITRE ATT&CK normalization complete: %s (dangling_refs=%d)", dict(counts), dangling_refs)
    return summary_path


def main() -> None:
    parser = argparse.ArgumentParser(description="Parse and normalize MITRE ATT&CK STIX 2.1 snapshot.")
    parser.add_argument("--manifest", type=Path, default=None)
    args = parser.parse_args()

    manifest_path = args.manifest
    if manifest_path is None:
        latest = json.loads((REPO_ROOT / "manifests" / "latest_snapshots.json").read_text(encoding="utf-8"))
        manifest_path = REPO_ROOT / latest["mitre"]["manifest_path"]
    process_mitre_snapshot(manifest_path)


if __name__ == "__main__":
    main()
