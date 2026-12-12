"""Parse, validate, and normalize official NIST NVD CVE JSON 2.0 snapshots.

Preserves:
- Rejected (`vulnStatus == "Rejected"`) and disputed (`cveTags`) records without dropping.
- Every CVSS metric version (v4.0, v3.1, v3.0, v2) and its source/type provenance (Primary vs Secondary).
- Every CWE weakness classification with original source/type provenance (R04).
- Exact boolean CPE `configurations` trees (`nodes` operator/negate + `cpeMatch` bounds) without
  fabricating package PURLs.
- Explicit overlap reconciliation across yearly feeds and `modified`/`recent` feeds by `lastModified`
  while flagging same-timestamp conflicting payloads to quarantine.
"""

from __future__ import annotations

import argparse
import json
import os
import re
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
from src.normalization.licensing import resolve_nvd_license
from src.normalization.rules import normalize_identifier, normalize_nvd_timestamp_utc, normalize_references
from src.parsers.nvd_parser import RawNVDVulnerability, iter_nvd_feed_gz

CWE_TOKEN_RE = re.compile(r"^CWE-(\d+)$", re.IGNORECASE)


def _extract_nvd_metrics(metrics_obj: dict[str, Any] | None) -> list[dict[str, Any]]:
    if not isinstance(metrics_obj, dict):
        return []
    out: list[dict[str, Any]] = []
    for metric_key, items in metrics_obj.items():
        if not isinstance(items, list):
            continue
        for item in items:
            if not isinstance(item, dict):
                continue
            cvss_data = item.get("cvssData") if isinstance(item.get("cvssData"), dict) else {}
            out.append(
                {
                    "metric_key": metric_key,
                    "source": item.get("source"),
                    "type": item.get("type"),
                    "version": cvss_data.get("version"),
                    "vector_string": cvss_data.get("vectorString"),
                    "base_score": cvss_data.get("baseScore"),
                    "base_severity": cvss_data.get("baseSeverity") or item.get("baseSeverity"),
                    "exploitability_score": item.get("exploitabilityScore"),
                    "impact_score": item.get("impactScore"),
                }
            )
    return out


def _extract_nvd_weaknesses(weaknesses_raw: list[Any] | None) -> tuple[list[dict[str, Any]], list[str]]:
    entries: list[dict[str, Any]] = []
    unique_cwes: list[str] = []
    seen_cwes: set[str] = set()
    for wk in weaknesses_raw or []:
        if not isinstance(wk, dict):
            continue
        src = wk.get("source")
        wtype = wk.get("type")
        for desc in wk.get("description") or []:
            if not isinstance(desc, dict):
                continue
            val = str(desc.get("value") or "").strip()
            lang = desc.get("lang")
            m = CWE_TOKEN_RE.match(val)
            cwe_id = f"CWE-{int(m.group(1))}" if m else None
            entries.append(
                {
                    "source": src,
                    "type": wtype,
                    "lang": lang,
                    "raw_value": val,
                    "cwe_id": cwe_id,
                    "is_noinfo_or_other": val in {"NVD-CWE-noinfo", "NVD-CWE-Other"},
                }
            )
            if cwe_id and cwe_id not in seen_cwes:
                seen_cwes.add(cwe_id)
                unique_cwes.append(cwe_id)
    return entries, unique_cwes


def normalize_nvd_cve(
    raw: RawNVDVulnerability,
    snapshot_id: str,
    retrieval_utc: str,
    licensing: dict[str, Any],
) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    """Validate and normalize one NVD CVE 2.0 record."""
    cve = raw.raw_cve
    raw_id = raw.cve_id
    norm_id, orig_id, id_kind = normalize_identifier(raw_id)

    quarantine_reasons: list[str] = []
    warnings: list[str] = []

    if not norm_id or id_kind != "CVE":
        quarantine_reasons.append("missing_or_invalid_cve_id")

    mod_norm, mod_orig, mod_warn = normalize_nvd_timestamp_utc(cve.get("lastModified"))
    pub_norm, pub_orig, pub_warn = normalize_nvd_timestamp_utc(cve.get("published"))
    if mod_warn:
        quarantine_reasons.append(f"lastModified_{mod_warn}")
    if cve.get("lastModified") is None:
        quarantine_reasons.append("missing_lastModified_timestamp")
    if pub_warn:
        warnings.append(f"published_{pub_warn}")

    if quarantine_reasons:
        return (
            None,
            {
                "source": "nvd",
                "snapshot_id": snapshot_id,
                "feed_filename": raw.feed_filename,
                "raw_id": raw_id,
                "raw_sha256": raw.raw_sha256,
                "quarantine_reasons": quarantine_reasons,
                "raw_record": cve,
            },
        )

    assert norm_id is not None
    vuln_status = cve.get("vulnStatus")
    is_rejected = vuln_status == "Rejected"
    cve_tags = [
        {
            "source_identifier": t.get("sourceIdentifier"),
            "tags": t.get("tags") or [],
        }
        for t in (cve.get("cveTags") or [])
        if isinstance(t, dict)
    ]
    all_tags_flat = {str(tag).lower() for item in cve_tags for tag in item["tags"]}

    descriptions = [
        {"lang": d.get("lang"), "value": d.get("value")}
        for d in (cve.get("descriptions") or [])
        if isinstance(d, dict)
    ]
    en_desc = next((d["value"] for d in descriptions if d.get("lang") == "en"), None)

    metrics = _extract_nvd_metrics(cve.get("metrics"))
    weakness_entries, cwe_ids = _extract_nvd_weaknesses(cve.get("weaknesses"))
    configurations = cve.get("configurations") if isinstance(cve.get("configurations"), list) else []
    refs_norm, malformed_refs = normalize_references(cve.get("references"))
    if malformed_refs:
        warnings.append(f"malformed_references:{malformed_refs}")

    source_ref = f"https://nvd.nist.gov/vuln/detail/{norm_id}"
    validation_outcome = "VALID_WITH_WARNINGS" if warnings else "VALID"
    contract_env = build_provenance_envelope(
        source_dataset="nvd",
        original_source_id=str(raw_id),
        normalized_source_id=f"cve:{norm_id}",
        source_release_or_snapshot=f"{snapshot_id} ({raw.feed_filename})",
        retrieval_timestamp_utc=retrieval_utc,
        original_record_hash=raw.raw_sha256,
        licensing=licensing,
        original_source_reference=source_ref,
        validation_outcome=validation_outcome,
        normalization_version=NORMALIZATION_VERSION,
    )

    normalized = {
        "source": "nvd",
        "contract": contract_env,
        "cve_id": norm_id,
        "d001_canonical_id": f"cve:{norm_id}",
        "id_original": orig_id,
        "feed_filename": raw.feed_filename,
        "feed_timestamp_utc": raw.feed_timestamp,
        "source_identifier": cve.get("sourceIdentifier"),
        "vuln_status": vuln_status,
        "is_rejected": is_rejected,
        "is_disputed": "disputed" in all_tags_flat,
        "cve_tags": cve_tags,
        "published_utc": pub_norm,
        "published_original": pub_orig,
        "last_modified_utc": mod_norm,
        "last_modified_original": mod_orig,
        "summary_en": en_desc,
        "descriptions": descriptions,
        "metrics": metrics,
        "weaknesses": weakness_entries,
        "cwe_ids": cwe_ids,
        "configurations": configurations,
        "configuration_nodes_count": sum(
            len(cfg.get("nodes") or []) for cfg in configurations if isinstance(cfg, dict)
        ),
        "references": refs_norm,
        "quality_warnings": warnings,
    }
    return normalized, None


def process_nvd_snapshot(manifest_path: Path) -> Path:
    """Parse, reconcile yearly-vs-modified overlaps, validate, and normalize an NVD snapshot."""
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    snapshot_id = manifest["snapshot_id"]
    retrieval_utc = manifest.get("retrieval_completed_utc") or manifest.get("retrieval_started_utc") or snapshot_id
    licensing = resolve_nvd_license()

    log_path = REPO_ROOT / "reports" / "logs" / f"normalize_nvd_{snapshot_id}.log"
    logger = setup_logger(f"normalize_nvd.{snapshot_id}", log_path)

    out_dir = REPO_ROOT / "data" / "normalized" / "nvd" / snapshot_id
    quar_dir = REPO_ROOT / "data" / "quarantine" / "nvd" / snapshot_id
    out_dir.mkdir(parents=True, exist_ok=True)
    quar_dir.mkdir(parents=True, exist_ok=True)

    gz_artifacts = sorted(
        [a for a in manifest.get("artifacts", []) if a["filename"].endswith(".json.gz")],
        key=lambda a: (
            1 if ("modified" in a["filename"] or "recent" in a["filename"]) else 0,
            a["filename"],
        ),
    )

    counts = Counter()
    status_counts = Counter()
    quar_reasons = Counter()
    warnings_counts = Counter()

    # Keep newest last_modified_utc per CVE ID across yearly + modified/recent feeds.
    latest_by_cve: dict[str, tuple[dict[str, Any], str]] = {}
    quar_records: list[dict[str, Any]] = []

    started_utc = utc_now_iso()
    logger.info("Starting NVD JSON 2.0 parse & normalize for snapshot %s (%d feeds)", snapshot_id, len(gz_artifacts))

    for art in gz_artifacts:
        gz_path = REPO_ROOT / art["local_path"]
        logger.info("Streaming %s...", gz_path.name)
        for raw in iter_nvd_feed_gz(gz_path):
            counts["raw_entries_scanned"] += 1
            norm, quar = normalize_nvd_cve(raw, snapshot_id, retrieval_utc, licensing)
            if quar is not None or norm is None:
                counts["quarantined"] += 1
                for r in (quar or {}).get("quarantine_reasons", []):
                    quar_reasons[r] += 1
                quar_records.append(quar or {})
                continue

            counts["parsed_ok"] += 1
            cid = norm["cve_id"]
            if cid not in latest_by_cve:
                latest_by_cve[cid] = (norm, raw.raw_sha256)
            else:
                prev_norm, prev_sha = latest_by_cve[cid]
                if raw.raw_sha256 == prev_sha:
                    counts["exact_feed_overlaps_deduplicated"] += 1
                elif (norm["last_modified_utc"] or "") > (prev_norm["last_modified_utc"] or ""):
                    counts["newer_feed_revisions_selected"] += 1
                    latest_by_cve[cid] = (norm, raw.raw_sha256)
                elif (norm["last_modified_utc"] or "") < (prev_norm["last_modified_utc"] or ""):
                    counts["older_feed_revisions_superseded"] += 1
                else:
                    # Same lastModified timestamp but different canonical payload -> preserve winner & quarantine conflict
                    counts["quarantined"] += 1
                    counts["same_timestamp_conflicts"] += 1
                    quar_reasons["same_last_modified_conflicting_payload"] += 1
                    quar_records.append(
                        {
                            "source": "nvd",
                            "snapshot_id": snapshot_id,
                            "cve_id": cid,
                            "quarantine_reasons": ["same_last_modified_conflicting_payload"],
                            "existing_feed": prev_norm["feed_filename"],
                            "conflicting_feed": norm["feed_filename"],
                            "existing_sha256": prev_sha,
                            "conflicting_sha256": raw.raw_sha256,
                        }
                    )

    records_path = out_dir / "records.jsonl.zst"
    tmp_records_path = out_dir / "records.jsonl.zst.tmp"
    index_path = out_dir / "identity_index.jsonl.zst"
    tmp_index_path = out_dir / "identity_index.jsonl.zst.tmp"
    quar_path = quar_dir / "quarantined.jsonl"
    tmp_quar_path = quar_dir / "quarantined.jsonl.tmp"

    cctx_rec = zstd.ZstdCompressor(level=3)
    cctx_idx = zstd.ZstdCompressor(level=3)

    with (
        tmp_records_path.open("wb") as f_rec,
        cctx_rec.stream_writer(f_rec) as w_rec,
        tmp_index_path.open("wb") as f_idx,
        cctx_idx.stream_writer(f_idx) as w_idx,
        tmp_quar_path.open("wb") as f_q,
    ):
        for cid in sorted(latest_by_cve.keys()):
            norm, _ = latest_by_cve[cid]
            counts["normalized_ok"] += 1
            status_counts[norm["vuln_status"] or "UNKNOWN"] += 1
            if norm["is_rejected"]:
                counts["rejected_cves"] += 1
            if norm["is_disputed"]:
                counts["disputed_cves"] += 1
            if norm["cwe_ids"]:
                counts["cves_with_cwe"] += 1
            if norm["metrics"]:
                counts["cves_with_cvss"] += 1
            if norm["configurations"]:
                counts["cves_with_cpe_configurations"] += 1
            for w in norm["quality_warnings"]:
                warnings_counts[w] += 1

            w_rec.write(orjson.dumps(norm) + b"\n")
            idx_row = {
                "cve_id": cid,
                "d001_canonical_id": norm["d001_canonical_id"],
                "vuln_status": norm["vuln_status"],
                "is_rejected": norm["is_rejected"],
                "is_disputed": norm["is_disputed"],
                "last_modified_utc": norm["last_modified_utc"],
                "cwe_ids": norm["cwe_ids"],
                "original_record_hash": norm["contract"]["original_record_hash"],
            }
            w_idx.write(orjson.dumps(idx_row) + b"\n")

        for qr in quar_records:
            f_q.write(orjson.dumps(qr) + b"\n")

    os.replace(tmp_records_path, records_path)
    os.replace(tmp_index_path, index_path)
    os.replace(tmp_quar_path, quar_path)

    summary = {
        "source": "nvd",
        "snapshot_id": snapshot_id,
        "feed_format": manifest["source_version"]["format"],
        "api_2_0_total_results_at_acquisition": manifest["source_version"].get("api_2_0_probe", {}).get("totalResults"),
        "started_utc": started_utc,
        "completed_utc": utc_now_iso(),
        "output_records_path": str(records_path.relative_to(REPO_ROOT)).replace("\\", "/"),
        "output_index_path": str(index_path.relative_to(REPO_ROOT)).replace("\\", "/"),
        "quarantine_records_path": str(quar_path.relative_to(REPO_ROOT)).replace("\\", "/"),
        "counts": dict(counts),
        "vuln_status_breakdown": dict(status_counts.most_common()),
        "quarantine_reason_counts": dict(quar_reasons),
        "warning_counts": dict(warnings_counts.most_common()),
        "licensing": licensing,
    }
    summary_path = out_dir / "summary.json"
    write_json(summary_path, summary)
    logger.info("NVD normalization complete: %s", summary["counts"])
    return summary_path


def main() -> None:
    parser = argparse.ArgumentParser(description="Parse and normalize NVD CVE JSON 2.0 snapshot.")
    parser.add_argument("--manifest", type=Path, default=None)
    args = parser.parse_args()

    manifest_path = args.manifest
    if manifest_path is None:
        latest = json.loads((REPO_ROOT / "manifests" / "latest_snapshots.json").read_text(encoding="utf-8"))
        manifest_path = REPO_ROOT / latest["nvd"]["manifest_path"]
    process_nvd_snapshot(manifest_path)


if __name__ == "__main__":
    main()
