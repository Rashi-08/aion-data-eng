"""Reconcile OSV raw archive, modified_id.csv skew, common contract, and redistribution gating."""

from __future__ import annotations

import argparse
import csv
import json
import os
import zipfile
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

import orjson
import zstandard as zstd

from src.acquisition.common import REPO_ROOT, setup_logger, utc_now_iso, write_json
from src.normalization.common_contract import (
    NORMALIZATION_VERSION,
    build_provenance_envelope,
    validate_provenance_envelope,
)
from src.normalization.licensing import resolve_osv_record_license


def iter_zst_jsonl(path: Path):
    dctx = zstd.ZstdDecompressor()
    with path.open("rb") as raw_in, dctx.stream_reader(raw_in) as reader:
        buf = b""
        while True:
            chunk = reader.read(4 * 1024 * 1024)
            if not chunk:
                break
            buf += chunk
            lines = buf.split(b"\n")
            buf = lines.pop()
            for line in lines:
                if line:
                    yield orjson.loads(line)
        if buf.strip():
            yield orjson.loads(buf)


def reconcile_and_gate_osv(manifest_path: Path, upgrade_contract: bool = True) -> Path:
    """Reconcile OSV snapshot counts, unresolved modified_id.csv skew, contract fields, and redistribution bundles."""
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    snapshot_id = manifest["snapshot_id"]
    snap_dir = REPO_ROOT / manifest["snapshot_dir"]
    zip_path = snap_dir / "all.zip"
    csv_path = snap_dir / "modified_id.csv"
    zip_gen = manifest.get("source_version", {}).get("all_zip_x_goog_generation")
    retrieval_utc = manifest.get("retrieval_completed_utc") or manifest.get("retrieval_started_utc") or snapshot_id

    norm_dir = REPO_ROOT / "data" / "normalized" / "osv" / snapshot_id
    quar_dir = REPO_ROOT / "data" / "quarantine" / "osv" / snapshot_id
    bundle_dir = REPO_ROOT / "data" / "bundles" / "osv_redistributable" / snapshot_id
    bundle_dir.mkdir(parents=True, exist_ok=True)
    quar_dir.mkdir(parents=True, exist_ok=True)

    logger = setup_logger(
        f"reconcile_osv.{snapshot_id}",
        REPO_ROOT / "reports" / "logs" / f"reconcile_osv_{snapshot_id}.log",
    )

    logger.info("Reconciling all.zip central directory vs modified_id.csv for %s...", snapshot_id)
    with zipfile.ZipFile(zip_path, "r") as zf:
        zip_ids = {
            info.filename.rsplit("/", 1)[-1].removesuffix(".json")
            for info in zf.infolist()
            if not info.is_dir() and info.filename.endswith(".json")
        }

    csv_rows = 0
    csv_id_entries: dict[str, list[dict[str, str]]] = defaultdict(list)
    with csv_path.open("r", encoding="utf-8", errors="replace", newline="") as f:
        for row in csv.reader(f):
            if not row:
                continue
            csv_rows += 1
            mod_ts = row[0] if len(row) > 0 else ""
            rec_path = row[1] if len(row) > 1 else ""
            rec_id = rec_path.rsplit("/", 1)[-1]
            csv_id_entries[rec_id].append({"modified": mod_ts, "record_path": rec_path})

    unresolved_ids = sorted(set(csv_id_entries.keys()) - zip_ids)
    zip_only_ids = sorted(zip_ids - set(csv_id_entries.keys()))

    skew_path = quar_dir / "unresolved_index_skew.jsonl"
    tmp_skew_path = quar_dir / "unresolved_index_skew.jsonl.tmp"
    with tmp_skew_path.open("wb") as out:
        for uid in unresolved_ids:
            out.write(
                orjson.dumps(
                    {
                        "source": "osv",
                        "snapshot_id": snapshot_id,
                        "status": "unresolved_index_only",
                        "source_record_id": uid,
                        "reason": "present_in_modified_csv_absent_in_all_zip_due_to_snapshot_skew",
                        "modified_csv_entries": csv_id_entries[uid],
                    }
                )
                + b"\n"
            )
    os.replace(tmp_skew_path, skew_path)
    logger.info("Wrote %d unresolved index-skew records to %s", len(unresolved_ids), skew_path)

    records_path = norm_dir / "records.jsonl.zst"
    tmp_records_path = norm_dir / "records.jsonl.zst.tmp"
    perm_bundle_path = bundle_dir / "records_permissive_and_attribution.jsonl.zst"
    tmp_perm_bundle_path = bundle_dir / "records_permissive_and_attribution.jsonl.zst.tmp"
    sa_bundle_path = bundle_dir / "records_share_alike_cc_by_sa_4_0.jsonl.zst"
    tmp_sa_bundle_path = bundle_dir / "records_share_alike_cc_by_sa_4_0.jsonl.zst.tmp"

    counts = Counter()
    spdx_counts = Counter()
    redist_counts = Counter()
    contract_errors_count = 0
    seen_norm_ids: set[str] = set()
    dup_norm_ids = 0

    cctx_norm = zstd.ZstdCompressor(level=3)
    cctx_perm = zstd.ZstdCompressor(level=3)
    cctx_sa = zstd.ZstdCompressor(level=3)

    logger.info("Streaming %s for contract verification & license gating...", records_path)
    with (
        tmp_records_path.open("wb") as f_norm,
        cctx_norm.stream_writer(f_norm) as w_norm,
        tmp_perm_bundle_path.open("wb") as f_perm,
        cctx_perm.stream_writer(f_perm) as w_perm,
        tmp_sa_bundle_path.open("wb") as f_sa,
        cctx_sa.stream_writer(f_sa) as w_sa,
    ):
        for rec in iter_zst_jsonl(records_path):
            counts["normalized_records_seen"] += 1
            sid = rec["source_record_id"]
            if sid in seen_norm_ids:
                dup_norm_ids += 1
            seen_norm_ids.add(sid)

            # Recompute licensing with explicit redistribution flags
            zip_eco = rec.get("provenance", {}).get("zip_ecosystem_dir", "[ROOT]")
            lic = resolve_osv_record_license(sid, zip_eco)
            rec["licensing"] = lic

            warns = rec.get("quality_warnings") or []
            validation_outcome = "VALID_WITH_WARNINGS" if warns else "VALID"
            orig_id = rec.get("source_record_id_original") or sid
            zip_member = rec.get("provenance", {}).get("zip_member_path", f"{sid}.json")
            raw_sha = rec.get("provenance", {}).get("raw_sha256", "")

            if upgrade_contract or "contract" not in rec:
                rec["contract"] = build_provenance_envelope(
                    source_dataset="osv",
                    original_source_id=orig_id,
                    normalized_source_id=sid,
                    source_release_or_snapshot=f"{snapshot_id} (gcs_gen:{zip_gen or 'unknown'})",
                    retrieval_timestamp_utc=retrieval_utc,
                    original_record_hash=raw_sha,
                    licensing=lic,
                    original_source_reference=f"https://storage.googleapis.com/osv-vulnerabilities/all.zip#{zip_member}",
                    validation_outcome=validation_outcome,
                    normalization_version=NORMALIZATION_VERSION,
                )

            errs = validate_provenance_envelope(rec["contract"])
            if errs:
                contract_errors_count += 1
            else:
                counts["contract_compliant"] += 1

            if rec.get("status") == "active":
                counts["active_records"] += 1
            elif rec.get("status") == "withdrawn":
                counts["withdrawn_records"] += 1

            if rec.get("mentions_rejected_marker"):
                counts["mentions_rejected_marker"] += 1
            if rec.get("mentions_disputed_marker"):
                counts["mentions_disputed_marker"] += 1
            if any(str(w).startswith("malformed_references") for w in warns):
                counts["records_with_malformed_references"] += 1

            spdx_counts[lic["spdx_id"]] += 1

            line_bytes = orjson.dumps(rec) + b"\n"
            w_norm.write(line_bytes)

            if not lic["redistribution_eligible"]:
                redist_counts["excluded_restricted_or_unverified"] += 1
                redist_counts[f"excluded:{lic['spdx_id']}"] += 1
            elif lic.get("share_alike_required"):
                redist_counts["included_share_alike_cc_by_sa_4_0"] += 1
                w_sa.write(line_bytes)
            else:
                redist_counts["included_permissive_and_attribution"] += 1
                w_perm.write(line_bytes)

            if counts["normalized_records_seen"] % 500000 == 0:
                logger.info("  Reconciled %d OSV records...", counts["normalized_records_seen"])

    if upgrade_contract:
        os.replace(tmp_records_path, records_path)
    else:
        tmp_records_path.unlink(missing_ok=True)
    os.replace(tmp_perm_bundle_path, perm_bundle_path)
    os.replace(tmp_sa_bundle_path, sa_bundle_path)

    redistribution_manifest = {
        "source": "osv",
        "snapshot_id": snapshot_id,
        "generated_utc": utc_now_iso(),
        "policy": (
            "Restricted (CC-BY-NC-ND-4.0 Chainguard) and UNVERIFIED records are retained in internal "
            "normalized storage (data/normalized/osv/) but strictly excluded from redistributable bundles. "
            "CC-BY-SA-4.0 records are isolated into a separate Share-Alike bundle."
        ),
        "bundles": {
            "permissive_and_attribution": {
                "path": str(perm_bundle_path.relative_to(REPO_ROOT)).replace("\\", "/"),
                "record_count": redist_counts["included_permissive_and_attribution"],
                "spdx_included": ["CC-BY-4.0", "Apache-2.0", "MIT", "CC0-1.0", "BSD"],
            },
            "share_alike_cc_by_sa_4_0": {
                "path": str(sa_bundle_path.relative_to(REPO_ROOT)).replace("\\", "/"),
                "record_count": redist_counts["included_share_alike_cc_by_sa_4_0"],
                "spdx_included": ["CC-BY-SA-4.0"],
            },
        },
        "excluded_from_redistribution": {
            "total_excluded": redist_counts["excluded_restricted_or_unverified"],
            "CC-BY-NC-ND-4.0": redist_counts["excluded:CC-BY-NC-ND-4.0"],
            "UNVERIFIED": redist_counts["excluded:UNVERIFIED"],
        },
    }
    write_json(bundle_dir / "redistribution_manifest.json", redistribution_manifest)

    reconciliation_report = {
        "source": "osv",
        "snapshot_id": snapshot_id,
        "reconciled_utc": utc_now_iso(),
        "archive_vs_index": {
            "all_zip_json_entries": len(zip_ids),
            "modified_csv_rows": csv_rows,
            "modified_csv_unique_ids": len(csv_id_entries),
            "in_zip_and_csv": len(zip_ids & set(csv_id_entries.keys())),
            "in_csv_not_in_zip_unresolved_skew": len(unresolved_ids),
            "in_zip_not_in_csv": len(zip_only_ids),
            "unresolved_skew_file": str(skew_path.relative_to(REPO_ROOT)).replace("\\", "/"),
        },
        "normalized_reconciliation": {
            "normalized_records_seen": counts["normalized_records_seen"],
            "unique_normalized_ids": len(seen_norm_ids),
            "duplicate_ids": dup_norm_ids,
            "active_records": counts["active_records"],
            "withdrawn_records": counts["withdrawn_records"],
            "active_plus_withdrawn_equals_total": (
                counts["active_records"] + counts["withdrawn_records"] == counts["normalized_records_seen"]
            ),
            "contract_compliant": counts["contract_compliant"],
            "contract_errors": contract_errors_count,
            "mentions_rejected_marker": counts["mentions_rejected_marker"],
            "mentions_disputed_marker": counts["mentions_disputed_marker"],
            "records_with_malformed_references": counts["records_with_malformed_references"],
        },
        "licensing_and_redistribution": {
            "spdx_breakdown": dict(spdx_counts.most_common()),
            "redistribution_counts": dict(redist_counts),
            "redistribution_manifest_path": str((bundle_dir / "redistribution_manifest.json").relative_to(REPO_ROOT)).replace("\\", "/"),
        },
    }
    report_path = REPO_ROOT / "reports" / "osv_reconciliation.json"
    write_json(report_path, reconciliation_report)
    logger.info("OSV reconciliation complete. Report: %s", report_path)
    return report_path


def main() -> None:
    parser = argparse.ArgumentParser(description="Reconcile OSV snapshot, common contract, and redistribution gating.")
    parser.add_argument("--manifest", type=Path, default=None)
    parser.add_argument("--no-upgrade-contract", action="store_true")
    args = parser.parse_args()

    manifest_path = args.manifest
    if manifest_path is None:
        latest = json.loads((REPO_ROOT / "manifests" / "latest_snapshots.json").read_text(encoding="utf-8"))
        manifest_path = REPO_ROOT / latest["osv"]["manifest_path"]
    reconcile_and_gate_osv(manifest_path, upgrade_contract=not args.no_upgrade_contract)


if __name__ == "__main__":
    main()
