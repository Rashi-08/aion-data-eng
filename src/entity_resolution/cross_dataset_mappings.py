"""Explicit, provenance-backed cross-dataset mappings across OSV, CWE, and MITRE ATT&CK.

Never invents relationships between vulnerabilities, weaknesses, and ATT&CK techniques.
Only emits edges supported by explicit identifiers in the official source records:
1. OSV -> CWE (explicit CWE IDs inside OSV database_specific)
2. CWE -> OSV (explicit CVE IDs in CWE Observed_Examples matched to OSV primary/alias CVEs)
3. CWE <-> MITRE ATT&CK (explicit shared CAPEC ID bridge where both sources cite the same CAPEC-NNN)
"""

from __future__ import annotations

import argparse
import json
import re
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

import orjson
import zstandard as zstd

from src.acquisition.common import REPO_ROOT, setup_logger, utc_now_iso, utc_snapshot_id, write_json

CWE_RE = re.compile(r"^CWE-(\d+)$", re.IGNORECASE)


def _iter_zst_jsonl(path: Path):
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


def build_cross_dataset_mappings(
    osv_norm_dir: Path,
    cwe_norm_dir: Path,
    mitre_norm_dir: Path,
    run_id: str | None = None,
    out_dir: Path | None = None,
) -> Path:
    """Build explicit, reversible cross-dataset mapping bundles from normalized OSV, CWE, and MITRE records."""
    rid = run_id or utc_snapshot_id()
    out_dir = out_dir or (REPO_ROOT / "data" / "bundles" / f"cross_dataset_mappings_{rid}")
    out_dir.mkdir(parents=True, exist_ok=True)
    logger = setup_logger(
        f"cross_dataset.{rid}",
        REPO_ROOT / "reports" / "logs" / f"cross_dataset_{rid}.log",
    )

    osv_sum = json.loads((osv_norm_dir / "summary.json").read_text(encoding="utf-8"))
    cwe_sum = json.loads((cwe_norm_dir / "summary.json").read_text(encoding="utf-8"))
    mitre_sum = json.loads((mitre_norm_dir / "summary.json").read_text(encoding="utf-8"))

    # 1. Index CWE catalog
    cwe_by_id: dict[str, dict[str, Any]] = {}
    cve_to_cwe_examples: dict[str, list[dict[str, Any]]] = defaultdict(list)
    capec_to_cwes: dict[str, list[dict[str, Any]]] = defaultdict(list)

    for rec in _iter_zst_jsonl(cwe_norm_dir / "records.jsonl.zst"):
        cid = rec["cwe_id"]
        cwe_by_id[cid] = {
            "cwe_id": cid,
            "record_kind": rec["record_kind"],
            "status": rec["status"],
            "abstraction": rec.get("abstraction"),
            "mapping_usage": rec["mapping_notes"]["usage"],
            "original_record_hash": rec["contract"]["original_record_hash"],
        }
        for ex in rec.get("observed_examples") or []:
            ref = str(ex.get("reference") or "").strip().upper()
            if ref.startswith("CVE-"):
                cve_to_cwe_examples[ref].append(
                    {
                        "cwe_id": cid,
                        "cwe_hash": rec["contract"]["original_record_hash"],
                        "example_link": ex.get("link"),
                    }
                )
        for capec in rec.get("related_attack_patterns_capec") or []:
            capec_to_cwes[capec].append(
                {
                    "cwe_id": cid,
                    "cwe_name": rec["name"],
                    "cwe_hash": rec["contract"]["original_record_hash"],
                }
            )

    # 2. Index MITRE ATT&CK CAPEC bridges (explicit CAPEC external_references only)
    capec_to_attack: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for rec in _iter_zst_jsonl(mitre_norm_dir / "records.jsonl.zst"):
        for capec in rec.get("capec_ids") or []:
            capec_to_attack[capec].append(
                {
                    "domain": rec["domain"],
                    "stix_id": rec["stix_id"],
                    "attack_id": rec.get("attack_id"),
                    "name": rec.get("name"),
                    "status": rec["status"],
                    "mitre_hash": rec["contract"]["original_record_hash"],
                }
            )

    # 3. Emit CWE <-> ATT&CK via explicit shared CAPEC bridge
    cwe_attack_path = out_dir / "cwe_to_attack_via_capec.jsonl"
    cwe_attack_edges = 0
    shared_capecs = sorted(set(capec_to_cwes.keys()) & set(capec_to_attack.keys()))
    with cwe_attack_path.open("wb") as f_ca:
        for capec in shared_capecs:
            for c_item in capec_to_cwes[capec]:
                for m_item in capec_to_attack[capec]:
                    cwe_attack_edges += 1
                    f_ca.write(
                        orjson.dumps(
                            {
                                "mapping_type": "cwe_to_attack_via_explicit_capec",
                                "confidence": "explicit_shared_capec_reference",
                                "bridge_identifier": capec,
                                "cwe_id": c_item["cwe_id"],
                                "cwe_name": c_item["cwe_name"],
                                "cwe_record_hash": c_item["cwe_hash"],
                                "attack_id": m_item["attack_id"],
                                "attack_stix_id": m_item["stix_id"],
                                "attack_domain": m_item["domain"],
                                "attack_name": m_item["name"],
                                "attack_status": m_item["status"],
                                "attack_record_hash": m_item["mitre_hash"],
                            }
                        )
                        + b"\n"
                    )

    # 4. Stream OSV records to emit explicit OSV->CWE and CWE Observed_Example->OSV links
    osv_cwe_path = out_dir / "osv_to_cwe_explicit.jsonl.zst"
    cwe_obs_osv_path = out_dir / "cwe_observed_examples_to_osv.jsonl.zst"
    cctx_oc = zstd.ZstdCompressor(level=3)
    cctx_co = zstd.ZstdCompressor(level=3)

    counts = Counter()
    cwe_usage_counts = Counter()

    logger.info("Streaming OSV normalized records from %s...", osv_norm_dir)
    with (
        osv_cwe_path.open("wb") as f_oc,
        cctx_oc.stream_writer(f_oc) as w_oc,
        cwe_obs_osv_path.open("wb") as f_co,
        cctx_co.stream_writer(f_co) as w_co,
    ):
        for rec in _iter_zst_jsonl(osv_norm_dir / "records.jsonl.zst"):
            counts["osv_records_scanned"] += 1
            oid = rec["source_record_id"]
            osv_hash = rec["contract"]["original_record_hash"]
            db_spec = rec.get("database_specific")

            # Explicit CWE assertions in OSV database_specific
            raw_cwes: list[str] = []
            if isinstance(db_spec, dict):
                for key in ("cwe_ids", "cwe"):
                    val = db_spec.get(key)
                    if isinstance(val, list):
                        raw_cwes.extend(str(x) for x in val)
                    elif isinstance(val, str):
                        raw_cwes.append(val)

            seen_cwe_for_rec: set[str] = set()
            for raw_cwe in raw_cwes:
                m = CWE_RE.match(raw_cwe.strip())
                if not m:
                    continue
                cwe_id = f"CWE-{int(m.group(1))}"
                if cwe_id in seen_cwe_for_rec:
                    continue
                seen_cwe_for_rec.add(cwe_id)
                cmeta = cwe_by_id.get(cwe_id)
                usage = cmeta["mapping_usage"] if cmeta else "UNKNOWN_CWE_ID"
                cwe_usage_counts[usage] += 1
                counts["osv_to_cwe_edges"] += 1
                w_oc.write(
                    orjson.dumps(
                        {
                            "mapping_type": "osv_database_specific_cwe",
                            "confidence": "source_asserted_explicit",
                            "osv_id": oid,
                            "osv_id_kind": rec["id_kind"],
                            "osv_record_hash": osv_hash,
                            "cwe_id": cwe_id,
                            "cwe_exists_in_catalog": cmeta is not None,
                            "cwe_status": cmeta["status"] if cmeta else None,
                            "cwe_mapping_usage": usage,
                            "cwe_record_hash": cmeta["original_record_hash"] if cmeta else None,
                        }
                    )
                    + b"\n"
                )

            # CWE Observed_Examples CVE -> OSV CVE (primary/alias)
            for cve in rec["identifiers"]["cves"]:
                for ex in cve_to_cwe_examples.get(cve, []):
                    counts["cwe_observed_example_to_osv_edges"] += 1
                    w_co.write(
                        orjson.dumps(
                            {
                                "mapping_type": "cwe_observed_example_cve",
                                "confidence": "explicit_observed_example_only",
                                "cwe_id": ex["cwe_id"],
                                "cwe_record_hash": ex["cwe_hash"],
                                "cve_id": cve,
                                "osv_id": oid,
                                "osv_id_kind": rec["id_kind"],
                                "osv_record_hash": osv_hash,
                                "cwe_example_link": ex["example_link"],
                            }
                        )
                        + b"\n"
                    )

    summary = {
        "run_id": rid,
        "generated_utc": utc_now_iso(),
        "snapshots": {
            "osv": osv_sum["snapshot_id"],
            "cwe": cwe_sum["snapshot_id"],
            "mitre": mitre_sum["snapshot_id"],
        },
        "totals": {
            "osv_records_scanned": counts["osv_records_scanned"],
            "osv_to_cwe_explicit_edges": counts["osv_to_cwe_edges"],
            "cwe_observed_example_to_osv_edges": counts["cwe_observed_example_to_osv_edges"],
            "cwe_to_attack_via_capec_edges": cwe_attack_edges,
            "shared_capec_bridge_ids": len(shared_capecs),
            "osv_to_mitre_attack_direct_edges": 0,
        },
        "osv_to_cwe_mapping_usage_breakdown": dict(cwe_usage_counts.most_common()),
        "notes": (
            "No direct CVE->ATT&CK or OSV->ATT&CK associations are invented (ATT&CK STIX 2.1 contains 0 CVE refs "
            "and 0 CWE refs). Cross-dataset edges are emitted strictly from explicit source assertions."
        ),
        "outputs": {
            "osv_to_cwe_explicit": str(osv_cwe_path.relative_to(REPO_ROOT) if osv_cwe_path.is_relative_to(REPO_ROOT) else osv_cwe_path).replace("\\", "/"),
            "cwe_observed_examples_to_osv": str(cwe_obs_osv_path.relative_to(REPO_ROOT) if cwe_obs_osv_path.is_relative_to(REPO_ROOT) else cwe_obs_osv_path).replace("\\", "/"),
            "cwe_to_attack_via_capec": str(cwe_attack_path.relative_to(REPO_ROOT) if cwe_attack_path.is_relative_to(REPO_ROOT) else cwe_attack_path).replace("\\", "/"),
        },
    }
    summary_path = out_dir / "cross_dataset_summary.json"
    write_json(summary_path, summary)
    logger.info("Cross-dataset mapping build complete: %s", summary["totals"])
    return summary_path


def main() -> None:
    parser = argparse.ArgumentParser(description="Build explicit cross-dataset mappings (OSV, CWE, MITRE).")
    parser.add_argument("--run-id", default=None)
    args = parser.parse_args()

    latest = json.loads((REPO_ROOT / "manifests" / "latest_snapshots.json").read_text(encoding="utf-8"))
    osv_dir = REPO_ROOT / "data" / "normalized" / "osv" / latest["osv"]["snapshot_id"]
    cwe_dir = REPO_ROOT / "data" / "normalized" / "cwe" / latest["cwe"]["snapshot_id"]
    mitre_dir = REPO_ROOT / "data" / "normalized" / "mitre" / latest["mitre"]["snapshot_id"]
    build_cross_dataset_mappings(osv_dir, cwe_dir, mitre_dir, run_id=args.run_id)


if __name__ == "__main__":
    main()
