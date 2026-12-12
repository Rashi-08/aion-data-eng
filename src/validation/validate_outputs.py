"""Validate normalized output streams for end-to-end readability and count consistency."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

import orjson
import zstandard as zstd

from src.acquisition.common import REPO_ROOT, utc_now_iso, write_json


def count_and_validate_zst_jsonl(path: Path) -> dict[str, Any]:
    """Stream-decompress an entire .jsonl.zst file and verify every line parses as JSON."""
    dctx = zstd.ZstdDecompressor()
    line_count = 0
    buf = b""
    with path.open("rb") as raw_in, dctx.stream_reader(raw_in) as reader:
        while True:
            chunk = reader.read(4 * 1024 * 1024)
            if not chunk:
                break
            buf += chunk
            lines = buf.split(b"\n")
            buf = lines.pop()
            for line in lines:
                if line:
                    orjson.loads(line)
                    line_count += 1
        if buf.strip():
            orjson.loads(buf)
            line_count += 1
    rel = (
        str(path.resolve().relative_to(REPO_ROOT)).replace("\\", "/")
        if path.resolve().is_relative_to(REPO_ROOT)
        else str(path)
    )
    return {"path": rel, "size_bytes": path.stat().st_size, "valid_json_lines": line_count}


def main() -> None:
    parser = argparse.ArgumentParser(description="Verify normalized .jsonl.zst readability and counts.")
    parser.add_argument("--sources", nargs="+", default=["osv", "nvd", "cwe", "mitre"])
    args = parser.parse_args()

    latest = json.loads((REPO_ROOT / "manifests" / "latest_snapshots.json").read_text(encoding="utf-8"))
    results: dict[str, Any] = {"validated_utc": utc_now_iso(), "checks": {}}

    for name in args.sources:
        if name not in latest:
            continue
        d = REPO_ROOT / "data" / "normalized" / name / latest[name]["snapshot_id"]
        summary_path = d / "summary.json"
        if not summary_path.exists():
            continue
        summary = json.loads(summary_path.read_text(encoding="utf-8"))
        expected = summary["counts"]["normalized_ok"]
        rec_info = count_and_validate_zst_jsonl(d / "records.jsonl.zst")
        entry: dict[str, Any] = {
            "expected_normalized_ok": expected,
            "records_jsonl_zst": rec_info,
            "records_count_match": rec_info["valid_json_lines"] == expected,
        }
        idx_path = d / "identity_index.jsonl.zst"
        if idx_path.exists():
            idx_info = count_and_validate_zst_jsonl(idx_path)
            entry["identity_index_jsonl_zst"] = idx_info
            entry["index_count_match"] = idx_info["valid_json_lines"] == expected
        results["checks"][name] = entry

    write_json(REPO_ROOT / "reports" / "output_validation.json", results)
    print(json.dumps(results, indent=2))


if __name__ == "__main__":
    main()
