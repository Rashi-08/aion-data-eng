"""Stream raw OSV JSON records directly from a preserved all.zip snapshot."""

from __future__ import annotations

import hashlib
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterator

import orjson


@dataclass
class RawOSVRecord:
    zip_member_path: str
    zip_ecosystem_dir: str
    zip_crc32: int
    raw_bytes: bytes
    raw_sha256: str


def iter_osv_zip_records(all_zip_path: Path) -> Iterator[RawOSVRecord]:
    """Yield every .json member inside OSV all.zip without modifying or extracting to disk."""
    with zipfile.ZipFile(all_zip_path, "r") as zf:
        for info in zf.infolist():
            if info.is_dir() or not info.filename.endswith(".json"):
                continue
            parts = info.filename.split("/", 1)
            eco_dir = parts[0] if len(parts) > 1 else "[ROOT]"
            raw_bytes = zf.read(info.filename)
            yield RawOSVRecord(
                zip_member_path=info.filename,
                zip_ecosystem_dir=eco_dir,
                zip_crc32=info.CRC,
                raw_bytes=raw_bytes,
                raw_sha256=hashlib.sha256(raw_bytes).hexdigest(),
            )


def parse_osv_json(raw_bytes: bytes) -> tuple[dict[str, Any] | None, str | None]:
    """Parse raw OSV JSON bytes into a dict without mutating values."""
    try:
        obj = orjson.loads(raw_bytes)
    except Exception as exc:
        return None, f"json_decode_error: {exc}"
    if not isinstance(obj, dict):
        return None, f"expected_json_object_got_{type(obj).__name__}"
    return obj, None
