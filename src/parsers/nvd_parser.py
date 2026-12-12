"""Stream parser for official NVD CVE JSON 2.0 .json.gz feeds."""

from __future__ import annotations

import gzip
import hashlib
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterator

import orjson


@dataclass
class RawNVDVulnerability:
    feed_filename: str
    feed_timestamp: str | None
    feed_version: str | None
    cve_id: str | None
    raw_cve: dict[str, Any]
    raw_sha256: str


def iter_nvd_feed_gz(gz_path: Path) -> Iterator[RawNVDVulnerability]:
    """Read one official NVD 2.0 `.json.gz` feed and yield each `vulnerabilities[].cve` item untouched."""
    with gzip.open(gz_path, "rb") as gz:
        doc = orjson.loads(gz.read())

    if not isinstance(doc, dict) or not isinstance(doc.get("vulnerabilities"), list):
        raise ValueError(f"Invalid NVD 2.0 feed format in {gz_path}")

    feed_ts = doc.get("timestamp")
    feed_ver = doc.get("version")
    fname = gz_path.name

    for entry in doc["vulnerabilities"]:
        if not isinstance(entry, dict) or not isinstance(entry.get("cve"), dict):
            canonical = orjson.dumps(entry, option=orjson.OPT_SORT_KEYS)
            yield RawNVDVulnerability(
                feed_filename=fname,
                feed_timestamp=feed_ts,
                feed_version=feed_ver,
                cve_id=None,
                raw_cve=entry if isinstance(entry, dict) else {"_raw": entry},
                raw_sha256=hashlib.sha256(canonical).hexdigest(),
            )
            continue

        cve = entry["cve"]
        canonical = orjson.dumps(cve, option=orjson.OPT_SORT_KEYS)
        yield RawNVDVulnerability(
            feed_filename=fname,
            feed_timestamp=feed_ts,
            feed_version=feed_ver,
            cve_id=cve.get("id"),
            raw_cve=cve,
            raw_sha256=hashlib.sha256(canonical).hexdigest(),
        )
