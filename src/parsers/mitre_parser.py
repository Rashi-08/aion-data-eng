"""Parser for pinned MITRE ATT&CK STIX 2.1 domain JSON bundles."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterator

import orjson


@dataclass
class RawSTIXObject:
    domain: str
    collection_id: str
    bundle_version: str
    bundle_filename: str
    stix_id: str
    stix_type: str
    raw_obj: dict[str, Any]
    raw_obj_sha256: str


def iter_mitre_stix_bundles(
    pinned_bundles: list[dict[str, Any]],
    repo_root: Path,
) -> Iterator[RawSTIXObject]:
    """Yield every STIX 2.1 object from the pinned ATT&CK domain bundles without mutating source files."""
    for meta in pinned_bundles:
        bundle_path = repo_root / meta["local_path"]
        bundle = orjson.loads(bundle_path.read_bytes())
        if not isinstance(bundle, dict) or bundle.get("type") != "bundle" or not isinstance(bundle.get("objects"), list):
            raise ValueError(f"Invalid STIX bundle structure in {bundle_path}")

        domain = meta["domain"]
        collection_id = meta["collection_id"]
        version = meta["version"]
        fname = meta["filename"]

        for obj in bundle["objects"]:
            if not isinstance(obj, dict):
                yield RawSTIXObject(
                    domain=domain,
                    collection_id=collection_id,
                    bundle_version=version,
                    bundle_filename=fname,
                    stix_id="",
                    stix_type="INVALID_NON_OBJECT",
                    raw_obj={"_raw": obj},
                    raw_obj_sha256=hashlib.sha256(orjson.dumps(obj)).hexdigest(),
                )
                continue

            canonical_bytes = orjson.dumps(obj, option=orjson.OPT_SORT_KEYS)
            yield RawSTIXObject(
                domain=domain,
                collection_id=collection_id,
                bundle_version=version,
                bundle_filename=fname,
                stix_id=str(obj.get("id") or ""),
                stix_type=str(obj.get("type") or ""),
                raw_obj=obj,
                raw_obj_sha256=hashlib.sha256(canonical_bytes).hexdigest(),
            )
