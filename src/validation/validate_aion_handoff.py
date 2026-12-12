"""Validate Person 2 AION handoff bundles against official JSON Schemas and AION CORTEX / D001 / MNEMOSYNE engines."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator

from src.acquisition.common import REPO_ROOT, utc_now_iso, write_json

DEFAULT_HANDOFF_ROOT = REPO_ROOT / "data" / "bundles" / "aion_handoff_p2"
SCHEMAS_DIR = REPO_ROOT / "config" / "aion_contracts" / "schemas"


def _load_json(path: Path) -> Any:
    return json.loads(path.read_bytes())


def validate_with_json_schemas(handoff_root: Path) -> dict[str, Any]:
    """Validate every v1/v2/v3 and prevent.1 artifact in `handoff_root` using JSON Schema Draft 2020-12."""
    checked = 0

    def check(schema_rel: str, data: Any) -> None:
        nonlocal checked
        spec = _load_json(SCHEMAS_DIR / schema_rel)
        Draft202012Validator(spec).validate(data)
        checked += 1

    for sub in ("d001_adapter", "veritas_adapter"):
        adir = handoff_root / sub
        manifest = _load_json(adir / "cortex-manifest.json")
        batch = _load_json(adir / "records.json")
        check("v2/AdapterManifest.schema.json", manifest)
        check("v1/DomainAdapterManifest.schema.json", manifest["provenance"])
        check("v2/IngestionBatch.schema.json", batch)
        for row in batch["entities"]:
            check("v1/EntityRecord.schema.json", row["record"])
        for row in batch["evidence"]:
            check("v1/EvidenceRecord.schema.json", row["record"])
        for row in batch["claims"]:
            check("v1/ClaimRecord.schema.json", row["record"])

    for tx_path in sorted((handoff_root / "transactions").glob("*.json")):
        check("v3/TemporalTransaction.schema.json", _load_json(tx_path))

    check("prevent/Catalog.schema.json", _load_json(handoff_root / "prevent_catalog.json"))
    return {"status": "PASS", "instances_validated": checked}


def validate_with_aion_engine(handoff_root: Path, aion_source_src: Path | None = None) -> dict[str, Any]:
    """Run real AION CORTEX check_adapter, D001 Facts.validate(), and MNEMOSYNE TemporalTransaction parsing."""
    if aion_source_src and aion_source_src.exists() and str(aion_source_src) not in sys.path:
        sys.path.insert(0, str(aion_source_src))

    try:
        import os
        import aion.cortex.limits as _cortex_limits
        import aion.cortex.adapter as _cortex_adapter

        if not hasattr(os, "O_NOFOLLOW"):
            def _win_read_bounded(path: Path, limit: int) -> bytes:
                if path.is_symlink():
                    raise _cortex_limits.LimitExceeded(f"Refusing symlink: {path}")
                data = path.read_bytes()
                if len(data) > limit:
                    raise _cortex_limits.LimitExceeded(f"{path} exceeds {limit} bytes")
                return data

            _cortex_limits.read_bounded = _win_read_bounded
            _cortex_adapter.read_bounded = _win_read_bounded

        from aion.cortex.adapter import check_adapter, read_adapter
        from aion.cortex.contracts import IngestionBatch
        from aion.domains.cybersecurity.domain import Corpus, Facts
        from aion.domains.veritas.vocabulary import VERSION as _  # noqa: F401
        from aion.mnemosyne.contracts import TemporalTransaction
        from aion.mnemosyne.store import TemporalStore
    except ImportError as exc:
        return {"status": "SKIPPED_NO_AION_ENGINE", "reason": str(exc)}

    results: dict[str, Any] = {}
    for sub in ("d001_adapter", "veritas_adapter"):
        adir = handoff_root / sub
        decision = check_adapter(adir)
        if decision.outcome != "VALIDATED":
            problems = [
                {"code": p.code, "message": p.message, "target": p.target}
                for p in decision.problems
            ]
            raise RuntimeError(f"CORTEX rejected {sub}: {decision.outcome} -> {problems}")
        bundle = read_adapter(adir)
        batch = IngestionBatch.from_json(bundle.records)
        index = bundle.registry.resolve(bundle.manifest.domain_id, bundle.manifest.provenance.ontology_version)
        Facts(Corpus.from_batch(batch), index).validate()
        results[sub] = {"cortex_outcome": decision.outcome, "facts_validated": True}

    tx_validated = []
    store = TemporalStore("cybersecurity", write_token="person2-validation-token")
    for tx_path in sorted((handoff_root / "transactions").glob("*.json")):
        raw_tx = tx_path.read_bytes()
        TemporalTransaction.model_validate_json(raw_tx)
        store.commit(raw_tx, actor_id="person2-data-engineering", write_token="person2-validation-token")
        tx_validated.append(tx_path.name)

    return {"status": "PASS", "adapters": results, "v3_transactions_committed": tx_validated}


def main() -> None:
    parser = argparse.ArgumentParser(description="Validate Person 2 AION handoff bundle.")
    parser.add_argument("--handoff-root", type=Path, default=DEFAULT_HANDOFF_ROOT)
    parser.add_argument("--aion-src", type=Path, default=None)
    args = parser.parse_args()

    schema_res = validate_with_json_schemas(args.handoff_root)
    engine_res = validate_with_aion_engine(args.handoff_root, aion_source_src=args.aion_src)
    rel_root = (
        str(args.handoff_root.resolve().relative_to(REPO_ROOT)).replace("\\", "/")
        if args.handoff_root.resolve().is_relative_to(REPO_ROOT)
        else str(args.handoff_root)
    )
    report = {
        "validated_utc": utc_now_iso(),
        "handoff_root": rel_root,
        "json_schema_validation": schema_res,
        "aion_engine_validation": engine_res,
    }
    out = REPO_ROOT / "reports" / "aion_handoff_validation.json"
    write_json(out, report)
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
