"""Common AION Data Engineering provenance and integration contract (v2.0.0).

Note: No external D001 schema file existed in this workspace at audit/restructure time.
This module implements the shared provenance & validation envelope required across
OSV, CWE, and MITRE while keeping each dataset's domain semantics distinct.
"""

from __future__ import annotations

from typing import Any

NORMALIZATION_VERSION = "2.0.0"
CONTRACT_NAME = "aion_data_engineering_common_provenance_v2"


def build_provenance_envelope(
    *,
    source_dataset: str,
    original_source_id: str,
    normalized_source_id: str,
    source_release_or_snapshot: str,
    retrieval_timestamp_utc: str,
    original_record_hash: str,
    licensing: dict[str, Any],
    original_source_reference: str,
    validation_outcome: str,
    normalization_version: str = NORMALIZATION_VERSION,
) -> dict[str, Any]:
    """Build the standardized provenance envelope required on every normalized record."""
    if validation_outcome not in {"VALID", "VALID_WITH_WARNINGS", "QUARANTINED"}:
        raise ValueError(f"Invalid validation_outcome: {validation_outcome}")

    return {
        "contract_name": CONTRACT_NAME,
        "source_dataset": source_dataset,
        "original_source_id": original_source_id,
        "normalized_source_id": normalized_source_id,
        "source_release_or_snapshot": source_release_or_snapshot,
        "retrieval_timestamp_utc": retrieval_timestamp_utc,
        "original_record_hash": original_record_hash,
        "licensing": licensing,
        "original_source_reference": original_source_reference,
        "normalization_version": normalization_version,
        "validation_outcome": validation_outcome,
    }


def validate_provenance_envelope(envelope: dict[str, Any]) -> list[str]:
    """Return list of missing/invalid contract fields; empty list means compliant."""
    required = [
        "source_dataset",
        "original_source_id",
        "normalized_source_id",
        "source_release_or_snapshot",
        "retrieval_timestamp_utc",
        "original_record_hash",
        "licensing",
        "original_source_reference",
        "normalization_version",
        "validation_outcome",
    ]
    errors: list[str] = []
    for key in required:
        val = envelope.get(key)
        if val is None or (isinstance(val, str) and not val.strip()):
            errors.append(f"missing_contract_field:{key}")
    lic = envelope.get("licensing")
    if isinstance(lic, dict):
        for lk in ("spdx_id", "internal_processing_permitted", "redistribution_eligible", "source_url"):
            if lk not in lic:
                errors.append(f"missing_license_field:{lk}")
    else:
        errors.append("licensing_not_dict")
    return errors
