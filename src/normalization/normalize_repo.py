"""Normalize repository lockfile / SBOM inventory snapshots into D001-ready structures."""

from __future__ import annotations

from typing import Any

from src.normalization.d001_identity import record_id, repository_identity
from src.parsers.repo_manifest_parser import ParsedRepositorySnapshot


def normalize_repository_snapshot(
    parsed: ParsedRepositorySnapshot,
    *,
    retrieval_timestamp_utc: str,
    source_id: str,
    source_record_id: str,
) -> dict[str, Any]:
    """Normalize a single immutable repository dependency snapshot preserving R02 & R03 evidence."""
    canon_repo_url = repository_identity(parsed.repo_url)
    repo_entity_id = record_id("repository", canon_repo_url)

    occurrence_key_to_entity: dict[str, str] = {}
    for occ in parsed.occurrences:
        occurrence_key_to_entity[occ.occurrence_key] = record_id(
            "occurrence", canon_repo_url, parsed.snapshot_id, occ.occurrence_key
        )

    normalized_occurrences: list[dict[str, Any]] = []
    for occ in parsed.occurrences:
        occ_eid = occurrence_key_to_entity[occ.occurrence_key]
        pkg_eid = record_id("package", occ.canonical_package_purl) if occ.canonical_package_purl else None
        ver_eid = record_id("version", occ.canonical_version_purl) if occ.canonical_version_purl else None
        parent_eids = [
            occurrence_key_to_entity[pk]
            for pk in occ.parent_occurrence_keys
            if pk in occurrence_key_to_entity and occurrence_key_to_entity[pk] != occ_eid
        ]
        normalized_occurrences.append(
            {
                "occurrence_entity_id": occ_eid,
                "occurrence_key": occ.occurrence_key,
                "raw_name": occ.raw_name,
                "ecosystem": occ.ecosystem,
                "version_text": occ.version_text,
                "canonical_package_purl": occ.canonical_package_purl,
                "canonical_version_purl": occ.canonical_version_purl,
                "package_entity_id": pkg_eid,
                "version_entity_id": ver_eid,
                "is_direct": occ.is_direct,
                "parent_occurrence_entity_ids": parent_eids,
                "resolution_status": occ.resolution_status,
                "unresolved_reason": occ.unresolved_reason,
                "raw_line_or_key": occ.raw_line_or_key,
            }
        )

    return {
        "source_dataset": "repository_inventory",
        "repository_entity_id": repo_entity_id,
        "repository_url_canonical": canon_repo_url,
        "repository_url_original": parsed.repo_url,
        "manifest_format": parsed.manifest_format,
        "locator": parsed.locator,
        "snapshot_id": parsed.snapshot_id,
        "retrieval_timestamp_utc": retrieval_timestamp_utc,
        "source_id": source_id,
        "source_record_id": source_record_id,
        "source_fingerprint": {
            "snapshot_id": parsed.snapshot_id,
            "content_sha256": parsed.content_sha256,
        },
        "raw_content": parsed.raw_content,
        "occurrences": normalized_occurrences,
        "counts": {
            "total_occurrences": len(normalized_occurrences),
            "resolved_occurrences": sum(1 for o in normalized_occurrences if o["resolution_status"] == "RESOLVED"),
            "direct_occurrences": sum(1 for o in normalized_occurrences if o["is_direct"]),
            "transitive_occurrences": sum(
                1 for o in normalized_occurrences if o["parent_occurrence_entity_ids"]
            ),
            "unresolved_or_unsupported": sum(
                1 for o in normalized_occurrences if o["resolution_status"] != "RESOLVED"
            ),
        },
        "warnings": parsed.warnings,
    }
