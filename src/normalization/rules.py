"""Documented cleaning and normalization rules preserving original source values."""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any

CVE_RE = re.compile(r"^CVE-(\d{4})-(\d{4,})$", re.IGNORECASE)
GHSA_RE = re.compile(r"^GHSA-([0-9a-z]{4}-[0-9a-z]{4}-[0-9a-z]{4})$", re.IGNORECASE)

# Canonical ecosystem spellings documented in the OSV schema / GHSA repository.
ECOSYSTEM_CANONICAL_MAP = {
    "almalinux": "AlmaLinux",
    "alpine": "Alpine",
    "android": "Android",
    "bitnami": "Bitnami",
    "chainguard": "Chainguard",
    "crates.io": "crates.io",
    "curl": "Curl",
    "debian": "Debian",
    "github actions": "GitHub Actions",
    "go": "Go",
    "hackage": "Hackage",
    "hex": "Hex",
    "julia": "Julia",
    "linux": "Linux",
    "maven": "Maven",
    "npm": "npm",
    "nuget": "NuGet",
    "opam": "opam",
    "oss-fuzz": "OSS-Fuzz",
    "packagist": "Packagist",
    "pub": "Pub",
    "pypi": "PyPI",
    "python": "Python",
    "cran": "CRAN",
    "bioconductor": "Bioconductor",
    "rocky linux": "Rocky Linux",
    "rubygems": "RubyGems",
    "swifturl": "SwiftURL",
    "ubuntu": "Ubuntu",
    "wolfi": "Wolfi",
    "red hat": "Red Hat",
    "suse": "SUSE",
    "opensuse": "openSUSE",
    "openeuler": "openEuler",
    "git": "GIT",
}


def normalize_timestamp_utc(raw_value: Any) -> tuple[str | None, str | None, str | None]:
    """Normalize an ISO-8601 / RFC-3339 timestamp to UTC ISO-8601 Z format.

    Returns (normalized_utc, original_str_if_different, warning_reason).
    """
    if raw_value is None:
        return None, None, None
    if not isinstance(raw_value, str):
        return None, str(raw_value), "timestamp_not_string"
    trimmed = raw_value.strip()
    if not trimmed:
        return None, raw_value, "timestamp_empty"

    candidate = trimmed[:-1] + "+00:00" if trimmed.endswith(("Z", "z")) else trimmed
    try:
        dt = datetime.fromisoformat(candidate)
    except ValueError:
        return None, raw_value, "timestamp_unparseable"

    if dt.tzinfo is None:
        # Never invent timezone when missing; flag and preserve raw.
        return None, raw_value, "timestamp_missing_timezone"

    dt_utc = dt.astimezone(timezone.utc)
    if dt_utc.microsecond:
        norm = dt_utc.strftime("%Y-%m-%dT%H:%M:%S.%f").rstrip("0").rstrip(".") + "Z"
    else:
        norm = dt_utc.strftime("%Y-%m-%dT%H:%M:%SZ")
    orig_if_diff = raw_value if norm != raw_value else None
    return norm, orig_if_diff, None


def normalize_nvd_timestamp_utc(raw_value: Any) -> tuple[str | None, str | None, str | None]:
    """Normalize an NVD CVE JSON 2.0 timestamp where naive strings are documented UTC per NIST spec.

    Still preserves the exact original string when `Z` or fractional normalization changes it.
    Never guesses for non-ISO or non-string values.
    """
    norm, orig, warn = normalize_timestamp_utc(raw_value)
    if warn == "timestamp_missing_timezone" and isinstance(raw_value, str):
        # Per official NVD JSON 2.0 specification, naive timestamps in NVD CVE feeds represent UTC.
        return normalize_timestamp_utc(raw_value.strip() + "Z")[0], raw_value, None
    return norm, orig, warn


def normalize_identifier(raw_id: Any) -> tuple[str | None, str | None, str]:
    """Normalize CVE and GHSA identifiers to canonical casing while preserving original if altered.

    Returns (normalized_id, original_if_changed, id_kind).
    """
    if not isinstance(raw_id, str):
        return None, str(raw_id) if raw_id is not None else None, "INVALID"
    trimmed = raw_id.strip()
    if not trimmed:
        return None, raw_id, "EMPTY"

    if CVE_RE.match(trimmed):
        norm = trimmed.upper()
        return norm, (raw_id if norm != raw_id else None), "CVE"

    m_ghsa = GHSA_RE.match(trimmed)
    if m_ghsa:
        norm = "GHSA-" + m_ghsa.group(1).lower()
        return norm, (raw_id if norm != raw_id else None), "GHSA"

    prefix = trimmed.split("-", 1)[0].upper() if "-" in trimmed else "OTHER"
    return trimmed, (raw_id if trimmed != raw_id else None), prefix


def normalize_ecosystem(raw_ecosystem: Any) -> dict[str, Any]:
    """Split versioned OSV ecosystem qualifiers (e.g. 'Alpine:v3.17' -> base 'Alpine', qualifier 'v3.17')
    and canonicalize casing while preserving the exact original string.
    """
    if raw_ecosystem is None:
        return {
            "original": None,
            "normalized": None,
            "qualifier": None,
            "was_transformed": False,
        }
    if not isinstance(raw_ecosystem, str):
        return {
            "original": raw_ecosystem,
            "normalized": None,
            "qualifier": None,
            "was_transformed": False,
            "warning": "ecosystem_not_string",
        }

    trimmed = raw_ecosystem.strip()
    if not trimmed:
        return {
            "original": raw_ecosystem,
            "normalized": None,
            "qualifier": None,
            "was_transformed": False,
            "warning": "ecosystem_empty",
        }

    base, qualifier = (trimmed.split(":", 1) + [None])[:2]
    canon = ECOSYSTEM_CANONICAL_MAP.get(base.lower(), base)
    return {
        "original": raw_ecosystem,
        "normalized": canon,
        "qualifier": qualifier,
        "was_transformed": (canon != raw_ecosystem) or (qualifier is not None),
    }


def extract_cves_and_ghsas(
    primary_id: str | None,
    aliases: list[Any],
    related: list[Any] | None = None,
    upstream: list[Any] | None = None,
) -> dict[str, Any]:
    """Extract normalized CVE and GHSA identifiers separately from primary/aliases vs related vs upstream."""
    cves: list[str] = []
    ghsas: list[str] = []
    other_aliases: list[str] = []
    seen_cves: set[str] = set()
    seen_ghsas: set[str] = set()

    for val in [primary_id, *(aliases or [])]:
        norm, _, kind = normalize_identifier(val)
        if not norm:
            continue
        if kind == "CVE" and norm not in seen_cves:
            seen_cves.add(norm)
            cves.append(norm)
        elif kind == "GHSA" and norm not in seen_ghsas:
            seen_ghsas.add(norm)
            ghsas.append(norm)
        elif val != primary_id:
            other_aliases.append(norm)

    related_cves: list[str] = []
    related_ghsas: list[str] = []
    for val in related or []:
        norm, _, kind = normalize_identifier(val)
        if kind == "CVE" and norm:
            related_cves.append(norm)
        elif kind == "GHSA" and norm:
            related_ghsas.append(norm)

    upstream_cves: list[str] = []
    upstream_ghsas: list[str] = []
    upstream_other: list[str] = []
    for val in upstream or []:
        norm, _, kind = normalize_identifier(val)
        if not norm:
            continue
        if kind == "CVE":
            upstream_cves.append(norm)
        elif kind == "GHSA":
            upstream_ghsas.append(norm)
        else:
            upstream_other.append(norm)

    return {
        "cves": cves,
        "ghsas": ghsas,
        "other_aliases": other_aliases,
        "related_cves": related_cves,
        "related_ghsas": related_ghsas,
        "upstream_cves": upstream_cves,
        "upstream_ghsas": upstream_ghsas,
        "upstream_other": upstream_other,
    }


def normalize_references(raw_refs: Any) -> tuple[list[dict[str, Any]], int]:
    """Normalize reference URLs (trimming whitespace) while preserving raw values and counting malformed ones."""
    if not isinstance(raw_refs, list):
        return [], 0
    out: list[dict[str, Any]] = []
    malformed_count = 0
    for ref in raw_refs:
        if not isinstance(ref, dict):
            malformed_count += 1
            continue
        raw_url = ref.get("url")
        ref_type = ref.get("type")
        if isinstance(raw_url, str):
            trimmed = raw_url.strip()
            valid_scheme = trimmed.startswith(("http://", "https://"))
            if not valid_scheme:
                malformed_count += 1
            entry: dict[str, Any] = {
                "type": ref_type.strip().upper() if isinstance(ref_type, str) else ref_type,
                "url": trimmed,
                "valid_http_url": valid_scheme,
            }
            if trimmed != raw_url:
                entry["original_url"] = raw_url
            out.append(entry)
        else:
            malformed_count += 1
            out.append({"type": ref_type, "url": raw_url, "valid_http_url": False})
    return out, malformed_count


def derive_status_flags(raw_doc: dict[str, Any]) -> dict[str, Any]:
    """Extract explicit advisory status (active vs withdrawn, plus disputed/rejected textual hints without fabricating)."""
    withdrawn_raw = raw_doc.get("withdrawn")
    withdrawn_norm, withdrawn_orig, withdrawn_warn = normalize_timestamp_utc(withdrawn_raw)
    is_withdrawn = withdrawn_raw is not None and str(withdrawn_raw).strip() != ""

    # Check if summary/details explicitly note CVE rejection or dispute (informational flag only).
    summary = str(raw_doc.get("summary") or "")
    details = str(raw_doc.get("details") or "")
    combined_head = (summary + " " + details[:400]).lower()
    mentions_rejected = ("** reject **" in combined_head) or ("rejected reason" in combined_head)
    mentions_disputed = ("** disputed **" in combined_head) or ("disputed:" in combined_head)

    status = "withdrawn" if is_withdrawn else "active"
    return {
        "status": status,
        "is_withdrawn": is_withdrawn,
        "withdrawn_utc": withdrawn_norm,
        "withdrawn_original": withdrawn_orig or (withdrawn_raw if withdrawn_warn else None),
        "withdrawn_warning": withdrawn_warn,
        "mentions_rejected_marker": mentions_rejected,
        "mentions_disputed_marker": mentions_disputed,
    }
