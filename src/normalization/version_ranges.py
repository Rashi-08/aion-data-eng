"""OSV version-range validation and evaluation (supporting R01 without naive string comparison).

Does NOT perform repository scanning or manifest parsing. Evaluates an explicit candidate
version string against OSV `affected[]` (`ranges` and/or `versions`) using ecosystem-aware
ordering where supported, returning explicit epistemic states:
- MATCH
- NO_MATCH
- UNKNOWN
- INVALID_RANGE
- UNSUPPORTED_RANGE
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from enum import Enum
from typing import Any

from packaging.version import InvalidVersion, Version as Pep440Version


class MatchStatus(str, Enum):
    MATCH = "MATCH"
    NO_MATCH = "NO_MATCH"
    UNKNOWN = "UNKNOWN"
    INVALID_RANGE = "INVALID_RANGE"
    UNSUPPORTED_RANGE = "UNSUPPORTED_RANGE"


SEMVER_RE = re.compile(
    r"^v?(\d+)\.(\d+)\.(\d+)"
    r"(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?"
    r"(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$"
)


@dataclass(frozen=True)
class SemVerKey:
    major: int
    minor: int
    patch: int
    prerelease: tuple[tuple[int, int | str], ...]

    @classmethod
    def parse(cls, raw: str) -> SemVerKey | None:
        m = SEMVER_RE.match(raw.strip())
        if not m:
            return None
        major, minor, patch = int(m.group(1)), int(m.group(2)), int(m.group(3))
        pre_str = m.group(4)
        if not pre_str:
            pre: tuple[tuple[int, int | str], ...] = ()
        else:
            parts: list[tuple[int, int | str]] = []
            for p in pre_str.split("."):
                if p.isdigit():
                    parts.append((0, int(p)))  # Numeric identifiers < non-numeric per SemVer 2.0.0
                else:
                    parts.append((1, p))
            pre = tuple(parts)
        return cls(major, minor, patch, pre)

    def _cmp_tuple(self) -> tuple[int, int, int, int, tuple[tuple[int, int | str], ...]]:
        # Absence of prerelease has HIGHER precedence than presence of prerelease (SemVer 2.0.0 section 11).
        is_release = 1 if not self.prerelease else 0
        return (self.major, self.minor, self.patch, is_release, self.prerelease)

    def __lt__(self, other: SemVerKey) -> bool:
        return self._cmp_tuple() < other._cmp_tuple()

    def __le__(self, other: SemVerKey) -> bool:
        return self._cmp_tuple() <= other._cmp_tuple()

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, SemVerKey):
            return NotImplemented
        return self._cmp_tuple() == other._cmp_tuple()


SEMVER_ECOSYSTEMS = {"npm", "crates.io", "go", "rust", "hex", "pub", "swifturl"}
PEP440_ECOSYSTEMS = {"pypi"}


def _parse_version_for_scheme(raw: str, range_type: str, ecosystem: str | None) -> tuple[Any | None, str | None]:
    """Return a comparable version key or (None, error_reason). Never falls back to raw string sort."""
    if not isinstance(raw, str) or not raw.strip():
        return None, "empty_or_non_string_version"
    val = raw.strip()
    eco_l = (ecosystem or "").split(":", 1)[0].strip().lower()

    if range_type == "SEMVER" or (range_type == "ECOSYSTEM" and eco_l in SEMVER_ECOSYSTEMS):
        if val == "0":
            return SemVerKey(0, 0, 0, ((0, 0),)), None
        parsed = SemVerKey.parse(val)
        if parsed is None:
            return None, f"unparseable_semver:{val}"
        return parsed, None

    if range_type == "ECOSYSTEM" and eco_l in PEP440_ECOSYSTEMS:
        if val == "0":
            return Pep440Version("0"), None
        try:
            return Pep440Version(val), None
        except InvalidVersion:
            return None, f"unparseable_pep440:{val}"

    return None, f"unsupported_ecosystem_scheme:{range_type}:{ecosystem}"


def evaluate_osv_range(
    candidate_version: str | None,
    range_obj: dict[str, Any],
    ecosystem: str | None = None,
) -> tuple[MatchStatus, str]:
    """Evaluate a single OSV `affected[].ranges[]` object against `candidate_version`.

    Strictly avoids returning NO_MATCH when version/range information is missing, malformed, or unsupported.
    """
    if not isinstance(range_obj, dict):
        return MatchStatus.INVALID_RANGE, "range_not_an_object"

    rtype = range_obj.get("type")
    if rtype not in {"SEMVER", "ECOSYSTEM", "GIT"}:
        return MatchStatus.INVALID_RANGE, f"unknown_range_type:{rtype}"

    events = range_obj.get("events")
    if not isinstance(events, list) or not events:
        return MatchStatus.INVALID_RANGE, "missing_or_empty_events"

    if rtype == "GIT":
        return MatchStatus.UNSUPPORTED_RANGE, "git_commit_graph_required"

    eco_l = (ecosystem or "").split(":", 1)[0].strip().lower()
    if rtype == "ECOSYSTEM" and eco_l not in (SEMVER_ECOSYSTEMS | PEP440_ECOSYSTEMS):
        return MatchStatus.UNSUPPORTED_RANGE, f"unsupported_ecosystem_ordering:{ecosystem}"

    if not isinstance(candidate_version, str) or not candidate_version.strip():
        return MatchStatus.UNKNOWN, "missing_candidate_version"

    cand_key, cand_err = _parse_version_for_scheme(candidate_version, rtype, ecosystem)
    if cand_key is None:
        return MatchStatus.UNKNOWN, cand_err or "unparseable_candidate_version"

    # Validate event structure per OSV schema: each event must contain exactly one known key.
    valid_keys = {"introduced", "fixed", "last_affected", "limit"}
    parsed_events: list[tuple[str, Any, str]] = []
    has_introduced = False
    for ev in events:
        if not isinstance(ev, dict):
            return MatchStatus.INVALID_RANGE, "event_not_an_object"
        keys = set(ev.keys()) & valid_keys
        if len(keys) != 1 or len(ev) != 1:
            return MatchStatus.INVALID_RANGE, f"malformed_event_keys:{list(ev.keys())}"
        ekey = next(iter(keys))
        if ekey == "introduced":
            has_introduced = True
        eval_str = ev[ekey]
        if ekey == "limit" and eval_str == "*":
            parsed_events.append((ekey, None, "*"))
            continue
        ekey_val, e_err = _parse_version_for_scheme(str(eval_str), rtype, ecosystem)
        if ekey_val is None:
            return MatchStatus.INVALID_RANGE, f"unparseable_event_{ekey}:{e_err}"
        parsed_events.append((ekey, ekey_val, str(eval_str)))

    if not has_introduced:
        return MatchStatus.INVALID_RANGE, "missing_introduced_event"

    # Sort events chronologically by parsed version (introduced before fixed/last_affected on ties)
    order_tiebreak = {"introduced": 0, "last_affected": 1, "fixed": 2, "limit": 3}
    try:
        sorted_events = sorted(
            [e for e in parsed_events if e[1] is not None],
            key=lambda x: (x[1], order_tiebreak[x[0]]),
        )
    except TypeError as exc:
        return MatchStatus.INVALID_RANGE, f"incomparable_event_versions:{exc}"

    in_vulnerable_interval = False
    for ekey, ek_val, _ in sorted_events:
        if ekey == "introduced":
            if ek_val <= cand_key:
                in_vulnerable_interval = True
        elif ekey == "fixed":
            if ek_val <= cand_key:
                in_vulnerable_interval = False
        elif ekey == "last_affected":
            if ek_val < cand_key:
                in_vulnerable_interval = False
        elif ekey == "limit":
            if ek_val <= cand_key:
                in_vulnerable_interval = False

    if in_vulnerable_interval:
        return MatchStatus.MATCH, "candidate_within_introduced_to_bound_interval"
    return MatchStatus.NO_MATCH, "candidate_outside_vulnerable_intervals"


def evaluate_osv_affected(
    candidate_version: str | None,
    affected_entries: list[dict[str, Any]],
    target_ecosystem: str | None = None,
    target_package: str | None = None,
) -> tuple[MatchStatus, list[str]]:
    """Aggregate evaluation across OSV `affected[]` entries without turning UNKNOWN into NO_MATCH."""
    if not affected_entries:
        return MatchStatus.UNKNOWN, ["no_affected_entries_present"]

    if not isinstance(candidate_version, str) or not candidate_version.strip():
        return MatchStatus.UNKNOWN, ["missing_candidate_version"]

    cand_trimmed = candidate_version.strip()
    statuses: list[MatchStatus] = []
    reasons: list[str] = []

    for aff in affected_entries:
        if not isinstance(aff, dict):
            statuses.append(MatchStatus.INVALID_RANGE)
            reasons.append("malformed_affected_entry")
            continue

        pkg = aff.get("package") or {}
        eco = aff.get("package_ecosystem_normalized") or pkg.get("ecosystem")
        pname = aff.get("package_name") or pkg.get("name")

        if target_ecosystem and eco and eco.split(":", 1)[0].lower() != target_ecosystem.split(":", 1)[0].lower():
            continue
        if target_package and pname and pname != target_package:
            continue

        explicit_versions = aff.get("versions") or []
        if cand_trimmed in explicit_versions:
            return MatchStatus.MATCH, [f"explicit_version_match:{cand_trimmed}"]

        ranges = aff.get("ranges") or []
        if not ranges and not explicit_versions:
            statuses.append(MatchStatus.UNKNOWN)
            reasons.append("affected_entry_has_no_ranges_or_versions")
            continue

        if not ranges and explicit_versions:
            # Explicit list present without ranges: exact miss is NO_MATCH for this entry.
            statuses.append(MatchStatus.NO_MATCH)
            reasons.append("not_in_explicit_versions_list")
            continue

        for r in ranges:
            st, reason = evaluate_osv_range(cand_trimmed, r, ecosystem=eco)
            statuses.append(st)
            reasons.append(reason)
            if st == MatchStatus.MATCH:
                return MatchStatus.MATCH, reasons

    if not statuses:
        return MatchStatus.UNKNOWN, ["no_matching_package_or_ecosystem_entries"]
    if MatchStatus.UNKNOWN in statuses:
        return MatchStatus.UNKNOWN, reasons
    if MatchStatus.UNSUPPORTED_RANGE in statuses:
        return MatchStatus.UNSUPPORTED_RANGE, reasons
    if MatchStatus.INVALID_RANGE in statuses:
        return MatchStatus.INVALID_RANGE, reasons
    return MatchStatus.NO_MATCH, reasons
