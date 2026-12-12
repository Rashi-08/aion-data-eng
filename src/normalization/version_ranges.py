"""OSV & D001 version-range validation and evaluation (supporting R01 without naive string comparison).

Evaluates candidate versions against OSV `affected[]` (`ranges` and/or `versions`) using
ecosystem-aware ordering where supported (PyPI PEP 440, SemVer for npm/crates.io/Go/etc.),
returning explicit epistemic states:
- MATCH
- NO_MATCH
- UNKNOWN
- INVALID_RANGE
- UNSUPPORTED_RANGE

Also provides `evaluate_d001_pypi` producing exact D001 `ClaimInput.metadata.applicability`
payloads matching `common/source/src/aion/domains/cybersecurity/ranges.py` (`d001-osv-pypi-v1`).
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from enum import Enum
from typing import Any

from packaging.utils import canonicalize_version
from packaging.version import Version as Pep440Version

from src.normalization.d001_identity import canonical_purl, public_version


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
                    parts.append((0, int(p)))
                else:
                    parts.append((1, p))
            pre = tuple(parts)
        return cls(major, minor, patch, pre)

    def _cmp_tuple(self) -> tuple[int, int, int, int, tuple[tuple[int, int | str], ...]]:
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


def _parse_version_for_scheme(
    raw: str, range_type: str, ecosystem: str | None, *, allow_zero_floor: bool = False
) -> tuple[Any | None, str | None]:
    """Return a comparable version key (None represents abstract '0' floor when allowed)."""
    if not isinstance(raw, str) or not raw.strip():
        return None, "empty_or_non_string_version"
    val = raw.strip()
    eco_l = (ecosystem or "").split(":", 1)[0].strip().lower()

    if allow_zero_floor and val == "0":
        return None, None

    if range_type == "SEMVER" or (range_type == "ECOSYSTEM" and eco_l in SEMVER_ECOSYSTEMS):
        parsed = SemVerKey.parse(val)
        if parsed is None:
            return None, f"unparseable_semver:{val}"
        return parsed, None

    if range_type == "ECOSYSTEM" and eco_l in PEP440_ECOSYSTEMS:
        try:
            return public_version(val), None
        except ValueError as err:
            return None, f"unparseable_pep440:{err}"

    return None, f"unsupported_ecosystem_scheme:{range_type}:{ecosystem}"


def _evaluate_events(
    cand_key: Any,
    events: list[dict[str, Any]],
    rtype: str,
    ecosystem: str | None,
) -> tuple[MatchStatus, str]:
    """Validate strict OSV/D001 interval transitions and evaluate `cand_key`."""
    valid_keys = {"introduced", "fixed", "last_affected", "limit"}
    kinds_present: set[str] = set()
    limits: list[Any] = []
    has_star_limit = False
    transitions: list[tuple[Any | None, str]] = []

    for ev in events:
        if not isinstance(ev, dict):
            return MatchStatus.INVALID_RANGE, "event_not_an_object"
        keys = set(ev.keys()) & valid_keys
        if len(keys) != 1 or len(ev) != 1:
            return MatchStatus.INVALID_RANGE, f"malformed_event_keys:{list(ev.keys())}"
        ekey = next(iter(keys))
        kinds_present.add(ekey)
        eval_str = str(ev[ekey])

        if ekey == "limit":
            if eval_str == "*":
                has_star_limit = True
            else:
                lk, err = _parse_version_for_scheme(eval_str, rtype, ecosystem, allow_zero_floor=False)
                if lk is None:
                    return MatchStatus.INVALID_RANGE, f"unparseable_event_limit:{err}"
                limits.append(lk)
            continue

        ek_val, e_err = _parse_version_for_scheme(
            eval_str, rtype, ecosystem, allow_zero_floor=(ekey == "introduced")
        )
        if e_err is not None:
            return MatchStatus.INVALID_RANGE, f"unparseable_event_{ekey}:{e_err}"
        transitions.append((ek_val, ekey))

    if "introduced" not in kinds_present or {"fixed", "last_affected"} <= kinds_present:
        return MatchStatus.INVALID_RANGE, "events_require_introduced_and_single_closing_kind"

    # Sort abstract '0' floor (None) first, then version order, introduced before closing boundary.
    zero_fallback = SemVerKey(0, 0, 0, ()) if (
        rtype == "SEMVER" or (ecosystem or "").split(":", 1)[0].strip().lower() in SEMVER_ECOSYSTEMS
    ) else Pep440Version("0")
    transitions.sort(key=lambda item: (item[0] is not None, item[0] if item[0] is not None else zero_fallback, item[1] != "introduced"))

    opened = False
    start: Any | None = None
    matched = False
    prior_close: Any | None = None

    for at, kind in transitions:
        if kind == "introduced":
            if opened or (prior_close is not None and (at is None or at <= prior_close)):
                return MatchStatus.INVALID_RANGE, "ambiguous_or_overlapping_range_transitions"
            start = at
            opened = True
            continue
        if not opened or at is None or (kind == "fixed" and start == at):
            return MatchStatus.INVALID_RANGE, "closing_boundary_requires_nonempty_open_interval"
        within = start is None or cand_key >= start
        if within and (cand_key < at if kind == "fixed" else cand_key <= at):
            matched = True
        prior_close = at
        opened = False

    if opened and (start is None or cand_key >= start):
        matched = True

    within_limit = (not limits and not has_star_limit) or has_star_limit or any(cand_key < lim for lim in limits)
    if matched and within_limit:
        return MatchStatus.MATCH, "candidate_within_introduced_to_bound_interval"
    return MatchStatus.NO_MATCH, "candidate_outside_vulnerable_intervals"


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

    cand_key, cand_err = _parse_version_for_scheme(candidate_version, rtype, ecosystem, allow_zero_floor=False)
    if cand_key is None:
        return MatchStatus.UNKNOWN, cand_err or "unparseable_candidate_version"

    return _evaluate_events(cand_key, events, rtype, ecosystem)


def _canonical_pkg_match(eco: str | None, source_name: str, target_name: str) -> bool:
    eco_l = (eco or "").split(":", 1)[0].strip().lower()
    if eco_l == "pypi":
        return re.sub(r"[-_.]+", "-", source_name.strip().lower()) == re.sub(
            r"[-_.]+", "-", target_name.strip().lower()
        )
    if eco_l in {"npm", "go"}:
        return source_name.strip().lower() == target_name.strip().lower()
    return source_name == target_name


def evaluate_osv_affected(
    candidate_version: str | None,
    affected_entries: list[dict[str, Any]],
    target_ecosystem: str | None = None,
    target_package: str | None = None,
) -> tuple[MatchStatus, list[str]]:
    """Aggregate evaluation across OSV `affected[]` entries without hiding invalid ranges or UNKNOWN."""
    if not affected_entries:
        return MatchStatus.UNKNOWN, ["no_affected_entries_present"]

    if not isinstance(candidate_version, str) or not candidate_version.strip():
        return MatchStatus.UNKNOWN, ["missing_candidate_version"]

    cand_trimmed = candidate_version.strip()
    statuses: list[MatchStatus] = []
    reasons: list[str] = []
    any_explicit_match = False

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
        if target_package and pname and not _canonical_pkg_match(eco, str(pname), target_package):
            continue

        explicit_versions = aff.get("versions") or []
        ranges = aff.get("ranges") or []
        if not ranges and not explicit_versions:
            statuses.append(MatchStatus.UNKNOWN)
            reasons.append("affected_entry_has_no_ranges_or_versions")
            continue

        eco_l = (eco or "").split(":", 1)[0].strip().lower()
        cand_scheme_key, _ = _parse_version_for_scheme(
            cand_trimmed, "SEMVER" if eco_l in SEMVER_ECOSYSTEMS else "ECOSYSTEM", eco, allow_zero_floor=False
        )
        entry_explicit = cand_trimmed in explicit_versions
        if not entry_explicit and cand_scheme_key is not None and explicit_versions:
            scheme = "SEMVER" if eco_l in SEMVER_ECOSYSTEMS else "ECOSYSTEM"
            for ev in explicit_versions:
                ev_key, _ = _parse_version_for_scheme(str(ev), scheme, eco, allow_zero_floor=False)
                if ev_key is not None and ev_key == cand_scheme_key:
                    entry_explicit = True
                    break

        if entry_explicit:
            any_explicit_match = True
            statuses.append(MatchStatus.MATCH)
            reasons.append(f"explicit_version_match:{cand_trimmed}")

        for r in ranges:
            st, reason = evaluate_osv_range(cand_trimmed, r, ecosystem=eco)
            statuses.append(st)
            reasons.append(reason)

        if not ranges and explicit_versions and not entry_explicit:
            statuses.append(MatchStatus.NO_MATCH)
            reasons.append("not_in_explicit_versions_list")

    if not statuses:
        return MatchStatus.UNKNOWN, ["no_matching_package_or_ecosystem_entries"]
    # Invalid supported range definitions must NOT be masked by positive list matches (DOMAIN_POLICY.md)
    if MatchStatus.INVALID_RANGE in statuses:
        return MatchStatus.INVALID_RANGE, reasons
    if MatchStatus.MATCH in statuses or any_explicit_match:
        return MatchStatus.MATCH, reasons
    if MatchStatus.UNKNOWN in statuses:
        return MatchStatus.UNKNOWN, reasons
    if MatchStatus.UNSUPPORTED_RANGE in statuses:
        return MatchStatus.UNSUPPORTED_RANGE, reasons
    return MatchStatus.NO_MATCH, reasons


def evaluate_d001_pypi(
    affected_entry: dict[str, Any],
    target_package_purl: str,
    version: str | None,
) -> dict[str, Any]:
    """Evaluate one OSV `affected[]` entry under the strict D001 PyPI profile (`d001-osv-pypi-v1`).

    Returns the exact JSON shape expected in `ClaimInput.metadata["applicability"]`.
    """
    pkg = affected_entry.get("package") or {}
    raw_purl = affected_entry.get("package_purl") or pkg.get("purl")
    eco = affected_entry.get("package_ecosystem_normalized") or pkg.get("ecosystem")
    pname = affected_entry.get("package_name") or pkg.get("name")

    try:
        target = canonical_purl(target_package_purl)
        if raw_purl:
            source = canonical_purl(str(raw_purl))
        elif eco and pname:
            from src.normalization.d001_identity import package_purl
            source = package_purl(str(eco), str(pname))
        else:
            raise ValueError("missing source package identity")
    except ValueError as err:
        return {
            "outcome": "UNKNOWN",
            "reason": str(err),
            "normalized_version": None,
            "matched_ranges": [],
            "explicit_match": False,
            "unsupported_types": [],
        }

    if target != source:
        return {
            "outcome": "NO_MATCH",
            "reason": "different package identity; this entry does not cover it",
            "normalized_version": None,
            "matched_ranges": [],
            "explicit_match": False,
            "unsupported_types": [],
        }

    ranges = list(affected_entry.get("ranges") or [])
    if not target.startswith("pkg:pypi/"):
        return {
            "outcome": "UNSUPPORTED_RANGE",
            "reason": "only PyPI public release comparison is supported",
            "normalized_version": None,
            "matched_ranges": [],
            "explicit_match": False,
            "unsupported_types": sorted({str(r.get("type", "")) for r in ranges if isinstance(r, dict)}),
        }

    if version is None:
        return {
            "outcome": "UNKNOWN",
            "reason": "package version is missing",
            "normalized_version": None,
            "matched_ranges": [],
            "explicit_match": False,
            "unsupported_types": [],
        }

    try:
        cand_ver = public_version(version)
    except ValueError as err:
        return {
            "outcome": "UNKNOWN",
            "reason": str(err),
            "normalized_version": None,
            "matched_ranges": [],
            "explicit_match": False,
            "unsupported_types": [],
        }

    norm_ver_str = canonicalize_version(str(cand_ver))
    unsupported = sorted(
        {str(r.get("type", "")) for r in ranges if isinstance(r, dict) and r.get("type") != "ECOSYSTEM"}
    )

    explicit_versions = affected_entry.get("versions") or []
    try:
        explicit_set = {public_version(str(v)) for v in explicit_versions}
    except ValueError as err:
        return {
            "outcome": "INVALID_RANGE",
            "reason": str(err),
            "normalized_version": norm_ver_str,
            "matched_ranges": [],
            "explicit_match": False,
            "unsupported_types": unsupported,
        }

    explicit_match = cand_ver in explicit_set
    matched_indices: list[int] = []

    for idx, r in enumerate(ranges):
        if not isinstance(r, dict):
            return {
                "outcome": "INVALID_RANGE",
                "reason": "range_not_an_object",
                "normalized_version": norm_ver_str,
                "matched_ranges": [],
                "explicit_match": False,
                "unsupported_types": unsupported,
            }
        if r.get("type") != "ECOSYSTEM":
            continue
        events = r.get("events") or []
        if not events:
            return {
                "outcome": "INVALID_RANGE",
                "reason": "missing_or_empty_events",
                "normalized_version": norm_ver_str,
                "matched_ranges": [],
                "explicit_match": False,
                "unsupported_types": unsupported,
            }
        st, reason = _evaluate_events(cand_ver, events, "ECOSYSTEM", "PyPI")
        if st == MatchStatus.INVALID_RANGE:
            return {
                "outcome": "INVALID_RANGE",
                "reason": reason,
                "normalized_version": norm_ver_str,
                "matched_ranges": [],
                "explicit_match": False,
                "unsupported_types": unsupported,
            }
        if st == MatchStatus.MATCH:
            matched_indices.append(idx)

    if explicit_match or matched_indices:
        return {
            "outcome": "MATCH",
            "reason": "included by this affected entry",
            "normalized_version": norm_ver_str,
            "matched_ranges": matched_indices,
            "explicit_match": explicit_match,
            "unsupported_types": unsupported,
        }
    if unsupported:
        return {
            "outcome": "UNSUPPORTED_RANGE",
            "reason": "unsupported range could affect the result",
            "normalized_version": norm_ver_str,
            "matched_ranges": [],
            "explicit_match": False,
            "unsupported_types": unsupported,
        }
    if not ranges and not explicit_versions:
        return {
            "outcome": "UNKNOWN",
            "reason": "entry has no applicability information",
            "normalized_version": norm_ver_str,
            "matched_ranges": [],
            "explicit_match": False,
            "unsupported_types": unsupported,
        }
    return {
        "outcome": "NO_MATCH",
        "reason": "outside the supplied evaluated range and explicit versions",
        "normalized_version": norm_ver_str,
        "matched_ranges": [],
        "explicit_match": False,
        "unsupported_types": unsupported,
    }
