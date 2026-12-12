"""NVD CVE JSON 2.0 CPE 2.3 configuration evaluator (nested AND/OR, negate, bounds, vulnerable flags).

Evaluates candidate target CPE 2.3 URIs against NVD `configurations[]` trees without naive
lexicographic version comparison or flattening `vulnerable=false` platform prerequisites into
vulnerable components.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from enum import Enum
from typing import Any

from packaging.version import InvalidVersion, Version as Pep440Version

from src.normalization.version_ranges import SemVerKey


class CPEMatchStatus(str, Enum):
    MATCH = "MATCH"
    NO_MATCH = "NO_MATCH"
    UNKNOWN = "UNKNOWN"
    INVALID_CONFIGURATION = "INVALID_CONFIGURATION"


_CPE_FIELDS = (
    "part",
    "vendor",
    "product",
    "version",
    "update",
    "edition",
    "language",
    "sw_edition",
    "target_sw",
    "target_hw",
    "other",
)
_SPLIT_UNESCAPED_COLON_RE = re.compile(r"(?<!\\):")
_NUM_SEG_RE = re.compile(r"(\d+|[A-Za-z]+)")


@dataclass(frozen=True)
class CPE23:
    part: str
    vendor: str
    product: str
    version: str
    update: str
    edition: str
    language: str
    sw_edition: str
    target_sw: str
    target_hw: str
    other: str


def _unescape_cpe_token(tok: str) -> str:
    return re.sub(r"\\(.)", r"\1", tok).lower()


def parse_cpe23(uri: str | None) -> CPE23 | None:
    """Parse an official CPE 2.3 formatted string binding (`cpe:2.3:part:...`)."""
    if not isinstance(uri, str):
        return None
    parts = _SPLIT_UNESCAPED_COLON_RE.split(uri.strip())
    if len(parts) != 13 or parts[0].lower() != "cpe" or parts[1] != "2.3":
        return None
    if parts[2].lower() not in {"a", "o", "h", "*", "-"}:
        return None
    return CPE23(*parts[2:])


def _attr_matches(pattern_tok: str, target_tok: str) -> bool | None:
    """Return True/False/None (UNKNOWN) for non-version CPE WFN attributes."""
    p = pattern_tok.strip()
    t = target_tok.strip()
    if p == "*":
        return True
    if t == "*":
        return None if p != "*" else True
    if p == "-":
        return t == "-"
    if t == "-":
        return False
    # Exact or escaped glob comparison
    p_norm = _unescape_cpe_token(p)
    t_norm = _unescape_cpe_token(t)
    if "*" not in p and "?" not in p:
        return p_norm == t_norm
    regex_parts = []
    i = 0
    while i < len(p):
        if p[i] == "\\" and i + 1 < len(p):
            regex_parts.append(re.escape(p[i + 1].lower()))
            i += 2
        elif p[i] == "*":
            regex_parts.append(".*")
            i += 1
        elif p[i] == "?":
            regex_parts.append(".")
            i += 1
        else:
            regex_parts.append(re.escape(p[i].lower()))
            i += 1
    return bool(re.fullmatch("".join(regex_parts), t_norm))


def _generic_version_key(raw: str) -> tuple[tuple[int, int | str], ...] | None:
    val = _unescape_cpe_token(raw.strip())
    if not val or val in {"*", "-"}:
        return None
    tokens = _NUM_SEG_RE.findall(val)
    if not tokens:
        return None
    out: list[tuple[int, int | str]] = []
    for tok in tokens:
        if tok.isdigit():
            out.append((1, int(tok)))
        else:
            out.append((0, tok))
    return tuple(out)


_WILDCARD_BOUND_RE = re.compile(r"(?:^|\.)x$|[*?]", re.IGNORECASE)


def _compare_versions(a: str, b: str) -> int | None:
    """Compare two concrete CPE versions without naive ASCII comparison (`2.10` > `2.9`)."""
    ua = _unescape_cpe_token(a.strip())
    ub = _unescape_cpe_token(b.strip())
    if not ua or not ub or ua in {"*", "-"} or ub in {"*", "-"}:
        return None
    if _WILDCARD_BOUND_RE.search(ua) or _WILDCARD_BOUND_RE.search(ub):
        return None
    sa = SemVerKey.parse(ua)
    sb = SemVerKey.parse(ub)
    if sa is not None and sb is not None:
        return -1 if sa < sb else (1 if sa > sb else 0)
    try:
        pa = Pep440Version(ua)
        pb = Pep440Version(ub)
        return -1 if pa < pb else (1 if pa > pb else 0)
    except InvalidVersion:
        pass
    ka = _generic_version_key(ua)
    kb = _generic_version_key(ub)
    if ka is None or kb is None:
        return None
    return -1 if ka < kb else (1 if ka > kb else 0)


@dataclass(frozen=True)
class _EvalResult:
    status: CPEMatchStatus
    vulnerable_hit: bool
    reason: str


def _combine_and(items: list[_EvalResult]) -> _EvalResult:
    if not items:
        return _EvalResult(CPEMatchStatus.INVALID_CONFIGURATION, False, "empty_and_group")
    if any(i.status == CPEMatchStatus.INVALID_CONFIGURATION for i in items):
        bad = next(i for i in items if i.status == CPEMatchStatus.INVALID_CONFIGURATION)
        return bad
    if any(i.status == CPEMatchStatus.NO_MATCH for i in items):
        return _EvalResult(CPEMatchStatus.NO_MATCH, False, "and_short_circuit_false")
    if all(i.status == CPEMatchStatus.MATCH for i in items):
        vuln = any(i.vulnerable_hit for i in items)
        return _EvalResult(CPEMatchStatus.MATCH, vuln, "all_and_branches_satisfied")
    return _EvalResult(CPEMatchStatus.UNKNOWN, any(i.vulnerable_hit for i in items), "and_contains_unknown_branch")


def _combine_or(items: list[_EvalResult]) -> _EvalResult:
    if not items:
        return _EvalResult(CPEMatchStatus.INVALID_CONFIGURATION, False, "empty_or_group")
    if any(i.status == CPEMatchStatus.INVALID_CONFIGURATION for i in items):
        bad = next(i for i in items if i.status == CPEMatchStatus.INVALID_CONFIGURATION)
        return bad
    vuln_matches = [i for i in items if i.status == CPEMatchStatus.MATCH and i.vulnerable_hit]
    if vuln_matches:
        return _EvalResult(CPEMatchStatus.MATCH, True, "or_matched_with_vulnerable_component")
    any_matches = [i for i in items if i.status == CPEMatchStatus.MATCH]
    if any_matches and not any(i.status == CPEMatchStatus.UNKNOWN for i in items):
        return _EvalResult(CPEMatchStatus.MATCH, False, "or_matched_non_vulnerable_context")
    if any(i.status == CPEMatchStatus.UNKNOWN for i in items):
        return _EvalResult(CPEMatchStatus.UNKNOWN, any(i.vulnerable_hit for i in items), "or_contains_unknown_branch")
    return _EvalResult(CPEMatchStatus.NO_MATCH, False, "all_or_branches_false")


def evaluate_cpe_match(match_obj: dict[str, Any], target_cpes: list[CPE23]) -> _EvalResult:
    """Evaluate one NVD `cpeMatch` entry against parsed target inventory CPEs."""
    if not isinstance(match_obj, dict):
        return _EvalResult(CPEMatchStatus.INVALID_CONFIGURATION, False, "cpeMatch_not_object")
    vuln_flag = match_obj.get("vulnerable", True)
    if not isinstance(vuln_flag, bool):
        return _EvalResult(CPEMatchStatus.INVALID_CONFIGURATION, False, "invalid_vulnerable_flag")
    crit = parse_cpe23(match_obj.get("criteria"))
    if crit is None:
        return _EvalResult(CPEMatchStatus.INVALID_CONFIGURATION, False, f"invalid_cpe23_criteria:{match_obj.get('criteria')}")

    bounds = {
        k: match_obj.get(k)
        for k in ("versionStartIncluding", "versionStartExcluding", "versionEndIncluding", "versionEndExcluding")
        if match_obj.get(k) is not None
    }
    has_bounds = bool(bounds)

    per_target: list[_EvalResult] = []
    for tgt in target_cpes:
        # Compare all WFN attributes except version first
        attr_outcomes = [
            _attr_matches(getattr(crit, f), getattr(tgt, f))
            for f in _CPE_FIELDS
            if f != "version"
        ]
        if any(o is False for o in attr_outcomes):
            per_target.append(_EvalResult(CPEMatchStatus.NO_MATCH, False, "wfn_mismatch"))
            continue
        if any(o is None for o in attr_outcomes):
            per_target.append(_EvalResult(CPEMatchStatus.UNKNOWN, False, "wfn_wildcard_target"))
            continue

        # Version check: exact pattern or boundary range
        if not has_bounds:
            v_ok = _attr_matches(crit.version, tgt.version)
            if v_ok is True:
                per_target.append(_EvalResult(CPEMatchStatus.MATCH, vuln_flag, "cpe_exact_match"))
            elif v_ok is False:
                per_target.append(_EvalResult(CPEMatchStatus.NO_MATCH, False, "cpe_version_mismatch"))
            else:
                per_target.append(_EvalResult(CPEMatchStatus.UNKNOWN, False, "cpe_version_unknown"))
            continue

        # Bounds present: target version must be concrete (not * or -)
        t_ver = tgt.version.strip()
        if t_ver in {"", "*", "-"}:
            per_target.append(_EvalResult(CPEMatchStatus.UNKNOWN, False, "unspecified_target_version_for_bounded_range"))
            continue

        in_bounds = True
        unknown_cmp = False
        for bkey, bval in bounds.items():
            if not isinstance(bval, str) or not bval.strip():
                return _EvalResult(CPEMatchStatus.INVALID_CONFIGURATION, False, f"empty_bound:{bkey}")
            cmp_res = _compare_versions(t_ver, bval)
            if cmp_res is None:
                unknown_cmp = True
                break
            if bkey == "versionStartIncluding" and cmp_res < 0:
                in_bounds = False
            elif bkey == "versionStartExcluding" and cmp_res <= 0:
                in_bounds = False
            elif bkey == "versionEndIncluding" and cmp_res > 0:
                in_bounds = False
            elif bkey == "versionEndExcluding" and cmp_res >= 0:
                in_bounds = False

        if unknown_cmp:
            per_target.append(_EvalResult(CPEMatchStatus.UNKNOWN, False, "uncomparable_version_bound"))
        elif in_bounds:
            per_target.append(_EvalResult(CPEMatchStatus.MATCH, vuln_flag, "cpe_bounds_match"))
        else:
            per_target.append(_EvalResult(CPEMatchStatus.NO_MATCH, False, "cpe_bounds_mismatch"))

    if not per_target:
        return _EvalResult(CPEMatchStatus.UNKNOWN, False, "no_target_cpes_supplied")
    return _combine_or(per_target)


def evaluate_nvd_node(node: dict[str, Any], target_cpes: list[CPE23]) -> _EvalResult:
    """Recursively evaluate an NVD `nodes[]` tree respecting `operator` (AND/OR) and `negate`."""
    if not isinstance(node, dict):
        return _EvalResult(CPEMatchStatus.INVALID_CONFIGURATION, False, "node_not_object")
    op = str(node.get("operator") or "OR").upper()
    if op not in {"AND", "OR"}:
        return _EvalResult(CPEMatchStatus.INVALID_CONFIGURATION, False, f"invalid_operator:{op}")
    negate = node.get("negate", False)
    if not isinstance(negate, bool):
        return _EvalResult(CPEMatchStatus.INVALID_CONFIGURATION, False, "invalid_negate_flag")

    children: list[_EvalResult] = []
    for cm in node.get("cpeMatch") or []:
        children.append(evaluate_cpe_match(cm, target_cpes))
    for sub_node in node.get("nodes") or []:
        children.append(evaluate_nvd_node(sub_node, target_cpes))

    res = _combine_and(children) if op == "AND" else _combine_or(children)
    if res.status == CPEMatchStatus.INVALID_CONFIGURATION:
        return res
    if negate:
        if res.status == CPEMatchStatus.MATCH:
            return _EvalResult(CPEMatchStatus.NO_MATCH, False, "negated_match_to_no_match")
        if res.status == CPEMatchStatus.NO_MATCH:
            return _EvalResult(CPEMatchStatus.MATCH, False, "negated_no_match_to_match")
        return _EvalResult(CPEMatchStatus.UNKNOWN, False, "negated_unknown")
    return res


def evaluate_nvd_configurations(
    configurations: list[dict[str, Any]] | None,
    target_cpe_uris: list[str],
) -> dict[str, Any]:
    """Evaluate a full NVD CVE `configurations[]` list against target CPE 2.3 inventory strings."""
    if not configurations:
        return {"outcome": CPEMatchStatus.UNKNOWN.value, "reason": "no_cpe_configurations_present"}
    if not target_cpe_uris:
        return {"outcome": CPEMatchStatus.UNKNOWN.value, "reason": "no_target_cpes_supplied"}

    parsed_targets: list[CPE23] = []
    for raw in target_cpe_uris:
        pc = parse_cpe23(raw)
        if pc is None:
            return {"outcome": CPEMatchStatus.UNKNOWN.value, "reason": f"invalid_target_cpe:{raw}"}
        parsed_targets.append(pc)

    cfg_results: list[_EvalResult] = []
    for cfg in configurations:
        if not isinstance(cfg, dict):
            return {"outcome": CPEMatchStatus.INVALID_CONFIGURATION.value, "reason": "configuration_not_object"}
        op = str(cfg.get("operator") or "OR").upper()
        if op not in {"AND", "OR"}:
            return {"outcome": CPEMatchStatus.INVALID_CONFIGURATION.value, "reason": f"invalid_cfg_operator:{op}"}
        negate = cfg.get("negate", False)
        if not isinstance(negate, bool):
            return {"outcome": CPEMatchStatus.INVALID_CONFIGURATION.value, "reason": "invalid_cfg_negate_flag"}
        nodes = cfg.get("nodes") or []
        node_evals = [evaluate_nvd_node(n, parsed_targets) for n in nodes]
        cres = _combine_and(node_evals) if op == "AND" else _combine_or(node_evals)
        if cres.status == CPEMatchStatus.INVALID_CONFIGURATION:
            return {"outcome": CPEMatchStatus.INVALID_CONFIGURATION.value, "reason": cres.reason}
        if negate:
            if cres.status == CPEMatchStatus.MATCH:
                cres = _EvalResult(CPEMatchStatus.NO_MATCH, False, "cfg_negated_match")
            elif cres.status == CPEMatchStatus.NO_MATCH:
                cres = _EvalResult(CPEMatchStatus.MATCH, False, "cfg_negated_no_match")
            else:
                cres = _EvalResult(CPEMatchStatus.UNKNOWN, False, "cfg_negated_unknown")
        # Require at least one `vulnerable=true` match in a positive configuration match
        if cres.status == CPEMatchStatus.MATCH and not cres.vulnerable_hit:
            cres = _EvalResult(CPEMatchStatus.NO_MATCH, False, "only_non_vulnerable_context_matched")
        cfg_results.append(cres)

    final = _combine_or(cfg_results)
    if final.status == CPEMatchStatus.MATCH and not final.vulnerable_hit:
        return {"outcome": CPEMatchStatus.NO_MATCH.value, "reason": "no_vulnerable_cpe_component_matched"}
    return {
        "outcome": final.status.value,
        "vulnerable_component_matched": final.vulnerable_hit,
        "reason": final.reason,
    }
