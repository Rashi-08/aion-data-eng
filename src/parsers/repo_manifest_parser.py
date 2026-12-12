"""Parse repository dependency manifests, lockfiles, and SBOMs for D001 R02/R03 evidence."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from hashlib import sha256
from pathlib import Path
from typing import Any

from packaging.requirements import InvalidRequirement, Requirement

from src.normalization.d001_identity import canonical_purl, package_purl, public_version, version_purl

_NPM_NODE_SEG_RE = re.compile(r"node_modules/")


@dataclass
class ParsedOccurrence:
    occurrence_key: str
    raw_name: str
    ecosystem: str
    version_text: str | None
    canonical_package_purl: str | None
    canonical_version_purl: str | None
    is_direct: bool
    parent_occurrence_keys: list[str] = field(default_factory=list)
    resolution_status: str = "RESOLVED"  # RESOLVED | UNRESOLVED_VERSION | UNSUPPORTED_ECOSYSTEM
    unresolved_reason: str | None = None
    raw_line_or_key: str = ""


@dataclass
class ParsedRepositorySnapshot:
    repo_url: str
    snapshot_id: str
    manifest_format: str
    locator: str
    raw_content: str
    content_sha256: str
    occurrences: list[ParsedOccurrence]
    warnings: list[str] = field(default_factory=list)


def _try_pypi_resolve(name: str, version_raw: str | None) -> tuple[str | None, str | None, str, str | None]:
    try:
        pkg_p = package_purl("PyPI", name)
    except ValueError as err:
        return None, None, "UNSUPPORTED_ECOSYSTEM", str(err)
    if not version_raw:
        return pkg_p, None, "UNRESOLVED_VERSION", "missing_or_unpinned_version"
    try:
        public_version(version_raw)
        ver_p = version_purl(pkg_p, version_raw)
        return pkg_p, ver_p, "RESOLVED", None
    except ValueError as err:
        return pkg_p, None, "UNRESOLVED_VERSION", str(err)


def _logical_requirements_lines(content: str) -> list[tuple[int, str]]:
    """Join backslash line-continuations and strip pip `# comments` / `--hash=...` tokens cleanly."""
    raw_lines = content.splitlines()
    logical: list[tuple[int, str]] = []
    buf = ""
    start_lineno = 1
    for lineno, raw in enumerate(raw_lines, start=1):
        stripped_end = raw.rstrip()
        if not buf:
            start_lineno = lineno
        if stripped_end.endswith("\\"):
            buf += stripped_end[:-1] + " "
            continue
        buf += raw
        logical.append((start_lineno, buf))
        buf = ""
    if buf:
        logical.append((start_lineno, buf))
    return logical


def parse_requirements_txt(
    content: str,
    *,
    repo_url: str,
    snapshot_id: str,
    locator: str = "requirements.txt",
) -> ParsedRepositorySnapshot:
    """Parse PyPI requirements.txt (including line continuations & `--hash=`); only `==`/`===` exact pins resolve."""
    digest = sha256(content.encode("utf-8")).hexdigest()
    occurrences: list[ParsedOccurrence] = []
    warnings: list[str] = []

    for lineno, raw_line in _logical_requirements_lines(content):
        no_comment = re.split(r"(?:^|\s)#", raw_line, maxsplit=1)[0].strip()
        # Strip inline pip hash/option flags (--hash=..., -e, --no-binary, etc.) following requirement specs
        line = re.sub(r"\s+--[A-Za-z0-9_-]+(?:=\S+|\s+\S+)?", "", no_comment).strip()
        if not line or line.startswith(("-", "--", "git+", "http:", "https:", "file:")):
            if line and not line.startswith(("-", "--")):
                warnings.append(f"line_{lineno}:vcs_or_url_requirement_unresolved")
            continue
        try:
            req = Requirement(line)
        except InvalidRequirement:
            warnings.append(f"line_{lineno}:unparseable_requirement:{line}")
            continue

        if req.marker is not None:
            warnings.append(f"line_{lineno}:environment_marker_conditional:{req.name}:{req.marker}")

        exact_ver: str | None = None
        for spec in req.specifier:
            if spec.operator in {"==", "==="} and "*" not in spec.version:
                exact_ver = spec.version
                break

        pkg_p, ver_p, st, reason = _try_pypi_resolve(req.name, exact_ver)
        if req.url and exact_ver is None:
            reason = "url_or_vcs_direct_reference"
        occurrences.append(
            ParsedOccurrence(
                occurrence_key=f"{locator}:L{lineno}:{req.name}",
                raw_name=req.name,
                ecosystem="PyPI",
                version_text=exact_ver,
                canonical_package_purl=pkg_p,
                canonical_version_purl=ver_p,
                is_direct=True,
                parent_occurrence_keys=[],
                resolution_status=st,
                unresolved_reason=reason,
                raw_line_or_key=raw_line.strip(),
            )
        )

    return ParsedRepositorySnapshot(
        repo_url=repo_url,
        snapshot_id=snapshot_id,
        manifest_format="requirements.txt",
        locator=locator,
        raw_content=content,
        content_sha256=digest,
        occurrences=occurrences,
        warnings=warnings,
    )


def parse_package_lock_json(
    content: str,
    *,
    repo_url: str,
    snapshot_id: str,
    locator: str = "package-lock.json",
) -> ParsedRepositorySnapshot:
    """Parse npm package-lock.json (v2/v3) into direct and transitive DependencyOccurrences."""
    digest = sha256(content.encode("utf-8")).hexdigest()
    doc = json.loads(content)
    packages = doc.get("packages") or {}
    root_entry = packages.get("", {})
    direct_names = set((root_entry.get("dependencies") or {}).keys()) | set(
        (root_entry.get("devDependencies") or {}).keys()
    )

    occurrences_by_key: dict[str, ParsedOccurrence] = {}
    warnings: list[str] = []

    for pkg_path, info in packages.items():
        if pkg_path == "" or not isinstance(info, dict):
            continue
        parts = _NPM_NODE_SEG_RE.split(pkg_path)
        pkg_name = info.get("name") or (parts[-1] if parts else "")
        ver_str = info.get("version")
        try:
            pkg_p = package_purl("npm", pkg_name)
        except ValueError as err:
            occurrences_by_key[pkg_path] = ParsedOccurrence(
                occurrence_key=pkg_path,
                raw_name=pkg_name,
                ecosystem="npm",
                version_text=ver_str,
                canonical_package_purl=None,
                canonical_version_purl=None,
                is_direct=False,
                resolution_status="UNSUPPORTED_ECOSYSTEM",
                unresolved_reason=str(err),
                raw_line_or_key=pkg_path,
            )
            continue

        ver_p: str | None = None
        st = "RESOLVED"
        reason: str | None = None
        if not ver_str:
            st = "UNRESOLVED_VERSION"
            reason = "missing_version_in_lockfile"
        else:
            try:
                ver_p = version_purl(pkg_p, str(ver_str))
            except ValueError as err:
                st = "UNRESOLVED_VERSION"
                reason = str(err)

        is_top_level = pkg_path == f"node_modules/{pkg_name}" and pkg_name in direct_names
        occurrences_by_key[pkg_path] = ParsedOccurrence(
            occurrence_key=pkg_path,
            raw_name=pkg_name,
            ecosystem="npm",
            version_text=str(ver_str) if ver_str else None,
            canonical_package_purl=pkg_p,
            canonical_version_purl=ver_p,
            is_direct=is_top_level,
            parent_occurrence_keys=[],
            resolution_status=st,
            unresolved_reason=reason,
            raw_line_or_key=pkg_path,
        )

    # Link parent -> child occurrence edges using dependencies declared on each lockfile node
    for pkg_path, info in packages.items():
        if pkg_path == "" or not isinstance(info, dict) or pkg_path not in occurrences_by_key:
            continue
        for dep_name in (info.get("dependencies") or {}).keys():
            # npm resolution climbs ancestor node_modules
            prefixes = [pkg_path]
            cur = pkg_path
            while "node_modules/" in cur:
                idx = cur.rfind("node_modules/")
                cur = cur[:idx].rstrip("/")
                prefixes.append(cur)
            prefixes.append("")
            for pref in prefixes:
                cand = f"{pref}/node_modules/{dep_name}" if pref else f"node_modules/{dep_name}"
                if cand in occurrences_by_key and cand != pkg_path:
                    if pkg_path not in occurrences_by_key[cand].parent_occurrence_keys:
                        occurrences_by_key[cand].parent_occurrence_keys.append(pkg_path)
                    break

    # Fallback for npm lockfileVersion 1 (nested `dependencies` tree without `packages`)
    if not packages and isinstance(doc.get("dependencies"), dict):
        def _walk_v1(dep_map: dict[str, Any], prefix: str, parent_key: str | None) -> None:
            for dep_name, info in dep_map.items():
                if not isinstance(info, dict):
                    continue
                occ_key = f"{prefix}node_modules/{dep_name}"
                ver_str = info.get("version")
                pkg_p: str | None = None
                ver_p: str | None = None
                st = "RESOLVED"
                reason: str | None = None
                try:
                    pkg_p = package_purl("npm", dep_name)
                    if not ver_str:
                        st = "UNRESOLVED_VERSION"
                        reason = "missing_version_in_lockfile"
                    else:
                        ver_p = version_purl(pkg_p, str(ver_str))
                except ValueError as err:
                    st = "UNSUPPORTED_ECOSYSTEM" if pkg_p is None else "UNRESOLVED_VERSION"
                    reason = str(err)
                occ = occurrences_by_key.get(occ_key)
                if occ is None:
                    occ = ParsedOccurrence(
                        occurrence_key=occ_key,
                        raw_name=dep_name,
                        ecosystem="npm",
                        version_text=str(ver_str) if ver_str else None,
                        canonical_package_purl=pkg_p,
                        canonical_version_purl=ver_p,
                        is_direct=(parent_key is None),
                        parent_occurrence_keys=[],
                        resolution_status=st,
                        unresolved_reason=reason,
                        raw_line_or_key=occ_key,
                    )
                    occurrences_by_key[occ_key] = occ
                if parent_key and parent_key not in occ.parent_occurrence_keys:
                    occ.parent_occurrence_keys.append(parent_key)
                nested = info.get("dependencies")
                if isinstance(nested, dict):
                    _walk_v1(nested, f"{occ_key}/", occ_key)

        _walk_v1(doc["dependencies"], "", None)

    return ParsedRepositorySnapshot(
        repo_url=repo_url,
        snapshot_id=snapshot_id,
        manifest_format="package-lock.json",
        locator=locator,
        raw_content=content,
        content_sha256=digest,
        occurrences=list(occurrences_by_key.values()),
        warnings=warnings,
    )


def _resolve_purl_entry(
    raw_purl: str,
    ver: Any,
    missing_ver_reason: str = "missing_component_version",
) -> tuple[str, str | None, str | None, str, str | None]:
    if not raw_purl.startswith("pkg:"):
        return "UNKNOWN", None, None, "UNSUPPORTED_ECOSYSTEM", "missing_purl"
    base_purl = raw_purl.split("@", 1)[0].split("?", 1)[0].split("#", 1)[0]
    eco_part = base_purl[4:].split("/", 1)[0].lower()
    eco = "PyPI" if eco_part == "pypi" else ("npm" if eco_part == "npm" else eco_part)
    try:
        pkg_p = canonical_purl(base_purl)
        if ver:
            return eco, pkg_p, version_purl(pkg_p, str(ver)), "RESOLVED", None
        return eco, pkg_p, None, "UNRESOLVED_VERSION", missing_ver_reason
    except ValueError as err:
        return eco, None, None, "UNSUPPORTED_ECOSYSTEM", str(err)


def parse_cyclonedx_sbom(
    content: str,
    *,
    repo_url: str,
    snapshot_id: str,
    locator: str = "sbom.cdx.json",
) -> ParsedRepositorySnapshot:
    """Parse CycloneDX JSON SBOM preserving component PURLs and direct/transitive dependency edges."""
    digest = sha256(content.encode("utf-8")).hexdigest()
    doc = json.loads(content)
    meta_ref = ((doc.get("metadata") or {}).get("component") or {}).get("bom-ref")

    comp_map: dict[str, dict[str, Any]] = {}
    for c in doc.get("components") or []:
        if isinstance(c, dict):
            ref = str(c.get("bom-ref") or c.get("purl") or c.get("name") or "")
            if ref:
                comp_map[ref] = c

    dep_graph: dict[str, list[str]] = {}
    for dep in doc.get("dependencies") or []:
        if isinstance(dep, dict) and dep.get("ref"):
            dep_graph[str(dep["ref"])] = [str(x) for x in (dep.get("dependsOn") or [])]

    direct_refs = set(dep_graph.get(str(meta_ref), [])) if meta_ref else set()
    parent_lookup: dict[str, list[str]] = {}
    for parent_ref, children in dep_graph.items():
        if parent_ref == meta_ref:
            continue
        for ch in children:
            parent_lookup.setdefault(ch, []).append(parent_ref)

    occurrences: list[ParsedOccurrence] = []
    for ref, c in comp_map.items():
        raw_purl = str(c.get("purl") or "")
        ver = c.get("version")
        name = str(c.get("name") or ref)
        eco, pkg_p, ver_p, st, reason = _resolve_purl_entry(raw_purl, ver)

        occurrences.append(
            ParsedOccurrence(
                occurrence_key=ref,
                raw_name=name,
                ecosystem=eco,
                version_text=str(ver) if ver else None,
                canonical_package_purl=pkg_p,
                canonical_version_purl=ver_p,
                is_direct=(ref in direct_refs) or (not direct_refs and ref not in parent_lookup),
                parent_occurrence_keys=parent_lookup.get(ref, []),
                resolution_status=st,
                unresolved_reason=reason,
                raw_line_or_key=raw_purl or name,
            )
        )

    return ParsedRepositorySnapshot(
        repo_url=repo_url,
        snapshot_id=snapshot_id,
        manifest_format="cyclonedx-json",
        locator=locator,
        raw_content=content,
        content_sha256=digest,
        occurrences=occurrences,
        warnings=[],
    )


def parse_spdx_sbom(
    content: str,
    *,
    repo_url: str,
    snapshot_id: str,
    locator: str = "sbom.spdx.json",
) -> ParsedRepositorySnapshot:
    """Parse SPDX 2.2/2.3 JSON SBOM preserving EXTERNALREF PURLs and DESCRIBES/DEPENDS_ON edges."""
    digest = sha256(content.encode("utf-8")).hexdigest()
    doc = json.loads(content)
    pkg_map: dict[str, dict[str, Any]] = {}
    for p in doc.get("packages") or []:
        if isinstance(p, dict) and p.get("SPDXID"):
            pkg_map[str(p["SPDXID"])] = p

    direct_ids: set[str] = set()
    parent_lookup: dict[str, list[str]] = {}
    root_ids = set(str(x) for x in (doc.get("documentDescribes") or []))
    for rel in doc.get("relationships") or []:
        if not isinstance(rel, dict):
            continue
        el = str(rel.get("spdxElementId") or "")
        rtype = str(rel.get("relationshipType") or "").upper()
        tgt = str(rel.get("relatedSpdxElement") or "")
        if rtype == "DESCRIBES" and el == "SPDXRef-DOCUMENT" and tgt:
            root_ids.add(tgt)
        elif rtype == "DEPENDS_ON" and el and tgt:
            if el in root_ids or el == "SPDXRef-DOCUMENT":
                direct_ids.add(tgt)
            elif tgt in pkg_map:
                parent_lookup.setdefault(tgt, [])
                if el not in parent_lookup[tgt]:
                    parent_lookup[tgt].append(el)
        elif rtype == "DEPENDENCY_OF" and el and tgt:
            if tgt in root_ids or tgt == "SPDXRef-DOCUMENT":
                direct_ids.add(el)
            elif el in pkg_map:
                parent_lookup.setdefault(el, [])
                if tgt not in parent_lookup[el]:
                    parent_lookup[el].append(tgt)

    occurrences: list[ParsedOccurrence] = []
    for spdx_id, p in pkg_map.items():
        if spdx_id in root_ids:
            continue
        raw_purl = ""
        for ext in p.get("externalRefs") or []:
            if isinstance(ext, dict) and ext.get("referenceType") == "purl":
                raw_purl = str(ext.get("referenceLocator") or "")
                break
        ver = p.get("versionInfo")
        name = str(p.get("name") or spdx_id)
        eco, pkg_p, ver_p, st, reason = _resolve_purl_entry(raw_purl, ver)
        occurrences.append(
            ParsedOccurrence(
                occurrence_key=spdx_id,
                raw_name=name,
                ecosystem=eco,
                version_text=str(ver) if ver else None,
                canonical_package_purl=pkg_p,
                canonical_version_purl=ver_p,
                is_direct=(spdx_id in direct_ids) or (not direct_ids and spdx_id not in parent_lookup),
                parent_occurrence_keys=parent_lookup.get(spdx_id, []),
                resolution_status=st,
                unresolved_reason=reason,
                raw_line_or_key=raw_purl or spdx_id,
            )
        )

    return ParsedRepositorySnapshot(
        repo_url=repo_url,
        snapshot_id=snapshot_id,
        manifest_format="spdx-json",
        locator=locator,
        raw_content=content,
        content_sha256=digest,
        occurrences=occurrences,
        warnings=[],
    )


def parse_repository_manifest_file(
    path: Path,
    *,
    repo_url: str,
    snapshot_id: str,
) -> ParsedRepositorySnapshot:
    """Auto-detect supported repository manifest / lockfile / SBOM format and parse safely."""
    content = path.read_text(encoding="utf-8")
    name_l = path.name.lower()
    if name_l == "package-lock.json":
        return parse_package_lock_json(content, repo_url=repo_url, snapshot_id=snapshot_id, locator=path.name)
    if name_l.endswith(".json"):
        data = json.loads(content)
        if data.get("bomFormat") == "CycloneDX":
            return parse_cyclonedx_sbom(content, repo_url=repo_url, snapshot_id=snapshot_id, locator=path.name)
        if data.get("spdxVersion") or "packages" in data:
            return parse_spdx_sbom(content, repo_url=repo_url, snapshot_id=snapshot_id, locator=path.name)
    return parse_requirements_txt(content, repo_url=repo_url, snapshot_id=snapshot_id, locator=path.name)
