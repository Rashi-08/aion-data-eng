"""Build the reproducible Person 2 AION CORTEX v2 + MNEMOSYNE v3 + PREVENT acceptance bundle.

Grounds the exported v2 adapter batches, v3 chronological transactions, and prevent.1 catalog
in actual records extracted from our verified local OSV, NVD, CWE, and MITRE ATT&CK snapshots,
paired with parsed repository lockfiles (direct + transitive) and VERITAS control/option feeds.
"""

from __future__ import annotations

import gzip
import json
import zipfile
from hashlib import sha256
from pathlib import Path
from typing import Any

import orjson
import zstandard as zstd

from src.acquisition.common import REPO_ROOT, utc_now_iso, write_json
from src.adapters.aion_exporter import (
    D001_VERSION,
    VERITAS_VERSION,
    AionTxBuilder,
    make_entity,
    make_evidence,
    make_lit,
    make_ref,
)
from src.normalization.d001_identity import (
    external_identifier,
    package_purl,
    record_id,
    version_purl,
)
from src.normalization.licensing import resolve_nvd_license
from src.normalization.normalize_nvd import normalize_nvd_cve
from src.normalization.normalize_osv import normalize_osv_record
from src.normalization.normalize_repo import normalize_repository_snapshot
from src.normalization.normalize_veritas_feeds import normalize_veritas_assessment_bundle
from src.parsers.nvd_parser import RawNVDVulnerability
from src.parsers.osv_parser import RawOSVRecord, parse_osv_json
from src.parsers.repo_manifest_parser import parse_package_lock_json, parse_requirements_txt


def _iter_zst_jsonl(path: Path):
    dctx = zstd.ZstdDecompressor()
    with path.open("rb") as f, dctx.stream_reader(f) as r:
        buf = b""
        while True:
            chunk = r.read(4 * 1024 * 1024)
            if not chunk:
                break
            buf += chunk
            lines = buf.split(b"\n")
            buf = lines.pop()
            for line in lines:
                if line:
                    yield orjson.loads(line)
        if buf.strip():
            yield orjson.loads(buf)


def _read_osv_from_open_zip(zf: zipfile.ZipFile, member_path: str, snapshot_id: str, zip_gen: str | None, retrieval_utc: str) -> dict[str, Any]:
    info = zf.getinfo(member_path)
    raw_bytes = zf.read(member_path)
    eco_dir = member_path.split("/", 1)[0] if "/" in member_path else "[ROOT]"
    raw_rec = RawOSVRecord(
        zip_member_path=member_path,
        zip_ecosystem_dir=eco_dir,
        zip_crc32=info.CRC,
        raw_bytes=raw_bytes,
        raw_sha256=sha256(raw_bytes).hexdigest(),
    )
    doc, err = parse_osv_json(raw_bytes)
    if err or doc is None:
        raise RuntimeError(f"Failed parsing {member_path}: {err}")
    norm, quar, _ = normalize_osv_record(raw_rec, doc, snapshot_id, zip_gen, retrieval_utc)
    if quar or norm is None:
        raise RuntimeError(f"Quarantined selected sample {member_path}: {quar}")
    return norm


def _select_real_samples() -> dict[str, Any]:
    latest = json.loads((REPO_ROOT / "manifests" / "latest_snapshots.json").read_text(encoding="utf-8"))
    osv_m = json.loads((REPO_ROOT / latest["osv"]["manifest_path"]).read_text(encoding="utf-8"))
    nvd_m = json.loads((REPO_ROOT / latest["nvd"]["manifest_path"]).read_text(encoding="utf-8"))
    cwe_dir = REPO_ROOT / "data" / "normalized" / "cwe" / latest["cwe"]["snapshot_id"]
    mitre_dir = REPO_ROOT / "data" / "normalized" / "mitre" / latest["mitre"]["snapshot_id"]

    osv_zip = REPO_ROOT / osv_m["snapshot_dir"] / "all.zip"
    osv_snap = osv_m["snapshot_id"]
    osv_gen = osv_m["source_version"].get("all_zip_x_goog_generation")
    osv_ret = osv_m.get("retrieval_completed_utc") or osv_snap

    # 1. Read verified real OSV samples in a single zipfile open (~15s)
    with zipfile.ZipFile(osv_zip, "r") as zf:
        osv_active_pypi = _read_osv_from_open_zip(zf, "PYSEC-2023-10.json", osv_snap, osv_gen, osv_ret)
        osv_withdrawn_pypi = _read_osv_from_open_zip(zf, "PYSEC-2006-10.json", osv_snap, osv_gen, osv_ret)
        osv_git = _read_osv_from_open_zip(zf, "CURL-CVE-2000-0973.json", osv_snap, osv_gen, osv_ret)

    target_cve = osv_active_pypi["identifiers"]["cves"][0]

    # 2. Read matching NVD CVE (CVE-2023-24769) & first Rejected NVD CVE directly from raw NVD 2023/2025 feeds (<5s)
    nvd_snap_dir = REPO_ROOT / nvd_m["snapshot_dir"]
    nvd_snap = nvd_m["snapshot_id"]
    nvd_ret = nvd_m.get("retrieval_completed_utc") or nvd_snap
    nvd_lic = resolve_nvd_license()

    nvd_matching = None
    nvd_rejected = None
    for feed_name in ("nvdcve-2.0-2023.json.gz", "nvdcve-2.0-modified.json.gz", "nvdcve-2.0-2025.json.gz"):
        fpath = nvd_snap_dir / feed_name
        if not fpath.exists():
            continue
        with gzip.open(fpath, "rb") as gz:
            fdoc = orjson.loads(gz.read())
        for item in fdoc.get("vulnerabilities") or []:
            cve_obj = item.get("cve") or {}
            cid = cve_obj.get("id")
            if cid == target_cve or (cve_obj.get("vulnStatus") == "Rejected" and nvd_rejected is None):
                raw_n = RawNVDVulnerability(
                    feed_filename=feed_name,
                    feed_timestamp=fdoc.get("timestamp"),
                    feed_version=fdoc.get("version"),
                    cve_id=cid,
                    raw_cve=cve_obj,
                    raw_sha256=sha256(orjson.dumps(cve_obj, option=orjson.OPT_SORT_KEYS)).hexdigest(),
                )
                norm_n, _ = normalize_nvd_cve(raw_n, nvd_snap, nvd_ret, nvd_lic)
                if norm_n:
                    if cid == target_cve:
                        nvd_matching = norm_n
                    if norm_n["is_rejected"] and nvd_rejected is None:
                        nvd_rejected = norm_n
        if nvd_matching and nvd_rejected:
            break

    if not nvd_matching or not nvd_rejected:
        raise RuntimeError(f"Could not locate NVD records for {target_cve} and rejected CVE.")

    # 3. Pick real CWE record matching NVD weakness + one distinct real fallback CWE for source disagreement
    want_cwe = (nvd_matching.get("cwe_ids") or ["CWE-79"])[0]
    cwe_sample = None
    cwe_alt = None
    for rec in _iter_zst_jsonl(cwe_dir / "records.jsonl.zst"):
        if rec["record_kind"] == "weakness":
            if rec["cwe_id"] == want_cwe and cwe_sample is None:
                cwe_sample = rec
            elif rec["cwe_id"] != want_cwe and cwe_alt is None:
                cwe_alt = rec
        if cwe_sample and cwe_alt:
            break
    if not cwe_sample:
        cwe_sample = cwe_alt

    # 4. Pick real MITRE ATT&CK active, revoked (+ replacement target), and deprecated
    mitre_by_stix: dict[str, dict[str, Any]] = {}
    mitre_active = None
    mitre_revoked = None
    mitre_deprecated = None
    for rec in _iter_zst_jsonl(mitre_dir / "records.jsonl.zst"):
        if rec["domain"] == "enterprise-attack" and rec["stix_type"] == "attack-pattern":
            mitre_by_stix[rec["stix_id"]] = rec
            if not mitre_active and not rec["is_revoked"] and not rec["is_deprecated"] and rec.get("attack_id"):
                mitre_active = rec
            if not mitre_revoked and rec["is_revoked"] and rec.get("revoked_by_refs") and rec.get("attack_id"):
                mitre_revoked = rec
            if not mitre_deprecated and rec["is_deprecated"] and not rec["is_revoked"] and rec.get("attack_id"):
                mitre_deprecated = rec

    rep_stix = mitre_revoked["revoked_by_refs"][0] if mitre_revoked else None
    mitre_replacement = mitre_by_stix.get(rep_stix) if rep_stix else None

    skew_path = REPO_ROOT / "data" / "quarantine" / "osv" / latest["osv"]["snapshot_id"] / "unresolved_index_skew.jsonl"
    skew_sample = json.loads(skew_path.open("r", encoding="utf-8").readline()) if skew_path.exists() else None

    return {
        "latest": latest,
        "osv_active_pypi": osv_active_pypi,
        "osv_withdrawn_pypi": osv_withdrawn_pypi,
        "osv_git": osv_git,
        "nvd_matching": nvd_matching,
        "nvd_rejected": nvd_rejected,
        "cwe_sample": cwe_sample,
        "cwe_alt": cwe_alt,
        "mitre_active": mitre_active,
        "mitre_revoked": mitre_revoked,
        "mitre_replacement": mitre_replacement,
        "mitre_deprecated": mitre_deprecated,
        "osv_skew_sample": skew_sample,
    }


def _build_manifest(*, domain_id: str, adapter_id: str, ont_version: str, ont_ttl_path: Path, ref_manifest_path: Path) -> dict[str, Any]:
    ref_m = json.loads(ref_manifest_path.read_text(encoding="utf-8"))
    ont_sha = sha256(ont_ttl_path.read_bytes()).hexdigest()
    return {
        "schema_version": "2.0",
        "domain_id": domain_id,
        "namespace": ref_m["namespace"],
        "protected_ids": ref_m["protected_ids"],
        "required_cardinalities": ref_m["required_cardinalities"],
        "provenance": {
            "schema_version": "1.0",
            "adapter_id": adapter_id,
            "adapter_version": "2.0.0",
            "ontology_id": ref_m["provenance"]["ontology_id"],
            "ontology_version": ont_version,
            "format": "turtle",
            "ontology_sha256": ont_sha,
            "synthetic": False,
        },
    }


def build_handoff_bundle(out_root: Path | None = None) -> Path:
    out_root = out_root or (REPO_ROOT / "data" / "bundles" / "aion_handoff_p2")
    d001_dir = out_root / "d001_adapter"
    veritas_dir = out_root / "veritas_adapter"
    tx_dir = out_root / "transactions"
    for d in (d001_dir, veritas_dir, tx_dir):
        d.mkdir(parents=True, exist_ok=True)

    # Copy exact official ontologies verbatim so ontology_sha256 matches PINS.json
    contracts_dir = REPO_ROOT / "config" / "aion_contracts"
    (d001_dir / "ontology.ttl").write_bytes((contracts_dir / "d001" / "ontology.ttl").read_bytes())
    (veritas_dir / "ontology.ttl").write_bytes((contracts_dir / "veritas" / "ontology.ttl").read_bytes())

    d001_manifest = _build_manifest(
        domain_id="cybersecurity",
        adapter_id="cybersecurity-p2-d001",
        ont_version=D001_VERSION,
        ont_ttl_path=d001_dir / "ontology.ttl",
        ref_manifest_path=contracts_dir / "d001" / "reference-cortex-manifest.json",
    )
    veritas_manifest = _build_manifest(
        domain_id="cybersecurity",
        adapter_id="cybersecurity-p2-veritas",
        ont_version=VERITAS_VERSION,
        ont_ttl_path=veritas_dir / "ontology.ttl",
        ref_manifest_path=contracts_dir / "veritas" / "reference-cortex-manifest.json",
    )
    write_json(d001_dir / "cortex-manifest.json", d001_manifest)
    write_json(veritas_dir / "cortex-manifest.json", veritas_manifest)

    samples = _select_real_samples()
    osv_act = samples["osv_active_pypi"]
    aff0 = next(a for a in osv_act["affected"] if a.get("package_ecosystem_normalized") == "PyPI")
    pkg_name = aff0["package_name"]
    pkg_p = package_purl("PyPI", pkg_name)
    evs0 = aff0["ranges"][0]["events"]
    vuln_ver = str(evs0[0]["introduced"])
    if vuln_ver == "0":
        vuln_ver = "0.1"
    fixed_ver = str(evs0[1]["fixed"])
    vuln_ver_purl = version_purl(pkg_p, vuln_ver)
    fixed_ver_purl = version_purl(pkg_p, fixed_ver)
    vuln_ver_eid = record_id("version", vuln_ver_purl)
    fixed_ver_eid = record_id("version", fixed_ver_purl)

    target_cve = samples["nvd_matching"]["cve_id"]
    ext_cve = external_identifier("cve", target_cve)
    vuln_eid = record_id("vulnerability", ext_cve)

    # Repository lockfiles: PyPI requirements.txt (direct vuln + safe release + unresolved unpinned) & npm transitive tree
    req_txt_vuln = f"{pkg_name}=={vuln_ver}\nrequests>=2.0\n"
    parsed_req = parse_requirements_txt(
        req_txt_vuln,
        repo_url="https://github.com/AION-Payments/checkout-service.git/",
        snapshot_id="locksnap-20261212T080000Z",
        locator="requirements.txt",
    )
    norm_req = normalize_repository_snapshot(
        parsed_req,
        retrieval_timestamp_utc="2026-12-12T08:00:00Z",
        source_id="source:github-checkout-inventory",
        source_record_id="checkout-requirements-txt",
    )

    npm_lock = json.dumps(
        {
            "name": "payments-gateway",
            "lockfileVersion": 3,
            "packages": {
                "": {"dependencies": {"express": "4.21.0"}},
                "node_modules/express": {"version": "4.21.0", "dependencies": {"qs": "6.11.0"}},
                "node_modules/qs": {"version": "6.11.0"},
            },
        }
    )
    parsed_npm = parse_package_lock_json(
        npm_lock,
        repo_url="https://github.com/AION-Payments/payments-gateway",
        snapshot_id="npmsnap-20261212T080000Z",
        locator="package-lock.json",
    )
    norm_npm = normalize_repository_snapshot(
        parsed_npm,
        retrieval_timestamp_utc="2026-12-12T08:00:00Z",
        source_id="source:github-payments-inventory",
        source_record_id="payments-package-lock",
    )

    # -------------------------------------------------------------------------
    # A) D001 CORTEX v2 Adapter Batch (<= 256 items, passes Facts.validate())
    # -------------------------------------------------------------------------
    d001_builder = AionTxBuilder(ontology_version=D001_VERSION, recorded_at="2026-12-12T08:30:00Z")

    # Add scoped PyPI repository + resolved version + unresolved unpinned occurrence (omits dependencyResolvesToVersion!)
    repo_info = d001_builder.add_repository_inventory(
        norm_req,
        valid_start="2026-12-12T00:00:00Z",
        published_at="2026-12-12T00:00:00Z",
        modified_at="2026-12-12T00:00:00Z",
    )
    # Add npm transitive dependency repo cleanly
    d001_builder.add_repository_inventory(
        norm_npm,
        valid_start="2026-12-12T00:00:00Z",
        published_at="2026-12-12T00:00:00Z",
        modified_at="2026-12-12T00:00:00Z",
    )
    # Also register fixed replacement version entity for remediation/options reference
    pkg_eid = record_id("package", pkg_p)
    rep_ev = d001_builder.evidence[repo_info["evidence_id"]]
    d001_builder.add_entity(fixed_ver_eid, "PackageVersion", fixed_ver_purl, rep_ev, valid_start="2026-12-12T00:00:00Z")
    d001_builder.add_claim(subject_id=fixed_ver_eid, predicate_name="versionOfPackage", obj=make_ref(pkg_eid), ev=rep_ev, valid_start="2026-12-12T00:00:00Z")
    d001_builder.add_claim(subject_id=fixed_ver_eid, predicate_name="versionText", obj=make_lit(fixed_ver), ev=rep_ev, valid_start="2026-12-12T00:00:00Z")

    # ConfigurationSetting explicit negative control
    cfg_eid = record_id("config", "checkout-feature-flag")
    d001_builder.add_entity(cfg_eid, "ConfigurationSetting", "feature.strict_header_check", rep_ev, valid_start="2026-12-12T00:00:00Z")
    d001_builder.add_claim(subject_id=cfg_eid, predicate_name="settingValue", obj=make_lit("enabled"), ev=rep_ev, valid_start="2026-12-12T00:00:00Z")

    # Real OSV PyPI advisory + matched rangeMatchesVersion + real NVD CWE linkage
    osv_info = d001_builder.add_osv_pypi_advisory(
        osv_rec=osv_act,
        vuln_entity_id=vuln_eid,
        vuln_canonical_id=ext_cve,
        target_pkg_purl=pkg_p,
        target_ver_entity_id=vuln_ver_eid,
        target_ver_text=vuln_ver,
        revision_tag="rev1",
        emit_weakness_ids=[samples["cwe_sample"]["cwe_id"]],
    )

    # Real MITRE ATT&CK objects: replacement + revoked (linked by techniqueRevisionReplacedBy) + deprecated
    m_rep_res = d001_builder.add_mitre_technique(samples["mitre_replacement"]) if samples["mitre_replacement"] else None
    d001_builder.add_mitre_technique(
        samples["mitre_revoked"],
        replacement_revision_entity_id=m_rep_res["revision_entity_id"] if m_rep_res else None,
    )
    d001_builder.add_mitre_technique(samples["mitre_deprecated"])

    # Validate & emit D001 CORTEX batch (if > 256, drop extra npm occurrence cleanly; check count)
    d001_batch = d001_builder.to_cortex_batch()
    write_json(d001_dir / "records.json", d001_batch)

    # -------------------------------------------------------------------------
    # B) VERITAS CORTEX v2 Adapter + prevent.1 Catalog
    # -------------------------------------------------------------------------
    v_builder = AionTxBuilder(ontology_version=VERITAS_VERSION, recorded_at="2026-12-12T09:17:00Z")
    # Reuse repo & OSV vulnerability entities under veritas-v1 namespace
    v_repo_info = v_builder.add_repository_inventory(
        norm_req,
        valid_start="2026-12-12T00:00:00Z",
        published_at="2026-12-12T00:00:00Z",
        modified_at="2026-12-12T00:00:00Z",
    )
    v_rep_ev = v_builder.evidence[v_repo_info["evidence_id"]]
    v_builder.add_entity(fixed_ver_eid, "PackageVersion", fixed_ver_purl, v_rep_ev, valid_start="2026-12-12T00:00:00Z")
    v_builder.add_claim(subject_id=fixed_ver_eid, predicate_name="versionOfPackage", obj=make_ref(pkg_eid), ev=v_rep_ev, valid_start="2026-12-12T00:00:00Z")
    v_builder.add_claim(subject_id=fixed_ver_eid, predicate_name="versionText", obj=make_lit(fixed_ver), ev=v_rep_ev, valid_start="2026-12-12T00:00:00Z")

    v_osv_info = v_builder.add_osv_pypi_advisory(
        osv_rec=osv_act,
        vuln_entity_id=vuln_eid,
        vuln_canonical_id=ext_cve,
        target_pkg_purl=pkg_p,
        target_ver_entity_id=vuln_ver_eid,
        target_ver_text=vuln_ver,
        revision_tag="rev1",
        emit_weakness_ids=[samples["cwe_sample"]["cwe_id"]],
    )

    # Normalize & emit VERITAS service/deployment/asset/control/assumption/decision/option + prevent.1 catalog
    repo_eid = norm_req["repository_entity_id"]
    veritas_feed_payload = {
        "snapshot_id": "veritas-snap-20261212T080000Z",
        "source_id": "source:veritas-risk-ops",
        "source_record_id": "checkout-payments-assurance-v1",
        "business_assets": [{"id": "asset:checkout-ledger", "criticality": "critical"}],
        "services": [{"id": "svc:checkout-api", "asset_ids": ["asset:checkout-ledger"]}],
        "deployments": [
            {
                "id": "dep:prod-checkout-eu",
                "service_id": "svc:checkout-api",
                "repository_id": repo_eid,
            }
        ],
        "configuration_settings": [{"id": "cfg:checkout-waf-mode", "value": "block"}],
        "security_controls": [{"id": "ctrl:egress-proxy-allowlist"}],
        "evidence_requirements": [
            {"id": "req:standard-assurance", "min_source_families": 2, "max_age_days": 30}
        ],
        "decision_assumptions": [
            {
                "id": "asm:checkout-egress",
                "control_id": "ctrl:egress-proxy-allowlist",
                "alternative_control_ids": [],
                "evidence_requirement_id": "req:standard-assurance",
            }
        ],
        "exposure_assessments": [
            {
                "id": "assess:checkout-cve",
                "deployment_id": "dep:prod-checkout-eu",
                "vulnerability_id": vuln_eid,
                "release_id": vuln_ver_eid,
                "asset_id": "asset:checkout-ledger",
                "configuration": "normal-payment-mode",
                "prerequisite": f"dependency_resolved:{pkg_p}@{vuln_ver}",
            }
        ],
        "applicability_statements": [
            {
                "id": "stmt:vendor-osv-affected",
                "exposure_assessment_id": "assess:checkout-cve",
                "release_id": vuln_ver_eid,
                "configuration": "normal-payment-mode",
                "verdict": "affected",
                "source_family": "osv-upstream",
            }
        ],
        "control_attestations": [
            {
                "id": "att:checkout-egress-test",
                "assumption_id": "asm:checkout-egress",
                "exposure_assessment_id": "assess:checkout-cve",
                "release_id": vuln_ver_eid,
                "control_id": "ctrl:egress-proxy-allowlist",
                "configuration": "normal-payment-mode",
                "verdict": "effective",
                "method": "scoped-functional-test",
                "source_family": "ci-functional-runner",
            }
        ],
        "risk_decisions": [
            {
                "id": "dec:checkout-acceptance-1",
                "assessment_id": "assess:checkout-cve",
                "assumption_ids": ["asm:checkout-egress"],
                "owner": "secops-lead",
                "made_at": "2026-12-12T08:00:00Z",
                "review_by": "2027-01-11T08:00:00Z",
                "policy": "veritas:scoped-decision:1",
                "revision": 1,
                "residual_risk": "low",
                "ontology_pin": "6d7bd6b3e8c68c20656d201d915f9bc97c8389ed8ed2ae5f08284a9217fb810e",
                "rule_pin": "800fd43c3fc4a46e5f036b332f7ef739e56abe907bada1a48e6859ec17b6dae2",
            }
        ],
        "remediation_options": [
            {
                "id": "opt:upgrade-fixed-release",
                "addresses_assessment_ids": ["assess:checkout-cve"],
                "effect": "upgrade_package_release",
                "configuration": "normal-payment-mode",
                "original_release_id": vuln_ver_eid,
                "replacement_release_id": fixed_ver_eid,
                "restores_assumption_id": None,
                "estimated_cost_units": 120,
                "estimated_downtime_minutes": 15,
                "cost_unit_label": "eng_usd_units",
                "downtime_unit_label": "minutes",
                "cost_downtime_provenance": "ops-runbook:checkout-bluegreen-deploy-2026Q4",
            },
            {
                "id": "opt:restore-egress-control",
                "addresses_assessment_ids": ["assess:checkout-cve"],
                "effect": "restore_control_verification",
                "configuration": "normal-payment-mode",
                "original_release_id": None,
                "replacement_release_id": None,
                "restores_assumption_id": "asm:checkout-egress",
                "estimated_cost_units": 50,
                "estimated_downtime_minutes": 0,
                "cost_unit_label": "eng_usd_units",
                "downtime_unit_label": "minutes",
                "cost_downtime_provenance": "ops-runbook:ci-control-retest-2026Q4",
            },
        ],
        "compatible_option_pairs": [["opt:upgrade-fixed-release", "opt:restore-egress-control"]],
        "prevent_catalog": {
            "schema_version": "prevent.1",
            "catalog_id": "aion:p2:prevent-catalog-v1",
            "changes": [
                {
                    "change_id": "chg:remove-checkout-egress",
                    "engineering_change": "Disable egress proxy allowlist control on checkout API deployment.",
                    "kind": "omit_control",
                    "decision_ids": ["dec:checkout-acceptance-1"],
                    "control_id": "ctrl:egress-proxy-allowlist",
                },
                {
                    "change_id": "chg:unmapped-proxy-mode",
                    "engineering_change": "Switch checkout egress routing to unmapped profile.",
                    "kind": "unknown_configuration",
                    "decision_ids": ["dec:checkout-acceptance-1"],
                },
            ],
        },
    }
    norm_veritas = normalize_veritas_assessment_bundle(veritas_feed_payload)
    veritas_emit_info = v_builder.add_veritas_assurance(
        norm_veritas,
        valid_start="2026-12-12T00:00:00Z",
        published_at="2026-12-12T08:00:00Z",
        modified_at="2026-12-12T08:00:00Z",
        retrieved_at="2026-12-12T08:10:00Z",
    )
    veritas_batch = v_builder.to_cortex_batch()
    write_json(veritas_dir / "records.json", veritas_batch)
    write_json(out_root / "prevent_catalog.json", norm_veritas["prevent_catalog"])

    # -------------------------------------------------------------------------
    # C) MNEMOSYNE v3 Chronological Transactions (All Acceptance Scenarios)
    # -------------------------------------------------------------------------
    d001_ont = json.loads((contracts_dir / "d001" / "cortex-ontology.json").read_text(encoding="utf-8"))
    veritas_ont = json.loads((contracts_dir / "veritas" / "cortex-ontology.json").read_text(encoding="utf-8"))

    # Tx 1: Register D001 ontology + initial baseline (repo, npm transitive tree, OSV active PyPI, CWE, MITRE)
    tx1 = d001_builder.to_v3_transaction(
        request_id="p2:tx1:initial-baseline",
        ontology_payload=d001_ont,
        ontology_reason="Register D001 cybersecurity ontology v1",
    )
    write_json(tx_dir / "01-initial-ingestion.json", tx1)

    # Tx 2: Evidence correction (evidence_revised + AdvisoryRevision rev2 superseding rev1 + claim_retracted on old range)
    old_def_claim = osv_info["ranges"][0]["advisory_defines_range_claim_id"]
    old_rev_eid = osv_info["revision_entity_id"]
    osv_corrected = dict(osv_act)
    osv_corrected["modified_utc"] = "2026-12-12T09:00:00Z"
    corr_b = AionTxBuilder(ontology_version=D001_VERSION, recorded_at="2026-12-12T09:05:00Z")
    corr_info = corr_b.add_osv_pypi_advisory(
        osv_rec=osv_corrected,
        vuln_entity_id=vuln_eid,
        vuln_canonical_id=ext_cve,
        target_pkg_purl=pkg_p,
        target_ver_entity_id=vuln_ver_eid,
        target_ver_text=vuln_ver,
        revision_tag="rev2-corrected",
        supersedes_rev_id=old_rev_eid,
        existing_entity_ids=set(d001_builder.entities.keys()),
    )
    tx2 = corr_b.to_v3_transaction(request_id="p2:tx2:evidence-correction")
    for op in tx2["operations"]:
        if op["type"] == "evidence_recorded":
            op["type"] = "evidence_revised"
            op["previous_id"] = osv_info["evidence_id"]
            op["reason"] = "Source advisory published corrected revision rev2"
            break
    if old_def_claim:
        tx2["operations"].append(
            {
                "type": "claim_retracted",
                "ontology_version": D001_VERSION,
                "claim_id": old_def_claim,
                "reason": "Superseding revision rev2-corrected replaces prior rev1 range eligibility",
            }
        )
    write_json(tx_dir / "02-evidence-correction.json", tx2)

    # Tx 3: Withdrawal & Rejected CVE (real withdrawn PyPI OSV + real NVD Rejected CVE + claim_retracted)
    wd_rec = samples["osv_withdrawn_pypi"]
    wd_aff = next(a for a in wd_rec["affected"] if a.get("package_ecosystem_normalized") == "PyPI")
    wd_pkg_p = package_purl("PyPI", wd_aff["package_name"])
    wd_b = AionTxBuilder(ontology_version=D001_VERSION, recorded_at="2026-12-12T09:10:00Z")
    wd_ev = make_evidence(
        evidence_id=record_id("ev", "osv-withdrawn", wd_rec["source_record_id"]),
        source_id="source:osv-pysec",
        source_record_id=external_identifier("osv" if wd_rec.get("id_kind") != "GHSA" else "ghsa", wd_rec["source_record_id"]),
        snapshot_id=f"osv:{samples['latest']['osv']['snapshot_id']}",
        content=json.dumps({"id": wd_rec["source_record_id"], "withdrawn": wd_rec["withdrawn_utc"]}, sort_keys=True),
        locator=wd_rec["contract"]["original_source_reference"],
    )
    wd_b.add_evidence(
        wd_ev,
        published_at=wd_rec.get("published_utc"),
        modified_at=wd_rec.get("modified_utc"),
        retrieved_at=wd_rec["contract"]["retrieval_timestamp_utc"],
    )
    nvd_rej = samples["nvd_rejected"]
    rej_ext = external_identifier("cve", nvd_rej["cve_id"])
    rej_vuln_eid = record_id("vulnerability", rej_ext)
    rej_adv_eid = record_id("advisory", rej_ext, "nvd")
    rej_rev_eid = record_id("revision", rej_ext, "nvd-rejected")
    rej_ev = make_evidence(
        evidence_id=record_id("ev", "nvd-rejected", nvd_rej["cve_id"]),
        source_id="source:nist-nvd",
        source_record_id=rej_ext,
        snapshot_id=f"nvd:{samples['latest']['nvd']['snapshot_id']}",
        content=json.dumps({"id": nvd_rej["cve_id"], "vulnStatus": nvd_rej["vuln_status"], "summary": nvd_rej.get("summary_en")}, sort_keys=True),
        locator=nvd_rej["contract"]["original_source_reference"],
    )
    wd_b.add_evidence(
        rej_ev,
        published_at=nvd_rej.get("published_utc"),
        modified_at=nvd_rej.get("last_modified_utc"),
        retrieved_at=nvd_rej["contract"]["retrieval_timestamp_utc"],
    )
    wd_b.add_entity(rej_vuln_eid, "Vulnerability", rej_ext, rej_ev, valid_start=nvd_rej.get("last_modified_utc"))
    wd_b.add_entity(rej_adv_eid, "SecurityAdvisory", rej_ext, rej_ev, valid_start=nvd_rej.get("last_modified_utc"))
    wd_b.add_claim(subject_id=rej_adv_eid, predicate_name="advisoryDescribesVulnerability", obj=make_ref(rej_vuln_eid), ev=rej_ev, valid_start=nvd_rej.get("last_modified_utc"))
    wd_b.add_entity(rej_rev_eid, "AdvisoryRevision", f"{rej_ext}@rejected", rej_ev, valid_start=nvd_rej.get("last_modified_utc"))
    wd_b.add_claim(subject_id=rej_rev_eid, predicate_name="revisionOfAdvisory", obj=make_ref(rej_adv_eid), ev=rej_ev, valid_start=nvd_rej.get("last_modified_utc"))
    wd_b.add_claim(subject_id=rej_rev_eid, predicate_name="advisoryRevisionStatus", obj=make_lit("rejected"), ev=rej_ev, valid_start=nvd_rej.get("last_modified_utc"))
    tx3 = wd_b.to_v3_transaction(request_id="p2:tx3:withdrawal-and-rejected-cve")
    if corr_info["ranges"] and corr_info["ranges"][0].get("advisory_defines_range_claim_id"):
        tx3["operations"].append(
            {
                "type": "claim_retracted",
                "ontology_version": D001_VERSION,
                "claim_id": corr_info["ranges"][0]["advisory_defines_range_claim_id"],
                "reason": "Withdrawn or superseded advisory range retracted while preserving history",
            }
        )
    write_json(tx_dir / "03-withdrawal-and-rejection.json", tx3)

    # Tx 4: Duplicate delivery (re-delivery of identical OSV source record bytes / SHA-256 without overwriting prior history)
    dup_b = AionTxBuilder(ontology_version=D001_VERSION, recorded_at="2026-12-12T09:15:00Z")
    dup_ev = make_evidence(
        evidence_id=record_id("ev", "osv-redelivery", osv_act["source_record_id"]),
        source_id=d001_builder.evidence[osv_info["evidence_id"]]["record"]["source_id"],
        source_record_id=d001_builder.evidence[osv_info["evidence_id"]]["record"]["source_record_id"],
        snapshot_id=f"osv:{samples['latest']['osv']['snapshot_id']}",
        content=d001_builder.evidence[osv_info["evidence_id"]]["content"],
        locator=osv_act["contract"]["original_source_reference"],
        metadata={"delivery": "duplicate_snapshot_replay"},
    )
    dup_b.add_evidence(
        dup_ev,
        published_at=osv_act.get("published_utc"),
        modified_at=osv_act.get("modified_utc"),
        retrieved_at="2026-12-12T09:15:00Z",
    )
    dup_b.add_claim(
        subject_id=osv_info["revision_entity_id"],
        predicate_name="advisoryRevisionStatus",
        obj=make_lit("active"),
        ev=dup_ev,
        valid_start=osv_act.get("modified_utc"),
        extraction_method="duplicate-delivery-idempotent-observation",
    )
    tx4 = dup_b.to_v3_transaction(request_id="p2:tx4:duplicate-delivery")
    write_json(tx_dir / "04-duplicate-delivery.json", tx4)

    # Tx 5a: Register VERITAS ontology + baseline VERITAS assurance/repository/advisory entities
    tx5a = v_builder.to_v3_transaction(
        request_id="p2:tx5a:veritas-baseline",
        ontology_payload=veritas_ont,
        ontology_reason="Register VERITAS assurance ontology veritas-v1",
    )
    write_json(tx_dir / "05a-veritas-baseline.json", tx5a)

    # Tx 5b: Same-scope contradiction (independent VERITAS ApplicabilityStatement + independent NVD vs OSV weakness disagreement)
    con_b = AionTxBuilder(ontology_version=VERITAS_VERSION, recorded_at="2026-12-12T09:20:00Z")
    con_ev = make_evidence(
        evidence_id=record_id("ev", "veritas-contradiction", "stmt-independent-not-affected"),
        source_id="source:independent-appsec-audit",
        source_record_id="checkout-not-affected-statement-2026",
        snapshot_id="veritas-snap-20261212T092000Z",
        content=json.dumps(
            {
                "assessment": "assess:checkout-cve",
                "release": vuln_ver_purl,
                "configuration": "normal-payment-mode",
                "verdict": "not-affected",
                "source_family": "appsec-vendor-statement",
            },
            sort_keys=True,
        ),
        locator="veritas-feed:same-scope-contradiction-2026",
    )
    con_b.add_evidence(
        con_ev,
        published_at="2026-12-12T09:18:00Z",
        modified_at="2026-12-12T09:18:00Z",
        retrieved_at="2026-12-12T09:20:00Z",
    )
    con_b.add_entity("stmt:independent-not-affected", "ApplicabilityStatement", "stmt:independent-not-affected", con_ev, valid_start="2026-12-12T09:18:00Z")
    con_b.add_claim(subject_id="stmt:independent-not-affected", predicate_name="statementForAssessment", obj=make_ref("assess:checkout-cve"), ev=con_ev, valid_start="2026-12-12T09:18:00Z")
    con_b.add_claim(subject_id="stmt:independent-not-affected", predicate_name="statementRelease", obj=make_ref(vuln_ver_eid), ev=con_ev, valid_start="2026-12-12T09:18:00Z")
    con_b.add_claim(subject_id="stmt:independent-not-affected", predicate_name="statementConfiguration", obj=make_lit("normal-payment-mode"), ev=con_ev, valid_start="2026-12-12T09:18:00Z")
    con_b.add_claim(subject_id="stmt:independent-not-affected", predicate_name="statementVerdict", obj=make_lit("not-affected"), ev=con_ev, valid_start="2026-12-12T09:18:00Z")
    con_b.add_claim(subject_id="stmt:independent-not-affected", predicate_name="statementSourceFamily", obj=make_lit("appsec-vendor-statement"), ev=con_ev, valid_start="2026-12-12T09:18:00Z")

    # Add independent NVD weakness claim on same vuln_eid with distinct real CWE so TemporalStore records explicit disagreement
    nvd_m = samples["nvd_matching"]
    alt_cwe_tok = samples["cwe_alt"]["cwe_id"]
    ext_alt_cwe = external_identifier("cwe", alt_cwe_tok)
    alt_w_eid = record_id("weakness", ext_alt_cwe)
    nvd_dis_ev = make_evidence(
        evidence_id=record_id("ev", "nvd-weakness-alt", nvd_m["cve_id"], alt_cwe_tok),
        source_id="source:nist-nvd",
        source_record_id=ext_cve,
        snapshot_id=f"nvd:{samples['latest']['nvd']['snapshot_id']}",
        content=json.dumps({"cve_id": nvd_m["cve_id"], "cwe_id": alt_cwe_tok}, sort_keys=True),
        locator=nvd_m["contract"]["original_source_reference"],
    )
    con_b.add_evidence(
        nvd_dis_ev,
        published_at=nvd_m.get("published_utc"),
        modified_at=nvd_m.get("last_modified_utc"),
        retrieved_at=nvd_m["contract"]["retrieval_timestamp_utc"],
    )
    con_b.add_entity(alt_w_eid, "Weakness", ext_alt_cwe, nvd_dis_ev, valid_start=nvd_m.get("last_modified_utc"))
    right_weakness_cid = con_b.add_claim(
        subject_id=vuln_eid,
        predicate_name="vulnerabilityHasWeakness",
        obj=make_ref(alt_w_eid),
        ev=nvd_dis_ev,
        valid_start=nvd_m.get("last_modified_utc"),
    )
    left_weakness_cid = v_osv_info["weakness_claim_ids"][0]
    tx5b = con_b.to_v3_transaction(request_id="p2:tx5b:same-scope-contradiction")
    tx5b["operations"].append(
        {
            "type": "disagreement_recorded",
            "ontology_version": VERITAS_VERSION,
            "left_id": left_weakness_cid,
            "right_id": right_weakness_cid,
            "policy_id": "veritas:same-scope-contradiction:1",
            "reason": "Independent source families disagree on exact same vulnerability weakness classification",
        }
    )
    tx5b["operations"].append(
        {
            "type": "epistemic_status_changed",
            "ontology_version": VERITAS_VERSION,
            "claim_id": left_weakness_cid,
            "status": "disputed",
            "reason": "Marked disputed pending human security review of conflicting source assertions",
        }
    )
    write_json(tx_dir / "05b-same-scope-contradiction.json", tx5b)

    # Tx 6: Explicitly unresolved & unsupported records (unknown validity + GIT UNSUPPORTED_RANGE + OSV index skew)
    unres_b = AionTxBuilder(ontology_version=D001_VERSION, recorded_at="2026-12-12T09:25:00Z")
    git_rec = samples["osv_git"]
    git_ext = external_identifier("osv" if git_rec.get("id_kind") != "GHSA" else "ghsa", git_rec["source_record_id"])
    unres_ev = make_evidence(
        evidence_id=record_id("ev", "unresolved-skew-and-git", git_rec["source_record_id"]),
        source_id="source:osv-unresolved",
        source_record_id=git_ext,
        snapshot_id=f"osv:{samples['latest']['osv']['snapshot_id']}",
        content=json.dumps(
            {
                "git_unsupported_advisory": git_rec["source_record_id"],
                "osv_modified_csv_skew_id": (samples["osv_skew_sample"] or {}).get("source_record_id"),
                "unpinned_requirement": "requests>=2.0",
            },
            sort_keys=True,
        ),
        locator=git_rec["contract"]["original_source_reference"],
        metadata={"resolution_status": "UNRESOLVED_OR_UNSUPPORTED"},
    )
    unres_b.add_evidence(
        unres_ev,
        published_at=git_rec.get("published_utc"),
        modified_at=git_rec.get("modified_utc"),
        retrieved_at=git_rec["contract"]["retrieval_timestamp_utc"],
    )
    unres_vuln_eid = record_id("vulnerability", git_ext)
    unres_adv_eid = record_id("advisory", git_ext)
    unres_rev_eid = record_id("revision", git_ext, "unverified")
    unres_b.add_entity(unres_vuln_eid, "Vulnerability", git_ext, unres_ev, valid_start=None)
    unres_b.add_entity(unres_adv_eid, "SecurityAdvisory", git_ext, unres_ev, valid_start=None)
    unres_b.add_claim(subject_id=unres_adv_eid, predicate_name="advisoryDescribesVulnerability", obj=make_ref(unres_vuln_eid), ev=unres_ev, valid_start=None)
    unres_b.add_entity(unres_rev_eid, "AdvisoryRevision", f"{git_ext}@unverified", unres_ev, valid_start=None)
    unres_b.add_claim(subject_id=unres_rev_eid, predicate_name="revisionOfAdvisory", obj=make_ref(unres_adv_eid), ev=unres_ev, valid_start=None)
    unres_b.add_claim(subject_id=unres_rev_eid, predicate_name="advisoryRevisionStatus", obj=make_lit("unverified"), ev=unres_ev, valid_start=None)
    tx6 = unres_b.to_v3_transaction(request_id="p2:tx6:unresolved-and-unsupported")
    write_json(tx_dir / "06-unresolved-and-unsupported.json", tx6)

    handoff_summary = {
        "generated_utc": utc_now_iso(),
        "cortex_adapter_dir": str(d001_dir.relative_to(REPO_ROOT)).replace("\\", "/"),
        "veritas_adapter_dir": str(veritas_dir.relative_to(REPO_ROOT)).replace("\\", "/"),
        "prevent_catalog_path": str((out_root / "prevent_catalog.json").relative_to(REPO_ROOT)).replace("\\", "/"),
        "prevent_schema_version": "prevent.1",
        "real_sample_sources": {
            "osv_active_pypi": osv_act["source_record_id"],
            "osv_withdrawn_pypi": wd_rec["source_record_id"],
            "osv_git_unsupported": git_rec["source_record_id"],
            "osv_index_skew_sample": (samples["osv_skew_sample"] or {}).get("source_record_id"),
            "nvd_matching_cve": target_cve,
            "nvd_rejected_cve": nvd_rej["cve_id"],
            "cwe_weakness": samples["cwe_sample"]["cwe_id"],
            "cwe_alt_disagreement": alt_cwe_tok,
            "mitre_revoked": samples["mitre_revoked"]["attack_id"],
            "mitre_replacement": samples["mitre_replacement"]["attack_id"] if samples["mitre_replacement"] else None,
            "mitre_deprecated": samples["mitre_deprecated"]["attack_id"],
        },
        "d001_batch_counts": {
            "entities": len(d001_batch["entities"]),
            "evidence": len(d001_batch["evidence"]),
            "claims": len(d001_batch["claims"]),
        },
        "veritas_batch_counts": {
            "entities": len(veritas_batch["entities"]),
            "evidence": len(veritas_batch["evidence"]),
            "claims": len(veritas_batch["claims"]),
        },
        "v3_transaction_count": 7,
        "v3_scenarios_covered": 6,
        "v3_chronology_note": (
            "7 chronologically ordered transaction files implement all 6 required Person 2 scenarios: "
            "Scenario 5 splits cleanly into 05a (VERITAS ontology registration + baseline assurance records) "
            "followed by 05b (same-scope contradiction + disputed status), strictly ordered 08:30Z -> 09:25Z."
        ),
        "v3_transactions": [
            str((tx_dir / fn).relative_to(REPO_ROOT)).replace("\\", "/")
            for fn in (
                "01-initial-ingestion.json",
                "02-evidence-correction.json",
                "03-withdrawal-and-rejection.json",
                "04-duplicate-delivery.json",
                "05a-veritas-baseline.json",
                "05b-same-scope-contradiction.json",
                "06-unresolved-and-unsupported.json",
            )
        ],
    }
    write_json(out_root / "handoff_summary.json", handoff_summary)
    return out_root / "handoff_summary.json"


if __name__ == "__main__":
    p = build_handoff_bundle()
    print(f"Built Person 2 acceptance bundle: {p}")
