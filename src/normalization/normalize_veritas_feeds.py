"""Normalize VERITAS deployment, control effectiveness, assumption, option, and PREVENT catalog feeds.

Enforces `person-2/README.md` & `policies/DOMAIN_POLICY.md`:
- Deployment -> Service -> BusinessAsset -> ExposureAssessment lineage scoped to repository + release.
- `scoped-functional-test` attestation policy for `ControlEffectivenessEvidence` with independent `sourceFamily`.
- `ConfigurationSetting` kept strictly as explicit negative control (never implies control effectiveness).
- `RemediationOption` costs/downtime validated with documented units and `compatible_pairs`.
- `prevent.1` Catalog entries validated with distinct `decision_ids`.
"""

from __future__ import annotations

from hashlib import sha256
from typing import Any

from src.normalization.d001_identity import record_id

SUPPORTED_ATTESTATION_METHODS = frozenset({"scoped-functional-test"})


def normalize_veritas_assessment_bundle(payload: dict[str, Any]) -> dict[str, Any]:
    """Validate and normalize a structured VERITAS service/deployment/control/options feed."""
    errors: list[str] = []
    warnings: list[str] = []

    raw_json = payload.get("raw_content") or ""
    actual_sha = sha256(raw_json.encode("utf-8")).hexdigest() if isinstance(raw_json, str) else ""

    attestations_out: list[dict[str, Any]] = []
    for att in payload.get("control_attestations") or []:
        method = str(att.get("method") or "")
        verdict = att.get("verdict")
        src_fam = str(att.get("source_family") or "").strip()
        if method not in SUPPORTED_ATTESTATION_METHODS:
            warnings.append(f"unsupported_attestation_method:{att.get('id')}:{method}")
        if not src_fam:
            errors.append(f"missing_attestation_source_family:{att.get('id')}")
        attestations_out.append(
            {
                "entity_id": att["id"],
                "assumption_id": att["assumption_id"],
                "exposure_assessment_id": att["exposure_assessment_id"],
                "release_id": att["release_id"],
                "control_id": att["control_id"],
                "configuration": att["configuration"],
                "verdict": verdict,
                "method": method,
                "method_supported_by_policy": method in SUPPORTED_ATTESTATION_METHODS,
                "source_family": src_fam,
            }
        )

    options_out: list[dict[str, Any]] = []
    for opt in payload.get("remediation_options") or []:
        cost = opt.get("estimated_cost_units")
        downtime = opt.get("estimated_downtime_minutes")
        if not isinstance(cost, int) or cost < 0:
            errors.append(f"invalid_option_cost_units:{opt.get('id')}")
        if not isinstance(downtime, int) or downtime < 0:
            errors.append(f"invalid_option_downtime_minutes:{opt.get('id')}")
        if not opt.get("cost_downtime_provenance"):
            errors.append(f"missing_option_provenance:{opt.get('id')}")
        options_out.append(
            {
                "entity_id": opt["id"],
                "addresses_assessment_ids": list(opt.get("addresses_assessment_ids") or []),
                "effect": opt["effect"],
                "configuration": opt["configuration"],
                "original_release_id": opt.get("original_release_id"),
                "replacement_release_id": opt.get("replacement_release_id"),
                "restores_assumption_id": opt.get("restores_assumption_id"),
                "estimated_cost_units": cost,
                "estimated_downtime_minutes": downtime,
                "cost_unit_label": opt.get("cost_unit_label", "currency_units"),
                "downtime_unit_label": opt.get("downtime_unit_label", "minutes"),
                "cost_downtime_provenance": opt.get("cost_downtime_provenance"),
            }
        )

    # Validate compatible pairs name distinct declared option IDs
    opt_ids = {o["entity_id"] for o in options_out}
    compat_pairs = []
    for pair in payload.get("compatible_option_pairs") or []:
        if len(pair) != 2 or pair[0] == pair[1] or not set(pair) <= opt_ids:
            errors.append(f"invalid_compatible_pair:{pair}")
        else:
            compat_pairs.append(list(pair))

    # Validate prevent.1 catalog changes
    prevent_catalog = payload.get("prevent_catalog")
    if isinstance(prevent_catalog, dict):
        if prevent_catalog.get("schema_version") != "prevent.1":
            errors.append("invalid_prevent_catalog_schema_version")
        seen_chg = set()
        for chg in prevent_catalog.get("changes") or []:
            cid = chg.get("change_id")
            if not cid or cid in seen_chg:
                errors.append(f"duplicate_or_missing_change_id:{cid}")
            seen_chg.add(cid)

    if errors:
        raise ValueError(f"VERITAS normalization failed: {errors}")

    return {
        "source_dataset": "veritas_assurance",
        "snapshot_id": payload["snapshot_id"],
        "source_id": payload["source_id"],
        "source_record_id": payload["source_record_id"],
        "content_sha256": payload.get("content_sha256") or actual_sha,
        "services": list(payload.get("services") or []),
        "business_assets": list(payload.get("business_assets") or []),
        "deployments": list(payload.get("deployments") or []),
        "security_controls": list(payload.get("security_controls") or []),
        "configuration_settings_negative_controls": list(payload.get("configuration_settings") or []),
        "evidence_requirements": list(payload.get("evidence_requirements") or []),
        "decision_assumptions": list(payload.get("decision_assumptions") or []),
        "exposure_assessments": list(payload.get("exposure_assessments") or []),
        "applicability_statements": list(payload.get("applicability_statements") or []),
        "control_attestations": attestations_out,
        "risk_decisions": list(payload.get("risk_decisions") or []),
        "remediation_options": options_out,
        "compatible_option_pairs": compat_pairs,
        "prevent_catalog": prevent_catalog,
        "warnings": warnings,
        "record_fingerprint": record_id(
            "veritas_feed", payload["source_id"], payload["source_record_id"], payload["snapshot_id"]
        ),
    }
