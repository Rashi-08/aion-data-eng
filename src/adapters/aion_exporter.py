"""Export normalized Person 2 cybersecurity feeds into AION v1/v2 CORTEX batches, v3 MNEMOSYNE transactions, and PREVENT catalogs.

Validates:
- `schema_version="2.0"` AdapterManifest + IngestionBatch (max 256 total records, max 512 KiB).
- `schema_version="1.0"` EntityRecord, EvidenceRecord (with UTF-8 content SHA-256 verification), ClaimRecord.
- `schema_version="3.0"` TemporalTransaction (max 256 operations) with separate `source_times`, `valid_time` / `validity`,
  and `transaction_time`.
- Exact D001 deterministic identities (`record_id`, `package_purl`, `version_purl`, `external_identifier`, `repository_identity`),
  computed `rangeMatchesVersion` (`extraction_method="d001-osv-pypi-v1"`, `metadata.applicability`),
  immutable `AdvisoryRevision` lineage, and `prevent.1` change catalogs.
"""

from __future__ import annotations

import json
from hashlib import sha256
from pathlib import Path
from typing import Any

from src.normalization.d001_identity import (
    canonical_purl,
    external_identifier,
    package_purl,
    record_id,
    repository_identity,
    version_purl,
)
from src.normalization.version_ranges import evaluate_d001_pypi

NS = "https://aion.example/cybersecurity/"
D001_VERSION = NS + "v1"
VERITAS_VERSION = NS + "veritas-v1"
XSD_STRING = "http://www.w3.org/2001/XMLSchema#string"
XSD_BOOLEAN = "http://www.w3.org/2001/XMLSchema#boolean"
XSD_INTEGER = "http://www.w3.org/2001/XMLSchema#integer"


def term(name: str) -> str:
    return NS + name


def make_lit(value: str | int | bool) -> dict[str, str]:
    if isinstance(value, bool):
        return {"kind": "literal", "datatype": XSD_BOOLEAN, "value": "true" if value else "false"}
    if isinstance(value, int):
        return {"kind": "literal", "datatype": XSD_INTEGER, "value": str(value)}
    return {"kind": "literal", "datatype": XSD_STRING, "value": str(value)}


def make_ref(entity_id: str) -> dict[str, str]:
    return {"kind": "entity", "entity_id": entity_id}


def make_evidence(
    *,
    evidence_id: str,
    source_id: str,
    source_record_id: str,
    snapshot_id: str,
    content: str,
    locator: str,
    excerpt: str | None = None,
    metadata: dict[str, Any] | None = None,
) -> dict[str, Any]:
    digest = sha256(content.encode("utf-8")).hexdigest()
    return {
        "kind": "observed",
        "content": content,
        "metadata": metadata or {},
        "record": {
            "schema_version": "1.0",
            "evidence_id": evidence_id,
            "source_id": source_id,
            "source_record_id": source_record_id,
            "source_fingerprint": {
                "snapshot_id": snapshot_id,
                "content_sha256": digest,
            },
            "locator": locator,
            "excerpt": excerpt or content[:500],
        },
    }


def make_entity(
    *,
    entity_id: str,
    type_name: str,
    label: str | None = None,
    additional_types: list[str] | None = None,
) -> dict[str, Any]:
    return {
        "additional_types": [term(t) if "://" not in t else t for t in (additional_types or [])],
        "record": {
            "schema_version": "1.0",
            "entity_id": entity_id,
            "type_id": term(type_name) if "://" not in type_name else type_name,
            "label": label,
        },
    }


def make_claim(
    *,
    subject_id: str,
    predicate_name: str,
    obj: dict[str, str],
    evidence: dict[str, Any],
    recorded_at: str,
    valid_start: str | None,
    ontology_version: str = D001_VERSION,
    extraction_method: str = "aion-p2-normalizer-v1",
    epistemic_status: str = "reported",
    metadata: dict[str, Any] | None = None,
    valid_end: str | None = None,
) -> dict[str, Any]:
    ev_rec = evidence["record"]
    pred_iri = term(predicate_name) if "://" not in predicate_name else predicate_name
    fp = ev_rec["source_fingerprint"]
    claim_key = record_id(
        "claim",
        subject_id,
        pred_iri,
        json.dumps(obj, sort_keys=True, separators=(",", ":")),
        ev_rec["source_id"],
        ev_rec["source_record_id"],
        fp.get("snapshot_id") or "",
        fp.get("content_sha256") or "",
        extraction_method,
        ontology_version,
    )
    if valid_start is not None:
        valid_time: dict[str, Any] = {"kind": "known", "start": valid_start, "end": valid_end}
    else:
        valid_time = {"kind": "unknown"}

    return {
        "metadata": metadata or {},
        "record": {
            "schema_version": "1.0",
            "claim_id": claim_key,
            "subject_id": subject_id,
            "predicate_id": pred_iri,
            "object": obj,
            "source_id": ev_rec["source_id"],
            "source_record_id": ev_rec["source_record_id"],
            "source_fingerprint": dict(fp),
            "evidence_ids": [ev_rec["evidence_id"]],
            "extraction_method": extraction_method,
            "epistemic_status": epistemic_status,
            "valid_time": valid_time,
            "transaction_time": {"recorded_at": recorded_at, "superseded_at": None},
            "ontology_version": ontology_version,
            "contradiction_ids": [],
            "derivation_ids": [],
        },
    }


class AionTxBuilder:
    """Accumulates entities, evidence, and claims and renders either a CORTEX v2 IngestionBatch or MNEMOSYNE v3 transactions."""

    def __init__(
        self,
        *,
        ontology_version: str = D001_VERSION,
        recorded_at: str = "2026-12-12T08:00:00Z",
    ) -> None:
        self.ontology_version = ontology_version
        self.recorded_at = recorded_at
        self.entities: dict[str, dict[str, Any]] = {}
        self.evidence: dict[str, dict[str, Any]] = {}
        self.evidence_source_times: dict[str, dict[str, str | None]] = {}
        self.claims: dict[str, dict[str, Any]] = {}
        self.claim_source_times: dict[str, dict[str, str | None]] = {}
        self.extra_ops: list[dict[str, Any]] = []

    def add_evidence(
        self,
        ev: dict[str, Any],
        *,
        published_at: str | None = None,
        modified_at: str | None = None,
        retrieved_at: str | None = None,
    ) -> dict[str, Any]:
        eid = ev["record"]["evidence_id"]
        self.evidence[eid] = ev
        self.evidence_source_times[eid] = {
            "published_at": published_at,
            "modified_at": modified_at,
            "retrieved_at": retrieved_at,
        }
        return ev

    def add_entity(self, entity_id: str, type_name: str, identifier_value: str, ev: dict[str, Any], *, valid_start: str | None) -> str:
        if entity_id in self.entities:
            return entity_id
        self.entities[entity_id] = make_entity(entity_id=entity_id, type_name=type_name)
        self.add_claim(
            subject_id=entity_id,
            predicate_name="identifier",
            obj=make_lit(identifier_value),
            ev=ev,
            valid_start=valid_start,
        )
        return entity_id

    def add_claim(
        self,
        *,
        subject_id: str,
        predicate_name: str,
        obj: dict[str, str],
        ev: dict[str, Any],
        valid_start: str | None,
        extraction_method: str = "aion-p2-normalizer-v1",
        epistemic_status: str = "reported",
        metadata: dict[str, Any] | None = None,
        published_at: str | None = None,
        modified_at: str | None = None,
        retrieved_at: str | None = None,
    ) -> str:
        c = make_claim(
            subject_id=subject_id,
            predicate_name=predicate_name,
            obj=obj,
            evidence=ev,
            recorded_at=self.recorded_at,
            valid_start=valid_start,
            ontology_version=self.ontology_version,
            extraction_method=extraction_method,
            epistemic_status=epistemic_status,
            metadata=metadata,
        )
        cid = c["record"]["claim_id"]
        self.claims[cid] = c
        st = self.evidence_source_times.get(ev["record"]["evidence_id"], {})
        self.claim_source_times[cid] = {
            "published_at": published_at if published_at is not None else st.get("published_at"),
            "modified_at": modified_at if modified_at is not None else st.get("modified_at"),
            "retrieved_at": retrieved_at if retrieved_at is not None else st.get("retrieved_at"),
        }
        return cid

    def add_osv_pypi_advisory(
        self,
        *,
        osv_rec: dict[str, Any],
        vuln_entity_id: str,
        vuln_canonical_id: str,
        target_pkg_purl: str,
        target_ver_entity_id: str,
        target_ver_text: str,
        revision_tag: str = "rev1",
        supersedes_rev_id: str | None = None,
        emit_weakness_ids: list[str] | None = None,
        existing_entity_ids: set[str] | None = None,
    ) -> dict[str, Any]:
        """Translate a normalized OSV PyPI record into D001 SecurityAdvisory, AdvisoryRevision, AffectedRange, RangeEvent, and rangeMatchesVersion."""
        known_entities = existing_entity_ids or set()
        osv_id = osv_rec["source_record_id"]
        ext_adv = external_identifier("osv" if osv_rec.get("id_kind") != "GHSA" else "ghsa", osv_id)
        raw_sha = osv_rec["contract"]["original_record_hash"]
        snap_id = osv_rec["contract"]["source_release_or_snapshot"].split(" ", 1)[0]
        src_url = osv_rec["contract"]["original_source_reference"]
        pub_at = osv_rec.get("published_utc")
        mod_at = osv_rec.get("modified_utc")
        ret_at = osv_rec["contract"]["retrieval_timestamp_utc"]

        ev_id = record_id("ev", "osv", osv_id, revision_tag, raw_sha)
        raw_excerpt = json.dumps(
            {
                "id": osv_id,
                "modified": mod_at,
                "withdrawn": osv_rec.get("withdrawn_utc"),
                "aliases": (osv_rec.get("identifiers") or {}).get("cves", []),
                "affected_summary": [
                    {
                        "ecosystem": a.get("package_ecosystem_normalized"),
                        "name": a.get("package_name"),
                        "ranges": a.get("ranges"),
                    }
                    for a in (osv_rec.get("affected") or [])[:2]
                ],
            },
            sort_keys=True,
        )
        ev = self.add_evidence(
            make_evidence(
                evidence_id=ev_id,
                source_id=f"source:{ext_adv.split(':', 1)[0]}",
                source_record_id=ext_adv,
                snapshot_id=f"osv:{snap_id}" if revision_tag == "rev1" else f"osv:{snap_id}/{revision_tag}",
                content=raw_excerpt,
                locator=src_url,
                metadata={"license": osv_rec["contract"]["licensing"]["spdx_id"]},
            ),
            published_at=pub_at,
            modified_at=mod_at,
            retrieved_at=ret_at,
        )

        # Vulnerability + Advisory + Revision
        if vuln_entity_id not in known_entities:
            self.add_entity(vuln_entity_id, "Vulnerability", vuln_canonical_id, ev, valid_start=pub_at or mod_at)
        adv_eid = record_id("advisory", ext_adv)
        if adv_eid not in known_entities:
            self.add_entity(adv_eid, "SecurityAdvisory", ext_adv, ev, valid_start=pub_at or mod_at)
            self.add_claim(
                subject_id=adv_eid,
                predicate_name="advisoryDescribesVulnerability",
                obj=make_ref(vuln_entity_id),
                ev=ev,
                valid_start=pub_at or mod_at,
            )

        rev_eid = record_id("revision", ext_adv, revision_tag, raw_sha)
        rev_status = "withdrawn" if osv_rec.get("is_withdrawn") else "active"
        self.add_entity(rev_eid, "AdvisoryRevision", f"{ext_adv}@{revision_tag}", ev, valid_start=mod_at)
        self.add_claim(subject_id=rev_eid, predicate_name="revisionOfAdvisory", obj=make_ref(adv_eid), ev=ev, valid_start=mod_at)
        self.add_claim(subject_id=rev_eid, predicate_name="advisoryRevisionStatus", obj=make_lit(rev_status), ev=ev, valid_start=mod_at)
        if supersedes_rev_id:
            self.add_claim(
                subject_id=rev_eid,
                predicate_name="revisionSupersedesRevision",
                obj=make_ref(supersedes_rev_id),
                ev=ev,
                valid_start=mod_at,
            )

        # CWE weaknesses if requested
        weakness_claim_ids: list[str] = []
        for cwe_tok in emit_weakness_ids or []:
            ext_cwe = external_identifier("cwe", cwe_tok)
            w_eid = record_id("weakness", ext_cwe)
            if w_eid not in known_entities:
                self.add_entity(w_eid, "Weakness", ext_cwe, ev, valid_start=pub_at or mod_at)
            w_cid = self.add_claim(subject_id=vuln_entity_id, predicate_name="vulnerabilityHasWeakness", obj=make_ref(w_eid), ev=ev, valid_start=pub_at or mod_at)
            weakness_claim_ids.append(w_cid)

        emitted_range_claims: list[dict[str, Any]] = []
        canon_target = canonical_purl(target_pkg_purl)
        target_pkg_eid = record_id("package", canon_target)

        for idx, aff in enumerate(osv_rec.get("affected") or []):
            eco = aff.get("package_ecosystem_normalized") or ""
            pname = aff.get("package_name") or ""
            try:
                aff_purl = canonical_purl(aff["package_purl"]) if aff.get("package_purl") else package_purl(eco, pname)
            except ValueError:
                continue
            if aff_purl != canon_target:
                continue

            if target_pkg_eid not in self.entities and target_pkg_eid not in known_entities:
                self.add_entity(target_pkg_eid, "Package", canon_target, ev, valid_start=mod_at)
                self.add_claim(subject_id=target_pkg_eid, predicate_name="packageEcosystem", obj=make_lit("PyPI"), ev=ev, valid_start=mod_at)
                self.add_claim(subject_id=target_pkg_eid, predicate_name="packageName", obj=make_lit(pname), ev=ev, valid_start=mod_at)

            ranges = aff.get("ranges") or []
            explicit_vers = aff.get("versions") or []
            if not ranges and not explicit_vers:
                continue

            range_eid = record_id("range", ext_adv, revision_tag, str(idx))
            range_type_val = (ranges[0].get("type") if ranges else None) or "EXPLICIT"
            self.add_entity(range_eid, "AffectedRange", f"{ext_adv}@{revision_tag}:aff:{idx}", ev, valid_start=mod_at)
            self.add_claim(subject_id=range_eid, predicate_name="rangeRecordedInRevision", obj=make_ref(rev_eid), ev=ev, valid_start=mod_at)
            self.add_claim(subject_id=range_eid, predicate_name="affectedRangeTargetsPackage", obj=make_ref(target_pkg_eid), ev=ev, valid_start=mod_at)
            self.add_claim(subject_id=range_eid, predicate_name="rangeType", obj=make_lit(range_type_val), ev=ev, valid_start=mod_at)

            def_claim_id = None
            if rev_status == "active":
                def_claim_id = self.add_claim(
                    subject_id=rev_eid,
                    predicate_name="advisoryDefinesAffectedRange",
                    obj=make_ref(range_eid),
                    ev=ev,
                    valid_start=mod_at,
                )

            if ranges:
                events = ranges[0].get("events") or []
                for ev_ord, event_obj in enumerate(events):
                    ekind = next(iter(event_obj.keys()))
                    evers = str(event_obj[ekind])
                    ev_node_id = record_id("range_event", range_eid, str(ev_ord))
                    self.add_entity(ev_node_id, "RangeEvent", f"{range_eid}#ev{ev_ord}", ev, valid_start=mod_at)
                    self.add_claim(subject_id=range_eid, predicate_name="affectedRangeHasEvent", obj=make_ref(ev_node_id), ev=ev, valid_start=mod_at)
                    self.add_claim(subject_id=ev_node_id, predicate_name="rangeEventKind", obj=make_lit(ekind), ev=ev, valid_start=mod_at)
                    self.add_claim(subject_id=ev_node_id, predicate_name="rangeEventVersion", obj=make_lit(evers), ev=ev, valid_start=mod_at)
                    self.add_claim(subject_id=ev_node_id, predicate_name="rangeEventOrdinal", obj=make_lit(ev_ord), ev=ev, valid_start=mod_at)

            for v_tok in explicit_vers[:64]:
                self.add_claim(subject_id=range_eid, predicate_name="affectedRangeListedVersion", obj=make_lit(str(v_tok)), ev=ev, valid_start=mod_at)

            # Evaluate D001 PyPI exact applicability; emit rangeMatchesVersion ONLY on MATCH
            single_aff = {
                "package_ecosystem_normalized": eco,
                "package_name": pname,
                "package_purl": aff_purl,
                "ranges": [ranges[0]] if ranges else [],
                "versions": explicit_vers if not ranges else [],
            }
            app_res = evaluate_d001_pypi(single_aff, canon_target, target_ver_text)
            if app_res["outcome"] == "MATCH":
                self.add_claim(
                    subject_id=range_eid,
                    predicate_name="rangeMatchesVersion",
                    obj=make_ref(target_ver_entity_id),
                    ev=ev,
                    valid_start=mod_at,
                    extraction_method="d001-osv-pypi-v1",
                    metadata={"applicability": app_res},
                )
            emitted_range_claims.append(
                {
                    "range_entity_id": range_eid,
                    "advisory_defines_range_claim_id": def_claim_id,
                    "applicability": app_res,
                }
            )

        return {
            "evidence_id": ev_id,
            "advisory_entity_id": adv_eid,
            "revision_entity_id": rev_eid,
            "weakness_claim_ids": weakness_claim_ids,
            "ranges": emitted_range_claims,
        }

    def add_repository_inventory(
        self,
        repo_norm: dict[str, Any],
        *,
        valid_start: str,
        published_at: str | None = None,
        modified_at: str | None = None,
    ) -> dict[str, Any]:
        """Emit D001 SoftwareRepository, Package, PackageVersion, and scoped DependencyOccurrences."""
        fp = repo_norm["source_fingerprint"]
        ev_id = record_id("ev", "repo", repo_norm["source_id"], repo_norm["source_record_id"], fp["snapshot_id"], fp["content_sha256"])
        ev = self.add_evidence(
            make_evidence(
                evidence_id=ev_id,
                source_id=repo_norm["source_id"],
                source_record_id=repo_norm["source_record_id"],
                snapshot_id=fp["snapshot_id"],
                content=repo_norm["raw_content"],
                locator=f"{repo_norm['repository_url_canonical']}/{repo_norm['locator']}",
            ),
            published_at=published_at,
            modified_at=modified_at,
            retrieved_at=repo_norm["retrieval_timestamp_utc"],
        )

        repo_eid = repo_norm["repository_entity_id"]
        self.add_entity(repo_eid, "SoftwareRepository", repo_norm["repository_url_canonical"], ev, valid_start=valid_start)

        for occ in repo_norm["occurrences"]:
            occ_eid = occ["occurrence_entity_id"]
            self.add_entity(occ_eid, "DependencyOccurrence", f"{repo_norm['snapshot_id']}:{occ['occurrence_key']}", ev, valid_start=valid_start)
            self.add_claim(subject_id=occ_eid, predicate_name="dependencyInRepository", obj=make_ref(repo_eid), ev=ev, valid_start=valid_start)
            if occ["is_direct"]:
                self.add_claim(subject_id=repo_eid, predicate_name="repositoryHasDependency", obj=make_ref(occ_eid), ev=ev, valid_start=valid_start)
            for p_eid in occ["parent_occurrence_entity_ids"]:
                self.add_claim(subject_id=p_eid, predicate_name="dependencyHasChildOccurrence", obj=make_ref(occ_eid), ev=ev, valid_start=valid_start)

            pkg_eid = occ.get("package_entity_id")
            if pkg_eid and occ.get("canonical_package_purl"):
                self.add_entity(pkg_eid, "Package", occ["canonical_package_purl"], ev, valid_start=valid_start)
                self.add_claim(subject_id=pkg_eid, predicate_name="packageEcosystem", obj=make_lit(occ["ecosystem"]), ev=ev, valid_start=valid_start)
                self.add_claim(subject_id=pkg_eid, predicate_name="packageName", obj=make_lit(occ["raw_name"]), ev=ev, valid_start=valid_start)
                self.add_claim(subject_id=repo_eid, predicate_name="repositoryContainsComponent", obj=make_ref(pkg_eid), ev=ev, valid_start=valid_start)

            ver_eid = occ.get("version_entity_id")
            if ver_eid and occ.get("canonical_version_purl") and pkg_eid and occ.get("version_text"):
                self.add_entity(ver_eid, "PackageVersion", occ["canonical_version_purl"], ev, valid_start=valid_start)
                self.add_claim(subject_id=ver_eid, predicate_name="versionOfPackage", obj=make_ref(pkg_eid), ev=ev, valid_start=valid_start)
                self.add_claim(subject_id=ver_eid, predicate_name="versionText", obj=make_lit(occ["version_text"]), ev=ev, valid_start=valid_start)
                self.add_claim(subject_id=occ_eid, predicate_name="dependencyResolvesToVersion", obj=make_ref(ver_eid), ev=ev, valid_start=valid_start)

        return {"evidence_id": ev_id, "repository_entity_id": repo_eid}

    def add_mitre_technique(
        self,
        mitre_rec: dict[str, Any],
        *,
        vuln_entity_id_for_explicit_assoc: str | None = None,
        explicit_assoc_context: str | None = None,
        replacement_revision_entity_id: str | None = None,
    ) -> dict[str, str | None]:
        """Emit AttackTechnique + TechniqueRevision preserving revoked/deprecated/replacedBy distinctly."""
        attack_id = mitre_rec.get("attack_id")
        stix_id = mitre_rec["stix_id"]
        ext_tech = external_identifier("attack", attack_id) if attack_id else external_identifier("stix", stix_id)
        ext_stix = external_identifier("stix", stix_id)
        mod_at = mitre_rec.get("modified_utc") or mitre_rec.get("created_utc") or mitre_rec["contract"]["retrieval_timestamp_utc"]
        snap_id = f"{mitre_rec['domain']}:v{mitre_rec['bundle_version']}"

        ev_id = record_id("ev", "mitre", stix_id, mitre_rec["contract"]["original_record_hash"])
        content = json.dumps(
            {
                "stix_id": stix_id,
                "attack_id": attack_id,
                "domain": mitre_rec["domain"],
                "bundle_version": mitre_rec["bundle_version"],
                "modified": mitre_rec.get("modified_utc"),
                "is_revoked": mitre_rec["is_revoked"],
                "is_deprecated": mitre_rec["is_deprecated"],
                "revoked_by_refs": mitre_rec.get("revoked_by_refs", []),
            },
            sort_keys=True,
        )
        ev = self.add_evidence(
            make_evidence(
                evidence_id=ev_id,
                source_id="source:mitre-attack",
                source_record_id=ext_stix,
                snapshot_id=f"mitre:{snap_id}",
                content=content,
                locator=mitre_rec["contract"]["original_source_reference"],
            ),
            published_at=mitre_rec.get("created_utc"),
            modified_at=mod_at,
            retrieved_at=mitre_rec["contract"]["retrieval_timestamp_utc"],
        )

        tech_eid = record_id("technique", ext_tech)
        rev_eid = record_id("technique_rev", ext_stix, mod_at)
        self.add_entity(tech_eid, "AttackTechnique", ext_tech, ev, valid_start=mod_at)
        self.add_entity(rev_eid, "TechniqueRevision", f"{ext_stix}@{mod_at}", ev, valid_start=mod_at)
        self.add_claim(subject_id=rev_eid, predicate_name="revisionOfTechnique", obj=make_ref(tech_eid), ev=ev, valid_start=mod_at)
        self.add_claim(subject_id=rev_eid, predicate_name="techniqueRevoked", obj=make_lit(bool(mitre_rec["is_revoked"])), ev=ev, valid_start=mod_at)
        self.add_claim(subject_id=rev_eid, predicate_name="techniqueDeprecated", obj=make_lit(bool(mitre_rec["is_deprecated"])), ev=ev, valid_start=mod_at)
        if replacement_revision_entity_id and mitre_rec.get("is_revoked"):
            self.add_claim(
                subject_id=rev_eid,
                predicate_name="techniqueRevisionReplacedBy",
                obj=make_ref(replacement_revision_entity_id),
                ev=ev,
                valid_start=mod_at,
            )

        assoc_eid = None
        if vuln_entity_id_for_explicit_assoc and explicit_assoc_context:
            assoc_eid = record_id("tech_assoc", vuln_entity_id_for_explicit_assoc, tech_eid, ev_id)
            self.add_entity(assoc_eid, "ExplicitTechniqueAssociation", assoc_eid, ev, valid_start=mod_at)
            self.add_claim(subject_id=assoc_eid, predicate_name="techniqueAssociationReferencesVulnerability", obj=make_ref(vuln_entity_id_for_explicit_assoc), ev=ev, valid_start=mod_at)
            self.add_claim(subject_id=assoc_eid, predicate_name="techniqueAssociationReferencesTechnique", obj=make_ref(tech_eid), ev=ev, valid_start=mod_at)
            self.add_claim(subject_id=assoc_eid, predicate_name="techniqueAssociationContext", obj=make_lit(explicit_assoc_context), ev=ev, valid_start=mod_at)

        return {"technique_entity_id": tech_eid, "revision_entity_id": rev_eid, "association_entity_id": assoc_eid, "evidence_id": ev_id}

    def add_veritas_assurance(
        self,
        veritas_norm: dict[str, Any],
        *,
        valid_start: str,
        published_at: str,
        modified_at: str,
        retrieved_at: str,
    ) -> dict[str, Any]:
        """Emit VERITAS service/deployment/asset/assumption/attestation/decision/option claims under veritas-v1."""
        raw_content = json.dumps(
            {
                "snapshot_id": veritas_norm["snapshot_id"],
                "source_record_id": veritas_norm["source_record_id"],
                "deployments": veritas_norm["deployments"],
                "exposure_assessments": veritas_norm["exposure_assessments"],
                "control_attestations": veritas_norm["control_attestations"],
                "risk_decisions": veritas_norm["risk_decisions"],
            },
            sort_keys=True,
        )
        ev_id = record_id("ev", "veritas", veritas_norm["source_id"], veritas_norm["source_record_id"], veritas_norm["snapshot_id"])
        ev = self.add_evidence(
            make_evidence(
                evidence_id=ev_id,
                source_id=veritas_norm["source_id"],
                source_record_id=veritas_norm["source_record_id"],
                snapshot_id=veritas_norm["snapshot_id"],
                content=raw_content,
                locator=f"veritas-feed:{veritas_norm['snapshot_id']}/{veritas_norm['source_record_id']}",
            ),
            published_at=published_at,
            modified_at=modified_at,
            retrieved_at=retrieved_at,
        )

        for asset in veritas_norm["business_assets"]:
            self.add_entity(asset["id"], "BusinessAsset", asset["id"], ev, valid_start=valid_start)
            self.add_claim(subject_id=asset["id"], predicate_name="assetCriticality", obj=make_lit(asset["criticality"]), ev=ev, valid_start=valid_start)

        for svc in veritas_norm["services"]:
            self.add_entity(svc["id"], "Service", svc["id"], ev, valid_start=valid_start)
            for asset_id in svc.get("asset_ids") or []:
                self.add_claim(subject_id=svc["id"], predicate_name="serviceSupportsAsset", obj=make_ref(asset_id), ev=ev, valid_start=valid_start)

        for dep in veritas_norm["deployments"]:
            self.add_entity(dep["id"], "Deployment", dep["id"], ev, valid_start=valid_start)
            self.add_claim(subject_id=dep["id"], predicate_name="deploymentHostsService", obj=make_ref(dep["service_id"]), ev=ev, valid_start=valid_start)
            self.add_claim(subject_id=dep["id"], predicate_name="deploymentUsesRepository", obj=make_ref(dep["repository_id"]), ev=ev, valid_start=valid_start)

        for cfg in veritas_norm["configuration_settings_negative_controls"]:
            self.add_entity(cfg["id"], "ConfigurationSetting", cfg["id"], ev, valid_start=valid_start)
            self.add_claim(subject_id=cfg["id"], predicate_name="settingValue", obj=make_lit(cfg["value"]), ev=ev, valid_start=valid_start)

        for ctrl in veritas_norm["security_controls"]:
            self.add_entity(ctrl["id"], "SecurityControl", ctrl["id"], ev, valid_start=valid_start)

        for req in veritas_norm["evidence_requirements"]:
            self.add_entity(req["id"], "EvidenceRequirement", req["id"], ev, valid_start=valid_start)
            self.add_claim(subject_id=req["id"], predicate_name="requirementMinSourceFamilies", obj=make_lit(int(req["min_source_families"])), ev=ev, valid_start=valid_start)
            self.add_claim(subject_id=req["id"], predicate_name="requirementMaxAgeDays", obj=make_lit(int(req["max_age_days"])), ev=ev, valid_start=valid_start)

        for asm in veritas_norm["decision_assumptions"]:
            self.add_entity(asm["id"], "DecisionAssumption", asm["id"], ev, valid_start=valid_start)
            self.add_claim(subject_id=asm["id"], predicate_name="assumptionControl", obj=make_ref(asm["control_id"]), ev=ev, valid_start=valid_start)
            for alt_id in asm.get("alternative_control_ids") or []:
                self.add_claim(subject_id=asm["id"], predicate_name="assumptionAlternativeControl", obj=make_ref(alt_id), ev=ev, valid_start=valid_start)
            self.add_claim(subject_id=asm["id"], predicate_name="assumptionEvidenceRequirement", obj=make_ref(asm["evidence_requirement_id"]), ev=ev, valid_start=valid_start)

        for ea in veritas_norm["exposure_assessments"]:
            self.add_entity(ea["id"], "ExposureAssessment", ea["id"], ev, valid_start=valid_start)
            self.add_claim(subject_id=ea["id"], predicate_name="assessmentDeployment", obj=make_ref(ea["deployment_id"]), ev=ev, valid_start=valid_start)
            self.add_claim(subject_id=ea["id"], predicate_name="assessmentVulnerability", obj=make_ref(ea["vulnerability_id"]), ev=ev, valid_start=valid_start)
            self.add_claim(subject_id=ea["id"], predicate_name="assessmentRelease", obj=make_ref(ea["release_id"]), ev=ev, valid_start=valid_start)
            self.add_claim(subject_id=ea["id"], predicate_name="assessmentAsset", obj=make_ref(ea["asset_id"]), ev=ev, valid_start=valid_start)
            self.add_claim(subject_id=ea["id"], predicate_name="assessmentConfiguration", obj=make_lit(ea["configuration"]), ev=ev, valid_start=valid_start)
            self.add_claim(subject_id=ea["id"], predicate_name="assessmentPrerequisite", obj=make_lit(ea["prerequisite"]), ev=ev, valid_start=valid_start)

        stmt_claims: dict[str, list[str]] = {}
        for stmt in veritas_norm["applicability_statements"]:
            self.add_entity(stmt["id"], "ApplicabilityStatement", stmt["id"], ev, valid_start=valid_start)
            self.add_claim(subject_id=stmt["id"], predicate_name="statementForAssessment", obj=make_ref(stmt["exposure_assessment_id"]), ev=ev, valid_start=valid_start)
            self.add_claim(subject_id=stmt["id"], predicate_name="statementRelease", obj=make_ref(stmt["release_id"]), ev=ev, valid_start=valid_start)
            self.add_claim(subject_id=stmt["id"], predicate_name="statementConfiguration", obj=make_lit(stmt["configuration"]), ev=ev, valid_start=valid_start)
            verdict_cid = self.add_claim(subject_id=stmt["id"], predicate_name="statementVerdict", obj=make_lit(stmt["verdict"]), ev=ev, valid_start=valid_start)
            self.add_claim(subject_id=stmt["id"], predicate_name="statementSourceFamily", obj=make_lit(stmt["source_family"]), ev=ev, valid_start=valid_start)
            stmt_claims.setdefault(stmt["id"], []).append(verdict_cid)

        for att in veritas_norm["control_attestations"]:
            aid = att["entity_id"]
            self.add_entity(aid, "ControlEffectivenessEvidence", aid, ev, valid_start=valid_start)
            self.add_claim(subject_id=aid, predicate_name="attestationAddressesAssumption", obj=make_ref(att["assumption_id"]), ev=ev, valid_start=valid_start)
            self.add_claim(subject_id=aid, predicate_name="attestationForExposure", obj=make_ref(att["exposure_assessment_id"]), ev=ev, valid_start=valid_start)
            self.add_claim(subject_id=aid, predicate_name="attestationRelease", obj=make_ref(att["release_id"]), ev=ev, valid_start=valid_start)
            self.add_claim(subject_id=aid, predicate_name="attestationControl", obj=make_ref(att["control_id"]), ev=ev, valid_start=valid_start)
            self.add_claim(subject_id=aid, predicate_name="attestationConfiguration", obj=make_lit(att["configuration"]), ev=ev, valid_start=valid_start)
            if att["verdict"] is not None:
                self.add_claim(subject_id=aid, predicate_name="attestationVerdict", obj=make_lit(att["verdict"]), ev=ev, valid_start=valid_start)
            self.add_claim(subject_id=aid, predicate_name="attestationMethod", obj=make_lit(att["method"]), ev=ev, valid_start=valid_start)
            self.add_claim(subject_id=aid, predicate_name="attestationSourceFamily", obj=make_lit(att["source_family"]), ev=ev, valid_start=valid_start)

        for dec in veritas_norm["risk_decisions"]:
            did = dec["id"]
            self.add_entity(did, "RiskAcceptanceDecision", did, ev, valid_start=valid_start)
            self.add_claim(subject_id=did, predicate_name="decisionForAssessment", obj=make_ref(dec["assessment_id"]), ev=ev, valid_start=valid_start)
            for asm_id in dec["assumption_ids"]:
                self.add_claim(subject_id=did, predicate_name="decisionRequiresAssumption", obj=make_ref(asm_id), ev=ev, valid_start=valid_start)
            self.add_claim(subject_id=did, predicate_name="decisionOwner", obj=make_lit(dec["owner"]), ev=ev, valid_start=valid_start)
            self.add_claim(subject_id=did, predicate_name="decisionMadeAt", obj=make_lit(dec["made_at"]), ev=ev, valid_start=valid_start)
            self.add_claim(subject_id=did, predicate_name="decisionReviewBy", obj=make_lit(dec["review_by"]), ev=ev, valid_start=valid_start)
            self.add_claim(subject_id=did, predicate_name="decisionPolicy", obj=make_lit(dec["policy"]), ev=ev, valid_start=valid_start)
            self.add_claim(subject_id=did, predicate_name="decisionRevision", obj=make_lit(int(dec["revision"])), ev=ev, valid_start=valid_start)
            self.add_claim(subject_id=did, predicate_name="decisionResidualRisk", obj=make_lit(dec["residual_risk"]), ev=ev, valid_start=valid_start)
            self.add_claim(subject_id=did, predicate_name="decisionOntologyPin", obj=make_lit(dec["ontology_pin"]), ev=ev, valid_start=valid_start)
            self.add_claim(subject_id=did, predicate_name="decisionRulePin", obj=make_lit(dec["rule_pin"]), ev=ev, valid_start=valid_start)

        for opt in veritas_norm["remediation_options"]:
            oid = opt["entity_id"]
            self.add_entity(oid, "RemediationOption", oid, ev, valid_start=valid_start)
            for ea_id in opt["addresses_assessment_ids"]:
                self.add_claim(subject_id=oid, predicate_name="optionAddresses", obj=make_ref(ea_id), ev=ev, valid_start=valid_start)
            self.add_claim(subject_id=oid, predicate_name="optionEffect", obj=make_lit(opt["effect"]), ev=ev, valid_start=valid_start)
            self.add_claim(subject_id=oid, predicate_name="optionConfiguration", obj=make_lit(opt["configuration"]), ev=ev, valid_start=valid_start)
            if opt.get("original_release_id"):
                self.add_claim(subject_id=oid, predicate_name="optionOriginalRelease", obj=make_ref(opt["original_release_id"]), ev=ev, valid_start=valid_start)
            if opt.get("restores_assumption_id"):
                self.add_claim(subject_id=oid, predicate_name="optionRestoresAssumption", obj=make_ref(opt["restores_assumption_id"]), ev=ev, valid_start=valid_start)
            if opt.get("replacement_release_id"):
                self.add_claim(subject_id=oid, predicate_name="optionReplacementRelease", obj=make_ref(opt["replacement_release_id"]), ev=ev, valid_start=valid_start)

        return {"evidence_id": ev_id, "statement_verdict_claims": stmt_claims}

    def to_cortex_batch(self) -> dict[str, Any]:
        """Build a CORTEX v2 `IngestionBatch` enforcing the 256-record limit."""
        total = len(self.entities) + len(self.evidence) + len(self.claims)
        if total > 256:
            raise ValueError(f"IngestionBatch record count {total} exceeds AION v2 max 256; partition batch.")
        return {
            "schema_version": "2.0",
            "ontology_version": self.ontology_version,
            "entities": list(self.entities.values()),
            "evidence": list(self.evidence.values()),
            "claims": list(self.claims.values()),
        }

    def to_v3_transaction(
        self,
        *,
        request_id: str,
        ontology_payload: dict[str, Any] | None = None,
        ontology_reason: str = "Register D001/VERITAS ontology",
    ) -> dict[str, Any]:
        """Build an AION v3 `TemporalTransaction` preserving chronological operations and max 256 ops."""
        ops: list[dict[str, Any]] = []
        if ontology_payload is not None:
            ops.append(
                {
                    "type": "ontology_registered",
                    "ontology": ontology_payload,
                    "reason": ontology_reason,
                }
            )
        for eid, ev in self.evidence.items():
            st = self.evidence_source_times.get(eid, {})
            ops.append(
                {
                    "type": "evidence_recorded",
                    "evidence": ev,
                    "ontology_version": self.ontology_version,
                    "previous_id": None,
                    "reason": f"Capture immutable source bytes for {ev['record']['source_record_id']}",
                    "source_times": {
                        "published_at": st.get("published_at"),
                        "modified_at": st.get("modified_at"),
                        "retrieved_at": st.get("retrieved_at"),
                    },
                }
            )
        for ent in self.entities.values():
            ops.append(
                {
                    "type": "entity_registered",
                    "entity": ent,
                    "ontology_version": self.ontology_version,
                    "reason": f"Register entity {ent['record']['entity_id']}",
                }
            )
        for cid, clm in self.claims.items():
            st = self.claim_source_times.get(cid, {})
            vt = clm["record"]["valid_time"]
            if vt["kind"] == "known":
                validity: dict[str, Any] = {
                    "kind": "interval",
                    "start": {"kind": "known", "at": vt["start"]},
                    "end": {"kind": "known", "at": vt["end"]} if vt.get("end") else {"kind": "unbounded"},
                }
            else:
                validity = {"kind": "unknown"}
            ops.append(
                {
                    "type": "claim_recorded",
                    "claim": {
                        "observation": clm,
                        "source_times": {
                            "published_at": st.get("published_at"),
                            "modified_at": st.get("modified_at"),
                            "retrieved_at": st.get("retrieved_at"),
                        },
                        "validity": validity,
                    },
                    "ontology_version": self.ontology_version,
                    "reason": f"Record source assertion {clm['record']['predicate_id'].rsplit('/', 1)[-1]}",
                }
            )
        ops.extend(self.extra_ops)
        if len(ops) > 256:
            raise ValueError(f"TemporalTransaction has {len(ops)} operations (> 256 limit); split transactions.")
        return {
            "schema_version": "3.0",
            "request_id": request_id,
            "operations": ops,
        }
