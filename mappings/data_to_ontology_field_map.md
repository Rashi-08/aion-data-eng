# Person 2 Data-to-Ontology Field Map (D001 & VERITAS)

- **D001 Ontology Version:** `https://aion.example/cybersecurity/v1` (fingerprint `7bcea125fd4876c4c41451571fc782dd98b685810a18cb89295233e3da83e0db`)
- **VERITAS Ontology Version:** `https://aion.example/cybersecurity/veritas-v1` (fingerprint `6d7bd6b3e8c68c20656d201d915f9bc97c8389ed8ed2ae5f08284a9217fb810e`)
- **Wire Schemas:** `v1` (`EntityRecord`, `EvidenceRecord`, `ClaimRecord`), `v2` (`AdapterManifest`, `IngestionBatch`), `v3` (`TemporalTransaction`), `prevent.1` (`Catalog`)

## 1. Core Provenance & Timing Envelope Rules (All Sources)

1. **`v1.EvidenceInput`**: `evidence_id`, `source_id`, `source_record_id`, `source_fingerprint.{snapshot_id, content_sha256}`, `locator`, `excerpt`, `kind="observed"`, and UTF-8 `content` whose SHA-256 equals `content_sha256`.
2. **`v1.ClaimInput`**: `claim_id = record_id("claim", subject, predicate, obj, source_id, source_record_id, snapshot_id, content_sha256, extraction_method, ontology_version)`, `epistemic_status="reported"` on ingestion, `valid_time` (`known` or explicit `unknown` — never invented from source timestamps), `transaction_time.recorded_at`.
3. **`v3.SourceTimes`**: Separate `published_at`, `modified_at`, `retrieved_at` alongside `valid_time` / `validity`.
4. **Forbidden Source Output Predicates**: Person 2 ingestion NEVER emits `vulnerabilityAffectsVersion`, `repositoryHasTransitiveDependency`, `potentialRepositoryExposure`, `deploymentHasResolvedVersion`, `assessmentHasAffectedRelease`, or `assessmentHasVerifiedAsset` (reserved for SYNAPSE `v4` derivation).

## 2. Dataset Field Mappings

| Feed | Source Field(s) | AION Class | Predicate(s) / Envelope | Identity & Normalization Rule |
| --- | --- | --- | --- | --- |
| **OSV** | `id` | `d:SecurityAdvisory` | `d:identifier`, `v1.source_record_id` | `external_identifier("osv"\|"ghsa", id)` -> `record_id("advisory", ...)` |
| **OSV** | `aliases[]` | `d:Vulnerability` | `d:advisoryDescribesVulnerability` | Explicit reviewed `alias_membership` (`cve:` / `ghsa:` / `osv:`); `upstream` & `related` stored as non-equivalence cross-references |
| **OSV** | `modified`, `withdrawn`, file hash | `d:AdvisoryRevision` | `d:revisionOfAdvisory`, `d:advisoryRevisionStatus`, `d:revisionSupersedesRevision` | New hash/revision creates new `AdvisoryRevision`; `withdrawn` retracts active `advisoryDefinesAffectedRange` |
| **OSV** | `affected[].package` | `d:Package` | `d:identifier`, `d:packageEcosystem`, `d:packageName`, `d:affectedRangeTargetsPackage` | `package_purl("PyPI"\|"npm", name)` -> `record_id("package", purl)`; preserve raw `package_name` |
| **OSV** | `affected[].ranges[]`, `versions[]` | `d:AffectedRange`, `d:RangeEvent` | `d:rangeType`, `d:affectedRangeHasEvent`, `d:rangeEventKind`, `d:rangeEventVersion`, `d:rangeEventOrdinal`, `d:affectedRangeListedVersion`, `d:rangeMatchesVersion` | `rangeMatchesVersion` emitted ONLY on `MATCH` with `extraction_method="d001-osv-pypi-v1"` & `metadata.applicability`; `UNSUPPORTED_RANGE` / `GIT` stay unevaluated |
| **NVD** | `cve.id`, `vulnStatus`, `cveTags` | `d:SecurityAdvisory`, `d:AdvisoryRevision` | `d:identifier`, `d:advisoryDescribesVulnerability`, `d:advisoryRevisionStatus` | `external_identifier("cve", id)`; `Rejected` -> `"rejected"`; `disputed` tag retained |
| **NVD** | `cve.weaknesses[]` | `d:Weakness` | `d:vulnerabilityHasWeakness` | `external_identifier("cwe", val)` with CNA/NIST source provenance preserved (R04); `NVD-CWE-noinfo`/`Other` never coerced to `CWE-N` |
| **NVD** | `cve.configurations[]`, `cve.metrics` | Observed `Evidence` | `v1.EvidenceRecord` / normalized NVD record | Boolean CPE trees & CVSS v2/v3/v4 preserved without unverified CPE->PURL coercion |
| **CWE** | `@ID`, `Mapping_Notes/Usage`, `Related_Weaknesses` | `d:Weakness` | `d:identifier` | `external_identifier("cwe", "CWE-"+ID)` pinned to CWE XML `v5.0 (2026-10-28)` |
| **MITRE** | `id` (STIX), `external_id`, `revoked`, `x_mitre_deprecated`, `revoked-by` | `d:AttackTechnique`, `d:TechniqueRevision` | `d:identifier`, `d:revisionOfTechnique`, `d:techniqueRevoked`, `d:techniqueDeprecated`, `d:techniqueRevisionReplacedBy` | `attack:TNNNN[.NNN]` + `stix:<type>--<uuid>`; separate booleans; `techniqueRevisionReplacedBy` only when `techniqueRevoked="true"` |
| **MITRE** | Co-attributed source vuln <-> technique claim | `d:ExplicitTechniqueAssociation` | `d:techniqueAssociationReferencesVulnerability`, `...Technique`, `...Context` | Strictly R05: never inferred from CAPEC, CWE, or CVSS |
| **Repo Lockfile / SBOM** | Repo HTTPS URL, direct & transitive graph, resolved version | `d:SoftwareRepository`, `d:DependencyOccurrence`, `d:Package`, `d:PackageVersion` | `d:repositoryHasDependency`, `d:dependencyInRepository`, `d:dependencyHasChildOccurrence`, `d:dependencyResolvesToVersion`, `d:versionOfPackage`, `d:versionText`, `d:repositoryContainsComponent` | Scoped to one `snapshot_id` & lockfile `content_sha256` (R02/R03); unpinned requirements omit `dependencyResolvesToVersion` |
| **Config** | Config setting value | `d:ConfigurationSetting` | `d:identifier`, `d:settingValue` | Explicit negative control; confers no vulnerability or control effectiveness |
| **VERITAS** | Deployment, Service, Asset, Assessment, Attestation, Option, `prevent.1` | `d:Deployment`, `d:Service`, `d:BusinessAsset`, `d:ExposureAssessment`, `d:ControlEffectivenessEvidence`, `d:RemediationOption`, etc. | VERITAS predicates (`veritas-v1`) | `scoped-functional-test` attestation policy, independent `sourceFamily`, documented option cost/downtime units, `prevent.1` catalog |
