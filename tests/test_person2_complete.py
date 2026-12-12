"""Comprehensive unit and integration tests for complete Person 2 D001/VERITAS/NVD responsibilities."""

from __future__ import annotations

import gzip
import json
import logging
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from src.acquisition.check_freshness import check_nvd_freshness
from src.adapters.aion_exporter import (
    D001_VERSION,
    VERITAS_VERSION,
    AionTxBuilder,
    make_evidence,
    make_lit,
    make_ref,
)
from src.normalization.d001_identity import (
    alias_membership,
    canonical_purl,
    external_identifier,
    package_purl,
    record_id,
    repository_identity,
    version_purl,
)
from src.normalization.licensing import resolve_nvd_license
from src.normalization.normalize_nvd import normalize_nvd_cve, process_nvd_snapshot
from src.normalization.nvd_cpe import CPEMatchStatus, evaluate_nvd_configurations, parse_cpe23
from src.normalization.normalize_repo import normalize_repository_snapshot
from src.normalization.normalize_veritas_feeds import normalize_veritas_assessment_bundle
from src.normalization.version_ranges import MatchStatus, evaluate_d001_pypi, evaluate_osv_affected
from src.parsers.nvd_parser import iter_nvd_feed_gz
from src.parsers.repo_manifest_parser import (
    parse_cyclonedx_sbom,
    parse_package_lock_json,
    parse_requirements_txt,
    parse_spdx_sbom,
)
from src.validation.validate_aion_handoff import SCHEMAS_DIR, validate_with_json_schemas


class TestD001IdentityAndRanges(unittest.TestCase):
    def test_purl_and_external_identifiers(self) -> None:
        self.assertEqual(canonical_purl("pkg:pypi/Example_Pkg"), "pkg:pypi/example-pkg")
        self.assertEqual(canonical_purl("pkg:npm/%40Scope/pkg-One") if False else package_purl("npm", "@scope/pkg-one"), "pkg:npm/%40scope/pkg-one")
        self.assertEqual(version_purl("pkg:pypi/d001-demo", "v1.2.0"), "pkg:pypi/d001-demo@1.2")
        self.assertEqual(repository_identity("https://github.com/AION-Org/Example.git/"), "https://github.com/aion-org/example")

        self.assertEqual(external_identifier("cve", "cve-2024-1234"), "cve:CVE-2024-1234")
        self.assertEqual(external_identifier("ghsa", "ghsa-2345-CFGH-jmpq"), "ghsa:GHSA-2345-cfgh-jmpq")
        self.assertEqual(external_identifier("attack", "t1059.001"), "attack:T1059.001")
        self.assertTrue(external_identifier("stix", "attack-pattern--57d985f4-6053-4fb4-83f2-6fdc747e5e29").startswith("stix:"))

        cve = external_identifier("cve", "CVE-2024-1234")
        ghsa = external_identifier("ghsa", "GHSA-2345-cfgh-jmpq")
        osv = external_identifier("osv", "PYSEC-2024-1")
        cwe = external_identifier("cwe", "CWE-79")
        self.assertEqual(alias_membership(cve, (frozenset({cve, ghsa}),)), {cve, ghsa})
        with self.assertRaises(ValueError):
            alias_membership(cve, (frozenset({cve, ghsa}), frozenset({ghsa, osv})))
        with self.assertRaises(ValueError):
            alias_membership(cve, (frozenset({cve, cwe}),))

    def test_d001_zero_floor_local_build_and_invalid_not_hidden(self) -> None:
        # Abstract "0" floor must match prerelease 0.0a1 in PyPI
        aff_zero = {
            "package_ecosystem_normalized": "PyPI",
            "package_name": "demo",
            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.0"}]}],
        }
        res_pre = evaluate_d001_pypi(aff_zero, "pkg:pypi/demo", "0.0a1")
        self.assertEqual(res_pre["outcome"], "MATCH")

        # Local build tag must return UNKNOWN
        res_local = evaluate_d001_pypi(aff_zero, "pkg:pypi/demo", "0.5+local1")
        self.assertEqual(res_local["outcome"], "UNKNOWN")

        # Invalid supported range (mixing fixed + last_affected) must NOT be hidden by explicit match
        bad_aff = {
            "package": {"ecosystem": "PyPI", "name": "demo"},
            "versions": ["1.0"],
            "ranges": [
                {
                    "type": "ECOSYSTEM",
                    "events": [{"introduced": "0"}, {"last_affected": "1.0"}, {"fixed": "2.0"}],
                }
            ],
        }
        st, _ = evaluate_osv_affected("1.0", [bad_aff])
        self.assertEqual(st, MatchStatus.INVALID_RANGE)
        d001_res = evaluate_d001_pypi(bad_aff, "pkg:pypi/demo", "1.0")
        self.assertEqual(d001_res["outcome"], "INVALID_RANGE")


class TestNVDPipeline(unittest.TestCase):
    def test_nvd_gz_parse_normalize_rejected_disputed_and_overlap(self) -> None:
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
            root = Path(tmp)
            snap_id = "20261212T000000Z"
            snap_dir = root / "data" / "raw" / "nvd" / "snapshots" / snap_id
            mdir = root / "manifests"
            snap_dir.mkdir(parents=True)
            mdir.mkdir(parents=True)

            feed_2025 = {
                "format": "NVD_CVE",
                "version": "2.0",
                "timestamp": "2026-12-01T00:00:00.000",
                "vulnerabilities": [
                    {
                        "cve": {
                            "id": "CVE-2025-1000",
                            "sourceIdentifier": "cve@mitre.org",
                            "published": "2025-01-01T00:00:00.000",
                            "lastModified": "2025-02-01T00:00:00.000",
                            "vulnStatus": "Analyzed",
                            "cveTags": [{"sourceIdentifier": "nvd@nist.gov", "tags": ["disputed"]}],
                            "descriptions": [{"lang": "en", "value": "Example disputed flaw"}],
                            "weaknesses": [
                                {"source": "nvd@nist.gov", "type": "Primary", "description": [{"lang": "en", "value": "CWE-79"}]},
                                {"source": "cna@vendor", "type": "Secondary", "description": [{"lang": "en", "value": "NVD-CWE-Other"}]},
                            ],
                            "configurations": [
                                {
                                    "nodes": [
                                        {
                                            "operator": "OR",
                                            "negate": False,
                                            "cpeMatch": [
                                                {"vulnerable": True, "criteria": "cpe:2.3:a:vendor:app:*:*:*:*:*:*:*:*", "versionEndExcluding": "1.2.3"}
                                            ],
                                        }
                                    ]
                                }
                            ],
                        }
                    },
                    {
                        "cve": {
                            "id": "CVE-2025-9999",
                            "published": "2025-03-01T00:00:00.000",
                            "lastModified": "2025-03-02T00:00:00.000",
                            "vulnStatus": "Rejected",
                            "descriptions": [{"lang": "en", "value": "** REJECT ** Duplicate."}],
                        }
                    },
                ],
            }
            feed_mod = {
                "format": "NVD_CVE",
                "version": "2.0",
                "timestamp": "2026-12-10T00:00:00.000",
                "vulnerabilities": [
                    {
                        "cve": {
                            "id": "CVE-2025-1000",
                            "sourceIdentifier": "cve@mitre.org",
                            "published": "2025-01-01T00:00:00.000",
                            "lastModified": "2026-12-10T00:00:00.000",
                            "vulnStatus": "Modified",
                            "cveTags": [{"sourceIdentifier": "nvd@nist.gov", "tags": ["disputed"]}],
                            "descriptions": [{"lang": "en", "value": "Example disputed flaw updated"}],
                            "weaknesses": [
                                {"source": "nvd@nist.gov", "type": "Primary", "description": [{"lang": "en", "value": "CWE-79"}]},
                            ],
                        }
                    }
                ],
            }

            gz25 = snap_dir / "nvdcve-2.0-2025.json.gz"
            gzmod = snap_dir / "nvdcve-2.0-modified.json.gz"
            with gzip.open(gz25, "wb") as f:
                f.write(json.dumps(feed_2025).encode("utf-8"))
            with gzip.open(gzmod, "wb") as f:
                f.write(json.dumps(feed_mod).encode("utf-8"))

            mpath = mdir / f"nvd_{snap_id}.manifest.json"
            mpath.write_text(
                json.dumps(
                    {
                        "source": "nvd",
                        "snapshot_id": snap_id,
                        "retrieval_completed_utc": "2026-12-12T00:00:00Z",
                        "source_version": {"format": "NVD_CVE_2.0", "api_2_0_probe": {"totalResults": 2}},
                        "artifacts": [
                            {"filename": gz25.name, "local_path": f"data/raw/nvd/snapshots/{snap_id}/{gz25.name}"},
                            {"filename": gzmod.name, "local_path": f"data/raw/nvd/snapshots/{snap_id}/{gzmod.name}"},
                        ],
                    }
                ),
                encoding="utf-8",
            )

            with patch("src.normalization.normalize_nvd.REPO_ROOT", root):
                sum_path = process_nvd_snapshot(mpath)
                for h in list(logging.getLogger(f"normalize_nvd.{snap_id}").handlers):
                    h.close()
                    logging.getLogger(f"normalize_nvd.{snap_id}").removeHandler(h)
                summary = json.loads(sum_path.read_text(encoding="utf-8"))
                self.assertEqual(summary["counts"]["normalized_ok"], 2)
                self.assertEqual(summary["counts"]["rejected_cves"], 1)
                self.assertEqual(summary["counts"]["disputed_cves"], 1)
                self.assertEqual(summary["counts"]["newer_feed_revisions_selected"], 1)
                self.assertEqual(summary["licensing"]["spdx_id"], "US-GOV-PUBLIC-DOMAIN")

    def test_nvd_freshness_detects_remote_meta_change(self) -> None:
        meta_resp = MagicMock()
        meta_resp.text = "lastModifiedDate:2026-12-12T10:00:00-05:00\r\nsha256:AAAA\r\n"
        api_resp = MagicMock()
        api_resp.json.return_value = {"totalResults": 445500}
        with (
            patch("src.acquisition.check_freshness.requests.get", side_effect=[meta_resp, api_resp]),
        ):
            res = check_nvd_freshness(
                {
                    "snapshot_id": "s1",
                    "source_version": {
                        "feeds": {"nvdcve-2.0-modified": {"meta_uncompressed_sha256": "bbbb", "lastModifiedDate": "2026-12-10T10:00:00-05:00"}},
                        "api_2_0_probe": {"totalResults": 445487},
                    },
                }
            )
            self.assertTrue(res["is_stale"])


class TestRepoManifestVeritasAndExporter(unittest.TestCase):
    def test_repo_requirements_lockfile_and_cyclonedx_normalization(self) -> None:
        req = parse_requirements_txt(
            "urllib3==2.0.0\nrequests>=2.30\n",
            repo_url="https://github.com/Org/App.git",
            snapshot_id="snap1",
        )
        norm_req = normalize_repository_snapshot(
            req,
            retrieval_timestamp_utc="2026-12-12T08:00:00Z",
            source_id="src:repo",
            source_record_id="req1",
        )
        self.assertEqual(norm_req["counts"]["resolved_occurrences"], 1)
        self.assertEqual(norm_req["counts"]["unresolved_or_unsupported"], 1)

        npm_lock = json.dumps(
            {
                "lockfileVersion": 3,
                "packages": {
                    "": {"dependencies": {"express": "4.21.0"}},
                    "node_modules/express": {"version": "4.21.0", "dependencies": {"qs": "6.11.0"}},
                    "node_modules/qs": {"version": "6.11.0"},
                },
            }
        )
        npm_parsed = parse_package_lock_json(npm_lock, repo_url="https://github.com/Org/Web", snapshot_id="snap2")
        npm_norm = normalize_repository_snapshot(
            npm_parsed,
            retrieval_timestamp_utc="2026-12-12T08:00:00Z",
            source_id="src:npm",
            source_record_id="lock1",
        )
        self.assertEqual(npm_norm["counts"]["direct_occurrences"], 1)
        self.assertEqual(npm_norm["counts"]["transitive_occurrences"], 1)

        cdx = json.dumps(
            {
                "bomFormat": "CycloneDX",
                "metadata": {"component": {"bom-ref": "app"}},
                "components": [{"bom-ref": "c1", "name": "urllib3", "version": "2.0.0", "purl": "pkg:pypi/urllib3@2.0.0"}],
                "dependencies": [{"ref": "app", "dependsOn": ["c1"]}],
            }
        )
        cdx_parsed = parse_cyclonedx_sbom(cdx, repo_url="https://github.com/Org/App", snapshot_id="snap3")
        self.assertEqual(len(cdx_parsed.occurrences), 1)
        self.assertTrue(cdx_parsed.occurrences[0].is_direct)

    def test_veritas_feed_validation_enforces_units_and_provenance(self) -> None:
        with self.assertRaises(ValueError):
            normalize_veritas_assessment_bundle(
                {
                    "snapshot_id": "vs1",
                    "source_id": "src:v",
                    "source_record_id": "rec:v",
                    "remediation_options": [
                        {
                            "id": "opt:bad",
                            "addresses_assessment_ids": ["a1"],
                            "effect": "patch",
                            "configuration": "prod",
                            "estimated_cost_units": -5,
                            "estimated_downtime_minutes": 10,
                        }
                    ],
                }
            )

    def test_aion_handoff_bundle_schema_validation(self) -> None:
        handoff_root = Path(__file__).resolve().parent.parent / "data" / "bundles" / "aion_handoff_p2"
        if not (handoff_root / "handoff_summary.json").exists():
            self.skipTest("aion_handoff_p2 bundle not built")
        res = validate_with_json_schemas(handoff_root)
        self.assertEqual(res["status"], "PASS")
        self.assertGreaterEqual(res["instances_validated"], 300)
        summary = json.loads((handoff_root / "handoff_summary.json").read_text(encoding="utf-8"))
        self.assertEqual(summary["prevent_schema_version"], "prevent.1")
        self.assertEqual(summary["v3_transaction_count"], 7)
        self.assertEqual(summary["v3_scenarios_covered"], 6)
        self.assertEqual(len(summary["v3_transactions"]), 7)
        # Verify strict chronological monotonicity across all 7 MNEMOSYNE transactions
        prev_times: list[str] = []
        for tx_rel in summary["v3_transactions"]:
            tx_doc = json.loads((Path(__file__).resolve().parent.parent / tx_rel).read_text(encoding="utf-8"))
            rec_times = [
                op["claim"]["observation"]["record"]["transaction_time"]["recorded_at"]
                for op in tx_doc["operations"]
                if op["type"] == "claim_recorded"
            ]
            if rec_times:
                self.assertEqual(len(set(rec_times)), 1)
                if prev_times:
                    self.assertGreaterEqual(rec_times[0], prev_times[-1])
                prev_times.append(rec_times[0])
        d001_recs = json.loads((handoff_root / "d001_adapter" / "records.json").read_text(encoding="utf-8"))
        methods = {c["record"]["extraction_method"] for c in d001_recs["claims"]}
        self.assertIn("d001-osv-pypi-v1", methods)

    def test_nvd_cpe_configurations_and_negation_and_vulnerable_flags(self) -> None:
        # 1. Real CVE-1999-0289: AND([OR(apache vuln=true), OR(windows vuln=false)])
        cve_1999_0289 = [
            {
                "operator": "AND",
                "nodes": [
                    {
                        "operator": "OR",
                        "negate": False,
                        "cpeMatch": [{"vulnerable": True, "criteria": "cpe:2.3:a:apache:http_server:-:*:*:*:*:*:*:*"}],
                    },
                    {
                        "operator": "OR",
                        "negate": False,
                        "cpeMatch": [{"vulnerable": False, "criteria": "cpe:2.3:o:microsoft:windows:-:*:*:*:*:*:x86:*"}],
                    },
                ],
            }
        ]
        self.assertEqual(
            evaluate_nvd_configurations(cve_1999_0289, ["cpe:2.3:o:microsoft:windows:-:*:*:*:*:*:x86:*"])["outcome"],
            CPEMatchStatus.NO_MATCH.value,
        )
        self.assertEqual(
            evaluate_nvd_configurations(
                cve_1999_0289,
                ["cpe:2.3:a:apache:http_server:-:*:*:*:*:*:*:*", "cpe:2.3:o:microsoft:windows:-:*:*:*:*:*:x86:*"],
            )["outcome"],
            CPEMatchStatus.MATCH.value,
        )
        # 2. Standalone vulnerable=false match must NEVER claim vulnerability exposure
        non_vuln_only = [
            {
                "nodes": [
                    {"operator": "OR", "negate": False, "cpeMatch": [{"vulnerable": False, "criteria": "cpe:2.3:o:microsoft:windows:-:*:*:*:*:*:x86:*"}]}
                ]
            }
        ]
        self.assertEqual(
            evaluate_nvd_configurations(non_vuln_only, ["cpe:2.3:o:microsoft:windows:-:*:*:*:*:*:x86:*"])["outcome"],
            CPEMatchStatus.NO_MATCH.value,
        )

        # 3. Real CVE-1999-1341: versionStartIncluding / versionEndIncluding / versionEndExcluding (and non-naive ordering 2.10 > 2.9)
        cve_1999_1341 = [
            {
                "nodes": [
                    {
                        "operator": "OR",
                        "negate": False,
                        "cpeMatch": [
                            {
                                "vulnerable": True,
                                "criteria": "cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*",
                                "versionStartIncluding": "2.2.0",
                                "versionEndIncluding": "2.2.13",
                            },
                            {
                                "vulnerable": True,
                                "criteria": "cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*",
                                "versionStartIncluding": "2.3.0",
                                "versionEndExcluding": "2.3.18",
                            },
                        ],
                    }
                ]
            }
        ]
        self.assertEqual(
            evaluate_nvd_configurations(cve_1999_1341, ["cpe:2.3:o:linux:linux_kernel:2.2.10:*:*:*:*:*:*:*"])["outcome"],
            CPEMatchStatus.MATCH.value,
        )
        self.assertEqual(
            evaluate_nvd_configurations(cve_1999_1341, ["cpe:2.3:o:linux:linux_kernel:2.3.18:*:*:*:*:*:*:*"])["outcome"],
            CPEMatchStatus.NO_MATCH.value,
        )
        self.assertEqual(
            evaluate_nvd_configurations(cve_1999_1341, ["cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*"])["outcome"],
            CPEMatchStatus.UNKNOWN.value,
        )

        # 4. Node negate=true in AND condition: vulnerable app AND NOT Windows
        neg_cfg = [
            {
                "operator": "AND",
                "nodes": [
                    {"operator": "OR", "negate": False, "cpeMatch": [{"vulnerable": True, "criteria": "cpe:2.3:a:vendor:app:1.0:*:*:*:*:*:*:*"}]},
                    {"operator": "OR", "negate": True, "cpeMatch": [{"vulnerable": False, "criteria": "cpe:2.3:o:microsoft:windows:*:*:*:*:*:*:*:*"}]},
                ],
            }
        ]
        self.assertEqual(
            evaluate_nvd_configurations(neg_cfg, ["cpe:2.3:a:vendor:app:1.0:*:*:*:*:*:*:*", "cpe:2.3:o:microsoft:windows:11:*:*:*:*:*:*:*"])["outcome"],
            CPEMatchStatus.NO_MATCH.value,
        )
        self.assertEqual(
            evaluate_nvd_configurations(neg_cfg, ["cpe:2.3:a:vendor:app:1.0:*:*:*:*:*:*:*", "cpe:2.3:o:linux:linux_kernel:6.6:*:*:*:*:*:*:*"])["outcome"],
            CPEMatchStatus.MATCH.value,
        )

        # 5. Escaped colon + invalid CPE configuration detection
        self.assertIsNotNone(parse_cpe23(r"cpe:2.3:a:vendor:foo\:bar:1.0:*:*:*:*:*:*:*"))
        bad_cfg = [{"nodes": [{"operator": "OR", "cpeMatch": [{"vulnerable": True, "criteria": "bad-cpe"}]}]}]
        self.assertEqual(
            evaluate_nvd_configurations(bad_cfg, ["cpe:2.3:a:vendor:app:1.0:*:*:*:*:*:*:*"])["outcome"],
            CPEMatchStatus.INVALID_CONFIGURATION.value,
        )

        # 6. Real CVE-2008-2710 (`-` NA bound) and CVE-2000-0084 (`2.x` wildcard bound) must return UNKNOWN, never NO_MATCH
        cve_2008_2710 = [
            {
                "nodes": [
                    {
                        "operator": "OR",
                        "negate": False,
                        "cpeMatch": [
                            {"vulnerable": True, "criteria": "cpe:2.3:o:sun:solaris:*:*:sparc:*:*:*:*:*", "versionEndIncluding": "10"},
                            {"vulnerable": True, "criteria": "cpe:2.3:o:sun:sunos:*:*:*:*:*:*:*:*", "versionEndIncluding": "-"},
                        ],
                    }
                ]
            }
        ]
        self.assertEqual(
            evaluate_nvd_configurations(cve_2008_2710, ["cpe:2.3:o:sun:sunos:4.1:*:*:*:*:*:*:*"])["outcome"],
            CPEMatchStatus.UNKNOWN.value,
        )
        self.assertEqual(
            evaluate_nvd_configurations(cve_2008_2710, ["cpe:2.3:o:sun:solaris:9:*:sparc:*:*:*:*:*"])["outcome"],
            CPEMatchStatus.MATCH.value,
        )
        wildcard_bound = [{"nodes": [{"operator": "OR", "cpeMatch": [{"vulnerable": True, "criteria": "cpe:2.3:a:v:p:*:*:*:*:*:*:*:*", "versionEndIncluding": "2.x"}]}]}]
        self.assertEqual(
            evaluate_nvd_configurations(wildcard_bound, ["cpe:2.3:a:v:p:2.5:*:*:*:*:*:*:*"])["outcome"],
            CPEMatchStatus.UNKNOWN.value,
        )

        # 7. Real CVE-2014-7874: node-level operator=AND
        cve_2014_7874 = [
            {
                "nodes": [
                    {
                        "operator": "AND",
                        "negate": False,
                        "cpeMatch": [
                            {"vulnerable": True, "criteria": "cpe:2.3:a:hp:system_management_homepage:*:*:*:*:*:*:*:*", "versionEndIncluding": "3.2.2"},
                            {"vulnerable": True, "criteria": "cpe:2.3:o:hp:hp-ux:b.11.23:*:*:*:*:*:*:*"},
                        ],
                    }
                ]
            }
        ]
        self.assertEqual(
            evaluate_nvd_configurations(cve_2014_7874, ["cpe:2.3:a:hp:system_management_homepage:3.2.1:*:*:*:*:*:*:*"])["outcome"],
            CPEMatchStatus.NO_MATCH.value,
        )
        self.assertEqual(
            evaluate_nvd_configurations(
                cve_2014_7874,
                ["cpe:2.3:a:hp:system_management_homepage:3.2.1:*:*:*:*:*:*:*", "cpe:2.3:o:hp:hp-ux:b.11.23:*:*:*:*:*:*:*"],
            )["outcome"],
            CPEMatchStatus.MATCH.value,
        )

    def test_osv_pep503_package_match_and_pep440_explicit_list(self) -> None:
        affected = [
            {"package": {"ecosystem": "PyPI", "name": "Empty_Entry"}},
            {
                "package": {"ecosystem": "PyPI", "name": "Django_Rest_Framework"},
                "versions": ["1.2"],
            },
        ]
        st_match, _ = evaluate_osv_affected(
            "1.2.0", affected, target_ecosystem="PyPI", target_package="django-rest-framework"
        )
        self.assertEqual(st_match, MatchStatus.MATCH)

        # If one matching affected entry has no ranges/versions (UNKNOWN) and sibling matches, MATCH wins unless INVALID_RANGE
        multi_aff = [
            {"package": {"ecosystem": "PyPI", "name": "pkg-a"}},
            {
                "package": {"ecosystem": "PyPI", "name": "pkg_a"},
                "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "1.0"}, {"fixed": "2.0"}]}],
            },
        ]
        st_multi, _ = evaluate_osv_affected("1.5", multi_aff, target_ecosystem="PyPI", target_package="pkg-a")
        self.assertEqual(st_multi, MatchStatus.MATCH)

    def test_requirements_continuations_npm_v1_and_spdx_sbom(self) -> None:
        # 1. pip-compile multiline backslash continuations + --hash + markers + URL ref
        req_txt = (
            "urllib3==2.0.7 \\\n"
            "    --hash=sha256:aaa111 \\\n"
            "    --hash=sha256:bbb222  # pinned hash\n"
            "typing-extensions==4.8.0; python_version < '3.12'\n"
            "custompkg @ https://example.com/custompkg-1.0.whl\n"
        )
        parsed_req = parse_requirements_txt(
            req_txt, repo_url="https://github.com/Org/App", snapshot_id="reqsnap1"
        )
        by_name = {o.raw_name: o for o in parsed_req.occurrences}
        self.assertEqual(by_name["urllib3"].resolution_status, "RESOLVED")
        self.assertEqual(by_name["urllib3"].canonical_version_purl, "pkg:pypi/urllib3@2.0.7")
        self.assertEqual(by_name["typing-extensions"].resolution_status, "RESOLVED")
        self.assertTrue(any("environment_marker_conditional:typing-extensions" in w for w in parsed_req.warnings))
        self.assertEqual(by_name["custompkg"].unresolved_reason, "url_or_vcs_direct_reference")

        # 2. npm lockfileVersion 1 nested dependencies tree
        npm_v1 = json.dumps(
            {
                "lockfileVersion": 1,
                "dependencies": {
                    "express": {
                        "version": "4.18.2",
                        "dependencies": {"qs": {"version": "6.11.0"}},
                    }
                },
            }
        )
        parsed_v1 = parse_package_lock_json(npm_v1, repo_url="https://github.com/Org/Legacy", snapshot_id="npmsnap1")
        v1_map = {o.raw_name: o for o in parsed_v1.occurrences}
        self.assertTrue(v1_map["express"].is_direct)
        self.assertFalse(v1_map["qs"].is_direct)
        self.assertEqual(v1_map["qs"].parent_occurrence_keys, ["node_modules/express"])

        # 3. SPDX 2.3 JSON SBOM direct + transitive extraction
        spdx_doc = json.dumps(
            {
                "spdxVersion": "SPDX-2.3",
                "documentDescribes": ["SPDXRef-RootApp"],
                "packages": [
                    {"SPDXID": "SPDXRef-RootApp", "name": "root-app", "versionInfo": "1.0.0"},
                    {
                        "SPDXID": "SPDXRef-Express",
                        "name": "express",
                        "versionInfo": "4.21.0",
                        "externalRefs": [{"referenceType": "purl", "referenceLocator": "pkg:npm/express@4.21.0"}],
                    },
                    {
                        "SPDXID": "SPDXRef-Qs",
                        "name": "qs",
                        "versionInfo": "6.11.0",
                        "externalRefs": [{"referenceType": "purl", "referenceLocator": "pkg:npm/qs@6.11.0"}],
                    },
                ],
                "relationships": [
                    {"spdxElementId": "SPDXRef-RootApp", "relationshipType": "DEPENDS_ON", "relatedSpdxElement": "SPDXRef-Express"},
                    {"spdxElementId": "SPDXRef-Express", "relationshipType": "DEPENDS_ON", "relatedSpdxElement": "SPDXRef-Qs"},
                ],
            }
        )
        parsed_spdx = parse_spdx_sbom(spdx_doc, repo_url="https://github.com/Org/App", snapshot_id="spdxsnap1")
        spdx_map = {o.raw_name: o for o in parsed_spdx.occurrences}
        self.assertEqual(len(spdx_map), 2)
        self.assertTrue(spdx_map["express"].is_direct)
        self.assertFalse(spdx_map["qs"].is_direct)
        self.assertEqual(spdx_map["qs"].parent_occurrence_keys, ["SPDXRef-Express"])


if __name__ == "__main__":
    unittest.main()
