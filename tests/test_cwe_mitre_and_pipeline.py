"""Automated tests for CWE, MITRE ATT&CK, OSV reconciliation/gating, cross-dataset mappings, and manifest checks."""

from __future__ import annotations

import json
import logging
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import MagicMock, patch

import orjson
import zstandard as zstd

from src.acquisition.check_freshness import check_cwe_freshness, check_mitre_freshness
from src.acquisition.common import sha256_file
from src.entity_resolution.cross_dataset_mappings import build_cross_dataset_mappings
from src.normalization.licensing import resolve_cwe_license, resolve_mitre_attack_license
from src.normalization.normalize_cwe import normalize_cwe_element
from src.normalization.normalize_mitre import normalize_stix_object
from src.normalization.normalize_osv import normalize_osv_record
from src.parsers.cwe_parser import parse_cwe_catalog_zip
from src.parsers.mitre_parser import iter_mitre_stix_bundles
from src.parsers.osv_parser import iter_osv_zip_records, parse_osv_json
from src.validation.reconcile_osv import reconcile_and_gate_osv
from src.validation.verify_manifest import verify_manifest_artifacts


def _write_zst_jsonl(path: Path, records: list[dict]) -> None:
    cctx = zstd.ZstdCompressor(level=3)
    with path.open("wb") as f, cctx.stream_writer(f) as w:
        for rec in records:
            w.write(orjson.dumps(rec) + b"\n")


class TestCWECatalogPipeline(unittest.TestCase):
    def test_parse_and_normalize_weakness_grouping_view_and_quarantine(self) -> None:
        xml_body = """<?xml version="1.0" encoding="UTF-8"?>
<Weakness_Catalog xmlns="http://cwe.mitre.org/cwe-8" Name="CWE" Version="5.0" Date="2026-10-28">
  <Weaknesses>
    <Weakness ID="79" Name="Improper Neutralization of Input During Web Page Generation" Abstraction="Base" Structure="Simple" Status="Incomplete">
      <Description>Cross-site scripting weakness.</Description>
      <Related_Weaknesses>
        <Related_Weakness Nature="ChildOf" CWE_ID="74" View_ID="1000" Ordinal="Primary"/>
      </Related_Weaknesses>
      <Mapping_Notes>
        <Usage>Allowed</Usage>
        <Rationale>Frequently observed.</Rationale>
      </Mapping_Notes>
      <Observed_Examples>
        <Observed_Example>
          <Reference>CVE-2024-0001</Reference>
          <Description>Example XSS CVE</Description>
          <Link>https://cve.example/CVE-2024-0001</Link>
        </Observed_Example>
      </Observed_Examples>
      <Related_Attack_Patterns>
        <Related_Attack_Pattern CAPEC_ID="63"/>
      </Related_Attack_Patterns>
    </Weakness>
    <Weakness ID="999999" Name="Broken Weakness Without Abstraction" Status="Draft"/>
  </Weaknesses>
  <Groupings>
    <Grouping ID="1008" Name="Architectural Concepts" Status="Stable">
      <Summary>Architectural grouping.</Summary>
      <Relationships>
        <Has_Member CWE_ID="79" View_ID="1000"/>
      </Relationships>
    </Grouping>
  </Groupings>
  <Views>
    <View ID="1000" Name="Research Concepts" Type="Graph" Status="Stable">
      <Objective>Research view.</Objective>
    </View>
  </Views>
  <External_References/>
</Weakness_Catalog>
"""
        with tempfile.TemporaryDirectory() as tmp:
            zpath = Path(tmp) / "cwec_latest.xml.zip"
            with zipfile.ZipFile(zpath, "w") as zf:
                zf.writestr("cwec_v5.0.xml", xml_body.encode("utf-8"))

            meta, ext_refs, elems_iter = parse_cwe_catalog_zip(zpath)
            self.assertEqual(meta["catalog_version"], "5.0")
            elems = list(elems_iter)
            self.assertEqual(len(elems), 4)

            lic = resolve_cwe_license()
            norm_records = {}
            quarantined = []
            for raw_el in elems:
                norm, quar = normalize_cwe_element(
                    raw_el, ext_refs, "snap_cwe", "2026-12-12T07:16:40Z", lic
                )
                if quar is not None:
                    quarantined.append(quar)
                elif norm is not None:
                    norm_records[norm["cwe_id"]] = norm

            self.assertEqual(len(quarantined), 1)
            self.assertEqual(quarantined[0]["raw_id"], "999999")
            self.assertIn("missing_weakness_abstraction", quarantined[0]["quarantine_reasons"])

            cwe79 = norm_records["CWE-79"]
            self.assertEqual(cwe79["parent_cwe_ids"], ["CWE-74"])
            self.assertEqual(cwe79["related_attack_patterns_capec"], ["CAPEC-63"])
            self.assertEqual(cwe79["observed_examples"][0]["reference"], "CVE-2024-0001")
            self.assertEqual(cwe79["contract"]["source_dataset"], "cwe")
            self.assertEqual(norm_records["CWE-1008"]["record_kind"], "grouping")
            self.assertEqual(norm_records["CWE-1000"]["record_kind"], "view")


class TestMITREAttackPipeline(unittest.TestCase):
    def test_parse_normalize_preserves_status_and_quarantines_bad_relationship(self) -> None:
        bundle = {
            "type": "bundle",
            "id": "bundle--test",
            "objects": [
                {
                    "type": "attack-pattern",
                    "id": "attack-pattern--1",
                    "name": "Command and Scripting Interpreter",
                    "created": "2020-01-01T00:00:00.000Z",
                    "modified": "2025-01-01T00:00:00.000Z",
                    "external_references": [
                        {
                            "source_name": "mitre-attack",
                            "external_id": "T1059",
                            "url": "https://attack.mitre.org/techniques/T1059",
                        },
                        {"source_name": "capec", "external_id": "CAPEC-63"},
                    ],
                },
                {
                    "type": "attack-pattern",
                    "id": "attack-pattern--2",
                    "name": "Deprecated Technique",
                    "x_mitre_deprecated": True,
                },
                {
                    "type": "relationship",
                    "id": "relationship--bad",
                    "relationship_type": "uses",
                },
            ],
        }
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bpath = root / "enterprise-attack.json"
            bpath.write_bytes(orjson.dumps(bundle))
            pinned = [
                {
                    "domain": "enterprise-attack",
                    "collection_id": "col-1",
                    "version": "20.1",
                    "filename": "enterprise-attack.json",
                    "local_path": "enterprise-attack.json",
                }
            ]
            lic = resolve_mitre_attack_license()
            objs = list(iter_mitre_stix_bundles(pinned, root))
            self.assertEqual(len(objs), 3)

            norms = []
            quars = []
            for raw in objs:
                n, q = normalize_stix_object(
                    raw, "snap_mitre", "a" * 40, "2026-12-12T07:25:02Z", lic
                )
                if q:
                    quars.append(q)
                if n:
                    norms.append(n)

            self.assertEqual(len(quars), 1)
            self.assertIn("incomplete_stix_relationship", quars[0]["quarantine_reasons"])
            self.assertEqual(norms[0]["attack_id"], "T1059")
            self.assertEqual(norms[0]["capec_ids"], ["CAPEC-63"])
            self.assertEqual(norms[0]["status"], "active")
            self.assertEqual(norms[1]["status"], "deprecated")
            self.assertTrue(norms[1]["is_deprecated"])


class TestCrossDatasetAndOSVReconciliation(unittest.TestCase):
    def test_cross_dataset_mappings_explicit_only_no_invented_attack_edges(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            osv_dir = t / "osv"
            cwe_dir = t / "cwe"
            mitre_dir = t / "mitre"
            out_dir = t / "out"
            for d in (osv_dir, cwe_dir, mitre_dir):
                d.mkdir(parents=True)

            (osv_dir / "summary.json").write_text(json.dumps({"snapshot_id": "s1"}), encoding="utf-8")
            (cwe_dir / "summary.json").write_text(json.dumps({"snapshot_id": "s2"}), encoding="utf-8")
            (mitre_dir / "summary.json").write_text(json.dumps({"snapshot_id": "s3"}), encoding="utf-8")

            _write_zst_jsonl(
                cwe_dir / "records.jsonl.zst",
                [
                    {
                        "cwe_id": "CWE-79",
                        "record_kind": "weakness",
                        "name": "XSS",
                        "status": "Incomplete",
                        "abstraction": "Base",
                        "mapping_notes": {"usage": "Allowed"},
                        "observed_examples": [{"reference": "CVE-2024-0001", "link": "https://example"}],
                        "related_attack_patterns_capec": ["CAPEC-63"],
                        "contract": {"original_record_hash": "h_cwe79"},
                    }
                ],
            )
            _write_zst_jsonl(
                mitre_dir / "records.jsonl.zst",
                [
                    {
                        "domain": "enterprise-attack",
                        "stix_id": "attack-pattern--1",
                        "attack_id": "T1059",
                        "name": "Scripting",
                        "status": "active",
                        "capec_ids": ["CAPEC-63"],
                        "contract": {"original_record_hash": "h_t1059"},
                    }
                ],
            )
            _write_zst_jsonl(
                osv_dir / "records.jsonl.zst",
                [
                    {
                        "source_record_id": "GHSA-1111-2222-3333",
                        "id_kind": "GHSA",
                        "identifiers": {"cves": ["CVE-2024-0001"]},
                        "database_specific": {"cwe_ids": ["CWE-79"]},
                        "contract": {"original_record_hash": "h_osv1"},
                    }
                ],
            )

            build_cross_dataset_mappings(osv_dir, cwe_dir, mitre_dir, run_id="test", out_dir=out_dir)
            for h in list(logging.getLogger("cross_dataset.test").handlers):
                h.close()
                logging.getLogger("cross_dataset.test").removeHandler(h)
            summary = json.loads((out_dir / "cross_dataset_summary.json").read_text(encoding="utf-8"))
            self.assertEqual(summary["totals"]["osv_to_cwe_explicit_edges"], 1)
            self.assertEqual(summary["totals"]["cwe_observed_example_to_osv_edges"], 1)
            self.assertEqual(summary["totals"]["cwe_to_attack_via_capec_edges"], 1)
            self.assertEqual(summary["totals"]["osv_to_mitre_attack_direct_edges"], 0)
            # Direct OSV -> ATT&CK links must never be invented
            self.assertFalse((out_dir / "osv_to_attack.jsonl").exists())

    def test_reconcile_osv_skew_and_redistribution_gating(self) -> None:
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
            root = Path(tmp)
            snap_id = "20261211T000000Z"
            snap_dir = root / "data" / "raw" / "osv" / "snapshots" / snap_id
            norm_dir = root / "data" / "normalized" / "osv" / snap_id
            quar_dir = root / "data" / "quarantine" / "osv" / snap_id
            logs_dir = root / "reports" / "logs"
            manifest_dir = root / "manifests"
            for d in (snap_dir, norm_dir, quar_dir, logs_dir, manifest_dir):
                d.mkdir(parents=True)

            ghsa_doc = {
                "schema_version": "1.9.0",
                "id": "GHSA-aaaa-bbbb-cccc",
                "modified": "2026-12-10T00:00:00Z",
                "aliases": ["CVE-2026-1000"],
            }
            cga_doc = {
                "schema_version": "1.9.3",
                "id": "CGA-1111-2222-3333",
                "modified": "2026-12-10T00:00:00Z",
            }
            zpath = snap_dir / "all.zip"
            with zipfile.ZipFile(zpath, "w") as zf:
                zf.writestr("GHSA-aaaa-bbbb-cccc.json", json.dumps(ghsa_doc))
                zf.writestr("CGA-1111-2222-3333.json", json.dumps(cga_doc))

            csv_path = snap_dir / "modified_id.csv"
            csv_path.write_text(
                "2026-12-11T00:00:00Z,PyPI/PYSEC-2026-SKEW\n"
                "2026-12-10T00:00:00Z,npm/GHSA-aaaa-bbbb-cccc\n"
                "2026-12-10T00:00:00Z,Chainguard/CGA-1111-2222-3333\n",
                encoding="utf-8",
            )

            norm_records = []
            for raw in iter_osv_zip_records(zpath):
                doc, _ = parse_osv_json(raw.raw_bytes)
                assert doc is not None
                n, q, _ = normalize_osv_record(raw, doc, snap_id, "gen1", "2026-12-11T00:00:00Z")
                assert q is None and n is not None
                norm_records.append(n)
            _write_zst_jsonl(norm_dir / "records.jsonl.zst", norm_records)

            manifest_path = manifest_dir / f"osv_{snap_id}.manifest.json"
            manifest_path.write_text(
                json.dumps(
                    {
                        "snapshot_id": snap_id,
                        "snapshot_dir": f"data/raw/osv/snapshots/{snap_id}",
                        "retrieval_completed_utc": "2026-12-11T00:00:00Z",
                        "source_version": {"all_zip_x_goog_generation": "gen1"},
                        "artifacts": [
                            {
                                "filename": "all.zip",
                                "local_path": f"data/raw/osv/snapshots/{snap_id}/all.zip",
                                "size_bytes": zpath.stat().st_size,
                                "sha256": sha256_file(zpath),
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )

            with patch("src.validation.reconcile_osv.REPO_ROOT", root), patch(
                "src.validation.verify_manifest.REPO_ROOT", root
            ):
                rep_path = reconcile_and_gate_osv(manifest_path, upgrade_contract=False)
                for h in list(logging.getLogger(f"reconcile_osv.{snap_id}").handlers):
                    h.close()
                    logging.getLogger(f"reconcile_osv.{snap_id}").removeHandler(h)
                rep = json.loads(rep_path.read_text(encoding="utf-8"))
                self.assertEqual(rep["archive_vs_index"]["in_csv_not_in_zip_unresolved_skew"], 1)
                self.assertEqual(
                    rep["licensing_and_redistribution"]["redistribution_counts"]["included_permissive_and_attribution"],
                    1,
                )
                self.assertEqual(
                    rep["licensing_and_redistribution"]["redistribution_counts"]["excluded:CC-BY-NC-ND-4.0"],
                    1,
                )

                skew_lines = (quar_dir / "unresolved_index_skew.jsonl").read_text(encoding="utf-8").splitlines()
                self.assertEqual(len(skew_lines), 1)
                self.assertEqual(json.loads(skew_lines[0])["source_record_id"], "PYSEC-2026-SKEW")

                chk = verify_manifest_artifacts("osv", manifest_path, test_zip_crc=True)
                self.assertEqual(chk["status"], "PASS")


class TestSnapshotComparisonAndDuplicateHandling(unittest.TestCase):
    def test_freshness_snapshot_comparison_detects_stale_cwe_and_mitre(self) -> None:
        head_resp = MagicMock()
        head_resp.headers = {
            "ETag": '"new-etag"',
            "Last-Modified": "Wed, 28 Oct 2026 00:00:00 GMT",
            "Content-Length": "999999",
        }
        with patch("src.acquisition.check_freshness.requests.head", return_value=head_resp):
            res = check_cwe_freshness(
                {
                    "snapshot_id": "20261212T071640Z",
                    "source_version": {
                        "http_etag": '"old-etag"',
                        "http_last_modified": "Tue, 27 Oct 2026 19:46:06 GMT",
                        "zip_size_bytes": 2119263,
                    },
                }
            )
            self.assertTrue(res["is_stale"])

        get_resp = MagicMock()
        get_resp.json.return_value = {
            "collections": [
                {"id": "x-mitre-collection--1", "name": "Enterprise", "versions": [{"version": "21.0"}]}
            ]
        }
        with patch("src.acquisition.check_freshness.requests.get", return_value=get_resp):
            res_m = check_mitre_freshness(
                {
                    "snapshot_id": "20261212T072502Z",
                    "source_version": {"domain_versions": {"x-mitre-collection--1": "20.1"}},
                }
            )
            self.assertTrue(res_m["is_stale"])
            self.assertEqual(
                res_m["version_differences"]["x-mitre-collection--1"]["remote_latest_version"],
                "21.0",
            )


if __name__ == "__main__":
    unittest.main()
