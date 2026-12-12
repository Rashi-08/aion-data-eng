"""Unit tests for OSV parsing, normalization, provenance contract, and quarantine."""

from __future__ import annotations

import json
import tempfile
import unittest
import zipfile
from pathlib import Path

from src.normalization.normalize_osv import normalize_osv_record, process_osv_snapshot
from src.parsers.osv_parser import RawOSVRecord, iter_osv_zip_records, parse_osv_json
from src.validation.validate_outputs import count_and_validate_zst_jsonl


class TestOSVParsingAndNormalization(unittest.TestCase):
    def test_iter_osv_zip_records_and_preserve_ghsa_aliases_and_upstream(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            zpath = Path(tmp) / "all.zip"
            sample_cga = {
                "schema_version": "1.9.3",
                "id": "CGA-2222-3fqf-h4px",
                "published": "2026-12-05T13:19:48Z",
                "modified": "2026-12-10T19:45:07.728440719Z",
                "upstream": ["CVE-2026-139601", "GHSA-qjj8-q797-cw6h"],
                "affected": [
                    {
                        "package": {"name": "linux-microvm", "ecosystem": "Chainguard"},
                        "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}],
                    }
                ],
            }
            sample_ghsa_in_osv = {
                "schema_version": "1.9.0",
                "id": "GHSA-2223-f22x-24cq",
                "published": "2026-08-20T18:44:17Z",
                "modified": "2026-08-27T04:10:43.089917341Z",
                "aliases": ["CVE-2026-79773"],
                "affected": [{"package": {"name": "winter/storm", "ecosystem": "Packagist"}}],
            }
            with zipfile.ZipFile(zpath, "w") as zf:
                zf.writestr("CGA-2222-3fqf-h4px.json", json.dumps(sample_cga))
                zf.writestr("GHSA-2223-f22x-24cq.json", json.dumps(sample_ghsa_in_osv))

            recs = list(iter_osv_zip_records(zpath))
            self.assertEqual(len(recs), 2)

            by_id = {}
            for rec in recs:
                doc, err = parse_osv_json(rec.raw_bytes)
                self.assertIsNone(err)
                assert doc is not None
                norm, quar, _ = normalize_osv_record(
                    rec, doc, "snap_test", "12345", retrieval_timestamp_utc="2026-12-12T07:00:00Z"
                )
                self.assertIsNone(quar)
                assert norm is not None
                by_id[norm["source_record_id"]] = norm

            cga = by_id["CGA-2222-3fqf-h4px"]
            self.assertEqual(cga["identifiers"]["upstream_cves"], ["CVE-2026-139601"])
            self.assertEqual(cga["identifiers"]["upstream_ghsas"], ["GHSA-qjj8-q797-cw6h"])
            self.assertEqual(cga["identifiers"]["cves"], [])
            self.assertEqual(cga["licensing"]["spdx_id"], "CC-BY-NC-ND-4.0")
            self.assertFalse(cga["licensing"]["redistribution_eligible"])
            self.assertEqual(cga["modified_original"], "2026-12-10T19:45:07.728440719Z")
            self.assertEqual(cga["contract"]["source_dataset"], "osv")

            ghsa_osv = by_id["GHSA-2223-f22x-24cq"]
            self.assertEqual(ghsa_osv["identifiers"]["cves"], ["CVE-2026-79773"])
            self.assertEqual(ghsa_osv["identifiers"]["ghsas"], ["GHSA-2223-f22x-24cq"])
            self.assertEqual(ghsa_osv["licensing"]["spdx_id"], "CC-BY-4.0")
            self.assertTrue(ghsa_osv["licensing"]["redistribution_eligible"])

    def test_osv_missing_modified_and_filename_mismatch_quarantined(self) -> None:
        raw_rec = RawOSVRecord(
            zip_member_path="PYSEC-2024-1.json",
            zip_ecosystem_dir="[ROOT]",
            zip_crc32=123,
            raw_bytes=b"{}",
            raw_sha256="b" * 64,
        )
        norm, quar, _ = normalize_osv_record(raw_rec, {"id": "PYSEC-9999-1"}, "snap", "1")
        self.assertIsNone(norm)
        self.assertIsNotNone(quar)
        assert quar is not None
        self.assertIn("missing_modified_timestamp", quar["quarantine_reasons"])
        self.assertIn("filename_id_mismatch", quar["quarantine_reasons"])


if __name__ == "__main__":
    unittest.main()
