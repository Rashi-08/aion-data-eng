"""Unit tests for shared normalization rules, OSV licensing, and common provenance contract."""

from __future__ import annotations

import unittest

from src.normalization.common_contract import build_provenance_envelope, validate_provenance_envelope
from src.normalization.licensing import (
    resolve_cwe_license,
    resolve_mitre_attack_license,
    resolve_osv_record_license,
)
from src.normalization.rules import (
    derive_status_flags,
    extract_cves_and_ghsas,
    normalize_ecosystem,
    normalize_identifier,
    normalize_references,
    normalize_timestamp_utc,
)


class TestNormalizationRules(unittest.TestCase):
    def test_timestamp_normalization_preserves_original_when_changed(self) -> None:
        norm, orig, warn = normalize_timestamp_utc("2025-04-29T20:27:14+02:00")
        self.assertEqual(norm, "2025-04-29T18:27:14Z")
        self.assertEqual(orig, "2025-04-29T20:27:14+02:00")
        self.assertIsNone(warn)

    def test_timestamp_missing_timezone_flagged_not_guessed(self) -> None:
        norm, orig, warn = normalize_timestamp_utc("2025-04-29T20:27:14")
        self.assertIsNone(norm)
        self.assertEqual(orig, "2025-04-29T20:27:14")
        self.assertEqual(warn, "timestamp_missing_timezone")

    def test_identifier_normalization_casing(self) -> None:
        norm_cve, orig_cve, kind_cve = normalize_identifier("cve-2024-12345")
        self.assertEqual((norm_cve, orig_cve, kind_cve), ("CVE-2024-12345", "cve-2024-12345", "CVE"))

        norm_ghsa, orig_ghsa, kind_ghsa = normalize_identifier("ghsa-ABCD-1234-ef56")
        self.assertEqual((norm_ghsa, orig_ghsa, kind_ghsa), ("GHSA-abcd-1234-ef56", "ghsa-ABCD-1234-ef56", "GHSA"))

    def test_ecosystem_qualifier_split_preserves_original(self) -> None:
        res = normalize_ecosystem("Alpine:v3.17")
        self.assertEqual(res["original"], "Alpine:v3.17")
        self.assertEqual(res["normalized"], "Alpine")
        self.assertEqual(res["qualifier"], "v3.17")
        self.assertTrue(res["was_transformed"])

        res2 = normalize_ecosystem("pypi")
        self.assertEqual(res2["normalized"], "PyPI")
        self.assertEqual(res2["original"], "pypi")

    def test_malformed_reference_flagged_not_dropped(self) -> None:
        refs, bad = normalize_references(
            [{"type": "PACKAGE", "url": "ps://github.com/example/repo"}, {"type": "WEB", "url": " https://a.b/c "}]
        )
        self.assertEqual(bad, 1)
        self.assertEqual(len(refs), 2)
        self.assertFalse(refs[0]["valid_http_url"])
        self.assertTrue(refs[1]["valid_http_url"])
        self.assertEqual(refs[1]["original_url"], " https://a.b/c ")

    def test_withdrawn_and_disputed_flags(self) -> None:
        st = derive_status_flags({"withdrawn": "2024-01-01T00:00:00Z", "summary": "** DISPUTED ** Example"})
        self.assertEqual(st["status"], "withdrawn")
        self.assertTrue(st["is_withdrawn"])
        self.assertTrue(st["mentions_disputed_marker"])

    def test_extract_cves_and_ghsas_keeps_related_and_upstream_separate(self) -> None:
        bundle = extract_cves_and_ghsas(
            "PYSEC-2024-1",
            ["CVE-2024-0001", "GHSA-1111-2222-3333"],
            ["CVE-2024-9999"],
            ["CVE-2024-8888"],
        )
        self.assertEqual(bundle["cves"], ["CVE-2024-0001"])
        self.assertEqual(bundle["ghsas"], ["GHSA-1111-2222-3333"])
        self.assertEqual(bundle["related_cves"], ["CVE-2024-9999"])
        self.assertEqual(bundle["upstream_cves"], ["CVE-2024-8888"])


class TestLicensingAndCommonContract(unittest.TestCase):
    def test_chainguard_flagged_non_commercial_and_excluded_from_redistribution(self) -> None:
        lic = resolve_osv_record_license("CGA-xxxx-yyyy-zzzz", "[ROOT]")
        self.assertEqual(lic["spdx_id"], "CC-BY-NC-ND-4.0")
        self.assertFalse(lic["commercial_use_allowed"])
        self.assertTrue(lic["no_derivatives"])
        self.assertTrue(lic["internal_processing_permitted"])
        self.assertFalse(lic["redistribution_eligible"])

    def test_osv_embedded_ghsa_record_preserves_cc_by_4(self) -> None:
        lic = resolve_osv_record_license("GHSA-aaaa-bbbb-cccc", "[ROOT]")
        self.assertEqual(lic["spdx_id"], "CC-BY-4.0")
        self.assertTrue(lic["redistribution_eligible"])
        self.assertTrue(lic["attribution_required"])

    def test_unknown_prefix_never_invented_and_blocked_from_redistribution(self) -> None:
        lic = resolve_osv_record_license("UNKNOWN-2026-1", "SomeUnknownEco")
        self.assertEqual(lic["spdx_id"], "UNVERIFIED")
        self.assertEqual(lic["license_status"], "unclear_or_unverified")
        self.assertTrue(lic["internal_processing_permitted"])
        self.assertFalse(lic["redistribution_eligible"])

    def test_cwe_and_mitre_licenses_and_common_contract(self) -> None:
        cwe_lic = resolve_cwe_license("4.16")
        self.assertEqual(cwe_lic["spdx_id"], "MITRE-CWE-TOU")
        self.assertTrue(cwe_lic["redistribution_eligible"])

        mitre_lic = resolve_mitre_attack_license("16.1")
        self.assertEqual(mitre_lic["spdx_id"], "MITRE-ATTACK-TOU")
        self.assertTrue(mitre_lic["redistribution_eligible"])

        env = build_provenance_envelope(
            source_dataset="cwe",
            original_source_id="CWE-79",
            normalized_source_id="CWE-79",
            source_release_or_snapshot="4.16",
            retrieval_timestamp_utc="2026-12-12T07:00:00Z",
            original_record_hash="a" * 64,
            licensing=cwe_lic,
            original_source_reference="https://cwe.mitre.org/data/definitions/79.html",
            validation_outcome="VALID",
        )
        self.assertEqual(validate_provenance_envelope(env), [])


if __name__ == "__main__":
    unittest.main()
