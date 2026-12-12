"""Focused tests for OSV version-range evaluation (R01) avoiding naive string comparison."""

from __future__ import annotations

import unittest

from src.normalization.version_ranges import (
    MatchStatus,
    evaluate_osv_affected,
    evaluate_osv_range,
)


class TestOSVVersionRanges(unittest.TestCase):
    def test_non_naive_numeric_version_ordering(self) -> None:
        # "2.10.0" > "2.9.0" even though lexicographically "2.10.0" < "2.9.0"
        rng = {"type": "SEMVER", "events": [{"introduced": "2.0.0"}, {"fixed": "2.9.0"}]}
        st_210, _ = evaluate_osv_range("2.10.0", rng, ecosystem="npm")
        st_28, _ = evaluate_osv_range("2.8.0", rng, ecosystem="npm")
        self.assertEqual(st_210, MatchStatus.NO_MATCH)
        self.assertEqual(st_28, MatchStatus.MATCH)

        # Same check for PyPI PEP 440 ("2.10" vs "2.9")
        py_rng = {"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.9"}]}
        st_py_210, _ = evaluate_osv_range("2.10", py_rng, ecosystem="PyPI")
        st_py_28, _ = evaluate_osv_range("2.8", py_rng, ecosystem="PyPI")
        self.assertEqual(st_py_210, MatchStatus.NO_MATCH)
        self.assertEqual(st_py_28, MatchStatus.MATCH)

    def test_semver_prerelease_and_fixed_boundary(self) -> None:
        rng = {"type": "SEMVER", "events": [{"introduced": "1.0.0"}, {"fixed": "1.2.0"}]}
        self.assertEqual(evaluate_osv_range("1.2.0", rng, "npm")[0], MatchStatus.NO_MATCH)
        self.assertEqual(evaluate_osv_range("1.2.0-rc.1", rng, "npm")[0], MatchStatus.MATCH)
        self.assertEqual(evaluate_osv_range("1.0.0-alpha.1", rng, "npm")[0], MatchStatus.NO_MATCH)

    def test_last_affected_is_inclusive_and_open_ended_matches_above(self) -> None:
        rng_last = {"type": "SEMVER", "events": [{"introduced": "0"}, {"last_affected": "1.5.0"}]}
        self.assertEqual(evaluate_osv_range("1.5.0", rng_last, "npm")[0], MatchStatus.MATCH)
        self.assertEqual(evaluate_osv_range("1.5.1", rng_last, "npm")[0], MatchStatus.NO_MATCH)

        rng_open = {"type": "SEMVER", "events": [{"introduced": "0"}]}
        self.assertEqual(evaluate_osv_range("99.0.0", rng_open, "npm")[0], MatchStatus.MATCH)

    def test_explicit_versions_and_missing_or_unparseable_never_no_match(self) -> None:
        aff_explicit = [
            {
                "package": {"ecosystem": "RubyGems", "name": "sprout"},
                "versions": ["0.7.246"],
            }
        ]
        self.assertEqual(evaluate_osv_affected("0.7.246", aff_explicit)[0], MatchStatus.MATCH)
        self.assertEqual(evaluate_osv_affected("0.7.247", aff_explicit)[0], MatchStatus.NO_MATCH)
        self.assertEqual(evaluate_osv_affected(None, aff_explicit)[0], MatchStatus.UNKNOWN)
        self.assertEqual(evaluate_osv_affected("1.0.0", [])[0], MatchStatus.UNKNOWN)

        # Unparseable candidate version -> UNKNOWN (never NO_MATCH)
        rng = {"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.2.0"}]}
        self.assertEqual(evaluate_osv_range("custom-vendor-build", rng, "npm")[0], MatchStatus.UNKNOWN)

    def test_git_and_complex_ecosystem_return_unsupported_range(self) -> None:
        git_rng = {"type": "GIT", "repo": "https://example.com/repo.git", "events": [{"introduced": "abc123"}]}
        self.assertEqual(evaluate_osv_range("1.2.3", git_rng)[0], MatchStatus.UNSUPPORTED_RANGE)

        deb_rng = {"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.4.55-r0"}]}
        self.assertEqual(evaluate_osv_range("2.4.54-r1", deb_rng, "Alpine:v3.17")[0], MatchStatus.UNSUPPORTED_RANGE)

    def test_malformed_ranges_return_invalid_range(self) -> None:
        self.assertEqual(evaluate_osv_range("1.0.0", {"type": "SEMVER", "events": []})[0], MatchStatus.INVALID_RANGE)
        self.assertEqual(
            evaluate_osv_range("1.0.0", {"type": "SEMVER", "events": [{"fixed": "1.2.0"}]})[0],
            MatchStatus.INVALID_RANGE,
        )
        self.assertEqual(
            evaluate_osv_range("1.0.0", {"type": "SEMVER", "events": [{"introduced": "0", "fixed": "1.0.0"}]})[0],
            MatchStatus.INVALID_RANGE,
        )


if __name__ == "__main__":
    unittest.main()
