"""Source and record-level licensing, attribution, and redistribution eligibility helpers."""

from __future__ import annotations

import json
from functools import lru_cache
from typing import Any

from src.acquisition.common import REPO_ROOT


@lru_cache(maxsize=1)
def load_license_registry() -> dict[str, Any]:
    path = REPO_ROOT / "config" / "licenses.json"
    with path.open("r", encoding="utf-8") as f:
        return json.load(f)


def resolve_osv_record_license(record_id: str, zip_ecosystem_dir: str = "[ROOT]") -> dict[str, Any]:
    """Resolve OSV record license conservatively using documented ecosystem/ID prefix rules.

    Explicitly separates internal_processing_permitted from redistribution_eligible,
    and never invents a license when prefix/ecosystem is unmapped.
    """
    reg = load_license_registry()
    eco_overrides = reg.get("osv_ecosystem_dir_overrides", {})
    prefix_map = reg.get("osv_id_prefix_licenses", {})

    info: dict[str, Any] | None = None
    status = "unclear_or_unverified"

    if zip_ecosystem_dir in eco_overrides:
        info = eco_overrides[zip_ecosystem_dir]
        status = "mapped_by_ecosystem_dir"
    else:
        for prefix in sorted(prefix_map.keys(), key=len, reverse=True):
            if record_id.startswith(prefix):
                info = prefix_map[prefix]
                status = "mapped_by_id_prefix"
                break

    if info is None:
        return {
            "spdx_id": "UNVERIFIED",
            "upstream_source": f"unmapped_prefix_in_{zip_ecosystem_dir}",
            "license_status": "unclear_or_unverified",
            "attribution_required": None,
            "commercial_use_allowed": None,
            "share_alike_required": None,
            "no_derivatives": None,
            "internal_processing_permitted": True,
            "redistribution_eligible": False,
            "redistribution_restriction_reason": "unverified_upstream_license",
            "source_url": "https://google.github.io/osv.dev/data/",
            "warning": "No explicit license mapping verified for this ID prefix / ecosystem directory.",
        }

    spdx_id = info["spdx_id"]
    commercial = info.get("commercial_use_allowed", True)
    no_deriv = info.get("no_derivatives", False)
    share_alike = info.get("share_alike_required", False)

    # CC-BY-NC-ND-4.0 / commercial scanner restriction blocks general normalized bundle redistribution.
    if no_deriv or commercial is False:
        redist_eligible = False
        restriction_reason = "non_commercial_and_or_no_derivatives"
    elif share_alike:
        redist_eligible = True
        restriction_reason = "share_alike_required_CC-BY-SA-4.0"
    else:
        redist_eligible = True
        restriction_reason = "none" if not info.get("attribution_required", True) else "attribution_required"

    return {
        "spdx_id": spdx_id,
        "upstream_source": info["upstream_source"],
        "license_status": status,
        "attribution_required": info.get("attribution_required", True),
        "commercial_use_allowed": commercial,
        "share_alike_required": share_alike,
        "no_derivatives": no_deriv,
        "internal_processing_permitted": True,
        "redistribution_eligible": redist_eligible,
        "redistribution_restriction_reason": restriction_reason,
        "source_url": info.get("reference_url", "https://google.github.io/osv.dev/data/"),
        "warning": info.get("warning"),
    }


def resolve_cwe_license(cwe_version: str | None = None) -> dict[str, Any]:
    """Return official MITRE CWE Terms of Use licensing metadata."""
    return {
        "spdx_id": "MITRE-CWE-TOU",
        "upstream_source": "MITRE Common Weakness Enumeration (CWE)",
        "license_status": "verified_official_terms_of_use",
        "attribution_required": True,
        "attribution_text": (
            f"CWE (version {cwe_version or 'latest'}): Copyright © The MITRE Corporation. "
            "Licensed under the CWE Terms of Use (royalty-free for research, development, and commercial use "
            "provided copyright and Terms of Use notice are reproduced)."
        ),
        "commercial_use_allowed": True,
        "share_alike_required": False,
        "no_derivatives": False,
        "internal_processing_permitted": True,
        "redistribution_eligible": True,
        "redistribution_restriction_reason": "mitre_copyright_and_tou_notice_required",
        "source_url": "https://cwe.mitre.org/about/termsofuse.html",
        "warning": None,
    }


def resolve_mitre_attack_license(release_version: str | None = None) -> dict[str, Any]:
    """Return official MITRE ATT&CK STIX 2.1 Terms of Use / LICENSE metadata."""
    return {
        "spdx_id": "MITRE-ATTACK-TOU",
        "upstream_source": "MITRE ATT&CK (attack-stix-data)",
        "license_status": "verified_official_license",
        "attribution_required": True,
        "attribution_text": (
            f"MITRE ATT&CK (version {release_version or 'pinned'}): Copyright © The MITRE Corporation. "
            "Non-exclusive, royalty-free license for research, development, and commercial use with "
            "copyright and license notice reproduction."
        ),
        "commercial_use_allowed": True,
        "share_alike_required": False,
        "no_derivatives": False,
        "internal_processing_permitted": True,
        "redistribution_eligible": True,
        "redistribution_restriction_reason": "mitre_copyright_and_license_notice_required",
        "source_url": "https://github.com/mitre-attack/attack-stix-data/blob/master/LICENSE",
        "warning": None,
    }


def resolve_nvd_license(feed_format: str = "NVD_CVE_2.0") -> dict[str, Any]:
    """Return official NIST NVD CVE data feed public-domain & attribution metadata."""
    return {
        "spdx_id": "US-GOV-PUBLIC-DOMAIN",
        "upstream_source": f"NIST National Vulnerability Database ({feed_format})",
        "license_status": "verified_us_gov_public_domain",
        "attribution_required": True,
        "attribution_text": (
            "National Vulnerability Database (NVD) CVE JSON 2.0 feeds: U.S. Government work prepared by NIST "
            "(17 U.S.C. 105; no domestic copyright). Attribution to NIST/NVD is requested; third-party "
            "vendor/CNA advisory links, CVSS assignments, and CWE classifications retain source attribution."
        ),
        "commercial_use_allowed": True,
        "share_alike_required": False,
        "no_derivatives": False,
        "internal_processing_permitted": True,
        "redistribution_eligible": True,
        "redistribution_restriction_reason": "nist_attribution_requested",
        "source_url": "https://nvd.nist.gov/terms",
        "warning": None,
    }
