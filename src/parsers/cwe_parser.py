"""Safe XML parser for the official MITRE CWE catalog zip archive."""

from __future__ import annotations

import hashlib
import xml.etree.ElementTree as ET
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterator

from defusedxml import ElementTree as DefusedET


@dataclass
class RawCWEElement:
    record_kind: str  # "weakness" | "grouping" | "category" | "view"
    raw_numeric_id: str
    xml_member_filename: str
    catalog_version: str
    catalog_date: str
    element: ET.Element
    namespace: str
    raw_element_sha256: str


def parse_cwe_catalog_zip(
    zip_path: Path,
) -> tuple[dict[str, Any], dict[str, dict[str, Any]], Iterator[RawCWEElement]]:
    """Safely parse CWE XML inside zip via defusedxml and return catalog meta, external refs, and element iterator."""
    with zipfile.ZipFile(zip_path, "r") as zf:
        xml_members = [i.filename for i in zf.infolist() if not i.is_dir() and i.filename.endswith(".xml")]
        if len(xml_members) != 1:
            raise RuntimeError(f"Expected 1 XML file inside {zip_path}, found {xml_members}")
        xml_name = xml_members[0]
        raw_xml_bytes = zf.read(xml_name)

    root = DefusedET.fromstring(raw_xml_bytes)
    ns = root.tag.split("}")[0].lstrip("{") if "}" in root.tag else ""
    p = f"{{{ns}}}" if ns else ""

    catalog_meta = {
        "xml_member_filename": xml_name,
        "xml_sha256": hashlib.sha256(raw_xml_bytes).hexdigest(),
        "catalog_name": root.attrib.get("Name", "CWE"),
        "catalog_version": root.attrib.get("Version", "unknown"),
        "catalog_date": root.attrib.get("Date", ""),
        "namespace": ns,
    }

    ext_refs: dict[str, dict[str, Any]] = {}
    ext_sec = root.find(f"{p}External_References")
    if ext_sec is not None:
        for ref in ext_sec.findall(f"{p}External_Reference"):
            ref_id = ref.attrib.get("Reference_ID")
            if not ref_id:
                continue
            ext_refs[ref_id] = {
                "reference_id": ref_id,
                "authors": [
                    "".join(a.itertext()).strip()
                    for a in ref.findall(f"{p}Author")
                    if "".join(a.itertext()).strip()
                ],
                "title": "".join(ref.find(f"{p}Title").itertext()).strip()
                if ref.find(f"{p}Title") is not None
                else None,
                "url": "".join(ref.find(f"{p}URL").itertext()).strip()
                if ref.find(f"{p}URL") is not None
                else None,
                "publication_year": "".join(ref.find(f"{p}Publication_Year").itertext()).strip()
                if ref.find(f"{p}Publication_Year") is not None
                else None,
            }

    def _iter_elements() -> Iterator[RawCWEElement]:
        sections = [
            ("Weaknesses", "Weakness", "weakness"),
            ("Groupings", "Grouping", "grouping"),
            ("Categories", "Category", "category"),
            ("Views", "View", "view"),
        ]
        for sec_tag, item_tag, kind in sections:
            sec = root.find(f"{p}{sec_tag}")
            if sec is None:
                continue
            for el in sec.findall(f"{p}{item_tag}"):
                raw_bytes = ET.tostring(el, encoding="utf-8")
                yield RawCWEElement(
                    record_kind=kind,
                    raw_numeric_id=el.attrib.get("ID", ""),
                    xml_member_filename=xml_name,
                    catalog_version=catalog_meta["catalog_version"],
                    catalog_date=catalog_meta["catalog_date"],
                    element=el,
                    namespace=ns,
                    raw_element_sha256=hashlib.sha256(raw_bytes).hexdigest(),
                )

    return catalog_meta, ext_refs, _iter_elements()
