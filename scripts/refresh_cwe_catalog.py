"""Reproduce the bundled, eligible subset of the pinned MITRE CWE XML."""

import argparse
import json
from hashlib import sha256
from io import BytesIO
from pathlib import Path
from urllib.request import urlopen
from xml.etree import ElementTree as ET
from zipfile import ZipFile

VERSION: str = "5.0"
SOURCE_URL = f"https://cwe.mitre.org/data/xml/cwec_v{VERSION}.xml.zip"
SOURCE_SHA256 = "bcda44c9abf61ff977f50c3c6649eea5a97a7b0626b0396c2c3ec4bfb973a3dc"
XML_SHA256 = "47165a9593def89c69b9ef50c34d99ac68db55df8373613e85e9cc9ceecefb1d"
_NS = {"c": "http://cwe.mitre.org/cwe-8"}
_DIRECTORY = Path(__file__).resolve().parents[1] / "backend/codesec/data/cwe"


def _text(element: ET.Element | None) -> str:
    return " ".join("".join(element.itertext()).split()) if element is not None else ""


def build_catalog(xml: bytes) -> bytes:
    """Normalize XML without timestamps, preserving official mapping guidance."""
    root = ET.fromstring(xml)
    if root.tag != f"{{{_NS['c']}}}Weakness_Catalog" or root.get("Version") != VERSION:
        raise ValueError("Unexpected CWE XML schema or version")
    entries = root.findall("c:Weaknesses/c:Weakness", _NS)
    eligible = {
        int(entry.attrib["ID"]): entry
        for entry in entries
        if entry.get("Status") in ("Draft", "Incomplete", "Stable")
        and entry.get("Abstraction") in ("Base", "Variant", "Class", "Compound")
        and entry.findtext("c:Mapping_Notes/c:Usage", namespaces=_NS)
        in ("Allowed", "Allowed-with-Review")
    }
    if not eligible or len({entry.attrib["ID"] for entry in entries}) != len(entries):
        raise ValueError("Empty catalog or duplicate CWE IDs")
    neighbors: dict[int, set[int]] = {identifier: set() for identifier in eligible}
    for identifier, entry in eligible.items():
        relations = entry.findall("c:Related_Weaknesses/c:Related_Weakness", _NS)
        suggestions = entry.findall("c:Mapping_Notes/c:Suggestions/c:Suggestion", _NS)
        for relation in (*relations, *suggestions):
            other = int(relation.attrib["CWE_ID"])
            if other in eligible and other != identifier:
                neighbors[identifier].add(other)
                neighbors[other].add(identifier)
    weaknesses: list[dict[str, object]] = []
    for identifier, entry in sorted(eligible.items()):
        notes = entry.find("c:Mapping_Notes", _NS)
        assert notes is not None  # Eligibility requires explicit mapping permission.
        guidance = [
            f"{label}: {text}"
            for label in ("Rationale", "Comments")
            if (text := _text(notes.find(f"c:{label}", _NS)))
        ]
        for suggestion in notes.findall("c:Suggestions/c:Suggestion", _NS):
            guidance.append(
                f"Consider CWE-{suggestion.attrib['CWE_ID']}: "
                f"{suggestion.get('Comment', '')}"
            )
        weaknesses.append(
            {
                "id": identifier,
                "name": entry.attrib["Name"],
                "description": _text(entry.find("c:Description", _NS)),
                "abstraction": entry.attrib["Abstraction"],
                "status": entry.attrib["Status"],
                "mappingUsage": _text(notes.find("c:Usage", _NS)),
                "mappingNotes": " ".join(guidance),
                "alternateTerms": sorted(
                    {
                        _text(term)
                        for term in entry.findall(
                            "c:Alternate_Terms/c:Alternate_Term/c:Term", _NS
                        )
                        if _text(term)
                    }
                ),
                "relatedIds": sorted(neighbors[identifier]),
            }
        )
    snapshot: dict[str, object] = {
        "format": 1,
        "version": VERSION,
        "date": root.attrib["Date"],
        "sourceUrl": SOURCE_URL,
        "sourceSha256": SOURCE_SHA256,
        "xmlSha256": XML_SHA256,
        "license": "LICENSE.txt",
        "weaknesses": weaknesses,
    }
    return (json.dumps(snapshot, ensure_ascii=False, indent=2) + "\n").encode("utf-8")


def refresh(source: bytes) -> bytes:
    """Verify both the downloaded archive and its XML before conversion."""
    if sha256(source).hexdigest() != SOURCE_SHA256:
        raise ValueError("CWE source archive checksum mismatch")
    with ZipFile(BytesIO(source)) as archive:
        member = f"cwec_v{VERSION}.xml"
        if archive.namelist() != [member]:
            raise ValueError("Unexpected CWE archive members")
        xml = archive.read(member)
    if sha256(xml).hexdigest() != XML_SHA256:
        raise ValueError("CWE XML checksum mismatch")
    return build_catalog(xml)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, help="Use a previously downloaded ZIP")
    parser.add_argument("--check", action="store_true", help="Compare without writing")
    args = parser.parse_args()
    if args.source is not None:
        source = args.source.read_bytes()
    else:
        with urlopen(SOURCE_URL, timeout=60) as response:
            source = response.read()
    catalog = refresh(source)
    checksum = f"{sha256(catalog).hexdigest()}  catalog.json\n".encode("ascii")
    outputs = {"catalog.json": catalog, "catalog.sha256": checksum}
    for name, data in outputs.items():
        destination = _DIRECTORY / name
        if args.check:
            if destination.read_bytes() != data:
                raise SystemExit(f"CWE snapshot differs: {name}")
        else:
            _DIRECTORY.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(data)
    print(f"CWE {VERSION}: {'verified' if args.check else 'refreshed'} snapshot")


if __name__ == "__main__":
    main()
