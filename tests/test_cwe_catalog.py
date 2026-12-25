"""Offline catalog contract, eligibility, retrieval and refresh regression tests."""

import socket
import sys
from collections.abc import Iterator
from hashlib import sha256
from importlib.resources import files
from io import BytesIO
from pathlib import Path
from xml.etree import ElementTree as ET
from zipfile import ZipFile

import pytest
from pydantic import ValidationError

from codesec import cwe_catalog as catalog
from codesec.domain import ScanValue
from scripts import refresh_cwe_catalog as refresh

_NAMESPACE = "http://cwe.mitre.org/cwe-8"
_DATA = files("codesec").joinpath("data", "cwe")


@pytest.fixture(autouse=True)
def offline(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    def deny(*args: object, **kwargs: object) -> None:
        raise AssertionError("Catalog tests must not use the network")

    monkeypatch.setattr(socket, "create_connection", deny)
    monkeypatch.setattr(refresh, "urlopen", deny)
    load, index = catalog._load, catalog._index
    load.cache_clear()
    index.cache_clear()
    yield
    load.cache_clear()
    index.cache_clear()


def _entry(
    identifier: int,
    *,
    status: str = "Stable",
    usage: str | None = "Allowed",
    abstraction: str = "Base",
) -> ET.Element:
    entry = ET.Element(
        "Weakness",
        ID=str(identifier),
        Name=f"Official definition {identifier}",
        Status=status,
        Abstraction=abstraction,
    )
    ET.SubElement(entry, "Description").text = "The product has a specific defect."
    notes = ET.SubElement(entry, "Mapping_Notes")
    if usage is not None:
        ET.SubElement(notes, "Usage").text = usage
    ET.SubElement(notes, "Rationale").text = "Check the root cause."
    ET.SubElement(notes, "Comments").text = "  Prefer a specific child. \n"
    return entry


def _xml(entries: list[ET.Element]) -> bytes:
    root = ET.Element(
        "Weakness_Catalog", xmlns=_NAMESPACE, Version=refresh.VERSION, Date="2026-10-28"
    )
    weaknesses = ET.SubElement(root, "Weaknesses")
    weaknesses.extend(entries)
    # Even mapping-allowed non-weakness records must never become candidates.
    for collection, tag in (("Groupings", "Grouping"), ("Views", "View")):
        group = ET.SubElement(root, collection)
        member = _entry(9001 if tag == "Grouping" else 9002)
        member.tag = tag
        group.append(member)
    return ET.tostring(root, encoding="utf-8")


def _archive(xml: bytes, member: str | None = None) -> bytes:
    stream = BytesIO()
    with ZipFile(stream, "w") as archive:
        archive.writestr(member or f"cwec_v{refresh.VERSION}.xml", xml)
    return stream.getvalue()


def test_snapshot_provenance_checksum_and_license() -> None:
    data = _DATA.joinpath("catalog.json").read_bytes()
    snapshot = catalog._Snapshot.model_validate_json(data)
    assert snapshot.version == catalog.VERSION == refresh.VERSION == "5.0"
    assert snapshot.date == "2026-10-28"
    assert snapshot.source_url == refresh.SOURCE_URL
    assert snapshot.source_sha256 == refresh.SOURCE_SHA256
    assert snapshot.xml_sha256 == refresh.XML_SHA256
    assert _DATA.joinpath("catalog.sha256").read_text() == (
        f"{sha256(data).hexdigest()}  catalog.json\n"
    )
    license = _DATA.joinpath(snapshot.license).read_text()
    assert "Copyright © 2006–2026, The MITRE Corporation." in license
    assert "non-exclusive" in license and "royalty-free license" in license
    assert "DISCLAIMERS" in license and "as is" in license
    assert len(snapshot.weaknesses) == 855
    assert catalog._load() == snapshot.weaknesses


@pytest.mark.parametrize(
    ("query", "identifier", "name"),
    [
        ("missing authorization", 862, "Missing Authorization"),
        ("incorrect authorization", 863, "Incorrect Authorization"),
        ("IDOR", 639, "Authorization Bypass Through User-Controlled Key"),
        (
            "SQL injection",
            89,
            "Improper Neutralization of Special Elements used in an SQL Command",
        ),
        ("XSS", 79, "Improper Neutralization of Input During Web Page Generation"),
        ("cross site request forgery", 352, "Cross-Site Request Forgery"),
        ("cWe-639", 639, "Authorization Bypass Through User-Controlled Key"),
        ("CWE 862", 862, "Missing Authorization"),
        (" 863 ", 863, "Incorrect Authorization"),
    ],
)
def test_best_match_uses_official_name(query: str, identifier: int, name: str) -> None:
    results = catalog.search(query)
    assert isinstance(results, tuple)
    assert 1 <= len(results) <= 6
    assert results[0].id == identifier
    assert results[0].name == name
    assert catalog.search(query) == results


@pytest.mark.parametrize(
    ("query", "candidates"),
    [
        (
            "The endpoint accepts any signed-in caller without checking authorization.",
            {862, 863},
        ),
        ("Casting the record length truncates the high bits before writing.", {197}),
        ("The parser recurses through arbitrarily nested inputs.", {674}),
        ("Recursive directory scanning does not stop on cycles.", {674}),
        ("Exception handling frees the buffer twice.", {415}),
        ("Both cleanup paths run and the same pointer is freed in each.", {415}),
        ("A cached pointer still reads a freed object.", {416}),
        (
            "The branch performs an assignment where a comparison was intended.",
            {481, 482},
        ),
    ],
)
def test_search_keeps_plausible_causes_for_observation_text(
    query: str, candidates: set[int]
) -> None:
    assert candidates <= {item.id for item in catalog.search(query)}


def test_weakness_is_immutable_scan_value_with_model_visible_guidance() -> None:
    weakness = catalog.search("CWE-862")[0]
    assert isinstance(weakness, ScanValue)
    saved = weakness.model_dump()
    assert saved["id"] == 862
    assert saved["name"] == "Missing Authorization"
    assert saved["description"] == weakness.description
    assert saved["abstraction"] == "Class"
    assert saved["mappingUsage"] == "Allowed-with-Review"
    assert "Examine children" in str(saved["mappingNotes"])
    assert "Base-level children" in str(saved["mappingNotes"])
    assert catalog.Weakness.model_validate(saved) == weakness
    assert catalog.Weakness.model_validate_json(weakness.model_dump_json()) == weakness
    with pytest.raises(ValidationError, match="frozen_instance"):
        # Deliberately exercise runtime enforcement of the static frozen contract.
        weakness.name = "Invented name"  # ty: ignore[invalid-assignment]


@pytest.mark.parametrize(
    "query",
    [
        "",
        " \t\n",
        "!!!",
        "the and of",
        "unfindablezzzzzz",
        "CWE-999999",
        "CWE-0",
        "CWE-20",
        "CWE-284",
        "CWE-285",
        "CWE-132",
        "CWE-1000",
        "CWE-699",
        "CWE-2000",
    ],
)
def test_unknown_and_ineligible_queries_do_not_fabricate_results(query: str) -> None:
    assert catalog.search(query) == ()


def test_literal_ids_find_related_definitions_in_both_directions() -> None:
    child = catalog.search("CWE-639")
    assert child[0].id == 639
    assert {566, 863} <= {item.id for item in child[1:]}
    parent = catalog.search("related to CWE-863")
    assert parent[0].id == 863
    assert 639 in {item.id for item in parent[1:]}
    assert all(item.id in parent[0].related_ids for item in parent[1:])
    assert {item.id for item in catalog.search("CWE-862 CWE-863")[:2]} == {862, 863}


def test_all_results_and_relationships_are_eligible_and_bounded() -> None:
    entries = catalog._load()
    by_id = {item.id: item for item in entries}
    assert tuple(by_id) == tuple(sorted(by_id))
    for item in entries:
        assert item.mapping_usage in ("Allowed", "Allowed-with-Review")
        assert item.status in ("Stable", "Draft", "Incomplete")
        assert not item.name.startswith("DEPRECATED")
        assert len(item.description) <= 600
        assert item.mapping_notes
        assert item.id not in item.related_ids
        assert item.related_ids == tuple(sorted(set(item.related_ids)))
        assert all(item.id in by_id[other].related_ids for other in item.related_ids)
    for query in ("authorization", "input", "memory", "CWE-20 authorization", "CWE-79"):
        result = catalog.search(query)
        assert len(result) == 6
        assert len({item.id for item in result}) == 6
        assert all(item == by_id[item.id] for item in result)
    assert catalog.search("CWE-" + "9" * 10000) == ()
    assert catalog.search("9" * 10000) == ()


def test_equal_scores_prefer_base_variant_then_numeric_id(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    original = catalog.search("CWE-862")[0]
    variants = tuple(
        original.model_copy(
            update={"id": identifier, "name": "Identical", "abstraction": abstraction}
        )
        for identifier, abstraction in ((1, "Class"), (4, "Variant"), (3, "Base"))
    )
    monkeypatch.setattr(catalog, "_load", lambda: variants)
    catalog._index.cache_clear()
    assert [item.id for item in catalog.search("identical")] == [3, 4, 1]


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("status", "Deprecated"),
        ("status", "Unknown"),
        ("mappingUsage", "Discouraged"),
        ("mappingUsage", "Prohibited"),
        ("abstraction", "Pillar"),
    ],
)
def test_runtime_schema_rejects_ineligible_entries(field: str, value: str) -> None:
    saved = catalog.search("CWE-862")[0].model_dump()
    saved[field] = value
    with pytest.raises(ValidationError):
        catalog.Weakness.model_validate(saved)


def test_refresh_filters_unknown_deprecated_and_non_mappable_entries() -> None:
    entries = [
        _entry(1),
        _entry(2, usage="Allowed-with-Review", abstraction="Class"),
        _entry(3, status="Deprecated"),
        _entry(4, usage="Discouraged"),
        _entry(5, usage="Prohibited"),
        _entry(6, usage=None),
        _entry(7, usage="Unknown"),
        _entry(8, status="Unknown"),
        _entry(9, abstraction="Pillar"),
        _entry(10, abstraction="Unknown"),
        _entry(11, abstraction="Compound"),
    ]
    data = refresh.build_catalog(_xml(entries))
    snapshot = catalog._Snapshot.model_validate_json(data)
    assert [item.id for item in snapshot.weaknesses] == [1, 2, 11]
    assert data == refresh.build_catalog(_xml(list(reversed(entries))))


def test_refresh_preserves_guidance_terms_and_only_eligible_relationships() -> None:
    first, second, excluded = _entry(1), _entry(2), _entry(3, usage="Discouraged")
    relations = ET.SubElement(first, "Related_Weaknesses")
    for identifier in (1, 2, 2, 3, 99999):
        ET.SubElement(
            relations, "Related_Weakness", CWE_ID=str(identifier), Nature="ChildOf"
        )
    terms = ET.SubElement(first, "Alternate_Terms")
    for term in ("ZZ", "AA", "AA"):
        alternate = ET.SubElement(terms, "Alternate_Term")
        ET.SubElement(alternate, "Term").text = term
    notes = first.find("Mapping_Notes")
    assert notes is not None
    suggestions = ET.SubElement(notes, "Suggestions")
    ET.SubElement(suggestions, "Suggestion", CWE_ID="2", Comment="A more precise fit")
    snapshot = catalog._Snapshot.model_validate_json(
        refresh.build_catalog(_xml([first, second, excluded]))
    )
    one, two = snapshot.weaknesses
    assert one.related_ids == (2,)
    assert two.related_ids == (1,)
    assert one.alternate_terms == ("AA", "ZZ")
    assert one.mapping_notes == (
        "Rationale: Check the root cause. Comments: Prefer a specific child. "
        "Consider CWE-2: A more precise fit"
    )


def test_refresh_verifies_source_and_xml_checksums(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    xml = _xml([_entry(1)])
    source = _archive(xml)
    with pytest.raises(ValueError, match="archive checksum"):
        refresh.refresh(source)
    monkeypatch.setattr(refresh, "SOURCE_SHA256", sha256(source).hexdigest())
    with pytest.raises(ValueError, match="XML checksum"):
        refresh.refresh(source)
    monkeypatch.setattr(refresh, "XML_SHA256", sha256(xml).hexdigest())
    assert refresh.refresh(source) == refresh.build_catalog(xml)


def test_refresh_rejects_unexpected_members(monkeypatch: pytest.MonkeyPatch) -> None:
    source = _archive(_xml([_entry(1)]), "../unexpected.xml")
    monkeypatch.setattr(refresh, "SOURCE_SHA256", sha256(source).hexdigest())
    with pytest.raises(ValueError, match="archive members"):
        refresh.refresh(source)


def test_refresh_rejects_empty_duplicate_or_wrong_schema() -> None:
    for xml in (
        _xml([]),
        _xml([_entry(1), _entry(1)]),
        _xml([_entry(1)]).replace(b'Version="5.0"', b'Version="999.0"'),
        _xml([_entry(1)]).replace(b"cwe-8", b"cwe-999"),
    ):
        with pytest.raises(ValueError):
            refresh.build_catalog(xml)


def test_refresh_cli_check_is_read_only_and_detects_drift(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    xml = _xml([_entry(1)])
    source = _archive(xml)
    source_path = tmp_path / "source.zip"
    source_path.write_bytes(source)
    destination = tmp_path / "catalog"
    monkeypatch.setattr(refresh, "SOURCE_SHA256", sha256(source).hexdigest())
    monkeypatch.setattr(refresh, "XML_SHA256", sha256(xml).hexdigest())
    monkeypatch.setattr(refresh, "_DIRECTORY", destination)
    monkeypatch.setattr(sys, "argv", ["refresh", "--source", str(source_path)])
    refresh.main()
    before = {
        path.name: (path.read_bytes(), path.stat().st_mtime_ns)
        for path in destination.iterdir()
    }
    monkeypatch.setattr(
        sys, "argv", ["refresh", "--source", str(source_path), "--check"]
    )
    refresh.main()
    after = {
        path.name: (path.read_bytes(), path.stat().st_mtime_ns)
        for path in destination.iterdir()
    }
    assert before == after
    (destination / "catalog.json").write_bytes(b"modified")
    with pytest.raises(SystemExit, match="snapshot differs"):
        refresh.main()
    assert (destination / "catalog.json").read_bytes() == b"modified"


@pytest.mark.parametrize(
    "corruption", ["checksum", "version", "relationship", "duplicate", "empty"]
)
def test_runtime_rejects_corrupt_or_inconsistent_snapshot(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    corruption: str,
) -> None:
    snapshot = catalog._Snapshot.model_validate_json(
        _DATA.joinpath("catalog.json").read_bytes()
    )
    if corruption == "version":
        snapshot = snapshot.model_copy(update={"version": "999"})
    elif corruption == "relationship":
        item = snapshot.weaknesses[0].model_copy(update={"related_ids": (999999,)})
        snapshot = snapshot.model_copy(update={"weaknesses": (item,)})
    elif corruption == "duplicate":
        snapshot = snapshot.model_copy(
            update={"weaknesses": (snapshot.weaknesses[0],) * 2}
        )
    elif corruption == "empty":
        snapshot = snapshot.model_copy(update={"weaknesses": ()})
    data = snapshot.model_dump_json().encode()
    root = tmp_path / "data" / "cwe"
    root.mkdir(parents=True)
    root.joinpath("catalog.json").write_bytes(data)
    root.joinpath("catalog.sha256").write_text(
        ("0" * 64 if corruption == "checksum" else sha256(data).hexdigest())
        + "  catalog.json\n"
    )
    monkeypatch.setattr(catalog, "files", lambda package: tmp_path)
    with pytest.raises(ValueError, match="checksum|version|relationships|too_short"):
        catalog.search("authorization")
