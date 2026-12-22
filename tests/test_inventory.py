import json

import pytest

from codesec.inventory import Inventory, inventory
from codesec.snapshot import Snapshot
from examples.inventory import mixed_tree, regular


def test_inventory_is_stable_and_never_contains_file_contents() -> None:
    source = mixed_tree()
    plan = inventory(source)
    plan.require_source()
    encoded = plan.model_dump_json()
    assert Inventory.model_validate_json(encoded) == plan
    assert (
        inventory(Snapshot(source.pin, source.files[::-1])).model_dump_json() == encoded
    )
    assert "Omit email" not in encoded
    assert json.loads(encoded)["policy"] == "regular-utf8-v2"
    assert [
        (row["path"], row["disposition"]) for row in json.loads(encoded)["files"]
    ] == [
        (".github/workflows/ci.yml", "eligible"),
        ("README.md", "eligible"),
        ("alias", "symlink"),
        ("deploy/config.yaml", "eligible"),
        ("large.py", "oversized"),
        ("legacy.txt", "non-utf8"),
        ("logo.png", "binary"),
        ("missing.py", "unavailable"),
        ("pyproject.toml", "eligible"),
        ("src/orders.py", "eligible"),
        ("tests/checks.txt", "eligible"),
        ("vendor", "submodule"),
    ]
    assert [row.path for row in plan.files if row.gap] == [
        "large.py",
        "legacy.txt",
        "missing.py",
    ]


def test_reject_duplicate_paths_and_no_eligible_input() -> None:
    source = mixed_tree()
    with pytest.raises(ValueError, match="unique"):
        inventory(Snapshot(source.pin, source.files * 2))
    for files in ((), tuple(file for file in source.files if file.data is None)):
        plan = inventory(Snapshot(source.pin, files))
        with pytest.raises(ValueError, match="No eligible"):
            plan.require_source()


def test_content_not_filename_determines_review_scope() -> None:
    files = (
        regular("logo.png", b"print('hello')"),
        regular("vector", b'<svg xmlns="http://www.w3.org/2000/svg"/>'),
        regular("doc", b'{"key":"value"}'),
        regular("notes", b"GIF89a is a file signature"),
        regular("unknown", b"\xff\xff"),
        regular("photo.py", b"\xff\xd8\xff\xe0jpeg"),
        regular("lossless", b"fLaC\x80\xff"),
        regular("raw", b"\x00\x01"),
    )
    plan = inventory(Snapshot(mixed_tree().pin, files))
    assert {item.path: item.disposition for item in plan.files} == {
        "logo.png": "eligible",
        "vector": "eligible",
        "doc": "eligible",
        "notes": "eligible",
        "unknown": "non-utf8",
        "photo.py": "image",
        "lossless": "audio",
        "raw": "binary",
    }
    assert [item.path for item in plan.files if item.gap] == ["unknown"]
    with pytest.raises(ValueError, match="No eligible"):
        inventory(Snapshot(plan.pin, files[-3:])).require_source()
