import json

import pytest

from codesec.inventory import Inventory, inventory
from codesec.snapshot import Snapshot
from examples.inventory import mixed_tree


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
    assert json.loads(encoded)["policy"] == "regular-utf8-v1"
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
