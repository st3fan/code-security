import json

import pytest

from codesec.file_rules import FileRules
from codesec.inventory import Inventory, inventory
from codesec.project_catalog import ProjectRepository
from codesec.snapshot import Snapshot
from examples.inventory import mixed_tree, regular


@pytest.mark.parametrize(
    ("pattern", "yes", "no"),
    [
        ("*", ".gitignore", "src/main.py"),
        ("*.py", ".py", "main.PY"),
        ("src/*/lib.rs", "src/.hidden/lib.rs", "src/lib.rs"),
        ("src/**/*.rs", "src/lib.rs", "other/src/lib.rs"),
        ("src/**/*.rs", "src/net/io/lib.rs", "src/net/io/lib.rs.old"),
        ("**/docs/**/a*b*c", "docs/abc", "docs/a/bc"),
        ("**/docs/**/a*b*c", "docs/docs/sub/axbyc", "doc/axbyc"),
        ("docs/**", "docs", "docs-old/index"),
        ("**/[ab]?.(txt)", "docs/[ab]?.(txt)", "docs/a1.(txt)"),
        ("a+b.$*", "a+b.$1", "aa.$1"),
    ],
)
def test_whole_git_path_matching(pattern: str, yes: str, no: str) -> None:
    rules = FileRules(include=(pattern,))
    assert rules.selects(yes) and not rules.selects(no)
    inverse = FileRules(exclude=(pattern,))
    assert not inverse.selects(yes) and inverse.selects(no)


@pytest.mark.parametrize(
    "pattern",
    [
        "",
        " ",
        "/src",
        "C:/src",
        "../a",
        "a/../b",
        "a//b",
        "a/",
        "./a",
        "a\0b",
        "a**",
        "**.txt",
        "***",
    ],
)
def test_bad_rules_fail_on_the_repository_field(pattern: str) -> None:
    with pytest.raises(ValueError, match=r"exclude\.1"):
        ProjectRepository(
            repository="example/site", repository_id=1, exclude=("valid", pattern)
        )


def test_rules_cannot_make_ineligible_files_readable() -> None:
    source = mixed_tree()
    rules = FileRules(include=("alias", "vendor", "logo.png", "legacy.txt", "large.py"))
    plan = inventory(Snapshot(source.pin, source.files, rules=rules))
    assert {r.disposition for r in plan.files} == {
        "symlink",
        "submodule",
        "binary",
        "non-utf8",
        "oversized",
        "filtered",
    }
    with pytest.raises(ValueError, match="No eligible"):
        plan.require_source()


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
