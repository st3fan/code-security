import os
from pathlib import Path

import pytest

from codesec.domain import ScanRef
from codesec.reviewer_v3.workspace import MAX_FILE_BYTES, Scratch, workspace


def test_scratch_is_scoped_and_disposable(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("CODESEC_KEEP_WORKSPACES", raising=False)
    with workspace(ScanRef(run_id="a")) as a, workspace(ScanRef(run_id="b")) as b:
        scratch = Scratch(a / "scratch")
        scratch.write("TODO.md", "one")
        scratch.write("TODO.md", "two")
        assert scratch.read("TODO.md") == "two"
        assert scratch.names() == ["TODO.md"]
        other = Scratch(b / "scratch")
        (other.root / "link").symlink_to(scratch.root / "TODO.md")
        for name in ("link", "../.active", str(scratch.root / "TODO.md")):
            with pytest.raises(ValueError):
                other.write(name, "replace")
            with pytest.raises(ValueError):
                other.read(name)
        with pytest.raises(ValueError):
            scratch.write("TODO.md", "é" * MAX_FILE_BYTES)
        assert scratch.read("TODO.md") == "two"
        scratch.remove("TODO.md")
        assert not scratch.names()
        os.utime(a, (0, 0))
        with workspace():
            assert a.exists()
    assert not a.exists() and not b.exists()


def test_debug_retention_is_independent_of_capture(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("CODESEC_DEBUG", "0")
    monkeypatch.setenv("CODESEC_KEEP_WORKSPACES", "1")
    monkeypatch.setenv("CODESEC_WORKSPACE_ROOT", str(tmp_path))
    with workspace() as preview:
        pass
    assert not preview.exists()
    with pytest.raises(TimeoutError), workspace(ScanRef(run_id="example")) as path:
        Scratch(path / "scratch").write("notes", "unfinished")
        raise TimeoutError
    assert path.parent == tmp_path and "example" in path.name
    assert (path / "scratch/notes").read_text() == "unfinished"
