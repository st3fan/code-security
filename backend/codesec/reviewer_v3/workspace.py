"""Disposable local resources. A retained workspace is never a checkpoint."""

import fcntl
import os
import shutil
import tempfile
from collections.abc import Generator
from contextlib import contextmanager
from pathlib import Path
from time import time

from codesec.domain import ScanRef

MAX_FILES = 128
MAX_FILE_BYTES = 64 * 1024
MAX_IO_BYTES = 8 * 1024 * 1024


class Scratch:
    """The only writable tool surface. Flat names keep the namespace private."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self.root.mkdir(mode=0o700)
        self.remaining = MAX_IO_BYTES

    def _path(self, name: str) -> Path:
        if (
            not name
            or name in (".", "..")
            or any(c in name for c in "/\\\0")
            or len(name.encode()) > 128
        ):
            raise ValueError("Expected a single scratch filename")
        path = self.root / name
        if path.is_symlink() or (
            path.exists() and (not path.is_file() or path.stat().st_nlink != 1)
        ):
            raise ValueError("Expected a regular scratch file")
        return path

    def _charge(self, size: int) -> None:
        if size > min(self.remaining, MAX_FILE_BYTES):
            raise ValueError("Scratch byte limit exceeded")
        self.remaining -= size

    def names(self) -> list[str]:
        return sorted(p.name for p in self.root.iterdir())

    def read(self, name: str) -> str:
        path = self._path(name)
        self._charge(path.stat().st_size)
        return path.read_bytes().decode()

    def write(self, name: str, text: str) -> None:
        path = self._path(name)
        if not path.exists() and len(self.names()) >= MAX_FILES:
            raise ValueError("Scratch file limit exceeded")
        data = text.encode()
        self._charge(len(data))
        path.write_bytes(data)

    def remove(self, name: str) -> None:
        self._path(name).unlink()


def _reap(root: Path) -> None:
    # A killed Activity cannot run its finally block. Ignore debug directories
    # and lock each candidate before reclaiming it, even on a shared worker.
    for path in root.glob("temporary-*"):
        if path.is_symlink() or not path.is_dir():
            continue
        try:
            if path.stat().st_mtime > time() - 86400:
                continue
            with (path / ".active").open("a") as lock:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                shutil.rmtree(path)
        except FileNotFoundError, BlockingIOError:
            continue


@contextmanager
def workspace(ref: ScanRef | None = None) -> Generator[Path]:
    """Keep only explicitly requested worker runs, never approval previews."""
    keep = ref is not None and os.getenv("CODESEC_KEEP_WORKSPACES") == "1"
    root = Path(tempfile.gettempdir()) / f"codesec-{os.getuid()}"
    if keep and (directory := os.getenv("CODESEC_WORKSPACE_ROOT")):
        root = Path(directory)
    root.mkdir(mode=0o700, exist_ok=True)
    info = root.lstat()
    if root.is_symlink() or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise ValueError("Workspace root must be private to this worker")
    if not keep:
        _reap(root)
    prefix = f"review-{ref.run_id[:100]}-" if keep and ref else "temporary-"
    path = Path(tempfile.mkdtemp(dir=root, prefix=prefix))
    try:
        with (path / ".active").open("x") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            yield path
    finally:
        if not keep:
            shutil.rmtree(path, ignore_errors=False)
