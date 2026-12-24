"""Synthetic steps shared by the offline, MongoDB and Temporal examples."""

from typing import Literal

from codesec.domain import (
    CURRENT_SEVERITY_SCALE,
    DocumentRef,
    Repository,
    ScanConfig,
    ScanDocument,
    ScanRef,
    ScanRequest,
)

REQUEST = ScanRequest(
    repository=Repository(name="demo/orders", commit="a" * 40),
    config=ScanConfig(
        scope="full",
        provider="fixture",
        model="scripted",
        severity_scale=CURRENT_SEVERITY_SCALE,
    ),
)

type Step = Literal["inventory", "register"]
STEPS: tuple[Step, ...] = ("inventory", "register")


def inventory(run_id: str, document_id: str, paths: tuple[str, ...]) -> ScanDocument:
    return ScanDocument(
        ref=DocumentRef(
            run_id=run_id, key="02-source-inventory", document_id=document_id
        ),
        entries=tuple(sorted(paths)),
    )


def register(run_id: str, document_id: str, concerns: tuple[str, ...]) -> ScanDocument:
    return ScanDocument(
        ref=DocumentRef(
            run_id=run_id, key="observation-register", document_id=document_id
        ),
        entries=concerns,
    )


def fixture_document(ref: ScanRef, step: Step) -> ScanDocument:
    if step == "inventory":
        return inventory(ref.run_id, "D-1", ("orders.py", "README.md"))
    return register(ref.run_id, "D-2", ())
