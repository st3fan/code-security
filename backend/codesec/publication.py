"""Save the assessment before inference continues. Seal only reconciled reports."""

import logging
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime
from hashlib import sha256

from bson import BSON
from pymongo.asynchronous.client_session import AsyncClientSession
from pymongo.common import MAX_BSON_SIZE
from pymongo.errors import DuplicateKeyError

from codesec import finding_store, project_catalog
from codesec.citations import ReadContext, verify_citations
from codesec.cwe_result import CweResult
from codesec.domain import (
    DocumentRef,
    Scan,
    ScanRef,
    ScanRequest,
    link_document,
    transition,
)
from codesec.findings import ProjectFindings, VerifiedResolution
from codesec.project_review import ProjectContext, VerifiedInput
from codesec.report import (
    Progress,
    Register,
    ReportDocument,
    assessment_documents,
    reconcile,
    validate_documents,
)
from codesec.review import Assessment, ReportProposal, ReviewInput, Section
from codesec.review_inputs import InputRef, StorageLimit, input_records, load_input
from codesec.reviewer_v5 import ROUTE as V5
from codesec.storage import (
    _UTC,
    _VERSION,
    Database,
    Record,
    _document_key,
    _parse_scan,
    _payload,
    _save_scan,
    _scan_row,
    create_scan,
    interrupt_scan,
    load_scan,
    transition_scan,
)


def _collection(key: str) -> str:
    return (
        "report_sections"
        if key[:2] in ("01", "02", "03", "04", "05", "06", "07")
        else "report_entries"
    )


async def read_record(
    db: Database,
    ref: DocumentRef,
    session: AsyncClientSession | None = None,
    *,
    expected_input: InputRef | None = None,
) -> ReportDocument:
    record = await db[_collection(ref.key)].find_one(
        {"_id": _document_key(ref)}, session=session
    )
    payload = _payload(record)
    content = payload.get("content")
    if ref.key == "observation-register" and isinstance(content, dict):
        if "inputRef" in content:
            stored = InputRef.model_validate(content.pop("inputRef"))
            if (
                stored.run_id != ref.run_id
                or "source" in content
                or (expected_input and stored != expected_input)
            ):
                raise ValueError("Mismatched register input reference")
            content["source"] = await load_input(db, stored, session)
        elif expected_input:
            raise ValueError("Missing register input reference")
    doc = ReportDocument.model_validate(payload)
    if doc.ref != ref:
        raise ValueError("Report record does not match its reference")
    return doc


async def _insert(
    db: Database,
    scan: Scan,
    docs: tuple[ReportDocument, ...],
    session: AsyncClientSession,
    input_ref: InputRef | None = None,
) -> Scan:
    for doc in docs:
        scan = link_document(scan, doc.ref)
        if input_ref and isinstance(doc.content, Register):
            payload = doc.model_dump(exclude={"content": {"source"}})
            payload["content"]["inputRef"] = input_ref.model_dump()
        else:
            payload = doc.model_dump()
        record = {"_id": _document_key(doc.ref), "storageVersion": _VERSION, **payload}
        if len(BSON.encode(record)) > MAX_BSON_SIZE:
            raise StorageLimit(
                f"Report record {doc.ref.key} exceeds the BSON storage limit"
            )
        await db[_collection(doc.ref.key)].insert_one(record, session=session)
    return scan


def _check_source(
    source: ReviewInput, context: ReadContext | ProjectContext | VerifiedInput | None
) -> None:
    provenance = source.provenance
    if isinstance(context, VerifiedInput):
        expected = context.source
    elif isinstance(context, ProjectContext):
        expected = context.source()
    elif (
        context is None
        and provenance is None
        and isinstance(source.request, ScanRequest)
    ):
        from codesec.scripted import source_for

        expected = source_for(source.scan, source.request)
    elif context is not None and provenance is not None:
        expected = verify_citations(
            context,
            source.request,
            provenance.citations,
            assumptions=provenance.assumptions,
        )
    else:
        raise ValueError("Source citations require the host read context")
    if source != expected:
        raise ValueError("Evidence or gaps differ from the verified source")


async def save_assessment(
    db: Database,
    ref: ScanRef,
    assessment: Assessment,
    *,
    context: ReadContext | ProjectContext | VerifiedInput | None = None,
    input_ref: InputRef | None = None,
) -> tuple[DocumentRef, ...]:
    _check_source(assessment.source, context)
    docs = assessment_documents(assessment)
    sealed = (
        isinstance(context, (ProjectContext, VerifiedInput))
        and context.plan.engine == V5
    )
    records = (
        input_records(assessment.source, input_ref)
        if input_ref and not sealed
        else None
    )
    if records:
        await db.review_input_files.create_index(
            [("_id.runId", 1), ("excerpts.id", 1)], unique=True
        )

    async def verify(scan: Scan, session: AsyncClientSession | None) -> None:
        for doc in docs:
            if (
                doc.ref not in scan.documents
                or await read_record(db, doc.ref, session, expected_input=input_ref)
                != doc
            ):
                raise ValueError("Conflicting assessment")

    async def save(session: AsyncClientSession) -> None:
        scan = await load_scan(db, ref, session=session)
        if assessment.source.scan != ref or assessment.source.request != scan.request:
            raise ValueError("Assessment belongs to another scan")
        if sealed and (
            not input_ref
            or not await db.hosted_runs.find_one(
                {
                    "_id": ref.run_id,
                    "inputRef": input_ref.model_dump(),
                    "job.plan.engine": V5.model_dump(),
                },
                {"_id": 1},
                session=session,
            )
            or await load_input(db, input_ref, session) != assessment.source
        ):
            raise ValueError("Assessment requires the original sealed input")
        if scan.documents:
            await verify(scan, session)
            return
        if records:
            header, files = records
            if await db.review_input_files.find_one(
                {"_id.runId": ref.run_id}, {"_id": 1}, session=session
            ):
                raise ValueError("Unexpected evidence before assessment")
            await db.review_inputs.insert_one(header, session=session)
            await db.review_input_files.insert_many(files, session=session)
        updated = await _insert(db, scan, docs, session, input_ref)
        await _save_scan(db, updated, session)

    try:
        async with db.client.start_session() as session:
            await session.with_transaction(save)
    except DuplicateKeyError:
        # A competing transaction can commit after the scan read. Never fill in
        # missing records on retry, even if the input digest matches.
        await verify(await load_scan(db, ref), None)
    return tuple(doc.ref for doc in docs)


def _assessment(scan: Scan, docs: tuple[ReportDocument, ...]) -> Assessment:
    registers = [d.content for d in docs if isinstance(d.content, Register)]
    if (
        len(registers) != 1
        or registers[0].source.scan != scan.ref
        or registers[0].source.request != scan.request
    ):
        raise ValueError("Missing or mismatched register")
    return Assessment(
        source=registers[0].source,
        sections=tuple(d.content for d in docs if isinstance(d.content, Section)),
        register_entries=registers[0].entries,
        omissions=registers[0].omissions,
    )


def _manifest(ref: ScanRef, docs: tuple[ReportDocument, ...]) -> Record:
    return {
        "_id": ref.run_id,
        "storageVersion": _VERSION,
        "documents": [
            {
                **doc.ref.model_dump(),
                "sha256": sha256(doc.model_dump_json().encode()).hexdigest(),
            }
            for doc in docs
        ],
    }


async def load_report(
    db: Database, ref: ScanRef, session: AsyncClientSession | None = None
) -> tuple[ReportDocument, ...]:
    manifest = await db.project_reviews.find_one({"_id": ref.run_id}, session=session)
    if manifest is None:
        raise LookupError("No published report")
    scan = await load_scan(db, ref, session=session)
    docs = tuple([await read_record(db, link, session) for link in scan.documents])
    if manifest != _manifest(ref, docs):
        raise ValueError("Published report differs from its manifest")
    checks = validate_documents(_assessment(scan, docs), docs[:-1])
    checks.require_pass()
    progress = docs[-2].content
    if (
        docs[-1].content != checks
        or not isinstance(progress, Progress)
        or scan.state != progress.outcome
    ):
        raise ValueError("Inconsistent report validation or outcome")
    return docs


async def _transaction(
    db: Database, change: Callable[[AsyncClientSession], Awaitable[None]]
) -> None:
    async with db.client.start_session() as session:
        try:
            await session.with_transaction(change)
        except DuplicateKeyError:
            # Two workers can both see no tracking document or no manifest.
            # Re-read the winner once. Persistent conflicts must still fail.
            await session.with_transaction(change)


async def _baseline(
    db: Database, project: project_catalog.SavedProject, session: AsyncClientSession
) -> finding_store.Tracking | None:
    marker = await finding_store.tracking(db, project.id, session)
    if marker:
        return marker
    runs = db.get_collection("runs", codec_options=_UTC)
    candidates = runs.find(
        {
            **project.run_filter(),
            "kind": "scan",
            "state": {"$in": ["complete", "partial"]},
            "documents.key": "13-validation",
        },
        session=session,
    ).sort([("finishedAt", -1), ("_id", -1)])
    async for row in candidates:
        try:
            scan = _parse_scan(row.copy())
            docs = await load_report(db, scan.ref, session)
            state = ProjectFindings.reconcile(
                None, scan, docs, project_id=str(project.id)
            )
        except ValueError, LookupError:
            logging.getLogger(__name__).warning(
                "Unavailable finding baseline for project %s, run %s",
                project.id,
                row.get("_id"),
            )
            continue
        return await finding_store.save(db, project.id, None, {}, state, session)
    return None


async def initialize_findings(db: Database) -> None:
    await db.findings.create_index("projectId")
    await db.fix_verifications.create_index("_id.runId")
    await db.fix_verifications.create_index("_id.findingId")
    await db.finding_events.create_index("_id.runId")
    await db.finding_events.create_index(
        [("_id.findingId", 1), ("version", 1)], unique=True
    )

    async def seed(session: AsyncClientSession) -> None:
        await _baseline(db, project, session)

    async for row in db.projects.find({}):
        project = project_catalog.saved(row)
        await _transaction(db, seed)


async def start_review(db: Database, ref: ScanRef) -> None:
    """Freeze prior versions exactly once, before the first hosted read."""

    async def start(session: AsyncClientSession) -> None:
        row = await _scan_row(db, ref, session=session)
        scan = _parse_scan(row.copy())
        if scan.state == "running":
            return
        started = transition(scan, "running", datetime.now(UTC))
        query = project_catalog.owner_filter(row, scan)
        owner = await db.projects.find_one(query, session=session) if query else None
        if owner:
            project = project_catalog.saved(owner)
            marker = await _baseline(db, project, session)
            if marker:
                await finding_store.freeze(db, project.id, marker, ref, session)
        await _save_scan(db, started, session)

    await _transaction(db, start)


async def publish_review(
    db: Database,
    ref: ScanRef,
    proposal: ReportProposal,
    *,
    context: ReadContext | ProjectContext | VerifiedInput | None = None,
    cwe: dict[str, CweResult] | None = None,
    verified: tuple[VerifiedResolution, ...] = (),
) -> ScanRef:
    assessment = proposal.consolidated.classified.observations.assessment
    _check_source(assessment.source, context)

    async def publish(session: AsyncClientSession) -> None:
        row = await _scan_row(db, ref, session=session)
        scan = _parse_scan(row.copy())
        saved = tuple([await read_record(db, link, session) for link in scan.documents])
        docs = reconcile(
            _assessment(scan, saved), proposal, legacy=scan.state == "partial", cwe=cwe
        )
        progress = docs[-2].content
        assert isinstance(progress, Progress)
        manifest = _manifest(ref, docs)
        if scan.state != "running":
            existing = await db.project_reviews.find_one(
                {"_id": ref.run_id}, session=session
            )
            if scan.state != progress.outcome or saved != docs or existing != manifest:
                raise ValueError("Conflicting or interrupted publication")
            return
        if saved != assessment_documents(assessment):
            raise ValueError("Expected seven assessment sections and the register")
        updated = await _insert(db, scan, docs[len(saved) :], session)
        assert progress.outcome != "partial"
        terminal = transition(updated, progress.outcome, datetime.now(UTC))
        query = project_catalog.owner_filter(row, scan)
        owner = await db.projects.find_one(query, session=session) if query else None
        if owner and terminal.state == "complete" and context is not None:
            project = project_catalog.saved(owner)
            marker = await _baseline(db, project, session)
            await finding_store.advance(
                db, project.id, marker, terminal, docs, verified, session
            )
        elif verified:
            raise ValueError("Resolution requires a completed, pinned project scan")
        await db.project_reviews.insert_one(manifest, session=session)
        await _save_scan(db, terminal, session)

    await _transaction(db, publish)
    return ref


async def run_direct(db: Database, ref: ScanRef, request: ScanRequest) -> ScanRef:
    # Readers and publication retries need neither the agent nor its Temporal plugin.
    from codesec.scripted import MODELS, source_for
    from codesec.stages import assess, propose

    source = source_for(ref, request)
    await create_scan(db, ref, request, datetime.now(UTC))
    scan = await load_scan(db, ref)
    if scan.state in ("complete", "partial", "failed"):
        await load_report(db, ref)
        return ref
    await transition_scan(db, ref, "running", datetime.now(UTC))
    try:
        if scan.documents:
            assessment = _assessment(
                scan, tuple([await read_record(db, link) for link in scan.documents])
            )
        else:
            assessment = await assess(source, MODELS["assess"])
            await save_assessment(db, ref, assessment)
        return await publish_review(db, ref, await propose(assessment))
    except BaseException:
        await interrupt_scan(db, ref, request, datetime.now(UTC))
        raise
