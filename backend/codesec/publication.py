"""Save the assessment before inference continues. Seal only reconciled reports."""

from datetime import UTC, datetime
from hashlib import sha256

from pymongo.asynchronous.client_session import AsyncClientSession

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
from codesec.project_review import ProjectContext
from codesec.report import (
    Progress,
    Register,
    ReportDocument,
    assessment_documents,
    reconcile,
    validate_documents,
)
from codesec.review import Assessment, ReportProposal, ReviewInput, Section
from codesec.storage import (
    _VERSION,
    Database,
    Record,
    _document_key,
    _payload,
    _save_scan,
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
    db: Database, ref: DocumentRef, session: AsyncClientSession | None = None
) -> ReportDocument:
    record = await db[_collection(ref.key)].find_one(
        {"_id": _document_key(ref)}, session=session
    )
    doc = ReportDocument.model_validate(_payload(record))
    if doc.ref != ref:
        raise ValueError("Report record does not match its reference")
    return doc


async def _insert(
    db: Database,
    scan: Scan,
    docs: tuple[ReportDocument, ...],
    session: AsyncClientSession,
) -> Scan:
    for doc in docs:
        scan = link_document(scan, doc.ref)
        await db[_collection(doc.ref.key)].insert_one(
            {
                "_id": _document_key(doc.ref),
                "storageVersion": _VERSION,
                **doc.model_dump(),
            },
            session=session,
        )
    return scan


def _check_source(
    source: ReviewInput, context: ReadContext | ProjectContext | None
) -> None:
    provenance = source.provenance
    if isinstance(context, ProjectContext):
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
    context: ReadContext | ProjectContext | None = None,
) -> tuple[DocumentRef, ...]:
    _check_source(assessment.source, context)
    docs = assessment_documents(assessment)

    async def save(session: AsyncClientSession) -> None:
        scan = await load_scan(db, ref, session=session)
        if assessment.source.scan != ref or assessment.source.request != scan.request:
            raise ValueError("Assessment belongs to another scan")
        if scan.documents:
            for doc in docs:
                if (
                    doc.ref not in scan.documents
                    or await read_record(db, doc.ref, session) != doc
                ):
                    raise ValueError("Conflicting assessment")
            return
        updated = await _insert(db, scan, docs, session)
        await _save_scan(db, updated, session)

    async with db.client.start_session() as session:
        await session.with_transaction(save)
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


async def load_report(db: Database, ref: ScanRef) -> tuple[ReportDocument, ...]:
    manifest = await db.project_reviews.find_one({"_id": ref.run_id})
    if manifest is None:
        raise LookupError("No published report")
    scan = await load_scan(db, ref)
    docs = tuple([await read_record(db, link) for link in scan.documents])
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


async def publish_review(
    db: Database,
    ref: ScanRef,
    proposal: ReportProposal,
    *,
    context: ReadContext | ProjectContext | None = None,
    cwe: dict[str, CweResult] | None = None,
) -> ScanRef:
    assessment = proposal.consolidated.classified.observations.assessment
    _check_source(assessment.source, context)

    async def publish(session: AsyncClientSession) -> None:
        scan = await load_scan(db, ref, session=session)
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
        await db.project_reviews.insert_one(manifest, session=session)
        await _save_scan(db, terminal, session)

    async with db.client.start_session() as session:
        await session.with_transaction(publish)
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
