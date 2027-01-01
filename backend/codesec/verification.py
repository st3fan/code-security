"""One bounded, post-discovery check of repairs to previously observed behavior."""

from collections import Counter
from dataclasses import dataclass
from hashlib import sha256
from typing import Literal

import httpx2
from pydantic import Field

from codesec import finding_store
from codesec.citations import ReadContext
from codesec.domain import GitId, Identifier, ProjectRequest, Scan, ScanRef, ScanValue
from codesec.findings import Anchor, Finding, VerifiedResolution
from codesec.project_plan import ProjectPlan, load_inventory
from codesec.project_review import ProjectContext, VerifiedInput
from codesec.publication import _check_source, load_report
from codesec.rechecks import Confirmation, Inconclusive, check
from codesec.report import Index, Register, ReportDocument
from codesec.review import Assessment, ReviewInput, Role, Text
from codesec.review_inputs import InputRef
from codesec.snapshot import Pin, descendant
from codesec.storage import Database

TASK = (
    "Check only the listed prior concerns against their current evidence. Return a "
    "confirmation only when the code positively demonstrates a repair (fixed) or "
    "replacement of the affected behavior (no-longer-present). Explain how the "
    "change addresses the specific concern. Cite each supporting file with an exact "
    "complete line, including a changed primary line that demonstrates the fix. "
    "Omit cases with uncertainty, conflicting evidence, missing context, or merely "
    "absent text. Return an empty confirmations array if none qualify."
)


class Exhibit(ScanValue):
    id: Identifier
    repository: str
    mode: Role
    path: str
    line: int
    excerpt: str


class Case(ScanValue):
    slot: int
    concern: str
    expected: str
    evidence: tuple[Exhibit, ...]


class Citation(ScanValue):
    evidence_id: Identifier
    quote: Text


class Decision(ScanValue):
    slot: int = Field(strict=True)
    reason: Literal["fixed", "no-longer-present"]
    explanation: Text = Field(max_length=1024)
    citations: tuple[Citation, ...]


class Verdicts(ScanValue):
    confirmations: tuple[Decision, ...]


@dataclass(frozen=True)
class Candidate:
    case: Case
    finding: Finding
    prior_plan: str
    changed: dict[str, set[str]]


def confirmations(
    batch: list[Candidate], answers: Verdicts, source: ReviewInput, plan: ProjectPlan
) -> list[Confirmation]:
    counts = Counter(answer.slot for answer in answers.confirmations)
    link = InputRef.for_source(source)
    results = []
    for answer in answers.confirmations:
        if counts[answer.slot] != 1 or not 1 <= answer.slot <= len(batch):
            continue
        candidate = batch[answer.slot - 1]
        evidence = {e.id: e for e in candidate.case.evidence}
        quotes = {c.evidence_id: c.quote for c in answer.citations}
        if (
            len(quotes) != len(answer.citations)
            or not quotes.keys() <= evidence.keys()
            or any(
                quote not in evidence[key].excerpt.split("\n")
                for key, quote in quotes.items()
            )
            or not any(
                quote.strip() in candidate.changed.get(key, set())
                for key, quote in quotes.items()
            )
            or {(e.repository, e.path) for e in evidence.values()}
            != {(evidence[key].repository, evidence[key].path) for key in quotes}
        ):
            continue
        results.append(
            Confirmation(
                proof=VerifiedResolution(
                    finding_id=candidate.finding.id,
                    last_seen_run_id=candidate.finding.last_seen.run_id,
                    run_id=source.scan.run_id,
                    reason=answer.reason,
                    explanation=answer.explanation,
                    evidence_ids=tuple(quotes),
                ),
                source=link,
                prior_plan=candidate.prior_plan,
                current_plan=plan.combined_job().plan.request.plan_digest,
            )
        )
    return results


def _bound(source: ReviewInput, plan: ProjectPlan) -> bool:
    if plan.approved_threat_digest or source.request.config.scope != "full":
        return False
    if isinstance(source.request, ProjectRequest):
        return source.request == plan.combined_job().plan.request
    return bool(
        source.provenance
        and len(plan.repositories) == 1
        and source.provenance.reads.scope.pin == plan.repositories[0].pin
        and not source.missing
        and {c.span_id for c in source.provenance.citations}
        == {s.id for s in source.provenance.reads.spans}
        and plan.repositories[0].source.rules.empty()
    )


class _Ancestry(ScanValue):
    run_id: Identifier
    repository_id: int = Field(gt=0)
    base: GitId
    head: GitId

    @classmethod
    async def confirm(
        cls,
        db: Database,
        run_id: str,
        start: Pin,
        end: Pin,
        github: httpx2.AsyncBaseTransport | None,
    ) -> bool:
        # The V5 activation has just checked public access and identity. Only
        # the positive ancestry fact survives a wait, never candidate eligibility.
        if start.repository_id != end.repository_id:
            return False
        pair = cls(
            run_id=run_id,
            repository_id=end.repository_id,
            base=start.repository.commit,
            head=end.repository.commit,
        )
        key = {"_id": pair.model_dump()}
        proof = {
            **key,
            "storageVersion": "1",
            "sha256": sha256(pair.model_dump_json().encode()).hexdigest(),
        }
        if await db.review_ancestry.find_one(key) == proof:
            return True
        if not await descendant(start, end, github):
            return False
        await db.review_ancestry.replace_one(key, proof, upsert=True)
        return True


async def candidates(
    db: Database,
    scan: Scan,
    assessment: Assessment,
    context: ReadContext | ProjectContext | VerifiedInput,
    current: ProjectPlan,
    github: httpx2.AsyncBaseTransport | None,
) -> list[Candidate]:
    source = assessment.source
    owner = current.project_id
    if (
        source.scan != scan.ref
        or source.request != scan.request
        or not _bound(source, current)
    ):
        return []
    _check_source(source, context)
    marker = await finding_store.tracking(db, owner)
    if not marker or (scan.requested_at, scan.run_id) <= (
        marker.requested_at,
        marker.run_id,
    ):
        return []
    heads = await finding_store.heads_for(db, owner, marker)
    runs, plans = await finding_store.targets_for(db, owner, scan.run_id, heads)
    if plans.get(scan.run_id) != current:
        return []
    items = tuple(head.finding(key) for key, head in heads.items())
    results = check(items, source, assessment.omissions, plans, runs)
    anchors = Anchor.from_source(source)
    # Fresh concerns on the same files take precedence, even when wording or
    # identity changed. Never let the verifier overrule independent discovery.
    busy = {
        (anchors[e].repository_id, anchors[e].path)
        for entry in assessment.register_entries
        for e in entry.evidence_ids
    }
    ambiguous = {key for item in items for key in item.possible_matches}
    after = {r.source.repository_id: r for r in current.repositories}
    lineage: dict[tuple[Pin, Pin], bool] = {}
    batch: list[Candidate] = []
    documents: tuple[ReportDocument, ...] = ()
    remaining = 32 * 1024 - 2
    for item in sorted(items, key=lambda f: (f.last_seen.at, f.last_seen.run_id, f.id)):
        if len(batch) >= 8:
            break
        if (
            results.get(item.id) != Inconclusive(blocker="unverified-behavior")
            or item.id in ambiguous
            or item.possible_matches
            or item.resolved
        ):
            continue
        paths = {(a.repository_id, a.path) for a in item.match.anchors}
        repositories = {key for key, _ in paths}
        prior = plans[item.last_seen.run_id]
        before = {r.source.repository_id: r for r in prior.repositories}
        if (
            paths & busy
            or prior.approved_threat_digest
            or not any(
                a.mode == "scan"
                and before[a.repository_id].pin != after[a.repository_id].pin
                for a in item.match.anchors
            )
        ):
            continue
        ref = ScanRef(run_id=item.last_seen.run_id)
        try:
            if not documents or documents[0].ref.run_id != ref.run_id:
                documents = await load_report(db, ref)
            [register] = [
                d.content for d in documents if isinstance(d.content, Register)
            ]
            old = register.source
            [obs] = [
                i.observation
                for d in documents
                if isinstance(d.content, Index)
                for i in d.content.items
                if i.observation.id == item.last_seen.observation_id
            ]
            # A newly read line isn't necessarily a new line. Require all the
            # old reads too before comparing text across commits.
            if (
                not _bound(old, prior)
                or obs.deployment_dependent is not False
                or any(c.gaps and c.repository_id in repositories for c in old.coverage)
                or any(s.repository_id in repositories for s in register.omissions)
            ):
                continue
            # Require a changed primary blob, not a different excerpt or a new
            # commit elsewhere in the repository. Keep old text local.
            changed_paths = set()
            for key in {
                a.repository_id for a in item.match.anchors if a.mode == "scan"
            }:
                if before[key].pin == after[key].pin:
                    continue
                previous = await load_inventory(db, ref, before[key])
                latest = await load_inventory(db, scan.ref, after[key])
                blobs = {
                    p.path: p.blob
                    for p in previous.files
                    if p.disposition == "eligible"
                }
                changed_paths.update(
                    (key, p.path)
                    for p in latest.files
                    if p.disposition == "eligible"
                    and p.path in blobs
                    and p.blob != blobs[p.path]
                )
        except ValueError, LookupError:
            continue
        if not paths & changed_paths:
            continue
        prose = f"{obs.current}\n{obs.expected}"
        old_lines = {
            line.strip()
            for e in old.evidence
            for line in e.excerpt.split("\n")
            if line.strip()
        }
        if "`" in prose or any(line in prose for line in old_lines if len(line) >= 4):
            continue
        exhibits = []
        changed = {}
        for e in source.evidence:
            anchor = anchors[e.id]
            path = anchor.repository_id, e.path
            if path not in paths:
                continue
            exhibits.append(
                Exhibit(
                    id=e.id,
                    repository=after[anchor.repository_id].source.repository,
                    mode=anchor.mode,
                    path=e.path,
                    line=e.line,
                    excerpt=e.excerpt,
                )
            )
            if path in changed_paths:
                changed[e.id] = {
                    line.strip() for line in e.excerpt.split("\n") if line.strip()
                } - old_lines
        case = Case(
            slot=len(batch) + 1,
            concern=obs.current,
            expected=obs.expected,
            evidence=tuple(exhibits),
        )
        size = len(case.model_dump_json().encode()) + 1
        if size > remaining or not any(changed.values()):
            continue
        for key in repositories:
            start, end = before[key].pin, after[key].pin
            if not start or not end:
                break
            if start == end:
                continue
            if (start, end) not in lineage:
                if isinstance(context, VerifiedInput):
                    lineage[start, end] = await _Ancestry.confirm(
                        db, scan.run_id, start, end, github
                    )
                else:
                    lineage[start, end] = await descendant(start, end, github)
            if not lineage[start, end]:
                break
        else:
            batch.append(
                Candidate(
                    case, item, prior.combined_job().plan.request.plan_digest, changed
                )
            )
            remaining -= size
    return batch
