"""Reconcile validated project reports without changing the reports or running a model."""

from collections import Counter, defaultdict
from hashlib import sha256
from typing import Literal, Self

from pydantic import AwareDatetime, Field, PositiveInt

from codesec.domain import Identifier, ProjectRequest, Scan, ScanValue
from codesec.reader import span_for
from codesec.report import Index, Register, ReportDocument
from codesec.review import ReviewInput, Role, Severity, Text


class Sighting(ScanValue):
    run_id: Identifier
    at: AwareDatetime
    observation_id: Identifier
    severity: Severity
    evidence_ids: tuple[Identifier, ...]


class VerifiedResolution(ScanValue):
    """Host-verified recheck of the original behavior, never raw model output."""

    finding_id: Identifier
    last_seen_run_id: Identifier
    run_id: Identifier
    reason: Literal["fixed", "no-longer-present"]
    explanation: Text
    evidence_ids: tuple[Identifier, ...] = Field(min_length=1)


class Resolution(VerifiedResolution):
    at: AwareDatetime


class Anchor(ScanValue):
    repository_id: PositiveInt
    mode: Role
    path: Text
    digest: str

    @classmethod
    def from_source(cls, source: ReviewInput) -> dict[str, Self]:
        proof = source.provenance
        if not proof:
            return {
                e.id: cls(
                    repository_id=e.origin.pin.repository_id,
                    mode=e.origin.mode,
                    path=e.path,
                    digest=e.origin.digest,
                )
                for e in source.evidence
                if e.origin
            }

        # Single-repository reports keep the pin and receipts on the read log.
        # Citations can select a subset of reads in any order.
        scope = proof.reads.scope
        spans = {s.id: (i, s) for i, s in enumerate(proof.reads.spans, 1)}
        citations = {c.id: c.span_id for c in proof.citations}
        if (
            scope.scan != source.scan
            or len(spans) != len(proof.reads.spans)
            or len(citations) != len(proof.citations)
            or set(citations) != {e.id for e in source.evidence}
            or not set(citations.values()) <= spans.keys()
        ):
            raise ValueError("Mismatched finding citations")
        result: dict[str, Self] = {}
        for e in source.evidence:
            ordinal, span = spans[citations[e.id]]
            end = e.line + e.excerpt.count("\n")
            if span != span_for(
                scope, ordinal, e.path, e.line, end, e.excerpt.encode()
            ):
                raise ValueError("Finding differs from its supplied span")
            result[e.id] = cls(
                repository_id=scope.pin.repository_id,
                mode="scan",
                path=e.path,
                digest=span.digest,
            )
        return result


class Match(ScanValue):
    kind: str
    anchors: tuple[Anchor, ...] = Field(min_length=1)
    behavior: str

    def check_evidence(
        self, proof: VerifiedResolution, anchors: dict[str, Anchor], gaps: set[int]
    ) -> None:
        if not set(proof.evidence_ids) <= anchors.keys():
            raise ValueError("Missing current evidence for resolution")
        # Until a recheck can prove a move, a different file in the same
        # repository cannot establish either a repair or a removal.
        cited = {anchors[key] for key in proof.evidence_ids}
        paths = {(a.repository_id, a.mode, a.path) for a in cited}
        if any(
            a.repository_id in gaps or (a.repository_id, a.mode, a.path) not in paths
            for a in self.anchors
        ):
            raise ValueError("Missing current evidence for resolution")


class Finding(ScanValue):
    id: Identifier
    match: Match
    history: tuple[Sighting | Resolution, ...] = Field(min_length=1)
    possible_matches: tuple[Identifier, ...] = ()

    @property
    def resolved(self) -> bool:
        return isinstance(self.history[-1], Resolution)

    @property
    def last_seen(self) -> Sighting:
        return next(e for e in reversed(self.history) if isinstance(e, Sighting))


class ProjectFindings(ScanValue):
    """An in-memory snapshot. Scan order comes from acceptance, not finish time."""

    project_id: str
    run_id: Identifier
    requested_at: AwareDatetime
    items: tuple[Finding, ...]

    @property
    def open_counts(self) -> Counter[Severity]:
        return Counter(f.last_seen.severity for f in self.items if not f.resolved)

    @classmethod
    def reconcile(
        cls,
        previous: Self | None,
        scan: Scan,
        report: tuple[ReportDocument, ...],
        *,
        project_id: str | None = None,
        verified: tuple[VerifiedResolution, ...] = (),
    ) -> Self:
        """Apply a complete report from reconcile/load_report and any verified fixes."""
        request = scan.request
        if isinstance(request, ProjectRequest):
            if project_id is not None and request.project_id != project_id:
                raise ValueError("Project request belongs to a different owner")
            project_id = request.project_id
        if (
            not project_id
            or scan.state not in ("complete", "partial")
            or scan.finished_at is None
            or tuple(d.ref for d in report) != scan.documents
        ):
            raise ValueError("Expected a completed project scan and its report")
        [register] = [d.content for d in report if isinstance(d.content, Register)]
        [index] = [d.content for d in report if isinstance(d.content, Index)]
        source = register.source
        if (
            source.scan != scan.ref
            or source.request != request
            or not (source.provenance or source.coverage)
        ):
            raise ValueError("Mismatched project report")
        if previous:
            if previous.project_id != project_id:
                raise ValueError("Findings belong to a different project")
            if previous.run_id == scan.run_id:
                return previous
            if (scan.requested_at, scan.run_id) <= (
                previous.requested_at,
                previous.run_id,
            ):
                raise ValueError("Expected a newer project scan")

        entries = {r.id: r.evidence_ids for r in register.entries}
        anchors = Anchor.from_source(source)
        prior = {f.id: f for f in previous.items} if previous else {}
        candidates = defaultdict[Match, list[str]](list)
        by_path = defaultdict[tuple[int, str], set[str]](set)
        for finding in prior.values():
            candidates[finding.match].append(finding.id)
            for anchor in finding.match.anchors:
                if anchor.mode == "scan":
                    by_path[anchor.repository_id, anchor.path].add(finding.id)

        # Compare both sides as a batch. Two observations competing for the same
        # identity must never let the first one win by report order.
        incoming = defaultdict[Match, list[Sighting]](list)
        for item in index.items:
            obs = item.observation
            ids = {key for reg in obs.register_ids for key in entries[reg]}
            cited = {anchors[key] for key in ids}
            if not any(a.mode == "scan" for a in cited):
                raise ValueError("Finding requires primary evidence")
            match = Match(
                kind=item.rating.type,
                anchors=tuple(
                    sorted(cited, key=lambda a: (a.repository_id, a.path, a.digest))
                ),
                # Whole-file citations can support unrelated concerns. Require
                # agreement on the behavior too, independent of title and rating.
                behavior=sha256(
                    obs.model_dump_json(include={"current", "expected"}).encode()
                ).hexdigest(),
            )
            incoming[match].append(
                Sighting(
                    run_id=scan.run_id,
                    at=scan.finished_at,
                    observation_id=obs.id,
                    severity=item.rating.severity,
                    evidence_ids=tuple(sorted(ids)),
                )
            )

        updated = prior.copy()
        uncertain: set[str] = set()
        for match, observations in incoming.items():
            exact = candidates[match]
            if len(exact) == len(observations) == 1:
                old = prior[exact[0]]
                updated[old.id] = old.model_copy(
                    update={"history": (*old.history, observations[0])}
                )
                continue

            nearby = {
                key
                for a in match.anchors
                for key in by_path[a.repository_id, a.path]
                if prior[key].match.kind == match.kind
            }
            uncertain.update(nearby)
            for seen in observations:
                # Only the first sighting seeds the ID. Subsequent run-local
                # observation numbers have no bearing on a match.
                seed = f"{project_id}:{scan.run_id}:{seen.observation_id}"
                key = "F-" + sha256(seed.encode()).hexdigest()
                updated[key] = Finding(
                    id=key,
                    match=match,
                    history=(seen,),
                    possible_matches=tuple(sorted(nearby)),
                )

        gaps = {c.repository_id for c in source.coverage if c.gaps}
        gaps.update(skip.repository_id for skip in register.omissions)
        if source.provenance and source.missing:
            gaps.add(source.provenance.reads.scope.pin.repository_id)
        for proof in verified:
            old = prior.get(proof.finding_id)
            if (
                not old
                or old.resolved
                or updated[old.id] != old
                or old.id in uncertain
                or proof.run_id != scan.run_id
                or proof.last_seen_run_id != old.last_seen.run_id
                or request.config.scope != "full"
                or scan.state != "complete"
            ):
                raise ValueError("Stale or conflicting resolution")
            old.match.check_evidence(proof, anchors, gaps)
            event = Resolution(**proof.model_dump(), at=scan.finished_at)
            updated[old.id] = old.model_copy(update={"history": (*old.history, event)})

        return cls(
            project_id=project_id,
            run_id=scan.run_id,
            requested_at=scan.requested_at,
            items=tuple(updated.values()),
        )
