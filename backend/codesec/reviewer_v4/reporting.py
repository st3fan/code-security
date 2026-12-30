"""Reserve a path to assessment without curating or truncating the evidence."""

import json

from codesec.assessment import ASSESS_TASK
from codesec.provider import stage_schema
from codesec.review import AssessmentDraft
from codesec.reviewer_v4.context import estimate, schema_problem
from codesec.reviewer_v4.session import Review
from codesec.stages import REVIEW_RULES

_ASSESSMENT = AssessmentDraft.model_json_schema()


def assessment_problem(review: Review, *, extra: int = 0) -> str | None:
    # One additional ID and a short excerpt per still-unrepresented primary.
    # None of these reservations are reads or give credit for coverage.
    missing = review.missing
    count = len(review.text) + len(missing) + extra
    ids = [f"E{i}" for i in range(1, count + 1)]
    schema = stage_schema(_ASSESSMENT, ids)
    if review.plan.selection.provider == "openai" and (
        problem := schema_problem(schema)
    ):
        return problem
    if review.context.window is None:
        return None
    pins = [
        {"pin": repo.pin.model_dump(), "mode": repo.source.mode}
        for repo in review.plan.repositories
        if repo.pin
        and (
            repo.source.mode == "scan"
            or review.reads.get(repo.source.repository_id)
            and review.reads[repo.source.repository_id].log.spans
        )
    ]
    # Include the dynamic ID list in both the schema and the handoff. Reserve
    # prose, message framing and growth in the next structured stage. Actual
    # requests, including corrections, are checked again after SDK transforms.
    fixed = estimate(json.dumps([REVIEW_RULES, ASSESS_TASK, pins, schema, ids]))
    growth = min(2048, review.context.window // 8)
    reserved = sum(review.primary_reserve[key] for key in missing)
    projected = fixed + review.evidence_tokens + reserved + extra * 256 + growth
    room = review.context.room(projected, review.context.stage_output)
    if room is not None and room < 0:
        return "Estimated assessment exceeds the context limit"
    return None
