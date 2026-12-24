from datetime import UTC, datetime

import pytest

from codesec import project_catalog
from codesec.api import ProjectScope, SeverityCounts, scope_changed
from codesec.domain import ProjectRequest, Scan
from codesec.fixtures import REQUEST
from codesec.project_catalog import Project, ProjectRepository
from codesec.project_plan import RepositoryPlan
from codesec.report import Bucket, Summary


def test_severity_counts_exclude_groups_duplicates_and_other_dimensions() -> None:
    summary = Summary(
        summary="Example",
        observations=3,
        groups=1,
        duplicates=2,
        breakdown=(
            Bucket(dimension="severity", label="critical", count=1),
            Bucket(dimension="severity", label="medium", count=2),
            Bucket(dimension="confidence", label="high", count=3),
        ),
    )
    assert SeverityCounts.from_summary(summary, "five-level") == SeverityCounts(
        critical=1, medium=2
    )
    with pytest.raises(ValueError, match="Critical"):
        SeverityCounts.from_summary(summary, "four-level")
    with pytest.raises(ValueError, match="Inconsistent"):
        SeverityCounts.from_summary(
            summary.model_copy(update={"breakdown": ()}), "five-level"
        )


def test_measured_zero_is_distinct_from_unrated_critical() -> None:
    empty = Summary(
        summary="Empty", observations=0, groups=0, duplicates=0, breakdown=()
    )
    assert SeverityCounts.from_summary(empty, "five-level") == SeverityCounts(
        critical=0
    )
    assert SeverityCounts.from_summary(empty, "four-level") == SeverityCounts(
        critical=None
    )


def test_scope_tracks_sources_not_display_name_or_repository_order() -> None:
    web = ProjectRepository(repository="example/web", repository_id=1, branch="stable")
    docs = ProjectRepository(repository="example/docs", repository_id=2, mode="context")
    project = project_catalog.saved(
        project_catalog.record(
            Project(slug="web", name="New name", repositories=(docs, web))
        )
    )
    scan = Scan(
        run_id="example",
        requested_at=datetime.now(UTC),
        request=ProjectRequest(
            version=2,
            project_id=str(project.id),
            project=project.slug,
            project_revision=1,
            plan_digest="a" * 64,
            config=REQUEST.config,
        ),
    )
    scope = ProjectScope(
        name="Original",
        repositories=tuple(
            RepositoryPlan(source=r, problem="unavailable") for r in (web, docs)
        ),
    )
    assert not scope_changed(project, scan, scope)
    assert scope_changed(project, scan, None)
    for sources in (
        (web,),
        (web, docs.model_copy(update={"mode": "scan"})),
        (web.model_copy(update={"branch": None}), docs),
        (web.model_copy(update={"exclude": ("src/**",)}), docs),
        (web.model_copy(update={"repository_id": 3}), docs),
    ):
        assert scope_changed(
            project.model_copy(update={"repositories": sources}), scan, scope
        )
