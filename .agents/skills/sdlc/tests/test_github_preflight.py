"""Regression tests for the prerequisites shared by all SDLC actions."""

from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"
spec = importlib.util.spec_from_file_location(
    "github_preflight", SCRIPTS / "github_preflight.py"
)
assert spec is not None and spec.loader is not None
preflight = importlib.util.module_from_spec(spec)
spec.loader.exec_module(preflight)


ISSUE_ACTIONS = ("idea", "objective", "intent")


class GitHubPreflightTests(unittest.TestCase):
    def setUp(self) -> None:
        self.root = Path(tempfile.gettempdir()).resolve()
        self.remote_url = "https://github.com/example/project.git"
        self.repo = {
            "full_name": "example/project",
            "default_branch": "main",
            "has_issues": True,
            "permissions": {"push": True},
        }
        self.can_create_issues = True
        self.calls: list[tuple[str, ...]] = []
        self.transport_works = True
        self.patch(preflight.shutil, "which", lambda name: name)
        self.patch(preflight, "run", self.command)

    def patch(self, target: object, name: str, replacement: object) -> None:
        change = patch.object(target, name, replacement)
        change.start()
        self.addCleanup(change.stop)

    def command(self, root: Path, *args: str, failure: str) -> str:
        self.calls.append(args)
        if args[1:] == ("--version",):
            return "version"
        if args == ("git", "rev-parse", "--show-toplevel"):
            return str(self.root)
        if args[:2] == ("git", "rev-parse"):
            return "deadbeef"
        if args[:2] == ("git", "status"):
            return ""
        if args[:3] == ("git", "remote", "get-url"):
            return self.remote_url
        if args[:2] == ("git", "ls-remote"):
            if not self.transport_works:
                raise preflight.PreflightError(failure)
            return "deadbeef\tHEAD"
        if args == ("gh", "api", "--hostname", "github.com", "--silent", "user"):
            return ""
        if args[-1] == "repos/example/project":
            return json.dumps(self.repo)
        if args[:5] == ("gh", "api", "--hostname", "github.com", "graphql"):
            self.assertNotIn("projectsV2", args[6])
            return json.dumps(
                {
                    "data": {
                        "repository": {"viewerCanCreateIssues": self.can_create_issues}
                    }
                }
            )
        self.fail(f"Unexpected command: {args}")

    def test_missing_gh_stops_before_checkout_probes(self) -> None:
        with (
            patch.object(preflight.shutil, "which", side_effect=["git", None]),
            self.assertRaisesRegex(preflight.PreflightError, "Install or repair gh"),
        ):
            preflight.check(self.root, "intent")
        self.assertEqual(self.calls, [("git", "--version")])

    def test_unrelated_local_remote_stops_before_github_calls(self) -> None:
        self.remote_url = "/tmp/project.git"
        with self.assertRaisesRegex(preflight.PreflightError, "GitHub clone URL"):
            preflight.check(self.root, "intent")
        self.assertFalse(any(args[:2] == ("gh", "api") for args in self.calls))

    def test_https_fetch_failure_stops_before_issue_access_check(self) -> None:
        self.transport_works = False
        with self.assertRaisesRegex(preflight.PreflightError, "gh auth setup-git"):
            preflight.check(self.root, "intent")
        self.assertEqual(self.calls[-1][:2], ("git", "ls-remote"))

    def test_uses_the_selected_git_remote(self) -> None:
        context = preflight.check(self.root, "intent", remote_name="upstream")
        self.assertEqual(context.remote_name, "upstream")
        self.assertIn(
            ("git", "ls-remote", "--exit-code", "--", "upstream", "HEAD"), self.calls
        )

    def test_all_actions_pass_without_project_access(self) -> None:
        for action in ("bootstrap", *ISSUE_ACTIONS):
            with self.subTest(action=action):
                self.calls.clear()
                context = preflight.check(self.root, action)
                self.assertEqual(context.github_repo, "github.com/example/project")
                graphql_calls = [
                    args for args in self.calls if args[4:5] == ("graphql",)
                ]
                self.assertEqual(len(graphql_calls), 0 if action == "bootstrap" else 1)

    def test_issue_actions_require_issues_to_be_enabled(self) -> None:
        self.repo["has_issues"] = False
        preflight.check(self.root, "bootstrap")
        for action in ISSUE_ACTIONS:
            with (
                self.subTest(action=action),
                self.assertRaisesRegex(preflight.PreflightError, "Enable Issues"),
            ):
                preflight.check(self.root, action)

    def test_issue_actions_require_permission_to_create_issues(self) -> None:
        self.can_create_issues = False
        preflight.check(self.root, "bootstrap")
        for action in ISSUE_ACTIONS:
            with (
                self.subTest(action=action),
                self.assertRaisesRegex(
                    preflight.PreflightError, "permission to create GitHub Issues"
                ),
            ):
                preflight.check(self.root, action)

    def test_disallows_a_push_url_to_a_different_repo(self) -> None:
        context = preflight.check(self.root, "intent")
        with (
            patch.object(
                preflight,
                "run",
                side_effect=["", "", "", "git@github.com:example/other.git"],
            ) as run,
            self.assertRaisesRegex(preflight.PreflightError, "same GitHub repository"),
        ):
            preflight.check_push(context, "work-branch")
        self.assertEqual(run.call_count, 4)


class DiagnosticTests(unittest.TestCase):
    def test_cli_stops_outside_a_clone_without_exposing_command_output(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            gh = root / "gh"
            gh.write_text("#!/bin/sh\necho secret-fixture >&2\n", encoding="utf-8")
            gh.chmod(0o755)
            environment = os.environ | {
                "PATH": f"{root}{os.pathsep}{os.environ['PATH']}"
            }
            result = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(SCRIPTS / "github_preflight.py"),
                    "--action",
                    "idea",
                ],
                cwd=root,
                env=environment,
                capture_output=True,
                text=True,
                check=False,
            )
        self.assertEqual(result.returncode, 2)
        self.assertIn("Clone the target GitHub repository", result.stderr)
        self.assertNotIn("secret-fixture", result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
