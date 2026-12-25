#!/usr/bin/env python3
"""Check the local clone and GitHub access before SDLC work."""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import signal
import subprocess
import sys
from pathlib import Path
from typing import NamedTuple
from urllib.parse import urlsplit

TIMEOUT = 30
ISSUE_ACCESS_QUERY = """
query($owner: String!, $name: String!) {
  repository(owner: $owner, name: $name) {
    viewerCanCreateIssues
  }
}
"""


class PreflightError(ValueError):
    """A failed prerequisite with instructions safe to show to the user."""


class Remote(NamedTuple):
    host: str
    repository: str
    transport: str


class Context(NamedTuple):
    root: Path
    remote_name: str
    remote: Remote
    default_branch: str
    can_push: bool

    @property
    def github_repo(self) -> str:
        return f"{self.remote.host}/{self.remote.repository}"


def run(root: Path, *args: str, failure: str) -> str:
    environment = os.environ | {
        "GH_PROMPT_DISABLED": "1",
        "GIT_OPTIONAL_LOCKS": "0",
        "GIT_TERMINAL_PROMPT": "0",
        "SSH_ASKPASS_REQUIRE": "never",
        "GCM_INTERACTIVE": "never",
    }
    try:
        # Detach from the controlling terminal so SSH cannot ask for input there.
        with subprocess.Popen(
            args,
            cwd=root,
            env=environment,
            start_new_session=True,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            encoding="utf-8",
            errors="replace",
        ) as process:
            try:
                output, _ = process.communicate(timeout=TIMEOUT)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                process.communicate()
                raise PreflightError(
                    f"Check timed out after {TIMEOUT} seconds. {failure}"
                ) from None
    except OSError:
        raise PreflightError(failure) from None
    if process.returncode:
        # Command arguments and output can contain remote credentials.
        raise PreflightError(failure)
    return output.strip()


def parse_remote(url: str) -> Remote:
    """Resolve the repository identity without retaining credentials from the URL."""
    if "://" in url:
        parsed = urlsplit(url)
        scheme, host, path = (
            parsed.scheme,
            parsed.hostname or "",
            parsed.path.lstrip("/"),
        )
    else:
        match = re.fullmatch(r"(?:[^@/:]+@)?([a-zA-Z0-9.-]+):([^:]+)", url)
        scheme, host, path = ("ssh", *match.groups()) if match else ("", "", "")
    repository = path.rstrip("/").removesuffix(".git")
    if (
        scheme not in {"ssh", "https"}
        or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9.-]*", host)
        or not re.fullmatch(r"[\w.-]+/[\w.-]+", repository, re.ASCII)
        or any(part in {".", ".."} for part in repository.split("/"))
    ):
        raise PreflightError("Use the target GitHub repository's SSH or HTTPS URL.")
    host = "github.com" if host.lower() == "ssh.github.com" else host.lower()
    return Remote(host, repository, scheme)


def transport_help(remote: Remote) -> str:
    if remote.transport == "ssh":
        return (
            "Check your SSH key, ssh-agent, verified host key, and repository access."
        )
    return (
        f"Check your HTTPS credentials. If using gh as the credential helper, run "
        f"`gh auth login --hostname {remote.host} --git-protocol https` and "
        f"`gh auth setup-git --hostname {remote.host}`."
    )


def check_issue_access(root: Path, remote: Remote) -> None:
    owner, name = remote.repository.split("/")
    issue_help = f"Cannot verify Issue access. Check your gh account's access to {remote.repository}."
    output = run(
        root,
        "gh",
        "api",
        "--hostname",
        remote.host,
        "graphql",
        "-f",
        f"query={ISSUE_ACCESS_QUERY}",
        "-f",
        f"owner={owner}",
        "-f",
        f"name={name}",
        failure=issue_help,
    )
    try:
        can_create = json.loads(output)["data"]["repository"]["viewerCanCreateIssues"]
    except (ValueError, KeyError, TypeError):
        raise PreflightError(issue_help) from None
    if not can_create:
        raise PreflightError(
            "Ask a repository admin to grant permission to create GitHub Issues."
        )


def check(root: Path, action: str, remote_name: str = "origin") -> Context:
    uses_issues = action in {"objective", "idea", "intent"}
    for tool in ("git", "gh"):
        failure = f"Install or repair {tool} and make sure it is available on PATH."
        if shutil.which(tool) is None:
            raise PreflightError(failure)
        run(root, tool, "--version", failure=failure)

    clone_help = "Clone the target GitHub repository and rerun the SDLC action from that checkout."
    root = Path(
        run(root, "git", "rev-parse", "--show-toplevel", failure=clone_help)
    ).resolve()
    run(root, "git", "rev-parse", "--verify", "HEAD^{commit}", failure=clone_help)
    if action == "bootstrap" and run(
        root,
        "git",
        "status",
        "--porcelain",
        "--untracked-files=all",
        failure=clone_help,
    ):
        raise PreflightError(
            "The worktree is not clean. Commit or stash unrelated edits first."
        )
    remote_help = f"Set the target GitHub clone URL on remote {remote_name}, or select it with --remote NAME."
    urls = run(
        root,
        "git",
        "remote",
        "get-url",
        "--all",
        "--",
        remote_name,
        failure=remote_help,
    ).splitlines()
    if not urls:
        raise PreflightError(clone_help)
    try:
        remote = parse_remote(urls[0])
    except ValueError:
        raise PreflightError(remote_help) from None

    auth_help = (
        f"GitHub CLI authentication failed on {remote.host}. Check network access and the active account "
        f"with `gh auth status --hostname {remote.host}`, or sign in with `gh auth login --hostname {remote.host}`."
    )
    run(
        root,
        "gh",
        "api",
        "--hostname",
        remote.host,
        "--silent",
        "user",
        failure=auth_help,
    )
    repo_help = (
        f"Check that your gh account can access {remote.repository} on {remote.host}."
    )
    settings = run(
        root,
        "gh",
        "api",
        "--hostname",
        remote.host,
        f"repos/{remote.repository}",
        failure=repo_help,
    )
    try:
        repo = json.loads(settings)
        default_branch = repo["default_branch"]
        full_name = repo["full_name"].lower()
        can_push = bool(repo["permissions"]["push"])
    except (ValueError, KeyError, TypeError, AttributeError):
        raise PreflightError(repo_help) from None
    if full_name != remote.repository.lower():
        raise PreflightError(
            f"Update remote {remote_name} to use the current GitHub repository name."
        )
    if repo.get("archived") or repo.get("disabled"):
        raise PreflightError(
            "Use an active GitHub repository. Restore this repository if work should resume here."
        )
    if not default_branch:
        raise PreflightError(
            "Initialize the GitHub repository with a default branch and clone it before starting SDLC."
        )
    if uses_issues and not repo.get("has_issues"):
        raise PreflightError(
            "Enable Issues in the repository settings for this SDLC action."
        )

    run(
        root,
        "git",
        "ls-remote",
        "--exit-code",
        "--",
        remote_name,
        "HEAD",
        failure=f"Git could not read remote {remote_name}. {transport_help(remote)}",
    )
    if uses_issues:
        check_issue_access(root, remote)
    return Context(root, remote_name, remote, default_branch, can_push)


def check_push(context: Context, branch: str) -> None:
    root, remote_name, remote = context.root, context.remote_name, context.remote
    ref = f"refs/heads/{branch}"
    run(
        root,
        "git",
        "check-ref-format",
        ref,
        failure="Supply a valid destination branch name for the push check.",
    )
    if branch == context.default_branch:
        raise PreflightError(
            "Use a short-lived branch for SDLC work. The default branch is protected by the workflow."
        )
    if not context.can_push:
        raise PreflightError(
            "Ask a repository admin to grant your active gh account repository write access."
        )
    identity_help = "Configure Git author identity with `git config user.name` and `git config user.email`."
    for identity in ("GIT_AUTHOR_IDENT", "GIT_COMMITTER_IDENT"):
        run(root, "git", "var", identity, failure=identity_help)

    push_url_help = f"Configure one push URL for {remote_name} pointing to the same GitHub repository as the fetch URL."
    urls = run(
        root,
        "git",
        "remote",
        "get-url",
        "--push",
        "--all",
        "--",
        remote_name,
        failure=push_url_help,
    ).splitlines()
    try:
        push_remote = parse_remote(urls[0]) if len(urls) == 1 else None
    except ValueError:
        raise PreflightError(push_url_help) from None
    if not push_remote or (push_remote.host, push_remote.repository.lower()) != (
        remote.host,
        remote.repository.lower(),
    ):
        raise PreflightError(push_url_help)
    run(
        root,
        "git",
        "-c",
        "push.followTags=false",
        "push",
        "--dry-run",
        "--no-verify",
        "--recurse-submodules=no",
        "--",
        remote_name,
        f"HEAD:{ref}",
        failure=f"Git could not dry-run a push to remote {remote_name}. {transport_help(push_remote)}",
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--root", type=Path, default=Path.cwd(), help="Path in the target clone"
    )
    parser.add_argument(
        "--action", required=True, choices=("bootstrap", "objective", "idea", "intent")
    )
    parser.add_argument(
        "--remote",
        default="origin",
        metavar="NAME",
        help="Target Git remote (default: origin)",
    )
    parser.add_argument(
        "--push-branch",
        metavar="BRANCH",
        help="Also check write access, identity and push transport",
    )
    args = parser.parse_args()
    try:
        context = check(args.root, args.action, remote_name=args.remote)
        if args.push_branch:
            check_push(context, args.push_branch)
    except PreflightError as error:
        print(f"sdlc preflight: {error}", file=sys.stderr)
        return 2
    print(f"SDLC preflight passed for {context.github_repo}.")
    if args.push_branch:
        print(
            "Push transport passed. GitHub may still enforce branch rules on the real push."
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
