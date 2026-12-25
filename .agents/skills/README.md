# Repository-local skills

This checkout includes `sdlc` for Stefan's Development Lifecycle and `gh-stack` for stacked PRs. Agents that discover `.agents/skills/` can use them without user-wide copies. Reload skills or start a new agent session after checking out an update. If a user-wide copy shadows a local skill, select the repository copy; do not silently overwrite the user's installation.

## Sources and local adaptations

- [`sdlc`](sdlc/SKILL.md): [`st3fan/sdlc-skill`, `skills/sdlc`](https://github.com/st3fan/sdlc-skill/tree/5a3b7b273b668a39fd7888e2ad7d454cb5339213/skills/sdlc), commit `5a3b7b273b668a39fd7888e2ad7d454cb5339213`. Includes its scripts, tests, templates, references and Codex metadata. This upstream revision has no license file; Stefan authorized importing his skill through [Intent #158](https://github.com/st3fan/code-security/issues/158). No license grant is inferred for other uses.
- [`gh-stack`](gh-stack/SKILL.md): [`github/gh-stack`, `skills/gh-stack`](https://github.com/github/gh-stack/tree/80b6d6e910cc1b7eaa26b961d7721ade21084fed/skills/gh-stack), commit `80b6d6e910cc1b7eaa26b961d7721ade21084fed`. The skill and references are unchanged; the upstream [MIT license](gh-stack/LICENSE) is included.

SDLC's Python files follow this repository's Ruff formatting/import rules and its scripts have executable permissions. Its scoped Ruff configuration retains Python 3.10 syntax compatibility; it does not lower the application's Python 3.15 requirement. The preflight test loads its sibling script explicitly so type checking does not depend on a runtime `sys.path` change. Workflow instructions and templates otherwise retain upstream content. Repository-local onboarding and approval boundaries live in root `AGENTS.md` and `HUMANS.md`; preserve those when reviewing future Bootstrap refreshes of the generic templates.

## Prerequisites and permissions

SDLC's scripts require Python 3.10+, Git and authenticated GitHub CLI access to this repository. From the repository root, check access without creating an Issue or PR:

```sh copy Copy SDLC Preflight
python3 .agents/skills/sdlc/scripts/github_preflight.py --action intent
```

gh-stack requires Git 2.36+, authenticated GitHub CLI and the separate `github/gh-stack` extension. Installing its skill does not install that executable, change Git configuration or enable GitHub's stacked-PR feature. Check an existing installation with `gh stack --help`; if the extension is missing, install it deliberately in your own development environment with `gh extension install github/gh-stack`. If GitHub reports stacked PRs unavailable for this repository, stop and report that limitation rather than claiming the stack succeeded.

The scripts and CLI can create Issues and PRs, push or rewrite branches, merge stacks and prune branches when invoked. Read their selected action before running it and retain the repository's separate human approvals. No installation, update or verification should start a review, send source to a model provider, change shared settings or exercise live stack mutations just to prove the skills are present.

## Updating the copies

1. Open or continue a GitHub Intent for the update and obtain implementation approval. Choose exact upstream commits; there is no automatic update job or tracking of moving branches.
2. Review the upstream diff, licenses, scripts, templates and instructions before replacing files. Copy each full `skills/<name>/` package from its selected revision, including referenced support files and upstream tests, but no nested `.git` directory or home-directory symlink. Retain gh-stack's upstream license.
3. Reapply only the documented local adaptations, then update the source revisions and adaptation list above. Keep local repository guidance and approval boundaries intact; discuss any material upstream behavior change.
4. Run the repository's Ruff and ty checks, the bundled SDLC tests, the read-only preflight, and skill discovery/reference checks in a clean checkout without global copies. Review the diff and deliver a PR; merge only after separate approval.

The bundled SDLC tests use temporary local Git repositories and a fake GitHub CLI; they do not create real GitHub objects:

```sh copy Copy Skill Tests
uv run --locked python -m unittest discover -s .agents/skills/sdlc/tests -v
```

The Python CI workflow runs these tests separately from the application's pytest suite. If local Git signing or URL rewrites interfere with the fake repositories, isolate Git configuration for this test command only. When placing test temporary directories inside a checkout, also set `GIT_CEILING_DIRECTORIES` to the temporary-directory root so the outside-a-clone test cannot discover its parent repository. Do not change the real repository's signing or authentication settings.
