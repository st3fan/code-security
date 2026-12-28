# Technology

## Python toolchain

Target **CPython 3.15** for development and CI. Pin `3.15` in `.python-version` and declare `requires-python = ">=3.15"` in `pyproject.toml`.

Use `uv` to manage Python, the project environment, dependencies and commands. Keep project metadata, dependency groups and tool settings in `pyproject.toml`. Add runtime dependencies with `uv add` and development tools with `uv add --dev`. Commit `uv.lock` and review dependency changes with the lockfile diff. Use `uv sync --locked` to reproduce the environment from a checkout.

## Types and contracts

Type all Python code, including private helpers, scripts, tests and fixtures. Annotate parameters and return values, including `-> None`, and declare types for fields and shared state. Use concrete type arguments for collections. Let `ty` infer local types when they are unambiguous. Prefer native syntax such as `list[str]`, `str | None` and `type` aliases.

Validate untrusted input once at each boundary with Pydantic. Share [domain types](docs/04-data-model.md#one-set-of-pydantic-domain-models) across the Review Engine, MongoDB and JSON API. Use immutable requests and discriminated unions for [review work and results](docs/03-architecture-and-standalone-review.md#the-review-engine-contract). Keep provider-specific types behind the engine interface.

Use `object` and narrow unknown values before use. Avoid `Any`, untyped dictionaries and casts that bypass validation. If an external library lacks usable types, isolate the exception in its adapter and explain any rule-specific suppression at the affected line. Do not disable checks across a package or exclude tests.

## Local application

Run Code Security from a Git checkout. Store current project settings in MongoDB and keep schedule definitions in Python. Start MongoDB and Temporal with [Docker Compose](docs/guide.md#local-development). Run the Python worker separately from the API so reviews can continue when the UI is offline.

Serve the local UI with FastAPI, Uvicorn and plain HTML, CSS and JavaScript. Bind to loopback only. Show projects, run history, progress, coverage gaps and observations with their evidence. Open each review at its executive summary. Link the recommendations, supporting chapters and checks even when the review has no findings.

Require OpenID Connect outside explicit local development, starting with Pocket ID. Missing or invalid configuration locks every endpoint with a standalone 503 warning. Use a confidential authorization code client with PKCE and bounded server-side sessions. Keep secrets and tokens out of the browser and logs. Identify users by issuer and subject. Recheck groups before using permissions that are 15 minutes old. Deny access if the check fails.

Enforce installation-wide view, triage and admin roles in FastAPI. In OIDC mode, require operator opt-in for edits and DEBUG access. Starting a review requires a base role, separate run permission and operator approval for the repositories, even for admins. Attribute changes to the actor separately from immutable reports.

The anonymous development user has all application permissions, including editing Projects, Providers, model catalogs, review/CWE model preferences and eligible observations' CWE corrections, and reading saved DEBUG data. No separate edit or DEBUG access switch is required. This user can add and review any public GitHub repository without an operator allow-list; `CODESEC_MANUAL_PROJECTS` does not restrict anonymous runs. Keep same-origin, public-source validation and revision checks on writes. Server-managed OIDC configuration and secrets are not editable settings. Require independent, explicit approval for credential destinations and private-threat-model sharing. DEBUG capture remains opt-in on the worker. Confirm the exact source scope, remote processing and charges before review submission. Resolve the latest default-branch commit at confirmation, then freeze the plan, including the provider, endpoint, protocol and exact model ID.

Seed an empty project catalog from [projects.json](backend/codesec/projects.json). Use a native BSON ObjectId for ownership and a permanent unique slug for links. Keep threat models local by default. Project edits cannot confirm a review, start a run or move earlier reviews.

Store provider settings and static model IDs in MongoDB. Seed only an empty catalog at startup. Keep credentials in the worker. Catalog edits cannot authorize new credential destinations. For both discovery and inference the worker must verify the provider, HTTPS endpoint and token variable against trusted configuration and refuse redirects. Discovery sends no source code.

## Workflows and scheduling

Use [Temporal Schedules and Workflows](docs/05-scheduling-and-recovery.md) to trigger reviews, coordinate long-running work and recover after interruption. Use Pydantic AI's [TemporalDurability](https://ai.pydantic.dev/durable_execution/temporal/) in the worker. Keep Workflow code deterministic. Run model requests, tool calls, repository reads and database writes in Activities.

Bound retries and timeouts. A worker can reuse recorded results on replay, but an interrupted Activity may run again. Make writes safe to repeat. Keep credentials out of workflow history and protect retained model messages like review data.

## Review Engine

Use the [V4 defensive review prompt](https://github.com/st3fan/local-ai-code-review-results/blob/498377af4798a6e926aa5fb108fd5bed5c2db2e1/REVIEW_PROMPT_V4.md) as the review method. Assess existing controls across source, tests, documentation, dependency manifests, build and release workflows, configuration and deployment files. Distinguish repository defaults from actual deployment.

Review a pinned commit of each configured public GitHub repository using read-only access. Default to anonymous requests. The reader may use a dedicated public-read token (`CODESEC_GITHUB_TOKEN`) for GitHub REST metadata to increase quota. Always verify public visibility and identity, and download raw files anonymously. Keep the token out of model inputs, review data, workflow history and logs.

Conversational V3 acquires the pinned source with anonymous Git over HTTPS instead of per-file downloads. Filter before requesting blobs. Do not check out or execute repository files. Keep local Git data separate from the agent's private, writable scratch directory. Workspace retention is an explicit worker debugging option. Reports and recovery must not depend on retained directories.

Use Pydantic AI's Agent loop and typed tools for V3. Harness CodeMode runs optional analysis scripts in Monty with resource limits and no filesystem mounts, external modules or network. Expose only bounded source text and scratch operations to scripts. Only direct line reads issue evidence. Checkpoint verified receipts and the structured handoff, never the agent transcript or working files.

Cite paths and lines at that commit. The optional local knowledge base explains recommended practices; only project evidence establishes what the project does. Treat both as untrusted data. Never execute project code, install its dependencies or perform active testing.

Use Pydantic AI with a provider and model selected for each run. Local inference and hosted services are both supported choices. Require explicit configuration for remote processing. Never fall back to a hosted provider when a local run fails. Keep provider credentials out of review inputs, reports and logs.

## Review data

Use [MongoDB](docs/04-data-model.md#mongodb-persistence-and-concurrency) with async PyMongo from the first MVP. Store versioned BSON records and validate them with Pydantic. MongoDB owns review history. Temporal owns workflow execution. A reader must be able to open a completed report from MongoDB alone.

Every full or changed review includes the [13 standard documents](docs/12-standard-review-documents.md), progress and an observation register. Link the [report records](docs/04-data-model.md#review-documents) to the run, inventory, observations and coverage. Keep completed reports immutable. Generate human-readable views from these records. Files are optional exports or test fixtures.

Adapt V4's output instructions to JSON. Keep IDs, ratings, evidence locations, register entries, group membership, duplicate links and reconciliation results structured. Narrative fields may contain Markdown. The UI must not parse Markdown or YAML to recover data. Render model text as untrusted content.

Record the reviewed commit, prompt revision, provider, model, knowledge base availability, progress and incomplete work. Preserve the distinction between observations and groups. Count each canonical observation once and keep severity, confidence, engineering value and effort separate.

Capture concerns while assessing each area. Link each to an observation or explain the exclusion. Group related work in a second pass before deriving recommendations and summary counts. Keep assurance improvements visible even when no direct security impact is established.

## Testing and quality

Keep Ruff, ty and pytest in the locked `dev` group. Enable Ruff's `ANN` rules to catch missing annotations and explicit `Any` in signatures. Use ty to check how values flow through those signatures. Run the same checks locally and in GitHub Actions after `uv sync --locked`:

```sh
uv run --locked ruff format --check .
uv run --locked ruff check .
uv run --locked ty check --error-on-warning
uv run --locked pytest
```

Use typed, offline fixtures for routine tests so CI needs no model credentials. Test the engine without a web server, MongoDB or Temporal. Exercise [empty, partial and inconsistent reports](docs/11-decisions-and-delivery-plan.md#report-acceptance-cases). In separate integration tests, verify the MongoDB-to-JSON round trip and [worker recovery](docs/05-scheduling-and-recovery.md#recovery-tests) with scripted inference. Keep live model evaluations separate from deterministic tests.

Check JSON structure separately from cross-record integrity and review completeness. For example, a well-formed observation can reference a missing group, and a consistent report can still have unfinished work. The upstream V4 validator checks Markdown files, so it cannot validate these JSON records directly.
