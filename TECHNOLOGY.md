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

Serve the local UI with FastAPI, Uvicorn and plain HTML, CSS and JavaScript. Bind to loopback only. Show projects, run history, progress, coverage gaps and observations with their evidence. Open each review at its executive summary. Link the recommendations, supporting chapters and checks even when the review has no findings. The UI and `/v1` API have no accounts or authentication; everyone who can reach them has the same development access.

Register the [read-only findings MCP server](docs/guide.md#reference-findings-from-a-coding-agent) at `/mcp` only when `CODESEC_MCP_BEARER_TOKEN` is nonblank. Require that bearer token on MCP requests. Keep it separate from the worker’s outgoing CWE token.

The anonymous development user has all application permissions, including editing Projects, Providers, model catalogs, the default review model and eligible observations' CWE corrections, and reading saved DEBUG data. No separate edit or DEBUG access switch is required. This user can add and review any public GitHub repository without an operator allow-list; `CODESEC_MANUAL_PROJECTS` does not restrict anonymous runs. Keep same-origin, public-source validation and revision checks on writes. Server-managed OIDC configuration and secrets are not editable settings. Show model attempt status and usage without storing raw prompts or responses.

Trust the configured review provider and optional [CWE MCP service](docs/guide.md#configure-cwe-mcp) without per-run confirmation. At submission, validate the project scope and review model, resolve the latest commit on each configured branch and freeze the provider, endpoint, protocol, exact model ID and worker’s CWE MCP endpoint. When configured, the service receives observations and cited public evidence even when the review model is local. Otherwise skip mapping.

Seed an empty project catalog from [projects.json](backend/codesec/projects.json). Use a native BSON ObjectId for ownership and a permanent unique slug for links. Project edits cannot start a run or move earlier reviews.

Freeze any saved [threat model](docs/guide.md#use-a-private-threat-model) at submission. When discovery produces observations, automatically send them and the verified snapshot to the selected review model in a separate request. Keep the private Markdown out of discovery, CWE mapping, reports, DEBUG and Workflow history.

Store provider settings and static model IDs in MongoDB. Seed only an empty catalog at startup. Trust catalog editors to choose the HTTPS endpoint and `LLM_API_KEY_*` variable. Discovery uses the saved settings. Inference uses the settings frozen at submission. Keep credentials in the worker and refuse redirects for both operations. Discovery sends no source code.

## Workflows and scheduling

Use [Temporal Schedules and Workflows](docs/05-scheduling-and-recovery.md) to trigger reviews, coordinate long-running work and recover after interruption. Keep Workflow code deterministic. Run Pydantic AI model requests, tool calls, repository reads and database writes in Activities. Checkpoint accepted turns in MongoDB so Workflow history needs no source text or model conversations.

Bound retries and timeouts. A worker can reuse recorded results on replay, but an interrupted Activity may run again. Make writes safe to repeat. Never resend an unconfirmed model request. Keep credentials out of Workflow history.

## Review Engine

Use [Conversational V5](backend/codesec/reviewer_v5) for every project, including a single repository. It applies the [V4 defensive review method](https://github.com/st3fan/local-ai-code-review-results/blob/498377af4798a6e926aa5fb108fd5bed5c2db2e1/REVIEW_PROMPT_V4.md). Assess existing controls across source, tests, documentation, dependency manifests, build and release workflows, configuration and deployment files. Distinguish repository defaults from actual deployment.

Keep the [review version](backend/codesec/review_contract.py) internal. Record it as a number in the frozen plan and worker checkpoint. Reject missing or incompatible versions on recovery. The API and browser expose provider and model choices only.

Review a pinned commit of each configured public GitHub repository using read-only access. Verify public visibility and numeric repository identity at submission and whenever acquiring source, including unfinished reader retries. Download source anonymously. The reader may use a dedicated public-read token (`CODESEC_GITHUB_TOKEN`) for GitHub REST metadata to increase quota. Keep the token out of model inputs, review data, workflow history and logs.

V5 establishes public access when the worker acquires the pinned source over anonymous Git. Once the reader seals the evidence, the same active run may continue sending those excerpts to approved destinations and publish its report without rechecking GitHub, even if visibility or ownership later changes. Verify the seal, frozen scope, approvals and active run locally. Never use the seal to authorize another run or additional source. A new repair comparison still verifies the public repository before querying GitHub.

Filter before requesting blobs over Git HTTPS. Do not check out or execute repository files. Keep local Git data separate from the agent's private, writable scratch directory. Workspace retention is an explicit worker debugging option. Reports and recovery must not depend on retained directories.

Use Pydantic AI's Agent loop and typed tools for reading. Harness CodeMode runs optional analysis scripts in Monty with resource limits and no filesystem mounts, external modules or network. Expose only bounded source text and scratch operations to scripts. Only direct line reads issue evidence. Checkpoint verified receipts and the structured handoff, never the agent transcript or working files. Assess and report in bounded pages over the sealed evidence.

Cite paths and lines at that commit. The optional local knowledge base explains recommended practices; only project evidence establishes what the project does. Treat both as untrusted data. Never execute project code, install its dependencies or perform active testing.

Use Pydantic AI with a provider and model selected for each run. Local inference and hosted services are both supported choices. Require explicit configuration for remote processing. Never fall back to a hosted provider when a local run fails. Keep provider credentials out of review inputs, reports and logs.

## Review data

Start V5-only installations with fresh MongoDB and Temporal state. Do not migrate old reports, backfill findings or reuse prior Workflow histories. Preserve recovery and immutable history within the new installation.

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
