# Technology

## Local application

Run Code Security from a Git checkout with Python 3.14, type annotations and uv. Commit the lockfile. For the MVP, keep the project list and review schedule in Python. Run periodic reviews locally without a separate job service.

Serve a read-only UI with FastAPI, Uvicorn and plain HTML, CSS and JavaScript. Bind to loopback only. Show projects, run history, progress, coverage gaps and observations with their evidence. Open each review at its executive summary. Link the recommendations, supporting chapters and checks even when the review has no findings. The MVP has no accounts, authentication, project administration or triage actions.

## Review Engine

Use the [V4 defensive review prompt](https://github.com/st3fan/local-ai-code-review-results/blob/498377af4798a6e926aa5fb108fd5bed5c2db2e1/REVIEW_PROMPT_V4.md) as the review method. Assess existing controls across source, tests, documentation, dependency manifests, build and release workflows, configuration and deployment files. Distinguish repository defaults from actual deployment.

Review a pinned commit of each configured public GitHub repository using anonymous, read-only access. Cite paths and lines at that commit. The optional local knowledge base explains recommended practices; only project evidence establishes what the project does. Treat both as untrusted data. Never execute project code, install its dependencies or perform active testing.

Use Pydantic AI with a provider and model selected for each run. Local inference and hosted services are both supported choices. Require explicit configuration for remote processing. Never fall back to a hosted provider when a local run fails. Keep provider credentials out of review inputs, reports and logs.

## Review data

Store each run in its own local directory under the project ID. Use versioned JSON validated with Pydantic as the source of truth. Keep completed runs immutable. The MVP needs no database.

Every full or changed review includes the [13 standard documents](docs/12-standard-review-documents.md), progress and an observation register. Store the [report records](docs/04-data-model.md#review-documents) alongside the run, inventory, observations and coverage. Generate the human-readable documents from these records. Keep the report within the run directory and outside the reviewed checkout.

Adapt V4's output instructions to JSON. Keep IDs, ratings, evidence locations, register entries, group membership, duplicate links and reconciliation results structured. Narrative fields may contain Markdown. The UI must not parse Markdown or YAML to recover data. Render model text as untrusted content.

Record the reviewed commit, prompt revision, provider, model, knowledge base availability, progress and incomplete work. Preserve the distinction between observations and groups. Count each canonical observation once and keep severity, confidence, engineering value and effort separate.

Capture concerns while assessing each area. Link each to an observation or explain the exclusion. Group related work in a second pass before deriving recommendations and summary counts. Keep assurance improvements visible even when no direct security impact is established.

## Testing and quality

Use pytest and Ruff for tests, linting and formatting in GitHub Actions. Use offline fixtures for routine tests so CI needs no model credentials.

Check JSON structure separately from cross-record integrity and review completeness. For example, a well-formed observation can reference a missing group, and a consistent report can still have unfinished work. The upstream V4 validator checks Markdown files, so it cannot validate these JSON records directly.
