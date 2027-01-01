# Code Security design index

System design v1.20 / 20 December 2026

> These chapters mix the full v1 design with notes on the current application. The Orders examples, calendar schedules, changed-only reviews, independent checker and human triage API are design targets. See the [guide](guide.md) for what you can run today and [TECHNOLOGY.md](../TECHNOLOGY.md) for the technology choices.

Review selected public GitHub repositories and link each claim to the code that supports it. Each published review includes [13 standard documents](12-standard-review-documents.md#what-a-reviewer-receives), progress and an observation register. Project findings track what still needs attention across reviews.

**Version 1 scope.** Both primary and supporting repositories must be public. No GitHub credentials are required. Keep review history local and understand [what the selected provider and optional services receive](07-public-repositories-and-local-review-data.md). Scanners, feeds and project execution are outside v1.

## Where to start

Start the [local application](guide.md#docker-compose) with **fresh MongoDB and Temporal state**. Queue a full review in the browser. The worker uses [Conversational V5](03-architecture-and-standalone-review.md#the-review-engine-contract) for both single- and multi-repository projects. It applies the V4 defensive review method with the provider and model frozen at submission. Temporal coordinates the work; MongoDB stores the reports.

## Chapters in reading order

| Chapter | What it covers |
| :---- | :---- |
| [01 — Product scope and decisions](01-product-scope-and-decisions.md) | Public GitHub repositories, a worked example and the decisions that govern v1 |
| [02 — Projects, evidence and findings](02-projects-evidence-and-findings.md) | How each claim links to project code, how findings persist and how a fix is verified |
| [03 — Architecture and review execution](03-architecture-and-standalone-review.md) | Browser, API, worker, V5 contract and synthetic fixtures |
| [04 — Data model](04-data-model.md) | Entities, relationships, lifecycle, MongoDB storage and versioned contracts |
| [05 — Scheduling and recovery](05-scheduling-and-recovery.md) | Local deadlines, Temporal Workflows, ordering, retries and crash tests |
| [06 — Agent-led security review](06-agent-led-security-review.md) | How the agent reviews code and the backend measures work, coverage and verified fixes |
| [07 — Public repositories and local review data](07-public-repositories-and-local-review-data.md) | How the service verifies public access and which inputs reach each provider |
| [08 — Changed runs and reuse](08-changed-runs-and-reuse.md) | When changed code or assumptions require another review and what survives a retry |
| [09 — Web interface and API](09-web-interface-and-api.md) | Current review controls and the proposed views and API for human decisions |
| [10 — Operations and evaluation](10-operations-and-evaluation.md) | Local deployment, independent discovery, review quality and operating costs |
| [11 — Decisions and delivery plan](11-decisions-and-delivery-plan.md) | Scope, contract checks, delivery milestones and release tests |
| [12 — Standard review documents](12-standard-review-documents.md) | What each review delivers, how a concern reaches the backlog and how to check the report |

## Working with the chapters

Each chapter is independently editable. When a decision changes, update [the decision register](11-decisions-and-delivery-plan.md#v1-decisions-and-release-checks) and the chapters it affects. Keep JSON field names and examples consistent with [the versioned contracts](04-data-model.md#schema-ownership-and-migrations).
