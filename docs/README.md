# Code Security design index

System design v1.20 / 20 December 2026

> This document describes the full v1 design. For the narrower MVP scope and current technology choices, see [TECHNOLOGY.md](../TECHNOLOGY.md).

Review selected public GitHub repositories with an optional threat model and prior findings. Keep the review local and link each claim to the code that supports it. Each review produces [13 standard documents](12-standard-review-documents.md#what-a-reviewer-receives) covering the assessment, recommendations, executive summary and checks.

**Version 1 scope.** Both primary and supporting repositories must be public. No GitHub credentials are required. The agent uses project context to assess impact. Findings stay local. Scanners, feeds and project execution are outside v1.

## Where to start

Start the [local development services](../README.md#local-development) with Docker Compose. Temporal coordinates scheduled reviews. MongoDB stores the review documents that the read-only MVP presents. See [the architecture](03-architecture-and-standalone-review.md), [data model](04-data-model.md) and [delivery plan](11-decisions-and-delivery-plan.md). The standalone CLI is an offline development tool.

## Chapters in reading order

| Chapter | What it covers |
| :---- | :---- |
| [01 — Product scope and decisions](01-product-scope-and-decisions.md) | Public GitHub repositories, a worked example and the decisions that govern v1 |
| [02 — Projects, evidence and findings](02-projects-evidence-and-findings.md) | How each claim links to project code, how findings persist and how a fix is verified |
| [03 — Architecture and standalone review](03-architecture-and-standalone-review.md) | Separate hosts, the engine contract, standalone CLI and reproducible tests |
| [04 — Data model](04-data-model.md) | Entities, relationships, lifecycle, MongoDB indexes and schema evolution |
| [05 — Scheduling and recovery](05-scheduling-and-recovery.md) | Local deadlines, Temporal Workflows, ordering, retries and crash tests |
| [06 — Agent-led security review](06-agent-led-security-review.md) | How the agent reviews code and the backend measures work, coverage and verified fixes |
| [07 — Public repositories and local review data](07-public-repositories-and-local-review-data.md) | How the service verifies public access and keeps project context local |
| [08 — Changed runs and reuse](08-changed-runs-and-reuse.md) | When changed code or assumptions require another review and what survives a retry |
| [09 — Web interface and API](09-web-interface-and-api.md) | Four browser views, run coverage, human decisions and the 19-operation API |
| [10 — Operations and evaluation](10-operations-and-evaluation.md) | Local deployment, independent discovery, review quality and operating costs |
| [11 — Decisions and delivery plan](11-decisions-and-delivery-plan.md) | Final scope, contract checks, standalone milestone and hosted release tests |
| [12 — Standard review documents](12-standard-review-documents.md) | What each review delivers, how a concern reaches the backlog and how to check the report |

## Working with the chapters

Each chapter is independently editable. When a decision changes, update [the decision register](11-decisions-and-delivery-plan.md#v1-decisions-and-release-checks) and the chapters it affects. Keep JSON field names and examples consistent with [the versioned contracts](04-data-model.md#schema-ownership-and-migrations).
