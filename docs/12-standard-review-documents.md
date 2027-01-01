# 12 — Standard review documents

[Design index](README.md) / Code Security v1.20

Every published project review produces the same set of documents, even when it yields no findings. Start with [09 Executive summary](#example-from-orders) for the decisions that need attention. Use **08 Recommendations** to plan work. Follow a recommendation through the observation index to the assessment, the files read and the evidence at the reviewed commit.

One run owns one set. In a project with several repositories, identify each repository, its role and pinned commit. Break down coverage by repository and link cross-repository claims to all the evidence they need. A supporting repository can qualify a claim about primary code. It cannot originate a finding.

## What a reviewer receives

[Conversational V5](03-architecture-and-standalone-review.md#the-review-engine-contract) applies the V4 defensive review method. The browser opens the executive summary using [versioned MongoDB records](04-data-model.md#publishing-a-review) served as JSON. Each report contains 15 records: the 13 numbered documents below, progress and the observation register. The names are document keys, not filenames.

`00-progress` records the review request, prompt revision, outcome, unassessed chapters, missing inputs, omissions and next step. `observation-register` links concerns to assessment chapters and the [sealed evidence](04-data-model.md#review-checkpoints-and-reports). Neither record adds to the finding count. The run view also shows the pinned commits, provider, model and live progress.

### Assessment

| Document | What the reviewer should learn |
| :---- | :---- |
| `01-project-overview` | What the software does, who uses it, which assets matter and which repositories and use cases the review covers. Label intended use and missing assumptions. |
| `02-source-inventory` | Which paths were selected, read, excluded or unavailable. Distinguish the inventory from actual reads and explain gaps. |
| `03-security-architecture` | Where data enters, moves and leaves, which identities cross trust boundaries and which connections remain uncertain. Link each established flow to evidence. |
| `04-security-controls` | Which protections apply, what each is meant to ensure, how the implementation meets or limits that goal, compensating controls and remaining uncertainty. Let the project determine the areas. |
| `05-dependencies` | What the review established about dependencies, builds, CI/CD and release safeguards. Distinguish imports, declared and locked versions, and unverified advisory status. |
| `06-deployment` | Which settings, defaults and infrastructure assumptions affect exposure. Separate code and container defaults, documented intent and unknown live configuration. |
| `07-test-coverage` | Which properties test source asserts, which paths were checked and where further assurance would help. Give a proposed check and its expected outcome. Never infer a passing test from its source. |

Apply the [input rules](07-public-repositories-and-local-review-data.md#inputs-for-the-primary-reviewer) to every chapter. For example, cite an eligible lockfile only if the reader read the relevant lines. An import alone does not establish the locked version. No chapter authorizes additional reads, installing dependencies, running tests or contacting a live system.

### Decisions and checks

| Document | What the reviewer should learn |
| :---- | :---- |
| `08-recommendations` | One ordered next step, expected benefit and priority rationale per canonical observation. Include proposed tests and decisions for the maintainer. |
| `09-executive-summary` | A short briefing for engineering leadership. Lead with scope, strengths, significant risks, open decisions and next steps. Count canonical observations, duplicates and groups separately. |
| `10-groups` | Shared engineering goals and members, followed by ungrouped items. A group has no severity or decision of its own. |
| `11-observation-index` | Each canonical observation, its rating, group, related work, prerequisites and any CWE result. Preserve relationships, including duplicate links. |
| `12-reconciliation` | One row per register entry showing its disposition, linked observations or reason for exclusion, and any follow-up. |
| `13-validation` | Which checks ran on the other 14 records, how they ran, their results, counts and any problems. |

The chapter order follows the [archived V4 review](https://github.com/st3fan/local-ai-code-review-results/tree/f439f07cfd44ad30a5cf52201c30b7702f92ac2e/models/omlx-gateway-review-nemochonk-nano-knowledge-base-prompt-v4/security-review). Its group and observation indexes have different numbers in the [prompt](https://github.com/st3fan/local-ai-code-review-results/blob/f439f07cfd44ad30a5cf52201c30b7702f92ac2e/REVIEW_PROMPT_V4.md#stage-4--consolidate-and-group). Code Security uses [structured records](04-data-model.md#review-documents) for identity and links.

## From a chapter to a decision

1. **Record the concern while assessing the project.** Give each distinct concern, trade-off, test gap or important uncertainty a stable register ID. Keep all source sections, the supporting claims or the limits of the evidence, and the question it raises. Reuse the entry on a retry.
2. **Document independent decisions.** Give each supported action or decision its own observation ID. Explain the expected property, current behaviour, mitigations, evidence, conditions, what could change the assessment, the proposed action and how to check it. Link every contributing register entry. One entry can lead to several decisions.
3. **Classify and group.** Rate each observation. Keep the earliest equivalent item as canonical. Preserve duplicate IDs as direct aliases and retain their evidence. Keep independently verifiable work separate. Give two or more items with a shared goal a group ID. An item has at most one group. Record related pairs in both directions and link dependent items to their prerequisites.
4. **Build the backlog and summary.** Give each canonical item a recommended next step, including requests for information. Explain which work can start now, which can wait and which needs a decision first. Derive totals by type, area, severity, confidence, value and effort from unique items. Show groups and duplicates separately.
5. **Reconcile in both directions.** Compare the final proposal with the saved chapters and register. Trace every item back to its entries and every entry forward to its disposition. Reject changes to the saved assessment. Check the records before publication.

| Register disposition | Required explanation |
| :---- | :---- |
| `documented` | Link all canonical items that address the entry. |
| `merged` | Link the canonical item that already covers the same decision and explain the overlap. |
| `insufficient-evidence` | Identify what could not be established and what would settle it. |
| `out-of-scope` | Name the scope boundary and any question for the maintainer. |

A pending entry blocks publication. A disposition describes reporting. It cannot resolve a finding or bypass [the service's publication rules](04-data-model.md#publishing-a-review). A limitation may identify an unanswered question without presenting a withheld allegation as fact.

### Separate impact from engineering value

Each observation has a severity: `informational`, `low`, `medium`, `high` or `critical`. Choose a primary type such as `control-gap`, `test-coverage-gap` or `architectural-consideration` and a separate, project-specific area. Explain confidence, engineering value and effort independently.

During classification, assign any applicable `rating.tags`: `security` for an evidenced weakness or missing required control, `ci-cd` for pipeline work, `test-coverage` for missing or incomplete test assertions and `hardening` for defense in depth. A missing test alone merits Test Coverage without Security. The canonical observation keeps the union of tags from duplicates and counts once. Tags do not affect finding identity or severity. An absent field means no tags were recorded.

For example, the V4 review separated the [container policy](https://github.com/st3fan/local-ai-code-review-results/blob/f439f07cfd44ad30a5cf52201c30b7702f92ac2e/models/omlx-gateway-review-nemochonk-nano-knowledge-base-prompt-v4/security-review/observations/OBS-011.md) from [testing that policy](https://github.com/st3fan/local-ai-code-review-results/blob/f439f07cfd44ad30a5cf52201c30b7702f92ac2e/models/omlx-gateway-review-nemochonk-nano-knowledge-base-prompt-v4/security-review/observations/OBS-012.md). The test depended on the policy decision and had high engineering value at small effort. The missing assertion alone established no failure of the control.

Show that test as **Informational** in the report. It counts once as a canonical observation and participates in [project finding tracking](04-data-model.md#project-finding-storage-in-the-current-worker). Informational is a severity, not an unrated case for the proposed [Needs Review](06-agent-led-security-review.md#when-an-observation-needs-a-severity) queue.

## Example from Orders

This example illustrates the full v1 design with changed reviews, unit counts and a human rating queue. V5 publishes rated observations, not pending queue items.

**09 Executive summary · R-92**

The changed review finished three of four units. Orders still writes a customer note to a local log. We could not refresh the supporting access rule or establish delivery to shared logs. F-104 stays open at its existing High rating. The review added no findings. One new observation, O-27, needs a decision about access to the export audit log. R-91 remains the last complete scan.

**08 Recommendations · O-27**

Before rating O-27, ask the export owner to confirm who can read the audit log and how long entries are kept. This should be a small documentation check if the access policy and retention setting are available. Record both answers and their sources so the reviewer can assess the impact of recording customer email addresses. Leave the rating open if either answer is missing.

**Evidence trail** · The controls chapter links to [REG-001](04-data-model.md#review-documents). Its `documented` disposition points to OBS-001, the report item for O-27. [Claim C5 in A-05 cites E5](04-data-model.md#the-claim-in-assessment-a-05) for the email field. The missing platform read belongs to [U-3 and F-104](09-web-interface-and-api.md#reconcile-the-four-units). It contributes one gap. Promoting O-27 later leaves this report unchanged.

## When work is incomplete

- **Full review with gaps.** Produce all documents for the work actually in scope. Identify missing repositories, unread ranges, unassessed chapters and explained omissions. Never copy a previous conclusion into current evidence.
- **No observations.** Explain what was examined, positive evidence and limitations. Include empty indexes and an explicit statement when no action is proposed. Zero observations cannot establish safety.
- **Failure or cancellation before publication.** Preserve accepted evidence, checkpoints and saved documents. Distinguish an unpublished review from a published report with no observations. A justified exclusion is neither a failed read nor evidence that a control is absent.
- **Planned changed reviews and reassessments.** For a changed review, show the baseline and label unchanged or historical material. A skipped scan or administrative reassessment should keep its reason without issuing a fresh assessment.

## How to check a report

The archived V4 review reported that its own checks passed. The [independent validator](https://github.com/st3fan/local-ai-code-review-results/blob/f439f07cfd44ad30a5cf52201c30b7702f92ac2e/README.md#validate-a-v4-review) found 10 structural errors against the prompt while the integrity checks passed. For example, the register totals agreed, but the reconciliation document lacked a row for each entry.

The [worker’s validator](../backend/codesec/report.py) checks the saved records against the Code Security contract above. It reports `pass`, `fail` or `unchecked` for each check. Publication requires all three checks to pass. The archived experiment’s validator expects Markdown and YAML, not these records.

| Check | Example of a failure |
| :---- | :---- |
| **Structure** | A required document is absent, a record has the wrong shape or a document key occurs twice. |
| **Integrity** | A fact cites an unread range, an item has no register link, a duplicate targets another duplicate, a dependency cycles, group links disagree or a summary counts the same item twice. |
| **Completeness** | A concern has no disposition, a canonical item has no recommended action or a required check could not run. Check the reported scope and gaps against the saved plan. |

If an input is missing, report it once and mark dependent checks unchecked with the reason. Continue independent checks. An incomplete report must identify what needs repair. A report can accurately describe a partial review. Report validation never adds a coverage unit, verifies a fix or proves the conclusions correct.

[Previous 11](11-decisions-and-delivery-plan.md) / [Design index](README.md)
