# 12 — Standard review documents

[Design index](README.md) / Code Security v1.20

Every repository review produces the same set of documents, even when it yields no findings. Start with [09 Executive summary](#example-from-orders) for the decisions that need attention. Use **08 Recommendations** to plan work. Follow a recommendation through the observation index to the assessment, the files read and the evidence at the reviewed commit.

One run owns one set. In a project with several repositories, identify each repository, its role and pinned commit. Break down coverage by repository and link cross-repository claims to all the evidence they need. A supporting repository can qualify a claim about primary code. It cannot originate a finding.

## What a reviewer receives

The [local MVP](../TECHNOLOGY.md#review-data) opens the executive summary using [versioned MongoDB records](04-data-model.md#publishing-a-review) served as JSON. Link to progress, the register, all 13 documents and each observation and group. Show the run ID, scope, outcome and any reporting errors before the links.

The filenames below describe the optional [standalone export](03-architecture-and-standalone-review.md#local-inputs-and-report-files), which opens at `report.md`. Use the names without `.md` as document keys in the application. No Markdown files are required to store or display a review.

Keep `00-progress.md` and `observation-register.md` alongside the numbered documents. Progress identifies the commits, provider, model, prompt revision, optional context and its availability, current stage, completed work, blockers and next step. The register tracks concerns as they arise. Neither belongs in the finding count.

### Assessment

| Document | What the reviewer should learn |
| :---- | :---- |
| `01-project-overview.md` | What the software does, who uses it, which assets matter and which repositories and use cases the review covers. Label intended use and missing assumptions. |
| `02-source-inventory.md` | Which paths were selected, assigned, read, excluded, deferred or unavailable, with reasons. Reconcile the inventory with actual reads and link unfinished units. |
| `03-security-architecture.md` | Where data enters, moves and leaves, which identities cross trust boundaries and which connections remain uncertain. Link each established flow to the project map and evidence. |
| `04-security-controls.md` | Which protections apply, what each is meant to ensure, how the implementation meets or limits that goal, compensating controls and remaining uncertainty. Let the project determine the areas. |
| `05-dependencies.md` | What the review established about dependencies, builds, CI/CD and release safeguards. Distinguish imports, declared and locked versions, and unverified advisory status. |
| `06-deployment.md` | Which settings, defaults and infrastructure assumptions affect exposure. Separate code and container defaults, documented intent and unknown live configuration. |
| `07-test-coverage.md` | Which properties test source asserts, which paths were checked and where further assurance would help. Give a proposed check and its expected outcome. Never infer a passing test from its source. |

Use the [input rules](07-public-repositories-and-local-review-data.md#inputs-for-the-primary-reviewer) for the running host. For example, the MVP can cite an eligible lockfile. A source-only review can identify a dependency from an import but must leave its locked version unassessed. No chapter authorizes additional reads, installing dependencies, running tests or contacting a live system.

### Decisions and checks

| Document | What the reviewer should learn |
| :---- | :---- |
| `08-recommendations.md` | A proposed backlog ordered by urgency, expected benefit and prerequisites. Cover each distinct item, including proposed tests and human decisions. Link its group if any, describe the applicable conditions, estimate effort and give a way to verify the outcome. |
| `09-executive-summary.md` | A short briefing for engineering leadership. Lead with scope, strengths, significant risks, open decisions and next steps. Show gaps, assumptions and the last comparable full review. Separate new findings, existing cases, unrated concerns and assurance work. Link the counts to the index. |
| `10-groups.md` | Shared engineering goals, members, dependencies and counts, followed by ungrouped items. Link each group to its details. A group has no severity or decision of its own. |
| `11-observation-index.md` | One row per canonical item with ID, title, type, area, confidence, severity where applicable, engineering value, effort, group, prerequisites and source model. Include a duplicate map, type glossary and a view of high-value, small-effort work. |
| `12-reconciliation.md` | One row per register entry showing the source section, disposition, linked items or reason for exclusion, and any follow-up. Show totals and unresolved entries. |
| `13-validation.md` | Which checks ran, how they ran, their results and counts, failed references, unchecked work and the limits of the checks. Identify manual checks separately. |

Use the [archived V4 review](https://github.com/st3fan/local-ai-code-review-results/tree/f439f07cfd44ad30a5cf52201c30b7702f92ac2e/models/omlx-gateway-review-nemochonk-nano-knowledge-base-prompt-v4/security-review) for the chapter order. Its group and observation indexes have different numbers in the [prompt](https://github.com/st3fan/local-ai-code-review-results/blob/f439f07cfd44ad30a5cf52201c30b7702f92ac2e/REVIEW_PROMPT_V4.md#stage-4--consolidate-and-group). Code Security uses the names above for Markdown and [structured records](04-data-model.md#review-documents) for identity and links.

## From a chapter to a decision

1. **Record the concern while assessing the project.** Give each distinct concern, trade-off, test gap or important uncertainty a stable register ID. Keep all source sections, the supporting claims or the limits of the evidence, and the question it raises. Reuse the entry on a retry.
2. **Document independent decisions.** Give each supported action or decision its own detail in `observations/<itemId>.md`. Explain the expected property, current behaviour, mitigations, evidence, conditions, what could change the assessment, the proposed action and how to check it. Link every contributing register entry. One entry can lead to several decisions.
3. **Group in a second pass.** Compare the underlying decision, evidence and verification criteria. Keep the earliest equivalent item as canonical. Preserve duplicate IDs as direct aliases and retain their evidence. Keep independently verifiable work separate. For two or more items with a shared goal, explain it in `groups/<groupId>.md`. An item has at most one primary group. Record related pairs in both directions. Link dependent items to their prerequisites. This pass is separate from [independent verification](06-agent-led-security-review.md#when-a-second-reading-is-required).
4. **Build the backlog and summary.** Give each canonical item a recommended next step, including requests for information. Explain which work can start now, which can wait and which needs a decision first. Derive totals by type, area, severity, confidence, value and effort from unique items. Show groups and duplicates separately. Leave scheduling, acceptance and changes to findings to the maintainer.
5. **Reconcile in both directions.** Compare chapters 01–07 with the register again. Look for a concern that appears only in prose. Trace every item back to its entries and every entry forward to its disposition. Correct omissions and regenerate affected documents before sealing the run.

| Register disposition | Required explanation |
| :---- | :---- |
| `documented` | Link all canonical items that address the entry. |
| `merged` | Link the canonical item that already covers the same decision and explain the overlap. |
| `insufficient-evidence` | Identify what could not be established and what would settle it. |
| `out-of-scope` | Name the scope boundary and any question for the maintainer. |
| `pending` | Identify the unfinished step. Leave the report incomplete. |

A disposition describes reporting. It cannot accept a risk, dismiss a case or bypass [the service's publication rules](06-agent-led-security-review.md#from-a-draft-to-a-review-decision). Keep held and refuted drafts internal. A limitation may identify an unanswered question without presenting a withheld allegation as fact.

### Separate impact from engineering value

A report item can explain an existing finding, a supported proposal, an unrated observation or an improvement to assurance. Choose a primary type such as `control-gap`, `test-coverage-gap` or `architectural-consideration` and a separate, project-specific area. Explain confidence, engineering value and effort independently.

During classification, assign any applicable `rating.tags`: `security` for an evidenced weakness or missing required control, `ci-cd` for pipeline work, `test-coverage` for missing or incomplete test assertions and `hardening` for defense in depth. A missing test alone merits Test Coverage without Security. The canonical observation keeps the union of tags from duplicates and counts once. Tags do not affect finding identity or severity. An absent field means no tags were recorded.

For example, the V4 review separated the [container policy](https://github.com/st3fan/local-ai-code-review-results/blob/f439f07cfd44ad30a5cf52201c30b7702f92ac2e/models/omlx-gateway-review-nemochonk-nano-knowledge-base-prompt-v4/security-review/observations/OBS-011.md) from [testing that policy](https://github.com/st3fan/local-ai-code-review-results/blob/f439f07cfd44ad30a5cf52201c30b7702f92ac2e/models/omlx-gateway-review-nemochonk-nano-knowledge-base-prompt-v4/security-review/observations/OBS-012.md). The test depended on the policy decision and had high engineering value at small effort. The missing assertion alone established no failure of the control.

Show that test as **informational** in the report. It adds no finding, severity level or queue item. A supported security concern whose impact is unknown still follows [Needs Review](06-agent-led-security-review.md#when-an-observation-needs-a-severity) in the hosted application. Preserve the difference between a model proposal and a human rating.

## Example from Orders

**09 Executive summary · R-92**

The changed review finished three of four units. Orders still writes a customer note to a local log. We could not refresh the supporting access rule or establish delivery to shared logs. F-104 stays open at its existing High rating. The review added no findings. One new observation, O-27, needs a decision about access to the export audit log. R-91 remains the last complete scan.

**08 Recommendations · O-27**

Before rating O-27, ask the export owner to confirm who can read the audit log and how long entries are kept. This should be a small documentation check if the access policy and retention setting are available. Record both answers and their sources so the reviewer can assess the impact of recording customer email addresses. Leave the rating open if either answer is missing.

**Evidence trail** · The controls chapter links to [REG-001](04-data-model.md#review-documents). Its `documented` disposition points to OBS-001, the report item for O-27. [Claim C5 in A-05 cites E5](04-data-model.md#the-claim-in-assessment-a-05) for the email field. The missing platform read belongs to [U-3 and F-104](09-web-interface-and-api.md#reconcile-the-four-units). It contributes one gap. Promoting O-27 later leaves this report unchanged.

## When work is incomplete

- **Full or changed scan.** Produce all documents for the work actually in scope. Show the baseline and label unchanged or historical material. Never copy a previous conclusion into current evidence.
- **No observations.** Explain what was examined, positive evidence and limitations. Include empty indexes and an explicit statement when no action is proposed. Zero observations cannot establish safety.
- **Partial or failed scan.** Preserve validated work and all document entries. Mark unassessed sections with reasons and the next step. A planning failure has unknown coverage. A failed required read remains a gap. A justified exclusion is neither a failed read nor evidence that a control is absent.
- **Skipped scan or administrative reassessment.** Keep the run record and reason. No repository review took place, so do not issue a fresh assessment.

## How to check a report

The archived V4 review reported that its own checks passed. The [independent validator](https://github.com/st3fan/local-ai-code-review-results/blob/f439f07cfd44ad30a5cf52201c30b7702f92ac2e/README.md#validate-a-v4-review) found 10 structural errors against the prompt while the integrity checks passed. For example, the register totals agreed, but the reconciliation document lacked a row for each entry.

Have the host check the saved records and report `pass`, `fail` or `unchecked` for each check. Compare against the Code Security document contract above. The experiment's validator expects Markdown and YAML.

| Check | Example of a failure |
| :---- | :---- |
| **Structure** | A required document is absent, a record has the wrong shape or an ID occurs twice. Check requested Markdown output separately from the JSON. |
| **Integrity** | A fact cites an unread range, an item has no register link, a duplicate targets another duplicate, a dependency cycles, group links disagree or a summary counts the same item twice. |
| **Completeness** | A concern has no disposition, a canonical item has no recommended action or a required check could not run. Check the reported scope and gaps against the saved plan. |

If an input is missing, report it once and mark dependent checks unchecked with the reason. Continue independent checks. An incomplete report must identify what needs repair. A report can accurately describe a partial review. Report validation never adds a coverage unit, verifies a fix or proves the conclusions correct.

[Previous 11](11-decisions-and-delivery-plan.md) / [Design index](README.md)
