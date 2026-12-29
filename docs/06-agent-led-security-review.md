# 06 — Agent-led security review

[Design index](README.md) / Code Security v1.20

## How the agent leads a review

The [engine](03-architecture-and-standalone-review.md#the-review-engine-contract) receives the sorted file list, optional threat model and relevant earlier findings. The host directs the [shared runtime](03-architecture-and-standalone-review.md#one-runtime-for-two-hosts). [Independent verification](11-decisions-and-delivery-plan.md#g14-optional-independent-verification) is off by default.

![Project mapping, review, optional challenge and reconciliation lead to a proposal, queue entry or held or refuted draft.](images/review-stages.png)

<details>
<summary>Mermaid source</summary>

```mermaid
flowchart TD
    A["Code and context"] --> B["1 · Map project"]
    B --> C["2 · Review case"]
    B --> G["Coverage gaps"]
    C -->|Required| D["3 · Challenge"]
    C -->|Off or exempt| E["4 · Reconcile"]
    D --> E
    E --> F["Propose or queue"]
    E --> H["Hold or refute"]
```

</details>

### 1 Map the system

The engine proposes a map of responsibilities and links. The backend checks it against the inventory and plans required units, including components with no earlier findings.

### 2 Review current code and revisit earlier decisions

The backend hands out files in the planned order. The agent compares earlier claims with current code, explains what changed and cites the evidence for each fact. The threat model guides impact assessment.

Capture [assessment notes](04-data-model.md#review-documents) as each component is read. Record working controls, limitations and open decisions even when there is no proposal. Link substantive concerns to the register while their evidence is available. The seven assessment chapters organize the results. They leave room for project-specific areas.

### 3 Check selected claims when enabled

When the [project policy](#when-a-second-reading-is-required) requires it, start a fresh reading of the exact claim, current references and labelled assumptions. Withhold earlier verdicts and the draft rating. This step uses the same review budget.

### 4 The backend reconciles and records

The backend checks citations, context and required verdicts. It matches stable identities, publishes supported findings and routes eligible unrated observations to [Needs Review](#when-an-observation-needs-a-severity). It retains unsupported drafts and earlier decisions.

Then [reconcile the register and group related work](12-standard-review-documents.md#from-a-chapter-to-a-decision) across components. Prepare recommendations and the executive summary from the reconciled set. This reporting step runs with either verification setting and adds no review unit. A newly identified security concern must go through the same evidence and routing checks as any other proposal.

## A project map built from code

In full scan R-91 the agent maps responsibilities across two repositories. Each solid conclusion below has a code reference. Delivery to the shared log remains an open question.

![The Orders service writes a local log. Forwarding to the shared logs that support staff can read remains unknown.](images/orders-project-map.png)

<details>
<summary>Mermaid source</summary>

```mermaid
flowchart TD
    A["Orders service"] -->|E1| B["Local log record"]
    B -->|Forwarding unknown| C["Shared logs"]
    D["Access code"] -->|E2| E["Support role"]
    C -->|Permission in code| E
```

</details>

### Keep source facts distinct from assumptions

Map responsibilities using program definitions, references and test source. Attach current source IDs. Link assumptions and prior findings separately. A missing connection in the code stays unresolved even if the project documents describe it.

| Responsibility | Material available | Review result |
| :---- | :---- | :---- |
| **Order processing** | `orders-api` at `9bc71af`, evidence E1 | The service includes a customer note in a local record. |
| **Log delivery** | No supporting implementation in scope | The contents of any downstream record are unknown. |
| **Support access** | `platform` at `60a2b5e`, E2 | The access function permits the support role to read shared logs. |
| **Deployment** | Revision 4 describes production use | The agent considers real orders when rating impact. The document cannot establish which code is deployed. |

### Components without findings

The backend [reconciles the inventory](11-decisions-and-delivery-plan.md#g13-source-inventory-and-map-quality) on every review. Track assignments separately from reads. A file can be mapped but unread. Even a component with no findings needs a [saved result](#how-the-backend-determines-completion).

Only repositories in `scan` mode can originate observations. A `context` repository can support or challenge an assessment. Short commit IDs in this example are display labels. Store the full commit per repository.

## Which previous findings belong in a review?

Give the primary agent a short history for the work it is reviewing. Include open and resolved findings from the same project. Ask what has changed, whether a resolved concern has returned and which previous assumptions still hold.

### Select context for each component

| Situation | Context supplied to the primary agent |
| :---- | :---- |
| **Same responsibility** | Include earlier findings for the component, its source references and relevant supporting code. Follow a stable identity across a move. |
| **Changed assumptions** | Include cases whose rationale relied on a changed threat section. If the mapping is unclear, broaden the review and record the uncertainty. |
| **Resolved finding** | Supply the earlier claim, reason, verified run and fix evidence or accepted condition when available. Check current code before reporting a recurrence. |
| **No relevant history** | Supply an empty list. Keep the component in scope. The agent can still identify a new concern. |

### A follow-up on F-104

R-91 covers both repositories. The source establishes the write and a permission. The answer about delivery is incomplete even though all required code was reviewed.

```json
{
  "question": "Does the current source establish delivery to shared logs?",
  "result": "incomplete",
  "observation": "Local write and permission confirmed. Delivery is unknown.",
  "claims": [
    {"id": "C1", "text": "The order service writes customer notes to its local log.",
     "evidenceIds": ["E1"]},
    {"id": "C2", "text": "The access rule permits support staff to read shared logs.",
     "evidenceIds": ["E2"]}
  ],
  "evidenceIds": ["E1", "E2"],
  "nextEvidence": ["Source linking the local record to shared logs."]
}
```

### Bound the history without losing work

Send the finding ID and version, concise claim, earlier rationale and disposition, and the source locations needed for comparison. Keep raw event histories out of the request. Split large sets across review units. List any deferred cases in coverage. Reserve time for code with no known findings.

## From the file list to review results

The [runtime](03-architecture-and-standalone-review.md#one-runtime-for-two-hosts) generates [one sorted list](11-decisions-and-delivery-plan.md#g15-file-selection-and-review-order) from the pinned commits and project filters. Reviewers use that list throughout the run. The threat model and history provide context without changing which paths qualify.

### Returning to Orders after a threat model change

| Situation | Agent decision |
| :---- | :---- |
| **Prior context** | F-104 was first rated Low for synthetic orders. Revision 4 describes real orders. The agent checks whether the same behaviour is still present. |
| **Current source** | The agent reads the current local write and support function. E1 and E2 confirm the write and permission. It cites the current versions of both. |
| **Unresolved relationship** | No supplied code connects the local write to shared logs. Retain the condition. Drop any claim that someone actually read a note. |
| **Updated assessment** | Explain why real orders could increase impact. Preserve the earlier decision. Orders opted in, so the rating proposal needs a second reading. |
| **Remaining work** | Continue through the selected files. A supported conclusion about one component cannot complete the rest of the review. |

### When workers finish out of order

**Keep the original positions.** If one worker takes the first file and another takes the second, the second may finish first. Store its result under its original path. The first file stays outstanding.

**Resume safely.** On retry, continue with unfinished work from the saved list. The highest completed position does not tell the backend which earlier files are still pending.

**Respect the budget.** Preserve completed results and report unfinished [review units](#how-the-backend-determines-completion). A file can support several units. Completing a file alone cannot finish a unit.

**Project order** · [Strict FIFO](05-scheduling-and-recovery.md#which-run-is-allowed-to-write) still governs runs within each project. Workers can interleave file work in the same run. The next run for that project waits for the current run to finish.

## When a second reading is required

[Independent verification](11-decisions-and-delivery-plan.md#g14-optional-independent-verification) is off by default. If enabled, a fresh reader gets the exact claim, current references and labelled threat assumptions. Withhold earlier findings and the first reader’s rationale, confidence and rating.

### What can actually be established?

| Claim in the Orders case | Evidence that settles it | Limit of the conclusion |
| :---- | :---- | :---- |
| **A note is written locally.** | E1 cites the relevant record at the reviewed commit. | Establishes the local write. It says nothing about final delivery. |
| **Code permits a support role to read shared logs.** | E2 is the access function. | It establishes a permission in source. Actual use and deployment remain unknown. |
| **Support saw a customer's note.** | No such evidence was provided. | Remove this assertion. At most, describe possible exposure with explicit conditions. |
| **A test helper writes the note.** | In a separate example, E3 is the complete helper source. It writes only an order ID and outcome. | Contradicts the statement about that helper. The production code needs its own reading. |

### When the project opts in

**Require a check** for a new finding, an unrated queue item, a proposed rating change, a proposed High or Critical rating or a current cross-repository claim. Carrying forward a human rating or a historical citation alone adds no check. Hold the draft and record a gap if a required check cannot finish.

**Choose one verdict for the disputed claim.** `supported` applies to the exact stated claim, including explicit conditions. `narrower` means only part is justified. `contradicted` needs positive, applicable counterevidence. `insufficient` means a deciding fact is missing.

**Check each fact.** A valid line number alone cannot establish meaning. Remove unsupported statements and recheck any revised claim that requires verification. Keep a contradiction separate from an evidence gap.

**Always required** · Validate current [evidence per claim](02-projects-evidence-and-findings.md#code-evidence-for-every-claim) in both modes. The optional second reading cannot replace [fix verification](#how-the-agent-verifies-a-fix). Never run project code or contact a live target.

## The structured proposal

When F-104 first appears, E1 and E2 support two facts. Revision 3 informs severity. Forwarding remains a condition.

```json
{
  "summary": "The order service writes customer notes to its local log.",
  "remediation": "Log the order ID and outcome only.",
  "exposure": "Support could read notes if they reach shared logs unredacted.",
  "rationale":
    "E1 shows the write. Revision 3 describes synthetic orders.",
  "confidence": "Medium",
  "proposedSeverity": "Low",
  "unknowns":
    ["The code shown does not establish forwarding, redaction or actual deployment."],
  "claims": [
    {"id": "C1", "text": "The order service writes customer notes to its local log.",
     "evidenceIds": ["E1"]},
    {"id": "C2", "text": "The access rule permits support staff to read shared logs.",
     "evidenceIds": ["E2"]}
  ],
  "evidenceIds": ["E1", "E2"]
}
```

### Orders has enabled the second reader

```json
{
  "verdict": "supported",
  "claim": "Support could read notes if they reach shared logs unredacted.",
  "reason":
    "E1 shows a local write. E2 grants access. Neither shows delivery.",
  "evidenceIds": ["E1", "E2"],
  "missing": ["Source showing whether the note reaches shared logs unchanged."]
}
```

### Application checks

1. **Shape.** Use [structured output](https://pydantic.dev/docs/ai/core-concepts/output/). Reject extra fields and model-supplied workflow decisions.
2. **References.** Require unique claim IDs. The top-level `evidenceIds` must equal the union of the [individual citations](02-projects-evidence-and-findings.md#code-evidence-for-every-claim). Check every ID against the source supplied to that reader.
3. **Meaning.** Keep the two facts separate. Do not turn possible delivery into an observed event.

**First observation** · No prior finding applies to this claim. Use revision 3, empty `priorFindings` and null target fields. Open F-104 only after the required check supports it.

## From a draft to a review decision

Build `ReviewRecord` 1.7 from a valid proposal and the frozen context. The service owns routing. Store [component results](04-data-model.md#proposals-and-immutable-review-records) separately. A recheck can refresh evidence without proposing or queuing a finding.

| Record field | Owner and contents |
| :---- | :---- |
| `schemaVersion`**,** `binding` | Pin identity, inputs, evidence, policy and `independentVerification`. The service computes `checkRequired` for each draft. Validate both fields against the accepted run. |
| **Project context in** `binding` | `threatModelRevision` is nullable. `priorFindings` lists the supplied finding IDs and versions. They may differ from the target of the write. |
| `proposal` | Each fact has an ID, text and current evidence IDs. Include the narrative, confidence, severity and unknowns. The queue requires [two extra fields](#when-an-observation-needs-a-severity). |
| `check` | Use null when no check is required. If required, a null value means the check is missing. A recorded verdict applies only to the exact claim. |
| `route` | The service records `propose`, `queue`, `hold` or `refuted` on an immutable review record. |

### Route a validated result

1. **Validate first.** Reject malformed drafts and missing or unknown citations before creating a record. Check the run, context and write target. Preserve newer decisions on conflict.
2. **Refute a contradiction.** A `contradicted` verdict preserves the counterevidence. Keep existing findings unchanged.
3. **Hold unsupported drafts.** Hold a valid draft if support is insufficient or confidence is unknown. If `checkRequired` is true, only `supported` allows publication or queuing.
4. **Queue an unrated observation.** Require current evidence, known confidence and both explanations. Match existing identities first and keep their ratings.
5. **Propose a rated result.** Apply the same evidence and check requirements. Preserve human decisions. Never treat an omitted second reading as a positive verdict.

### Record a human decision

A severity edit requires `expectedVersion`, `assessmentId`, severity and a note. Acceptance or override sets `reviewState` to `reviewed`. A stale change returns 409.

[Promotion](09-web-interface-and-api.md#review-queue-api) gives a queued observation its first finding ID and a human rating. A rating alone cannot resolve or reopen a finding.

## When an observation needs a severity

A reviewer can be confident about what the code does and still lack the facts needed to rate its impact. G5 gives this case a visible place in [Needs Review](09-web-interface-and-api.md#needs-review). The service never assigns Low as a fallback.

### Which result goes where?

| Situation | Service action |
| :---- | :---- |
| **Supported and rated** | Follow the normal finding workflow. Match an existing identity before creating a provisional finding. |
| **Supported, impact unknown** | Require [code for each fact](02-projects-evidence-and-findings.md#code-evidence-for-every-claim), known confidence, null severity and both explanations. Require a supported verdict only if [enabled](11-decisions-and-delivery-plan.md#g14-optional-independent-verification) for this new case. |
| **Evidence incomplete** | Reject missing or invalid citations. Hold a valid draft if support is uncertain or a required check is missing. Evidence is mandatory in both modes. |
| **Contradicted** | Retain the refutation and supporting record internally. Never close an existing finding on that basis. |

### O-27 / Customer email in the export audit log

On R-92 the agent cites E5 in `demo/orders-api`, `internal/exports/audit.go`, lines 18-22. A second reader confirms that the audit entry includes an email address. Confidence is High. Threat model revision 4 does not establish the audience or retention period for this log.

**Why severity is unknown** (`unratedReason`). The impact depends on who reads the information and how long it remains available.

**Information needed** (`informationNeeded`). Confirm which roles can read the audit log and how long entries are kept.

### Preserve one decision across scans

Store one versioned [review item](04-data-model.md#one-identity-across-repeated-observations) in `review_items` per project and identity. Link each run and assessment. Index pending items by project, first-seen date and ID. Save decisions and reasons in `review_events`, unique by item and version.

On repeat scans, update the pending item in place. A later supported rating can produce one provisional finding and retire the item atomically. Keep an unchanged dismissal suppressed. Reconsider it when evidence or a relevant assumption changes. If a rated finding already exists, keep its rating and attach the new assessment to its history.

**Concurrency** · A scan and a [human decision](09-web-interface-and-api.md#review-queue-api) must both check the current item version and identity. Only one transition can win. A late result cannot recreate a promoted item or undo a dismissal.

## How the worker calls the engine

The worker invokes the [shared runtime](03-architecture-and-standalone-review.md#one-runtime-for-two-hosts). The default engine uses one Pydantic AI reader. A project can opt into a fresh checker for [selected claims](#when-a-second-reading-is-required).

### Durable agent execution

Configure the worker's Pydantic AI `Agent` with [TemporalDurability](https://ai.pydantic.dev/durable_execution/temporal/). Declare the agents on `PydanticAIWorkflow` and register `PydanticAIPlugin` on the Temporal client. Run the agent loop in Workflow code. Model requests and supported tools run as Activities so a worker can replay completed steps individually. The offline CLI uses the same engine without the durability capability.

Use stable agent and model identifiers. Replay representative histories before changing Workflow code and keep compatible workers for in-flight runs. Bound each conversation to a review unit. Pass IDs for bulk data and checkpoint accepted units in MongoDB. For large reviews, use Continue-As-New between units before approaching history limits. Carry the same application run ID, pinned inputs and remaining budget forward.

Activity arguments and results can persist in Temporal history, including model messages and tool output. Minimize excerpts, bound payloads and restrict access to history, the Temporal UI and backups. Resolve provider credentials inside Activities. Never pass them through the Workflow. Do not copy raw conversations to the review report or diagnostics.

| Work | Responsibility |
| :---- | :---- |
| `scan_project` | Pin inputs. Use the runtime to reconcile the proposed map and validate component results and rechecks. Save units, check [fix evidence](#how-the-agent-verifies-a-fix) and finalize coverage. |
| `review_finding` | Call `review_unit` for an independent check with the pinned profile and fresh context. Withhold earlier verdicts. An `EvidenceCheck` cannot confirm a repair. |
| `reassess_project` | Mark affected findings and components for the next scan when the threat model changes. This task does not run inference or refresh evidence. |

### Keep review steps durable

Store the engine ID, build, interface revision, model, prompt and policy versions, input digest, evidence, threat revision, earlier finding versions and usage with the run and its units. Keep this [history](11-decisions-and-delivery-plan.md#g11-review-history-and-backups) in MongoDB after Temporal history expires. Only the backend changes plans and coverage.

### Bound each conversation

The worker enforces the [review budget](11-decisions-and-delivery-plan.md#g12-scheduling-on-a-single-host) and reserves capacity before a call. Charge reads, retries, corrections and checks. The reference engine also uses Pydantic AI [request limits](https://pydantic.dev/docs/ai/core-concepts/agent/#usage-limits). If required work cannot finish, record the gap.

**Access** · The worker checks source requests against the pinned inventory. The agent cannot fetch arbitrary documents, read the database, schedule jobs or execute commands. See [the input rules](07-public-repositories-and-local-review-data.md#public-source-and-local-project-context).

## How the backend determines completion

The backend uses the [runtime](03-architecture-and-standalone-review.md#one-runtime-for-two-hosts) to [reconcile the inventory](11-decisions-and-delivery-plan.md#g13-source-inventory-and-map-quality) when planning and before finalizing every review. It checks each required unit against a saved result. A complete run can have zero findings and still miss issues.

### Build the plan from the selected scope

| Unit | When the backend requires it |
| :---- | :---- |
| **Component review** | Reconcile the [selected files](11-decisions-and-delivery-plan.md#g15-file-selection-and-review-order) with the plan. Group unassigned primary files into required component reviews. Unresolved files keep the unit unfinished. Record exclusions separately. |
| **Finding recheck** | Include every open finding in a full scan. For a changed scan, include the affected cases. Record an explicit result even when a missing input prevents verification. |
| **Independent check** | Add a unit only if the project enabled [verification](11-decisions-and-delivery-plan.md#g14-optional-independent-verification) and the [claim requires it](#when-a-second-reading-is-required). A completed check may disagree. Disabled means zero units. |

Store a stable unit ID, kind, subject, question, required inputs and result reference or gap reason. Register new obligations together with the result that creates them. The required count may increase. A timeout, retry or budget limit cannot remove work from the plan.

### Count each finished unit once

1. **Check the result.** Require a saved answer for the exact unit and pinned inputs. Validate the schema, required reads and [code citations](02-projects-evidence-and-findings.md#code-evidence-for-every-claim). A model response or a finished scheduler task alone cannot complete a unit.
2. **Distinguish uncertainty from missing work.** On R-91 the available code left delivery uncertain after all required reads. On R-92 a required read failed. Keep that inconclusive recheck for history and leave its unit unfinished. Human decisions never count as units.
3. **Finalize once.** Wait for active retries. Reconcile the latest plan and inventory. Check the attempt and plan revision, count distinct finished units and save atomically. Reject late writes. Show one [gap per unfinished unit](09-web-interface-and-api.md#reading-coverage-from-the-api).

**Terminal states** · A scan is `complete` when the required stages finish and publish a validated report with usable evidence. Count unfinished coverage units as gaps, even on a complete scan. A started scan is `failed` if it stops before publication or has no usable assessment. Use `skipped` only before work starts. Only a comparable successful full scan without coverage gaps advances `lastCompleteScan`.

## What the project review returns

Give the engineering team one answer at project level, even when there are no new findings. Compute counts from the reviewed records, show which obligations remain open, and distinguish the latest attempt from the last full baseline.

### Example / Orders after a review with gaps

**The destination remains uncertain.** Orders writes a customer note to its local log. Current supporting code was unavailable on R-92. Keep the previous human rating and identify E2 as historical.

| Project review field | Example value and interpretation |
| :---- | :---- |
| **Scope** | The worker read `demo/orders-api`. It could not refresh `demo/platform`. The changed scan finished three of four [required units](#how-the-backend-determines-completion). |
| **New findings** | Zero. R-92 opened no rated findings. |
| **Existing findings** | F-104 stays Open. U-3 refreshes E1 in A-04. E2 remains historical. [Verification](#how-the-agent-verifies-a-fix) is inconclusive. The human High rating stands without a new proposal or checker unit. |
| **New observations** | One. The independent check of O-27 finished. The email in the export audit log needs a human rating. |
| **Next evidence** | Current source for the access function and any in-scope implementation linking the two logs. Actual deployment is a human question. |
| **Baseline** | R-91 remains the last scan with full coverage. R-92 finished with gaps and cannot establish a fix. |

### Keep two measures of completion

**Source coverage** compares checked repositories and components with the [reconciled inventory](11-decisions-and-delivery-plan.md#g13-source-inventory-and-map-quality). Track exclusions, unsupported languages and unavailable inputs separately. Assigning a file to a component does not prove it was read.

**Review coverage** counts completed units by kind. The [run detail](09-web-interface-and-api.md#reading-coverage-from-the-api) lists each gap and reason. The missing code blocks U-3. A pending human decision about O-27 has no effect on coverage.

Link the summary and [standard documents](12-standard-review-documents.md#example-from-orders) through the [published manifest](04-data-model.md#publishing-a-review) in `project_reviews`. The [Runs view](09-web-interface-and-api.md#runs-and-coverage) keeps `newFindings` and `newObservations` separate. Neither counter includes register rows, groups or assurance work. Later decisions change the pending total and leave the documents and historical counts intact.

## How the agent verifies a fix

A full scan explicitly revisits each open finding. This recheck remains mandatory even when [independent verification](11-decisions-and-delivery-plan.md#g14-optional-independent-verification) is off. The service checks current evidence and coverage before applying any transition.

### Three outcomes for the original claim

| Result | Meaning and effect |
| :---- | :---- |
| `still_present` | Current citations establish that the relevant behaviour persists. Record the observation. Reopen the same finding if the behaviour has returned after a verified fix or removal. |
| `fix_confirmed` | A comparable full scan has rechecked the required code. Resolve automatically and distinguish a repair from verified removal. Preserve the [evidence and run](09-web-interface-and-api.md#confirming-a-verified-fix). |
| `inconclusive` | State which part could not be verified and list the missing evidence. Keep the finding open. Do not reuse a superseded confirmation. |

### When is a scan comparable?

1. **Recheck the original behaviour.** Use a later full scan of the same project. Verify that the primary commit is the fix or a descendant. Revisit all relevant supporting code at the commits pinned for this run. Verify each repository’s lineage separately.
2. **Account for changed scope.** Follow moved code. For removal, verify the change and cite current code showing why the earlier behaviour is gone. A missing file, an exclusion or a failed read leaves a gap unless the change can be established.
3. **Explain the result.** Compare relevant changes in review policy, instructions, model and threat assumptions. Identical versions are unnecessary. A narrower review or a change of assumptions alone cannot prove a repair. Unrelated pending observations do not block confirmation.

### Record the recheck separately

Validate `FixVerification`. Tie each fact to [current code](02-projects-evidence-and-findings.md#code-evidence-for-every-claim). A decisive result requires source evidence and no gaps. An inconclusive result needs a blocker and may have no claims if nothing could be verified. Silence never verifies a fix.

Store the result in `fix_verifications` under project, finding and run, with the reviewed version, commit set and input digest. Publish a confirmation only after the scan finishes successfully and the service checks coverage. Expose the latest result in finding detail and retain prior checks in history.

**R-92** · E1 still shows a local write. The agent cannot refresh the supporting code. Record an inconclusive recheck of the full concern and keep E2 historical. Neither incomplete coverage nor a clean inbox can qualify for a fixed resolution.

[Previous 05](05-scheduling-and-recovery.md) / [Design index](README.md) / [Next 07](07-public-repositories-and-local-review-data.md)
