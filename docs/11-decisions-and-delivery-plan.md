# 11 — Decisions and delivery plan

[Design index](README.md) / Code Security v1.20

## V1 decisions and release checks

The 16 decisions describe the full v1 design and its release checks, not a list of implemented features. Calendar dispatch, multiple queued runs per project, review units, independent verification and human triage are planned. G3 excludes external scan results from v1.

**Findings MCP ([#230](https://github.com/st3fan/code-security/issues/230)).** Only start the [read-only findings server](guide.md#reference-findings-from-a-coding-agent) when the API has a dedicated bearer token. Verify that missing or incorrect credentials cannot discover tools or read findings. The worker’s outgoing CWE credentials are independent.

**Manual reviews ([#321](https://github.com/st3fan/code-security/issues/321)).** Use [Conversational V5](03-architecture-and-standalone-review.md#the-review-engine-contract) for every full project review. Keep the review version internal. Freeze the [configured review provider, model and optional CWE MCP endpoint](09-web-interface-and-api.md#use-configured-providers) at submission. Verify that missing CWE configuration skips mapping and stale model selections block submission. The selected model automatically receives any saved threat model when there are observations to assess. Start with fresh MongoDB and Temporal state.

**Local scan queue ([#221](https://github.com/st3fan/code-security/issues/221)).** The [scan queue](09-web-interface-and-api.md#local-scan-queue) can cancel one or more manual scans by exact ID. Verify that cancellation survives worker downtime, prevents publication if it commits first and never targets a replacement run.

### P0 / Prove the work survives a failure

| ID and boundary | Decision for v1 | Acceptance check |
| :---- | :---- | :---- |
| **G1 · Dispatch** | **Decided.** Temporal schedules and runs reviews. MongoDB owns accepted runs and published reports. Check execution generation on writes. | **Verification pending.** Run the [two-worker fault tests](05-scheduling-and-recovery.md#recovery-tests) on a real replica set. Require one durable outcome, unchanged retry limits and a valid next deadline. |
| **G2 · Ordering** | **Decided.** Strict FIFO per project. Retries hold their place. Projects can run in parallel. A failed or partial full scan keeps full coverage due. | **Verification pending.** Test [ordered claims](05-scheduling-and-recovery.md#which-run-is-allowed-to-write) through delayed delivery, retries and pause. Keep both manual IDs. After resume or scope change, require the next scheduled full scan even after manual success. |
| **G3 · External results** | **Outside v1.** No external scanners, imported reports or vulnerability feeds. | No v1 work remains. Scheduled and manual reviews follow [the same source path](02-projects-evidence-and-findings.md#from-a-public-repository-to-a-citation). |
| **G4 · Review inputs** | Discover concerns from public code. Keep private interpretation and eligible repair checks separate. Require current source citations. | **Verification pending.** Run the [input tests](07-public-repositories-and-local-review-data.md#verifying-what-reaches-each-reader) and compare [first and repeat reviews](10-operations-and-evaluation.md#first-reviews-and-repeat-reviews). Reject cross-project data and execution. A required model call cannot be skipped. |

### G1 and G2 / One recovery and ordering test

Accept scheduled run 41, then manual runs 42 and 43. Attempt to start 43 and 42 first. Neither may claim the project. Replace the worker during an Activity retry for 41. Let a second project run during backoff. Verify that 41 keeps its budget and commits once, then 42 and 43 start in sequence. Record the application run ID, Workflow ID, Activity ID and attempt.

**API scope · G16** · The [19 operations](#g16-the-v1-api-contract) cover the four browser views and local automation. The contract review and the remaining live checks are summarized together.

## Review and coverage decisions

The service keeps review results local. G10 defines the [shared contract tests](#g10-canonical-models-and-shared-fixtures). G11 defines [what the service keeps](#g11-review-history-and-backups) and who is responsible for backups.

### P1 / Review and coverage

| Topic | Decision for v1 | Acceptance case |
| :---- | :---- | :---- |
| **G5 · Unrated observations** | **Decided for v1.** Queue supported concerns with unknown severity in [Needs Review](09-web-interface-and-api.md#needs-review). | **Verification pending.** Retry O-27 and race two decisions. Require one outcome. |
| **G6 · Comparable coverage** | [Start tracking](04-data-model.md#project-finding-storage-in-the-current-worker) on the first completed project review, even with zero observations. [#223](https://github.com/st3fan/code-security/issues/223) makes project findings authoritative. Automatically resolve a fix or removal on [explicit verification](06-agent-led-security-review.md#how-the-agent-verifies-a-fix) in a later comparable full scan. Reopen on confirmed recurrence. | **Worker checks.** Gaps and silence leave status unchanged. Verified changes resolve findings without changing the earlier report. Assess live model accuracy separately. |
| **G7 · Supporting evidence** | **Decided for v1.** Link [each factual claim](02-projects-evidence-and-findings.md#code-evidence-for-every-claim) to current project code at a line, function, section or file. | **Verification pending.** Swap citations. Reject unsupported delivery. Keep only C1 current on R-92. |
| **G8 · Review completion** | **Decided for v1.** The backend counts [required units](06-agent-led-security-review.md#how-the-backend-determines-completion) once. Produce the [standard documents](12-standard-review-documents.md) independently of finding count. Pending human decisions do not delay completion. | **Verification pending.** Replay a result. Check [3 of 4 on R-92](09-web-interface-and-api.md#reading-coverage-from-the-api), full success, total failure and a legitimate skip. Test report completeness separately. |
| **G9 · Public repositories** | **Decided for v1.** Require [public access](02-projects-evidence-and-findings.md#from-a-public-repository-to-a-citation) when acquiring either repository mode, even with a host token for REST quota. | Reject non-public reads. Verify that V5 can finish from sealed evidence without GitHub. |

### G9 / A simpler boundary for v1

**Eligibility.** Use GitHub visibility for both primary and supporting code. A public repository qualifies without a license classification step. Private and internal repositories remain outside scope.

**Source handling ([#320](https://github.com/st3fan/code-security/issues/320)).** Verify public identity before each anonymous Git acquisition, including on reader restart. Allow an optional [public-read token](07-public-repositories-and-local-review-data.md#what-stays-local) for REST requests only. Save every accepted excerpt and receipt and [seal the evidence for that run](05-scheduling-and-recovery.md#when-does-recovery-need-github). Do not archive entire source trees.

**Local results.** A public project can still have an unpublished finding or a private threat model. Protect the local records and observe the [limits on sharing](07-public-repositories-and-local-review-data.md#inputs-for-the-primary-reviewer). Never execute project code.

**Example** · The Orders project has two public repositories. If the platform repository becomes private after V5 seals its excerpts, the same review can still use them. A new repair comparison that cannot verify public access leaves the finding open.

## G10. Canonical models and shared fixtures

The API and worker use the [same Pydantic domain models](04-data-model.md#one-set-of-pydantic-domain-models). The following proposed triage cases pair a validated internal result with service context and the exact JSON the client should receive.

### One fixture set for both contracts

| Boundary | What the integration test should prove |
| :---- | :---- |
| **O-27 and O-28 · Queue** | Orders opts in for O-27. A separate project leaves verification off for O-28. Both require current evidence, known confidence, null severity and both explanations. |
| **R-92 · Inconclusive** | The recheck of F-104 carries current E1 and one missing input. Preserve the explanation and blocker. Historical E2 cannot support a current claim. |
| **R-94 · Verified** | The alternative timeline returns `fix_confirmed` and current E6 and E7. F-104 leaves open totals and remains visible as Resolved. |
| **Storage round trip** | Write the record and its service context. Read it back by identity. Compare typed values and UTC timestamps at storage precision. |
| **API response** | Expand each evidence ID to a location from this run. Check the full JSON against `expected`. Never expose `_id`, input digests, raw checks or routing fields. |
| **Negative cases** | Reject a malformed project ID, a missing required check, stale evidence, a mismatched run and duplicate claims. Verify that rejection leaves no partial write. |
| **Storage boundary** | Start with fresh state. Reject incompatible records and missing identity fields instead of inferring a plan or rewriting history. |
| **Release** | Rebuild the schemas. Fail CI on unexplained differences. Rerun these cases against the HTTP routes and a MongoDB replica set. |

### Files and verification status

The [implemented contracts](04-data-model.md#schema-ownership-and-migrations) are defined in Python. [`examples.review` and `examples.temporal_scan`](03-architecture-and-standalone-review.md#synthetic-fixtures) use deterministic synthetic data only. [Report tests](../tests/test_report.py) check reconciliation independently of [worker integration](../integration/test_hosted.py). Neither fixture demonstrates model quality or implements the proposed triage API.

### Report acceptance cases

Use these cases to check the [report records](04-data-model.md#review-documents). The partial Orders case assumes the planned triage workflow.

For integration, publish each valid case to MongoDB, stop the worker and Temporal, and read the report through a fresh API process. Compare the JSON to the original typed values: all 13 numbered documents, progress, register links, evidence paths and lines, group membership, gaps and counts. Repeat publication after a lost acknowledgment. Require identical content and one manifest. Reject a conflicting second write.

| Case | Expected result |
| :---- | :---- |
| **No observations** | Produce all 13 documents, progress, register and navigation. Explain the scope and controls. Empty indexes and recommendations agree with the summary. |
| **Assurance only** | List one proposed regression test with a checkable outcome. The index and backlog each link to it. Count the Informational observation once in the summary and project tracking. |
| **One concern in two chapters** | Trace both sections to the same register entry. Keep a policy decision and its regression test as two items in one group. A duplicate mention adds no item. |
| **Missing or inconsistent data** | Remove a chapter, break a group link and leave an entry pending in separate fixtures. Require a structure, integrity and completeness error respectively. Mark dependent checks unchecked when input is absent. |
| **Partial R-92** | Reproduce the [summary and action for O-27](12-standard-review-documents.md#example-from-orders). Count U-3 once. Replay the run, then promote O-27 in the hosted fixture. The saved documents and original counts stay unchanged. |
| **Safe rendering** | Render the saved JSON in the browser. Verify each internal link. Include untrusted titles and paths. Check that report content cannot trigger outside requests. |

## G11. Review history and backups

**Decided for v1.** Keep the complete review history for the lifetime of each project. The infrastructure operator owns backups and restores. A reviewer must be able to explain an earlier decision even when the original commit is unavailable. Restore only coordinated backups of this version. There is [no migration from previous installations](04-data-model.md#schema-ownership-and-migrations).

### What the hosted application keeps

| Record | Retention rule |
| :---- | :---- |
| **Project history** | Keep the current settings and the plan, pinned context, [inventory decisions](#g13-source-inventory-and-map-quality), coverage and gaps for each run. Preserve failed and cancelled runs. Full revision history and scheduled work are planned. |
| **Review history** | Keep evidence references, assessments, [review documents](12-standard-review-documents.md), rechecks and every finding event. Record the actual provider, model and prompt revision. Resolving a finding never removes its history. |
| **[Conversational V5](04-data-model.md#review-checkpoints-and-reports) evidence** | Keep every original public excerpt and receipt from accepted reader turns for the project's lifetime, including pending, skipped and uncited text on failed and cancelled runs. Back up `review_input_files`, `review_inputs`, `hosted_runs` and `review_turns` with the runs, plans, inventories and reports. An incomplete set remains inspectable but cannot enter assessment. |
| **Operational data** | Keep retry state until work settles. Store review results separately so cleanup cannot erase a decision or its evidence. Proposed retention targets for routine diagnostics and replay keys are 30 days and 24 hours respectively. |
| **Source and prompts** | Discard temporary Git data and scratch files after use. Keep repository IDs, commits, paths, lines and digests with the evidence. Protect [Activity payloads](06-agent-led-security-review.md#durable-agent-execution) and limit closed Workflow retention independently. |

[DEBUG](09-web-interface-and-api.md#reading-a-review) shows attempt metadata, saved documents and Temporal history. It does not store raw provider prompts or response bodies.

### What the infrastructure operator owns

The operator protects [MongoDB backups](https://www.mongodb.com/docs/manual/core/backups/) and Temporal persistence separately. For a coordinated backup, pause dispatch, stop accepting writes and drain workers before taking snapshots. Restore with workers stopped. Compare open Workflows with unfinished MongoDB runs before resuming. Resolve mismatched generations and missing starts using the [recovery rules](05-scheduling-and-recovery.md#which-run-is-allowed-to-write). Never reissue a completed review to rebuild history. The application provides no backup API.

### Suggested operator targets and acceptance tests

1. **Protect the database.** Keep 30 nightly encrypted backups off the host. Store keys separately. Target at most 24 hours of lost changes and recovery within four hours.
2. **Test cleanup.** Advance the clock beyond 30 days. Verify the complete F-104 timeline, including the R-92 gap, original citations and human decisions. Repeat with an inaccessible commit.
3. **Test recovery quarterly.** Restore in isolation with workers stopped. Compare history, deadlines and run order at the backup point. Reconcile pending work and verify a replay adds no duplicate events.

**Recovery limit** · A restore recovers history through the backup point. Later changes may be lost. Repeating a review can produce a different result.

## G12. Scheduling on a single host

Deploy on one host. Start with one Temporal worker and one simultaneous request **per provider**. All reviews and workers sharing the installation database share each [provider’s configurable limit](05-scheduling-and-recovery.md#provider-capacity-and-worker-loss). A busy provider does not block a different one. The full design adds unit scheduling and per-review budgets. The current worker has no spending cap.

### How the worker shares capacity

| Constraint | Required behaviour |
| :---- | :---- |
| **Fair scheduling** | Keep [strict FIFO within each project](05-scheduling-and-recovery.md#which-run-is-allowed-to-write). Rotate among ready projects, one unit per turn. Interleaving workers keep the [file list](#g15-file-selection-and-review-order) intact. A lone project can use spare capacity. |
| **Waiting** | Save the waiting unit and release the task slot. Resume the same attempt when capacity returns. Waiting consumes no retry. |
| **Per-review budget** | At first claim, save a deadline and limits for source bytes, model calls and tokens. Apply a dollar ceiling only if the operator sets one. Reserve before dispatch and reconcile actual usage. Retries, checks and restarts share the same limits. |
| **HTTP retries** | Keep one provider slot and one deadline across [up to three HTTP attempts](05-scheduling-and-recovery.md#retry-policy-and-observable-outcomes) for server errors or explicit Kimi throttling or overload. Honour `Retry-After` on retryable Kimi 429s. |
| **Exhaustion** | Stop dispatching work. Keep valid results. List each unfinished unit and reason in [run detail](09-web-interface-and-api.md#reading-coverage-from-the-api). Apply the [completion rules](06-agent-led-security-review.md#how-the-backend-determines-completion). A partial or failed full review leaves a full review due. |

### Verify fairness and recovery

With one model slot, start a large project A. Make B ready during A’s first unit. B must get the next turn before A’s second unit. A second run of A must wait. Restart the worker near a budget limit and check that neither the deadline nor the remaining allowance resets.

Measure elapsed time from first claim, including capacity waits and retry delays. Report initial queue time separately. Set resource limits from measured workloads and retain usage with the run.

**Illustrative load** · The [daily example](10-operations-and-evaluation.md#does-assistance-save-reviewer-time) gives 20 projects × 5 components × 2 calls. At an assumed 30 seconds each, 200 calls use one model slot for 100 minutes before extra checks, retries and source reads.

### Tune the model limit on the same host

Compare one and two concurrent requests on small, large and multi-repository projects. Measure units per hour, time to first result, queue age, memory, cost and storage growth. Raise the limit only if throughput improves, memory stays within capacity and small projects see no extra delay. Check that coverage and review quality hold.

## G13. Source inventory and map quality

V5 checks the [frozen inventory](04-data-model.md#frozen-inputs-and-the-source-inventory) when opening the source and records reads and gaps. The following component map and unit checks are planned. Evaluate [map quality](06-agent-led-security-review.md#a-project-map-built-from-code) separately with human-curated test fixtures. A plan can account for every file yet mistake a background export worker for part of the API.

### Reconcile the inventory twice

At planning time, pin the [sorted file list](#g15-file-selection-and-review-order) to the selected commits. A full review includes all selected primary files. A [changed review](08-changed-runs-and-reuse.md#which-code-needs-another-reading) covers each changed primary repository within its filters plus affected work elsewhere. Keep supporting files separate.

Before [finalization](06-agent-led-security-review.md#how-the-backend-determines-completion), check every selected path against the current plan, including files that finished out of order. Retain assignments, read status and gap reasons. Count each required unit once.

### How the backend handles each file

| File status | Effect on the review |
| :---- | :---- |
| **Assigned** | Link to the responsible component or components. Require a valid review result even when there are no findings. |
| **Unassigned** | Group related files into a required component review. Keep it unfinished until all are accounted for. A retry reuses that unit. |
| **Unavailable** | If required, block the affected unit. Record one gap per unfinished unit, even if several files are missing. |
| **Filtered out** | Record the matching exclusion or absence of an include match. Leave the file out of the required count. Keep unchanged files outside this run’s scope separate. |

**Orders example** · R-91 finished with delivery still uncertain after all required reads. In [R-92](09-web-interface-and-api.md#reading-coverage-from-the-api), missing supporting code blocks recheck U-3. The two component reviews and one independent check stand. The result remains 3 of 4.

### Test the map against a human reference

Two engineers agree on the expected responsibilities, connections, source references and genuine unknowns for each test project. Keep the answer key out of model inputs. Match by behaviour and evidence, allowing different names and groupings. Require all mandatory responsibilities and links, with no unsupported link asserted as fact. Report omissions and incorrect links on unseen projects.

## G14. Optional independent verification

**Planned for v1.** Independent verification would be an opt-in second reading, **off by default**. V5 does not offer a checker setting. [Evaluate its effectiveness](10-operations-and-evaluation.md#does-the-second-pass-earn-its-cost) separately from automatic repair checks.

### Choose the project setting

Use `independentVerification` on [project creation or PATCH](09-web-interface-and-api.md#configure-a-project). Omit it on PATCH to preserve the current setting. Supplying the object replaces it. A change applies only to newly accepted scans.

| Project setting | Behaviour |
| :---- | :---- |
| **Off · default** | `{"enabled": false}` schedules no checker. Store `checkRequired=false` and `check=null`. Keep evidence checks, the review queue and [fix confirmation](06-agent-led-security-review.md#how-the-agent-verifies-a-fix) in force. |
| **On · same model** | `{"enabled": true}` uses the primary provider and model in a fresh context for [eligible claims](06-agent-led-security-review.md#when-a-second-reading-is-required). It does not repeat the full review. |
| **On · named profile** | `{"enabled": true, "profile": "local-checker"}` selects an operator-configured provider and model. Either or both may differ from the primary reader. |

### Pin the choice to the scan

The operator could assign the primary review to model A on the studio server and `local-checker` to model B on a second trusted local provider. Return 422 for an unknown profile, a profile supplied while off, an endpoint URL or credentials.

**At acceptance** · Freeze the option, resolved provider, model and profile revision. Return the option on project and run detail. Keep actual usage and model identity with the run. Retries share the same [budget](#g12-scheduling-on-a-single-host). Never silently switch providers.

### Distinguish a skipped check from a missing result

1. **Off or exempt.** Create no check unit. The [counter](09-web-interface-and-api.md#reading-coverage-from-the-api) can be zero of zero. A null verdict gives no extra assurance.
2. **Required but unavailable.** Retry within budget. If the check cannot finish, hold the draft and leave the unit incomplete. Never downgrade the accepted run to off.
3. **Completed.** Record the verdict even when it disagrees. Only a supported verdict clears a required check for publication. A checker cannot mark a finding fixed.

## G15. File selection and review order

Start with the whole repository. The API applies [optional filters](../backend/codesec/file_rules.py) and records a sorted inventory for each pinned repository. The V5 reader chooses what to read from [eligible text files](07-public-repositories-and-local-review-data.md#inputs-for-the-primary-reviewer). Selection alone is not coverage.

### Select files when creating a project

Each entry in `repositories` on [project creation](09-web-interface-and-api.md#configure-a-project) has its own optional lists. This example takes Rust files under `src` and leaves out generated code.

```json
{
  "repository": "demo/rust-example",
  "branch": "main",
  "mode": "scan",
  "include": ["src/**/*.rs"],
  "exclude": ["src/generated/**"]
}
```

| Rule | Meaning |
| :---- | :---- |
| `include` | Omitted or empty selects all eligible files. Otherwise a path must match at least one pattern. |
| `exclude` | Omitted or empty removes nothing. Any matching exclusion wins, regardless of pattern order. |
| `*` **and** `**` | A single star matches zero or more characters within a path segment. A whole double-star segment matches zero or more segments. Other characters are literal. |

Match the entire case-sensitive path using `/`. Leading dots are ordinary characters. Reject absolute paths, parent traversal and embedded double stars. Return 422 for invalid patterns over HTTP.

**Example** · `src/lib.rs` and `src/net/client.rs` match. `src/generated/types.rs` is excluded. `tests/api.rs` is outside the include list.

### Keep the list stable across workers

Save unique relative paths in sorted order per repository. Keep a zero-match selection empty. Refuse submission without eligible primary source. Record other repository problems as gaps. A retry uses the original inventories and pins, even if a filter or branch changes.

The planned parallel dispatcher would order assignments by numeric repository ID and then relative path. Compute [unit coverage](06-agent-led-security-review.md#how-the-backend-determines-completion) from saved results in any completion order. A filter change would require a full review.

## Operations and scope decisions

The following checks cover the full design. Test the decisions under failure, measure quality and observe how reviewers use the system.

### Storage, scheduling and coverage

| Decision | Scope and acceptance checks |
| :---- | :---- |
| **G11 · What must persist?** | **Decided for v1.** Keep the [complete review history](#g11-review-history-and-backups) for the project’s lifetime. The infrastructure operator owns backups and restores. **Verification pending.** Test cleanup and recovery. |
| **G12 · What scales first?** | **Decided for v1.** Use [one host](#g12-scheduling-on-a-single-host), configurable model concurrency, fair scheduling across projects and a budget per review. **Verification pending.** Test fairness, budget exhaustion and recovery. |
| **G13 · Is the map complete?** | **Decided for v1.** [Reconcile the source inventory](#g13-source-inventory-and-map-quality) on every review. Evaluate map quality with human-curated test fixtures. **Verification pending.** Test omissions, unsupported links and unavailable files. |

### Project settings and API scope

| Decision | Scope and acceptance checks |
| :---- | :---- |
| **G14 · Does another reader help?** | **Decided for v1.** [Off by default](#g14-optional-independent-verification). Allow an optional provider and model profile per project. **Evaluation required.** Compare [equal budgets](10-operations-and-evaluation.md#does-the-second-pass-earn-its-cost) before recommending a setting. |
| **G15 · Which files are in scope?** | **Decided for v1.** [Select the whole repository](#g15-file-selection-and-review-order) by default. Allow per-repository filters. Test direct and nested matches, exclusions, retries and out-of-order completion. |
| **G16 · What belongs in the API?** | Keep the [19 proposed API operations](#g16-the-v1-api-contract). Retain internal reports and decision history. Use pilot feedback to assess any future additions. |

### Explicitly deferred

Private repositories, distributed execution, running project code, external feeds and multi-organization hosting are outside v1. Consider notifications, editor integration and patch authoring separately. A review cannot push a change or open a pull request.

## G16. The v1 API contract

The proposed contract for the [four views](03-architecture-and-standalone-review.md#the-frontend-uses-only-http) and automation has 19 JSON operations on 14 paths. This is not an inventory of the [current FastAPI routes](../backend/codesec/api.py).

| API area | GET | POST | PATCH | Total |
| :---- | :---- | :---- | :---- | :---- |
| [**Projects and threat models**](09-web-interface-and-api.md#configure-a-project) | 3 | 2 | 1 | 6 |
| [**Runs and finding list**](09-web-interface-and-api.md#request-a-scan-and-query-results) | 3 | 1 | 0 | 4 |
| [**Finding detail and actions**](09-web-interface-and-api.md#record-a-review-decision) | 3 | 2 | 1 | 6 |
| [**Review queue**](09-web-interface-and-api.md#review-queue-api) | 1 | 2 | 0 | 3 |
| **All operations** | **10** | **7** | **2** | **19** |

Keep project reports and dismissed observations in the project history. Defer dedicated endpoints for reports, dismissal history, bulk actions and manual identity corrections. During the pilot, record recurring tasks that require a workaround.

### Final consistency review

**API.** Compare proposed methods, paths and success statuses with the generated OpenAPI when the triage routes are implemented. Clients should read `version` and send `expectedVersion` when editing a finding.

**Data.** Check the [contract cases](#g10-canonical-models-and-shared-fixtures) through a Pydantic and BSON round trip and compare the API JSON. Reject invalid variants. Check verification defaults and file selection separately.

**Workflow.** R-92 finishes three of four units. The incomplete recheck leaves F-104 Open. Separately, O-27 enters the queue for a rating. When [R-94 verifies the repair](09-web-interface-and-api.md#confirming-a-verified-fix), the service resolves F-104 as fixed. A replay preserves the original counts and history.

### What still needs a live test

As the design is implemented, exercise all 19 operations over HTTP. Run the [two-worker recovery tests](05-scheduling-and-recovery.md#recovery-tests) with MongoDB and Temporal, restore a backup and measure fairness under load. Use the [curated projects](#g13-source-inventory-and-map-quality) and [paired study](10-operations-and-evaluation.md#does-the-second-pass-earn-its-cost) to measure map quality and the effect of a second reader.

**Release decision** · The design questions are settled. Use the [release checks](10-operations-and-evaluation.md#release-checks-for-a-trusted-host) and pilot results to decide whether the implementation is ready.

## Delivery sequence

The current application includes the project catalog, manual queue, V5 worker, reports and project findings. The later stages describe work toward the full v1 design.

| Stage | Deliverable | Exit test |
| :---- | :---- | :---- |
| **1 · Local MVP** | Run [manual reviews](03-architecture-and-standalone-review.md#trace-a-manual-command) through Temporal. Save reviews in MongoDB and serve them through the API and UI. | Check [worker recovery and publication](#first-milestone-and-acceptance-tests). Open a saved review without Temporal after renaming or archiving a project. |
| **2 · Scheduling** | Add calendar dispatch, pause, resume and changed runs. | Verify [G1 and G2 ordering](#v1-decisions-and-release-checks), clock changes and [recovery](05-scheduling-and-recovery.md#recovery-tests). |
| **3 · Integration** | Exercise G4 with a local model. Change the threat model and repeat. Add the review queue and human decisions. | Verify all 19 operations, both G5 actions and [G6 confirmation](09-web-interface-and-api.md#confirming-a-verified-fix). |
| **4 · Frontend** | Deliver four views. Test mock HTTP, then the real API. Run the reviewer pilot. | Measure [map quality](#g13-source-inventory-and-map-quality), [fairness](#g12-scheduling-on-a-single-host), [checker value](10-operations-and-evaluation.md#does-the-second-pass-earn-its-cost), reviewer time and cost. Report gaps after budget exhaustion. |
| **5 · Release** | Ship installation instructions, license inventory and a demonstration. | Install on a clean host, perform an [operator restore](#g11-review-history-and-backups) and meet the [release checks](10-operations-and-evaluation.md#release-checks-for-a-trusted-host). |

### Hosted regression test

Accept a scan with model A. Change the default to B before a retry. The retry uses the original provider and model A. A new submission can select B. A repeated delivery must leave counts and history unchanged.

**Planning assumption** · Start with one full-time engineer and part-time review. The paired pilot needs a second reviewer. Re-estimate after the first live run and recovery test. Include incomplete work in the cost.

## First milestone and acceptance tests

Use deterministic inputs and simulated services to test the application. Measure live model quality separately with approval.

### 01 / Package the shared contracts

Check the [domain models](04-data-model.md#from-a-project-to-a-review-result) and [review contract](03-architecture-and-standalone-review.md#the-review-engine-contract) with one repository and with several. Reject client-supplied engine or version fields, an altered plan and a missing citation. Verify that the worker refuses a checkpoint with a missing or mismatched review version.

### 02 / Check synthetic documents

Use the [synthetic fixtures](03-architecture-and-standalone-review.md#synthetic-fixtures) to check deterministic assessments, document reconciliation and the scan lifecycle. No fixture should fetch a repository or call a model.

### 03 / Verify the source boundary

Test [anonymous acquisition and sealed evidence](05-scheduling-and-recovery.md#when-does-recovery-need-github) in the worker. Reject a private or replaced repository before the reader finishes. After sealing, finish from the accepted records without GitHub, unless a new repair comparison is needed. Reject altered or missing originals.

### 04 / Replay a partial run

Interrupt an active review between accepted turns. Resume the pending assessment page or reporting decision once. Interrupt a reserved model request separately and ensure it is not resent. Verify that saved evidence and attempts survive cancellation.

### 05 / Publish and recheck

Run the [report acceptance cases](#report-acceptance-cases) for V5. Verify that a saved threat model reaches only the selected review model after discovery and stays out of CWE mapping. Require [positive evidence for a repair](06-agent-led-security-review.md#how-the-agent-verifies-a-fix). Repeat publication after a lost acknowledgment and require one report and no duplicate finding events.

[Previous 10](10-operations-and-evaluation.md) / [Design index](README.md) / [Next 12](12-standard-review-documents.md)
