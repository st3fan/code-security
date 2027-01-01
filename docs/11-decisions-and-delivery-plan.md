# 11 — Decisions and delivery plan

[Design index](README.md) / Code Security v1.20

## V1 decisions and release checks

All 16 design questions are settled. G3 excludes external scan results from v1. The acceptance checks below describe what the implementation must demonstrate before release.

**Manual reviews ([#232](https://github.com/st3fan/code-security/issues/232), [#224](https://github.com/st3fan/code-security/issues/224)).** Default to Conversational V3 and [trust the configured review provider and optional CWE MCP service](09-web-interface-and-api.md#use-configured-providers) without per-run confirmation. Verify that a local review can use CWE MCP, missing configuration skips mapping, stale review model selections block submission and private threat sharing stays off by default.

**Local scan queue ([#221](https://github.com/st3fan/code-security/issues/221)).** The [development reader](09-web-interface-and-api.md#local-scan-queue) can cancel one or more manual scans by exact ID. Verify that cancellation survives worker downtime, prevents publication if it commits first and never targets a replacement run.

### P0 / Prove the work survives a failure

| ID and boundary | Decision for v1 | Acceptance check |
| :---- | :---- | :---- |
| **G1 · Dispatch** | **Decided.** Temporal schedules and runs reviews. MongoDB owns accepted runs and published reports. Check execution generation on writes. | **Verification pending.** Run the [two-worker fault tests](05-scheduling-and-recovery.md#recovery-tests) on a real replica set. Require one durable outcome, unchanged retry limits and a valid next deadline. |
| **G2 · Ordering** | **Decided.** Strict FIFO per project. Retries hold their place. Projects can run in parallel. A failed or partial full scan keeps full coverage due. | **Verification pending.** Test [ordered claims](05-scheduling-and-recovery.md#which-run-is-allowed-to-write) through delayed delivery, retries and pause. Keep both manual IDs. After resume or scope change, require the next scheduled full scan even after manual success. |
| **G3 · External results** | **Outside v1.** No external scanners, imported reports or vulnerability feeds. | No v1 work remains. Scheduled and manual reviews follow [the same source path](02-projects-evidence-and-findings.md#from-a-public-repository-to-a-citation). |
| **G4 · Review inputs** | **Decided.** Allow read-only source, the optional project threat model and relevant earlier findings. Require current source citations. | **Verification pending.** Run the [input tests](07-public-repositories-and-local-review-data.md#verifying-what-reaches-each-reader) and compare [first and repeat reviews](10-operations-and-evaluation.md#first-reviews-and-repeat-reviews). Reject cross-project data and execution. A required model call cannot be skipped. |

### G1 and G2 / One recovery and ordering test

Accept scheduled run 41, then manual runs 42 and 43. Attempt to start 43 and 42 first. Neither may claim the project. Replace the worker during an Activity retry for 41. Let a second project run during backoff. Verify that 41 keeps its budget and commits once, then 42 and 43 start in sequence. Record the application run ID, Workflow ID, Activity ID and attempt.

**API scope · G16** · The [19 operations](#g16-the-v1-api-contract) cover the four browser views and local automation. The contract review and the remaining live checks are summarized together.

## Review and coverage decisions

The service keeps review results local. G10 defines the [shared contract tests](#g10-canonical-models-and-shared-fixtures). G11 defines [what the service keeps](#g11-review-history-and-backups) and who is responsible for backups.

### P1 / Review and coverage

| Topic | Decision for v1 | Acceptance case |
| :---- | :---- | :---- |
| **G5 · Unrated observations** | **Decided for v1.** Queue supported concerns with unknown severity in [Needs Review](09-web-interface-and-api.md#needs-review). | **Verification pending.** Retry O-27 and race two decisions. Require one outcome. |
| **G6 · Comparable coverage** | [Start tracking](04-data-model.md#project-finding-storage-in-the-current-worker) at the latest valid completed report. [#223](https://github.com/st3fan/code-security/issues/223) makes project findings authoritative. Automatically resolve a fix or removal on [explicit verification](06-agent-led-security-review.md#how-the-agent-verifies-a-fix) in a later comparable full scan. Reopen on confirmed recurrence. | **Scripted worker checks.** Gaps and silence leave status unchanged. Verified changes resolve findings without changing the earlier report. Live model accuracy and project views remain unverified. |
| **G7 · Supporting evidence** | **Decided for v1.** Link [each factual claim](02-projects-evidence-and-findings.md#code-evidence-for-every-claim) to current project code at a line, function, section or file. | **Verification pending.** Swap citations. Reject unsupported delivery. Keep only C1 current on R-92. |
| **G8 · Review completion** | **Decided for v1.** The backend counts [required units](06-agent-led-security-review.md#how-the-backend-determines-completion) once. Produce the [standard documents](12-standard-review-documents.md) independently of finding count. Pending human decisions do not delay completion. | **Verification pending.** Replay a result. Check [3 of 4 on R-92](09-web-interface-and-api.md#reading-coverage-from-the-api), full success, total failure and a legitimate skip. Test report completeness separately. |
| **G9 · Public repositories** | **Decided for v1.** Require [public access](02-projects-evidence-and-findings.md#from-a-public-repository-to-a-citation) when acquiring either repository mode, even with a host token for REST quota. | Reject non-public reads. Verify that V5 can finish from sealed evidence without GitHub. |

### G9 / A simpler boundary for v1

**Eligibility.** Use GitHub visibility for both primary and supporting code. A public repository qualifies without a license classification step. The [local checkout](03-architecture-and-standalone-review.md#local-inputs-and-report-files) follows the same rule. Private and internal repositories remain outside scope.

**Source handling.** Download files anonymously. Allow an optional [public-read token](07-public-repositories-and-local-review-data.md#what-stays-local) for REST metadata only. Keep pinned citations for evidence. Leave out private repository onboarding, in-app token management, a source archive and configurable source retention.

**Local results.** A public project can still have an unpublished finding or a private threat model. Keep reports, assumptions and reviewer notes local. Leave the existing read-only and no-execution rules in place.

**Example** · The Orders project has two public repositories. If the platform repository becomes private after V5 seals its excerpts, the same review can still use them. A new repair comparison that cannot verify public access leaves the finding open.

## G10. Canonical models and shared fixtures

**Decided for v1.** The API and worker use the [same Pydantic domain models](04-data-model.md#one-set-of-pydantic-domain-models). A shared fixture pairs a validated internal result with service context and the exact JSON the client should receive.

### One fixture set for both contracts

| Boundary | What the integration test should prove |
| :---- | :---- |
| **O-27 and O-28 · Queue** | Orders opts in for O-27. A separate project leaves verification off for O-28. Both require current evidence, known confidence, null severity and both explanations. |
| **R-92 · Inconclusive** | The recheck of F-104 carries current E1 and one missing input. Preserve the explanation and blocker. Historical E2 cannot support a current claim. |
| **R-94 · Verified** | The alternative timeline returns `fix_confirmed` and current E6 and E7. F-104 leaves open totals and remains visible as Resolved. |
| **Storage round trip** | Write the record and its service context. Read it back by identity. Compare typed values and UTC timestamps at storage precision. |
| **API response** | Expand each evidence ID to a location from this run. Check the full JSON against `expected`. Never expose `_id`, input digests, raw checks or routing fields. |
| **Negative cases** | Reject a malformed project ID, a missing required check, stale evidence, a mismatched run and duplicate claims. Verify that rejection leaves no partial write. |
| **Upgrade** | Read earlier records under their original versions. Revalidate mapped fields. Reject incompatible IDs explicitly rather than silently rewriting history. |
| **Release** | Rebuild the schemas. Fail CI on unexplained differences. Rerun these cases against the HTTP routes and a MongoDB replica set. |

### Files and verification status

`Code-Security-Contract-Fixtures.json` v2 pairs `Code-Security-Review-Record.schema.json` 1.7 with `Code-Security-API-v1.yaml` draft.12. See the [model companion](04-data-model.md#schema-ownership-and-migrations). Keep all 19 operations. The reference reviewer reports `source-review/1` in `analyzers`. Reassessments return an empty list.

**Offline checks passed** · All four Pydantic cases returned the expected JSON after a BSON round trip. The test rejected 54 altered cases. Live MongoDB and HTTP integration tests remain pending.

### Report acceptance cases

Add these offline tests for the [report records](04-data-model.md#review-documents). They are separate from the four existing contract fixtures and still need implementation.

For integration, publish each valid case to MongoDB, stop the worker and Temporal, and read the report through a fresh API process without a report directory. Compare the JSON to the original typed values: schema version, all 13 document keys, register links, evidence paths and lines, group membership, gaps and counts. Repeat publication after a lost acknowledgment. Require identical content and one manifest. Reject a conflicting second write.

| Case | Expected result |
| :---- | :---- |
| **No observations** | Produce all 13 documents, progress, register and navigation. Explain the scope and controls. Empty indexes and recommendations agree with the summary. |
| **Assurance only** | List one proposed regression test with a checkable outcome. The index and backlog each link to it. The summary shows zero new findings, zero new queue entries and one informational item. |
| **One concern in two chapters** | Trace both sections to the same register entry. Keep a policy decision and its regression test as two items in one group. A duplicate mention adds no item. The test adds no finding. |
| **Missing or inconsistent data** | Remove a chapter, break a group link and leave an entry pending in separate fixtures. Require a structure, integrity and completeness error respectively. Mark dependent checks unchecked when input is absent. |
| **Partial R-92** | Reproduce the [summary and action for O-27](12-standard-review-documents.md#example-from-orders). Count U-3 once. Replay the run, then promote O-27 in the hosted fixture. The saved documents and original counts stay unchanged. |
| **Safe rendering** | Generate Markdown from saved JSON offline. Verify every local link. Include untrusted titles and paths. Check that neither rendering nor opening the report initiates a request. |

## G11. Review history and backups

**Decided for v1.** Keep the complete review history for the lifetime of each project. The infrastructure operator owns backups and restores. A reviewer must be able to explain an earlier decision even when the original commit is unavailable.

### What the hosted application keeps

| Record | Retention rule |
| :---- | :---- |
| **Project history** | Keep all configuration, schedule and threat model revisions. Keep engine versions for scans. Preserve all runs, including failures, partial reviews and skips. Retain scope, [inventory decisions](#g13-source-inventory-and-map-quality), unit outcomes, coverage and gaps. |
| **Review history** | Keep claims, evidence references, assessments, [review documents](12-standard-review-documents.md), held or refuted drafts, queue decisions, verifications and every finding event. Record model, prompt and policy versions. Resolving a finding never removes its history. |
| **[Conversational V5](guide.md#conversational-v5) evidence** | Keep every original public excerpt and receipt from accepted reader turns for the project's lifetime, including pending, skipped and uncited text on failed and cancelled runs. Back up `review_input_files`, `review_inputs`, `hosted_runs` and `review_turns` with the runs, plans, inventories and reports. An incomplete set remains inspectable but cannot enter assessment. |
| **Operational data** | Keep retry state until work settles. Retain routine diagnostics for 30 days and request replay keys for 24 hours. Store review results separately so cleanup cannot erase a decision or its evidence. |
| **Source and prompts** | Discard working copies after use. Keep repository IDs, commits, paths, lines and digests. Do not archive source trees or raw conversations in reports. Protect [Activity payloads](06-agent-led-security-review.md#durable-agent-execution) and limit closed Workflow retention independently. |

Local development exception ([#72](https://github.com/st3fan/code-security/issues/72)): with `CODESEC_DEVELOPMENT=1`, the hosted worker or direct runner can save provider request and response bodies separately in MongoDB for the lifetime of the scan. Only the development reader exposes them. Keep these records out of reports, exports, diagnostics and workflow history.

### What the infrastructure operator owns

The operator protects [MongoDB backups](https://www.mongodb.com/docs/manual/core/backups/) and Temporal persistence separately. For a coordinated backup, pause dispatch, stop accepting writes and drain workers before taking snapshots. Restore with workers stopped. Compare open Workflows with unfinished MongoDB runs before resuming. Resolve mismatched generations and missing starts using the [recovery rules](05-scheduling-and-recovery.md#which-run-is-allowed-to-write). Never reissue a completed review to rebuild history. The application provides no backup API.

### Suggested operator targets and acceptance tests

1. **Protect the database.** Keep 30 nightly encrypted backups off the host. Store keys separately. Target at most 24 hours of lost changes and recovery within four hours.
2. **Test cleanup.** Advance the clock beyond 30 days. Verify the complete F-104 timeline, including the R-92 gap, original citations and human decisions. Repeat with an inaccessible commit.
3. **Test recovery quarterly.** Restore in isolation with workers stopped. Compare history, deadlines and run order at the backup point. Reconcile pending work and verify a replay adds no duplicate events.

**Recovery limit** · A restore recovers history through the backup point. Later changes may be lost. Repeating a review can produce a different result.

## G12. Scheduling on a single host

**Decided for v1.** Deploy on one host. Start with one Temporal worker and one simultaneous request **per provider**. All reviews and workers sharing the installation database share each [provider’s configurable limit](guide.md#configure-providers-and-models). A busy provider does not block a different one. Each review has its own resource budget.

### How the worker shares capacity

| Constraint | Required behaviour |
| :---- | :---- |
| **Fair scheduling** | Keep [strict FIFO within each project](05-scheduling-and-recovery.md#which-run-is-allowed-to-write). Rotate among ready projects, one unit per turn. Interleaving workers keep the [file list](#g15-file-selection-and-review-order) intact. A lone project can use spare capacity. |
| **Waiting** | Save the waiting unit and release the task slot. Resume the same attempt when capacity returns. Waiting consumes no retry. |
| **Per-review budget** | At first claim, save a deadline and limits for source bytes, model calls and tokens. Apply a dollar ceiling only if the operator sets one. Reserve before dispatch and reconcile actual usage. Retries, checks and restarts share the same limits. |
| **Development inference** | Keep one provider slot and one deadline across [up to three HTTP attempts](05-scheduling-and-recovery.md#retry-policy-and-observable-outcomes) for server errors or explicit Kimi throttling or overload. Honour `Retry-After` on retryable Kimi 429s. |
| **Exhaustion** | Stop dispatching work. Keep valid results. List each unfinished unit and reason in [run detail](09-web-interface-and-api.md#reading-coverage-from-the-api). Apply the [completion rules](06-agent-led-security-review.md#how-the-backend-determines-completion). A partial or failed full review leaves a full review due. |

### Verify fairness and recovery

With one model slot, start a large project A. Make B ready during A’s first unit. B must get the next turn before A’s second unit. A second run of A must wait. Restart the worker near a budget limit and check that neither the deadline nor the remaining allowance resets.

Measure elapsed time from first claim, including capacity waits and retry delays. Report initial queue time separately. Set resource limits from measured workloads and retain usage with the run.

**Illustrative load** · The [daily example](10-operations-and-evaluation.md#does-assistance-save-reviewer-time) gives 20 projects × 5 components × 2 calls. At an assumed 30 seconds each, 200 calls use one model slot for 100 minutes before extra checks, retries and source reads.

### Tune the model limit on the same host

Compare one and two concurrent requests on small, large and multi-repository projects. Measure units per hour, time to first result, queue age, memory, cost and storage growth. Raise the limit only if throughput improves, memory stays within capacity and small projects see no extra delay. Check that coverage and review quality hold.

## G13. Source inventory and map quality

**Decided for v1.** Reconcile the source inventory on every review. Evaluate [map quality](06-agent-led-security-review.md#a-project-map-built-from-code) separately with human-curated test fixtures. A plan can account for every file yet mistake a background export worker for part of the API.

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

**Decided for v1.** Retain independent verification as an opt-in second reading. It is **off by default** for new and existing projects without a setting. [Evaluating its effectiveness](10-operations-and-evaluation.md#does-the-second-pass-earn-its-cost) is required even when no project enables it.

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

**Decided for v1.** Start with the whole repository. The shared runtime applies optional filters, generates a sorted list of eligible source and test files, then works through that list. Workers can finish in a different order.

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

Match the entire case-sensitive path using `/`. Leading dots are ordinary characters. Reject absolute paths, parent traversal and embedded double stars. Return 422 over HTTP or a CLI configuration error.

**Example** · `src/lib.rs` and `src/net/client.rs` match. `src/generated/types.rs` is excluded. `tests/api.rs` is outside the include list.

### Keep the list stable across workers

Deduplicate matches. Sort by numeric repository ID, then relative path in UTF-8 byte order. Save the list with the run and dispatch in order. A filter change requires a full review. Keep a zero-match selection empty.

If a required full scan has no eligible primary source, fail planning. Coverage stays null and a full scan remains due. Otherwise, key results by run, repository, commit and path. Reuse the saved list on retry. Compute [coverage](06-agent-led-security-review.md#how-the-backend-determines-completion) from saved results in any completion order.

## Operations and scope decisions

G16 is decided. The API stays at 19 operations. The remaining work is to test these decisions under failure, measure quality and observe how reviewers use the system.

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
| **G16 · What belongs in the API?** | **Decided for v1.** Keep the [19 existing API operations](#g16-the-v1-api-contract). Retain internal reports and decision history. Use pilot feedback to assess any future additions. |

### Explicitly deferred

Private repositories, distributed execution, running project code, external feeds and multi-organization hosting are outside v1. Consider notifications, editor integration and patch authoring separately. A review cannot push a change or open a pull request.

## G16. The v1 API contract

**Decided for v1.** Keep 19 JSON operations on 14 paths. The [four views](03-architecture-and-standalone-review.md#the-frontend-uses-only-http) use the same HTTP contract as automation. Browser routes and the standalone CLI add no operations.

| API area | GET | POST | PATCH | Total |
| :---- | :---- | :---- | :---- | :---- |
| [**Projects and threat models**](09-web-interface-and-api.md#configure-a-project) | 3 | 2 | 1 | 6 |
| [**Runs and finding list**](09-web-interface-and-api.md#request-a-scan-and-query-results) | 3 | 1 | 0 | 4 |
| [**Finding detail and actions**](09-web-interface-and-api.md#record-a-review-decision) | 3 | 2 | 1 | 6 |
| [**Review queue**](09-web-interface-and-api.md#review-queue-api) | 1 | 2 | 0 | 3 |
| **All operations** | **10** | **7** | **2** | **19** |

Keep project reports and dismissed observations in the project history. Defer dedicated endpoints for reports, dismissal history, bulk actions and manual identity corrections. During the pilot, record recurring tasks that require a workaround.

### Final consistency review

**API.** Every documented method, path and success status matches OpenAPI draft.12. The examples use the same identifiers and versions as the shared fixtures. Clients read `version` and send `expectedVersion` when editing a finding.

**Data.** All four [contract fixtures](#g10-canonical-models-and-shared-fixtures) passed the offline Pydantic and BSON round trip and matched their expected API JSON. The checks rejected 54 invalid variants. Verification defaults and file selection also passed their offline tests.

**Workflow.** R-92 finishes three of four units. The incomplete recheck leaves F-104 Open. Separately, O-27 enters the queue for a rating. When [R-94 verifies the repair](09-web-interface-and-api.md#confirming-a-verified-fix), the service resolves F-104 as fixed. A replay preserves the original counts and history.

### What still needs a live test

Exercise all 19 operations over HTTP. Run the [two-worker recovery tests](05-scheduling-and-recovery.md#recovery-tests) with MongoDB and Temporal, restore a backup and measure fairness under load. Use the [curated projects](#g13-source-inventory-and-map-quality) and [paired evaluation](10-operations-and-evaluation.md#does-the-second-pass-earn-its-cost) to measure map quality and the effect of a second reader.

**Release decision** · The design questions are settled. Use the [release checks](10-operations-and-evaluation.md#release-checks-for-a-trusted-host) and pilot results to decide whether the implementation is ready.

## Delivery sequence

The standalone harness supports engine development. The first application milestone includes [both local services](guide.md#local-development), scheduled reviews and the read-only report UI. The later stages add full v1 features.

| Stage | Deliverable | Exit test |
| :---- | :---- | :---- |
| **1 · Standalone** | Deliver canonical types, [engine contract](03-architecture-and-standalone-review.md#the-review-engine-contract), runtime, CLI, fixtures and the reference engine. | Pass the [first five issues](#first-milestone-and-acceptance-tests) without backend services. Compare two builds. Separate live model results from fixture tests. |
| **2 · Local MVP** | Use the [local project catalog](04-data-model.md#project-configuration-and-revision-history) and Temporal. Run the engine, save reviews in MongoDB and serve them through the API and UI, read-only by default. | Pass the [report round trips](#report-acceptance-cases) and scheduled [recovery tests](05-scheduling-and-recovery.md#recovery-tests) with scripted inference. Open a saved review without Temporal after renaming or archiving a project. |
| **3 · Integration** | Exercise G4 with a local model. Change the threat model and repeat. Add manual runs, pause, resume, rechecks and the review queue. | Verify all 19 operations, [G1 and G2 ordering](#v1-decisions-and-release-checks), both G5 actions, [G6 confirmation](09-web-interface-and-api.md#confirming-a-verified-fix), clock changes and [engine rollback](03-architecture-and-standalone-review.md#testing-and-replacing-the-engine). |
| **4 · Frontend** | Deliver four views. Test mock HTTP, then the real API. Run the reviewer pilot. | Measure [map quality](#g13-source-inventory-and-map-quality), [fairness](#g12-scheduling-on-a-single-host), [checker value](10-operations-and-evaluation.md#does-the-second-pass-earn-its-cost), reviewer time and cost. Report gaps after budget exhaustion. |
| **5 · Release** | Ship migrations, instructions, license inventory and a demonstration. | Install on a clean host, perform an [operator restore](#g11-review-history-and-backups) and meet the [release checks](10-operations-and-evaluation.md#release-checks-for-a-trusted-host). |

### Match results across hosts

Run the same controlled case through the CLI and worker. Compare selected paths, unit subjects, cited locations, proposal content, coverage, register dispositions and recommended actions. Ignore host timestamps and generated IDs. Only the worker may change hosted findings or append events.

### Hosted regression test

Accept a scan with build A. Change the default to B before a retry. The retry uses A and the next scan uses B. Roll back to A for a third scan. Race two edits at one version. Require one decision and one conflict. A repeated delivery must leave counts and history unchanged.

**Planning assumption** · Start with one full-time engineer and part-time review. The paired pilot needs a second reviewer. Re-estimate after the first live run and recovery test. Include incomplete work in the cost.

## First milestone and acceptance tests

An engineer can edit the review engine, run it against controlled local inputs and evaluate the change without Docker, FastAPI, Temporal, MongoDB or frontend setup. These are the first five implementation issues.

### 01 / Package the shared contracts

Install the [domain models](04-data-model.md#from-a-project-to-a-review-result) and [engine protocol](03-architecture-and-standalone-review.md#the-review-engine-contract) in a clean environment. Validate the four [shared cases](#g10-canonical-models-and-shared-fixtures) offline. Reject a wrong unit ID, unknown citation and incompatible engine revision before publishing any result.

### 02 / Run the shared runtime without a backend

Use a fixture reader, scripted inference and an in-memory event sink. Reconcile the file list, reverse completion order, then repeat a unit. Count each unit once. Missing required source stays visible. Verify cancellation and budget exhaustion.

### 03 / Deliver the standalone command

Run the [Orders example](03-architecture-and-standalone-review.md#run-the-engine-from-the-command-line) with networking disabled. Inspect the [output files](03-architecture-and-standalone-review.md#local-inputs-and-report-files). Test the Git adapter separately with a controlled public checkout. Change a working file and verify that the pinned result still cites the committed text. Reject a private or unconfirmed source.

Run the [report acceptance cases](#report-acceptance-cases) with local proposals. Check both the default Markdown output and JSON alone. Repeat the history and promotion checks during hosted integration.

### 04 / Replay a partial run

Replay [R-92](09-web-interface-and-api.md#reading-coverage-from-the-api). Require three completed units, one gap for U-3, historical E2 and one pending proposal for O-27. No project record changes. Alter the expected input digest and require a reproducible mismatch without a live model call.

### 05 / Evaluate the reference engine

Compare two builds on the same [curated cases](03-architecture-and-standalone-review.md#replay-and-evaluate-an-engine-change). Test verification off and on. Repeat with a new threat revision and the same source. Record differences in coverage, evidence, time and cost. Run the live quality check separately from scripted regression tests.

**Done when** · A second developer can reproduce the fixture results, explain the gap and evaluate an engine change using only the workspace, CLI and test data. A live evaluation also needs a configured local provider.

[Previous 10](10-operations-and-evaluation.md) / [Design index](README.md) / [Next 12](12-standard-review-documents.md)
