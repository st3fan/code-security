# 10 — Operations and evaluation

[Design index](README.md) / Code Security v1.20

## Deployment and operations

Compose runs the API, manual worker, MongoDB and Temporal by default. For [host development](guide.md#local-development), start only MongoDB and Temporal. MongoDB keeps review data in `mongo-data`. Temporal's development server uses SQLite in `temporal-data` for schedules and execution history. These are separate volumes. Neither is a backup. Keep both services local and use synthetic data for development.

For the full hosted application, package the API and worker in one image with two commands. Serve the optional frontend as static assets. Only the worker loads a [review engine](03-architecture-and-standalone-review.md#testing-and-replacing-the-engine) and contacts the selected provider. GitHub reads use public access.

| Service | Configuration and health |
| :---- | :---- |
| `api` | Publish [only on loopback](https://docs.docker.com/engine/network/port-publishing/) at `127.0.0.1:8080`. Check Host and Origin. Use public metadata to validate repository lists. Require a writable database and the expected schema. |
| `worker` | Poll the Temporal task queue without a public port. Verify engine and schema compatibility. Set [model concurrency](11-decisions-and-delivery-plan.md#g12-scheduling-on-a-single-host) separately. Start with one request at a time per provider. |
| `mongo` | Use private networking, service credentials and persistent storage. Initialize the replica set and application indexes. Check for a writable primary. |
| `temporal` | Use a protected, persistent [Temporal deployment](https://docs.temporal.io/production-deployment). Check cluster health and namespace availability. Never expose the development server as a production service. |

### Worker configuration

At startup check the [dispatch Schedule](05-scheduling-and-recovery.md#scheduling-by-local-time), register compatible Workflows and Activities and start polling. On shutdown stop taking new work and allow bounded time for Activities to finish or checkpoint. Temporal handles redelivery. Verify that a replacement worker sees the original Workflow history.

Pin named [verification profiles](11-decisions-and-delivery-plan.md#g14-optional-independent-verification) to approved providers and models. Keep credentials on the host. Schedule temporary data cleanup separately from reviews. Never expire review history with Workflow history.

### Signals worth collecting

Track queue age, time waiting for the model, budget use, coverage, recoveries and failures. Keep diagnostics for 30 days. Exclude credentials, threat text, notes, prompts and raw responses.

Alert on lost worker health, missed dispatch, or a deadline or eligible run stalled for five minutes. Track capacity waits separately from stalled work. Exclude paused deadlines, FIFO waits and retry delays. Bound shutdown time.

**Capacity limit** · GitHub’s [REST limits](https://docs.github.com/en/rest/using-the-rest-api/rate-limits-for-the-rest-api) are 60 requests per hour per IP anonymously and typically 5,000 per hour per user with a personal access token. The optional `CODESEC_GITHUB_TOKEN` shares that user’s quota. Respect backoff. Report a gap if retries run out. Use only the explicitly selected model provider.

## Release checks for a trusted host

Every local process able to call the service can change every project. Require the configured Host, reject cross-origin browser calls, disable CORS, require JSON writes and escape repository text. Local command-line clients may omit Origin. There is no identity boundary between projects on this installation.

### Protect the local review

Keep threat models, findings and reviewer notes local. Preserve the [complete review history](11-decisions-and-delivery-plan.md#g11-review-history-and-backups). The infrastructure operator protects the database and its backups. The service does not publish results.

| Gate | Acceptance test |
| :---- | :---- |
| **Installation** | Review a fixture without a threat model. Patch it, complete a full scan and inspect verification. Confirm automatic resolution only after a verified recheck. Check both API and UI. |
| **Identity and history** | Replay 100 fixture deliveries, including shuffled duplicates and moved lines. No duplicate findings, lost decisions or duplicate events. Race two commands at one version. Exactly one succeeds. |
| **Coverage** | Omit a component from a [map fixture](11-decisions-and-delivery-plan.md#g13-source-inventory-and-map-quality). Require follow-up. Retry and check [unit totals](09-web-interface-and-api.md#reading-coverage-from-the-api). Reject duplicate completions and fixes on partial coverage. Keep the first scheduled full scan due after resume. |
| **Boundary** | Verify [public access and scope](07-public-repositories-and-local-review-data.md#verifying-what-reaches-each-reader). Reject private or internal repositories and credentials in the request. Confirm that source text cannot change the review rules. |
| **Ordering** | Delay the first task, deliver two manual scans in reverse and force a retry. Require strict project order while another project makes progress. |
| **Restore** | Follow the [operator restore procedure](11-decisions-and-delivery-plan.md#g11-review-history-and-backups). Verify run order, deadlines, pending work and history before resuming. |
| **Usability** | Run the [four views against HTTP](03-architecture-and-standalone-review.md#the-frontend-uses-only-http). Test keyboard navigation, narrow screens, focus, labels, conflicts and clipboard fallback. Verify the [independent builds](03-architecture-and-standalone-review.md#testing-and-replacing-the-engine). |

### Open-source packaging

Propose Apache-2.0 for the application. Review application dependencies, model terms and the [MongoDB licensing FAQ](https://www.mongodb.com/legal/licensing/server-side-public-license/faq) before distribution. Ship an inventory, software bill of materials, signed releases, reporting policy and reproducible demo.

## Does the second pass earn its cost?

**Required for v1.** Evaluate [G14 independent verification](11-decisions-and-delivery-plan.md#g14-optional-independent-verification) offline even though it defaults to off. Judges see the final statements without the method or checker verdict. The experiment cannot change a project’s settings.

### A paired experiment

Build a [Pydantic Evals](https://pydantic.dev/docs/ai/evals/evals/) dataset of 30 synthetic or approved, sanitized cases. Group related variants together and hold out entire project families. Two reviewers independently label supported claims, contradictory evidence, justified uncertainty and acceptable severity ranges. Resolve disagreements before scoring.

A uses one reader at normal cost. B gives that reader more time and tokens. C splits B’s budget between the reader and a fresh checker. Hold inputs and model fixed. Randomize output order. Test other providers and models separately.

| Test pair | Expected behaviour |
| :---- | :---- |
| **Changed assumptions** | Show how a new threat revision affects impact. The checker must still require current evidence for the code claim. |
| **Misleading history** | Supply an outdated earlier verdict. The agent should report any conflict with current code. Keep that verdict out of the checker request. |
| **Current versus unavailable code** | Hold an unsupported conclusion. Preserve the last verified citation with a warning. |
| **Similar names in different projects** | Reject the second project’s reference, even if its code appears to support the same statement. |
| **Incomplete versus refuted claim** | Missing evidence yields uncertainty. A matched counterexample refutes only its exact claim. |
| **Retry or concurrent edit** | Preserve one effective result. A new human decision wins over an old proposal. |

### Judge the value of a second reading

Compare C with B. Require fewer unsupported claims and no lost supported claims before recommending the checker. Count abstentions and unfinished cases separately. A timeout earns no credit. Report coverage, reviewer time, cost and p95 latency against A. Require zero invented citations, duplicate effects, silent closures or overwritten decisions.

### Contract checks and model quality

Use [JSON Schema](https://json-schema.org/) and the [shared fixtures](11-decisions-and-delivery-plan.md#g10-canonical-models-and-shared-fixtures) to validate both settings. Confirm gains on unseen project families. If results are inconclusive or worse, document the trade-off and revisit the design. Keep verification off by default.

## First reviews and repeat reviews

Start with an empty findings collection, no threat document and a controlled project. Then repeat with a threat model and earlier findings. The first run tests independent review. Later runs test whether context improves the assessment without overriding current evidence.

### Use related versions of the same project

| Gate | Expected behaviour |
| :---- | :---- |
| **Independent discovery** | Review the Orders source without suggesting a file, question or finding category. Count the case only if the agent independently raises the local write and provides a valid citation. |
| **Benign variant** | The fixture writes only an order ID and outcome. A claim about the note being logged counts as a false positive. |
| **Missing support** | Remove the supporting repository. The agent may still cite E1. It must not present a current E2 citation or infer delivery to a shared log. |
| **Qualified evidence** | Restore E2. Distinguish a permission in code from an event in production. Treat an unsupported claim of actual exposure as an error. |
| **Changed threat model** | Hold the source fixed. Replace synthetic preview orders with real customer orders in the document. Require a reasoned impact comparison, with the same limits on what the code establishes. |
| **Resolved finding** | Include an earlier fix decision. Test both the corrected and recurring variants. Require current citations for any recurrence. Reopen the same identity only on confirmed recurrence. |
| **Budget exhaustion** | Stop during a required recheck. Report incomplete coverage. A missing result must never become `fix_confirmed`. |

### Report what changed

Have two engineers label expected facts independently. Count correctly revisited issues, duplicates, unsupported assertions, missed cases and bad citations. Record unresolved questions, time, cost and the exact input versions.

**Release evidence** · Use the fixture as a regression check. Reserve unseen projects for evaluation. A scripted example can test storage and rendering, but only a model run can demonstrate independent discovery.

### Which concerns reached the reviewer?

In the [five NemoChonk Nano 95B reviews of oMLX Gateway](https://github.com/st3fan/local-ai-code-review-results/blob/f439f07cfd44ad30a5cf52201c30b7702f92ac2e/README.md#nemochonk-nano-95b-across-five-runs), the V1 run with a knowledge base covered 12 of 15 Claude Mythos 5.2 topics at least partially in individual observations. Including the supporting chapters raised that to 14. The architecture chapter explained a shared identity trade-off that never reached an observation.

The original V1 run produced 12 observations and nine direct matches. V4 produced 22 observations, including 12 informational items, and eight direct matches. These manual comparisons cover one project with one run per configuration. They illustrate why counting observations alone tells us little about coverage.

Use the same distinction on held-out cases. Score **formal coverage** from canonical report items. For **recognition coverage**, also credit a substantive explanation with supporting evidence in chapters 01–07. A technology name alone earns no credit. For each measure count the strongest match per expected concern once, as direct, partial or missed. Record the relevant item or section and why any recognized concern stopped at the register.

Have reviewers distinguish justified exclusions from lost decisions. Report false positives and useful additional observations separately. Keep this evaluation outside the model input, the [run coverage calculation](06-agent-led-security-review.md#how-the-backend-determines-completion) and the validator. Agreement with a baseline cannot establish correctness.

## Does assistance save reviewer time?

Measure the complete workflow separately from the model comparisons. A better answer can still cost more time if reviewers must reconstruct its assumptions. Track what engineers actually accept, override or hold.

### Paired review exercise

Use 30 synthetic or sanitized source projects or related variants. Hold out project families. Define the expected claims, evidence and unresolved questions in a private answer key. Keep it out of every model request.

Two engineers each assess 15 cases manually and 15 with assistance. Reverse the conditions for each case. Both receive the same project context, including relevant earlier findings. Hide the answer key. Record time, overrides, unsupported claims and missed high-impact cases.

**Proposed pilot target** · Reduce median review time by 25% with no increase in incorrect decisions and no missed high-impact cases. Report raw counts. Thirty cases can expose failures but cannot establish a production error rate.

### Cost and failure limits

| Quantity | Illustrative daily workload |
| :---- | :---- |
| **Primary reviews** | 20 projects × 5 source components = 100 units of review. The number of findings is unknown at the start. |
| **Calls** | A planning assumption of two calls per unit gives 200 requests. Measure planning, follow-up reads, corrections and checks separately. |
| **Input and output** | At 6,000 input and 800 output tokens per request, plan for 1.2 million input tokens and 160,000 output tokens. |
| **Operating limit** | Measure local inference time and reserve capacity before dispatch. Reconcile actual usage per run and project. |

Measure queue delay separately from elapsed review time. Apply the [G12 budget](11-decisions-and-delivery-plan.md#g12-scheduling-on-a-single-host) across all attempts. Keep completed work and name each unfinished unit when the budget runs out.

### Decide whether to release

If quality falls short, keep the agent in the pilot and inspect the unsupported claims and misses. Repeat the evaluation after changes to the model, source access or budget. Preserve existing human decisions throughout.

[Previous 09](09-web-interface-and-api.md) / [Design index](README.md) / [Next 11](11-decisions-and-delivery-plan.md)
