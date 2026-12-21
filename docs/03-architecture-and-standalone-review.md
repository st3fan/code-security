# 03 — Architecture and standalone review

[Design index](README.md) / Code Security v1.20

## Technology choices

One Python workspace supports [standalone development](#run-the-engine-from-the-command-line) and hosted operation. The CLI and worker load the same engine and runtime. The browser talks only to the API. A trusted local provider may run on a separate machine.

**First milestone** · Run the engine, replay an example and compare builds using the [standalone tests](11-decisions-and-delivery-plan.md#first-milestone-and-acceptance-tests). The first hosted milestone then exercises the [dispatch test](05-scheduling-and-recovery.md#verifying-the-schedex-handoff) with [Schedex 0.5.0](https://pypi.org/project/schedex/) and a MongoDB replica set.

### Decisions for v1

| Concern | Choice | Why it fits |
| :---- | :---- | :---- |
| **Runtime** | Python 3.14, [uv](https://docs.astral.sh/uv/concepts/projects/sync/) | A shared type system for HTTP, stored documents and model output. Commit the lockfile and build from it. |
| **Web and API** | HTML, CSS, JavaScript, FastAPI and Uvicorn | Four views use the [same JSON API](#the-frontend-uses-only-http) as local clients. Ship static assets alongside the API. |
| **Storage** | MongoDB, async PyMongo | Commit the run and job together on a replica set. The run record is authoritative across retries. |
| **Scheduling** | Schedex, async PyMongo | Schedex schedules and delivers tasks and manages leases. The application deduplicates effects and reconciles stalled runs every five minutes. |
| **Review engine** | Pydantic AI and Pydantic Evals | Implement the [Python interface](#the-review-engine-contract) in a separate package. Evaluate alternatives with the same inputs and limits. |
| **Delivery** | uv, pytest, Docker Compose | Install the CLI independently. Package the hosted application in one image and test it on a replica set. |

### Define the domain once

Use [canonical Pydantic types](04-data-model.md#one-set-of-pydantic-domain-models) in the engine contract, runtime and backend. Version stored records, HTTP responses and engine interfaces separately. The frontend uses OpenAPI and [shared examples](11-decisions-and-delivery-plan.md#g10-canonical-models-and-shared-fixtures).

A fresh review requires inference. Scripted responses and replay test behaviour. They cannot establish review quality. If inference fails, the hosted API still serves earlier results.

## Hosted component boundaries

The hosted backend owns each run. The worker calls the same [review runtime](#one-runtime-for-two-hosts) as the standalone CLI. Both backend processes use one image and share MongoDB.

![The API serves clients while the worker connects the review engine to public GitHub and the local model.](images/hosted-components.png)

<details>
<summary>Mermaid source</summary>

```mermaid
flowchart TD
    F["Frontend and clients"] -->|HTTP /v1| A["FastAPI"]
    A -->|State and jobs| D["MongoDB"]
    A -->|Metadata| G["Public GitHub"]
    subgraph W["Backend worker"]
        H["Worker host"] -->|Typed request| E["Review engine"]
        E -->|Typed result| H
    end
    H <-->|Jobs and results| D
    H -->|Pinned source| G
    H -->|Inference| M["Local model"]
```

</details>

### Frontend and API

Serve the [browser files](#the-frontend-uses-only-http) and `/v1` on the same origin. Uvicorn runs FastAPI. An API command can validate public repository metadata, save a run and enqueue a job. It returns the run ID without loading an engine. The API works with the frontend absent.

### Backend worker

The Schedex [worker pool](https://schedex.readthedocs.io/en/latest/executor.html) leases jobs. The worker pins source, supplies budgets and calls the shared runtime to plan and validate work. It matches findings, finalizes coverage and commits history. Keep lease renewal asynchronous.

### Review engine

The runtime passes a typed request and two limited capabilities to the [engine](#the-review-engine-contract). The engine can request source spans and inference. It returns proposed results. Only the backend publishes findings or updates project history.

**Hosted deployment** · Run `codesec api` and `codesec worker`. Only the API publishes a host port. Scheduled work survives API restarts. The standalone CLI runs separately on demand.

## Backend packages and transactions

Keep `backend/`, `frontend/` and `engines/` separate. Package the domain, engine contract and [shared runtime](#one-runtime-for-two-hosts) independently. Enforce [import rules in CI](#testing-and-replacing-the-engine).

### Backend packages and shared contracts

| Python package | Responsibility |
| :---- | :---- |
| `codesec.api` | Translate HTTP input, output and errors. Mount optional static assets. Delegate commands and queries to the application. |
| `codesec.application` | Own transactions, plan revisions, accepted results and finding decisions. Invoke the shared runtime for validation and coverage. |
| `codesec.domain` | Own canonical Pydantic types and pure rules for matching, transitions, deadlines and coverage. Keep infrastructure imports out. |
| `codesec.storage` | Map domain types to versioned BSON. Manage indexes, migrations, conditional writes and transaction retries. |
| `codesec.jobs` | Adapt Schedex delivery, lease renewal and retry handling to backend commands. |
| `codesec.adapters` | Handle GitHub metadata, snapshots, scoped reads and metered model calls. |
| `codesec.review_contract` | Publish the internal protocol and request and result types as a small package. Depend only on the domain package, Pydantic and the standard library. |

### Trace a manual command

1. **Accept.** Post to `/v1/projects/orders/runs` with JSON and an `Idempotency-Key`. Fingerprint the method, path and canonical JSON.
2. **Commit.** Check for replay. Pin project, threat and engine revisions. Allocate the project sequence, insert R-93, enqueue `scan_project` as `scan:R-93` and save the response atomically.
3. **Reply.** Return `202 Accepted` with a summary and `Location: /v1/runs/R-93`. Pin commits and prior findings at first execution. Preserve them on retries.
4. **Replay.** Return the original response for identical requests within 24 hours. Changed input with the same key yields `409`. A concurrent duplicate can receive `409 in_progress`.

For finding edits, check replay before `expectedVersion`. Save the finding, event and response together. A stale edit returns 409 and the current version.

## The frontend uses only HTTP

Keep `frontend/` independently runnable. Use plain HTML, CSS and JavaScript modules. A small client wraps Fetch for JSON requests, errors, cursors and idempotency keys. The browser imports no Python code and has no direct access to the worker, database or model.

### How the four views get their data

Load the project selector from `GET /v1/projects`. Use the selected project's detail for its schedule and baseline. Keep navigation, expanded rows and unsaved notes in the browser. The API owns validation, filtering, ordering and all durable state.

| View | Reads and actions through the existing API |
| :---- | :---- |
| [**Findings**](09-web-interface-and-api.md#findings-inbox) | Query the project’s findings with filters and cursor. Load the unfiltered observation total separately for the pending badge. |
| [**Finding detail**](09-web-interface-and-api.md#finding-detail) | Fetch the finding, events and fix brief by ID. Use the resolve and reopen operations. The backend checks version and eligibility at commit. |
| [**Needs Review**](09-web-interface-and-api.md#needs-review) | List pending observations. Promote or dismiss by observation ID. Deferring closes the form locally. Refresh the count after a write. |
| [**Runs**](09-web-interface-and-api.md#runs-and-coverage) | Fetch the run list for summaries. Load one run by ID for coverage and gaps. Pass `runId` to the observation list when following a run’s queue link. |

### One write from the browser

The detail page reads version 8 and displays [R-94](09-web-interface-and-api.md#confirming-a-verified-fix). When the reviewer confirms, send `expectedVersion: 8`, the verified run ID, reason and note. Reuse the key after a timeout. On a version conflict, preserve the note, reload the finding and obtain a new confirmation before sending a changed request with a new key.

### Build and serve independently

Mount the static files on the API origin for v1. Serve the page shell for browser links such as `/findings/F-104`. Reserve `/v1` for JSON, including errors. During development, serve the same files with mock responses or proxy `/v1` locally. Keep cross-origin requests disabled.

**Acceptance test** · Run the four views against HTTP fixtures with the backend stopped. Then remove the frontend bundle and run all [19 operations](11-decisions-and-delivery-plan.md#g16-the-v1-api-contract) against the API. Neither test needs the other component.

## The review engine contract

The runtime and engine import `ReviewEngine` from `codesec.review_contract` v1. The CLI and worker share [typed requests and results](04-data-model.md#data-exchanged-with-the-review-engine). The reference engine in `engines/pydantic_ai/` owns prompts, conversations and Pydantic AI integration.

```python
class ReviewEngine(Protocol):
    async def build_map(
        self, request: MapRequest, services: ReviewServices
    ) -> MapProposal: ...

    async def review_unit(
        self, request: UnitRequest, services: ReviewServices
    ) -> UnitResult: ...
```

### What crosses the boundary

Requests are immutable Pydantic values. Each host supplies a pinned source manifest and the permitted context for the call. A component can receive the threat model and earlier findings. An independent check gets a fresh context with the claim and citations, without the proposed rating or prior verdict.

| Request kind | Engine returns | Host responsibility |
| :---- | :---- | :---- |
| **Project map** | Proposed components, links and source references. | Reconcile the [inventory](11-decisions-and-delivery-plan.md#g13-source-inventory-and-map-quality) and save a plan. Mapping adds no coverage unit. |
| **Component** | A component answer with zero or more `ReviewProposal` values. | Validate reads and claims. Determine identity, required checks and routing. |
| **Finding recheck** | A proposed outcome with current evidence or a missing input. | Check [fix eligibility](06-agent-led-security-review.md#how-the-agent-verifies-a-fix) and coverage. A human confirms any resolution. |
| **Independent check** | An `EvidenceCheck` for the exact claim and cited code. | Validate the verdict. Count the unit once, even if the checker disagrees. |

`UnitRequest` and `UnitResult` are tagged unions for the three unit kinds. Match the kind, unit ID and input digest to the active request. Reject mismatches before recording a result.

### Two capabilities per invocation

`ReviewServices` exposes `read_source` and `infer`. The [runtime](#one-runtime-for-two-hosts) enforces limits through host adapters. The engine reports missing inputs or transient failures. Only the hosted backend constructs the authoritative `ReviewRecord`, chooses its route and publishes results.

## One runtime for two hosts

The standalone CLI and the hosted worker call the same Python runtime. Each supplies its own source reader, inference adapter, budget and destination for progress and results. Replacing the host leaves the [engine protocol](#the-review-engine-contract) unchanged.

![The CLI and hosted worker share a runtime and review engine but produce separate results.](images/shared-runtime.png)

<details>
<summary>Mermaid source</summary>

```mermaid
flowchart TD
    C["Standalone CLI"] -->|Local inputs| R["Shared runtime"]
    W["Hosted worker"] -->|Pinned inputs| R
    R -->|Request| E["Review engine"]
    E -->|Result| R
    R -->|CLI host| F["Local report"]
    R -->|Worker host| D["Backend decision"]
```

</details>

### What the runtime owns

`codesec.review_runtime` builds the sorted inventory, reconciles the proposed map, validates unit answers against actual reads and calculates coverage. Both hosts use the same rules for exclusions, missing evidence, limits and duplicate results.

The runtime emits progress events for unit starts, completions, gaps and usage. The CLI displays them in the terminal. The worker persists accepted changes in the run. Only a validated result can complete a unit.

Both hosts use the runtime to assemble the [standard documents](12-standard-review-documents.md) from validated assessment notes, proposals, evidence, inventory and coverage. Only the worker can add hosted identities and decisions. Rendering the saved report requires no model, source checkout or network connection.

### What each host owns

| Responsibility | Standalone CLI | Hosted worker |
| :---- | :---- | :---- |
| **Inputs** | Local Git snapshot or synthetic fixture. Optional context files. | Public repositories, pinned revisions and project history. |
| **Execution** | One invocation with a local budget. Scripted inference or an explicit local provider. | Schedex delivery, retries, fair scheduling and shared model capacity. |
| **Results** | Write the report bundle and proposed findings. Return a process status. | Finalize coverage, match identities and commit the report and history in MongoDB. |

**Dependency rule** · Neither the engine nor the runtime imports a host. The runtime depends on the domain and protocol packages. Only the hosts load implementations and connect external resources.

## Run the engine from the command line

The proposed CLI runs the installed engine without starting a server or calling the hosted API. From the development workspace, pass a local checkout path to `test`. The Orders example uses bundled fixture data instead.

### Test, replay and evaluate

```sh
uv run codesec engine test ./fixtures/orders \
    --config review.toml --output ./results

uv run codesec engine replay ./fixtures/orders/R-92
uv run codesec engine evaluate ./fixtures/
```

A checkout uses the [committed snapshot](#local-inputs-and-report-files) and a configured local provider. Fixtures use scripted replies. `replay` reproduces a recorded case offline. `evaluate` compares results with [held-out expectations](#replay-and-evaluate-an-engine-change).

### Optional review.toml for the Orders test

```toml
[engine]
implementation = "pydantic-ai"

[source]
include = ["internal/**/*.go"]
exclude = ["internal/generated/**"]

[context]
threat_model = "threat-model.md"
previous_findings = "previous-findings.json"

[verification]
enabled = true

[output]
formats = ["json", "markdown"]
```

Orders opts into verification. Other projects default to off. Omit filters for all eligible files. The [Rust example](11-decisions-and-delivery-plan.md#g15-file-selection-and-review-order) shows how to select `src/**/*.rs`. A verification profile may select a different local provider or model.

**Defaults** · Load configuration only when explicitly supplied. Resolve context files relative to it. Use the reference engine, JSON and Markdown output, and a fresh local results directory. Omitted context is valid. An explicitly named missing file is an error.

## Local inputs and report files

A local checkout changes where the host reads the files. The [public repository rule](02-projects-evidence-and-findings.md#from-a-public-repository-to-a-citation) still applies to real projects. Synthetic fixtures are separate test data and can run with the network disabled.

### Freeze the inputs

1. **Pin the snapshot.** Resolve `HEAD` once. Confirm the public GitHub identity and that the exact revision is publicly accessible. Read tracked files from that commit. Ignore staged, unstaged and untracked changes and report their exclusion. Never run repository code.
2. **Select the source.** Apply the [same include and exclude rules](11-decisions-and-delivery-plan.md#g15-file-selection-and-review-order) and deterministic order. Preserve repository, commit, path, digest and line range. Reject an unconfirmed source. A missing required supporting input leaves a gap.
3. **Load context separately.** Validate the optional threat model and same-project finding summaries. Freeze their revisions or digests. Retain current code as the evidence. Keep model selection and credentials in trusted local settings.

### One directory per invocation

Write a fresh [versioned bundle](04-data-model.md#standalone-files-and-hosted-projections) outside the reviewed tree. Never overwrite an earlier run. Write progress to the terminal. Print the report path at the end. Report incomplete work or invalid input with a nonzero exit status. Finding count alone never determines success.

| Output file | Contents |
| :---- | :---- |
| `run.json` | Run ID, mode, outcome, pinned inputs, effective settings without secrets, engine and model versions, timing. |
| `inventory.json` | Sorted paths, selection decisions, exclusions and unread files. |
| `project-map.json` | Proposed components, relationships, evidence and unknowns. |
| `findings.json` | Validated proposals, cited claims and unrated observations using the [canonical types](04-data-model.md#one-set-of-pydantic-domain-models). |
| `coverage.json` | Required and finished units by kind, plus every outstanding gap. |
| `usage.json` | Model calls, tokens, source bytes, elapsed time and available cost. |
| `review.json` | [Review documents](04-data-model.md#review-documents), register, item and group links, recommendations and validation results. |
| `report.md` | Start here for the outcome, summary and links to every document and detail page. |
| `00-progress.md`, `observation-register.md` | Progress, handoff and the disposition of each recorded concern. |
| `01-project-overview.md` through `13-validation.md` | All [13 numbered documents](12-standard-review-documents.md#what-a-reviewer-receives), including the recommendations and executive summary. |
| `observations/`, `groups/` | One detail page per canonical item and per group, linked from their indexes. |

Always write the versioned JSON. By default also write the Markdown files above. Selecting JSON alone omits only the rendered copies. Report a failed output check at the terminal and return a nonzero status. Keep the valid records for inspection.

**Local ownership** · Keep results on the developer’s machine. The CLI cannot promote, dismiss, resolve or reopen findings. Its files do not enter hosted history or change a project baseline. Exclude credentials, raw conversations and source archives.

## Replay and evaluate an engine change

Choose the test according to the question. Scripted cases test the contract. A live comparison measures whether a change helps reviewers. Record the mode in every report.

| Mode | Input and execution | What the result establishes |
| :---- | :---- | :---- |
| **Fixture** | Use controlled source, frozen context and scripted inference. Disable networking. | Verify inventory, validation, routing recommendations, gaps and reporting. |
| **Replay** | Supply a selected fixture recording. Match requests to recorded replies by unit and input digest. | Reproduce a known case. Stop on a missing or mismatched step. Never fall back to live inference. |
| **Evaluation** | Run named builds against the same cases. Use controlled replies for regression tests or a configured local model for quality. | Compare both builds with private answer keys under equal budgets. Label scripted and live results separately. |

### Replay R-92

Use a curated fixture containing two synthetic repositories, threat revision 4, the earlier F-104 summary and the enabled checker. Record the unavailable supporting read. Expect three of four units complete, one gap for U-3, historical E2 and one unrated observation, O-27. F-104 stays Open.

A replay fixture carries approved test inputs, versioned request digests and sanitized scripted replies. A normal [report directory](#local-inputs-and-report-files) does not contain enough information to replay inference. Preserve the original fixture. Write the replay to a new directory.

### Compare a candidate with the current build

Keep the source, context, model profile and limits fixed. Score map omissions, unsupported claims, citation accuracy, coverage, elapsed time and cost. Compare stable case IDs and evidence, allowing different wording. Count incomplete cases. A missing model call cannot qualify as live evaluation.

### Workspace layout

| Workspace area | Directories |
| :---- | :---- |
| **CLI and shared runtime** | `cli/` and `packages/review-runtime/` |
| **Protocol and domain** | `packages/review-contract/` and `packages/domain/` |
| **Reference engine** | `engines/pydantic_ai/` |
| **Cases and scoring** | `fixtures/` for inputs and `evals/` for private answer keys |
| **Hosted application** | `backend/` and `frontend/`, installed separately |

## Testing and replacing the engine

Worker and CLI startup code load the installed engine through the same registry. Each host checks the [protocol version](#the-review-engine-contract) and injects the selected implementation. Reject incompatible builds before work starts.

### Prove isolation in CI

| Test target | What to run | Failure condition |
| :---- | :---- | :---- |
| **Imports** | Install the contract with the domain package. Install the reference engine in a separate environment without the backend. | The contract imports an engine, or the engine imports FastAPI, job handlers, storage or application code. |
| **Engine alone** | Supply fixture source and scripted inference. Test the map, all unit kinds, empty results, missing input and cancellation. Disable network access. | A test needs a live model, GitHub, MongoDB, Schedex or an API server. |
| **Backend alone** | Inject a deterministic fake engine. Simulate invalid citations, wrong unit IDs, a timeout, duplicate replies and a late result after cancellation. | Invalid work changes history, earns coverage, bypasses a limit or marks a finding fixed. |
| **Replacement** | Run the [Orders cases](11-decisions-and-delivery-plan.md#g10-canonical-models-and-shared-fixtures) through the host with two compatible implementations using controlled inputs. | Replacing the engine requires a change to the frontend, HTTP routes, job handlers or storage layout. |

### Upgrade between reviews

**For hosted scans**, record the engine ID, build and interface revision at acceptance. Every unit and retry uses that build. Drain queued and active scans before removing it. If the build is missing, use the existing failure and retry rules. Never substitute another build.

**Before rollout**, use [evaluation mode](#replay-and-evaluate-an-engine-change) to compare the candidate and current engine on the same [held-out projects](11-decisions-and-delivery-plan.md#g13-source-inventory-and-map-quality) with equal budgets. Measure citation accuracy, omissions, reviewer time and cost. Require the same contract and lifecycle rules. Model wording may differ.

**To roll back**, restore the previous default for new scans. Keep active scans on their pinned builds and preserve history. The [swap test](11-decisions-and-delivery-plan.md#delivery-sequence) exercises this installation setting without adding a project option or API operation.

**Trust boundary** · Each host runs a trusted, installed engine in its own process. Package boundaries cannot sandbox Python code. Repository content cannot select a plugin or change the runtime configuration.

[Previous 02](02-projects-evidence-and-findings.md) / [Design index](README.md) / [Next 04](04-data-model.md)
