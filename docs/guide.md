# code-security
Code Security Experiment

See the [design index](README.md) for the full v1 design and [TECHNOLOGY.md](../TECHNOLOGY.md) for the current MVP.

Each project review produces [13 standard documents](12-standard-review-documents.md), including an executive summary and a prioritized set of recommendations. Follow each decision back to the assessment and the evidence at the reviewed commit.

## Docker Compose

Follow the [README](../README.md) with Docker Desktop on Apple Silicon or Docker Engine and the Compose plugin on x86-64 Linux. Without `.env`, a fresh install starts empty. The example file sets `CODESEC_EXAMPLE_PROJECTS=1` to add two projects. No key is needed to browse. **Awaiting first scan** means there are no saved reviews. Startup does not queue a review.

**Start this V5-only version with fresh MongoDB and Temporal state.** It cannot read earlier installations or resume their workflows. To preserve your history, stop the previous stack without removing volumes. Set `COMPOSE_PROJECT_NAME` in the new `.env` to an unused name, for example `codesec-v5`, before starting. This gives the new stack separate volumes. Keep that name for subsequent starts. Never run old and new workers on the same queue.

The checkout builds one local image for the API and worker. Both checkout commands in the README pass the Git revision to Docker. The header links to the commit and, for an exact `vX.Y.Z` tag, the release. A standalone `docker build .` omits the line unless you pass `--build-arg CODESEC_REVISION` with a revision.

For released images, save [compose.release.yaml](../compose.release.yaml) as `compose.yaml` in its own directory. Both processes use `ghcr.io/st3fan/code-security:latest`. To pin a release, put `CODESEC_VERSION=0.1.0` in `.env` for release `v0.1.0`. For compatible updates, run `docker compose pull` then `docker compose up -d --wait` from the same directory. Keep that directory name stable because Compose uses it to identify the data volumes.

### Configure `.env`

Create a private `.env` beside `compose.yaml` using [`.env.example`](../.env.example) as a template. From a checkout, `cp -n .env.example .env` preserves an existing file. Run `chmod 600 .env`. Never commit it or share `docker compose config` output. Exported shell variables override `.env`.

- Uncomment `LLM_API_KEY_KIMI`, `LLM_API_KEY_DEEPSEEK` or `LLM_API_KEY_XAI` and replace the placeholder with your key. Only the worker receives provider keys. On first startup, Compose prefers Kimi (`kimi-k3.2-flash`), then DeepSeek (`deepseek-flash`), then XAI (`grok-4.7`). With no keys, Kimi stays selected. Adding or changing keys later does not change the selection. Use **Global settings → Models** to change it.
- Leave `CODESEC_MCP_BEARER_TOKEN` empty unless you want to [read findings from a coding agent](#reference-findings-from-a-coding-agent).
- Leave `CWE_MCP_ENDPOINT` and `CWE_MCP_BEARER_TOKEN` empty unless you want [CWE mapping](#configure-cwe-mcp).
- Keep `CODESEC_KEEP_WORKSPACES=0` unless you need to [inspect a reader workspace](#inspect-a-reader-workspace).

After edits, run `docker compose up -d --wait` to apply them. [Queue a review](#queue-a-one-off-review-during-development) only when ready. Anyone who can reach the app can view saved DEBUG data and incur model charges. There is no login or spending cap. Keep port 8080 on loopback. For a remote host, run `ssh -N -L 8080:127.0.0.1:8080 user@server` with your SSH destination and open [Code Security](http://127.0.0.1:8080/) locally.

### Use a reverse proxy

Keep the API bound to loopback and restrict access at the proxy. **The UI and API have no login.** TLS alone does not control who can read reports or start paid reviews.

Set `CODESEC_ALLOWED_ORIGINS=https://reviews.example.org` in `.env` using the address you open in the browser, not the upstream address. Separate multiple origins with commas and include any non-default port. Use HTTP or HTTPS without paths or wildcards. The two local addresses on port 8080 remain available. Invalid entries prevent API startup.

Have the proxy preserve `Host` and `Origin`, as Caddy does with an HTTP upstream. Browser writes must come from the matching origin. If you copied an older Compose file, add `CODESEC_ALLOWED_ORIGINS: ${CODESEC_ALLOWED_ORIGINS:-}` under `services.api.environment` and keep your existing port mapping. Run `docker compose up -d --wait` to apply the change.

### Check startup and stop

Run `docker compose ps -a`. Expect `api`, `worker`, `mongo` and `temporal` to be healthy. If startup fails, check `docker compose logs --tail 50` for the failing service. If the app image cannot be pulled, check the published version and registry access, or build from a checkout. If port 8080 is busy, stop the other stack first.

Use `docker compose down` to stop. The next start reuses the data. **Adding `--volumes` deletes the saved data.**

## Pin public source without running a review

From a checkout with [uv](https://docs.astral.sh/uv/getting-started/installation/), run:

```sh
uv run --locked python -m examples.snapshot octocat/Hello-World master
```

The command prints a JSON `Pin` with the public GitHub repository ID, full commit and tree ID. You can supply a full commit instead of a branch. On retry, pass the original `Pin` to [snapshot](../backend/codesec/snapshot.py) to recheck public visibility and identity without advancing to a new revision.

The reader uses anonymous HTTPS by default. For a higher [GitHub REST quota](10-operations-and-evaluation.md), set `CODESEC_GITHUB_TOKEN` in the worker or standalone reader’s secret environment. Use a fine-grained token limited to **public repositories (read-only)**. The reader sends it only to `api.github.com` for repository, commit and tree lookups. It ignores `GH_TOKEN` and `GITHUB_TOKEN`, rejects non-public repositories and stops on authentication failure. Raw file downloads stay anonymous.

The reader checks every file used as evidence against its committed Git blob ID. It never checks out or runs project files. Each download batch allows 60 seconds, 10,000 tree entries, 128 file requests and 4 MiB of file content. Truncated trees fail. A pin identifies the revision, not coverage. No model, database or worker is needed.

Add `--inventory` to print the sorted path list with its policy, Git object IDs and selection reasons. For an offline example with a mixed synthetic tree, run `uv run --locked python -m examples.inventory`.

The `regular-utf8-v2` policy includes UTF-8 text without NUL bytes by default, regardless of its name or MIME type. This includes large lockfiles, generated text and SVG. For other content, the reader uses `puremagic` signatures to identify binary media. Binary files, symlinks and submodules stay in the inventory as exclusions. Unavailable files, text that cannot fit and undecodable files without a clear binary signature remain coverage gaps. **Eligible** means available to read. It does not imply a review occurred. Planning fails if no eligible files remain.

The reader tries smaller files first. For files larger than 4 KiB, it checks the first 4 KiB and stops early for obvious binary content. If the whole file cannot fit, it requests only that prefix when the remaining limits allow. Samples count toward the batch limits and never become review evidence.

### Select files in one repository

Repeat `--include` and `--exclude` as needed. Quote each pattern so the shell leaves it intact. For example, to select Python files under `backend` and `tests` except generated files:

```sh
uv run --locked python -m examples.snapshot st3fan/code-security main --inventory \
  --include 'backend/**/*.py' --include 'tests/**/*.py' --exclude '**/generated/**'
```

Patterns match the entire case-sensitive path from the repository root. `*` stays within one segment and `**` matches zero or more whole segments, so `tests/**/*.py` also matches `tests/test_reader.py`. Dots, `?` and brackets are literal. With no includes, all eligible files qualify. Any exclusion wins. A selection with no eligible files stays empty and fails planning.

The local inventory marks deliberately omitted files as `filtered`. The reader skips their downloads, even prefix samples. V5 cannot list, search, read or cite them. They count as neither gaps nor reviewed lines. Rules belong to one repository, so excluding `generated/**` in one leaves the same paths in another untouched.

## Continue a pinned read and measure coverage

In standalone Python, `await snapshot(name, first.pin, rules=first.rules)` repeats the first batch. `await snapshot(name, first.pin, resume=first)` rechecks the public repository and pinned tree, keeps the earlier files in memory and fetches one more batch of deferred files under the same rules. Add `complete=True` to continue until no paths remain deferred. Changing rules requires a fresh snapshot. Failed reads stay unavailable. A single text file over 4 MiB remains a gap.

Freeze the inventory after acquisition. Give each approved assessment its own reader ID. Pass the exact approved inputs, the inputs actually supplied and the validated results to [coverage](../backend/codesec/coverage.py). It counts overlapping lines once and shows which ranges each assessment received. If the fixed input cannot fit a request, record it as planned. The host never splits or clips it automatically.

Run `uv run --locked python -m examples.coverage` offline. The example has eight available lines, supplies three and finishes one scripted assessment. Coverage stays incomplete because some lines were never supplied, some paths are unavailable and five chapters lack evidence. The summary lives in memory and does not change saved reports.

## Try bounded reads offline

Run `uv run --locked python -m examples.reader` to list and search the synthetic tree, read two lines directly and pass a README line to a scripted Pydantic AI caller. The README contains an instruction. The caller returns it as text without opening the URL.

Give each invocation its own [SourceReader](../backend/codesec/reader.py) and reader ID. The host fixes the run, pin and inventory. Listing and literal search return locations only. `read_lines` returns complete lines with inclusive, one-based bounds. A read past EOF is `empty`, a known gap is `missing`, and a shortened range is `truncated`. Unknown and excluded paths fail. Only delivered spans appear in the reader log, with IDs and digests instead of excerpts.

The three tools share 32 calls, 64 KiB of JSON responses, 1,000 locations or lines and 30 seconds by default. A response that cannot fit the byte budget fails without recording a read. Cancellation and timeout propagate to the caller.

## Check citations offline

Run `uv run --locked python -m examples.citations`. The [validator](../backend/codesec/citations.py) resolves proposed span IDs against the host's snapshot, inventory, expected run and reader, and read log. It rebuilds the excerpts from the pinned bytes. A `file` citation must span the entire file. Overlapping reads count once. Partial, unread and unavailable files remain visible in `missing`.

`E1` and `E2` together let a maintainer compare the export policy and the checklist. Both references are genuine, but **E2 alone only mentions column order**. It cannot establish that the export omits email. Relevance still needs human review. The example records production use as an assumption.

For this standalone citation example, pass the independent `ReadContext` to both `save_assessment` and `publish_review`. Never accept that context from the model. Both functions reject changed excerpts or missing gaps. The register keeps the read log, references and displayed evidence so a published report can reopen without the snapshot. The synthetic report fixture still works without a context.

## Open the local review UI

From the checkout, run `docker compose up --build -d --wait`. [Compose](../compose.yaml) builds one local image for the API and manual worker, then starts them alongside MongoDB and Temporal. The API serves the UI. Check `docker compose ps` for four healthy services and `docker compose logs api worker` for startup errors.

To run the reader on the host instead, stop the full stack with `docker compose down` first. Then use [uv](https://docs.astral.sh/uv/getting-started/installation/) and Docker Compose:

```sh
uv sync --locked
docker compose up -d --wait mongo
uv run --locked uvicorn codesec.api:app --host 127.0.0.1 --port 8080
```

Open [Code Security](http://127.0.0.1:8080/) to compare projects. Search by project or repository name and filter by status or severity. Select a column header to sort, then select it again to reverse the order. On narrow screens use **Sort by**. The Code Security logo returns to the list with your filters and sort order intact.

Each row opens the project’s **Observations** page. Counts and severity filters include only open findings across scans. **None open** matches tracked projects with zero open findings, including projects where every finding was resolved. A project without a usable baseline has no counts. Opening the reader never starts a scan.

Bookmark the project to follow its current status or a finding to follow one concern across scans. **Scan activity** separates the latest attempt, the last completed scan and what the scan that updated the findings covered. Open **Run history** to review individual reports.

On a project or scan, select tags to narrow the observation list. **CI/CD** and **Hardening** together show only pipeline work that adds defense in depth. Select a severity to narrow it further. **Clear filters** restores the full list. The project shows each finding’s latest observed tags. Opening an earlier report shows its original classifications.

| Page | Browser path |
| --- | --- |
| Scan queue across projects | `/queue` |
| Project observations | `/projects/bad-frontend` |
| Open High findings | `/projects/bad-frontend?severity=high` |
| Pipeline hardening | `/projects/bad-frontend?tag=ci-cd&tag=hardening` |
| Finding and history | `/projects/bad-frontend/findings/{finding-id}` |
| Run history | `/projects/bad-frontend/runs` |
| New run dialog | `/projects/bad-frontend/runs/new` |
| Executive summary | `/projects/bad-frontend/runs/{id}` |
| Progress | `/projects/bad-frontend/runs/{id}/progress` |
| Medium observations | `/projects/bad-frontend/runs/{id}/observations?severity=medium` |
| Observation | `/projects/bad-frontend/runs/{id}/observations/OBS-001` |
| Assessment chapter | `/projects/bad-frontend/runs/{id}/chapters/05-dependencies` |

The browser omits the project prefix from generated run IDs. The API and JSON exports keep the full IDs. Replace old query-string and hash bookmarks with links from **Run history**.

Use the **Global settings** gear in the top right to open **Projects** (`/configuration/projects`). Switch to **Providers** (`/configuration/providers`), **Models** (`/configuration/models`), **CWE MCP** (`/configuration/cwe`) or **OIDC** (`/configuration/oidc`) without selecting a project, even when all projects are archived. Select the Code Security logo to return to the filtered Projects list.

The read-only **OIDC** tab shows a development mode banner instead of configuration values. This local version has no sign-in. Anyone who can reach it has all application permissions, including editing Projects, Providers, Models and eligible observations' CWE mappings, and reading saved DEBUG data. Keep the service on trusted loopback only. Anyone who can edit providers can direct a worker LLM key to a different HTTPS server. OIDC configuration and secrets remain server-managed.

Only `CODESEC_EXAMPLE_PROJECTS=1` tells the API and worker to add `st3fan/bad-frontend` and `st3fan/bad-backend` as separate projects from [projects.json](../backend/codesec/projects.json), without contacting GitHub. They do this only when the MongoDB `projects` collection is empty. Changing the flag never removes or replaces saved projects, including archived ones. Use **Global settings → Projects** to manage an existing catalog.

The project selector shows display names. Links and the API’s `id` use permanent slugs such as `bad-frontend`. Archived projects remain accessible through existing links. Back up `projects` with the runs: the generated MongoDB IDs tie each review to its project, even when two projects share a repository.

**Back up `finding_tracking`, `findings`, `finding_events`, `fix_verifications` and `project_plans` with those runs.** The first completed review establishes a baseline, even with zero observations. Startup creates indexes and does not backfill findings from previous reports.

When a hosted scan starts, the worker records which findings are open. It reviews the current code independently. A clear repeat within comparable scope records **Still present**. If the scan omits yesterday’s finding, it stays open unless the worker verifies a repair or removal.

**A repair check can add one paid request** to the selected review model after discovery. The worker sends up to eight prior public-code concerns and their expected behavior with current evidence from the affected files. It skips a case if either scan has a saved threat model, the affected repositories have gaps or the batch would exceed 32 KiB. The response limit is 2,048 tokens. See [what stays local](07-public-repositories-and-local-review-data.md#what-stays-local).

For **Fixed** or **No longer present**, the model must explain the change and quote current evidence, including a changed line in a primary repository. The worker checks the quotes, scope, commit history and finding version. The model still judges what the code means. A missing file, failed request or uncertain result leaves the finding open as **Inconclusive**. A confirmed recurrence reopens the same finding and preserves the earlier resolution.

The project lists **Resolved** findings below open ones, even at zero open. Select a title for its history. **Not rechecked** means the latest update recorded neither a sighting nor a recheck. An **Inconclusive recheck** has a reason in the history. A **Possible match** links to other findings the scanner could not confidently merge.

First and last seen dates link to the original scan observations and their evidence. The resolution date links to the scan that verified the change. Dates record scan completion, not when someone introduced or fixed a problem. Use **View project finding** on a tracked observation to return to the current status. Individual reports and JSON exports keep their original counts.

Use the copy button beside a finding ID such as `bad-frontend:42` to reference it in a discussion. The permanent project slug and number identify the same finding through resolution and recurrence. `OBS-001` identifies an observation within one scan only. The worker numbers existing findings on startup without rewriting reports. Back up the `findings` collection with the project history to preserve these numbers. The API accepts `GET /v1/projects/bad-frontend/findings?number=42` for the same detail as the original internal ID.

**Executive summary** shows the first three recommendations. Open **All observations** to see each distinct observation once, in the order the report recommends addressing them. Expand a row to see what the review found and the recommended next step. Follow the evidence link for the reasoning, expected benefit and verification steps. **Records → Groups** lists observations that share a goal.

Select a severity to filter the list without changing its priority order. Severity describes impact. Confidence describes the strength of the evidence. Priority also accounts for prerequisites and expected benefit.

V5 reserves **Critical** for evidence of severe, direct exposure of a critical asset in the intended deployment. For example, confirmed public access to all customer records could warrant Critical. A plausible disclosure that depends on unverified sharing settings could warrant **High**. **Informational** means the review established no direct security impact.

Reviews use five severity levels. **Critical 0** means the review found no observations at that level.

**View coverage** shows any gaps. Bookmark any document or use **Export JSON** for the scan, its 15 verified records and hosted usage. Unpublished runs show their state, saved record count and available usage. The UI checks active runs every five seconds while visible.

While a scan runs, **Review Progress** shows its stages and the three most recent updates. Times beside updates count from the start of the scan. Optional stages appear when they begin, so the number of stages can change. The bar does not estimate time remaining. The V5 reader can name its topic when it saves new evidence. An update describes activity, not a finding or a claim of coverage.

**Run history** and the header on **Progress** show the provider and exact model ID for each run, even after catalog changes.

**Duration** in **Run history** measures time from start to finish, excluding time in the queue. **Progress → Cost → By stage** shows how long each stage took, including retries and pauses between calls. These times need not add up to the run total because the worker also does work between stages, such as publishing the report. **Elapsed** updates while work is in progress. A dash means the run never started or the timing was unavailable.

**Progress → Cost** breaks down tokens and estimated API cost by stage. **Run history** shows the same USD estimate beside each run. Rejected responses and corrections count separately. Cache reads and writes are part of input, and reasoning tokens are part of output. A known subtotal covers only attempts with saved data.

The worker saves each estimate in billionths of a dollar with its [rate revision and pricing basis](../backend/codesec/pricing.py). [Sol rates](https://developers.openai.com/api/docs/pricing#text-tokens) depend on service tier, request size and cache retention. [Flash rates](https://api-docs.deepseek.com/quick_start/pricing) depend on cache hits and the provider’s request time. Update the revision when rates change and extend the holiday calendar before 2028. The reader sums saved estimates before rounding, without repricing historical scans or contacting a billing API. These estimates do not determine invoices or enforce spending limits.

Select an evidence ID in the executive summary or a source reference in a chapter, observation or register entry to open GitHub in a new tab at the reviewed commit. Line citations highlight the recorded lines. Whole-file citations open the file. The reader builds links from verified records and only contacts GitHub when you follow one. References without a verified location stay plain text. **Export JSON** retains the source excerpts and original Markdown.

The reader formats Markdown in report prose. It shows model-provided link labels and image descriptions as text, never loads embedded content and leaves paths literal. The [renderer](../frontend/content.js) uses only the lexer from [Marked 18.4.2](https://www.npmjs.com/package/marked/v/18.4.2). Its `lib/marked.esm.js` and [license](../frontend/vendor/marked-LICENSE.txt) ship in `frontend/vendor/` so reading reports needs no CDN or build step.

The [API](../backend/codesec/api.py) and UI share one origin and read `codesec_example` in MongoDB. Set `CODESEC_DATABASE` to the database containing your reviews if needed. Keep the server on loopback: it has no authentication and its anonymous user can administer application settings. Reading reports and editing static settings need neither Temporal nor inference. Model discovery needs the worker, but sends no source and starts no review.

The anonymous developer can open **DEBUG → Raw scan details**. Expand the metadata, saved documents, execution details or model calls. Each call shows its status and available usage. **Link to call** reopens that attempt. V5 does not save raw prompts or responses. [Saved originals and accepted edits](#save-the-review-directly-or-through-temporal) are part of review history.

### Configure projects

Open **Global settings → Projects** to see and edit active and archived projects. Expand a project to see its repositories, branches, filters and run history. Start the local reader with:

```sh
uv run --locked uvicorn codesec.api:app --host 127.0.0.1 --port 8080
```

Choose **Add project** and check the suggested slug before saving. Renaming a project keeps its slug and history. **Archive** removes it from the picker without freeing the slug or breaking saved links. **Restore** puts it back.

Add up to 32 public GitHub repositories as `owner/name`. Choose **Scan** for at least one and **Context** for background material. Leave the branch blank to follow the default. Each repository has its own case-sensitive file filters, one pattern per line. `*` stays within a path segment, `**` spans zero or more segments, and exclusions win. Empty includes select all eligible files.

Saving checks repository and branch metadata with GitHub, without downloading source or starting a review. If another editor saved first, copy your draft before reloading. The project editor shows the optional [private threat model](#use-a-private-threat-model). Project lists and ordinary review responses omit the text. Each new run captures its own copy in `project_contexts` for the selected review model. Editing or clearing the project does not erase previous copies. Protect this collection and its backups.

The anonymous developer can add and review any public GitHub repository, including Scan and Context repositories from different owners. `CODESEC_MANUAL_PROJECTS` is no longer used: leaving it unset, empty or set to an old restrictive list does not block reviews. Expand a project to check its sources, then choose **New run**. Saving or opening a project never starts a review.

The server checks the current project revision, source scope, public access and repository identity on submission. A `slug@fingerprint` scope binds the MongoDB project identity, repository names and IDs, branches, roles and filters. If those inputs change, reload the settings before queueing. Reordering repositories or renaming the project does not change the fingerprint.

### Configure providers and models

Open **Global settings → Providers**. A fresh install offers Kimi, DeepSeek and XAI. Select a supported default before removing unwanted entries. The API reads [models.json](../backend/codesec/models.json) only when the catalog is empty at startup. It does not contact providers. Removing the last model from a provider leaves it empty. Removing the last provider restores the initial catalog on the next startup.

Choose **Edit** and set **Max concurrent requests** to a positive whole number. New providers default to **1**. For example, set Kimi to **3** and leave DeepSeek at **1** to allow three Kimi calls alongside one DeepSeek call. All projects, models and hosted workers using the same database share each provider’s limit. CWE MCP calls, discovery and repository reads do not use a model slot.

Saving changes the next admission, even during a review. A lower limit lets active calls finish. **Progress** names the provider when a review is waiting. Waiting uses no attempt. A limit-only edit preserves the selected models. Higher concurrency can increase the rate of spending. This setting does not limit tokens, requests per minute, total charges or traffic from other applications.

The anonymous developer can edit the catalog without starting a review. The old `CODESEC_EDIT_PROJECTS`, `CODESEC_EDIT_MODELS` and `CODESEC_EDIT_CWE` switches are no longer used, including when set to `0`; they cannot make the anonymous development service read-only. Save a static provider, then add individual model IDs. MongoDB stores a list of objects such as `[{"id":"kimi-k3"}]`. Labels are for display only. Enter only the **name** of a token variable. Set its value in the manual worker’s environment.

| Provider | Worker secret | Initial models |
| --- | --- | --- |
| DeepSeek | `LLM_API_KEY_DEEPSEEK` | `deepseek-flash`, `deepseek-v4-pro` |
| Kimi | `LLM_API_KEY_KIMI` | `kimi-k3`, `kimi-k3.1-pro`, `kimi-k3.2-flash` (manual default) |
| XAI | `LLM_API_KEY_XAI` | `grok-4.7` |

XAI uses Chat Completions. [Published rates](https://docs.grok.com/developers/models/grok-4.7) double for the entire request at 200,000 prompt tokens. Estimates include reasoning once and stay unknown when cache counts or totals are missing.

Choose **Edit** beside a supported model to set **Reasoning effort**. **Provider default** omits the setting, as in earlier reviews. [GPT 6.2 Sol](https://developers.openai.com/api/docs/guides/deployment-checklist#set-up-reasoningeffort) and [Kimi K3.2 Flash](https://platform.kimi.ai/docs/guide/use-reasoning-effort) offer Low, Medium, High, XHigh and Max. Kimi K3 and K3.1 Pro offer Low, High and Max. For example, `{"id":"kimi-k3","reasoningEffort":"high"}` sets High for K3 alone. Higher effort can increase time and token cost. Existing request limits still apply.

**New run** shows the selected model’s effort. Saving an effort change preserves the default review model and affects only future submissions. **Run history** and **Progress** show what the run requested, including after a worker restart or a later edit. **Provider default** does not indicate which level the provider used.

For dynamic providers, open **Discover models** or select the provider in **New run → Advanced**. Discovery needs Temporal and the manual worker below, but does not require manual reviews to be enabled. The worker sends no repository data. **Refresh** replaces the list. The server rechecks availability on submission. Discovery does not guarantee that the model supports V5 tool calls. Kimi estimates need cache read and write counts.

For a self-hosted OpenAI-compatible server, name the provider **Homelab**, choose **OpenAI**, and enter its HTTPS base URL, including the API path (for example, `https://lab.example.org:8443/v1`). With Compose, set `LLM_API_KEY_HOMELAB` in `.env`, recreate the worker and enter `LLM_API_KEY_HOMELAB` as the token variable. Other `LLM_API_KEY_*` names work if you pass them to the worker.

**No API charge** assumes that the server you named Homelab is self-hosted. The worker still records attempts, tokens and elapsed time. This excludes the cost of running your hardware and any separate CWE MCP processing. Unknown prices stay unknown and earlier runs keep their original estimates.

Kimi receives schemas in its MFJS dialect: action constants become enums, and constraints outside that dialect remain visible as descriptions. The worker still validates the full local contract, including register length, evidence IDs and report integrity. Invalid output uses the existing bounded correction allowance; the worker does not repair JSON, truncate notes or switch models. Finishing before reading scan evidence also consumes a correction; it cannot publish an evidence-free review. Kimi's documented no-hit usage omits `cached_tokens` while reporting cache writes; only that omission counts as zero. Missing or invalid usage otherwise remains unknown.

Kimi returns the full answer at once. The worker allows 15 minutes per request for `kimi-k3.1-pro` and `kimi-k3.2-flash` and five minutes for `kimi-k3`. These limits apply to both the HTTP read and the whole request. Temporal allows 30 minutes per Activity, including corrections.

If a V5 model request times out, **Progress** shows `Provider request timed out`. The worker keeps earlier checkpoints, gives no credit for the unanswered request and does not resend it. The provider may still complete or charge for that request.

**Homelab must stream Chat Completions tool calls with usage for all six V5 stages.** The worker requests `stream: true` and `stream_options.include_usage: true`. The server and any proxies must forward uncompressed `text/event-stream` responses. Periodic empty assistant events or SSE comments can keep the connection active during generation. A proxy can still time out before the first response or during a long pause. [Compare response timing offline](#time-homelab-responses-offline).

The worker joins argument fragments by tool index. **No tool runs until the whole turn passes validation**, including the selected model, call IDs, arguments, `finish_reason: tool_calls`, one usage report and `[DONE]`. An interrupted stream fails the attempt without a retry or fallback to JSON. The worker keeps validated usage and leaves missing usage unknown.

Each Homelab request can take up to 15 minutes in total, with at most five minutes waiting for the next HTTP read. Corrections share the same 30-minute Activity limit. The worker accepts up to 4 MiB per event and 32 MiB per stream, including reasoning and framing.

Separate structured text requests, such as private interpretation, require a normal stop and a complete JSON answer instead of tool calls. For those timeouts, **Progress** also shows the timeout type, elapsed time and when the first and last events arrived. Keepalive comments do not count as events.

Discovery uses the saved HTTPS endpoint and token variable. Reviews keep the destination and variable selected at submission, even if you edit the provider later. The worker refuses redirects and never substitutes another key or endpoint. Anthropic records and unsupported models remain visible but unavailable.

### Choose a default review model

Open **Global settings → Models**. Under **Default review model**, choose a provider and model and check the destination and price. **Reset to Kimi K3.2 Flash** restores the built-in default (`kimi-k3.2-flash`).

Use **Save changes** to apply your review default. **Discard** reloads the current settings. Dynamic providers may refresh their model lists, but saving sends no source and starts no review.

**New run** preselects the default after checking availability. Expand **Advanced** to choose another provider or model for just that run or select **Use default** to undo the override. If the provider configuration changed or the model is unavailable, choose a model explicitly. The app never substitutes another provider or model. Editing the default does not change an open dialog or an accepted run.

### Configure CWE MCP

Leave both variables unset to skip CWE generation. To enable it, supply `CWE_MCP_ENDPOINT` (the full [Streamable HTTP URL](https://github.com/st3fan/cwe-mcp#streamable-http), for example `https://cwe.example.org/mcp`) and `CWE_MCP_BEARER_TOKEN` (a separate secret, without the `Bearer ` prefix) to the manual worker. Use HTTPS except for loopback. In Compose, loopback refers to the worker container. Restart the worker after changes, or recreate it with `docker compose up -d --force-recreate worker`.

**Global settings → CWE MCP** shows the worker configuration without testing connectivity or exposing the token. Missing or invalid configuration skips classification. Check where the deployment processes data before enabling it. It may use a local model or send data to a paid provider. This is independent of the review model.

When configured, new manual reviews automatically send each distinct observation’s title, current behavior and cited public evidence to the service. The worker limits each submission to 4,096 UTF-8 bytes. The review conversation and private threat document stay out of the request. Observation text can still reveal project context.

### Queue a one-off review during development

**Run this only on a trusted machine.** Anyone who can reach the anonymous UI can queue a review, send source and the project's [saved threat model](#use-a-private-threat-model) to the selected provider and incur API charges without a spending cap. Stop the API to prevent new submissions. Stopping the worker only pauses execution of accepted work.

**With Compose**, [configure `.env`](#configure-env) or load the selected provider’s key into your shell from a secret manager and run `docker compose up -d --wait`. Remove temporary keys from your shell when finished.

**With host processes**, start [only the backing services](#local-development). Use the same `CODESEC_DATABASE` in the API and worker. The optional public-read `CODESEC_GITHUB_TOKEN` can be used in both processes. Only the worker needs the provider API keys. Start the reader as above and run `uv run --locked python -m examples.hosted manual-worker` in the second terminal.

New UI runs ignore `LLM_PROVIDER`, `LLM_MODEL_*` and `LLM_BASE_URL_*`.

1. Open [Code Security](http://127.0.0.1:8080/) and select an enabled project.
2. Select **New run** in the project row or beside **Run history**. New runs use [Conversational V5](#conversational-v5). Expand **Advanced** to override the [review model](#choose-a-default-review-model) for this run.
3. Select **Queue run** to review the latest commit on each named or default branch. The server verifies each repository identity and checks the combined source limit. Unavailable repositories appear as gaps. It never substitutes an older commit and refuses to queue without readable primary source.
4. Follow **Progress**. The API saves the queued scan, exact plan and request receipt together in MongoDB. **Retry** reuses the same request after a lost response. A second tab with the same project revision, provider revision and model opens the outstanding run. A different choice cannot replace it or start a second run. Reload if settings changed before submission. Later edits do not change accepted runs.

If a run stays queued, check Temporal and start or restart the matching manual worker. It checks for pending work every five seconds and reuses `review:<runId>` after an uncertain start. Closing the browser does not cancel an accepted run. Disabling new submissions does not erase queued work.

**API clients:** leave `engine` and `reviewVersion` out of the [run request](09-web-interface-and-api.md#request-one-full-check). Either field returns HTTP 422 before source preparation or queueing, even if its value is `null`.

The [project planner](../backend/codesec/project_plan.py) stores the project revision, internal review version, destination and repository settings in `project_plans` under the run ID. The worker validates the plan and [checkpoint version](04-data-model.md#review-checkpoints-and-reports) before resuming.

Each repository has its own branch, GitHub ID, commit, tree and inventory digest or an explicit preparation problem. `project_inventories` separates paths by run and repository ID and stores no source text. A source acquisition retry rechecks public access, identity and inventory at the original commit, even after the branch moves.

### View and cancel scans

Open **Scan queue** in the header to see queued and running scans across projects. The list refreshes while visible, including when empty. Each group shows the oldest request first. That order does not predict which project will start next. Open a scan to see **Progress**.

**Recently finished** lists the last 10 scans across projects, newest finish first. **Failed** filters those ten and excludes cancellations. Duration excludes queue time and appears only for scans that started. Open **Report** for the published executive summary or **Progress** for a scan without a report.

Choose **Cancel scan** for one manual run or **Cancel all** for all eligible runs. Check the projects and run IDs before confirming. The selection stays fixed while the dialog is open. A queued scan that starts is still included. New arrivals and replacement runs are not. If a request fails, retry only the unconfirmed runs.

- **Cancelled before start** means the scan will never make a model call. This works even with the worker offline.
- **Cancelling** means the worker still needs to confirm the stop. You can close the browser. If the status persists, check Temporal and the manual worker. The project remains busy until the scan stops.
- **Cancelled** means a started scan stopped without publishing a report. Run history and Progress keep the saved work and known costs. Requests already sent can still incur charges. If the scan finished first, its result stands.

### Read an observation’s CWE mapping

When the service returns a match, the reader shows the primary CWE ID and official name under the observation title. Expand the row for the reason, catalog version and a link to the definition on MITRE. The reader uses the saved report. Only following the link contacts MITRE.

The anonymous developer can correct mappings without an edit switch. **Anyone who can reach this development reader can change mappings.** Keep the reader on a trusted machine.

Open an observation and choose **Change CWE**. With [CWE MCP configured](#configure-cwe-mcp), search by ID or keyword and select a result to preview its definition. Search sends only the query or ID to the service. **Save CWE** checks eligibility again and records the current name and catalog version.

**Clear CWE** removes the current mapping without changing the original assessment. **Restore original** returns to that assessment. Both actions save immediately, even without a worker or CWE MCP. If another tab changed the mapping, reload before editing again.

The reader marks manual changes in the summary, list and detail. It keeps the original assessment below the change. Corrections apply only to that run. They never start a scan or call a model. **Export JSON** always downloads the original report.

The service can abstain for lack of evidence or find no eligible candidates. **CWE unavailable** means classification did not finish, for example after a service error or endpoint change. Reviews without classification have no CWE line. None of these outcomes changes severity or priority.

After consolidation, the worker calls `classify_vulnerability` once per distinct observation, in sequence. Each call has a two-minute timeout. The worker records the attempt but the service does not report token usage or prices. If a worker loses a response, it keeps the reservation and does not resend the call.

The server saves the worker’s endpoint when it queues the run. The worker checks that exact destination before dispatch. A plan without an endpoint never authorizes MCP calls.

### Use a private threat model

**The selected review model automatically receives the saved Markdown when there are observations to assess.** This includes a model chosen under **Advanced** for one run. Check the provider’s data handling before saving sensitive text. Keep request tracing and provider SDK debug logging off.

The API freezes the document when you queue a run. V5 discovers observations from repository evidence alone. If the run has both a document and observations, the worker sends them together in one additional request before classification. Otherwise it skips this request.

Only existing observation IDs, section numbers and impact labels pass to later stages. Sections count from 1 at each `#` through `######` heading line, counting a nonempty introduction separately. A document without headings is section 1.

**Progress** shows whether the document was absent, has not been sent, informed the assessment or may have reached the provider without a saved result. **Cost** counts the extra attempt under **Assumptions**. Observations show section references separately from evidence. GitHub requests, CWE mapping, Temporal history, reports, exports and DEBUG details omit the private Markdown.

If the snapshot is missing or changed when needed, the worker stops rather than reading the latest text. On recovery it reuses a saved assessment and never repeats a request whose delivery is uncertain.

### Combined project reports

V5 produces one report for a [frozen project](../backend/codesec/project_review.py). The API and worker independently check the approved scope. The UI sends `confirmedScope` and `projectRevision` from the selected project's `manual` settings. Run history and Progress use the saved `projectScope` rather than the current catalog. Open **Evidence** under each repository to follow citations at its own commit.

With local MongoDB and Temporal running, exercise combined reviews and the submission flow without network credentials:

```sh
uv run --locked pytest integration/test_hosted.py -k 'v5_manual_review_through_temporal or v5_source_requests_stop_at_seal'
```

The version 2 request identifies the project, revision and digest of the frozen plan, even for one repository. The register’s `source.schemaVersion` is 2. Each evidence `origin` identifies the repository pin, role, last line, excerpt digest and read receipt. The path and first line remain on the evidence record. The host assigns IDs across all repositories in delivery order. Conversational actions select a numeric `repositoryId` and use repository-relative paths. Only the host can produce evidence.

Each decision must link to a register entry citing a `scan` repository. Evidence from a `context` repository can supplement that decision. The register records supplied IDs, exclusions and gaps separately for each repository. Progress also flags repositories that supplied evidence but received no chapter citation. A report with no primary citation fails. A completed assessment can still have coverage gaps.

One attempt ledger covers reading, the five review stages and any corrections. Retries verify the original reads and receipts before resuming. A saved final proposal can publish without repeating inference. The same transaction seals the 15 records and finishes the run. Each model request must fit the model context and each stored document must fit MongoDB’s size limit. A review can span many [evidence files](#save-the-review-directly-or-through-temporal) while producing one report.

## Reference findings from a coding agent

**MCP is off by default.** To enable read-only tools for all projects, set `CODESEC_MCP_BEARER_TOKEN` in the API environment to a random secret without the `Bearer ` prefix. Generate one with `openssl rand -hex 32`. Use a different secret from the worker’s `CWE_MCP_BEARER_TOKEN`. With [Compose](#configure-env), edit the private `.env` and run `docker compose up -d --wait api`. Restart the API after rotating the token or clearing it to disable MCP. Start the updated worker once to number existing findings.

Keep the listener on loopback. **The token protects only `/mcp`.** The web UI and `/v1` API still allow anonymous access. A hosted coding agent may forward even a finding title to its provider. Get approval before sharing sensitive results. The tools omit raw source excerpts, private threat-model records, settings and DEBUG captures, but report prose can still be sensitive. Treat it as untrusted text.

Configure the agent for Streamable HTTP with `Authorization: Bearer <token>` on every request. Missing or incorrect credentials return `401`. Use the agent’s secret store or environment variable syntax.

### Connect OpenCode v2

Add `codesec-mcp` under `mcp.servers` in your project’s `opencode.json` or in `~/.config/opencode/opencode.json` for all projects. [OpenCode](https://opencode.ai/docs/mcp-servers/#remote) expands `{env:NAME}`. Set `oauth` to `false` because the server uses a fixed bearer token.

```json
{
  "mcp": {
    "servers": {
      "codesec-mcp": {
        "type": "remote",
        "url": "http://127.0.0.1:8080/mcp",
        "oauth": false,
        "headers": { "Authorization": "Bearer {env:CODESEC_MCP_BEARER_TOKEN}" }
      }
    }
  }
}
```

Compose’s `.env` does not export the token to your shell. In the project directory on macOS (zsh) or Linux (Bash), run these commands. Paste only the API token at the hidden prompt and press Return. This keeps the secret out of the config file and shell history.

```sh
printf 'Code Security MCP token: '
read -rs CODESEC_MCP_BEARER_TOKEN
printf '\n'
export CODESEC_MCP_BEARER_TOKEN
opencode mcp list
```

Expect `codesec-mcp` to show `connected`. Launch `opencode` from the same shell.

- If the first check says `No MCP servers configured`, wait a few seconds and run `opencode mcp list` again. OpenCode may still be discovering tools.
- If you see `needs authentication` or `401`, check that the token matches the API’s `CODESEC_MCP_BEARER_TOKEN` and that `Bearer` is followed by a space, not a colon. If OpenCode’s background service started before you exported or changed the token, run `opencode service restart` from that shell and check again.

### Connect other MCP clients

For clients that use `mcpServers` and expand `${CODESEC_MCP_BEARER_TOKEN}` from the agent’s environment:

```json
{
  "mcpServers": {
    "code-security": {
      "type": "http",
      "url": "http://127.0.0.1:8080/mcp",
      "headers": { "Authorization": "Bearer ${CODESEC_MCP_BEARER_TOKEN}" }
    }
  }
}
```

### Check discovery and look up findings

To check discovery from a checkout without putting the secret on the command line, run this with the API running and the token in `.env`. Expect three tools:

```sh
uv run --locked --env-file .env python - <<'PY'
import asyncio, os
from fastmcp import Client

async def check() -> None:
    token = os.environ["CODESEC_MCP_BEARER_TOKEN"]
    async with Client("http://127.0.0.1:8080/mcp", auth=token) as client:
        print([tool.name for tool in await client.list_tools()])

asyncio.run(check())
PY
```

Ask “What does `bad-frontend:42` recommend and how can I verify the fix?” `get_finding` accepts the copied ID even after resolution. It separates current project status from the last observed assessment and its commit-pinned evidence. Supply a full `run_id` from the history to read a specific earlier sighting. A bare `OBS-001` is ambiguous across scans.

Without an ID, ask “Which open High findings mention sessions in this project?” `list_projects` matches names, slugs and repositories. `search_findings` takes one project slug, matches the latest title or exact finding ID and combines severity with all requested tags. Status defaults to `open`; use `resolved` or `all` to include past work. Pass `next_offset` as `offset` to continue either list. No matches, zero open findings and a missing baseline mean different things. Check coverage and recheck status before drawing conclusions.

## Run a scan step offline

Install [uv](https://docs.astral.sh/uv/getting-started/installation/) and run these commands from the checkout. The first command installs Python 3.15 and the locked dependencies. The [example](../examples/scan.py) uses synthetic data. It never fetches a repository, runs a model or writes to storage.

```sh
uv sync --locked
uv run --locked python -c 'from codesec.fixtures import inventory; print(inventory("example", "D-1", ("orders.py", "README.md")).model_dump_json())'
```

The inventory step returns its document reference and sorted paths. To compose the steps, run:

```sh
uv run --locked python -m examples.scan
```

The example links the inventory and an empty observation register to an in-memory scan. It prints only `{"runId":"example"}`. No database record survives the example. See the [scan functions](../backend/codesec/domain.py) and [offline tests](../tests/test_scan.py) for lifecycle and retry behaviour.

## Build a synthetic assessment offline

The [assessment example](../examples/review.py) reads two synthetic excerpts: an export policy and a checklist. Run it after `uv sync --locked`:

```sh
uv run --locked python -m examples.review
```

The JSON includes the original evidence, seven assessment sections and a register entry linking the policy to a missing check. Unassessed sections explain what was missing. The fixture uses no model or repository access.

## Assemble the full report offline

```sh
uv run --locked python -m examples.review --report
```

This builds a synthetic assessment and [reconciles the proposals](../backend/codesec/report.py) in Python. The JSON array contains the 13 standard documents, progress and the register. Start with `09-executive-summary`. Follow `OBS-001` from `08-recommendations` through `11-observation-index` to `REG-001` in `observation-register` and its two evidence excerpts.

The review is **complete**. The checklist covers column order, but five chapters lack evidence. The report passes structure, integrity and completeness checks because it accounts for these gaps. These checks compare structured records. They cannot detect a concern expressed only in prose or verify the model's judgment. To repeat the checks without inference, pass the original `Assessment` and saved `ReportProposal` to `reconcile`.

## Conversational V5

[Conversational V5](../backend/codesec/reviewer_v5) is the only review engine. It applies the [V4 defensive method](06-agent-led-security-review.md) to one frozen project. **Every verified excerpt stays with the project**, even if you cancel or the review fails. Budget for [storage and backups](#save-the-review-directly-or-through-temporal) and set spending controls at the provider. More requests can cost more.

Install Git on the API and worker hosts or use the Compose image. The API resolves public commits at submission. The worker acquires the same commits when reading, including on a reader restart. Both use GitHub REST for metadata and anonymous Git protocol v2 for shallow, bare clones. They filter the tree before requesting blobs and never check out or run project files. The worker verifies the inventory against the plan. The combined source limit is 32 MiB.

The [reader](../backend/codesec/reviewer_v5/agent.py) can list files, search, read lines, recall earlier reads and reconsider gaps across repositories. Only direct reads issue evidence. The worker checks the entire tool batch before dispatch, then runs the calls in order. The reader must select evidence from each readable primary in a separate handoff. It need not read everything. Unread lines stay visible in the report.

### Assess and report from sealed evidence

Once reading finishes, the worker verifies and seals the input. One [assessor](../backend/codesec/reviewer_v5/assessment.py) searches its index by repository or path, opens originals by ID and revises a single notebook across files. The handoff offers leads. It cannot restrict the index or prove a claim. The assessor cannot fetch new files, run code or change the originals.

The reader can flag up to eight questions in `leads`. Each names one to eight distinct excerpts from the reader's verified selection. The worker numbers the questions `L1`, `L2` and so on in handoff order. An empty list is valid. Selecting an excerpt or mentioning a question only in the summary creates no obligation to answer it.

**The assessor chooses the originals. The worker pages through the selection in order.** If the assessor asks for 21 excerpts and only ten fit, the next request starts with excerpt 11 even if the reply asked for the overview. After each accepted page, the worker saves the edits and the remaining selection together. The assessor can still explain a skip for a pending, indexed excerpt.

**Progress → Assessment evidence** accounts for the reader's verified excerpts:

| State | What it means |
| --- | --- |
| Pending | The assessor has neither received the original in an accepted turn nor explained a skip. A listing, request, rejection or timeout earns no credit. |
| Delivered | The worker accepted a turn containing the original. The assessor can cite it. Another delivery counts once. |
| Skipped | The assessor identified indexed excerpts in one repository, explained why it skipped them and stated what remains unknown. Opening one later replaces only that excerpt's skip. |
| Cited | A subset of delivered excerpts supports the current draft or appears in the saved chapters. Delivery alone does not establish that the model understood the evidence. |

**The worker allows one reread for comparison.** Once no IDs are pending and the assessor has received an original from each readable primary, the worker checks the remaining selection. If the notebook is empty and the assessor has already received every remaining original at least twice, `assess` asks only for `edits`. The assessor must save a cited strength or concern, or a limitation explaining what remains unknown. A finding is optional.

An empty list, a question or a page request triggers a `first_note` correction on the same page, subject to the [usual correction limit](#run-an-approved-hosted-review). After accepting the note, the worker finishes the selection automatically. It then returns to the index or starts the final checks if the notebook is complete.

**After two turns without progress, the worker shows outstanding evidence even if the notebook is empty.** It finishes the current selection and honors requests for new originals first. Otherwise it shows pending IDs and requires the assessor to open some or explain a skip. If the assessor skipped an entire readable primary, it must reopen an original from that repository. Browsing elsewhere triggers an `evidence_progress` correction.

**With notes saved and all evidence accounted for, the worker focuses on one open question or the first missing chapter.** It keeps the requested originals. If the assessor asked for a different view, the worker shows a paged index of delivered originals, even for a question with no linked IDs. The assessor can decide immediately, advance through the index or select one set of excerpts to reread. It cannot restart the index or select skipped material during this task.

Each page keeps the target and a short working question. The assessor can update the question as it reads. On the last page it must answer the target question or cover the target chapter with a supported strength or concern, or a limitation explaining what remains unknown. It cannot retire other notes to do so.

Every V5 request after reading asks for exactly one output call, including when the correction changes. For recognized assessment format errors, the worker saves a fixed code and tells the assessor which field to correct. For example, `assess_question` gives the 256-character limit for `question`. Unrecognized errors use `schema`. Corrections survive worker restarts without storing rejected replies or validation messages. The worker allows three corrections per turn and stops after six consecutive turns without progress.

**If the assessor cannot choose a page**, open **DEBUG → Raw scan details → Model calls → Assess** or check `execution.attempts[].rejection` in `GET /v1/runs/{run_id}`. Each rejected call has its own code. If the last correction fails, **Progress** explains that reply.

| Code | What the worker could establish |
| --- | --- |
| `assess_next_missing` | The reply omitted the required `next` field. |
| `assess_next_shape` | `next` was neither an object, `"more"` nor `null`. |
| `assess_next_choice` | The `next` object did not match a page choice. For example, it mixed `ids` with `view` or requested an unsupported view. |
| `assess_next` | The worker could not distinguish the cause, or an older worker recorded the rejection. |

These codes share the same correction instructions and limit. A malformed `next.ids` list still has its own code, `assess_ids`. Earlier attempts retain their original codes.

**The worker finishes the current selection before the final checks.** The assessor must account for every ID, receive an original from each readable primary, address all seven chapters and resolve open notebook questions or record limitations.

**Each flagged reader question needs a decision before confirmation.** The worker shows one question at a time with its delivered originals and the current concerns, in bounded pages. Skipped IDs stay marked as skipped. A reader reference alone earns no citation credit. A premature finish triggers a `lead_decision` correction on the unanswered question.

Open **Observation register → Reader questions** to see the decisions, including when a report has zero observations:

| Decision | What it means |
| --- | --- |
| Accepted | The assessor linked the question to a concern or added a supported concern. Follow its `REG` ID to **Reconciliation** for the observation or the reason for exclusion. |
| Dismissed | The assessor explained why the question did not warrant a concern. |
| Unresolved | The assessor explained what remains unknown and how to settle it. This does not create a finding. |

Reports without flagged questions, including older V5 reports, have no reader questions section. The worker does not infer decisions from earlier prose. The JSON export stores decisions in `observation-register` as `leadDecisions`.

**Final review** shows the current notes, reader decisions, explained skips and unread ranges. The assessor can revise any page. Revising the notebook restarts reader decisions because a concern may have changed or disappeared. Saving a specific question reopens the evidence index with that question. On the last page the assessor must either revise the notebook or explicitly confirm that it has reconsidered contradictions and omissions. A repeated note, a request to browse or a finish with edits counts as a rejected reply. The worker never confirms on the assessor's behalf.

**After assessment, the worker assigns up to eight outstanding IDs at a time.** The model decides how to address each concern, rates the observations, groups related work and prioritizes recommendations in [four separate stages](../backend/codesec/reviewer_v5/reporting.py). One decision can address several concerns. If the evidence is insufficient or the concern falls outside the review's scope, the model can explain the exclusion and say what would settle it. No finding is required.

The worker advances through the batch's pages automatically. **Consolidation includes the full observation index and the current batch's observations, ratings, register entries and original excerpts.** The model can group related work directly. If it needs to compare decisions from different batches, it can ask one focused question on the last work page to see linked originals and saved drafts.

In all four stages, the worker tells the model if a lookup came too early, followed another lookup, requested completion at the same time, or used an unknown or repeated ID. The [correction limit](#run-an-approved-hosted-review) stays the same. A rejected reply saves no edits.

To advance, the model must resolve outstanding work or explicitly finish a complete stage. It can revise earlier decisions along the way. For example, with ten concerns, resolving the first eight leaves two for the next batch. Repeating an earlier decision leaves both outstanding and triggers a correction.

The worker checks decisions, exclusions, ratings, duplicates, dependencies and recommendation order across pages before publishing the same 15 records, even for zero observations. The report distinguishes skipped excerpts from lines the reader never collected. Neither gap can verify a fix. A final report that cites no primary evidence still counts as failed.

**The five stages after reading target at most 65,536 estimated input tokens per request.** The worker checks the serialized SDK request including tools, escaping and correction feedback. A smaller known window reduces the limit to leave reply room. An unknown window stays unknown. The provider can still refuse a request. The worker splits pages before dispatch and stops with a stage and reason if a single item will not fit. Private interpretation, CWE mapping and finding rechecks have their own limits.

**V5 checks public access when it reads source.** An unfinished reader verifies visibility and repository identity again on restart. After sealing, the worker can still send the saved excerpts to approved destinations and finish the report if the repository becomes private or disappears. Only a [new repair comparison](05-scheduling-and-recovery.md#when-does-recovery-need-github) needs GitHub at that point.

**Only active runs resume.** A replacement worker checks approval, pins, receipts and saved edits, then continues with empty scratch or retries a pending document write. It never repeats an uncertain model call. The [bounded HTTP retry](#run-an-approved-hosted-review) applies to HTTP 5xx and to Kimi 429s that explicitly report throttling or overload. A failed or cancelled run keeps its attempts and last confirmed counts. Starting a new run requires a new submission.

**When upgrading V5 on the same queue**, drain older workers and upgrade the API before starting the new workers. Older APIs and workers cannot read attempts with the three new `assess_next_*` codes. Older APIs also cannot read registers with `leadDecisions`. Older workers reject `leads` in handoffs, `emptyRecovery` on assessment turns and `prefixLength` on reader listings. New workers replay pages accepted by earlier V5 workers and apply the redirect to the next page without an accepted reply.

**Progress → Reader context** shows the latest reported input, estimated room for more work, verified excerpt count and any reason for closing. The model window applies to one request. Cost includes earlier requests, corrections and retries. The worker pins the window at submission. If Homelab doesn't advertise a usable `max_model_len`, the window stays unknown and the provider enforces it. Even with a known window, local token estimates can be wrong.

The reader closes exploration under context pressure, after repeated results without new coverage, or when a tool still fails after three corrections. It keeps verified reads, reconsiders gaps if needed and requests a separate handoff. Closing survives worker replacement. Missing primary evidence, an invalid handoff or a required stage that cannot fit prevents publication. A completed review still lists unread lines.

### Resume an interrupted reader

When another review needs the same provider, the worker releases its slot between requests. Waiting adds no model attempt. After a wait, scheduled pause or worker replacement, the reader can use the last turn’s file listings, search locations, verified excerpts and correction feedback without asking the model to repeat that turn.

For each nonempty listing, the worker saves the prefix length alongside the inventory positions. It rebuilds the prefix and zero-based offset from the approved paths and shows the next offset only when more paths match. Empty listings and older checkpoints without a prefix length show an unknown offset. If only part of a page fits on resume, the reader sees the original result count and an omission notice.

The same repeat warning survives a pause until a read supplies new lines or the reader starts closing. Listing paths and recalling excerpts add no coverage. The third repeat still ends exploration.

**Reading and selecting evidence are separate requirements.** When the reader reconsiders gaps, the worker shows verified E IDs for each required primary. It distinguishes repositories with no reads (`missingPrimary`) from those left out of a proposed handoff (`omittedPrimary`). The choices include the first read per primary and any of its reads among the latest 50 receipts. The reader can select older verified IDs too. Context is optional and cannot replace a primary.

MongoDB keeps only the latest turn’s navigation references, evidence IDs, omitted primary IDs, fixed feedback and retry state alongside the existing checkpoint. The worker rebuilds paths and excerpts from the approved commit. It can restore up to 16 pages and 256 distinct excerpt references per turn, with up to 64 KiB of escaped context and less for small known windows. The reader sees when results were omitted. These limits do not restrict what the original turn can read or what reaches assessment. Rejected handoffs, scratch, analysis output and conversation history do not survive a pause.

The model can explain what it’s doing alongside tool calls. That text stays in the conversation and cannot replace evidence or the structured handoff. Text alone, refusals, duplicate call IDs, unknown tools, malformed JSON or more than 128 KiB of combined arguments stop the turn before any tool executes.

If reading stops, check **Progress** or expand the last reading attempt under **DEBUG → Raw scan details → Model calls**. For example, `0 tool calls (finish_reason=stop)` means the provider ended its reply without calling a tool. A model listed by Homelab may still lack compatible tool support. V5 keeps validated token counts even for rejected calls.

Failures distinguish exhausted handoff corrections, exhausted tool corrections, framework limits and unexpected tool or framework failures. These categories omit exception text and tool inputs. If Temporal redelivers an Activity after a timeout, the worker preserves its timeout category when available and explains that an uncertain model request was not resent.

The agent can ask Monty to compute over approved text. The sandbox has no mounts, shell, network, project execution or private threat model. It can call only the analysis and scratch tools. A script gets up to 32 tool calls, 5 seconds, 32 MiB of memory and 32 KiB of result text. Script output and search results are leads, not evidence. Only direct line reads issue evidence IDs.

### Inspect a reader workspace

The worker normally removes its private workspace on completion, cancellation or failure. On the next allocation it reclaims inactive temporary directories older than a day. A new Activity starts with empty scratch, even on the same worker. It restores receipts, gaps and usage from MongoDB, never from a retained directory. The reading transcript, temporary scripts and scratch files stay out of MongoDB and Temporal history. Tool results can still be sent to the approved review model. Never put secrets in the workspace.

Set `CODESEC_KEEP_WORKSPACES=1` on the worker **before starting the run** to retain each reading Activity’s `review-<runId>-…` directory, including failures. On the host, set `CODESEC_WORKSPACE_ROOT` to a private directory owned by the worker (mode `0700`), or look under `$TMPDIR/codesec-<uid>` (normally `/tmp/codesec-<uid>`). In Compose, recreate the worker with `CODESEC_KEEP_WORKSPACES=1 docker compose up -d worker`. Run `docker compose exec worker ls -la /workspaces` to inspect the `review-workspaces` volume. Approval previews are always temporary.

Numeric subdirectories are bare clones. Use `git --git-dir=<directory> show HEAD:<path>` for a selected file. `scratch/` holds up to 128 files with simple names, 64 KiB each and an aggregate 8 MiB read/write allowance per Activity. Treat the contents as untrusted. After the run ends, remove only its retained directories as the worker user (inside `docker compose exec worker sh` for Compose). Unset the flag and restart or recreate the worker to stop retaining new runs. Retained directories have no automatic expiry.

## Save a synthetic scan and follow its links

The [MongoDB example](../examples/mongo_scan.py) calls the [async storage functions](../backend/codesec/storage.py) directly. Start only MongoDB, then write a new scan to the local `codesec_example` database. No Temporal worker or model is needed.

```sh
docker compose up -d --wait mongo
uv run --locked python -m examples.mongo_scan
```

Copy the `runId` from the JSON response and replace `RUN_ID` below. The new process prints three JSON lines: the scan, the inventory and the empty observation register.

```sh
uv run --locked python -m examples.mongo_scan --read RUN_ID
```

`runs` stores the request, state, UTC timestamps and links. Each `scan_documents` record uses the run ID and logical document key as its MongoDB `_id`. A transaction saves each output and its link together. Retrying the same write preserves the first timestamps and contents. Reusing a key with different contents fails.

Run `uv run --locked pytest` for offline tests. With MongoDB running, `uv run --locked pytest integration/test_storage.py` also exercises rollback, concurrent writes and retries after a lost acknowledgment. Each integration test creates and drops its own `codesec_test_…` database.

## Save the review directly or through Temporal

With MongoDB running, write the scripted review directly and use its `runId` to retrieve all 15 records as JSON lines:

```sh
uv run --locked python -m examples.mongo_scan --review
uv run --locked python -m examples.mongo_scan --review --read RUN_ID
```

The [publication functions](../backend/codesec/publication.py) first save seven sections and the register. They compare the saved assessment with the later proposals, then commit the remaining records, scan links, `project_reviews` manifest and terminal state together. The reader checks each record against the manifest. A cancelled scan can retain its assessment without a published report.

**Back up `review_inputs` and `review_input_files` with their runs.** The synthetic example embeds its evidence. A V5 register links to the sealed input with `content.inputRef`, which identifies the run, storage version and SHA-256 of the original `ReviewInput` JSON. Readers restore that input from MongoDB, verify receipts and hash all 15 expanded documents. Missing or altered evidence fails validation. There is no GitHub fallback.

**Include `hosted_runs` and `review_turns` in the [project history backup](11-decisions-and-delivery-plan.md#g11-review-history-and-backups).** Each accepted reader turn saves original text and receipts together. The final reader transaction seals the input on the run. Assessment links that same input without rewriting the files. The worker commits each accepted edit with its attempt and progress. Keep this history for the project's lifetime, separately from diagnostics, scratch and source workspaces.

Each file document belongs to one run, repository ID and path. It includes uncited and overlapping ranges. To locate a saved original, query `review_input_files` by `_id.runId` and `excerpts.id` with the projection `{"excerpts.$": 1}`. The unique index locates the file and MongoDB returns only its key and the matching excerpt. A file larger than one BSON document uses numbered parts split between complete excerpts. File count alone says nothing about coverage.

For verified local inspection, use [load_receipts](../backend/codesec/review_inputs.py) with the run reference, frozen plan and saved `hosted_runs.session` if V5 stopped before sealing. The result is an incomplete set of originals. After sealing, use `load_input` with `hosted_runs.inputRef`, even if the assessment has no saved documents. Neither read requires GitHub, a model or a retained checkout. Neither authorizes a retry. A published JSON export includes skipped originals as well as citations.

To exercise the synthetic storage example through Temporal, start the [local services](#local-development) and the scripted worker in one terminal:

```sh
docker compose up -d --wait mongo temporal
uv run --locked python -m examples.temporal_scan worker
```

In a second terminal, submit a scan with the [Python client](../examples/temporal_scan.py):

```sh
uv run --locked python -m examples.temporal_scan submit
```

The client passes a [typed request](../backend/codesec/fixtures.py) for `demo/orders` and a full scan to `submit(client, request)`. The worker accepts only `fixture` and `scripted`. The Workflow builds the same synthetic assessment and proposals on replay and uses Activities for storage. It never fetches a repository or contacts a model provider. Temporal history for this example includes the synthetic records.

Each submission gets a new `review:<runId>` Workflow ID, printed to stderr. The [Workflow](../backend/codesec/workflow.py) returns only `{"runId":"…"}` on stdout. Use that ID with `uv run --locked python -m examples.mongo_scan --review --read RUN_ID` to inspect the report, even after stopping the worker and Temporal.

The [Activities](../backend/codesec/activities.py) save each output before returning its reference. A replacement worker can retry an unacknowledged write without duplicating it. An interruption before publication leaves a started scan `failed` and an unstarted scan `skipped`. MongoDB keeps committed links and Temporal retains the cancellation or failure status. Already terminal scans stay unchanged.

**Complete** means the review finished and published a validated report with evidence for at least one chapter. Zero observations is valid. If no chapter has evidence, the scan fails even if it saved a report. Check the summary and Progress for unread paths and unassessed chapters. Completion alone cannot establish a fix or qualify a scan as a full-coverage baseline.

With both services running, `uv run --locked pytest integration/test_workflow.py` starts isolated workers. The recovery test kills a worker after the assessment commits, waits for Temporal to retry and compares the recovered report with a direct run.

## Time Homelab responses offline

After `uv sync --locked`, run the [timing probe](../examples/homelab_timing.py) to compare four one-second replies: silence until completion, immediate headers without a body, periodic JSON spaces and server-sent events (SSE). It starts a synthetic Chat Completions server on loopback and sends one POST per case without retries. It needs no model, worker, tunnel, provider settings or real keys.

```sh
uv run --locked --offline python -m examples.homelab_timing
```

Pass `--gateway` with the path to a **trusted local omlx-gateway executable** to compare direct, unprefixed and prefixed routing. The probe starts a fresh gateway for each gateway case with temporary history and generated credentials. It never downloads a binary. Select one route and only the cases you need for long tests:

```sh
uv run --locked --offline python -m examples.homelab_timing --gateway ./omlx-gateway --route prefixed --duration 180 --case json sse sse-gap
```

`--duration` sets the tool reply time (0.1–600 seconds). The keepalive interval defaults to one fifth of that time, capped at 10 seconds. Override it with `--interval` in seconds. JSON waits one fifth of the interval before the first space. SSE sends an empty assistant event immediately. With the settings above, `sse-gap` sends through 30 seconds, then pauses until 165 seconds. `json-gap` sends just one space. Repeat an SSE case with `--no-accel` to omit `X-Accel-Buffering: no` at the origin.

Each JSON line compares `origin` writes with `client` reads in milliseconds from the same dispatch. `max_idle_ms` includes the wait from upload to headers, gaps between body reads and the wait for the end. **Compare times, not just counts.** A gateway can deliver every space with the final reply. `chunked` describes HTTP/1.1 framing. `first_event_ms` marks a complete SSE event, which can span several HTTP chunks. `first_tool_ms` marks the first tool fragment or a validated JSON reply. `null` means unobserved.

`complete` requires the expected public model, tool data, finish reason and usage, plus `[DONE]` for SSE. `sse-parallel` interleaves two calls. Try `json-error`, `sse-error`, `sse-truncated`, `sse-no-usage` and `sse-cancel` to exercise failures. Cancellation closes the client after its first keepalive; check `origin.disconnected` before assuming it propagated. Any incomplete reply, including an intentional failure or cancellation, makes the command exit nonzero. These checks measure the local relay. They do not run the V5 adapter or establish what crosses a deployed tunnel.

## Check live OpenAI and DeepSeek contracts

**This command makes paid requests.** Set `LLM_API_KEY_OPENAI` for Sol, `LLM_API_KEY_DEEPSEEK` for Flash, or both in the local environment. Run both checks with:

```sh
uv run --locked python -m examples.provider_contracts
```

Append `--provider openai` or `--provider deepseek` to select one. The command checks the approved model ID, endpoint and key variable using [models.json](../backend/codesec/models.json) for DeepSeek and the [contract configuration](../examples/provider_contracts.py) for OpenAI. It needs no running services, GitHub access or project files. Each configured provider gets one independent V5 tool request for each stage after reading: assessment, observation, classification, consolidation and reporting. Each uses [synthetic evidence](../backend/codesec/scripted.py) and scripted prior decisions. Each allows 32,000 estimated input tokens, 4,096 output tokens and 90 seconds, with no retries or corrections.

GitHub Actions runs separate jobs on pull requests and pushes to `main`. Set either or both keys as repository Actions secrets with the same names. Only the corresponding live step receives each key. A missing, blank or withheld key produces a `SKIP` notice without contacting that provider. Only enable secrets for trusted branches. Routine pytest and integration tests stay offline with respect to model providers. To test this command with simulated responses, run `uv run --locked pytest integration/test_hosted.py -k provider_contracts`.

Each line reports the stage, HTTP status, schema and application checks, token usage and elapsed seconds. `PASS` means the reply matched the exact schema sent by the SDK and passed stage validation. A warning names a known review rule that rejected a schema-valid reply, such as a repeated ID. `FAIL` stops that provider and makes the command exit nonzero. Check the catalog and credentials for configuration or authentication errors. A protocol, schema or unexpected validation failure needs investigation. Neither failure nor warning triggers a fallback.

## Check the hosted runner without sending data

Run `uv run --locked pytest integration/test_hosted.py` with MongoDB and Temporal running. The tests exercise the installed provider adapters and SDKs with simulated GitHub and model responses. They need no real keys. They reopen all 15 records through the API, replace a worker after an unacknowledged assessment and check what remains after a refusal or cancellation.

### Run an approved hosted review

[Queue a full project review](#queue-a-one-off-review-during-development) in the UI. The [tool adapter](../backend/codesec/tool_provider.py) uses Responses with `store=false` for Sol, the beta Chat Completions endpoint with thinking disabled for DeepSeek, and Chat Completions for Kimi, XAI and Homelab. The provider, endpoint and exact model are fixed for the run. The reader can request several tools together.

**V5 disables parallel calls for all five stages after reading.** Each turn asks for one tool call. During [assessment](#conversational-v5) the model chooses which originals to open and reviews the notebook. The worker pages through each selection. In the four later stages the worker assigns the batch and chooses the pages. The model returns edits and a finish flag, with an optional focused lookup. The worker checks references locally rather than enumerating every ID in the schema.

If a complete reply reports usage and contains several well-formed calls to the expected tool, the worker records the usage and rejects the whole reply as `multiple_calls`. It saves no edits and gives no delivery credit. It requests one replacement from the last checkpoint, subject to the same three corrections per turn. A malformed batch, refusal or missing usage stops the run. V5 also stops after six consecutive turns without progress.

The [hosted runner](../backend/codesec/hosted.py) records attempts in MongoDB before inference. A lost response leaves usage unknown. The worker stops rather than repeating an unconfirmed call. A worker restart preserves the correction count, and a saved checkpoint can finish publication without another model call. Temporal Activities keep source text and model results out of workflow history.

**Review calls allow at most three HTTP attempts per request.** Every provider can retry an explicit HTTP 5xx. Kimi can also retry HTTP 429 when [the error type](https://platform.kimi.ai/docs/api/errors) is `rate_limit_reached_error` or `engine_overloaded_error`. The worker stops on insufficient quota (`exceeded_current_quota_error`) or an unrecognized 429. Reducing concurrency can help with simultaneous requests, but it does not limit tokens or requests per minute.

The worker waits 2 seconds before the second attempt and 4 before the third, even when the status changes. For a retryable Kimi 429, a longer `Retry-After` in seconds or an HTTP date takes precedence. A missing, invalid or past value leaves the backoff in place. If the wait cannot fit before the request deadline, the worker stops with the 429 instead of retrying early.

Retries keep the same request, provider slot and deadlines. Optional fix rechecks allow a single dispatch. Timeouts, connection failures, interrupted streams and cancellation never trigger a retry. A server error can follow upstream processing, so a retry can duplicate work and charges.

After a failure or retry, each saved attempt can include `httpAttempts`: at most three status codes, elapsed milliseconds through response headers, and sanitized Cloudflare Ray/request IDs. Unknown status and usage stay unknown. Cost attempt totals count these HTTP dispatches; token totals include only validated usage returned by the provider. No gateway bodies or arbitrary response headers are retained.

Sol allows five minutes per request, with 60 seconds each for connecting, writing and waiting for a connection. Temporal allows 30 minutes per Sol Activity, including source checks and corrections. DeepSeek keeps its 60-second HTTP timeouts and three-minute Activity limit. If a provider request times out, the runner reports `Provider request timed out`, keeps the last checkpoint and stops without requesting a correction.

For a correctable proposal, the worker saves the stage and a rule code such as `assess_question`. It checks approval again and sends the same model the page with a fixed explanation. The rejected reply stays out of the review and subsequent prompts. Corrections after sealing use the saved originals. Refusals, transport failures, token limits and invalid checkpoints never trigger corrections.

Open the project in the [review UI](#open-the-local-review-ui) to see the result or failure reason. `GET /v1/runs/{run_id}` returns the plan, attempts, rejection codes and available token counts even when the run stopped before publication.

## Local development

For host development, stop the full stack with `docker compose down` before starting just MongoDB and Temporal. Otherwise the containerized API can occupy port 8080 and two manual workers can compete for the same queue. Run the worker and the [review UI](#open-the-local-review-ui) separately.

```sh
docker compose up -d --wait mongo temporal
docker compose ps
```

Both services should report `healthy`. MongoDB initializes a single-member replica set on first use and waits for a writable primary. Connect from the host using:

| Service | Local connection |
| :---- | :---- |
| MongoDB | `mongodb://127.0.0.1:27017/codesec?replicaSet=rs0&directConnection=true` |
| Temporal SDK | `127.0.0.1:7233`, namespace `default` |
| Temporal Web UI | `http://127.0.0.1:8233` |

Use `directConnection=true` because the replica set advertises `mongo:27017` inside Docker. These ports bind only to loopback. Neither service requires credentials in this setup. Use it on a trusted development machine only.

Run `docker compose logs mongo temporal` to troubleshoot startup. Stop with `docker compose down`. The next start reuses separate named volumes for review data and workflow state. **Adding `--volumes` deletes both stores.**
