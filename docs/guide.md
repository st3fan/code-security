# code-security
Code Security Experiment

See the [design index](README.md) for the full v1 design and [TECHNOLOGY.md](../TECHNOLOGY.md) for the current MVP.

Each repository review produces [13 standard documents](12-standard-review-documents.md), including an executive summary and a prioritized set of recommendations. Follow each decision back to the assessment and the evidence at the reviewed commit.

## Docker Compose

Follow the [README](../README.md) with Docker Desktop on Apple Silicon or Docker Engine and the Compose plugin on x86-64 Linux. Without `.env`, a fresh install starts empty. The example file sets `CODESEC_EXAMPLE_PROJECTS=1` to add two projects. No key is needed to browse. **Awaiting first scan** means there are no saved reviews. Startup does not queue a review.

The checkout builds one local image for the API and worker. For a standalone build, run `docker build .`. To include a commit link in the UI, run `CODESEC_REVISION=$(git describe --tags --always --long --abbrev=40 --match 'v[0-9]*') docker compose up --build -d --wait` instead of the short checkout command.

For released images, save [compose.release.yaml](../compose.release.yaml) as `compose.yaml` in its own directory. Both processes use `ghcr.io/st3fan/code-security:latest`. To pin a release, put `CODESEC_VERSION=0.1.0` in `.env` for release `v0.1.0`. To update, run `docker compose pull` then `docker compose up -d --wait` from the same directory. Keep that directory name stable because Compose uses it to identify the data volumes.

### Configure `.env`

Create a private `.env` beside `compose.yaml` using [`.env.example`](../.env.example) as a template. From a checkout, `cp -n .env.example .env` preserves an existing file. Run `chmod 600 .env`. Never commit it or share `docker compose config` output. Exported shell variables override `.env`.

- Uncomment `LLM_API_KEY_KIMI`, `LLM_API_KEY_DEEPSEEK` or `LLM_API_KEY_XAI` and replace the placeholder with your key. Only the worker receives provider keys. On first startup, Compose prefers Kimi (`kimi-k3.2-flash`), then DeepSeek (`deepseek-flash`), then XAI (`grok-4.7`). With no keys, Kimi stays selected. Adding or changing keys later does not change the selection. Use **Global settings → Models** to change it.
- Leave `CWE_MCP_ENDPOINT` and `CWE_MCP_BEARER_TOKEN` empty unless you want [CWE mapping](#configure-cwe-mcp). Leave `CODESEC_SHARE_THREAT_MODELS` empty to keep [private threat models](#use-a-private-threat-model) local.
- Keep `CODESEC_DEBUG=0` and `CODESEC_KEEP_WORKSPACES=0` unless you need to retain model calls or repository workspaces for debugging.

After edits, run `docker compose up -d --wait` to apply them. [Queue a review](#queue-a-one-off-review-during-development) only when ready. Anyone who can reach the app can view saved DEBUG data and incur model charges. There is no login or spending cap. Keep port 8080 on loopback. For a remote host, run `ssh -N -L 8080:127.0.0.1:8080 user@server` with your SSH destination and open [Code Security](http://127.0.0.1:8080/) locally.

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

The local inventory marks deliberately omitted files as `filtered`. The reader skips their downloads, even prefix samples. No engine lists, searches, reads or cites them. They count as neither gaps nor reviewed lines. Rules belong to one repository, so excluding `generated/**` in one leaves the same paths in another untouched.

## Continue a pinned read and measure coverage

In standalone Python, `await snapshot(name, first.pin, rules=first.rules)` repeats the first batch. `await snapshot(name, first.pin, resume=first)` rechecks the public repository and pinned tree, keeps the earlier files in memory and fetches one more batch of deferred files under the same rules. Add `complete=True` to continue until no paths remain deferred. Changing rules requires a fresh snapshot. Failed reads stay unavailable. A single text file over 4 MiB remains a gap.

**New Conversational V2 runs** use `complete=True` at approval and when reopening each readable repository. The worker checks the full inventory against the approval. It can retain up to 32 MiB of file content across repositories. If acquisition stops making progress or exceeds that bound, the host refuses a partial snapshot. Fixed V4, Conversational V1 and previously approved V2 build 1 runs still use the first batch.

Freeze the inventory after acquisition. Give each approved assessment its own reader ID. Pass the exact approved inputs, the inputs actually supplied and the validated results to [coverage](../backend/codesec/coverage.py). It counts overlapping lines once and shows which ranges each assessment received. If the fixed input cannot fit a request, record it as planned. The host never splits or clips it automatically.

Run `uv run --locked python -m examples.coverage` offline. The example has eight available lines, supplies three and finishes one scripted assessment. Coverage stays incomplete because some lines were never supplied, some paths are unavailable and five chapters lack evidence. The summary lives in memory and does not change saved reports.

## Try bounded reads offline

Run `uv run --locked python -m examples.reader` to list and search the synthetic tree, read two lines directly and pass a README line to a scripted Pydantic AI caller. The README contains an instruction. The caller returns it as text without opening the URL.

Give each invocation its own [SourceReader](../backend/codesec/reader.py) and reader ID. The host fixes the run, pin and inventory. Listing and literal search return locations only. `read_lines` returns complete lines with inclusive, one-based bounds. A read past EOF is `empty`, a known gap is `missing`, and a shortened range is `truncated`. Unknown and excluded paths fail. Only delivered spans appear in the reader log, with IDs and digests instead of excerpts.

The three tools share 32 calls, 64 KiB of JSON responses, 1,000 locations or lines and 30 seconds by default. A response that cannot fit the byte budget fails without recording a read. Cancellation and timeout propagate to the caller.

## Check citations offline

Run `uv run --locked python -m examples.citations`. The [validator](../backend/codesec/citations.py) resolves proposed span IDs against the host's snapshot, inventory, expected run and reader, and read log. It rebuilds the excerpts from the pinned bytes. A `file` citation must span the entire file. Overlapping reads count once. Partial, unread and unavailable files remain visible in `missing`.

`E1` and `E2` together let a maintainer compare the export policy and the checklist. Both references are genuine, but **E2 alone only mentions column order**. It cannot establish that the export omits email. Relevance still needs human review. The example records production use as an assumption.

For source-backed inputs, pass the independent `ReadContext` to both `save_assessment` and `publish_review`. Never accept that context from the model. Both functions reject changed excerpts or missing gaps. The register keeps the read log, references and displayed evidence so a published report can reopen without the snapshot. The fixed scripted example still works without a context.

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

On a project or scan, select tags to narrow the observation list. **CI/CD** and **Hardening** together show only pipeline work that adds defense in depth. Select a severity to narrow it further. **Clear filters** restores the full list, including observations from older reports without tags. The project shows each finding’s latest observed tags. Opening an earlier report shows its original classifications.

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

**Back up `finding_tracking`, `findings`, `finding_events`, `fix_verifications` and `project_plans` with those runs.** At startup the hosted worker initializes each untracked project from its latest valid completed report with pinned evidence. Earlier reports and their CWE corrections stay untouched. A valid report with no observations starts tracking at zero. Without a usable report, the project has no baseline. The first tracked sighting may be later than the first occurrence in the code.

When a hosted scan starts, the worker records which findings are open. It reviews the current code independently. A clear repeat within comparable scope records **Still present**. If the scan omits yesterday’s finding, it stays open unless the worker verifies a repair or removal.

**An eligible project scan can add one paid request** to the selected review model after discovery. The worker sends up to eight prior public-code concerns and their expected behavior with current evidence from the affected files. It skips scans that shared private threat context, cases with gaps in the affected repositories and cases that exceed the 32 KiB batch limit. The response limit is 2,048 tokens. See [what stays local](07-public-repositories-and-local-review-data.md#what-stays-local).

For **Fixed** or **No longer present**, the model must explain the change and quote current evidence, including a changed line in a primary repository. The worker checks the quotes, scope, commit history and finding version. The model still judges what the code means. A missing file, failed request or uncertain result leaves the finding open as **Inconclusive**. A confirmed recurrence reopens the same finding and preserves the earlier resolution.

The project lists **Resolved** findings below open ones, even at zero open. Select a title for its history. **Not rechecked** means the latest update recorded neither a sighting nor a recheck. An **Inconclusive recheck** has a reason in the history. A **Possible match** links to other findings the scanner could not confidently merge.

First and last seen dates link to the original scan observations and their evidence. The resolution date links to the scan that verified the change. Dates record scan completion, not when someone introduced or fixed a problem. Use **View project finding** on a tracked observation to return to the current status. Individual reports and JSON exports keep their original counts.

**Executive summary** shows the first three recommendations. Open **All observations** to see each distinct observation once, in the order the report recommends addressing them. Expand a row to see what the review found and the recommended next step. Follow the evidence link for the reasoning, expected benefit and verification steps. **Records → Groups** lists observations that share a goal.

Select a severity to filter the list without changing its priority order. Severity describes impact. Confidence describes the strength of the evidence. Priority also accounts for prerequisites and expected benefit.

All engines reserve **Critical** for evidence of severe, direct exposure of a critical asset in the intended deployment. For example, confirmed public access to all customer records could warrant Critical. A plausible disclosure that depends on unverified sharing settings could warrant **High**. **Informational** means the review established no direct security impact.

**Critical 0** means the review could assign Critical but found no matches. **Critical: Not rated** means the review scale stopped at High. New plans record `severityScale: "five-level"` in the scan request configuration. Older runs keep their original scale, even if a worker resumes them before classification.

**View coverage** shows any gaps. Bookmark any document or use **Export JSON** for the scan, its 15 verified records and hosted usage. Unpublished runs show their state, saved record count and available usage. The UI checks active runs every five seconds while visible.

While a scan runs, **Review Progress** shows its stages and the three most recent updates. Times beside updates count from the start of the scan. Optional stages appear when they begin, so the number of stages can change. The bar does not estimate time remaining. Conversational V3, V4 and V5 can name the topic they are reviewing when they save new evidence. An update describes activity, not a finding or a claim of coverage.

**Run history** and the header on **Progress** show the review engine, provider and exact model ID for each run, even after catalog changes. Queued runs use the manual request until the worker saves its plan. Earlier **Conversational** runs appear as **Conversational V1** without changing their records. Older hosted plans without an engine ID used **Fixed V4**.

**Duration** in **Run history** measures time from start to finish, excluding time in the queue. **Progress → Cost → By stage** shows how long each stage took, including retries and pauses between calls. These times need not add up to the run total because the worker also does work between stages, such as publishing the report. **Elapsed** updates while work is in progress. A dash means the run never started or the timing was unavailable. Older runs can show a total even when the worker did not record stage times.

**Progress → Cost** breaks down tokens and estimated API cost by stage. **Run history** shows the same USD estimate beside each run. Rejected responses and corrections count separately. Cache reads and writes are part of input, and reasoning tokens are part of output. A known subtotal covers only attempts with saved data. Older scans retain their token counts even when the cache breakdown needed to estimate cost is unavailable.

The worker saves each estimate in billionths of a dollar with its [rate revision and pricing basis](../backend/codesec/pricing.py). [Sol rates](https://developers.openai.com/api/docs/pricing#text-tokens) depend on service tier, request size and cache retention. [Flash rates](https://api-docs.deepseek.com/quick_start/pricing) depend on cache hits and the provider’s request time. Update the revision when rates change and extend the holiday calendar before 2028. The reader sums saved estimates before rounding, without repricing historical scans or contacting a billing API. These estimates do not determine invoices or enforce spending limits.

Select an evidence ID in the executive summary or a source reference in a chapter, observation or register entry to open GitHub in a new tab at the reviewed commit. Line citations highlight the recorded lines. Whole-file citations open the file. The reader builds links from verified records and only contacts GitHub when you follow one. References without a verified location stay plain text. **Export JSON** retains the source excerpts and original Markdown.

The reader formats Markdown in report prose. It shows model-provided link labels and image descriptions as text, never loads embedded content and leaves paths literal. The [renderer](../frontend/content.js) uses only the lexer from [Marked 18.4.2](https://www.npmjs.com/package/marked/v/18.4.2). Its `lib/marked.esm.js` and [license](../frontend/vendor/marked-LICENSE.txt) ship in `frontend/vendor/` so reading reports needs no CDN or build step.

The [API](../backend/codesec/api.py) and UI share one origin and read `codesec_example` in MongoDB. Set `CODESEC_DATABASE` to the database containing your reviews if needed. Keep the server on loopback: it has no authentication and its anonymous user can administer application settings. Reading reports and editing static settings need neither Temporal nor inference. Model discovery needs the worker, but sends no source and starts no review.

The anonymous developer can always open **DEBUG → Raw scan details**. An amber bug badge identifies development access. Select a run and expand its metadata, saved documents, execution details or model calls. Open a prompt and raw response together to compare them. The reader fetches each body only when opened. **Export JSON** never includes these captures.

Conversational V5 shows attempt status and available usage without capturing raw reading, assessment or reporting conversations, even with DEBUG on. [Saved originals and accepted edits](#save-the-review-directly-or-through-temporal) are part of review history and do not depend on DEBUG.

To capture new calls, set `CODESEC_DEBUG=1` on the hosted worker or direct runner before scanning. Compose passes this flag to both the reader and worker, but it only controls capture, not reader permissions. Processes started directly still honor `CODESEC_DEVELOPMENT=1` when `CODESEC_DEBUG` is unset. Only the exact value `1` enables capture. A development request budget alone does not enable capture. Older runs cannot recover missing calls.

Prompts can contain source code. Protect the local `debug_captures` collection like the review itself: it persists for the scan’s lifetime, with no independent expiry. Disabling the flag stops new capture without erasing saved data or restricting the anonymous developer's access. When manually removing a scan, remove its captures by `_id.runId` too. Each JSON body is limited to 12 MiB. Headers, HTTP error bodies and bodies containing detected credentials are excluded.

### Configure projects

Open **Global settings → Projects** to see and edit active and archived projects. Expand a project to see its repositories, branches, filters and run history. Start the local reader with:

```sh
uv run --locked uvicorn codesec.api:app --host 127.0.0.1 --port 8080
```

Choose **Add project** and check the suggested slug before saving. Renaming a project keeps its slug and history. **Archive** removes it from the picker without freeing the slug or breaking saved links. **Restore** puts it back.

Add up to 32 public GitHub repositories as `owner/name`. Choose **Scan** for at least one and **Context** for background material. Leave the branch blank to follow the default. Each repository has its own case-sensitive file filters, one pattern per line. `*` stays within a path segment, `**` spans zero or more segments, and exclusions win. Empty includes select all eligible files.

Saving checks repository and branch metadata with GitHub, without downloading source or starting a review. If another editor saved first, copy your draft before reloading. The anonymous developer can retrieve the current Markdown threat model through the project editor; project lists and ordinary review responses omit it. When you queue a run, MongoDB keeps a private copy in `project_contexts`. Editing or clearing the project does not erase previous copies. Protect this collection and its backups. Saving the text does not authorize [sharing it with a provider](#use-a-private-threat-model).

The anonymous developer can add and review any public GitHub repository, including Scan and Context repositories from different owners. `CODESEC_MANUAL_PROJECTS` is no longer used: leaving it unset, empty or set to an old restrictive list does not block reviews. Expand a project to check its sources, then choose **New run**. Saving or opening a project never starts a review.

The server checks the current project revision, source scope, public access and repository identity on submission. A `slug@fingerprint` scope binds the MongoDB project identity, repository names and IDs, branches, roles and filters. If those inputs change, reload the settings before queueing. Reordering repositories or renaming the project does not change the fingerprint. Private-threat sharing remains [separately approved](#use-a-private-threat-model).

### Configure providers and models

Open **Global settings → Providers**. A fresh install offers Kimi, DeepSeek and XAI. If you upgraded, your saved providers remain visible. Select a supported default before removing unwanted entries. The API reads [models.json](../backend/codesec/models.json) only when the catalog is empty at startup. It does not contact providers. Removing the last model from a provider leaves it empty. Removing the last provider restores the initial catalog on the next startup.

Choose **Edit** and set **Max concurrent requests** to a positive whole number. New providers and older records without a limit default to **1**. For example, set Kimi to **3** and leave DeepSeek at **1** to allow three Kimi calls alongside one DeepSeek call. All projects, models and hosted workers using the same database share each provider’s limit, including the direct runner. CWE MCP calls, discovery and repository reads do not use a model slot.

Saving changes the next admission, even during a review. A lower limit lets active calls finish. **Progress** names the provider when a review is waiting. Waiting uses no attempt, but the review deadline still applies. A limit-only edit preserves the selected models. Higher concurrency can increase the rate of spending. This setting does not limit tokens, requests per minute, total charges or traffic from other applications.

The anonymous developer can edit the catalog without enabling DEBUG capture or starting manual runs. The old `CODESEC_EDIT_PROJECTS`, `CODESEC_EDIT_MODELS` and `CODESEC_EDIT_CWE` switches are no longer used, including when set to `0`; they cannot make the anonymous development service read-only. Save a static provider, then add individual model IDs. MongoDB stores a list of objects such as `[{"id":"kimi-k3"}]`. Labels are for display only. Enter only the **name** of a token variable. Set its value in the manual worker’s environment.

| Provider | Worker secret | Initial models |
| --- | --- | --- |
| DeepSeek | `LLM_API_KEY_DEEPSEEK` | `deepseek-flash`, `deepseek-v4-pro` |
| Kimi | `LLM_API_KEY_KIMI` | `kimi-k3`, `kimi-k3.1-pro`, `kimi-k3.2-flash` (manual default) |
| XAI | `LLM_API_KEY_XAI` | `grok-4.7` |

For an existing installation, set `LLM_API_KEY_XAI` in `.env` and recreate the Compose worker. If XAI is missing after an upgrade, add **XAI** with **OpenAI** format, `https://api.x.ai/v1`, token variable `LLM_API_KEY_XAI` and a static model list. Save the provider and add `grok-4.7`. Select it under **Models** or **New run → Advanced**.

XAI uses Chat Completions. [Published rates](https://docs.grok.com/developers/models/grok-4.7) double for the entire request at 200,000 prompt tokens. Estimates include reasoning once and stay unknown when cache counts or totals are missing.

Choose **Edit** beside a supported model to set **Reasoning effort**. **Provider default** omits the setting, as in earlier reviews. [GPT 6.2 Sol](https://developers.openai.com/api/docs/guides/deployment-checklist#set-up-reasoningeffort) and [Kimi K3.2 Flash](https://platform.kimi.ai/docs/guide/use-reasoning-effort) offer Low, Medium, High, XHigh and Max. Kimi K3 and K3.1 Pro offer Low, High and Max. For example, `{"id":"kimi-k3","reasoningEffort":"high"}` sets High for K3 alone. Higher effort can increase time and token cost. Existing request limits still apply.

**New run** shows the selected model’s effort. Saving an effort change preserves the default review model and affects only future submissions. **Run history** and **Progress** show what the run requested, including after a worker restart or a later edit. **Provider default** does not indicate which level the provider used.

For dynamic providers, open **Discover models** or select the provider in **New run → Advanced**. Discovery needs Temporal and the manual worker below, but does not require manual reviews to be enabled. The worker sends no repository data. **Refresh** replaces the list. The server rechecks availability on submission. Discovery does not guarantee strict JSON output support. Kimi and Homelab use Chat Completions with a strict JSON schema. Kimi estimates need cache read and write counts.

For a self-hosted OpenAI-compatible server, name the provider **Homelab**, choose **OpenAI**, and enter its HTTPS base URL, including the API path (for example, `https://lab.example.org:8443/v1`). With Compose, set `LLM_API_KEY_HOMELAB` in `.env`, recreate the worker and enter `LLM_API_KEY_HOMELAB` as the token variable. Other `LLM_API_KEY_*` names work if you pass them to the worker.

**No API charge** assumes that the server you named Homelab is self-hosted. The worker still records attempts, tokens and elapsed time. This excludes the cost of running your hardware and any separate CWE MCP processing. Unknown prices stay unknown and earlier runs keep their original estimates.

Kimi receives schemas in its MFJS dialect: action constants become enums, and constraints outside that dialect remain visible as descriptions. The worker still validates the full local contract, including register length, evidence IDs and report integrity. Invalid output uses the existing bounded correction allowance; the worker does not repair JSON, truncate notes or switch models. Finishing before reading scan evidence also consumes a correction; it cannot publish an evidence-free review. Kimi's documented no-hit usage omits `cached_tokens` while reporting cache writes; only that omission counts as zero. Missing or invalid usage otherwise remains unknown.

Kimi returns the full answer at once. The worker allows 15 minutes per request for `kimi-k3.1-pro` and five minutes for `kimi-k3`. For `kimi-k3.2-flash`, it allows 15 minutes for structured output and all six V5 stages, including reading. V3 and V4 readers keep their five-minute Flash limit. These limits apply to both the HTTP read and the whole request. A shorter review deadline still wins. Temporal allows 30 minutes per Activity, including corrections.

If a V5 model request times out, **Progress** shows `Provider request timed out`. The worker keeps earlier checkpoints, gives no credit for the unanswered request and does not resend it. The provider may still complete or charge for that request.

Homelab streams structured text replies to the worker. The tool adapter requires complete function calls without streaming. Each request can take up to 15 minutes in total, with at most five minutes waiting for the next HTTP read. A shorter review deadline still wins. Corrections share the same 30-minute Activity limit. A proxy can return HTTP 524 sooner if the connection goes quiet.

For a Homelab timeout, **Progress** shows whether the total deadline expired or the transport timed out, the elapsed time and when the first and last stream events arrived. Keepalive comments do not count as events. The worker accepts up to 4 MiB per event and 32 MiB per stream, including reasoning and framing.

The worker requires one assistant answer from the selected model, a normal stop, token usage and `[DONE]`. It validates the final JSON before returning it. An interrupted stream fails the attempt without a retry or fallback. The worker keeps any usage it received and leaves missing usage unknown. For Homelab, DEBUG can save the final assistant JSON even when it fails schema validation. It excludes malformed JSON, stream events, reasoning and private assessments.

Discovery uses the saved HTTPS endpoint and token variable. Reviews keep the destination and variable selected at submission, even if you edit the provider later. The worker refuses redirects and never substitutes another key or endpoint. Anthropic records and unsupported models remain visible but unavailable.

### Choose a default review model

Open **Global settings → Models**. Under **Default review model**, choose a provider and model and check the destination and price. **Reset to Kimi K3.2 Flash** restores the built-in default (`kimi-k3.2-flash`).

Use **Save changes** to apply your review default. **Discard** reloads the current settings. Dynamic providers may refresh their model lists, but saving sends no source and starts no review.

**New run** preselects the default after checking availability. Expand **Advanced** to choose another provider or model for just that run or select **Use default** to undo the override. If the provider configuration changed or the model is unavailable, choose a model explicitly. The app never substitutes another provider or model. Editing the default does not change an open dialog, an accepted run, a schedule or a command-line plan.

### Configure CWE MCP

Leave both variables unset to skip CWE generation. To enable it, supply `CWE_MCP_ENDPOINT` (the full [Streamable HTTP URL](https://github.com/st3fan/cwe-mcp#streamable-http), for example `https://cwe.example.org/mcp`) and `CWE_MCP_BEARER_TOKEN` (a separate secret, without the `Bearer ` prefix) to the manual worker. Use HTTPS except for loopback. In Compose, loopback refers to the worker container. Restart the worker after changes, or recreate it with `docker compose up -d --force-recreate worker`.

**Global settings → CWE MCP** shows the worker configuration without testing connectivity or exposing the token. Missing or invalid configuration skips classification. Check where the deployment processes data before enabling it. It may use a local model or send data to a paid provider. This is independent of the review model.

When configured, new manual reviews automatically send each distinct observation’s title, current behavior and cited public evidence to the service. The worker limits each submission to 4,096 UTF-8 bytes. The review conversation and private threat document stay out of the request. Observation text can still reveal project context.

### Queue a one-off review during development

**Run this only on a trusted machine.** Anyone who can reach the anonymous UI can request a review of any public GitHub repository, send its source to the configured provider and incur API charges without an application spending cap. No repository allow-list or DEBUG switch enables or disables anonymous reviews. Stop the API to prevent new submissions; stopping the worker only pauses execution of accepted work.

**With Compose**, [configure `.env`](#configure-env) or load the selected provider’s key into your shell from a secret manager and run `docker compose up -d --wait`. Remove temporary keys from your shell when finished.

**With host processes**, start [only the backing services](#local-development). Use the same `CODESEC_DATABASE` in the API and worker. The optional public-read `CODESEC_GITHUB_TOKEN` can be used in both processes. Only the worker needs the provider API keys. Start the reader as above and run `uv run --locked python -m examples.hosted manual-worker` in the second terminal.

New UI runs ignore `LLM_PROVIDER`, `LLM_MODEL_*` and `LLM_BASE_URL_*`.

1. Open [Code Security](http://127.0.0.1:8080/) and select an enabled project.
2. Select **New run** in the project row or beside **Run history**. New runs use [Conversational V5](#conversational-v5). Expand **Advanced** to override the [review model](#choose-a-default-review-model) for this run.
3. Select **Queue run** to review the latest commit on each named or default branch. The server verifies each repository identity and applies the snapshot limits separately. Unavailable repositories appear as gaps. It never substitutes an older commit and refuses to queue without readable primary source.
4. Follow **Progress**. The API saves the queued scan, exact plan and request receipt together in MongoDB. **Retry** reuses the same request after a lost response. A second tab with the same project revision, provider revision, model, engine and sharing choice opens the outstanding run. A different choice cannot replace it or start a second run. Reload if settings changed before submission. Later edits do not change accepted runs.

If a run stays queued, check Temporal and start or restart the matching manual worker. It checks for pending work every five seconds and reuses `review:<runId>` after an uncertain start. Closing the browser does not cancel an accepted run. Disabling new submissions does not erase queued work. The separate command-line runner still uses the explicit `HOSTED` plans below.

The [project planner](../backend/codesec/project_plan.py) stores the project revision, engine, destination and repository settings in `project_plans` under the run ID. Each repository has its own branch, GitHub ID, commit, tree and inventory digest or an explicit preparation problem. `project_inventories` separates paths by run and repository ID and stores no source text. A source acquisition retry rechecks public access, identity and inventory at the original commit, even after the branch moves.

### View and cancel scans

Open **Scan queue** in the header to see queued and running scans across projects. The list refreshes while visible, including when empty. Each group shows the oldest request first. That order does not predict which project will start next. Open a scan to see **Progress**.

**Recently finished** lists the last 10 scans across projects, newest finish first. **Failed** filters those ten and excludes cancellations. Duration excludes queue time and appears only for scans that started. Open **Report** for the published executive summary or **Progress** for a scan without a report.

Choose **Cancel scan** for one manual run or **Cancel all** for all eligible runs. Check the projects and run IDs before confirming. The selection stays fixed while the dialog is open. A queued scan that starts is still included. New arrivals and replacement runs are not. If a request fails, retry only the unconfirmed runs.

- **Cancelled before start** means the scan will never make a model call. This works even with the worker offline.
- **Cancelling** means the worker still needs to confirm the stop. You can close the browser. If the status persists, check Temporal and the manual worker. The project remains busy until the scan stops.
- **Cancelled** means a started scan stopped without publishing a report. Run history and Progress keep the saved work and known costs. Requests already sent can still incur charges. If the scan finished first, its result stands.

Upgrade the reader and manual worker together before using cancellation. Older builds do not recognize the cancellation timestamp.

### Read an observation’s CWE mapping

When the service returns a match, the reader shows the primary CWE ID and official name under the observation title. Expand the row for the reason, catalog version and a link to the definition on MITRE. The reader uses the saved report. Only following the link contacts MITRE.

The anonymous developer can correct mappings without an edit switch. **Anyone who can reach this development reader can change mappings.** Keep the reader on a trusted machine.

Open an observation and choose **Change CWE**. With [CWE MCP configured](#configure-cwe-mcp), search by ID or keyword and select a result to preview its definition. Search sends only the query or ID to the service. **Save CWE** checks eligibility again and records the current name and catalog version.

**Clear CWE** removes the current mapping without changing the original assessment. **Restore original** returns to that assessment. Both actions save immediately, even without a worker or CWE MCP. If another tab changed the mapping, reload before editing again.

The reader marks manual changes in the summary, list and detail. It keeps the original assessment below the change. Corrections apply only to that run. They never start a scan or call a model. **Export JSON** always downloads the original report. Reports that predate CWE mapping have no mapping to correct.

The service can abstain for lack of evidence or find no eligible candidates. **CWE unavailable** means classification did not finish, for example after a service error or endpoint change. Earlier reports can also say **No applicable CWE**. Reviews without classification have no CWE line. None of these outcomes changes severity or priority.

After consolidation, the worker calls `classify_vulnerability` once per distinct observation, in sequence. Each call has a two-minute timeout. The worker records the attempt but the service does not report token usage or prices. If a worker loses a response, it keeps the reservation and does not resend the call.

The server saves the worker’s endpoint when it queues the run. The worker checks that exact destination before dispatch. Plans that omit it, including earlier plans and command-line reviews, never authorize MCP calls.

### Use a private threat model

**Sharing is off by default.** Leave `CODESEC_SHARE_THREAT_MODELS` unset until you have reviewed the provider’s data handling and the failure behavior below. The app has no authentication. Anyone with access to the enabled reader can approve sending the full text, even without access to the project editor. Keep request tracing and provider SDK debug logging off.

To allow the choice, set `CODESEC_SHARE_THREAT_MODELS` on both the API and worker to comma-separated confirmed scopes approved for sharing. Use the `manualPermission` value from `/v1/project-settings`: an unchanged initial project uses its slug; other source configurations use `slug@fingerprint`. Repository names and `owner/*` patterns do not grant sharing. In **New run**, check the project revision, provider endpoint and exact model ID before selecting **Share the private threat model for this run**. Changing provider or model clears the checkbox. Every new run starts unchecked.

All engines first collect observations from repository evidence alone. If there are observations and you opted in, one additional request sends those observations and the frozen Markdown to the selected model. The text cannot change which repositories the worker reads. Only existing observation IDs, section numbers and impact labels can pass to later stages. Sections count from 1 at each `#` through `######` heading line, counting a nonempty introduction separately. A document without headings is section 1.

**Progress** distinguishes missing, withheld and approved context from a saved assessment or an uncertain delivery. **Cost** counts the extra attempt under **Assumptions**. Observations show references separately from evidence. GitHub requests, Temporal history, reports, exports and DEBUG captures omit the private Markdown. The worker never captures the private response body either.

If the approved snapshot is missing or changed, the worker stops rather than reading the latest text. If the private request fails or has no saved result, the worker will not resend it. The provider may already have received it. After a restart, a saved assessment lets the worker continue without sharing again.

### Combined project reports

Each engine produces one report for a [frozen project](../backend/codesec/project_review.py). The API and worker independently check the approved scope. Update both before enabling combined runs. Keep the old permission on the worker until any accepted run using it finishes. The UI sends `confirmedScope` and `projectRevision` from the selected project's `manual` settings. Older clients cannot start an expanded review. Run history and Progress use the saved `projectScope` rather than the current catalog. Open **Evidence** under each repository to follow citations at its own commit.

With local MongoDB and Temporal running, exercise combined reviews and the submission flow without network credentials:

```sh
uv run --locked pytest integration/test_hosted.py -k 'combined_project_report or project_confirmation_through_temporal or v5_manual_review_through_temporal'
```

The version 2 project request identifies the project, revision and digest of the frozen plan, without a fictitious project commit. Each reader has its own checkpoint version. The register’s `source.schemaVersion` is 2. Each evidence `origin` identifies the repository pin, role, last line, excerpt digest and read receipt. The path and first line remain on the evidence record. The host assigns IDs across all repositories in delivery order. Conversational actions select a numeric `repositoryId` and use repository-relative paths. Only the host can produce evidence. A run with approved sharing uses this format even for a single repository, so the request binds the approved snapshot to the project revision.

Each decision must link to a register entry citing a `scan` repository. Evidence from a `context` repository can supplement that decision. The register records supplied IDs, exclusions and gaps separately for each repository. Progress also flags repositories that supplied evidence but received no chapter citation. A report with no primary citation fails. A completed assessment can still have coverage gaps.

One attempt ledger covers reading, the five review stages and any corrections. Retries verify the original reads and receipts before resuming. A saved final proposal can publish without repeating inference. The same transaction seals the 15 records and finishes the run. Each model request must fit the model context and each stored document must fit MongoDB’s size limit. A combined V2 review can span many [evidence files](#save-the-review-directly-or-through-temporal) while producing one report.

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

## Run one scripted review stage

The [assessment example](../examples/review.py) reads two synthetic excerpts: an export policy and a checklist. Run it after `uv sync --locked`:

```sh
uv run --locked python -m examples.review
```

The JSON includes the original evidence, seven assessment sections and a register entry linking the policy to a missing check. Unassessed sections explain what was missing. The response is scripted, so the example tests the handoff without evaluating a model or inspecting a repository.

In scripted mode the [V4 stage functions](../backend/codesec/stages.py) accept a typed input and an explicit Pydantic AI `TestModel` or `FunctionModel`. Each makes one request without tools or chat history. Inputs over 64 KiB fail rather than lose evidence. To resume, load the previous JSON with its [record type](../backend/codesec/review.py), for example `Assessment.model_validate_json(data)`, and pass the result to `observe`.

The model makes each judgment once. Python builds the saved records:

- Assessment cites strengths and concerns by chapter. The same citations populate the chapters and register. A limitation alone leaves a chapter unassessed.
- Observation names each action’s contributing concerns. Python derives the reverse links and rejects omissions and conflicting exclusions.
- Classification fills one rating per observation ID in one request. The response order cannot move a rating to another observation.
- Consolidation identifies equivalent decisions and names shared goals once in `groupGoals`. In `assignments`, each observation gets one goal number (starting at 1) or `null` for standalone work. Equivalent observations must agree and count as one decision. Each goal needs at least two distinct decisions.
- Reporting fills one action per canonical ID and ranks it, lowest number first. Python rejects ties, orders the backlog and keeps verification on the original observation. An empty backlog still needs a summary.

Python keeps the earliest equivalent observation and its rating, combines supporting references, limitations and mitigations, and resolves links to that observation. It builds groups and member lists in observation order. The draft goal numbers never become report IDs. Related decisions stay separate and can have different primary goals.

Python rejects duplicate JSON keys, unknown references and contradictory links before publication. It cannot decide whether a citation supports a claim, two decisions really are equivalent or the proposed priority makes sense. Review those judgments against the source. A separately approved live comparison should hold the commit, excerpts, provider, model and limits fixed, then compare rejected stages, corrections, usage and human-checked evidence. Mock responses only test the contracts.

## Try the full scripted review offline

```sh
uv run --locked python -m examples.review --report
```

This runs all five stages and [reconciles the proposals](../backend/codesec/report.py) in Python. The JSON array contains the 13 standard documents, progress and the register. Start with `09-executive-summary`. Follow `OBS-001` from `08-recommendations` through `11-observation-index` to `REG-001` in `observation-register` and its two evidence excerpts.

The review is **complete**. The checklist covers column order, but five chapters lack evidence. The report passes structure, integrity and completeness checks because it accounts for these gaps. These checks compare structured records. They cannot detect a concern expressed only in prose or verify the model's judgment. To repeat the checks without inference, pass the original `Assessment` and saved `ReportProposal` to `reconcile`.

## Swap the full review engine offline

Run `uv run --locked --offline python -m examples.engine`. Both engines start with the same synthetic snapshot and assessment. Fixed V4 makes five proposals and documents one action. The two-step fixture goes straight from assessment to report, explicitly deferring the concern until test results are available. Both produce 15 reconciled records, including the missing deployment evidence.

The [engine contract](../backend/codesec/review_contract.py) pairs each step with a typed input and a host-supplied inference callback. The host saves the assessment separately and checks the final proposal against it. The example proves interchangeability, not review quality. The fixture is never installed for live use.

### Compare the experimental reader offline

Run `uv run --locked --offline python -m examples.evaluation.conversation`. All three engines use the same synthetic export project. The README says exports omit email by default, the example enables email, and the test checks column order. The deployment file is unavailable.

| Script | Excerpts read | Calls | Supported claims | What it exercises |
| --- | ---: | ---: | ---: | --- |
| Fixed V4 | 3 | 5 | 2 of 3 | The script deliberately misstates the example setting. |
| Conversational V1 | 4 | 13 | 3 of 3 | The reader revisits the README before correcting the assumption. |
| Conversational V2 | 3 | 9 | 3 of 3 | The reader receives all three files in one batch. Assessment recalls the omitted example (`E2`) without another read. |

All three publish 15 records, retain the deployment gap and recommend checking the example setting. **Scripted results test the scorer and evidence handoff. They do not rank the engines.** The last two fields compare two wordings of the same saved proposal. Durations measure local scripted calls. The example estimates tokens at four UTF-8 bytes per token and uses uncached default Sol rates, excluding provider framing and schemas. It needs no model service, MongoDB, Temporal or OpenCode.

### Conversational V5

New manual reviews use V5 by default. V5 uses the [V4 reader](#conversational-v4) with the same public pins, file rules and sandbox. It checks whether it can store and deliver each original intact instead of reserving room for all earlier reads in one request. **Every verified excerpt stays with the project**, even if you cancel or the review fails. Budget for [storage and backups](#save-the-review-directly-or-through-temporal) and set spending controls at the provider. More requests can cost more.

Once reading finishes, the worker verifies and seals the input. One [assessor](../backend/codesec/reviewer_v5/assessment.py) searches its index by repository or path, opens originals by ID and revises a single notebook across files. The handoff offers leads. It cannot restrict the index or prove a claim. The assessor cannot fetch new files, run code or change the originals.

**The assessor chooses the originals. The worker pages through the selection in order.** If the assessor asks for 21 excerpts and only ten fit, the next request starts with excerpt 11 even if the reply asked for the overview. After each accepted page, the worker saves the edits and the remaining selection together. The assessor can still explain a skip for a pending, indexed excerpt.

**Progress → Assessment evidence** accounts for the reader's verified excerpts:

| State | What it means |
| --- | --- |
| Pending | The assessor has neither received the original in an accepted turn nor explained a skip. A listing, request, rejection or timeout earns no credit. |
| Delivered | The worker accepted a turn containing the original. The assessor can cite it. Another delivery counts once. |
| Skipped | The assessor identified indexed excerpts in one repository, explained why it skipped them and stated what remains unknown. Opening one later replaces only that excerpt's skip. |
| Cited | A subset of delivered excerpts supports the current draft or appears in the saved chapters. Delivery alone does not establish that the model understood the evidence. |

**The worker warns the assessor when it repeats pages without making progress.** It allows one reread for comparison. Once no IDs are pending and the assessor has received an original from each readable primary, a third visit to the same originals with an empty notebook requires a cited strength or concern, or a limitation explaining what remains unknown. A question or page request alone triggers a `first_note` correction on the same page, subject to the [usual correction limit](#run-an-approved-hosted-review).

**With a partial notebook, two turns without progress prompt a specific task.** The worker honors a selection of new originals first. Otherwise it shows pending IDs and requires the assessor to open some or explain a skip. If the assessor skipped an entire readable primary, it must reopen an original from that repository. Browsing elsewhere triggers an `evidence_progress` correction.

**Once the evidence is accounted for, the worker focuses on one open question or the first missing chapter.** It keeps the requested originals. If the assessor asked for a different view, the worker shows a paged index of delivered originals, even for a question with no linked IDs. The assessor can decide immediately, advance through the index or select one set of excerpts to reread. It cannot restart the index or select skipped material during this task.

Each page keeps the target and a short working question. The assessor can update the question as it reads. On the last page it must answer the target question or cover the target chapter with a supported strength or concern, or a limitation explaining what remains unknown. It cannot retire other notes to do so. Older attempts marked `draft_progress` predate this focused choice.

Every V5 request after reading asks for exactly one output call, including when the correction changes. For recognized assessment format errors, the worker saves a fixed code and tells the assessor which field to correct. For example, `assess_question` gives the 256-character limit for `question`. Unrecognized errors use `schema`. Corrections survive worker restarts without storing rejected replies or validation messages. The worker allows three corrections per turn and stops after six consecutive turns without progress.

**The worker finishes the current selection before starting final review.** To reach review, the assessor must account for every ID, receive an original from each readable primary, address all seven chapters and resolve open questions or record limitations. The worker then shows the current notes, explained skips and unread ranges in bounded pages, even if the assessor asked for the index again.

The assessor can revise any page. A change restarts review from the first page. Saving a specific question reopens the evidence index with that question. On the last page the assessor must either revise the notebook or explicitly confirm that it has reconsidered contradictions and omissions. A repeated note, a request to browse or a finish with edits counts as a rejected reply. The worker never confirms on the assessor's behalf.

**After assessment, the worker assigns up to eight outstanding IDs at a time.** The model decides how to address each concern, rates the observations, groups related work and prioritizes recommendations in [four separate stages](../backend/codesec/reviewer_v5/reporting.py). One decision can address several concerns. If the evidence is insufficient or the concern falls outside the review's scope, the model can explain the exclusion and say what would settle it. No finding is required.

The worker advances through the batch's pages automatically. **Consolidation includes the full observation index and the current batch's observations, ratings, register entries and original excerpts.** The model can group related work directly. If it needs to compare decisions from different batches, it can ask one focused question on the last work page to see linked originals and saved drafts.

In all four stages, the worker tells the model if a lookup came too early, followed another lookup, requested completion at the same time, or used an unknown or repeated ID. The [correction limit](#run-an-approved-hosted-review) stays the same. A rejected reply saves no edits. Older attempts marked `report_lookup` do not identify which rule failed.

To advance, the model must resolve outstanding work or explicitly finish a complete stage. It can revise earlier decisions along the way. For example, with ten concerns, resolving the first eight leaves two for the next batch. Repeating an earlier decision leaves both outstanding and triggers a correction.

The worker checks decisions, exclusions, ratings, duplicates, dependencies and recommendation order across pages before publishing the same 15 records, even for zero observations. The report distinguishes skipped excerpts from lines the reader never collected. Neither gap can verify a fix. A final report that cites no primary evidence still counts as failed.

**The five stages after reading target at most 65,536 estimated input tokens per request.** The worker checks the serialized SDK request including tools, escaping and correction feedback. A smaller known window reduces the limit to leave reply room. An unknown window stays unknown. The provider can still refuse a request. The worker splits pages before dispatch and stops with a stage and reason if a single item will not fit. Private interpretation, CWE and finding rechecks keep their own limits and permissions.

**V5 checks public access when it reads source.** An unfinished reader verifies visibility and repository identity again on restart. After sealing, the worker can still send the saved excerpts to approved destinations and finish the report if the repository becomes private or disappears. Only a [new repair comparison](05-scheduling-and-recovery.md#when-does-recovery-need-github) needs GitHub at that point.

**Only active runs resume.** A replacement worker checks approval, pins, receipts and saved edits, then continues with empty scratch or retries a pending document write. It never repeats an uncertain model call. The [bounded development retry](#run-an-approved-hosted-review) applies to HTTP 5xx and to Kimi 429s that explicitly report throttling or overload. A failed or cancelled run keeps its attempts and last confirmed counts. Starting a new run requires a new submission.

#### Compare V4 and V5 offline

With Git and local MongoDB, run `uv run --locked pytest -q -s integration/test_hosted.py -k v5_large_frozen_comparison`. The [scripted comparison](../integration/test_hosted.py) freezes 473 excerpts from 266 synthetic files, the scale of [#271](https://github.com/st3fan/code-security/issues/271). Within each pair the pins, excerpt text, order, model and settings match. The handoff names only E1.

| Five stages after reading | Calls sent | Peak input estimate | Total input | Scripted output | Local time | Result |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| Kimi K3.1 Pro, V4 | 5 | 1,036,469 | 5,178,013 | 1,099 | 1.46 s | Proposed a report |
| Kimi K3.1 Pro, V5 | 30 | 65,201 | 1,499,138 | 3,394 | 5.03 s | Published 15 records |
| GPT 6.2 Sol, V4 | 0 | 1,036,483 projected | 0 | 0 | 0.40 s | Exceeded the input limit before dispatch |
| GPT 6.2 Sol, V5 | 30 | 65,203 | 1,498,071 | 3,394 | 5.37 s | Published 15 records |

One local run per row. Inputs estimate tokens in serialized requests. Outputs estimate only the scripted JSON answers or tool arguments. V4 runs the adapters directly; V5 includes source checks, MongoDB writes and publication. The scripts test delivery and reconciliation. **Live latency, billable tokens, cost and review quality remain unknown.**

The script requested the overview whenever a selection had more pages. Both V5 workers still delivered all 472 selected originals in order. The assessor cited 41. It linked the E1 omission policy to the contradictory E473 example and recommended correcting the example and adding an omission check, as did the Kimi V4 script. V4 also cited the column-order checklist. V5 skipped that checklist (E2) and reported that test coverage remained unknown. Neither script established runtime behavior.

V5 used 20 assessment requests including final review, three observation, two classification, two consolidation and three reporting requests. The worker corrected a premature finish in observation. Consolidation received all 41 cited originals across two pages without a lookup. Reporting used one focused lookup. The 29 accepted turns occupied 17,821 BSON bytes, the sealed header 1,092 and the files 1,305,471. The worker record occupied 123,748 bytes for Kimi and 127,214 for Sol. These sizes exclude indexes and the report itself.

The separate reader comparison proposed the same six batches of calls, yielding after each turn. V4 admitted 360 excerpts and V5 admitted all 473. The scripted arguments totaled 17,551 estimated tokens per reader.

| Reader | V4 peak / total input | V4 time | V5 peak / total input | V5 time |
| --- | ---: | ---: | ---: | ---: |
| Kimi K3.1 Pro | 50,893 / 173,205 | 2.98 s | 43,191 / 181,711 | 3.66 s |
| GPT 6.2 Sol | 50,852 / 172,959 | 2.99 s | 43,150 / 181,465 | 3.66 s |

### Conversational V4

V4 is deprecated. Use V5 for new reviews. **Set spending controls at the provider.** V4 can make more requests and cost more than V3. The application reports usage and estimated cost. It does not enforce a spending target, switch providers or guarantee that the provider will let the review finish.

V4 uses the same [Git and source requirements](#conversational-v3), evidence rules and sandbox as V3. It accepts six or more calls in a turn and has no fixed totals for requests, tools, excerpts or evidence bytes. The worker validates the whole envelope, including the 128 KiB argument limit. It checks the proposed work before dispatch. If a batch needs narrowing, none of its calls run. The model can request fewer or shorter ranges. An invalid envelope stops the review.

**Progress → Reader context** shows the latest reported input, estimated room for more work, verified excerpt count and any reason for closing. The model window applies to one request. Cost includes earlier requests, corrections and retries. The worker pins the window at submission. If Homelab doesn't advertise a usable `max_model_len`, the window stays unknown and the provider enforces it. Even with a known window, local token estimates can be wrong.

V4 checks that all verified evidence can go to assessment, including excerpts omitted from the handoff. Each reporting stage checks its own request, including the generated schema and earlier records. Large results may still prevent a later stage from fitting. V4 never silently drops evidence.

The reader closes exploration under context pressure, after repeated results without new coverage, or when a tool still fails after three corrections. It keeps verified reads, reconsiders gaps if needed and requests a separate handoff. Closing survives worker replacement. Missing primary evidence, an invalid handoff or a required stage that cannot fit prevents publication. A completed review still lists unread lines.

### Resuming a V3, V4 or V5 reader

When another review needs the same provider, the worker releases its slot between requests. Waiting adds no model attempt. After a wait, scheduled pause or worker replacement, the reader can use the last turn’s file listings, search locations, verified excerpts and correction feedback without asking the model to repeat that turn.

**Reading and selecting evidence are separate requirements.** When the reader reconsiders gaps, the worker shows verified E IDs for each required primary. It distinguishes repositories with no reads (`missingPrimary`) from those left out of a proposed handoff (`omittedPrimary`). The choices include the first read per primary and any of its reads among the latest 50 receipts. The reader can select older verified IDs too. Context is optional and cannot replace a primary.

MongoDB keeps only the latest turn’s navigation references, evidence IDs, omitted primary IDs, fixed feedback and retry state alongside the existing checkpoint. The worker rebuilds paths and excerpts from the approved commit. It can restore up to 16 pages and 256 distinct excerpt references per turn, with up to 64 KiB of escaped context and less for small known windows. The reader sees when results were omitted. These limits do not restrict what the original turn can read or what reaches assessment. Rejected handoffs, scratch, analysis output and conversation history do not survive a pause.

**Upgrade all workers together.** Drain or stop older workers before starting updated ones on the same queue. New workers can read older checkpoints but cannot identify which primary an earlier handoff omitted if that detail was never recorded. Older workers reject the new checkpoint field and V5 assessment turn version. Completed reports need no migration.

### Conversational V3

V3 is a manual project engine, including for a single repository. Install Git on both the API and worker hosts, or rebuild the Compose image. The API opens the public commits at submission and the worker reopens them at each stage. They use GitHub REST for metadata and anonymous Git protocol v2 for shallow, bare clones. They request trees first and then the blobs selected by the file rules, with no per-file downloads or unfiltered fallback. The worker verifies the inventory before using a clone. The combined source limit is 32 MiB.

The [Pydantic AI agent](../backend/codesec/reviewer_v3/agent.py) gets the repository IDs, roles, commits, eligible file counts and availability. It picks paths and lines, follows up across repositories, recalls reads and reconsiders gaps. It must supply evidence from every readable primary. Context cannot justify a decision on its own. The agent can stop without reading everything. The report lists unread line ranges. Only direct reads issue evidence IDs. Assessment gets all verified excerpts along with the agent’s summary, chosen IDs and limitations.

Reading allows up to 100 model requests, including corrections. The model can request **one to five tools per turn**, for example to list files in two repositories at once. The worker checks the entire batch first, then Pydantic AI runs the calls in order so later calls can see earlier scratch writes. Each result or correction goes back with its call ID. The final handoff must be the only call in its turn.

The worker records usage and saves one checkpoint per accepted turn, regardless of the number of calls. It refuses to repeat an uncertain request and never switches providers or engines on failure. The five V4 stages, corrections, optional private interpretation and CWE mapping can add charges.

The model can explain what it’s doing alongside tool calls. That text stays in the conversation and cannot replace evidence or the structured handoff. Text alone, refusals, duplicate call IDs, unknown tools, malformed JSON or more than 128 KiB of combined arguments stop the turn before any tool executes.

If reading stops, check **Progress** or expand the last reading attempt under **DEBUG → Raw scan details → Model calls**. For example, `0 tool calls (finish_reason=stop)` means the provider ended its reply without calling a tool. A model listed by Homelab may still lack compatible tool support. V3 keeps validated token counts even for rejected calls, but never saves the reading prompt, response or tool arguments in DEBUG. Older failures retain their original diagnostic.

New V3 failures distinguish exhausted handoff corrections, exhausted tool corrections, framework limits and unexpected tool/framework failures. These categories omit exception text and tool inputs. If Temporal redelivers an activity after a timeout, the worker preserves its timeout category when available and explains that an uncertain model request was not resent. An execution-environment interruption does not establish a model failure.

The agent can ask Monty to compute over approved text. The sandbox has no mounts, shell, network, project execution or private threat model. It can call only the analysis and scratch tools. A script gets up to 32 tool calls, 5 seconds, 32 MiB of memory and 32 KiB of result text. Script output and search results are leads, not evidence. Direct reads allow up to 500 lines or 32 KiB per excerpt and 128 KiB in total.

#### Inspect a V3 workspace

The worker normally removes its private workspace on completion, cancellation or failure. On the next allocation it reclaims inactive temporary directories older than a day. A new Activity starts with empty scratch, even on the same worker. It restores receipts, gaps and usage from MongoDB, never from a retained directory. The reading transcript, temporary scripts and scratch files stay out of MongoDB, DEBUG captures and Temporal history. Tool results can still be sent to the approved review model. Never put secrets in the workspace.

Set `CODESEC_KEEP_WORKSPACES=1` on the worker **before starting the run** to retain each reading Activity’s `review-<runId>-…` directory, including failures. This is independent of `CODESEC_DEBUG`. On the host, set `CODESEC_WORKSPACE_ROOT` to a private directory owned by the worker (mode `0700`), or look under `$TMPDIR/codesec-<uid>` (normally `/tmp/codesec-<uid>`). In Compose, recreate the worker with `CODESEC_KEEP_WORKSPACES=1 docker compose up -d worker`. Run `docker compose exec worker ls -la /workspaces` to inspect the `review-workspaces` volume. Approval previews are always temporary.

Numeric subdirectories are bare clones. Use `git --git-dir=<directory> show HEAD:<path>` for a selected file. `scratch/` holds up to 128 files with simple names, 64 KiB each and an aggregate 8 MiB read/write allowance per Activity. Treat the contents as untrusted. After the run ends, remove only its retained directories as the worker user (inside `docker compose exec worker sh` for Compose). Unset the flag and restart or recreate the worker to stop retaining new runs. Retained directories have no automatic expiry.

#### What the offline comparison measured

Three scripted runs used the same three [fixture repositories](../integration/test_hosted.py), pins, model double and question: does the export checklist cover the documented omission of email? All three produced one recommendation to add the missing check. All read `policy.txt:1` in `example/web` (E1, policy), `example/api` (E2, column order) and `example/docs` (E3, supporting example). They covered both primary lines and one of three context lines. V3 listed context lines 2–3 as unread. None established deployment behavior or test results. Monty counted two mentions of email before the direct reads, without issuing receipts.

| Reading strategy | Model calls / simulated tokens | Session writes / BSON bytes | All worker updates / BSON bytes | Source transfer | Elapsed |
| --- | ---: | ---: | ---: | ---: | ---: |
| V2 with context recall | 10 / 4,440 | 6 / 9,171 | 22 / 26,534 | 973 B | 0.73 s |
| V3 direct tools | 10 / 4,440 | 5 / 5,116 | 21 / 20,751 | 12,844 B | 1.11 s |
| V3 with Monty | 11 / 4,884 | 6 / 5,542 | 23 / 21,543 | 12,829 B | 1.11 s |

One local run per strategy, from confirmation through publication. A PyMongo command listener counted the BSON of each `hosted_runs` update document and, separately, each `session` value in those updates. This excludes other collections, including final evidence storage. Source bytes count raw or Git response bodies across all stages, excluding 10,255 metadata bytes common to each run. Repeated Git acquisition costs more on these tiny files. The double reports 444 tokens per call regardless of input size. These numbers describe checkpoint traffic for this case only. They do not measure production database load, inference cost or review quality.

### How the optional reading phase works

`whole_repository_plan` defaults to [Conversational V2](../backend/codesec/reviewer_v2/assessment.py). Pass `engine=AGENT_ENGINE.route` for [V1](../backend/codesec/reviewer_v1/reading.py) or `engine=FIXED_ENGINE.route` to skip the reading phase. Both conversational engines require approval of the filtered inventory, including eligible filenames. The [standalone host](../backend/codesec/standalone.py) takes a fresh `ReadingInput` for either reader.

The model can list eligible files, search for a literal or request lines from the pinned snapshot. Only verified excerpts count as evidence. Listings and search hits do not. Unread and partially read files stay visible as gaps. The model has no shell, filesystem, network or project execution tools.

**V1** has at most 16 accepted turns including finish, even on Homelab. It passes the final reading notes and all verified excerpts to the five V4 stages. A rejected turn uses a provider attempt without changing the evidence.

**V2 build 2** starts with a [map](../backend/codesec/reviewer_v2/reader.py) of repository roles, paths, file categories and gaps. The host packs small files together and splits large files at line boundaries. It sends all eligible, nonblank primary files in repository and path order, including any blank lines in those files. The model can add, revise or supersede individual notes, or return no edits. Only a valid reply earns credit for the supplied text. The host checks evidence IDs, saves note versions and sends the next unread batch automatically. The reader cannot finish early.

After the primary pass the reader can consult optional context repositories. A dedicated reconsideration pass checks contradictions and open questions before the model selects evidence from every readable primary. The assessor gets active notes, limitations, selected excerpts and an index of omitted ranges. It can recall exact excerpts by ID but cannot explore new files. Only text delivered to assessment can support a citation. Later stages receive the cited evidence they need.

For new uncapped V2 scans, the batch size guides packing and limits optional context. If a single line exceeds that target, the reader sends it intact in its own batch. Required notes, the recall index, selected evidence and later records can also exceed the target. A recall keeps the selected evidence alongside the requested excerpt. If the provider rejects the request for exceeding its context window, the run stops rather than dropping required material. Older approvals and explicit budgets retain their original bounds.

**Progress → Evidence delivery** separates primary files and lines delivered, reader excerpts (including context), assessment excerpts and chapter citations. A download, listing, search or recall never adds primary coverage. If reading stops, expand the remaining line ranges and gaps. Delivery does not establish that the model understood or assessed every line.

**New V2 runs have no engine call ceiling on any provider.** Explicit operator budgets, cancellation, request timeouts and storage and context limits still apply. A capped plan must fit the remaining batches, reconsideration, finish and five V4 calls. After three optional actions without progress, the reader must close. Previously accepted build 1 plans retain their sampling, grants and provider-specific limits.

New approvals pin `full-2`. The worker stores evidence by file, so the source no longer shares a 12 MiB allowance with the notebook. It measures the whole worker record as BSON before reserving a call and again before accepting its result. If a reply would overflow the record, the worker records usage and the reason for stopping without advancing coverage or the stage. Older `full-1` approvals keep their inline source, 12 MiB allowance and original context policy.

**Progress** identifies rejected responses. V2 allows up to three corrections per reading or assessment turn in development, or one on a capped plan. Each acknowledged move saves its result, progress and usage together. Long reading and assessment stages can continue in another Temporal Activity between calls. The worker resumes from MongoDB and refuses to resend a call whose outcome it cannot verify. Treat `hosted_runs.session` and opt-in debug captures as private review data. The conversation and notebook stay out of Temporal history and the normal report API.

## Swap the assessment strategy offline

```sh
uv run --locked python -m examples.assessment
uv run --locked pytest tests/test_assessment.py
```

The [example](../examples/assessment.py) runs the fixed V4 assessment with a scripted response, then a deterministic stand-in on the same synthetic files. Each result includes `strategy`, `promptRevision` and the same 15 document keys. Compare `06-deployment`: only the stand-in cites `export.example.toml`. Both reports still list `production.toml` as unavailable. The example needs no network or running services.

Trusted Python code passes an [assessment strategy](../backend/codesec/assessment.py) to `assess(source, model, strategy=...)` independently of the model. The strategy receives the verified input and an inference function. It returns a draft. The host checks its references and builds the chapters and register for the four remaining stages. Hosted calls to this function require `FIXED_V4`. [Conversational V5](#conversational-v5) uses a separate paged assessor.

The tests show that the strategies are interchangeable. They do not compare review quality. An unread reference fails validation, but a real assertion about column order can still be cited for a claim about production settings. A reviewer must check whether the evidence supports the claim.

## Compare six scripted cases offline

After `uv sync --locked`, run:

```sh
uv run --locked --offline python -m examples.evaluation --json comparison.json
```

Omit `--json` for the terminal summary alone. The command refuses to overwrite an existing file. It needs no network, provider credentials or running services. It keeps reports in memory and exports only the comparison. The JSON records the common input digest, revisions, model profile, limits, simulated calls, last completed stage, report outcome and scores. `null` for measured tokens, elapsed time and cost means unknown.

The [cases](../examples/evaluation/cases.py) pair `fixed-v4-v1` with `export-example-v1` on the same synthetic README, example configuration, test source and missing production file. The reference uses a scripted assessment. The stand-in reads the example directly. Both use the same scripted replies for the remaining stages of each case. `interrupted` stops after assessment and counts against completion. It earns no grade. A finished report can still have partial coverage.

The [answer key](../examples/evaluation/scoring.py) maps a small set of known phrasings to facts and supporting files. Only assessment strengths count as factual claims. A question in the register does not assert a fact. `miscited` mentions the right fact but cites the wrong file. `conflict` contradicts the example. In `missing`, neither a test assertion nor a sample setting establishes what ran in production. An explicit caveat only earns credit if the assessment avoids claiming the unknown as a fact.

Read support alongside omissions. The stand-in supports all five claims it makes, but omits ten of fifteen expected facts. The reference deliberately includes errors to test the scorer. Totals sum numerators and denominators over finished cases. Lower contradiction and omission counts are better. A zero denominator means not applicable. Actions must match the expected next step and verification together. `empty` checks for a justified exclusion separately. **These checks cannot rank real reviewers.** New phrasing needs a label, and real claims and actions need a blinded human review.

Each [recording](../examples/evaluation/exports-v3.json) maps a case ID and strategy revision to SHA-256 digests of the input and each simulated call (instructions, input JSON and scripted reply, separated by NUL). Missing, mismatched or unused steps stop replay. To revise the fixtures, update the cases and revision, review the answer key separately and use `uv run --locked --offline python -m examples.evaluation.record` to print candidate digests for a new recording. Keep the previous recording and results.

### Compare fixed, staged and on-demand reading

```sh
uv run --locked --offline python -m examples.evaluation --readers --json readers.json
```

The [reader comparison](../examples/evaluation/readers.py) reuses the six cases, pinned prompt revision, scripted model profile, limits, disabled knowledge base, downstream replies and scoring above. Read the results in two steps:

1. **B versus A tests staging.** A replays the original fixed assessment, including deliberate mistakes. B reads the same bundle by component. The [script](../examples/evaluation/staged.py) records each outcome and updates one question across the policy, example configuration and test chapters. Production settings and test results remain unknown.
2. **C versus B tests delivery.** C runs the same script with a [bounded read callback](../examples/evaluation/interactive.py) instead of the bundle. When the example enables email, the script checks the README again. B already has it. C requests it twice, so the host records four deliveries but only three distinct lines. Only delivered evidence IDs can appear in the assessment.

All five finished cases tie between B and C. Both retain A's eleven supported facts and recover four more. The sixth case finishes the assessment but stops before observation, so it earns no report score. Coverage stays partial even when all available text was supplied. The JSON includes the synthetic excerpts, read attempts, delivered ranges, notes, exclusions, gaps and paired changes. `localSeconds` measures local preparation and replay after freezing the shared pool. It varies between runs.

B and C construct drafts directly in Python. Only A uses a simulated model call for assessment. No arm uses a live model. **The scores and timings do not establish a quality or cost advantage.** That requires a separately approved, blinded comparison. Hosted reviews still use the fixed strategy. For a new fixture revision, `python -m examples.evaluation.record --readers` prints candidate [recordings](../examples/evaluation/readers-v3.json) for B and C, including a digest of the ordered notes.

### Does a fresh evidence check add anything?

```sh
uv run --locked --offline python -m examples.evaluation --verification --json comparison.json --blind samples.json
```

Give judges only `samples.json`. It lists the retained statements, citations and labelled assumptions under randomized IDs. Keep `comparison.json` private: it links those IDs to methods, scores, verdicts and attempts. Both paths must be new. Omit both options for a terminal summary.

This [experiment](../examples/evaluation/verification.py) replays the original fixed reader in all three arms. It scores a separate list of statements without changing the reconciled reports, decisions or project settings.

| Arm | Per-case allowance | Extra work |
| --- | --- | --- |
| A: normal | 8,192 simulated tokens, 30 seconds | None |
| B: extended | 16,384 simulated tokens, 60 seconds | One self-review of the full draft and source bundle |
| C: independent | Same total as B, split equally | One [fresh request](../examples/evaluation/checks.py) per distinct claim, with only that claim's cited evidence and labelled assumptions |

The scripts use the same literal evidence rules, so a tie between B and C is expected. Both keep all eleven supported claims, refute one and hold three for insufficient or irrelevant evidence. Omissions rise from three to four: holding a statement with the wrong citation leaves the documented default out of the result. A separate check compares the assessment's qualifications with linked register entries and the summary. In `conflict` the summary omits both deployment and test uncertainty. A claim checker alone cannot flag those omissions.

The host counts each independent check once. A successful retry in `documented` adds an attempt. In `interrupted`, one check times out twice and two never start. All three remain incomplete. A and B skip independent checks entirely. The experiment counts one simulated token per four UTF-8 bytes of replay and check traffic, rounded up per case. Local p95 measures replay and checking, including interruptions. Provider usage, latency, cost and human review time remain unknown.

**Keep independent verification off.** These six scripted cases test the mechanics. The [blinded evaluation](10-operations-and-evaluation.md#a-paired-experiment) still needs separate approval, held-out cases and human judgments. Require fewer unsupported statements than B, no lost supported conclusions and a measured benefit that justifies the cost.

### Calibrate the evaluation judge

Before asking DeepSeek Flash to grade Sol's reports, check how it handles statements with known answers. Prepare a **private plan offline** with the development dependencies installed:

```sh
uv run --locked --offline python -m examples.evaluation.calibration --plan "$HOME/judge-v1.json"
```

The plan freezes eight synthetic controls, the rubric, output schema, expected answers and limits. It makes no requests. There are two cases per verdict: supported, contradicted, insufficient evidence and irrelevant citation. For example, the same claim about a disabled setting should get opposite verdicts for `include_email = false` and `include_email = true`.

**Only after approving the batch and charges**, run `LLM_PROVIDER=DEEPSEEK uv run --locked python -m examples.evaluation.calibration --approve "$HOME/judge-v1.json"` with the [DeepSeek settings](#choose-one-provider-for-all-five-stages) in the environment. This sends eight separate requests in random order, with no retries or Sol calls. Each allows 4,096 input tokens, 512 output tokens and 60 seconds. The $0.045 planning allowance prices every token at the peak Flash output rate. It is not a provider billing cap.

The [judge](../examples/evaluation/judge.py) sees only one statement, its cited text and labelled assumptions. Python checks the returned ID and exact quotation before Pydantic Evals compares the verdict with the private label. The runner refuses a changed plan or an existing `judge-v1.json.results.jsonl`. Keep both files private. Each result line records an attempt by sample digest, including usage when available. The last line summarizes the batch. A missing total means some usage or pricing was unavailable.

Any wrong or incomplete answer requires human review and gives a nonzero exit status. Inspect the explanations even if all eight match. This pilot cannot establish judge reliability on unseen cases and never enables a checker in hosted reviews.

### Compare two ways to check Sol's claims

Prepare the [verification pilot](../examples/evaluation/pilot.py) without credentials or network access:

```sh
uv run --locked --offline python -m examples.evaluation.pilot --plan "$HOME/paired-v1.json"
```

The private plan contains five new synthetic cases, prompts, input digests, output schemas, limits and a cost estimate. Each case includes a README, example settings and a test assertion. Production settings are unavailable. These cases are for the pilot only. Keep their families out of the held-out evaluation.

Sol writes one fixed V4 assessment per case. The baseline keeps all its strengths. Two more readings use the same prompt and allowance per strength, in random order:

- **Extended:** Sol sees the statement and citations alongside the entire draft and source bundle.
- **Independent:** Sol sees only that statement, its citations and labelled assumptions.

Both are fresh, stateless requests. Neither can rewrite the original statement. DeepSeek Flash judges each original statement once in shuffled order, including statements both methods dropped. It sees the isolated evidence without Sol's decisions or the method. The [scorer](../examples/evaluation/paired.py) applies that same label to all three methods. Compare unsupported statements retained **and** supported ones lost. Check disagreements by hand. This estimates the effect of context on claim checking. It cannot measure facts missing from the initial assessment or the quality of a finished report.

**Only after separately approving both providers and charges**, run `uv run --locked python -m examples.evaluation.pilot --approve "$HOME/paired-v1.json"`. The pilot requires both sets of [provider settings](#choose-one-provider-for-all-five-stages). The plan fixes their roles independently of the hosted worker's `LLM_PROVIDER`. It never changes that setting. Up to 55 Sol and 25 DeepSeek requests are possible, with no retries. The estimate assumes full allowances, default-tier Sol at the highest short-context input rate, and peak uncached Flash. It is not a billing cap.

The runner reserves `paired-v1.json.results/` before dispatch and refuses reuse. It records attempts, saves judge labels, then joins the private mapping in `private.json`. Keep the directory private. Missing or invalid calls, duplicate strengths, and drafts outside one to five strengths leave the whole case unscored. The summary separates shared draft costs, each method's additional cost and judging overhead. It includes incomplete cases in usage and per-call latency. Unknown totals stay `null`.

### Prepare the 30-case verification comparison

Keep the synthetic fixtures outside Git. Supply a JSON object with ten family names, each mapped to an array of three related cases. Each case maps three relative filenames to single lines of text (up to 256 characters per name or line). These are in-memory files. The runner adds an unavailable `production.toml` to each case. Include only evidence: keep expected answers and notes separate. Hold out entire families from calibration and tuning.

```sh
uv run --locked --offline python -m examples.evaluation.pilot \
  --held-out "$HOME/families.json" --plan "$HOME/held-out-v1.json"
```

Inspect the private plan before approving any charges. It freezes the family groups, evidence, prompts and limits. The comparison uses the same methods as the pilot, with up to 330 Sol calls and 150 Flash calls, no retries. **Only after separate approval**, repeat the command with `--approve` instead of `--plan`. Keep `--held-out` and both paths unchanged. Omitting the fixtures selects the pilot and cannot authorize the larger batch.

Read `families` alongside `summary` in the private results. Three variants of one project are related, so check which families gained or lost supported statements. Inspect disagreements and statements that mix a supported fact with an unsupported interpretation. The blinded judge measures support from the cited excerpts only. It cannot tell whether an uncited file changes the conclusion.

### Compare how Sol reads the same 30 cases

The [reader experiment](../examples/evaluation/live_readers.py) makes three fresh assessments per case with verification off. It reuses the synthetic families as a repeat benchmark. It does not read a repository or generate a finished report.

| Method | What Sol sees | What to compare |
| --- | --- | --- |
| Fixed | All three excerpts in one request | Baseline |
| Staged | All three excerpts for two rounds of notes and the final assessment | Does staging help with the same evidence? |
| On demand | The first excerpt and a file list. Each note requests one approved file. The final assessment sees all excerpts delivered so far. | Does choosing what to read help compared with staging alone? |

Each method gets up to 24,576 input tokens, 4,096 output tokens and 180 seconds of model time per case, including notes. A repeat selection uses a turn. Only delivered evidence can support a citation.

In a private directory, save the verification fixtures as `cases.json`. In `spot-checks.json` set `manifestSha256` to the SHA-256 of the exact held-out **verification plan file**, `scope` to a description of the reference set and `cases` to an object mapping every case ID in that plan to one predetermined point to look for. Freeze these references before inspecting model outputs. Neither the references nor the scope go to Sol.

```sh
uv run --locked --offline python -m examples.evaluation.live_readers \
  --fixtures "$HOME/benchmark" --plan "$HOME/readers-v1.json"
```

**Only after approving this plan and both providers' charges**, replace `--plan` with `--approve` and keep both paths unchanged. The runner checks the plan byte for byte, requires both sets of [provider settings](#choose-one-provider-for-all-five-stages) and reserves `readers-v1.json.results/` once. It allows up to 210 Sol and 810 Flash requests without retries. The full-allowance estimate assumes default-tier pricing and is not a billing cap. Keep the plan, attempts, labels and `private.json` outside Git.

DeepSeek Flash judges each strength against its citations. In a separate request it looks for the reference point across the anonymous strengths, concerns and limitations. Direct and partial matches require exact quotations. A missed point needs no quotation. Inspect disputed labels and omissions by hand: the recognition rubric has not been calibrated, and one point cannot measure overall completeness.

Read `staging` (fixed to staged) and `onDemand` (staged to on demand) for changes in recognition on matched cases. Check the individual families too. `distinctLines` counts unique excerpts per case, while `lineDeliveries` counts them again on each request. Invalid drafts, duplicate claims, more than eight strengths or a missing judgment exclude the case from all three scores and produce a nonzero exit. Usage still includes all attempts, with judge costs separate.

### Compare three complete Sol reports with manual OpenCode

The [gateway pilot](../examples/evaluation/gateway.py) compares existing defensive controls at [one omlx-gateway commit](https://github.com/st3fan/omlx-gateway/tree/15392743e577298bfee8a47f785a8095bd0e44bb). It never runs project code, starts a hosted scan or contacts a judge. Keep the entire batch outside Git. Before generating any reports, write a private `reference.md` with known behaviors, supporting lines, relationships, omissions and deployment uncertainties. Save the [pinned original prompt](https://raw.githubusercontent.com/st3fan/local-ai-code-review-results/498377af4798a6e926aa5fb108fd5bed5c2db2e1/REVIEW_PROMPT_V4.md) unchanged as `v4.md`.

Use a trusted OpenCode executable (tested with 1.19.6). Planning reads public GitHub files and checks local model resolution and permissions with a placeholder key. It does not test API access or incur inference charges. `--check` needs no network. Use a new directory for each plan and the printed digest for `SHA256`.

```sh
batch="$HOME/gateway-v1"
uv run --locked python -m examples.evaluation.gateway "$batch" --plan \
  "$(command -v opencode)" "$HOME/v4.md" "$HOME/reference.md"
uv run --locked --offline python -m examples.evaluation.gateway "$batch" --check SHA256
```

Inspect `plan.json` and agree on the different allowances **before either live step**. All three product readers get the same five Sol stages (262,144 input allowance, 8,192 output tokens per stage) and 30 minutes each. The input check conservatively counts serialized bytes plus headroom. Fixed takes the whole snapshot. Staged adds four component notes. On demand adds up to four file selections and four notes, counting revisits. Only files actually selected reach synthesis and later stages. Notes are leads, never citations. The estimate assumes full allowances at default-tier rates, not an invoice or billing cap.

1. After separate approval, configure [OpenAI](#choose-one-provider-for-all-five-stages) and run `uv run --locked python -m examples.evaluation.gateway "$batch" --approve SHA256` once. The runner randomizes order and saves individual attempts and reports under `product/`. An interruption leaves the directory reserved. No retries or replacements.
2. Give the operator **only `opencode.zip`**. Follow [START-HERE.md](../examples/evaluation/opencode.md) in a fresh session. The handoff includes the approved text, original V4 prompt with read-only output instructions, configuration and session template. OpenCode controls its own request count. Its authoring process, context management and Markdown can differ even with the same model. Record unknown costs as unknown. Keep `report.md` and `session.json` in a private return folder.

```sh
uv run --locked --offline python -m examples.evaluation.gateway "$batch" --compare "$HOME/returned"
# After the maintainer downloads a preference or tie from compare.html:
uv run --locked --offline python -m examples.evaluation.gateway "$batch" --reveal "$HOME/Downloads/preference.json"
```

Share only `compare.html` with the maintainer. Check it for identifying prose first. Native formatting and participation in the manual run can give away the author. The importer checks document presence, declared counts and read bounds, not the truth of manual citations. Verify those against the pin. A complete report can describe gaps in coverage. Missing or interrupted reports cannot be scored.

After recording the vote, use `private.json` for method names, coverage and cost. Compare the three readers first. Trace differences back to the assessment and notes in the JSONL logs and check the private reference. If on-demand read everything, it did not demonstrate selective reading. Report the four-way preference separately: OpenCode changes more than how the model reads. One pilot does not change the default.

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

**Back up `review_inputs` and `review_input_files` with their runs.** A register can embed its original source or link to an immutable input with `content.inputRef`. The link identifies the run, storage version and SHA-256 of the original `ReviewInput` JSON. Earlier file-backed engines save the input header and files in the assessment transaction. Readers restore the full input from MongoDB, verify the receipts and hash all 15 expanded documents. Missing or altered evidence fails validation. There is no GitHub fallback or migration of older reports.

**For V5, include `hosted_runs` and `review_turns` in the [project history backup](11-decisions-and-delivery-plan.md#g11-review-history-and-backups).** Each accepted reader turn saves original text and receipts together. The final reader transaction seals the input on the run. Assessment links that same input without rewriting the files. The worker commits each accepted edit with its attempt and progress. Keep this history for the project's lifetime, separately from diagnostics, scratch and source workspaces.

Each file document belongs to one run, repository ID and path. It includes uncited and overlapping ranges. To locate a saved original, query `review_input_files` by `_id.runId` and `excerpts.id` with the projection `{"excerpts.$": 1}`. The unique index locates the file and MongoDB returns only its key and the matching excerpt. A file larger than one BSON document uses numbered parts split between complete excerpts. File count alone says nothing about coverage.

For verified local inspection, use [load_receipts](../backend/codesec/review_inputs.py) with the run reference, frozen plan and saved `hosted_runs.session` if V5 stopped before sealing. The result is an incomplete set of originals. After sealing, use `load_input` with `hosted_runs.inputRef`, even if the assessment has no saved documents. Neither read requires GitHub, a model or a retained checkout. Neither authorizes a retry. A published JSON export includes skipped originals as well as citations.

From assessment onward, a `full-2` worker checkpoint carries the same `inputRef` as the register. If the worker stops after recording the assessment reply but before saving its documents, the replacement replays the accepted turns against the public pins and checks the input digest before retrying just the save. Once the register is linked, subsequent stages and CWE classification require the stored evidence. Opening a published report needs only MongoDB.

Upgrade workers and readers before accepting `full-2` runs. To roll back, stop new approvals and keep compatible workers for accepted runs and compatible readers for stored reports. Fixed V4, Conversational V1 and earlier V2 runs need no conversion.

To run the same stages durably, start the [local services](#local-development) and the scripted worker in one terminal:

```sh
docker compose up -d --wait mongo temporal
uv run --locked python -m examples.temporal_scan worker
```

In a second terminal, submit a scan with the [Python client](../examples/temporal_scan.py):

```sh
uv run --locked python -m examples.temporal_scan submit
```

The client passes a [typed request](../backend/codesec/fixtures.py) for `demo/orders` and a full scan to `submit(client, request)`. The worker accepts only `fixture` and `scripted`. Changing the repository metadata does not change the synthetic evidence. Pydantic AI's `TemporalDurability` runs each scripted model request in an Activity. The worker never fetches the repository or contacts a model provider. Temporal history includes the synthetic inputs and responses.

Each submission gets a new `review:<runId>` Workflow ID, printed to stderr. The [Workflow](../backend/codesec/workflow.py) returns only `{"runId":"…"}` on stdout. Use that ID with `uv run --locked python -m examples.mongo_scan --review --read RUN_ID` to inspect the report, even after stopping the worker and Temporal.

The [Activities](../backend/codesec/activities.py) save each output before returning its reference. A replacement worker can retry an unacknowledged write without duplicating it. An interruption before publication leaves a started scan `failed` and an unstarted scan `skipped`. MongoDB keeps committed links and Temporal retains the cancellation or failure status. Already terminal scans stay unchanged.

**Complete** means the review finished and published a validated report with evidence for at least one chapter. Zero observations is valid. If no chapter has evidence, the scan fails even if it saved a report. Check the summary and Progress for unread paths and unassessed chapters. Completion alone cannot establish a fix or qualify a scan as a full-coverage baseline.

Historical API responses and JSON exports keep their original `partial` values. Run history shows **Complete** when the scan links to `13-validation`, which MongoDB commits together with the report manifest. Otherwise it shows **Failed**. Opening the report still verifies the original hashes, coverage, validation checks and stored outcome. No migration is needed.

With both services running, `uv run --locked pytest integration/test_workflow.py` starts isolated workers. The recovery test kills a worker after the assessment commits, waits for Temporal to retry and compares the recovered report with a direct run.

## Check live OpenAI and DeepSeek contracts

**This command makes paid requests.** Set `LLM_API_KEY_OPENAI` for Sol, `LLM_API_KEY_DEEPSEEK` for Flash, or both in the local environment. Run both checks with:

```sh
uv run --locked python -m examples.provider_contracts
```

Append `--provider openai` or `--provider deepseek` to select one. The command checks the approved model ID, endpoint and key variable using [models.json](../backend/codesec/models.json) for DeepSeek and the [standalone contract configuration](../examples/provider_contracts.py) for OpenAI. It ignores `LLM_PROVIDER`, legacy model and URL settings, and unsuffixed credentials. It needs no running services, GitHub access or project files. Each of the five fixed V4 stages gets [synthetic evidence and scripted inputs](../backend/codesec/scripted.py), independent of earlier live replies. Each request allows 32,000 input tokens, 4,096 output tokens and 90 seconds, with no retries or corrections.

GitHub Actions runs separate jobs on pull requests and pushes to `main`. Set either or both keys as repository Actions secrets with the same names. Only the corresponding live step receives each key. A missing, blank or withheld key produces a `SKIP` notice without contacting that provider. Only enable secrets for trusted branches. Routine pytest and integration tests stay offline with respect to model providers. To test this command with simulated responses, run `uv run --locked pytest integration/test_hosted.py -k provider_contracts`.

Each line reports the stage, HTTP status, schema and application checks, token usage and elapsed seconds. `PASS` means the reply matched the exact schema sent by the SDK and passed stage validation. A warning names a known review rule that rejected a schema-valid reply, such as a repeated ID. `FAIL` stops that provider and makes the command exit nonzero. Check the catalog and credentials for configuration or authentication errors. A protocol, schema or unexpected validation failure needs investigation. Neither failure nor warning triggers a fallback.

## Check the hosted runner without sending data

Run `uv run --locked pytest integration/test_hosted.py` with MongoDB and Temporal running. The tests exercise the installed provider adapters and SDKs with simulated GitHub and model responses. They need no real keys. They reopen all 15 records through the API, replace a worker after an unacknowledged assessment and check what remains after a refusal or cancellation.

The paid checks above skip reading and use just one observation. For the shared Conversational scenarios, run:

```sh
uv run --locked pytest integration/test_hosted.py -k 'conversational_grouping or combined_project_report or reader_corrects_finishing_without_source_evidence or reader_provider_failure or v2 or manual_run_freezes_latest'
```

These tests use every supported static model in the default catalog and one simulated Homelab model. They check single-repository and repository-qualified turns, evidence from two repositories, restart, grouping and publication. A first-pass reply and a reply that needs correction must produce the same groups with different request counts. Refusals, missing usage and timeouts must stop without resending the request. This checks how the worker handles replies, not how often a live model will produce a valid one.

New manual API requests that omit `engine` use [Conversational V5](#conversational-v5) (`conversation-v4-v5`). Conversational V1–V4 are deprecated. For compatibility, clients can still send `conversation-v4-v4` for V4, `conversation-v4-v3` for V3, `conversation-v4-v2` for V2, `conversation-v4` for V1 or `fixed-v4` for Fixed V4. A retry with the same `Idempotency-Key` uses the default that applied when the server accepted the request. A saved plan without an engine still means the original five-stage Fixed V4 sequence.

`whole_repository_plan` freezes the selected engine's ID, build, contract revision and ordered steps independently of the model. The server supplies the full route and the V2 reading policy. Workers check both against installed code before inference. The two-step fixture is installed only by the tests.

Upgrade workers and readers before submitting pinned plans. Keep the original builds installed until queued jobs, retries and in-flight work have drained. To roll back, stop new submissions first, finish pinned jobs with compatible workers and retain a reader that understands their plans. Never rewrite a saved job to select a different build. The worker saves usage and the checkpoint together. Redelivery reuses saved proposals; an unanswered request still consumes its reservation.

The [original pins](../backend/codesec/projects.py) keep command-line examples, evaluations and historical ownership independent of current project settings:

- [st3fan/hello-web at 8882f74](https://github.com/st3fan/hello-web/tree/8882f748f98dc126e0edcb43728b332f2d532358)
- [st3fan/omlx-gateway at 1539274](https://github.com/st3fan/omlx-gateway/tree/15392743e577298bfee8a47f785a8095bd0e44bb)
- [st3fan/eero-mcp at a0e314f](https://github.com/st3fan/eero-mcp/tree/a0e314fd758ff823a4a43ab64450a9eb34301b76)
- [st3fan/SoloID at b1c24f2](https://github.com/st3fan/SoloID/tree/b1c24f2d7c869aebbcd98fc16f8f2efa1560d2d8) (project ID `soloid`)
- [WebGoat/WebGoat at 06a8609](https://github.com/WebGoat/WebGoat/tree/06a8609b3bc8c2a1fb302e9534fc5de5f14288e9) (project ID `webgoat`)
- [juice-shop/juice-shop at 2ce4a9b](https://github.com/juice-shop/juice-shop/tree/2ce4a9b3f6eabb27affe2cdb80cee71958142ac2) (project ID `juice-shop`)

**Listing a project does not enable hosted inference.** Each project has its own run history. The `demo/orders` fixture remains available to scripted examples and tests only. Its saved runs do not appear in the reader.

A hosted entry requires a public repository pin, exact inclusive line ranges, provider, model and an explicit choice of `"development"` or a `Budget`. Missing or null budgets are invalid. Review the excerpts for sensitive content before approving them. Each fixed V4 stage rechecks the pin and sends the chosen paths, line numbers and text, the gap count, knowledge base status and relevant prior proposals. The [optional reading phase](#how-the-optional-reading-phase-works) also sends eligible paths, search locations and earlier turns to the approved provider. The host keeps the raw inventory, read log and run ID local.

### Choose one provider for all five stages

These settings apply to command-line plans and evaluations. [UI runs use the catalog](#configure-providers-and-models). Finish existing manual runs on their original workers before upgrading to the per-database manual queue.

Set `LLM_PROVIDER` to `OPENAI` (the default) or `DEEPSEEK` before planning. Use the same selection for the submitter and worker. Both sets of variables can coexist. The worker checks the selected model and base URL against the values below and uses only the matching secret. It never falls back to `LLM_API_KEY`, an SDK key or another provider.

| Setting | `OPENAI` | `DEEPSEEK` |
| --- | --- | --- |
| Model | `LLM_MODEL_OPENAI=gpt-6.2-sol` | `LLM_MODEL_DEEPSEEK=deepseek-flash` |
| Base URL | `LLM_BASE_URL_OPENAI=https://api.openai.com/v1` | `LLM_BASE_URL_DEEPSEEK=https://api.deepseek.com` |
| Worker secret | `LLM_API_KEY_OPENAI` | `LLM_API_KEY_DEEPSEEK` |
| Plan protocol | `responses-strict` | `beta-strict` |
| Temporal queue | `codesec-hosted-v4-sol` | `codesec-hosted-v4-strict` |

Both capped and development plans pin the provider, model and protocol. For manual excerpts, set all three explicitly using the lowercase provider name. Changing `LLM_PROVIDER` requires a new approval before sending the same evidence elsewhere. Run the original worker selection to finish pending jobs. Older DeepSeek Responses jobs still require their original worker on `codesec-hosted-v4`. Saved reports remain readable without either key.

### Plan a whole-repository review

Generate the plan from a pinned snapshot instead of hand-picking excerpts. This example reads public GitHub files and prints the inventory and proposed plan locally. It does not register a project or contact a model provider.

```sh
uv run --locked python - <<'PY'
import asyncio
from codesec.inventory import inventory
from codesec.projects import OMLX_GATEWAY, whole_repository_plan
from codesec.snapshot import snapshot

tree = asyncio.run(snapshot(OMLX_GATEWAY.repository.name, OMLX_GATEWAY, complete=True))
plan = whole_repository_plan(tree, budget="development")
print(inventory(tree).model_dump_json(indent=2))
print(plan.model_dump_json(indent=2))
PY
```

The default V2 plan requires a complete snapshot. For Fixed V4 or V1, omit `complete=True` and pass the [explicit engine route](#how-the-optional-reading-phase-works) to `whole_repository_plan`.

To narrow the selection, pass `rules=FileRules(include=("src/**",), exclude=("src/generated/**",))` to `snapshot` using [FileRules](../backend/codesec/file_rules.py). The plan saves the rules, the filtered count and one complete range per nonblank eligible file, sorted by path. Its digest covers the rules, selection policy, blob IDs, exclusions and gaps. Changing rules requires a new approval even when the selected paths stay the same.

Inspect the content and approve the exact plan before adding it to `HOSTED` in the worker and submitter. Each attempt rebuilds the plan with the saved rules and stops if it differs. Empty and whitespace-only files cannot supply evidence and appear as gaps. Excluded media does not count as a coverage gap.

Whole-repository reads use the approved file and line counts instead of the interactive reader limits. Manual excerpt plans keep their original limits. Neither mode samples or truncates approved evidence.

**Development reviews have no application spending ceiling, shared request quota or overall deadline.** Each stage can request up to three corrections independently. New V2 runs apply this allowance per reading and assessment turn. The engine's context and storage bounds and the provider's context, output and rate limits still apply. A refusal or incomplete response stops the review. Source reads, HTTP calls and Temporal Activities still have timeouts.

For a capped review, import `Budget` from `codesec.projects` and pass `budget=Budget(requests=10, input_tokens=262144, output_tokens=8192, seconds=600)` instead. This allows ten requests in ten minutes. V2 needs at least eight: one reading batch, reconsideration, finish and five V4 calls. Each extra batch, recall or correction consumes another request. If the budget cannot cover the full pass, V2 stops without switching engines or publishing a sample. The adapter conservatively counts each serialized request byte as one input token plus 1,024 for framing, including the schema and prior stage context. The token limits apply to each request.

To add a dollar ceiling to a `Budget`, supply `max_microusd` (100,000 means $0.10) and set `nanodollars_per_token` at or above the higher input or output rate (1,000 means $1 per million tokens). The app rejects plans whose worst-case estimate exceeds that ceiling. Provider billing depends on actual prices and usage.

### Run an approved hosted review

The [Sol adapter](../backend/codesec/sol.py) uses Pydantic AI's `NativeOutput` with strict Structured Outputs at `https://api.openai.com/v1/responses`. It sets `store=false`, sends no tools and starts each request without a previous response ID. The response's output token total already includes reasoning tokens. The worker counts this total once against the output limit and records it as completion tokens.

The [DeepSeek adapter](../backend/codesec/deepseek.py) uses Pydantic AI's `ToolOutput` on [DeepSeek's strict beta endpoint](https://api-docs.deepseek.com/guides/tool_calls#strict-mode-beta). The worker appends `/beta/chat/completions` to the approved origin. It disables thinking and parallel calls and requires one named output per response. The arguments are data only. No functions run, and the adapter never falls back to text, the Responses API or another model.

In V1 and V2, DeepSeek can still propose several actions in one [reading turn](#how-the-optional-reading-phase-works). If the reply is complete, every call is well formed and usage is within budget, the worker discards all the actions and records the usage. It asks for a single replacement from the same checkpoint if a correction remains. Multiple calls in report stages stop that stage. V3 through V5 use a [separate tool adapter](../backend/codesec/tool_provider.py) that accepts batches while reading.

**V5 disables parallel calls for all five stages after reading.** Each turn asks for one tool call. During [assessment](#conversational-v5) the model chooses which originals to open and reviews the notebook. The worker pages through each selection. In the four later stages the worker assigns the batch and chooses the pages. The model returns edits and a finish flag, with an optional focused lookup. The worker checks references locally rather than enumerating every ID in the schema.

If a complete reply reports usage and contains several well-formed calls to the expected tool, the worker records the usage and rejects the whole reply as `multiple_calls`. It saves no edits and gives no delivery credit. It requests one replacement from the last checkpoint, subject to the same three corrections per turn. A malformed batch, refusal or missing usage stops the run. V5 also stops after six consecutive turns without progress.

Each fixed stage lists the IDs the model can reference: evidence for assessment, register entries for observation, observations for classification and consolidation, and only canonical observations for reporting. Python still rejects inconsistent proposals. For example, a strict tool can return the same allowed evidence ID twice.

Classification and consolidation use the observations, register and cited excerpts without repeating chapter prose. Reporting gets the chapters back to summarize strengths and gaps. Consolidation and reporting receive the structured ratings without the earlier model’s rationale. MongoDB keeps the full records.

Only after outbound approval, supply the selected provider's secret to the worker or direct process. The UI and submitter need no credential. Choose **one** path, replacing `PROJECT` with the configured ID. Each submission starts a separate, potentially billable run.

- Direct: `uv run --locked python -m examples.hosted direct PROJECT`.
- Temporal: start `uv run --locked python -m examples.hosted worker`, then run `uv run --locked python -m examples.hosted submit PROJECT` in another terminal.

Both return a scan reference. The [hosted runner](../backend/codesec/hosted.py) records attempts in MongoDB before inference. A lost response leaves usage unknown. Development runs stop rather than repeat an unconfirmed call. A worker restart preserves the correction count, and a saved checkpoint can finish publication without another model call. Temporal Activities keep source text and model results out of workflow history.

**Development calls allow at most three HTTP attempts per request.** Every provider can retry an explicit HTTP 5xx. Kimi can also retry HTTP 429 when [the error type](https://platform.kimi.ai/docs/api/errors) is `rate_limit_reached_error` or `engine_overloaded_error`. The worker stops on insufficient quota (`exceeded_current_quota_error`) or an unrecognized 429. Reducing concurrency can help with simultaneous requests, but it does not limit tokens or requests per minute.

The worker waits 2 seconds before the second attempt and 4 before the third, even when the status changes. For a retryable Kimi 429, a longer `Retry-After` in seconds or an HTTP date takes precedence. A missing, invalid or past value leaves the backoff in place. If the wait cannot fit before the request deadline, the worker stops with the 429 instead of retrying early.

Retries keep the same request, provider slot and deadlines. Capped budgets and optional fix rechecks allow a single dispatch. Timeouts, connection failures, interrupted streams and cancellation never trigger a retry. A server error can follow upstream processing, so a retry can duplicate work and charges.

After a failure or retry, each saved attempt can include `httpAttempts`: at most three status codes, elapsed milliseconds through response headers, and sanitized Cloudflare Ray/request IDs. Unknown status and usage stay unknown. Cost attempt totals count these HTTP dispatches; token totals include only validated usage returned by the provider. No gateway bodies or arbitrary response headers are retained.

Sol allows five minutes per request, with 60 seconds each for connecting, writing and waiting for a connection. Temporal allows 30 minutes per Sol Activity, including source checks and corrections. DeepSeek keeps its 60-second HTTP timeouts and three-minute Activity limit. A shorter review deadline always wins. If a provider request times out, the runner reports `Provider request timed out`, keeps the last checkpoint and stops without requesting a correction.

**Only capped runs reserve requests for later stages.** Five Fixed V4 requests leave no room for corrections. With six requests, the runner can ask for one replacement across the whole run. Even with more spare requests, it allows only one correction per stage, or per reading and assessment turn in new V2 runs. Corrections share the original budget and deadline.

When a proposal fails validation, the runner saves the stage and a rule code such as `unknown_evidence` or `missing_limitation`. Rejected text stays out of the review and subsequent prompts. For a correction, the runner rechecks approval and the public source, then sends the same model the approved input and a fixed explanation of the rule. The replacement must pass the same checks. Refusals, transport failures, token limits and invalid checkpoints never trigger corrections.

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
