# code-security
Code Security Experiment

See the [design index](docs/README.md) for the full v1 design and [TECHNOLOGY.md](TECHNOLOGY.md) for the current MVP.

Each repository review produces [13 standard documents](docs/12-standard-review-documents.md), including an executive summary and a prioritized set of recommendations. Follow each decision back to the assessment and the evidence at the reviewed commit.

## Run a scan step offline

Install [uv](https://docs.astral.sh/uv/getting-started/installation/) and run these commands from the checkout. The first command installs Python 3.15 and the locked dependencies. The [example](examples/scan.py) uses synthetic data. It never fetches a repository, runs a model or writes to storage.

```sh
uv sync --locked
uv run --locked python -c 'from codesec.fixtures import inventory; print(inventory("example", "D-1", ("orders.py", "README.md")).model_dump_json())'
```

The inventory step returns its document reference and sorted paths. To compose the steps, run:

```sh
uv run --locked python -m examples.scan
```

The example links the inventory and an empty observation register to an in-memory scan. It prints only `{"runId":"example"}`. No database record survives the example. See the [scan functions](backend/codesec/domain.py) and [offline tests](tests/test_scan.py) for lifecycle and retry behaviour.

## Run one scripted review stage

The [assessment example](examples/review.py) reads two synthetic excerpts: an export policy and a checklist. Run it after `uv sync --locked`:

```sh
uv run --locked python -m examples.review
```

The JSON includes the original evidence, seven assessment sections and a register entry linking the policy to a missing check. Unassessed sections explain what was missing. The response is scripted, so the example tests the handoff without evaluating a model or inspecting a repository.

The [V4 stage functions](backend/codesec/stages.py) accept a typed input and an explicit Pydantic AI `TestModel` or `FunctionModel`. Each makes one request without tools or chat history. Inputs over 64 KiB fail rather than lose evidence. To resume, load the previous JSON with its [record type](backend/codesec/review.py), for example `Assessment.model_validate_json(data)`, and pass the result to `observe`.

`classify` rates each observation. `consolidate` sees all ratings and proposes groups and duplicate links. `report` receives only canonical items, retaining register links from duplicates. The [offline tests](tests/test_stages.py) run all five stages. These proposals are separate from the Temporal fixture below. They do not publish a validated report.

## Save a synthetic scan and follow its links

The [MongoDB example](examples/mongo_scan.py) calls the [async storage functions](backend/codesec/storage.py) directly. Start only MongoDB, then write a new scan to the local `codesec_example` database. No Temporal worker or model is needed.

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

## Run the same fixture through Temporal

Start the [local services](#local-development) and the scripted worker in one terminal:

```sh
docker compose up -d --wait
uv run --locked python -m examples.temporal_scan worker
```

In a second terminal, submit a scan with the [Python client](examples/temporal_scan.py):

```sh
uv run --locked python -m examples.temporal_scan submit
```

The client passes a [typed request](backend/codesec/fixtures.py) for `demo/orders` and a full scan to `submit(client, request)`. You can pass another `ScanRequest` with a repository name, pinned commit and scope. The worker only accepts provider `fixture` and model `scripted`. It always produces the same synthetic inventory and empty register. It never reads the repository or calls a model.

Each submission gets a new `review:<runId>` Workflow ID, printed to stderr. The [Workflow](backend/codesec/workflow.py) returns only `{"runId":"…"}` on stdout. Use that ID with `uv run --locked python -m examples.mongo_scan --read RUN_ID` to inspect the scan and its outputs, even after stopping the worker and Temporal.

The [Activities](backend/codesec/activities.py) save each output before returning its reference. A replacement worker can retry an unacknowledged write without duplicating it. On cancellation or failure, MongoDB keeps committed links. A running scan ends `partial` with saved output or `failed` without it. Temporal retains the cancellation or failure status. Already terminal scans stay unchanged.

With both services running, `uv run --locked pytest integration/test_workflow.py` starts isolated workers. The recovery test kills a worker after the inventory commits and waits for Temporal to retry, which takes about 40 seconds.

## Local development

From the checkout, start the two backing services with Docker and the Compose plugin. [Compose](compose.yaml) starts MongoDB and the Temporal development server, including Temporal's own UI. Run the fixture worker separately. The API and review UI are still in design.

```sh
docker compose up -d --wait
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
