# code-security
Code Security Experiment

See the [design index](docs/README.md) for the full v1 design and [TECHNOLOGY.md](TECHNOLOGY.md) for the current MVP.

Each repository review produces [13 standard documents](docs/12-standard-review-documents.md), including an executive summary and a prioritized set of recommendations. Follow each decision back to the assessment and the evidence at the reviewed commit.

## Run a scan step offline

Install [uv](https://docs.astral.sh/uv/getting-started/installation/) and run these commands from the checkout. The first command installs Python 3.15 and the locked dependencies. The [example](examples/scan.py) uses synthetic data. It never fetches a repository, runs a model or writes to storage.

```sh
uv sync --locked
uv run --locked python -c 'from examples.scan import inventory; print(inventory("example", "D-1", ("orders.py", "README.md")).model_dump_json())'
```

The inventory step returns its document reference and sorted paths. To compose the steps, run:

```sh
uv run --locked python -m examples.scan
```

The example links the inventory and an empty observation register to an in-memory scan. It prints only `{"runId":"example"}`. No database record survives the example. See the [scan functions](backend/codesec/domain.py) and [offline tests](tests/test_scan.py) for lifecycle and retry behaviour.

## Local development

From the checkout, start the two backing services with Docker and the Compose plugin. [Compose](compose.yaml) starts MongoDB and the Temporal development server, including Temporal's own UI. The Code Security worker, API and review UI are still in design.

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
