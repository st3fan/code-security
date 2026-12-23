# ![Code Security](docs/images/code-security.webp)

Code Security is an open-source experiment in AI-powered security code reviews using both frontier and open-weight models.

## Give it a try

From the repository root, start MongoDB and Temporal with Docker Compose, then launch the review UI with [uv](https://docs.astral.sh/uv/getting-started/installation/):

```sh
docker compose up -d --wait
uv run --locked uvicorn codesec.api:app --host 127.0.0.1 --port 8080
```

Open [Code Security](http://127.0.0.1:8080/). The UI starts in read-only mode. It won’t run a review or call a model.

See the [full guide](docs/guide.md) to configure models and run your first review.
