# ![Code Security](docs/images/code-security.webp)

Code Security is an open-source experiment in AI-powered security code reviews using frontier and open-weight models. Run it on a trusted machine: everyone with access has full permissions.

Copy [`.env.example`](.env.example) to `.env` beside `compose.yaml` before starting. Keep `CODESEC_EXAMPLE_PROJECTS=1` for two example projects or set it to `0` to start empty.

To run reviews, uncomment `LLM_API_KEY_KIMI` or `LLM_API_KEY_DEEPSEEK` and replace the placeholder with your API key. On first startup, a Kimi key selects `kimi-k3.2-flash` and a DeepSeek key selects `deepseek-flash`. Kimi wins if both are set.

For XAI, set `LLM_API_KEY_XAI` and select `grok-4.7` under **Global settings → Models**. The key alone never selects XAI. See the [provider guide](docs/guide.md#configure-providers-and-models) for existing installations.

## Running with Docker Compose (Building)

From a checkout on Apple Silicon macOS or x86-64 Linux:

```sh
./scripts/develop.sh
```

Follow the logs in your terminal. Press Ctrl+C to stop the stack and keep your data. To **delete all local review history, settings, workflow state and workspaces** before starting, run `./scripts/develop.sh --clean`.

To run in the background instead:

```sh
docker compose up --build -d --wait
```

Open [Code Security](http://127.0.0.1:8080/).

## Running with Docker Compose (Released Images)

On x86-64 Linux, start in an empty directory. This requires a [published image](https://github.com/st3fan/code-security/releases).

```sh
curl -fsSL https://raw.githubusercontent.com/st3fan/code-security/main/compose.release.yaml -o compose.yaml
docker compose up -d --wait
```

Open [Code Security](http://127.0.0.1:8080/). See the [guide](docs/guide.md#docker-compose) for `.env`, your first review and troubleshooting.
