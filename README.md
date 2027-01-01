# ![Code Security](docs/images/code-security.webp)

Code Security is an open-source experiment in AI-powered security code reviews using frontier and open-weight models. Run it on a trusted machine: everyone with access has full permissions.

**This checkout runs only [Conversational V5](docs/guide.md#conversational-v5). Start with fresh MongoDB and Temporal state.** To keep an earlier installation, leave its volumes intact and use a different [Compose project](docs/guide.md#docker-compose). There is no migration or replay of earlier installations.

Copy [`.env.example`](.env.example) to `.env` beside `compose.yaml` before starting. Keep `CODESEC_EXAMPLE_PROJECTS=1` for two example projects or set it to `0` to start empty.

To run reviews, uncomment `LLM_API_KEY_KIMI`, `LLM_API_KEY_DEEPSEEK` or `LLM_API_KEY_XAI` and replace the placeholder with your API key. On first startup, Compose selects the first configured provider in this order: Kimi (`kimi-k3.2-flash`), DeepSeek (`deepseek-flash`), XAI (`grok-4.7`). See the [provider guide](docs/guide.md#configure-providers-and-models) to change that selection.

If you save a [private threat model](docs/guide.md#use-a-private-threat-model) for a project, the selected review model automatically receives it when there are observations to assess.

## Running with Docker Compose (Building)

From a checkout on Apple Silicon macOS or x86-64 Linux:

```sh
./scripts/develop.sh
```

Follow the logs in your terminal. Press Ctrl+C to stop the stack and keep your data. To **delete all local review history, settings, workflow state and workspaces** before starting, run `./scripts/develop.sh --clean`.

To run in the background instead:

```sh
CODESEC_REVISION=$(git describe --tags --always --long --abbrev=40 --match 'v[0-9]*') docker compose up --build -d --wait
```

Open [Code Security](http://127.0.0.1:8080/).

## Running with Docker Compose (Released Images)

On x86-64 Linux, start in an empty directory. This requires a [published image](https://github.com/st3fan/code-security/releases).

```sh
curl -fsSL https://raw.githubusercontent.com/st3fan/code-security/main/compose.release.yaml -o compose.yaml
docker compose up -d --wait
```

Open [Code Security](http://127.0.0.1:8080/). See the [guide](docs/guide.md#docker-compose) for `.env`, your first review and troubleshooting.

Maintainers: [release from a tested commit on main](VERSIONS.md).
