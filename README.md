# ![Code Security](docs/images/code-security.webp)

Code Security is an open-source experiment in AI-powered security code reviews using frontier and open-weight models. Run it on a trusted machine: everyone with access has full permissions.

## Running with Docker Compose (Building)

From a checkout on Apple Silicon macOS or x86-64 Linux:

```sh
docker compose up --build -d --wait
```

Open [Code Security](http://127.0.0.1:8080/). No API key is needed to browse.

## Running with Docker Compose (Released Images)

On x86-64 Linux, start in an empty directory. This requires a [published image](https://github.com/st3fan/code-security/releases).

```sh
curl -fsSL https://raw.githubusercontent.com/st3fan/code-security/main/compose.release.yaml -o compose.yaml
docker compose up -d --wait
```

Open [Code Security](http://127.0.0.1:8080/). See the [guide](docs/guide.md#docker-compose) for `.env`, your first review and troubleshooting.
