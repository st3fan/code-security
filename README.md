# ![Code Security](docs/images/code-security.webp)

Code Security is an open-source experiment in AI-powered security code reviews using both frontier and open-weight models.

## Give it a try

From the repository root, run:

```sh
docker compose up --build -d --wait
```

Open [Code Security](http://127.0.0.1:8080/). The UI starts read-only, with no API keys required. **Awaiting first scan** means there are no saved reviews yet.

Stop the stack with `docker compose down`. Docker keeps your data in volumes. See the [full guide](docs/guide.md#queue-a-one-off-review-during-development) to run your first review.
