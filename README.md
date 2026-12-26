# ![Code Security](docs/images/code-security.webp)

Code Security is an open-source experiment in AI-powered security code reviews using both frontier and open-weight models.

## Give it a try

From the repository root, run:

```sh
docker compose up --build -d --wait
```

Open [Code Security](http://127.0.0.1:8080/). The local anonymous user has all application permissions, including Settings, CWE corrections and saved DEBUG data, with no API keys required. Reviews remain disabled until explicitly enabled. Keep this unauthenticated development service on a trusted machine. **Awaiting first scan** means there are no saved reviews yet.

Stop the stack with `docker compose down`. Docker keeps your data in volumes. See the [full guide](docs/guide.md#queue-a-one-off-review-during-development) to run your first review.
