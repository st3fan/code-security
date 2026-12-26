# ![Code Security](docs/images/code-security.webp)

Code Security is an open-source experiment in AI-powered security code reviews using both frontier and open-weight models.

## Give it a try

From the repository root, run:

```sh
docker compose up --build -d --wait
```

Open [Code Security](http://127.0.0.1:8080/). The local anonymous user has all application permissions, including Settings, CWE corrections and saved DEBUG data, with no API keys required to browse. You can add and review any public GitHub repository without an allow-list. Each review requires confirmation and a configured worker; paid models need worker credentials. Anyone who can reach this unauthenticated development service can request reviews and incur charges without an application spending cap. Keep it on a trusted machine. **Awaiting first scan** means there are no saved reviews yet.

Compose selects **development mode** on loopback. Everyone who can reach it has all roles without signing in. For individual accounts, [configure Pocket ID](docs/guide.md#sign-in-with-pocket-id). Outside development, the API requires OpenID Connect and returns a setup warning on every URL if configuration is missing or invalid.

Stop the stack with `docker compose down`. Docker keeps your data in volumes. See the [full guide](docs/guide.md#queue-a-one-off-review-during-development) to run your first review.
