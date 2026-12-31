# ![Code Security](docs/images/code-security.webp)

Code Security is an open-source experiment in AI-powered security code reviews using both frontier and open-weight models.

## Give it a try

From the repository root, run:

```sh
CODESEC_REVISION=$(git describe --tags --always --long --abbrev=40 --match 'v[0-9]*') docker compose up --build -d --wait
```

`CODESEC_REVISION` supplies the commit link under the wordmark without copying Git history into the image. Omit it to show only the version.

Open [Code Security](http://127.0.0.1:8080/). The local anonymous user has all application permissions, including Settings, CWE corrections and saved DEBUG data, with no API keys required to browse. You can add and review any public GitHub repository without an allow-list. **Queue run** uses the configured providers. Reviews require a worker; paid models need worker credentials. Anyone who can reach this unauthenticated development service can request reviews and incur charges without an application spending cap. Keep it on a trusted machine. **Awaiting first scan** means there are no saved reviews yet.

Stop the stack with `docker compose down`. Docker keeps your data in volumes. See the [full guide](docs/guide.md#queue-a-one-off-review-during-development) to run your first review.
