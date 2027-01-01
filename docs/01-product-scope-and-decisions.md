# 01 — Product scope and decisions

[Design index](README.md) / Code Security v1.20

## Reviewing public GitHub projects

Version 1 supports public GitHub repositories selected by the project owner. Every factual claim must [point to the reviewed code](02-projects-evidence-and-findings.md#code-evidence-for-every-claim).

The [review documents](12-standard-review-documents.md) explain what the team can rely on, what remains uncertain and which decisions deserve attention. Engineering leads get a short executive summary. Maintainers get an ordered backlog with evidence and a way to check each change. The assessment and its limitations stay available even if the findings inbox is empty.

### The hosted application

The [MVP objective](../OBJECTIVE.md) makes the project’s open findings the starting point for maintainers. A full review uses [Conversational V5](03-architecture-and-standalone-review.md#the-review-engine-contract) for one repository or a combined project. It discovers concerns from public evidence, uses any [saved threat model](07-public-repositories-and-local-review-data.md#inputs-for-the-primary-reviewer) to assess their impact and rechecks eligible earlier findings before publication. Each completed review preserves its own report.

The table and Orders example describe the **full v1 design**, including planned scheduling, independent verification and human triage. The current application accepts manual full reviews.

| Capability | Behaviour a reviewer can verify |
| :---- | :---- |
| **Configure** | Choose public primary and supporting repositories. Set a daily slot and a weekly full day. Add a local threat model if available. |
| **Review** | Request a full review or let the schedule select the scope. Inspect pinned commits, cited code, reported findings and coverage gaps. |
| **Decide** | Rate, dismiss or defer a case in [Needs Review](09-web-interface-and-api.md#needs-review). Inspect the [evidence](06-agent-led-security-review.md#how-the-agent-verifies-a-fix) behind each automatic resolution. |
| **Revisit** | Show stale evidence and flag accepted risks due for review without reopening them. Keep the last comparable full scan as the baseline. |

### Who makes each decision?

**The agent** assesses current code. In the full design a project could opt into [independent verification](11-decisions-and-delivery-plan.md#g14-optional-independent-verification). The default is one reader.

**The service** verifies public access, checks citations and maintains the local review history. It never runs project code, imports scanner results or consults vulnerability feeds. If inference fails, it records incomplete work.

**The human reviewer** sees the code, the impact assumptions and any changes since the last review. Supported concerns with unknown impact go to Needs Review. A new proposal never overwrites a human rating.

**Testing the design** · Use [synthetic fixtures](03-architecture-and-standalone-review.md#synthetic-fixtures) to exercise document validation and recovery. They make no model requests and cannot demonstrate review quality.

## One case throughout the design

The fictional Orders project has two public repositories and explicitly [enables independent verification](11-decisions-and-delivery-plan.md#g14-optional-independent-verification). R-91 confirmed a local write and a separate permission. R-92 could verify only the write. Results stay local.

### F-104 / Customer notes in the order service log

| Field | Value after the latest scan |
| :---- | :---- |
| **Decision** | Open · High · Medium confidence · reviewed · stale evidence |
| **Category** | Sensitive information in logs · CWE-532 is a display label. The reviewer needs no taxonomy lookup. |
| **Identity** | `orders` · finding v7 · assessment A-04 · threat model v4 |
| **C1 · current** | E1 on R-92 · `demo/orders-api` · main · `9bc71af` · `internal/orders/log.go` lines 41-45. The local entry includes the note. |
| **C2 · historical** | E2 on R-91 · `demo/platform` · main · `60a2b5e` · `internal/support/access.go` lines 8-14. That revision permitted support access to shared logs. |

**Potential exposure.** Support staff could read a note if it reaches shared logs unchanged and the permission still applies. Neither delivery nor current access is established. Keep the title limited to the local write.

**Remediation.** Record only the order ID and outcome. Suggest a regression test using synthetic data. The reviewer can read the test source. It cannot establish that the test passed.

### How the case developed

| Date | What changed |
| :---- | :---- |
| **11 Dec 2026** | Revision 3 describes synthetic orders. The agent cites E1 and E2 and proposes Low. A second reader checks the claim. The service opens F-104. |
| **14 Dec** | Revision 4 describes real orders and broader access. A human changes the rating to High. The revision adds no source evidence. |
| **18 Dec** | Manual full scan R-91 reads revision 4 and F-104. The agent rechecks both citations and explains why the preview assumption no longer applies. The scan completes at 03:06 UTC. |
| **19 Dec** | R-92 confirms E1 but cannot refresh E2. Keep High and mark E2 historical. The partial run adds no findings and sends a separate observation, [O-27](06-agent-led-security-review.md#when-an-observation-needs-a-severity), to Needs Review. |

Store full commit IDs. The [finding view](09-web-interface-and-api.md#finding-detail) links each [individual claim](02-projects-evidence-and-findings.md#code-evidence-for-every-claim) to its source and separates historical evidence.

## Which decisions govern v1?

The [frontend](03-architecture-and-standalone-review.md#the-frontend-uses-only-http) uses HTTP. The backend owns decisions and [coverage](06-agent-led-security-review.md#how-the-backend-determines-completion). The API and worker share a [data model](04-data-model.md#from-a-project-to-a-review-result). The project keeps its [complete history](11-decisions-and-delivery-plan.md#g11-review-history-and-backups).

| Earlier assumption | Decision for the consolidated design |
| :---- | :---- |
| **Go application and custom leases** | Use Python 3.15, FastAPI, Pydantic AI, Temporal and MongoDB. The example project uses Go. G1 requires [recovery testing](05-scheduling-and-recovery.md#recovery-tests). |
| **Private repository access** | Both repository modes require [public visibility](02-projects-evidence-and-findings.md#from-a-public-repository-to-a-citation). No GitHub App, installation token or repository secrets. The local API has no accounts, roles or authentication. |
| **Broad administration in the UI** | Use Findings, Needs Review and Runs, plus a finding detail page. Promote, dismiss, resolve and reopen from the browser. Manage projects through the 19-operation API. |
| **All overlapping requests merge** | Process scans and reassessments in strict FIFO order per project. Keep distinct manual requests. Only missed scheduled slots combine. Retries keep their place. Other projects can run concurrently. |
| **Threat model for human triage alone** | The selected model uses saved project assumptions to assess the impact of observations after discovery. A new revision flags affected work for the next scan. |
| **Human confirmation of every fix** | Automatically resolve a verified fix or removal. Reopen the same finding on confirmed recurrence. A skipped or inconclusive [recheck](06-agent-led-security-review.md#how-the-agent-verifies-a-fix) leaves status unchanged. |
| **History used only for matching** | Give the agent relevant open and resolved findings. Require [current code evidence for each fact](02-projects-evidence-and-findings.md#code-evidence-for-every-claim). Exclude external scanners and vulnerability feeds. |

### How to interpret the rest of the book

The [decision register](11-decisions-and-delivery-plan.md#v1-decisions-and-release-checks) records all 16 choices and the checks each one needs. The [proposed API](11-decisions-and-delivery-plan.md#g16-the-v1-api-contract) describes the full design, not the current route list. Estimates remain planning assumptions.

**Installation boundary** · Anyone who can reach the API can change every project. Keep the service on loopback. Public source does not make threat models, findings or notes public.

[Design index](README.md) / [Next 02](02-projects-evidence-and-findings.md)
