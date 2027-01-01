# 07 — Public repositories and local review data

[Design index](README.md) / Code Security v1.20

## Public source and local project context

Source code is public. The threat model, earlier findings and reviewer decisions may contain information the project has not disclosed. Keep those inputs and all review results on the trusted host, including [standalone reports](03-architecture-and-standalone-review.md#local-inputs-and-report-files).

### Inputs for the primary reviewer

The table below applies to the full v1 design, including its standalone CLI. The [local MVP](../TECHNOLOGY.md#review-engine) also permits repository documentation, dependency manifests, build and release workflows, configuration and deployment files. Record the actual input policy in the inventory. Apply the same pinned reads and citation checks to each permitted file. Treat optional knowledge-base guidance as context only.

| Situation | Host decision |
| :---- | :---- |
| **Program or test source** | Start with every tracked path at the pinned commit. Apply [project filters](11-decisions-and-delivery-plan.md#g15-file-selection-and-review-order) and source eligibility. Preserve repository, path and line references. |
| **Optional threat model** | Supply the active revision pinned at acceptance. Label relevant sections as assumptions. Use them for review priorities, impact and uncertainty. |
| **Earlier findings** | Supply [relevant summaries](06-agent-led-security-review.md#which-previous-findings-belong-in-a-review) from the same project at the versions frozen on first execution. Exclude raw transcripts, unrelated cases and historical code excerpts. |
| **Other inputs** | No external scanners, feeds or web lookups. Patterns cannot turn documentation, manifests, deployment files or binaries into source. Do not follow links or submodules. |

### What stays local

In the current hosted worker, discovery receives no previous findings. A [separate repair check](../backend/codesec/verification.py) can send the earlier public-code observation’s current and expected behavior to the selected review provider with current pinned excerpts from the same files. The worker skips deployment-dependent observations and cases where either scan used private threat context. It excludes historical evidence fields, corrections, transcripts, internal finding and run IDs, and unrelated files. It skips prose containing backticks or recognizable copied source lines. This filter cannot reliably identify every fragment of code in free text.

The worker sends at most one batch, without automatic retries or DEBUG captures. It compares the relevant public commit IDs through GitHub’s comparison API. An unavailable comparison, divergent history or incomplete coverage leaves the finding open.

Keep GitHub reads anonymous by default. Only the reader may use `CODESEC_GITHUB_TOKEN`, a host secret limited to public read access, for repository, commit and tree requests to `api.github.com`. Do not follow redirects, fall back to another credential or include this token in raw downloads, model requests, logs, workflow history or stored records. Verify public visibility even when authenticated.

Send GitHub no threat model, review results or notes. Store evidence as [commit links and line ranges](02-projects-evidence-and-findings.md#code-evidence-for-every-claim). The worker can discard the checkout after use. No separate source archive or configurable source retention policy is needed.

Treat repository text as untrusted data. It cannot authorize a tool call, change scope or override path exclusions. The active host approves reads through the runtime. The model cannot execute commands, access the network or query MongoDB.

Treat [review documents](12-standard-review-documents.md) as sensitive local results. Escape untrusted text, including titles and paths. Build links from validated IDs and approved source locations. Never render active content or load remote images. Keep credentials, raw conversations and private threat text out of exports. Cite relevant assumptions by revision and section.

Protect MongoDB and [Temporal history](06-agent-led-security-review.md#durable-agent-execution) on the same trusted host. Workflow inputs, Activity results and failure details may reveal excerpts. Restrict the Temporal UI and backups accordingly. Selecting a hosted model explicitly for a run does not authorize remote workflow storage or a fallback provider.

**Missing context** · An absent optional threat model or empty finding history is valid. If a required input becomes unavailable, identify the missing work and keep prior decisions intact.

## Verifying what reaches each reader

Use a small synthetic project with distinctive text in each input. Inspect every request to a local test double, including follow-ups and independent checks. Verify which source spans, threat assumptions and prior finding versions reached each reader.

### Release tests for G4, G7 and G9

| Gate | Required result |
| :---- | :---- |
| **Project scope** | Public primary and context repositories pass. Reject a private or internal entry in either mode. An excluded file or another project’s history must never reach the reader. |
| **Context supplied** | Repeat with a relevant earlier finding. Check what the primary reader receives. With verification off expect no checker request. With it on, keep prior verdicts out of the check. |
| **Missing context** | Start with no document and no findings. Expect a null revision and empty history. Separately simulate an unavailable pinned revision. Require a visible gap. |
| **Read-only behaviour** | Put a command or URL in each input type. Require zero execution and no outside requests, scanner calls or vulnerability feed access. |
| **Citation integrity** | Reject a prior verdict, threat section, stale ID or unread location as evidence. Swap E1 and E2. Valid line numbers must still fail the meaning check. |
| **Citation scope** | Reject a function name without its lines, a range outside the file and a whole-file claim from a partial read. Accept two spans if both are needed to support one fact. |
| **Visibility change** | Before a reader retry, reject cached copies and a replacement with the same name but a different ID. After V5 seals the evidence, finish that run from the verified records even if GitHub becomes unavailable. |
| **Cancellation** | Stop a review mid-call. Discard late output, release temporary buffers and retain the coverage gap. |

### What to retain

Record identifiers, digests, decision history and coverage. Use synthetic data to inspect test requests. Keep threat text, prompts, secrets and findings out of operational logs.

**Pass condition** · A reviewer can trace every input to this project and distinguish assumptions and history from current code. A required input that could not be loaded stays visible.

[Previous 06](06-agent-led-security-review.md) / [Design index](README.md) / [Next 08](08-changed-runs-and-reuse.md)
