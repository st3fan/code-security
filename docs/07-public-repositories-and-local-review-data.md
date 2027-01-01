# 07 — Public repositories and local review data

[Design index](README.md) / Code Security v1.20

## Public source and local project context

Source code is public. The threat model, earlier findings and reviewer decisions may contain information the project has not disclosed. Store them on the trusted host. Before queuing a review, check where the [selected review provider and optional CWE service](09-web-interface-and-api.md#use-configured-providers) process data.

### Inputs for the primary reviewer

Conversational V5 uses one frozen review provider and model. The reader and assessor discover concerns from public material alone. Private assumptions and earlier findings have separate, limited uses after discovery.

| Situation | Host decision |
| :---- | :---- |
| **Public files** | Apply [project filters](11-decisions-and-delivery-plan.md#g15-file-selection-and-review-order) and [content checks](../backend/codesec/inventory.py) to the pinned inventory. Eligible text includes source, tests, documentation, manifests, workflows, configuration and deployment files. Do not follow symlinks or submodules. |
| **Private threat model** | Freeze the saved document at submission. If there are observations, automatically send them with the full Markdown, divided into numbered sections, to the selected review model in a [separate request](../backend/codesec/inference.py). |
| **Interpretation** | Validate links from existing observations to section numbers and `higher-impact`, `lower-impact` or `uncertain`. Classification and reporting can use these links, not the private text. Assumptions cannot establish a code fact. |
| **Earlier findings** | Use only eligible prior concerns in a [separate repair check](#what-stays-local). Discovery receives no finding history. |
| **Optional CWE mapping** | After consolidation, send the title, current behaviour and cited public excerpts for each canonical observation to the configured CWE MCP service. Exclude private Markdown and conversations. Mapping is not required for publication. |

### What stays local

A [repair check](../backend/codesec/verification.py) can send the earlier public-code observation’s current and expected behavior to the selected review provider with current pinned excerpts from the same files. The worker skips deployment-dependent observations and cases where either scan has a threat model snapshot, even if it never sent the document. It excludes historical evidence fields, corrections, transcripts, internal finding and run IDs, and unrelated files. It skips prose containing backticks or recognizable copied source lines. This filter cannot reliably identify every fragment of code in free text.

The worker sends one batch of up to eight cases within 32 KiB, without automatic retries. It compares the relevant public commit IDs through GitHub’s comparison API. An unavailable comparison, divergent history or incomplete coverage leaves the finding open.

The API and worker can use `CODESEC_GITHUB_TOKEN`, a host secret limited to public read access, for REST requests to `api.github.com`, including commit comparisons. The token increases the available quota, not the eligible scope. Verify public visibility even when authenticated. Never pass it to Git, model providers, logs, Workflow history or stored records.

Send GitHub no threat model, review results or notes. Acquire source over [anonymous Git](../backend/codesec/clone.py) without a working checkout. Retain every accepted original excerpt and read receipt in MongoDB, including uncited evidence. An unfinished reader verifies public identity again on restart. Once [sealed for this run](05-scheduling-and-recovery.md#when-does-recovery-need-github), excerpts can still reach approved destinations even if the source later becomes private.

Treat repository text and tool output as untrusted data. The worker checks all source requests. The reader has bounded disposable scratch space and optional sandboxed Python analysis of approved text. Neither supplies evidence IDs. The agent cannot run project code or shell commands, contact arbitrary services, query MongoDB or import scanner results or feeds.

Treat [review documents](12-standard-review-documents.md) as sensitive local results. Escape untrusted text, including titles and paths. Build links from validated IDs and approved source locations. Never render active content or load remote images. Keep credentials, raw conversations and private threat text out of exports. Cite relevant assumptions by revision and section.

Protect MongoDB, [Temporal history](06-agent-led-security-review.md#durable-agent-execution), the Temporal UI and backups on the same trusted host. DEBUG shows attempt metadata, saved documents and Temporal event history, not raw model prompts or responses. Saved documents can contain sensitive evidence. Choosing a provider does not authorize remote Workflow storage or a fallback provider.

**Missing context** · An absent optional threat model or empty finding history is valid. If a required input becomes unavailable, identify the missing work and keep prior decisions intact.

## Verifying what reaches each reader

Use a small synthetic project with distinctive text in each input. Inspect every request to a local test double, including private interpretation, CWE mapping and repair checks. Verify which source spans, threat assumptions and prior concerns reached each destination.

### Release tests for G4, G7 and G9

| Gate | Required result |
| :---- | :---- |
| **Project scope** | Public primary and context repositories pass. Reject a private or internal entry in either mode. An excluded file or another project’s history must never reach the reader. |
| **Context supplied** | Keep earlier findings and private text out of discovery. Verify that only the selected model receives the saved document with existing observations. Check the restricted repair payload separately. No private text reaches the CWE service. |
| **Missing context** | Skip private interpretation without a saved document or observations. Skip repair checks without earlier findings. If a required snapshot is missing or changed, stop rather than send a substitute. |
| **Read-only behaviour** | Put a command or URL in each input type. Require no project execution, arbitrary network requests, scanner calls or vulnerability feed access. |
| **Citation integrity** | Reject a prior verdict, threat section, stale ID or unread location as evidence. Swap E1 and E2. Valid line numbers must still fail the meaning check. |
| **Citation scope** | Reject a function name without its lines, a range outside the file and a whole-file claim from a partial read. Accept two spans if both are needed to support one fact. |
| **Visibility change** | Before a reader retry, reject cached copies and a replacement with the same name but a different ID. After V5 seals the evidence, finish that run from the verified records even if GitHub becomes unavailable. |
| **Cancellation** | Stop a review mid-call. Discard late output, release temporary buffers and retain the coverage gap. |

### What to retain

Record identifiers, digests, decision history and coverage. Use synthetic data to inspect test requests. Keep threat text, prompts, secrets and findings out of operational logs.

**Pass condition** · A reviewer can trace every input to this project and distinguish assumptions and history from current code. A required input that could not be loaded stays visible.

[Previous 06](06-agent-led-security-review.md) / [Design index](README.md) / [Next 08](08-changed-runs-and-reuse.md)
