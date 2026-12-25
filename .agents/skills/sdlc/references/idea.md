# Action `idea`

Capture possible future work as an ordinary GitHub Issue. A human can file one directly in GitHub or ask Codex with `$sdlc idea <summary>` or “save this as an idea.” Agents can capture ideas they identify when the human authorizes recording them.

1. Run the required GitHub preflight with `--action idea` and search the target repository for an existing Issue about the same idea. If one already records it, return that Issue's link and keep its current stage.
2. Give a new Issue a short title prefixed with `Idea:`. In the body, capture the possibility and any useful context or open questions the author supplied. The prefix identifies the Issue even in repositories that lack the `scope:idea` label. Apply that label when it already exists.
3. Verify the Issue and return its link. An Idea can stay open for later discussion or close when the human decides to drop it.

Review an existing Idea on its own terms. An explicit human request to pursue it, such as “turn #123 into an intent,” triggers the [Intent workflow](intent.md). Use the same Issue for Intent planning and preserve the original idea. Approval to implement comes after reviewing the Intent plan.
