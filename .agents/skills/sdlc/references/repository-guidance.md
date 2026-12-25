# Repository and component guidance

The human decides whether component guidance is useful and where it belongs. A monorepo of any size can keep all its guidance at the repository root. A directory can use any subset of `AGENTS.md`, `README.md`, `OBJECTIVE.md`, and `TECHNOLOGY.md`. The root `AGENTS.md` can describe the repository layout and point to relevant components.

## Find the guidance for the work

1. Read the guidance at the repository root. Use the request, the root guidance, and relevant code to identify the files or directories the work may affect.
2. For each affected path, read the four guidance files wherever they exist along the directory chain from the repository root to the affected directory. Include intermediate directories. For a file, use its containing directory. This applies even when Codex starts at the root or in a different component.
3. For work spanning components, use each path's own chain. Read common ancestors once. If the scope expands, check the guidance for the newly affected paths before working there.

## Apply the guidance to each path

Use `AGENTS.md` for working instructions, `README.md` for layout and usage, `OBJECTIVE.md` for purpose and scope, and `TECHNOLOGY.md` for stack choices and constraints. When guides address the same local decision, the closest applicable guidance can override a broader default. Use ancestor guidance for decisions the component leaves open. Follow higher-priority instructions and explicit repository-wide requirements, including security, testing, and operational safeguards.

When work crosses components, apply each component's guidance to its own paths. Raise unresolved conflicts that materially affect shared interfaces or the implementation plan.

## Examples

- **Root-only repository.** If all four guides are kept at the root, those guides apply to work anywhere in the repository.
- **Nested component.** For `backend/modules/something/handler.py`, read the existing guides at the root, `backend/`, `backend/modules/`, and `backend/modules/something/`. If the root specifies a default local test command and `backend/modules/something/AGENTS.md` specifies a component command, use the component command there. Repository-wide CI requirements still apply.
- **Sibling components.** If an Intent touches `backend/modules/billing/` and `backend/modules/accounts/`, read their common guidance and each directory's own files. If one directory has no `TECHNOLOGY.md`, use the applicable technology guidance from its ancestors.
