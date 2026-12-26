# Code Security

## Purpose

Help maintainers of public GitHub projects decide which security improvements to make next, why they matter and how to verify them.

## Problem and audience

Regular security reviews take time and expertise. Engineering leads need a short account of what works, what remains uncertain and where a decision is needed. Maintainers need the evidence behind each recommendation. A useful concern can get buried in a long assessment, and an empty findings list says little about what anyone checked.

## Desired outcomes

- An engineering lead can start with the executive summary and understand the scope, strengths, limitations and decisions that deserve attention, even when there are no findings.
- A maintainer can trace a prioritized recommendation to the assessment and the exact evidence at the reviewed commit, then check whether a change achieves its goal.
- A reader can see what happened to each concern, including why the review combined it with another item or left it out. Later reviews distinguish fresh evidence from history and preserve earlier assessments.

## Direction

Make periodic, AI-assisted defensive reviews practical for maintainers. Give readers a consistent report they can revisit locally without rerunning the model. Support local and explicitly selected hosted models.

Judge success by whether the review helps people make well-supported decisions and understand gaps. Use model comparisons to improve that experience. More observations alone do not mean better coverage.

## Scope and non-goals

Start with public GitHub projects, a minimal Review Engine and a local interface whose anonymous development user has all application permissions. That user can add and review any public GitHub repository without an operator allow-list. Every review still requires explicit confirmation of source scope, remote processing and potential charges. Changing settings and correcting CWE mappings must preserve immutable review history and must never start a review. The MVP excludes finding-lifecycle management.

Let a team share one installation. Readers can inspect every report, maintainers can correct classifications without rewriting evidence, and administrators can manage settings. Grant permission to start reviews and incur costs separately. Require sign-in outside explicit local development. Leave user management to the identity provider.

Reviews assess existing controls without running project code or testing live systems. They do not certify security, accept risk or change the project on a maintainer’s behalf.

## Guiding principles

- Separate observed facts from deployment assumptions and unknowns. Make missing evidence visible.
- Distinguish security impact from confidence, engineering value and effort. A missing regression test can merit action without proving the control fails.
- Keep reports under the operator’s control. Make remote processing an explicit choice and leave decisions to people.
