# Release from main

The Git tag `vX.Y.Z` identifies a release. Tag the tested commit directly. Keep `project.version` and the matching `uv.lock` entry at `0.0.0` for Python packaging. Do not bump them or create a branch to cut a release.

1. Choose a commit on `main` and confirm its Python and Docker checks passed. Review changes since the previous release, including upgrade constraints. Propose an unused tag, the full commit SHA and release notes.
2. Get explicit approval for that tag, commit and release. Merging a PR does not authorize a release. Publish a stable GitHub Release targeting the approved SHA, even if `main` has advanced. For example, with `tag` and `sha` set to the approved values, run `gh release create "$tag" --target "$sha" --title "Code Security $tag" --notes-file notes.md` using the reviewed notes. Pushing a tag alone does not publish an image.
3. Watch the [Docker workflow](.github/workflows/docker.yml). It passes `vX.Y.Z-0-g<full SHA>` as `CODESEC_REVISION`, tests the image with both Compose configurations and checks the header before pushing `ghcr.io/st3fan/code-security:X.Y.Z`. Only GitHub's latest release updates `latest`. A published GitHub Release alone does not confirm the image shipped.
4. Confirm the versioned image is available. Deployment requires separate approval. After upgrading, check that the header links to the release and the exact commit. Untagged builds show only the short commit. Builds without revision metadata show neither link.

Fix problems on `main` and release a new tag. Never move a published tag. If an older line needs a patch without newer changes, branch from its tag, cherry-pick the tested fix from `main` and verify that branch before seeking release approval.
