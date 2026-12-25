# Embedded CWE catalog

`codesec.cwe_catalog` bundles **MITRE CWE 5.0**, published **2026-10-28**,
from MITRE's version-specific XML archive, not the mutable `latest` URL.
It exposes `VERSION: str`, immutable `Weakness` values, and
`search(query: str) -> tuple[Weakness, ...]`. There is no runtime network,
model request, third-party search service, or external database dependency.

## Retrieval and mapping boundaries

Search returns at most **six** eligible definitions. It ranks official names,
alternate terms (including XSS, SQL injection and IDOR), and concise official
descriptions using weighted, inverse-document-frequency keyword matches.
Search strips common English endings from both the query and catalog so that
“recurses” and “recursive” match “recursion.” It divides the name and alternate
term weights by the square root of the number of distinct terms in each field.
This favors a match on a short name over an incidental word in a long one.
Exact name and alternate term matches still get a separate boost based on the
original words, ignoring case and punctuation. Equal text scores
prefer Base/Variant over Class/Compound, then numeric ID for stable ordering.
This is lexical candidate retrieval, not semantic classification or evidence
validation. Empty, punctuation-only, stopword-only and unmatched queries return
an empty tuple; the query is bounded to its first 4,096 characters.

`search("CWE-863")` returns that definition first, then eligible direct
relationships (including reverse links) and mapping suggestions, capped at
six total. A bare numeric ID also works. Use returned `related_ids` with another
ID search to explore beyond the shortlist. Unknown and ineligible IDs have no
ID result or relationship expansion. Every returned definition is eligible,
even when the query includes an excluded ID alongside free text.

Only XML `Weakness` entries with known active statuses (`Draft`, `Incomplete`,
`Stable`), supported abstractions (`Base`, `Variant`, `Class`, `Compound`) and
explicit `Allowed` or `Allowed-with-Review` mapping usage are retained.
Deprecated entries, unknown statuses/usages, discouraged or prohibited entries,
Pillars, categories/groupings and views are excluded. The runtime Pydantic
schema independently enforces these enums. Relationships point only to
retained definitions. CWE 5.0 includes four eligible Compound weaknesses, such
as CWE-352, so those are not silently dropped.

`Weakness` inherits `ScanValue`; `model_dump()` includes the official numeric
ID and name, complete short description, abstraction, status, mapping usage,
mapping rationale/comments/suggestions, alternate terms and eligible related
IDs. These are untrusted reference data, not model instructions. Search does
not authorize a mapping: follow [MITRE's root cause guidance][mapping], inspect
the mapping notes, prefer a supported Base/Variant, and distinguish missing
authorization (CWE-862) from incorrect authorization (CWE-863). Impact, missing
tests or insufficient evidence alone do not establish a weakness. Allowed
Class entries still require review for a more precise child. Saved reports
must pin `VERSION` and save the resolved name; this catalog module does not
change reports, agent orchestration, persistence or the UI.

## Reproduce the checked-in snapshot

From the checkout root, run:

```sh
uv run --locked python scripts/refresh_cwe_catalog.py --check
```

This explicitly downloads the pinned version, verifies both SHA-256 digests,
normalizes the XML into deterministic UTF-8 JSON with sorted entries and
relationships, and compares bytes without modifying files. For offline use,
download the archive once and retain it outside the tracked tree:

```sh
uv run --locked python scripts/refresh_cwe_catalog.py \
  --source /path/to/cwec_v5.0.xml.zip --check
```

Omit `--check` to regenerate `backend/codesec/data/cwe/catalog.json` and its
`catalog.sha256` sidecar. The script is standard-library-only. No download time
or environment-dependent paths enter its output. It never extracts archive
members to disk. The source ZIP is not bundled; only its derived subset is.

Pinned source: <https://cwe.mitre.org/data/xml/cwec_v5.0.xml.zip>

| Input | SHA-256 |
| --- | --- |
| ZIP | `bcda44c9abf61ff977f50c3c6649eea5a97a7b0626b0396c2c3ec4bfb973a3dc` |
| XML | `47165a9593def89c69b9ef50c34d99ac68db55df8373613e85e9cc9ceecefb1d` |

The generated JSON also records source URL, both digests, version and publication
date. Runtime loading verifies the JSON checksum, version and relationship
integrity before exposing definitions. Missing/corrupt resources raise an
exception; the caller must handle catalog unavailability separately from an
empty search result. Checksums detect accidental drift, not a malicious
replacement of both data and checksums.

## Deliberate upgrades

1. Review the new [MITRE release][downloads], XML schema changes, terms and
   mapping guidance. Obtain and independently review the new archive/digests.
2. Update the explicit version, source and XML digests, and XML namespace in
   `scripts/refresh_cwe_catalog.py`; update `VERSION` in `cwe_catalog.py`.
   Adapt parsing/filtering deliberately if the schema changed; unknown values
   fail closed rather than becoming eligible automatically.
3. Regenerate, inspect names, eligibility changes, mapping notes, counts and
   relationship changes. Update this document and retain the copyright and
   [license](../backend/codesec/data/cwe/LICENSE.txt) beside every distributed
   copy of the data. The snapshot is a normalized subset, not an unmodified
   complete MITRE catalog, and does not imply MITRE endorsement.
4. Run the targeted offline tests and the source reproduction check:

   ```sh
   uv run --locked pytest tests/test_cwe_catalog.py
   uv run --locked python scripts/refresh_cwe_catalog.py --check
   ```

Keep the catalog pinned for each run, including retries/resume. Do not
reinterpret historical stored mappings with a newer catalog.

[mapping]: https://cwe.mitre.org/documents/cwe_usage/guidance.html
[downloads]: https://cwe.mitre.org/data/downloads.html
