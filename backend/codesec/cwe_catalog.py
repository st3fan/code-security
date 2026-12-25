"""Pinned MITRE definitions and bounded, offline candidate retrieval, not mapping."""

import math
import re
from collections import Counter
from functools import lru_cache
from hashlib import sha256
from importlib.resources import files
from typing import Literal

from pydantic import Field

from codesec.domain import ScanValue

VERSION: str = "5.0"
_LIMIT = 6
_STOP = frozenset(
    [
        "a",
        "an",
        "and",
        "are",
        "as",
        "at",
        "be",
        "but",
        "by",
        "can",
        "could",
        "does",
        "for",
        "from",
        "has",
        "have",
        "in",
        "into",
        "is",
        "it",
        "its",
        "may",
        "not",
        "of",
        "on",
        "or",
        "product",
        "related",
        "that",
        "the",
        "their",
        "this",
        "to",
        "uses",
        "using",
        "was",
        "weakness",
        "when",
        "which",
        "will",
        "with",
        "without",
    ]
)
_ID = re.compile(r"\bcwe[-\s]*(\d+)\b", re.IGNORECASE)
# Keep short terms such as HTTP and HTTPS distinct. Allow four-letter roots
# for verbs like "freeing", "freed" and "frees".
_SUFFIX = re.compile(
    r"(?<=[a-z]{5})(?:e[ds]?|ion|ive|ment|(?<!s)s)$"
    r"|(?<=[a-z]{4})ing$"
    r"|(?<=[a-z]{3}e)[ds]$"
)


class Weakness(ScanValue):
    """An eligible official definition; mapping notes remain model-visible."""

    id: int = Field(gt=0)
    name: str = Field(min_length=1)
    description: str = Field(min_length=1)
    abstraction: Literal["Base", "Variant", "Class", "Compound"]
    status: Literal["Draft", "Incomplete", "Stable"]
    mapping_usage: Literal["Allowed", "Allowed-with-Review"]
    mapping_notes: str = Field(min_length=1)
    alternate_terms: tuple[str, ...] = ()
    related_ids: tuple[int, ...] = ()


class _Snapshot(ScanValue):
    format: Literal[1]
    version: str
    date: str
    source_url: str
    source_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    xml_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    license: Literal["LICENSE.txt"]
    weaknesses: tuple[Weakness, ...] = Field(min_length=1)


def _tokens(value: str) -> frozenset[str]:
    words = re.findall(r"[a-z0-9]+", value.casefold())
    return frozenset(_SUFFIX.sub("", word) for word in words if word not in _STOP)


@lru_cache(maxsize=1)
def _load() -> tuple[Weakness, ...]:
    directory = files("codesec").joinpath("data", "cwe")
    data = directory.joinpath("catalog.json").read_bytes()
    expected = directory.joinpath("catalog.sha256").read_text().strip()
    if f"{sha256(data).hexdigest()}  catalog.json" != expected:
        raise ValueError("CWE catalog checksum mismatch")
    snapshot = _Snapshot.model_validate_json(data)
    if snapshot.version != VERSION:
        raise ValueError("CWE catalog version mismatch")
    ids = {item.id for item in snapshot.weaknesses}
    if len(ids) != len(snapshot.weaknesses) or any(
        related not in ids or related == item.id
        for item in snapshot.weaknesses
        for related in item.related_ids
    ):
        raise ValueError("Invalid CWE catalog relationships")
    return snapshot.weaknesses


@lru_cache(maxsize=1)
def _index() -> tuple[
    tuple[tuple[Weakness, frozenset[str], frozenset[str], frozenset[str]], ...],
    dict[str, float],
]:
    rows = tuple(
        (
            item,
            _tokens(item.name),
            _tokens(" ".join(item.alternate_terms)),
            _tokens(item.description),
        )
        for item in _load()
    )
    counts = Counter(
        token for _, name, aliases, body in rows for token in name | aliases | body
    )
    weights = {
        token: math.log(1 + len(rows) / count) for token, count in counts.items()
    }
    return rows, weights


def search(query: str) -> tuple[Weakness, ...]:
    """Return at most six eligible definitions, exact IDs first.

    Literal CWE IDs (or a bare numeric ID) also retrieve eligible direct
    relationships in either direction. Unknown or ineligible IDs have no
    expansion. Text searches rank official names, alternate terms and short
    descriptions; ties prefer Base/Variant entries, then the numeric ID.
    """
    query = query[:4096]
    ids = {int(value) for value in _ID.findall(query)}
    if query.strip().isascii() and query.strip().isdigit():
        ids.add(int(query.strip()))
        terms = frozenset[str]()
    else:
        terms = _tokens(_ID.sub("", query))
    if not ids and not terms:
        return ()
    rows, weights = _index()
    keywords = sorted(terms & weights.keys())
    related = {
        other for item, *_ in rows if item.id in ids for other in item.related_ids
    }
    phrase = " ".join(re.findall(r"[a-z0-9]+", query.casefold()))
    ranked: list[tuple[int, float, int, int, Weakness]] = []
    for item, name, aliases, body in rows:
        # A single shared word says less about a long name or list of aliases.
        name_weight = 5 / math.sqrt(len(name)) if name else 0
        alias_weight = 4 / math.sqrt(len(aliases)) if aliases else 0
        score = sum(
            weights[term]
            * (
                name_weight * (term in name)
                + alias_weight * (term in aliases)
                + (term in body)
            )
            for term in keywords
        )
        if phrase and any(
            phrase == " ".join(re.findall(r"[a-z0-9]+", label.casefold()))
            for label in (item.name, *item.alternate_terms)
        ):
            score += 100
        priority = 2 if item.id in ids else 1 if item.id in related else 0
        if priority or score:
            ranked.append(
                (
                    -priority,
                    -score,
                    0 if item.abstraction in ("Base", "Variant") else 1,
                    item.id,
                    item,
                )
            )
    ranked.sort(key=lambda row: row[:4])
    return tuple(row[-1] for row in ranked[:_LIMIT])
