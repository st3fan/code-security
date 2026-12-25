"""Prepare, explicitly approve, or score a single DeepSeek Flash CWE pilot."""

import argparse
import asyncio
import json
import os
from hashlib import sha256
from pathlib import Path
from random import Random
from time import monotonic
from typing import TextIO

import httpx2
from pydantic import JsonValue, TypeAdapter

from codesec import cwe, cwe_catalog
from codesec.deepseek import DeepSeekCall
from codesec.domain import DEEPSEEK_FLASH, Identifier, ModelSelection, ScanValue
from codesec.pricing import RATE_REVISION, pilot_estimate
from codesec.projects import Budget, ProviderFailure
from codesec.review import Evidence, Observation, Text
from examples.evaluation.cwe_score import Attempt, Label, Report, Shortlist, score

CASES = Path(__file__).with_name("cwe-cases.json")
KEY = Path(__file__).with_name("cwe-key.json")
SEED = 147
# The adapter uses only the per-request fields of a review budget. The batch
# reserves its own calls, including refinements, outside the review workflow.
LIMITS = Budget(requests=10, input_tokens=16_384, output_tokens=512, seconds=60)
MAX_CALLS = 120
MAX_USD = 0.70
DEADLINE = 1800


class Sample(ScanValue):
    title: Text
    expected: Text
    current: Text
    excerpt: Text

    def inputs(self, case: str) -> tuple[Observation, Evidence]:
        item = Observation(
            id=case,
            register_ids=("REG-001",),
            title=self.title,
            expected=self.expected,
            current=self.current,
            mitigations=(),
            applicability="As described in the excerpt.",
            deployment_dependent=None,
            limitations=(),
            recommendation=self.expected,
            verification="Compare the documented behavior with the requirement.",
        )
        return item, Evidence(
            id="E1", path="behavior.txt", line=1, excerpt=self.excerpt
        )


class Manifest(ScanValue):
    code_sha256: dict[str, str]
    catalog_version: str
    catalog_sha256: str
    key_sha256: str
    seed: int = SEED
    case_sha256: dict[str, str]
    first: dict[str, Shortlist]
    provider: str = DEEPSEEK_FLASH.provider
    model: str = DEEPSEEK_FLASH.model
    protocol: str = DEEPSEEK_FLASH.protocol
    endpoint: str = DeepSeekCall.endpoint
    requests: dict[str, JsonValue]
    refinement: str = "At most once: replace candidates with up to six local results for the model query (1–200 characters)."
    refinement_example: JsonValue
    retries: int = 0
    input_tokens: int = LIMITS.input_tokens
    output_tokens: int = LIMITS.output_tokens
    seconds_per_call: int = LIMITS.seconds
    deadline_seconds: int = DEADLINE
    max_calls: int = MAX_CALLS
    price_revision: str = RATE_REVISION
    peak_uncached_usd_per_million: float = pilot_estimate(0, 0, 1_000_000, 0)
    peak_output_usd_per_million: float = pilot_estimate(0, 0, 0, 1_000_000)
    maximum_usd: float
    ceiling_usd: float = MAX_USD

    def serialized(self) -> bytes:
        return (self.model_dump_json(indent=2) + "\n").encode()


class _Preview(DeepSeekCall):
    """Exercise actual SDK serialization without reading a credential for dispatch."""

    def check_configuration(self, selected: ModelSelection) -> str:
        return "offline-preview"


async def preview(
    item: Observation, evidence: Evidence, query: str | None
) -> JsonValue:
    bodies: list[bytes] = []

    def capture(request: httpx2.Request) -> httpx2.Response:
        bodies.append(request.content)
        return httpx2.Response(403)

    adapter = _Preview(LIMITS, httpx2.MockTransport(capture))
    try:
        await cwe.map_evidence(adapter, item, (evidence,), query)
    except ProviderFailure:
        if not bodies:
            raise
    (body,) = bodies
    return TypeAdapter(JsonValue).validate_json(body)


def digest(path: Path) -> str:
    return sha256(path.read_bytes()).hexdigest()


async def prepare() -> tuple[Manifest, dict[str, Sample]]:
    samples = TypeAdapter(dict[Identifier, Sample]).validate_json(CASES.read_bytes())
    if len(samples) != 60 or len(set(samples.values())) != 60:
        raise ValueError("Expected 60 distinct synthetic cases")
    maximum = pilot_estimate(
        0, 0, LIMITS.input_tokens * MAX_CALLS, LIMITS.output_tokens * MAX_CALLS
    )
    if not 0 < maximum <= MAX_USD:
        raise ValueError("Unbounded or excessive batch cost")
    order = sorted(samples)
    Random(SEED).shuffle(order)
    requests: dict[str, JsonValue] = {}
    first: dict[str, Shortlist] = {}
    for case in order:
        item, evidence = samples[case].inputs(case)
        first[case] = tuple(w.id for w in cwe.shortlist(item, None))
        requests[case] = await preview(item, evidence, None)
    package = Path(cwe.__file__).parent
    source = [
        Path(__file__),
        Path(__file__).with_name("cwe_score.py"),
        Path(__file__).parents[2] / "uv.lock",
        *(
            package / name
            for name in (
                "cwe.py",
                "cwe_catalog.py",
                "cwe_result.py",
                "provider.py",
                "deepseek.py",
                "pricing.py",
                "review.py",
                "domain.py",
                "projects.py",
            )
        ),
    ]
    return Manifest(
        code_sha256={path.name: digest(path) for path in source},
        catalog_version=cwe_catalog.VERSION,
        catalog_sha256=digest(package / "data/cwe/catalog.json"),
        key_sha256=digest(KEY),
        case_sha256={
            case: sha256(samples[case].model_dump_json().encode()).hexdigest()
            for case in order
        },
        first=first,
        requests=requests,
        refinement_example=await preview(
            *samples[order[0]].inputs(order[0]), "access control"
        ),
        maximum_usd=maximum,
    ), samples


def record(log: TextIO, attempt: Attempt) -> None:
    print(attempt.model_dump_json(), file=log, flush=True)
    os.fsync(log.fileno())


async def _dispatch(
    batch: Manifest,
    samples: dict[str, Sample],
    log: TextIO,
    transport: httpx2.AsyncBaseTransport | None,
) -> None:
    deadline = monotonic() + batch.deadline_seconds
    reserved = 0
    for case in batch.requests:
        item, evidence = samples[case].inputs(case)
        query = None
        for _ in range(2):
            if reserved >= batch.max_calls or monotonic() >= deadline:
                return
            adapter = DeepSeekCall(LIMITS, transport)
            attempt = Attempt(
                case=case,
                query=query,
                candidates=tuple(w.id for w in cwe.shortlist(item, query)),
            )
            record(log, attempt)
            reserved += 1
            started = monotonic()
            answer = problem = None
            try:
                async with asyncio.timeout(
                    min(batch.seconds_per_call, deadline - started)
                ):
                    answer = await cwe.map_evidence(adapter, item, (evidence,), query)
            except TimeoutError:
                problem = "timeout"
            except ProviderFailure as exc:
                problem = str(exc) or "provider failure"
            except ValueError:
                problem = "invalid decision"
            record(
                log,
                attempt.model_copy(
                    update={
                        "answer": answer,
                        "problem": problem,
                        "seconds": monotonic() - started,
                        "usage": adapter.usage,
                    }
                ),
            )
            if adapter.usage_problem():
                return
            if not isinstance(answer, str):
                break
            query = answer


def journal(path: Path, approval: str) -> Path:
    return path.with_name(f"cwe-{approval}.attempts.jsonl")


async def run(
    path: Path, approval: str, transport: httpx2.AsyncBaseTransport | None = None
) -> None:
    raw = path.read_bytes()
    if sha256(raw).hexdigest() != approval:
        raise ValueError("Approval does not match this manifest")
    batch, samples = await prepare()
    if raw != batch.serialized():
        raise ValueError("Plan changed. Review a new manifest.")
    DeepSeekCall(LIMITS, transport).check_configuration(DEEPSEEK_FLASH)
    with journal(path, approval).open("x", encoding="utf-8") as log:
        print(json.dumps({"approval": approval}), file=log, flush=True)
        await _dispatch(batch, samples, log, transport)


def read_score(path: Path) -> Report:
    raw = path.read_bytes()
    batch = Manifest.model_validate_json(raw)
    key = KEY.read_bytes()
    if sha256(key).hexdigest() != batch.key_sha256:
        raise ValueError("Answer key changed")
    gold = TypeAdapter(dict[Identifier, Label]).validate_json(key)
    if gold.keys() != batch.first.keys():
        raise ValueError("Answer key does not cover the batch")
    attempts: list[Attempt] = []
    approval = sha256(raw).hexdigest()
    with journal(path, approval).open("rb") as log:
        if json.loads(log.readline()) != {"approval": approval}:
            raise ValueError("Attempt log belongs to a different plan")
        for line in log:
            if not line.endswith(b"\n"):
                break  # Interrupted write. Keep any earlier durable reservation.
            attempt = Attempt.model_validate_json(line)
            if attempt.seconds is None:
                attempts.append(attempt)
            elif attempts and (attempt.case, attempt.query, attempt.candidates) == (
                attempts[-1].case,
                attempts[-1].query,
                attempts[-1].candidates,
            ):
                attempts[-1] = attempt
            else:
                raise ValueError("Completion without matching reservation")
    return score(gold, batch.first, attempts)


if __name__ == "__main__":
    os.environ["PYDANTIC_AI_NO_VERSION_CHECK"] = "1"
    os.environ["PYDANTIC_AI_NO_BANNER"] = "1"
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--plan", type=Path, help="Write a private manifest offline")
    mode.add_argument(
        "--approve",
        nargs=2,
        metavar=("PLAN", "SHA256"),
        help="Spend on this exact batch once",
    )
    mode.add_argument("--score", type=Path, help="Grade recorded attempts offline")
    args = parser.parse_args()
    os.umask(0o077)
    try:
        if args.plan:
            plan, _ = asyncio.run(prepare())
            with args.plan.open("xb") as output:
                output.write(plan.serialized())
            print(
                f"Offline only. {plan.model} at {plan.endpoint}. Up to {plan.max_calls} calls, US${plan.maximum_usd:.6f}. SHA256: {digest(args.plan)}"
            )
        elif args.approve:
            asyncio.run(run(Path(args.approve[0]), args.approve[1]))
            print(
                "Dispatch stopped. Use --score with the same manifest to inspect results."
            )
        else:
            print(read_score(args.score).model_dump_json(indent=2))
    except (OSError, ValueError, ProviderFailure) as exc:
        parser.error(str(exc))
