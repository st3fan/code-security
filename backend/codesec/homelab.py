"""Check Homelab events before the SDK normalizes finish reasons and drops [DONE]."""

from collections.abc import AsyncIterator
from time import monotonic

import httpx2
from openai import AsyncOpenAI
from openai._streaming import ServerSentEvent, SSEDecoder

from codesec.pricing import chat_usage
from codesec.projects import ProviderFailure
from codesec.provider import ProviderCall

# Include SSE envelopes and reasoning, even when the scan has no token budget.
MAX_STREAM_BYTES = 32 * 1024 * 1024
MAX_EVENT_BYTES = 4 * 1024 * 1024


class HomelabClient(AsyncOpenAI):
    def __init__(self, http: httpx2.AsyncClient, key: str, call: ProviderCall) -> None:
        super().__init__(
            api_key=key, base_url=call.target.endpoint, http_client=http, max_retries=0
        )
        self.decoder = HomelabStream(call)

    def _make_sse_decoder(self) -> SSEDecoder:
        return self.decoder


class HomelabStream(SSEDecoder):
    def __init__(self, call: ProviderCall) -> None:
        super().__init__()
        self.call = call
        self.problem: str | None = None
        self.complete = False
        self._model_seen = False
        self._assistant = False
        self._content = False
        self._finished = False
        self._event_bytes = 0
        self._started = monotonic()
        self._first_event: float | None = None
        self._last_event = 0.0

    def timeout_problem(self, *, deadline: bool) -> str:
        kind = "total deadline" if deadline else "transport"
        timing = (
            "no stream events"
            if self._first_event is None
            else f"first event at {self._first_event:.1f}s, last event at {self._last_event:.1f}s"
        )
        return f"Homelab request timed out after {monotonic() - self._started:.1f}s ({kind}; {timing})"

    def decode(self, line: str) -> ServerSentEvent | None:
        # Limit multi-line events before the SDK joins their data fields.
        self._event_bytes = self._event_bytes + len(line.encode()) + 1 if line else 0
        if self._event_bytes > MAX_EVENT_BYTES:
            raise ProviderFailure()
        return super().decode(line)

    async def aiter_bytes(
        self, iterator: AsyncIterator[bytes]
    ) -> AsyncIterator[ServerSentEvent]:
        async def bounded() -> AsyncIterator[bytes]:
            remaining = MAX_STREAM_BYTES
            async for chunk in iterator:
                remaining -= len(chunk)
                if remaining < 0:
                    raise ProviderFailure()
                yield chunk

        done = None
        async for event in super().aiter_bytes(bounded()):
            self._last_event = monotonic() - self._started
            if self._first_event is None:
                self._first_event = self._last_event
            if done or event.event not in (None, "message"):
                raise ProviderFailure()
            if event.data == "[DONE]":
                done = event
                continue
            self._check(event)
            # Drain unsuccessful completions for usage, without forwarding
            # refusals or tool calls to the agent.
            if not self.problem:
                yield event

        if not (done and self._model_seen and self._finished and self._content):
            raise ProviderFailure()
        self.problem = self.problem or self.call.usage_problem()
        if self.problem:
            raise ProviderFailure()
        self.complete = True
        yield done

    def _check(self, event: ServerSentEvent) -> None:
        body = event.json()
        if body.get("error") is not None:
            raise ProviderFailure()
        if "model" in body:
            self._model_seen = True
            if body["model"] != self.call.selection.model:
                self.problem = "Unexpected provider model"

        usage = body.get("usage")
        if usage is not None:
            if self.call.usage is not None:
                raise ProviderFailure()
            counts = chat_usage(usage, self.call.selection)
            total = counts.prompt_tokens + counts.completion_tokens
            if usage.get("total_tokens", total) != total:
                raise ProviderFailure()
            self.call.usage = counts
        if body["choices"] == [] and usage is not None and self._finished:
            return
        match body["choices"]:
            case [{"index": index, "delta": dict() as delta} as choice] if (
                type(index) is int and index == 0 and not self._finished
            ):
                reason = choice.get("finish_reason")
            case _:
                raise ProviderFailure()

        role = delta.get("role")
        if role != "assistant" and not (self._assistant and role is None):
            raise ProviderFailure()
        self._assistant = True
        if (text := delta.get("content")) is not None:
            if not isinstance(text, str):
                raise ProviderFailure()
            self._content |= bool(text.strip())
        if reason == "length":
            self.problem = "Provider token limit reached"
        elif reason == "content_filter" or delta.get("refusal"):
            self.problem = "Provider refused the request"
        elif (
            reason not in (None, "stop")
            or delta.get("function_call") is not None
            or delta.get("tool_calls")
            or delta.get("server_tool_calls")
        ):
            self.problem = (
                "Expected one structured response in the final message content"
            )
        self._finished = reason is not None
        if usage is not None and not self._finished:
            raise ProviderFailure()
