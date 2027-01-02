"""Time synthetic Chat Completions on loopback, optionally through omlx-gateway."""

import argparse
import itertools
import json
import os
import secrets
import socket
import subprocess
import tempfile
import threading
from collections.abc import Generator, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from select import select
from time import monotonic, sleep

import httpx2
from openai._streaming import SSEDecoder
from pydantic import JsonValue, TypeAdapter

HOST = "127.0.0.1"
ROUTES = ("direct", "unprefixed", "prefixed")
CONTROLS = ("silent", "headers", "json", "sse")
CASES = CONTROLS + (
    "json-gap",
    "json-error",
    "sse-gap",
    "sse-parallel",
    "sse-error",
    "sse-truncated",
    "sse-no-usage",
    "sse-cancel",
)
JSON = TypeAdapter(JsonValue)
ERROR = {"error": {"message": "Synthetic failure", "type": "server_error"}}
TOOL = {
    "name": "record",
    "parameters": {
        "type": "object",
        "properties": {"page": {"type": "integer"}},
        "required": ["page"],
        "additionalProperties": False,
    },
    "strict": True,
}


def reply(model: str, case: str) -> tuple[object, list[object]]:
    """One keepalive and the exact terminal payload expected from the relay."""
    base = {"id": "chatcmpl-probe", "model": model, "created": 1}
    usage = {"prompt_tokens": 11, "completion_tokens": 7, "total_tokens": 18}
    call = {
        "id": "call_0",
        "type": "function",
        "function": {"name": "record", "arguments": '{"page":3}'},
    }
    if not case.startswith("sse"):
        message = {"role": "assistant", "content": None, "tool_calls": [call]}
        choice = {"index": 0, "message": message, "finish_reason": "tool_calls"}
        return None, [
            {**base, "object": "chat.completion", "choices": [choice], "usage": usage}
        ]

    chunk = {**base, "object": "chat.completion.chunk"}

    def event(delta: dict[str, object], finish: str | None = None) -> dict[str, object]:
        choice = {"index": 0, "delta": delta, "finish_reason": finish}
        return {**chunk, "choices": [choice]}

    # Interleave two reader calls. Post-reading turns request just one.
    pages = [3, 9] if case == "sse-parallel" else [3]
    events: list[object] = []
    for i in range(len(pages)):
        first = {
            "index": i,
            "id": f"call_{i}",
            "type": "function",
            "function": {"name": "record", "arguments": '{"page":'},
        }
        events.append(event({"tool_calls": [first]}))
    for i, page in enumerate(pages):
        last = {"index": i, "function": {"arguments": str(page) + "}"}}
        events.append(event({"tool_calls": [last]}))
    events.extend(
        [event({}, "tool_calls"), {**chunk, "choices": [], "usage": usage}, "[DONE]"]
    )
    return event({"role": "assistant", "content": ""}), events


@dataclass
class Timing:
    upload: float | None = None
    headers: float | None = None
    body: list[float] = field(default_factory=list)
    keepalives: int = 0
    first_event: float | None = None
    first_tool: float | None = None
    end: float | None = None
    disconnected: bool = False
    chunked: bool | None = None
    accel_no: bool | None = None

    def summary(self, start: float) -> dict[str, object]:
        def ms(t: float | None) -> float | None:
            return None if t is None else round((t - start) * 1000, 2)

        times = [
            t
            for t in (self.upload, self.headers, *self.body, self.end)
            if t is not None
        ]
        return {
            "upload_ms": ms(self.upload),
            "headers_ms": ms(self.headers),
            "first_body_ms": ms(self.body[0]) if self.body else None,
            "first_event_ms": ms(self.first_event),
            "first_tool_ms": ms(self.first_tool),
            "max_idle_ms": max(
                (round((b - a) * 1000, 2) for a, b in itertools.pairwise(times)),
                default=None,
            ),
            "end_ms": ms(self.end),
            "keepalives": self.keepalives,
            "disconnected": self.disconnected,
            "chunked": self.chunked,
            "accel_no": self.accel_no,
        }


@contextmanager
def endpoint(
    origin: str, key: str, binary: Path | None, route: str
) -> Generator[tuple[str, str]]:
    if route == "direct":
        yield origin, key
        return
    if not binary:
        raise ValueError("A gateway route needs --gateway")
    with socket.socket() as sock:
        sock.bind((HOST, 0))
        port = sock.getsockname()[1]
    address = f"{HOST}:{port}"
    token = secrets.token_hex(32)
    with tempfile.TemporaryDirectory() as history:
        env = {
            "OMLX1_ENDPOINT": origin,
            "OMLX1_API_KEY": key,
            "GATEWAY_API_KEY": token,
            "GATEWAY_BIND_ADDR": address,
            "GATEWAY_USAGE_DIR": history,
            "GATEWAY_DASHBOARD_PASSWORD": secrets.token_hex(32),
        }
        if route == "prefixed":
            env["OMLX1_PREFIX"] = "Studio"
        with subprocess.Popen(
            [binary.resolve()],
            env=env,
            cwd=history,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        ) as child:
            try:
                deadline = monotonic() + 5
                while child.poll() is None and monotonic() < deadline:
                    try:
                        with socket.create_connection((HOST, port), timeout=0.2):
                            break
                    except OSError:
                        sleep(0.02)
                else:
                    raise RuntimeError("Gateway did not start")
                yield f"http://{address}", token
            finally:
                child.terminate()
                try:
                    child.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    child.kill()


def receive(
    response: httpx2.Response, client: Timing, case: str, model: str, deadline: float
) -> str:
    """Compare application events independently of how HTTP groups their bytes."""
    client.headers = monotonic()
    client.chunked = response.headers.get("transfer-encoding") == "chunked"
    client.accel_no = response.headers.get("x-accel-buffering") == "no"

    def read() -> Iterator[bytes]:
        remaining = 1024 * 1024
        for data in response.iter_raw():
            client.body.append(monotonic())
            remaining -= len(data)
            if remaining < 0 or monotonic() > deadline:
                raise ValueError("Response exceeded probe limits")
            yield data

    if response.status_code != 200:
        for _ in read():
            pass
        return "http-error"
    sse = case.startswith("sse")
    media = "text/event-stream" if sse else "application/json"
    if response.headers.get("content-type", "").split(";")[0] != media:
        return "wrong-content-type"
    heartbeat, expected = reply(model, case)
    if not sse:
        raw = b"".join(read())
        client.keepalives = len(raw) - len(raw.lstrip(b" "))
        body = JSON.validate_json(raw)
        if body == ERROR:
            return "late-error"
        if body != expected[0]:
            return "invalid-reply"
        client.first_tool = monotonic()
        return "complete"

    observed: list[object] = []
    for event in SSEDecoder().iter_bytes(read()):
        if client.first_event is None:
            client.first_event = monotonic()
        item = event.data if event.data == "[DONE]" else JSON.validate_json(event.data)
        if item == heartbeat and not observed:
            client.keepalives += 1
            if case == "sse-cancel":
                return "cancelled"
            continue
        if item == ERROR:
            return "late-error"
        if item == expected[0] and client.first_tool is None:
            client.first_tool = monotonic()
        observed.append(item)
    if observed == expected[:-1]:
        return "missing-done"
    if observed == expected[:-2] + ["[DONE]"]:
        return "missing-usage"
    return "complete" if observed == expected else "invalid-reply"


def probe(
    case: str,
    *,
    duration: float,
    interval: float,
    route: str = "direct",
    gateway: Path | None = None,
    accel: bool = True,
) -> dict[str, object]:
    """Dispatch once and compare origin writes with client reads on the same clock."""
    if case not in CASES or route not in ROUTES:
        raise ValueError("Unknown case or route")
    if not (
        0.1 <= duration <= 600
        and 0.01 <= interval <= 600
        and duration / interval <= 1000
    ):
        raise ValueError(
            "Use 0.1–600 s, an interval of 0.01–600 s and at most 1000 intervals"
        )
    sse = case.startswith("sse")
    model = "Studio/fixture" if route == "prefixed" else "fixture"
    request: dict[str, object] = {
        "model": model,
        "messages": [{"role": "user", "content": "Record the page."}],
        "tools": [{"type": "function", "function": TOOL}],
        "parallel_tool_calls": case == "sse-parallel",
        "stream": sse,
    }
    if sse:
        request["stream_options"] = {"include_usage": True}
    pulse, result = reply("fixture", case)
    if case == "json-error":
        result = [ERROR]
    elif case == "sse-error":
        result = [result[0], ERROR, "[DONE]"]
    elif case == "sse-truncated":
        result.pop()
    elif case == "sse-no-usage":
        result.pop(-2)

    def frame(value: object) -> bytes:
        data = (
            value
            if isinstance(value, str)
            else json.dumps(value, separators=(",", ":"))
        )
        return f"data: {data}\n\n".encode() if sse else data.encode()

    keepalive = frame(pulse) if sse else b" "
    tail = b"".join(frame(item) for item in result)
    grace = interval / 5
    media = "text/event-stream" if sse else "application/json"
    key = secrets.token_hex(32)
    origin, client = Timing(), Timing()
    finished = threading.Event()
    requests = 0

    class Origin(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        disable_nagle_algorithm = True
        timeout = 3

        def log_message(self, format: str, *args: object) -> None:
            pass

        def do_GET(self) -> None:
            if (
                self.path != "/v1/models"
                or self.headers.get("Authorization") != f"Bearer {key}"
            ):
                self.send_error(404)
                return
            catalog = b'{"object":"list","data":[{"id":"fixture","object":"model","owned_by":"test"}]}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(catalog)))
            self.end_headers()
            self.wfile.write(catalog)

        def do_POST(self) -> None:
            nonlocal requests
            if (
                self.path != "/v1/chat/completions"
                or self.headers.get("Authorization") != f"Bearer {key}"
            ):
                self.send_error(404)
                return
            requests += 1
            try:
                size = int(self.headers.get("Content-Length", "0"))
                if requests != 1 or not 0 < size <= 4096:
                    raise ValueError()
                body = JSON.validate_json(self.rfile.read(size))
                origin.upload = monotonic()
                if body != {**request, "model": "fixture"}:
                    raise ValueError()
                self.respond()
            except ValueError:
                self.send_error(400)
            except ConnectionError:
                origin.disconnected = True
            finally:
                origin.end = monotonic()
                finished.set()

        def respond(self) -> None:
            begin = monotonic()

            def wait(offset: float) -> None:
                # No pipelining. Watch for a peer close even during a silent gap.
                if select(
                    [self.connection], [], [], max(0, begin + offset - monotonic())
                )[0]:
                    raise ConnectionAbortedError()

            fixed = case == "silent" or (case.startswith("json") and duration <= grace)
            if fixed:
                wait(duration)
            elif case.startswith("json"):
                wait(grace)
            self.send_response(200)
            self.send_header("Content-Type", media)
            self.send_header("Cache-Control", "no-store")
            if sse and accel:
                self.send_header("X-Accel-Buffering", "no")
            if fixed:
                self.send_header("Content-Length", str(len(tail)))
            else:
                self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            origin.headers = monotonic()
            origin.chunked = not fixed
            origin.accel_no = sse and accel

            def send(data: bytes) -> None:
                self.wfile.write(data if fixed else b"%x\r\n%s\r\n" % (len(data), data))
                origin.body.append(monotonic())

            if not fixed and case != "headers":
                at = 0.0 if sse else grace
                while at < duration:
                    wait(at)
                    send(keepalive)
                    origin.keepalives += 1
                    if sse and origin.first_event is None:
                        origin.first_event = origin.body[-1]
                    if case == "json-gap":
                        break
                    # At 180 s, pause after the 30 s event and resume at 165 s.
                    at = round(at + interval, 9)
                    if case == "sse-gap" and duration / 6 < at < duration * 11 / 12:
                        at = duration * 11 / 12
            wait(duration)
            if sse:
                # Split a data line across HTTP chunks, then coalesce the remaining events.
                send(tail[:13])
                send(tail[13:])
            else:
                send(tail)
            if case != "json-error":
                origin.first_tool = origin.body[-1]
            if not fixed:
                self.wfile.write(b"0\r\n\r\n")

    def trace(name: str, info: dict[str, object]) -> None:
        if name == "http11.send_request_body.complete":
            client.upload = monotonic()

    with ThreadingHTTPServer((HOST, 0), Origin) as server:
        thread = threading.Thread(
            target=server.serve_forever, args=(0.02,), daemon=True
        )
        thread.start()
        status = None
        try:
            with (
                endpoint(
                    f"http://{HOST}:{server.server_port}", key, gateway, route
                ) as (url, token),
                httpx2.Client(
                    base_url=url,
                    trust_env=False,
                    follow_redirects=False,
                    headers={
                        "Authorization": f"Bearer {token}",
                        "Accept-Encoding": "identity",
                    },
                ) as http,
            ):
                started = monotonic()
                try:
                    with http.stream(
                        "POST",
                        "/v1/chat/completions",
                        json=request,
                        extensions={"trace": trace},
                        timeout=duration + 5,
                    ) as response:
                        status = response.status_code
                        outcome = receive(
                            response, client, case, model, started + duration + 5
                        )
                except httpx2.TimeoutException:
                    outcome = "timeout"
                except httpx2.HTTPError:
                    outcome = "interrupted"
                except ValueError:
                    outcome = "invalid-reply"
                client.end = monotonic()
                client.disconnected = outcome in ("interrupted", "timeout", "cancelled")
                # Observe cancellation before terminating the relay ourselves.
                if requests:
                    finished.wait(timeout=1)
                upstream = origin.summary(started)
        finally:
            server.shutdown()
            thread.join()
    return {
        "case": case,
        "route": route,
        "duration_s": duration,
        "interval_s": interval,
        "posts": requests,
        "status": status,
        "outcome": outcome,
        "origin": upstream,
        "client": client.summary(started),
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--gateway",
        type=Path,
        help="Trusted local executable; adds both gateway routes",
    )
    parser.add_argument("--route", choices=ROUTES, help="Run just this route")
    parser.add_argument("--case", choices=CASES, nargs="+", default=CONTROLS)
    parser.add_argument(
        "--duration", type=float, default=1, help="Seconds until the tool reply"
    )
    parser.add_argument(
        "--interval",
        type=float,
        help="Keepalive seconds (default: duration/5, at most 10)",
    )
    parser.add_argument(
        "--no-accel",
        action="store_true",
        help="Omit X-Accel-Buffering: no on upstream SSE",
    )
    args = parser.parse_args()
    if args.gateway and not (
        args.gateway.is_file() and os.access(args.gateway, os.X_OK)
    ):
        parser.error("--gateway must name a trusted local executable")
    routes = (args.route,) if args.route else ROUTES if args.gateway else ("direct",)
    interval = (
        args.interval if args.interval is not None else min(10, args.duration / 5)
    )
    passed = True
    for route in routes:
        for case in args.case:
            try:
                row = probe(
                    case,
                    route=route,
                    gateway=args.gateway,
                    duration=args.duration,
                    interval=interval,
                    accel=not args.no_accel,
                )
            except ValueError as error:
                parser.error(str(error))
            except RuntimeError, OSError:
                raise SystemExit(
                    "Could not start local probe. Check the gateway executable and loopback access."
                ) from None
            print(json.dumps(row), flush=True)
            passed &= row["outcome"] == "complete" and row["posts"] == 1
    raise SystemExit(0 if passed else 1)
