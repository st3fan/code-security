import json

import httpx2
import pytest

from codesec.cwe_mcp import Configuration, CweClient, Unavailable, configuration

ENDPOINT = "https://cwe.example/mcp"
TOKEN = "test-mcp-credential"


@pytest.fixture(autouse=True)
def configured(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CWE_MCP_ENDPOINT", ENDPOINT)
    monkeypatch.setenv("CWE_MCP_BEARER_TOKEN", TOKEN)


def test_configuration_is_optional_and_never_discloses_credentials(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert configuration() == Configuration(endpoint=ENDPOINT)
    for url in (
        "",
        "http://cwe.example/mcp",
        f"https://{TOKEN}@cwe.example/mcp",
        f"{ENDPOINT}?key={TOKEN}",
    ):
        monkeypatch.setenv("CWE_MCP_ENDPOINT", url)
        assert (
            configuration().problem and TOKEN not in configuration().model_dump_json()
        )
    monkeypatch.setenv("CWE_MCP_ENDPOINT", ENDPOINT)
    monkeypatch.delenv("CWE_MCP_BEARER_TOKEN")
    assert configuration().problem
    monkeypatch.delenv("CWE_MCP_ENDPOINT")
    assert configuration() == Configuration()


@pytest.mark.asyncio
async def test_classification_sends_bounded_utf8_and_keeps_only_the_primary() -> None:
    def handle(request: httpx2.Request) -> httpx2.Response:
        assert request.headers["Authorization"] == f"Bearer {TOKEN}"
        data = json.loads(request.content)
        if data["method"] == "notifications/initialized":
            return httpx2.Response(202)
        result: dict[str, object]
        if data["method"] == "initialize":
            result = {
                "protocolVersion": "2025-06-18",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "cwe-mcp", "version": "1"},
            }
        else:
            assert data["method"] == "tools/call"
            assert data["params"]["name"] == "classify_vulnerability"
            assert data["params"]["arguments"] == {
                "description": "test",
                "context": "é" * 2045,
                "live": True,
            }
            result = {
                "content": [],
                "structuredContent": {
                    "outcome": "answered",
                    "catalog_version": "5.1",
                    "ranked": [
                        {
                            "role": "primary",
                            "id": 532,
                            "name": "Log",
                            "explanation": "Logged.",
                        },
                        {
                            "role": "alternative",
                            "id": 256,
                            "name": "Storage",
                            "explanation": "Stored.",
                        },
                    ],
                },
            }
        return httpx2.Response(
            200, json={"jsonrpc": "2.0", "id": data["id"], "result": result}
        )

    client = CweClient(ENDPOINT, httpx2.MockTransport(handle))
    answer = await client.classify("test", "é" * 4096)
    assert (answer.id, answer.name, answer.version, answer.rationale) == (
        532,
        "Log",
        "5.1",
        "Logged.",
    )


@pytest.mark.asyncio
async def test_worker_rejects_changed_destination_and_same_origin_redirect() -> None:
    urls: list[str] = []

    def redirect(request: httpx2.Request) -> httpx2.Response:
        urls.append(str(request.url))
        return httpx2.Response(307, headers={"Location": "/other/mcp"})

    for endpoint in ("https://elsewhere.example/mcp", ENDPOINT):
        with pytest.raises(Unavailable):
            await CweClient(endpoint, httpx2.MockTransport(redirect)).lookup(532)
    assert urls == [ENDPOINT]
