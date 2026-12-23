import json
from base64 import b64encode
from hashlib import sha256

from examples.evaluation.viewer import render

DIGEST = sha256(b"synthetic garden journal").hexdigest()


def test_report_markup_stays_in_the_json_block() -> None:
    reports = {
        "A": "# Notes\n\n[E1 · garden.py:8–10](https://example.invalid/notes)",
        "B": "</ScRiPt><script>document.title = 'not report text'</script>",
        "C": '<img src="https://example.invalid/plant.png">',
        "D": "<!--<script> $script \n `a < b` & café",
    }
    page = render(reports, DIGEST)
    payload = page.split('type="application/json">')[1].split("</script>")[0]
    assert "<" not in payload
    assert json.loads(payload) == {"digest": DIGEST, "reports": reports}
    assert page.lower().count("</script>") == 2
    assert "example.invalid" not in page.replace(payload, "")


def test_only_anonymous_slots_are_included_even_when_a_report_is_missing() -> None:
    page = render({"C": "Third", "A": "First", "D": "Fourth", "other": "omit"}, DIGEST)
    payload = page.split('type="application/json">')[1].split("</script>")[0]
    reports = json.loads(payload)["reports"]
    assert list(reports) == list("ABCD")
    assert reports["B"] == ""
    assert '<button id="download" disabled' in page


def test_offline_module_and_policy_are_independent_of_report_text() -> None:
    page = render({key: "Sample" for key in "ABCD"}, DIGEST)
    script = page.split('<script type="module">')[1].split("</script>")[0]
    assert "from 'data:text/javascript;base64," in script
    assert "./vendor/" not in script
    assert "default-src 'none'" in page
    digest = b64encode(sha256(script.encode()).digest()).decode()
    assert f"script-src 'sha256-{digest}' data:" in page
    assert script in render({"A": "Another report"}, DIGEST)
