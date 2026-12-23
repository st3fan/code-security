"""Build one self-contained, anonymous comparison page from the checkout."""

import json
from base64 import b64encode
from hashlib import sha256
from pathlib import Path
from string import Template

FRONTEND = Path(__file__).resolve().parents[2] / "frontend"


def render(reports: dict[str, str], digest: str) -> str:
    # Inline the existing token renderer, including its one ES module import.
    marked = (
        (FRONTEND / "vendor/marked.esm.js")
        .read_bytes()
        .partition(b"//# sourceMappingURL")[0]
    )
    content = (FRONTEND / "content.js").read_text(encoding="utf-8")
    script = content.replace(
        "./vendor/marked.esm.js",
        "data:text/javascript;base64," + b64encode(marked).decode(),
    ) + Path(__file__).with_suffix(".js").read_text(encoding="utf-8")

    # Even a literal </script> in a report must stay inside the JSON data block.
    data = {"digest": digest, "reports": {key: reports.get(key, "") for key in "ABCD"}}
    template = Path(__file__).with_suffix(".html").read_text(encoding="utf-8")
    return Template(template).substitute(
        data=json.dumps(data).replace("<", r"\u003c"),
        script=script,
        script_hash=b64encode(sha256(script.encode()).digest()).decode(),
        mark=(FRONTEND / "mark.svg").read_text(encoding="utf-8"),
        font=b64encode((FRONTEND / "inter.woff2").read_bytes()).decode(),
        font_license=(FRONTEND / "inter-license.txt").read_text(encoding="utf-8"),
        marked_license=(FRONTEND / "vendor/marked-LICENSE.txt").read_text(
            encoding="utf-8"
        ),
    )
