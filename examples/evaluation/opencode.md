# Manual OpenCode comparison

Use this kit for **one approved, billable session**. Extract it in a new private folder outside any repository, with no parent project instructions. Only `input/` belongs in the session. It contains the approved text, with `AGENTS.md` renamed to `AGENTS.md.txt` so OpenCode treats it as evidence. Do not use a fresh clone, prior reports or a knowledge base.

## Start a clean session

Use the OpenCode version in `session.json`. Make your own OpenAI API key available locally as `OPENAI_API_KEY`. From the extracted folder, run this command in a macOS or Linux terminal with Python 3. It starts the interactive client in `input/` with an empty home directory and the supplied profile. It does **not** paste the prompt.

```sh
python3 -c '
import os, pathlib, shutil, subprocess, tempfile, json
root = pathlib.Path.cwd()
exe = shutil.which("opencode")
assert exe, "Install the approved OpenCode version first"
session = json.loads((root / "session.json").read_text())
env = dict(HOME=tempfile.mkdtemp(prefix="review-"), PATH=os.environ["PATH"],
           TERM=os.getenv("TERM", "xterm-256color"), OPENAI_API_KEY=os.environ["OPENAI_API_KEY"],
           OPENCODE_CONFIG_CONTENT=(root / "config.json").read_text())
for name in "PROJECT_CONFIG AUTOUPDATE MODELS_FETCH CLAUDE_CODE EXTERNAL_SKILLS DEFAULT_PLUGINS".split():
    env["OPENCODE_DISABLE_" + name] = "true"
os.chdir(root / "input")
def inspect(*args):
    return subprocess.check_output([exe, "--pure", *args], env=env, text=True).strip()
if inspect("--version") != session["version"] or session["model"] not in inspect("models", "openai").splitlines():
    raise SystemExit("Version or model mismatch. Stop here.")
tools = json.loads(inspect("debug", "agent", "reviewer"))["tools"]
if sorted(k for k, v in tools.items() if v) != sorted(session["tools"]):
    raise SystemExit("Tool permissions differ. Stop here.")
print("Private session home:", env["HOME"], flush=True)
os.execve(exe, [exe, "--pure", "--agent", "reviewer", "--model", session["model"]], env)
'
```

Confirm `reviewer` and `openai/gpt-6.2-sol` before pasting **all of `prompt.md`** once. Allow only `read`, `glob` and `grep` inside `input/`. Never approve additional permissions. Stop if the model or settings differ. This profile requests a 262,144-token context and 8,192 output tokens per response. OpenCode manages its own calls and may make additional requests. There is no session-wide spending cap. Stop at 30 minutes and report incomplete work rather than restarting.

## Return two files

1. Copy the raw Markdown responses, including the `<<<FILE …>>>` and `<<<END>>>` lines, into **`report.md`** beside `session.json`. Preserve the text and line breaks. If asked to continue between documents, reply `Continue` in the same session and record this in `interventions`. Do not edit or regenerate the review.
2. In **`session.json`**, keep the supplied identifiers and settings. Fill in the number of individual observation **files** and group files. Record elapsed time and your own active time in seconds, interventions, calls, tokens and estimated USD where available. Leave unknowns `null`, including cost if the client shows zero without a known price. If you have a read trace, enter original paths with inclusive line ranges, including repeats, like `[{"path":"README.md","start":1,"end":12}]`. Otherwise leave `reads` as `null`. Set `complete` to `true` only if all six V4 stages finished and the 15 standard documents and every individual file are present.

Return only those two files privately. Do not send credentials, the private session home or a session database. Keep partial results if interrupted.
