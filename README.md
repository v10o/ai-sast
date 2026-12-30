# ai-sast

**Find security vulnerabilities in your code with an AI model that runs on your own machine.**

`ai-sast` scans a project, flags suspicious code with security rules, and asks a local AI model to
confirm each finding, explain it and suggest a fix. The model also reads your riskiest files directly
to catch bugs rules can't see, such as missing permission checks.

You get a report in your terminal, as a file (Markdown, JSON, SARIF), or as a web page in your browser.

---

## Contents

- [Requirements](#requirements)
- [Install](#install)
- [Quick start](#quick-start)
- [Choosing a model](#choosing-a-model)
- [Common tasks](#common-tasks)
- [Write your own rules in plain English](#write-your-own-rules-in-plain-english)
- [Reading the report](#reading-the-report)
- [Desktop app](#desktop-app)
- [Command reference](#command-reference)
- [Privacy](#privacy)
- [Troubleshooting](#troubleshooting)
- [Uninstall](#uninstall)
- [How it works](#how-it-works)

---

## Requirements

| You need | Why | Get it |
|---|---|---|
| Linux or macOS | Supported platforms (Windows: use WSL) | |
| [uv](https://docs.astral.sh/uv/) **or** Python 3.11+ | Installs and runs ai-sast | `curl -LsSf https://astral.sh/uv/install.sh \| sh` |
| [Ollama](https://ollama.com) (or another local model server) | Runs the AI model | See ollama.com |
| git | Finds the files in your project | Usually already installed |

Semgrep is optional; install it for many more rules (see [Add more rules](#add-more-rules)).

---

## Install

### Install globally (recommended)

Makes the `ai-sast` command available in every folder.

From a local copy of this repository:

```bash
uv tool install --editable ~/workspace/projects/ai-sast
```

Or with the installer script (it asks whether to install globally or for one project):

```bash
curl -fsSL https://raw.githubusercontent.com/OWNER/ai-sast/main/install.sh | sh
```

> The `curl` command works once this repository is published on GitHub. Until then, use the local
> copy: `sh install.sh --global --source ~/workspace/projects/ai-sast`.

Check it worked:

```bash
ai-sast --version
```

If you see `command not found`, add `~/.local/bin` to your PATH:

```bash
echo 'export PATH="$HOME/.local/bin:$PATH"' >> ~/.bashrc && source ~/.bashrc
```

(Use `~/.zshrc` if you use zsh.)

### Install for one project only

Puts ai-sast inside the project's `.ai-sast/` folder and touches nothing else. The folder ignores itself
in git, so it is never committed.

```bash
cd my-project
curl -fsSL https://raw.githubusercontent.com/OWNER/ai-sast/main/install.sh | sh -s -- --scope
./.ai-sast/bin/ai-sast --version
```

### Installer options

Add these after `sh -s --`, for example `… | sh -s -- --global --with-semgrep`.

| Option | What it does |
|---|---|
| `--global` | Install for your user (`~/.local/bin/ai-sast`) |
| `--scope [DIR]` | Install into `DIR/.ai-sast` (default: current folder) |
| `--with-semgrep` | Also install Semgrep for extra rules |
| `--version TAG` | Install a specific version, e.g. `v0.1.0` |
| `--source PATH_OR_URL` | Install from a local copy or another git repository |
| `--uninstall` | Remove ai-sast (combine with `--global` or `--scope`) |
| `-y` | Don't ask questions; use the defaults |

### Docker image (for CI/CD)

The image holds the scanner only (with Semgrep and git). You mount your checkout into it at run time,
and the report is written back into that checkout, where your pipeline can upload it as an artifact.

The image is built and published by this repository as `ghcr.io/v10o/ai-sast`, so a pipeline can pull
it instead of building it. To build it yourself, use `docker build -t ai-sast .`.

```bash
docker run --rm -e AI_SAST_API_KEY -v "$PWD:/src" ghcr.io/v10o/ai-sast \
  scan . --provider ollama --base-url https://ollama.com --model deepseek-v4.1-flash \
  --allow-remote --format sarif -o /src/ai-sast-report.sarif
```

- **Paths are inside the container.** The checkout is mounted at `/src`, which is also the working
  directory, so `scan .` covers the whole project and report paths are relative to its root. Write
  the report under `/src` (`-o /src/...`) for it to land in the checkout. The container runs as root,
  so the files it writes there are owned by root.
- **Pass `--format`.** The default is Markdown whatever the file name in `-o` ends with.
- **Exit codes pass through.** `--fail-on high` makes the run exit `1`, which fails the job. Upload
  the report in an "always" step so it is published when the job fails too.
- **Scans use a model in Ollama's cloud.** Set `AI_SAST_API_KEY` to an API key of your Ollama
  account (create one at https://ollama.com/settings/keys), stored as a secret, and point ai-sast at
  Ollama's hosted API as in the example above, which forwards the key from your environment. The
  scanner's default model is `deepseek-v4.1-flash:cloud`; the hosted API lists the same model as
  `deepseek-v4.1-flash`, without `:cloud`. **Your code is sent to Ollama's servers**, which is why
  `--allow-remote` is required.
- **Or use a model server you run yourself.** Inside the container `localhost` is the container, so
  the model server has to be given with `--base-url`, for example `http://ollama:11434` for a service
  in the same network. Such an address is not `localhost`, so ai-sast also needs `--allow-remote`. For
  a scan with no model, use `--rules-only`.
- **Semgrep's default rule pack is downloaded on every scan.** On a runner without internet access,
  pass `--semgrep-config` with a local rule file or folder, or `--no-semgrep`. Otherwise the scan
  waits about a minute and a half and then uses the built-in rules only.
- **`--diff REF` needs the git history.** The checkout must contain `.git` and the ref, which means a
  full clone rather than a shallow one in most CI setups.
- **`--format pdf` is not available.** The image has no browser to print the PDF, so use `--format html`.

### GitHub Action

Other repositories can run a scan with the `scan` action, which pulls the image from GitHub Packages.
Add it as a step in any workflow. Findings never fail the job: the action reports how many it found
at each severity, and your workflow decides what to do with them.

```yaml
permissions:
  contents: read
  packages: read          # pull the image
  security-events: write  # upload the report to code scanning
steps:
  - uses: actions/checkout@v4
    with:
      fetch-depth: 0        # only needed for `diff`
  - id: scan
    uses: v10o/ai-sast/.github/actions/scan@v1
    with:
      ollama-api-key: ${{ secrets.OLLAMA_API_KEY }}   # an API key of an Ollama account
  - name: Fail on high or critical findings
    if: steps.scan.outputs.high != '0' || steps.scan.outputs.critical != '0'
    run: |
      echo "critical: ${{ steps.scan.outputs.critical }}, high: ${{ steps.scan.outputs.high }}"
      exit 1
  # The action has already uploaded the reports as an artifact. This step adds the SARIF report
  # to code scanning.
  - if: always()
    uses: github/codeql-action/upload-sarif@v3
    with:
      sarif_file: ai-sast-report.sarif
```

The step above scans with the scanner's default model, which runs in Ollama's cloud, so your code is
sent to Ollama's servers. `OLLAMA_API_KEY` is a repository secret holding an API key of your Ollama
account, created at https://ollama.com/settings/keys. Set `model` to use a different model.

The action writes the report in the format you asked for, and a JSON report and an HTML report next to
it. It uploads all three as an artifact named `ai-sast-report`, and shows a table of the findings in
the job's summary. Set `upload: false` to leave the files in the workspace without uploading them,
and `artifact-name` to name the artifact differently.

The action only fails when the scan cannot run, for example because the model server is unreachable.
The `Fail on high or critical findings` step is where this workflow sets its own standard; change the
severities it checks, or remove the step, to set a different one. The action reports these outputs:

| Output | Meaning |
| --- | --- |
| `total` | Number of findings in the report |
| `critical`, `high`, `medium`, `low`, `info` | Number of findings at that severity |
| `model-calls` | Requests the model answered. Zero means the model was never reached, for example because a key was refused. |
| `report-files` | The three report files, one path per line |

To scan without a model, set `rules-only: true` instead. To use a model server you run yourself, set
`model` and `base-url`: inside the container `localhost` is the container itself, so `base-url` must
be an address the runner's containers can reach, and such an address needs `allow-remote: true`
because your code is sent to that server:

```yaml
  - uses: v10o/ai-sast/.github/actions/scan@v1
    with:
      model: qwen2.5-coder:7b
      base-url: http://<model-host>:11434
      allow-remote: true
```

| Input | Purpose |
| --- | --- |
| `root` | Folder to scan (default `.`) |
| `output` | Report file, relative to `root` (default `ai-sast-report.sarif`) |
| `format` | `sarif` (default), `md`, `json` or `html` |
| `rules-only` | `true` to scan without a model (default `false`) |
| `ollama-api-key` | API key of an Ollama account; the scan then uses a model in its cloud. Pass it from a secret |
| `model`, `provider`, `base-url` | The model to use; see the notes on the image above |
| `allow-remote` | `true` to allow a model server that is not on localhost |
| `api-key` | API key for an OpenAI-compatible server; pass it from a secret |
| `diff` | Report only on lines changed since a git ref |
| `semgrep-config`, `no-semgrep` | Which Semgrep rules to use |
| `extra-args` | Any other `ai-sast scan` options |
| `exclude` | Files and folders to leave out, one pattern per line |
| `upload` | `true` to upload the reports as an artifact (default), `false` to only leave them in the workspace |
| `artifact-name` | Name of the uploaded artifact (default `ai-sast-report`) |
| `image` | Scanner image (default `ghcr.io/v10o/ai-sast:latest`; pin a release for a fixed version) |

To run the container yourself instead, see [Docker image (for CI/CD)](#docker-image-for-cicd).

#### Leaving files and folders out of a scan

The scanner's own skip list and `.gitignore` cannot do this for files that git tracks, because git
lists every tracked file even when an ignore rule matches it. Use `exclude` in the action, or
`--exclude` on the command line, once per pattern:

```yaml
  - id: scan
    uses: v10o/ai-sast/.github/actions/scan@v1
    with:
      ollama-api-key: ${{ secrets.OLLAMA_API_KEY }}
      exclude: |
        docs/examples/
        fixtures
        *.spec.ts
```

- **A name without a slash** matches a folder or file of that name at any depth: `fixtures`, `*.spec.ts`.
- **Any other pattern** is matched from the root of the scanned folder. A folder pattern such as
  `docs/examples/` matches the folder and everything below it. In a glob, `*` stays within one folder
  and `**` spans any number of them: `docs/*.py`, `docs/**/*.py`.

Excluded paths are removed before any stage runs, so no rule engine and no model request sees them.

---

## Quick start

**1. Get a model and check it's ready**

```bash
ollama pull qwen2.5-coder:7b
ai-sast check
```

You should see `ai-sast: ollama at http://localhost:11434, model qwen2.5-coder:7b`.

**2. Scan a project**

```bash
cd my-project
ai-sast scan
```

The report prints in your terminal. A scan takes from seconds to a few minutes, depending on the model
and project size.

**3. View it in your browser**

```bash
ai-sast scan --format json -o ai-sast-report.json
ai-sast serve --open
```

Your browser opens the report at http://localhost:8765. Press `Ctrl+C` in the terminal to stop it.

That's it. Run `ai-sast help` any time for the full list of commands.

---

## Choosing a model

Use `--model NAME` on any command, or set it once so you never have to type it:

```bash
echo 'export AI_SAST_MODEL=qwen2.5-coder:7b' >> ~/.bashrc
```

| Model | Size | Notes |
|---|---|---|
| `qwen2.5-coder:7b` | ~5 GB | **Default.** Good balance; fits an 8 GB GPU |
| Code models of 14B–32B | 9–20 GB | Noticeably better at finding logic bugs; need more memory |
| Small models (2B–4B) | 2–7 GB | Fast, but miss more and make more mistakes |

Tips:

- **Thinking models** (Qwen 3, Gemma 4, DeepSeek) can reason before answering. Add `--think` for better
  accuracy; scans get several times slower.
- **Ollama `:cloud` models** (for example `deepseek-v4.1-flash:cloud`) work, but your code is sent to
  Ollama's servers. Models you pulled show a size in `ollama list`; cloud models show `-`.
- **Other model servers** (LM Studio, llama.cpp, vLLM) work through their OpenAI-compatible API:

  ```bash
  ai-sast scan --provider openai --base-url http://localhost:1234/v1 --model qwen2.5-coder-7b-instruct
  ```

---

## Common tasks

### Scan a specific folder

```bash
ai-sast scan path/to/project
```

### Save the report to a file

```bash
ai-sast scan -o report.md                              # Markdown, easy to read or share
ai-sast scan --format json -o ai-sast-report.json      # for `ai-sast serve`
ai-sast scan --format sarif -o results.sarif           # for GitHub code scanning
ai-sast scan --format pdf   -o security-report.pdf      # a shareable PDF
```

### Only check what changed (great for pull requests)

Reports only problems on lines changed since another branch:

```bash
ai-sast scan --diff origin/main
```

### Fail a CI build when serious problems are found

```bash
ai-sast scan --diff origin/main --fail-on high
```

Exits with code `1` if any finding is `high` or `critical`.

### Accept existing findings and only see new ones

Useful when adopting ai-sast on an older project. Record today's findings once:

```bash
ai-sast scan --baseline .ai-sast-baseline.json --write-baseline
```

From then on, findings already in the baseline are hidden:

```bash
ai-sast scan --baseline .ai-sast-baseline.json
```

### Make a scan faster

```bash
ai-sast scan --rules-only        # no AI at all, instant, but noisier
ai-sast scan --no-review         # AI only confirms rule hits; skips reading files
ai-sast scan --workers 4         # parallel requests (set OLLAMA_NUM_PARALLEL=4 for Ollama)
```

### Watch and cap the tokens the model uses

Every scan tracks the tokens sent to and received from the model (Ollama and OpenAI-compatible
servers report them on each response; if one doesn't, ai-sast estimates from the prompt size).
The totals land in the report, and by default a scan stops before spending more than
**1,000,000 tokens in total** — it leaves the rest of the candidates untriaged instead of
failing:

```bash
ai-sast scan --live-tokens                 # live counter in the terminal while the scan runs
ai-sast scan --token-limit 250000          # a tighter budget for this scan
ai-sast scan --token-limit 0               # no cap
echo 'export AI_SAST_TOKEN_LIMIT=1000000' >> ~/.bashrc   # set the default once
```

When the limit is hit the report says so (`Tokens: … limit_reached` in JSON; a warning on the
terminal), so you can spot scans that were cut short.

**Triage cannot starve the review.** Triage looks at every rule hit, so on a large repo it would use
the whole budget and the AI review — the only stage `--focus` affects — would never run. When both
stages are enabled, triage is capped at 40% of `--token-limit` and the rest is kept for review. The
scan also estimates its token need up front and warns if it cannot finish:

```
ai-sast: warning: this scan needs roughly 1,722,458 tokens but --token-limit is 1,000,000; it will stop partway
ai-sast: warning: triage needs ~1,362,458 and is capped at 400,000, leaving 600,000 for review
ai-sast: warning: --no-triage spends the whole budget on AI review (the stage --focus affects); or raise --token-limit
```

### Make a scan more thorough

```bash
ai-sast scan --max-review-files 60    # AI reads more files (default 20)
ai-sast scan --think                  # thinking models reason first
ai-sast scan --min-confidence 0.3     # show findings the model is less sure about
```

### Look only for the issues you care about

`--focus` tells the AI review what to look for, in plain English. Instead of the built-in list of
security categories, the model reports only problems matching your description:

```bash
ai-sast scan --focus "SSRF and missing authorization checks"
ai-sast scan --focus "race conditions in payment code, and any place a user id from the request is trusted"
ai-sast scan --focus-file security-focus.md      # longer instructions from a file
```

`--focus-file` takes a Markdown or text file, which is handy for a standing checklist you keep in
the repo. Using both combines the inline text and the file.

Focus only narrows the **AI review** (the stage where the model reads files); rule hits are still
generated and triaged as usual, because a rule you already trust should keep firing. The focus text
is echoed on the terminal and recorded in the report (`Review focus:` in Markdown, `stats.focus` in
JSON, and a "review focus" item in the web page), so a report always says what the scan looked for.

### See what's happening during a scan

```bash
ai-sast scan -v
```

### Add more rules

The easiest way is to [write rules in plain English](#write-your-own-rules-in-plain-english).

ai-sast also has about 20 built-in rules. [Semgrep](https://semgrep.dev) adds thousands more and is
used automatically once installed:

```bash
uv tool install semgrep
```

(Or reinstall with the installer's `--with-semgrep` option.) Choose which Semgrep rules to use:

```bash
ai-sast scan --semgrep-config p/react               # a rule pack from the Semgrep registry
ai-sast scan --semgrep-config my-rules.yml          # your own rules file
ai-sast scan --semgrep-config rules/                # a folder of rule files
```

A minimal rules file:

```yaml
rules:
  - id: token-in-localstorage
    languages: [typescript, javascript]
    severity: WARNING            # ERROR = high, WARNING = medium, INFO = low
    message: Auth token stored in localStorage is readable by any XSS
    metadata: { cwe: "CWE-922" }
    pattern: localStorage.setItem($KEY, $TOKEN)
```

Registry packs (`p/...`) are downloaded from the internet; local rule files are not.

---

## Write your own rules in plain English

You don't need to learn a rule language. Describe what to catch in a Markdown file, and ai-sast turns
each description into a Semgrep rule using your model, tests it, and enforces it in every scan.

> Requires Semgrep (`uv tool install semgrep`) and a model. Without Semgrep, your rules are still given
> to the AI review, but aren't checked line by line.

**1. Create the rules file** in the root of the project you scan:

```bash
ai-sast rules init
```

This creates `ai-sast-rules.md` with two example rules to edit.

**2. Write one rule per `##` heading**, in plain English:

```markdown
## Don't keep auth tokens in browser storage
Flag code that saves an access token, JWT or session id with localStorage.setItem
or sessionStorage.setItem. Tokens there can be stolen by any XSS.
Severity: high

## Don't redirect to URLs from the query string
Flag code that sends the browser to a URL read from the query string without checking it.
Severity: medium
Languages: typescript
```

- The heading is the rule's name; the text below it says what to catch. Be specific: name the functions,
  variables or patterns you mean.
- `Severity:` is optional: `critical`, `high`, `medium` or `low`.
- `Languages:` is optional, for example `typescript, python`. Otherwise ai-sast picks the languages from
  your project.

**3. Scan as usual.** `ai-sast scan` finds `ai-sast-rules.md` in the scanned folder automatically:

```bash
ai-sast scan
```

Or point at a rules file anywhere: `ai-sast scan --rules path/to/rules.md`.

### What happens behind the scenes

- Each rule is translated into a Semgrep rule and saved in `ai-sast-rules.generated.yml`, next to your
  Markdown file. Open it to see exactly what will be matched.
- Every translated rule is tested: the model writes an example of code that breaks the rule, and the
  rule must catch it. If not, the model gets the error and tries again (3 attempts). Rules that still
  fail are skipped with a warning and listed at the top of the generated file.
- Rules are only re-translated when you change their text, so scans stay fast. Commit both files so
  your team and CI share the same rules.
- Matches are still checked by the model, which keeps a match only if the code really does what your
  rule forbids. Your rules can be broad; the model removes the false alarms.
- Your rules are also given to the AI review, which catches cases a code pattern can't describe.

### Useful commands

```bash
ai-sast rules compile            # translate now and check the result, without scanning
ai-sast rules compile --force    # re-translate every rule (e.g. after switching to a better model)
ai-sast rules compile team.md    # a rules file with another name
```

If a rule keeps failing, make its description more concrete ("flag calls to `logger.info` with a
`password` argument" works better than "don't leak secrets"), or try a bigger model.

---

## Reading the report

Each finding shows:

| Field | Meaning |
|---|---|
| **Severity** | `critical`, `high`, `medium`, `low`, `info`: how bad it is if exploited |
| **Location** | File and line, e.g. `src/api/users.ts:42` |
| **CWE** | The standard weakness type, e.g. `CWE-89` is SQL injection (links to a description in the web page) |
| **Confidence** | How sure the model is, from 0 to 100% |
| **Source** | `rule · <name>`: a rule flagged it and the model confirmed it. `AI review`: the model found it by reading the file |
| **Explanation** | Why it's a problem |
| **Data flow** | How attacker-controlled input reaches the dangerous code |
| **Fix** | What to change |

**Test code is left out of the report by default.** Test files contain fixtures that look exactly
like real problems (`API_KEY = "local-fixture-key"`, `eval(...)` in a spec), and on a large repo they
easily make up 80% of rule hits. The report says how many were hidden; `--include-tests` puts them
back. Test files are also never chosen for AI review.

Placeholder values (`<REDACTED>`, `${VAR}`, `your_api_key_here`, `super-secret-value`,
`local-fixture-key`) are not reported as hardcoded secrets. Realistically shaped keys (`sk_live_…`,
`AKIA…`, `ghp_…`) always are, even if they turn out to be test data.

Findings marked **untriaged** came from a rule but weren't checked by the model (for example with
`--rules-only`, or if the model request failed — or if the scan hit its `--token-limit` and the rest
of the checks were skipped).

The model can be wrong in both directions. Treat findings as leads to verify, not proof.

### The browser report

`ai-sast serve` shows a saved JSON report as a web page. It never scans.

- **Totals** at the top: total findings, how many are showing after filters, critical + high, how
  many came from the AI review, and how many files are affected.
- **Scanned files** panel lists every file that was scanned (not just the ones with findings), with its
  language, finding count and whether the AI reviewed it. Filter by path, show only files with
  findings or only AI-reviewed files, sort by path or finding count.
- Filter by **severity**, **vulnerability type** (CWE or rule, multi-select with an all/none toggle),
  **source** (rule hits vs AI review), file, or search any text (press `/` to jump to search).
- Every active filter appears as a removable chip, with one **Clear all** button.
- Click a finding to see the explanation, fix and highlighted code.
- **Export** downloads the report as SARIF, JSON or Markdown.
- Re-run `ai-sast scan --format json -o ai-sast-report.json` and refresh the page to see new results.
The file list makes the JSON report bigger (roughly 1 MB for 7,000 files); it is what the
**Scanned files** panel reads.

---

## Desktop app

`ai-sast gui` opens **ai-sast Studio**, an Electron app with every scan option in a form, a live
progress and token meter, a native findings table with a detail view, a plain-English rules editor,
model settings with a connection check, baselines and a scan history. The full report page stays
available through **Open in browser**. The app drives the scanner through its sidecar channel — it
never scans on its own and adds no network surface. Use the zoom control in the title bar (or
`Ctrl`/`⌘` + `+`, `-`, `0`); the level is remembered between launches. Exports pre-fill
`ai-sast-report.<ext>` in the scanned folder, and the last export format is remembered. After fixing
a finding, **Re-scan & verify** in its Remediation panel re-runs the scan with the same settings and
reports whether the finding is still present.

Set it up once (needs Node.js):

```bash
cd desktop
npm install
cd ..
uv run ai-sast gui                 # or: ai-sast gui /path/to/project
```

If `ai-sast` is not on PATH when the app starts, set `AI_SAST_BIN` to its command. The privacy
rules are unchanged: the model still only sees redacted code, non-localhost servers still need
`--allow-remote` (a checkbox in the Model screen), and the report page is still served from
localhost only.

---

## Command reference

Run `ai-sast help COMMAND` for every option.

### `ai-sast scan [PATH]`

Scans PATH (default: the current folder).

| Option | Description |
|---|---|
| `--format md\|json\|sarif\|html\|pdf` | Report format (default `md`; `pdf` for sharing) |
| `-o FILE` | Save the report to FILE instead of printing it |
| `--fail-on SEVERITY` | Exit `1` if a finding is at or above SEVERITY |
| `--diff REF` | Only report on lines changed since git REF |
| `--exclude PATTERN` | Leave files or folders out of the scan; give it once per pattern |
| `--baseline FILE` | Hide findings recorded in FILE |
| `--write-baseline` | Record current findings into `--baseline FILE` |
| `--rules-only` | Don't use the AI model |
| `--focus TEXT` | Only report AI-review issues matching this description (e.g. `"SSRF and auth bypass"`) |
| `--focus-file FILE` | Read the review focus from FILE; combines with `--focus` |
| `--include-tests` | Also report findings in test files (hidden by default) |
| `--include-untriaged` | Also report rule hits the model never checked (hidden by default; `--rules-only` implies it) |
| `--no-review` | Skip the AI reading files directly |
| `--max-review-files N` | How many files the AI reads directly (default 20) |
| `--min-confidence 0-1` | Hide findings below this confidence (default 0.5) |
| `--rules FILE.md` | Your plain-English rules (default: `ai-sast-rules.md` in the scanned folder) |
| `--semgrep-config CONFIG` | Semgrep rules to use (default `p/default`) |
| `--no-semgrep` | Don't use Semgrep even if installed |
| `--model NAME` | Model to use (default `qwen2.5-coder:7b`) |
| `--think` | Let thinking models reason first |
| `--workers N` | Parallel model requests (default 1) |
| `--token-limit TOKENS` | Stop model calls after this many tokens in total, input + output (default 1000000; 0 = no limit). Calls that would exceed it are skipped, not errored |
| `--live-tokens` | Show a live token counter in the terminal while the scan runs |
| `-v` | Show each step as it runs |

Exit codes: `0` success, `1` findings at or above `--fail-on`, `2` error.

### `ai-sast serve [REPORT]`

Opens a saved JSON report (default `ai-sast-report.json`) as a web page.

| Option | Description |
|---|---|
| `--open` | Open it in your browser |
| `--port N` | Port (default 8765, or a free one if that's taken) |

### `ai-sast check`

Checks that the model server is running and the model is downloaded. Accepts the same model options as
`scan` (`--model`, `--provider`, `--base-url`).

### `ai-sast rules init | compile [FILE]`

`init` creates a starter `ai-sast-rules.md`. `compile` translates it into
`ai-sast-rules.generated.yml` and tests each rule (`--force` re-translates all). Accepts the same model
options as `scan`. See [Write your own rules in plain English](#write-your-own-rules-in-plain-english).

### `ai-sast help [COMMAND]`

Shows help. `ai-sast` with no arguments does the same.

### `ai-sast gui [PATH]`

Opens the ai-sast Studio desktop app (see [Desktop app](#desktop-app)), optionally preselecting
PATH for scanning. Set `AI_SAST_GUI` to launch a copy installed elsewhere; `AI_SAST_BIN` tells the
app where the `ai-sast` command is. `ai-sast rpc` is the NDJSON sidecar the app speaks — not meant
for interactive use.

### Environment variables

| Variable | Same as |
|---|---|
| `AI_SAST_MODEL` | `--model` |
| `AI_SAST_PROVIDER` | `--provider` |
| `AI_SAST_BASE_URL` | `--base-url` |
| `AI_SAST_API_KEY` | API key for an OpenAI-compatible server that requires one |
| `AI_SAST_TOKEN_LIMIT` | `--token-limit` |
| `AI_SAST_GUI` | Where `ai-sast gui` finds the desktop app |
| `AI_SAST_BIN` | Where the desktop app finds the `ai-sast` command |

---

## Privacy

- ai-sast only talks to model servers on your own machine (`localhost`). Pointing it anywhere else
  requires `--allow-remote`.
- Secrets in your code (API keys, tokens, passwords, private keys) are replaced with `<REDACTED>` before
  anything is sent to the model and in the code shown in reports.
- The browser report is only reachable from your own machine and loads nothing from the internet.
- Exception: Ollama `:cloud` models run on Ollama's servers even though ai-sast talks to them through
  localhost. Use a model you pulled locally if your code must not leave your machine. Token counts
  (how much you sent and received) stay on your machine either way.

---

## Troubleshooting

| Problem | Fix |
|---|---|
| `ai-sast: command not found` | Add `~/.local/bin` to your PATH (see [Install](#install)), or open a new terminal |
| `model 'X' is not pulled` | Run `ollama pull X`, or pick a model from `ollama list` with `--model` |
| `cannot reach http://localhost:11434` | Start Ollama: `ollama serve` (or open the Ollama app) |
| `uv ai-sast …` gives `unrecognized subcommand` | Inside this repo use `uv run ai-sast …`; once installed, just `ai-sast …` |
| `no report at ai-sast-report.json` | Create one first: `ai-sast scan --format json -o ai-sast-report.json` |
| `port 8765 is already in use` | Leave out `--port` (a free port is picked) or choose another one |
| Scan is very slow | Use a smaller model, `--no-review`, or `--workers`; avoid `--think` |
| Too many false alarms | Use a bigger model, or raise `--min-confidence` |
| Few findings on a JavaScript/TypeScript project | Install Semgrep and try `--semgrep-config p/react` or `p/typescript` |
| `rule "…" skipped` | Make the rule's description more specific, or use a bigger model, then `ai-sast rules compile` |
| `plain-English rules are only used in the AI review` | Install Semgrep: `uv tool install semgrep` |
| `model returned invalid JSON twice` | The model struggled with the format; that finding is reported as untriaged. A bigger model helps |

---

## Uninstall

```bash
uv tool uninstall ai-sast                       # if installed with `uv tool install`
sh install.sh --uninstall --global              # if installed globally with the installer
rm -rf .ai-sast                                 # a project-only install
```

---

## How it works

1. **Find files.** Lists your source files with git, skipping dependencies, build output, generated,
   minified and very large files.
2. **Run rules.** Built-in rules (and Semgrep, if installed) flag suspicious lines: injection, XSS,
   unsafe deserialization, path traversal, SSRF, weak crypto, disabled TLS checks, hardcoded secrets.
3. **Confirm with AI.** For each flagged line, the model sees the surrounding code and decides whether
   it's a real, exploitable problem.
4. **AI review.** The model reads the riskiest files (auth, routes, database, uploads, payments)
   directly to find bugs rules can't express.
5. **Report.** Rejected and low-confidence findings are dropped, duplicates merged, and each finding gets
   a stable fingerprint so baselines keep working as code moves.

---

## Development

```bash
uv sync                                          # install dependencies
uv run pytest                                    # run the tests
uv run ai-sast scan samples/vulnerable -v        # try it on deliberately vulnerable code
cd desktop && npm install && cd ..               # one-time: Electron for the desktop app
uv run ai-sast gui                               # run the desktop app from this repo
```

`samples/vulnerable/` contains intentionally insecure code with known real bugs and false alarms. The
tests use it with a fake model.

The desktop app (`desktop/`) talks to the scanner over the `ai-sast rpc` sidecar (NDJSON on stdio,
`src/ai_sast/rpc.py`); its protocol is covered by `tests/test_rpc.py`.
