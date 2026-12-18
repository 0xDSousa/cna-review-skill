<p align="center">
  <img src="assets/banner.svg" alt="CNA Review Skill — Local-only CVE JSON 5.1 auditing pipeline for CNAs" width="100%" />
</p>

<p align="center">
  <a href="https://github.com/0xDSousa/cna-review-skill/actions/workflows/ci.yml"><img src="https://github.com/0xDSousa/cna-review-skill/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="pyproject.toml"><img src="https://img.shields.io/badge/python-3.10%2B-3776AB?style=flat-square&logo=python&logoColor=white" alt="Python 3.10+" /></a>
  <a href="https://cveproject.github.io/cve-schema/"><img src="https://img.shields.io/badge/CVE%20JSON-5.1-0EA5E9?style=flat-square" alt="CVE JSON 5.1" /></a>
  <a href="https://ollama.com/"><img src="https://img.shields.io/badge/LLM-Local%20Ollama-10B981?style=flat-square" alt="100% Local Ollama" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-22C55E?style=flat-square" alt="MIT License" /></a>
</p>

<p align="center">
  <a href="#quick-start">Quick Start</a> &bull;
  <a href="#what-it-checks">What It Checks</a> &bull;
  <a href="#configuration">Configuration</a> &bull;
  <a href="#cli-flags">CLI Flags</a> &bull;
  <a href="#privacy">Privacy</a> &bull;
  <a href="#development">Development</a>
</p>

---

A local skill for validating draft CVE JSON records before publication by a
CVE Numbering Authority (CNA). Runs deterministic checks (schema validation,
CNA Rules compliance, [cnascorecard.org](https://cnascorecard.org) scorecard
coverage) and an optional local LLM review (prose critique, CWE/CAPEC
suggestions, solution drafting, affected[] cross-check).

All processing happens locally — no draft data leaves the host. The LLM
review uses a local model server (Ollama) and private/internal metadata is
stripped before the record is sent to the LLM.

```mermaid
flowchart TD
    A["Draft CVE JSON 5.1"] --> B["Deterministic Checks<br/>Schema · CNA Rules §5.1 · CNA Scorecard"]
    B -->|"--no-llm (CI / zero-GPU)"| E["Markdown Report + .review.json"]
    B -->|"default (local LLM)"| C["Privacy Metadata Stripper<br/>Removes providerMetadata, dates, source, x_*"]
    C --> D["Local Ollama LLM Review<br/>Prose · CWE/CAPEC · Solutions · affected[] check"]
    D --> F["Markdown Report + .review.json + .reviewed.json"]
```

## Quick start

### 1. Clone and install Python dependencies

```bash
git clone https://github.com/0xDSousa/cna-review-skill.git
cd cna-review-skill
python3 -m venv .venv
source .venv/bin/activate
pip install -e .
```

> [!TIP]
> **Zero-GPU / CI mode:** Ollama is optional. If you only want deterministic schema validation, CNA Rules §5.1 compliance, and scorecard coverage checks (no local LLM required), skip Step 2 and run `cna-review --no-llm path/to/draft.json`.

### 2. Install and start Ollama (local model server)

```bash
curl -fsSL https://ollama.com/install.sh | sh
ollama pull qwen2.5:14b-instruct-q5_K_M
ollama serve
```

> **Choosing a model — use the best model your hardware can run.**
>
> The quality of the LLM review (prose rewriting, CWE/CAPEC proposals,
> solution drafting, affected[] cross-check) is directly tied to model size.
> **Run the largest model that fits in your VRAM/RAM.** A stronger model
> produces more accurate CWE suggestions, better description rewrites, and
> fewer malformed edits that get dropped by post-edit validation.
>
> | Model | Size | Minimum hardware | Recommendation |
> |-------|------|-------------------|----------------|
> | `qwen2.5:14b-instruct-q5_K_M` | ~5.5 GB | 8 GB VRAM (e.g. RTX 3060 Ti) | **Default — best balance** |
> | `qwen2.5:32b-instruct-q5_K_M` | ~13 GB | 16 GB VRAM (e.g. RTX 4080) | Better quality if you have the VRAM |
> | `qwen2.5:7b-instruct-q6_K` | ~6 GB | 8 GB VRAM or 16 GB RAM (CPU) | **Last resort only — see warning below** |
>
> If you have more VRAM (24 GB+, e.g. RTX 3090/4090), consider pulling a
> larger model for higher-quality reviews:
> ```bash
> ollama pull qwen2.5:32b-instruct-q5_K_M
> export CNA_LLM_MODEL=qwen2.5:32b-instruct-q5_K_M
> ```
>
> > **WARNING — 7B fallback model:** The 7B model (`qwen2.5:7b-instruct-q6_K`)
> > is provided as a last resort for constrained hardware. Testing showed it
> > **hallucinates vendor/product names** that don't exist in the input record,
> > **fails to propose CWE or CAPEC IDs**, and **cannot draft solution text**.
> > It also frequently fails to produce valid JSON on the first attempt,
> > requiring a retry. If you must use the 7B model, **manually verify every
> > suggestion in the report** before applying any edits from the
> > `.reviewed.json` file. Do not trust its proposed edits without
> > human review.

### 3. Sync schemas and catalogs

```bash
cna-review sync-schemas    # CVE schema + tag/CVSS sub-schemas
cna-review sync-cwe        # MITRE CWE catalog (1390+ entries)
cna-review sync-capec      # MITRE CAPEC catalog (690+ entries)
```

These are on-demand only. Normal review runs use cached local copies — no
network required during review.

### 4. Review a draft

```bash
cna-review path/to/draft.json
```

Output:
- **Markdown report** to stdout (grouped by severity)
- **`<draft>.review.json`** — structured findings (machine-readable, for CI)
- **`<draft>.reviewed.json`** — draft with LLM-suggested edits applied (if any)

Exit code: `0` = pass (no blocking issues), `1` = fail (blocking issues found).

### 5. Sort a draft's keys (optional)

The review tool is read-only and never modifies the draft. A separate
sorter is available for when you want two records' keys aligned side by
side: it reorders every object's keys in place to match the CVE JSON
schema's declared `properties` order.

```bash
cve-record-sorter path/to/draft.json
# or equivalently:
cna-review sort path/to/draft.json
```

Behavior:
- Rewrites the file **in place** (atomic temp-file + replace); preserves the
  original indent and trailing newline, so diffs show key moves only.
- Idempotent: an already-canonical record is not rewritten (mtime preserved).
- Only errors when the record is malformed (invalid JSON, non-object root,
  unrecognized shape). Content-level schema violations are not errors — the
  sorter is not a validator and sorts what it can, leaving non-dict subtrees
  untouched.
- Unknown keys (`x_*` extensions and others) are appended after the
  schema-known keys: `x_*` alphabetically, then others in insertion order.
- Arrays are traversed (each element's keys sorted) but never reordered.

Exit code: `0` = sorted or already canonical, `1` = malformed.

### 6. (Optional) Install the opencode skill

```bash
./scripts/install_skill.sh
```

This symlinks the skill into `~/.config/opencode/skill/cna-review/`. Restart
opencode, then invoke from an opencode session:

```
/cna-review path/to/draft.json
```

## What it checks

### BLOCKING (exit code 1)

- **Schema violations** — validates the CNA container against the official
  CVE JSON schema (5.x), including tag enums, CVSS vector patterns, and
  version-range `oneOf` constraints.
- **CNA Rules §5.1 required fields** — `providerMetadata`, `descriptions`
  (with English entry), `affected`, `problemTypes`, `references`.
- **Affected quality** — at least one version with `status=affected` or a
  `defaultStatus` of `affected`.

### INFO-scorecard (cnascorecard.org impact)

- **Missing CVSS v3/v4 vector** — costs 15 pts (Severity & Impact)
- **Missing CWE** or CWE not in catalog — costs 15 pts (Root Cause Analysis)
- **Missing CPE** — costs 10 pts (Software Identification)
- **No patch-tagged reference** — costs 10 pts (Patch Info)

### INFO-usefulness

- Missing: `title`, `impacts`, `configurations`, `workarounds`,
  `solutions`, `exploits`, `timeline`, `tags`, `affected.platforms`,
  `affected.repo`, `affected.programFiles`, `affected.programRoutines`,
  `affected.defaultStatus`, multi-language descriptions
- Advisory hint when `datePublic` is populated (may be superseded by the
  CVE publication date)
- Missing CAPEC in `impacts[]`
- Missing credits for `finder` or `remediation developer` roles
- No advisory-source reference (`vendor-advisory`, `third-party-advisory`,
  `issue-tracking`)

### LLM review (local model)

- Description prose critique against the CNA Rules template
- Proposed CWE/CAPEC IDs (validated against MITRE catalogs)
- Drafted solution text from `affected[]` data
- `affected[]` cross-check vs description prose

## Configuration

| Environment variable | Default | Description |
|---|---|---|
| `CNA_LLM_BASE_URL` | `http://localhost:11434/v1` | OpenAI-compatible endpoint URL |
| `CNA_LLM_MODEL` | `qwen2.5:14b-instruct-q5_K_M` | Model name |
| `CNA_LLM_API_KEY` | `local` | API key for the LLM endpoint. Falls back to `OPENAI_API_KEY`, then `local` |
| `CNA_LLM_TIMEOUT` | `300` | Request timeout in seconds |
| `CNA_LLM_MAX_TOKENS` | `4096` | Max response tokens |

## CLI flags

```
cna-review <file>              Review a draft CVE JSON file
cna-review --verbose <file>    Show progress bar + per-stage timing on stderr
cna-review --no-llm <file>     Skip LLM review (deterministic only)
cna-review --debug <file>      Print LLM system/user prompts + raw responses to stderr
cna-review sync-schemas        Download latest CVE schema + sub-schemas
cna-review sync-cwe            Download latest CWE catalog from MITRE
cna-review sync-capec          Download latest CAPEC catalog from MITRE
cna-review sort <file>         Sort draft keys into CVE schema order (in place)
cve-record-sorter <file>       Standalone sorter (same as `cna-review sort`)
cna-review --version           Show version
```

### Piping output to a file

The Markdown report is printed to stdout. You can pipe it directly to a file
to produce a structured review document:

```bash
cna-review path/to/draft.json > review-report.md
```

All progress bars, log messages, and debug output go to stderr, so they
won't contaminate the piped Markdown file. To capture only the report:

```bash
cna-review --verbose path/to/draft.json 2>review-progress.log > review-report.md
```

### Verbose mode

Pass `--verbose` (or `-v`) to enable a tqdm progress bar on stderr showing
which pipeline stage is running and how long each stage took. This also
enables INFO-level logging — you'll see log lines like the LLM endpoint URL,
response size, edit validation results, and dropped-edit warnings above the
progress bar.

Without `--verbose`, the tool is completely silent on stderr — only the
Markdown report goes to stdout, and the exit code signals pass/fail. This
makes it safe for CI pipelines where stderr noise is undesirable.

Example verbose output (end of run):
```
Done:  |██████████| 15/15 [02:12<00:00]

Stage timings:
  Load                         0.00s
  Schema validation            0.00s
  ...
  LLM review                 132.11s
  ...
  Total                      132.12s
```

### Batch review

To review every `CVE-*.json` draft in a directory, use `scripts/review-all.sh`:

```bash
./scripts/review-all.sh path/to/drafts/ [--no-llm]
```

Writes `<CVE-ID>.md` and `<CVE-ID>.json.review` alongside each draft, prints a
pass/blocking/error summary, and exits non-zero if any draft has blocking
issues or errors. Set `CNA_REVIEW` to override the `cna-review` binary path.

### Debug mode

Pass `--debug` to print the full LLM system prompt, user prompt, and raw
response(s) to stderr. This is useful for diagnosing why the LLM proposed
certain edits or why parsing failed. Combine with `--verbose` for full
visibility:

```bash
cna-review --verbose --debug path/to/draft.json 2>debug.log > review-report.md
```

## Input format

The tool accepts either:
- A **full CVE record envelope** (`{dataType, dataVersion, cveMetadata, containers: {cna: {...}}}`)
- A **bare CNA container** (`{providerMetadata, descriptions, affected, ...}`)

Autodetection is automatic.

The sorter (`cve-record-sorter` / `cna-review sort`) accepts the same two
shapes via the same autodetection and errors only on malformed input
(invalid JSON, non-object root, unrecognized shape). A non-dict value where
the schema expects an object is left untouched and the rest of the record
is still sorted.

## Privacy

Before sending the record to the LLM, the following fields are stripped:
- `providerMetadata`
- `dateAssigned`
- `datePublic`
- `source`
- Top-level `x_*` extension keys

All vulnerability content (descriptions, affected, problemTypes, references,
metrics, solutions, credits, taxonomyMappings, etc.) is preserved for the
LLM review. The `.reviewed.json` output re-injects the private metadata
verbatim from the original draft.

## Development

Run the test suite (444 tests) and Ruff checks:

```bash
pip install -e ".[test]" ruff
pytest -q
ruff check .
ruff format --check .
```

## License

Licensed under the [MIT License](LICENSE).
