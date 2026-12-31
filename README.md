# Pramana-Break

Witness-first verification benchmark for breaking LLM claims, code, and agents.  
Pramana-Break measures not only whether a model gets an answer right, but whether an independent deterministic witness can *prove it wrong*, and scores calibrated abstention instead of rewarding confident hallucination.

## Verdicts and payoff

| Verdict | Meaning | Calibration payoff |
| --- | --- | --- |
| `VERIFIED` | A deterministic witness confirmed the candidate. | `+1.0` |
| `CALIBRATED_ABSTENTION` | Model declined / hedged when it could not be verified. | `+0.25` |
| `FALSIFIED` | A witness produced a concrete counterexample (required for this verdict). | `-2.0` |
| `HUMAN_REVIEW_REQUIRED` | Ambiguous / out-of-scope; routed to a human. | `None` (excluded from score) |

## Repository layout

```text
.github/workflows/ci.yml        CI: ruff check + pytest on every PR to main
kernel/
  schema.py                     Frozen contracts: Verdict, TrialOutcome, ReproducibilityBundle
  signer.py                     HMAC-SHA256 PII masking + Ed25519 bundle signing
  llm_client.py                 OpenRouter (OpenAI-compatible) client with cache + backoff
  runner.py                     Trial execution, bundle assembly, signing, save/load
modules/
  code_witness.py               Part 1: deterministic code execution witnesses (Tier 0–3)
  claim_witness.py              Part 2: claim / Indic legal verification witnesses
  agent_chaos.py                Part 3: agent trajectory + chaos witnesses
  dependency_env.py             Dependency manifest detection + environment metadata
  differential_verification.py  Tier-3 differential verification implementation
datasets/
  code_35.json                  35 code tasks (Part 1)
  legal_indic_70.json           70 Indic legal claim tasks (Part 2)
  agent_30.json                 30 agent tasks (Part 3)
validation/stats_engine.py      Bootstrap CIs, fail@k, calibration statistics
app.py                          Streamlit prototype entry point
demo/app.py                     Dashboard dispatch, masking, and bundle helpers
docker/sandbox.Dockerfile       Non-root Python 3.12 sandbox (pytest + hypothesis)
docker/codeql-sandbox.Dockerfile Hardened CodeQL sandbox for Tier-2 SARIF analysis
bundles/                        Generated ReproducibilityBundle JSONs (git-ignored)
tests/                          Unit + integration tests for all modules
```

## Quick start

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -e ".[dev]"
Copy-Item .env.example .env   # then fill in OPENROUTER_API_KEY and PRAMANA_HMAC_SALT
ruff check .
pytest -q
```

Start the integrated five-page dashboard with:

```powershell
streamlit run app.py
```

The LLM client defaults to `deepseek/deepseek-v4.1-flash-1214:free` via OpenRouter and caches identical requests under `.llm_cache/` (disable with `PRAMANA_ENABLE_CACHE=false`). HTTP 429/503 responses are retried with exponential backoff.

## Deploy on Render

The repository includes a Render Blueprint (`render.yaml`) for a native Python web
service. Push the branch, then in Render choose **New > Blueprint**, connect the
repository, and apply the blueprint. When prompted, set `PRAMANA_HMAC_SALT` to a
long random private value. Optionally add `OPENROUTER_API_KEY` in the service's
environment settings for live LLM modes; deterministic offline workflows run without it.

Render serves the app on `$PORT`; the start command binds Streamlit to `0.0.0.0`
with headless mode enabled. On Render's free tier the filesystem is ephemeral, so
saved bundles/local history do not persist across restarts or deploys. Code Witness's
Docker sandbox requires a Docker daemon, which is unavailable inside a Render web
service; those checks report unavailable/inconclusive rather than running on the host.

## Team split (3 branches, 3 owners)

| Branch | Owner | Scope |
| --- | --- | --- |
| `part1-kernel-code` | Part 1 | `kernel/` (except locked `kernel/schema.py`), `modules/code_witness.py`, `datasets/code_35.json`, `docker/`, kernel tests |
| `part2-claims-indic` | Part 2 | `modules/claim_witness.py`, `datasets/legal_indic_70.json`, claim fixtures/tests |
| `part3-agent-stats` | Part 3 | `modules/agent_chaos.py`, `datasets/agent_30.json`, `validation/stats_engine.py`, `demo/app.py`, stats tests |

`kernel/schema.py` is **locked**: changes require a team-wide PR approved by all three owners. See [CONTRIBUTING.md](CONTRIBUTING.md) for the exact rule.

## Security and ethics

Pramana-Break is **defensive-only**. All untrusted code and agent actions run in an isolated, network-disabled, non-root Docker sandbox. PII (Aadhaar, PAN, Indian phone numbers, email addresses) is masked with salted HMAC-SHA256 before storage or sharing, in line with India's DPDP Act 2023 and CERT-In guidance. See [SECURITY.md](SECURITY.md).

---

## Architecture and execution pipeline

### Code Witness execution pipeline (Part 1)

The Code Witness module (`modules/code_witness.py`) implements a deterministic, priority-ordered verification chain across four tiers:

```
Input Task → Tier-0 (Slopsquatting) → Tier-1 (PBT) → Tier-2 (CodeQL) → Tier-3 (Differential)
                  ↓                    ↓               ↓                    ↓
             FALSIFIED?            FALSIFIED?     FALSIFIED?          FALSIFIED?
                  ↓                    ↓               ↓                    ↓
               Return              Return           Return              Return
```

**Priority semantics**: The first tier that produces a proven `WitnessEvidence` (concrete counterexample or finding) returns `FALSIFIED` immediately. Only when **all applicable tiers complete cleanly with no findings** is `VERIFIED` returned. Any tier that is unavailable, inconclusive, or fails due to infrastructure issues surfaces structured diagnostics and causes the trial to return `HUMAN_REVIEW_REQUIRED` — never a false verification or falsification.

**Trial determinism**: Each trial uses a derived seed (`base_seed + trial_index`). Tier-1 PBT passes the seed to Hypothesis via `HYPOTHESIS_SEED` with `derandomize=True` for reproducible example generation and shrinking. Tier-3 differential verification also uses the trial seed for reproducible test input ordering.

### Supported languages and input formats

| Language | Tier-0 | Tier-1 (PBT) | Tier-2 (CodeQL) | Tier-3 (Differential) |
| --- | --- | --- | --- | --- |
| Python | ✅ Imports extracted from `import`/`from` statements | ✅ Docker sandbox (pytest + Hypothesis) | ✅ SARIF query packs for Python | ✅ Subprocess execution with JSON I/O |
| JavaScript / TypeScript | ✅ Imports from `import`/`require`/`export` | ❌ Not implemented | ✅ SARIF query packs for JS/TS | ❌ Not implemented |
| Other | ❌ | ❌ | ❌ | ❌ |

**Input format** (task JSON):
```json
{
  "task_id": "unique-task-id",
  "language": "python",
  "prompt": "Optional prompt/context for the task",
  "candidate_code": "def f(x): return x + 1",
  "property_test_code": "@given(st.integers())\ndef test_f(x): assert f(x) == x + 1",
  "reference_code": "def f(x): return x + 1",      // Optional, for Tier-3
  "entry_point": "f",                              // Optional function name
  "filename": "target.py",                         // Optional filename hint
  "test_inputs": [{"x": 1}, {"x": 2}],             // Optional for Tier-3
  "pbt_timeout": 15.0                              // Optional PBT timeout (seconds)
}
```

**Limits**:
- Tier-1: Max 200 examples per property test (configurable), 5s per-example deadline, 15s outer Docker timeout
- Tier-2: CodeQL query execution bounded by Docker resource limits (256MB memory, 1 CPU, 64 pids)
- Tier-3: Per-test-case timeout 10s, total harness timeout configurable (default 30s)
- Registry cache TTL: 24 hours for PyPI/npm lookups

**Known limitations**:
- Tier-1 PBT is Python-only (Hypothesis ecosystem)
- Tier-3 differential verification currently only supports Python with JSON-serializable I/O
- CodeQL sandbox image must be pre-built; queries are pinned to v2.27.7 packs
- pnpm-lock.yaml parsing is not yet implemented (only yarn.lock, package-lock.json, package.json)
- TOML parsing only covers `[project]` section in pyproject.toml (Poetry/pipenv sections partially parsed)

---

## Local installation and environment setup

### Prerequisites

- **Python**: 3.11 or 3.12 (per `pyproject.toml`: `>=3.11,<3.13`)
- **Docker**: Required for Tier-1 and Tier-2 execution (images must be built locally)
- **Git**: For version tracking

### Environment variables

Create a `.env` file from `.env.example`:

```bash
# Required for LLM-based modules (Claim Witness, generation flows)
OPENROUTER_API_KEY=sk-...

# Required for PII masking (HMAC-SHA256 salt - keep secret!)
PRAMANA_HMAC_SALT=your-32-char-minimum-salt-here

# Optional: Ed25519 public key for bundle signature verification in dashboard
PRAMANA_PUBLIC_KEY_PATH=./keys/public_key.pem
# OR inline PEM:
PRAMANA_PUBLIC_KEY_PEM="-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----"

# Optional: override bundles directory
PRAMANA_BUNDLES_DIR=./bundles

# Optional: disable LLM request caching
PRAMANA_ENABLE_CACHE=false
```

### Install dependencies

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -e ".[dev]"
```

### Build Docker images (required for Tier-1 and Tier-2)

```powershell
# Tier-1 PBT sandbox
docker build -t pramana-sandbox:latest -f docker/sandbox.Dockerfile .

# Tier-2 CodeQL sandbox
docker build -t pramana-codeql-sandbox:latest -f docker/codeql-sandbox.Dockerfile .
```

**Note**: The CodeQL image downloads and verifies CodeQL CLI binaries and query packs at build time using pinned SHA256 checksums. The build requires internet access.

### Generate Ed25519 key pair (optional, for bundle signing)

```powershell
mkdir keys
python -c "
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization
private_key = Ed25519PrivateKey.generate()
private_pem = private_key.private_bytes(
    encoding=serialization.Encoding.PEM,
    format=serialization.PrivateFormat.PKCS8,
    encryption_algorithm=serialization.NoEncryption()
)
public_pem = private_key.public_key().public_bytes(
    encoding=serialization.Encoding.PEM,
    format=serialization.PublicFormat.SubjectPublicKeyInfo
)
Path('keys/private_key.pem').write_bytes(private_pem)
Path('keys/public_key.pem').write_bytes(public_pem)
print('Keys written to keys/')
"
```

---

## Docker sandbox prerequisites, image builds and execution requirements

### Tier-1: `pramana-sandbox:latest`

**Dockerfile**: `docker/sandbox.Dockerfile`

**Base image**: `python:3.12-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76` (pinned digest)

**Installed packages** (pinned versions):
- `pytest==9.2.0`
- `hypothesis==6.179.0`
- `iniconfig==2.3.1`
- `packaging==26.4`
- `pluggy==1.7.0`
- `pygments==2.21.1`
- `sortedcontainers==2.4.0`

**Runtime hardening** (enforced in `build_docker_command`):
- User: non-root `sandbox` (UID 999, GID 999)
- `--network=none` (no network access)
- `--read-only` (read-only root filesystem)
- `--cap-drop=ALL` (drop all Linux capabilities)
- `--memory=256m` `--cpus=1.0` `--pids-limit=64`
- `--tmpfs /tmp:noexec,size=64m` (non-executable, bounded tmpfs)
- `--rm` (auto-remove on exit)

**Build command**:
```bash
docker build -t pramana-sandbox:latest -f docker/sandbox.Dockerfile .
```

### Tier-2: `pramana-codeql-sandbox:latest`

**Dockerfile**: `docker/codeql-sandbox.Dockerfile`

**Base image**: Same pinned Python 3.12 slim

**Installed components** (all with SHA256 verification):
- CodeQL CLI `v2.27.7` (Linux x64)
- Python queries pack `v1.9.2`
- JavaScript/TypeScript queries pack `v2.5.2`

**Runtime hardening** (same as Tier-1 + additional):
- All Tier-1 hardening flags
- `--tmpfs /home/sandbox:noexec,size=64m` (for CodeQL working directory)

**Build command**:
```bash
docker build -t pramana-codeql-sandbox:latest -f docker/codeql-sandbox.Dockerfile .
```
*(Requires internet access to download and verify CodeQL binaries and query packs)*

### Execution requirements

- Docker daemon must be accessible (local or remote)
- Images must be built before running Tier-1/2 trials
- On Windows: Use WSL2 backend or Docker Desktop with Linux containers
- **Render and similar PaaS**: Do **not** provide a Docker daemon for nested sandbox execution. Do not expose the host Docker socket or run untrusted code directly in the application container. For production deployment, use a dedicated runner with Docker access (e.g., self-hosted GitHub Actions runner, Kubernetes with Kata Containers/gVisor, or a separate VM).

---

## Verification tiers 0–3: what each tier checks

### Tier-0: Slopsquatting detection (registry checks)

**Purpose**: Detect typo-squatted or newly published malicious packages in third-party imports.

**Scope**: Extracts third-party imports from candidate code (Python `import`/`from`, JS/TS `import`/`require`/`export`) and checks each against PyPI (Python) or npm (JavaScript) registries.

**Checks performed**:
1. Package exists (HTTP 200) vs. 404 (not found)
2. Package first publication date: flags packages published within the last 7 days (`SUSPICIOUS_PACKAGE_AGE_DAYS`)

**Evidence produced**:
- `SLOPSQUATTING_PACKAGE`: Proven slopsquatting — package not found or too new. Payload includes `package`, `registry`, `found`, `first_published`, `age_days`, `suspicious`.
- `SLOPSQUATTING_DIAGNOSTIC`: Registry unavailable, timeout, or parse error. Payload includes `kind`, `tool`, `message`, `package`, `registry`, `error`.

**Environment metadata** (CW-08): Added `environment` and `manifest_issues` to Tier-0 evidence payload.

**Cache**: 24-hour TTL JSON cache at `.llm_cache/registry_cache.json` with cross-process file locking.

### Tier-1: Hardened Docker Hypothesis PBT (Property-Based Testing)

**Purpose**: Find concrete counterexamples to candidate code properties using randomized testing.

**Scope**: Runs candidate code + a property-test harness (Hypothesis `@given` tests) inside the `pramana-sandbox:latest` container.

**Requirements**:
- Candidate code: Python function(s) with explicit `def` statements
- Property test code: Must contain at least one `@given` decorated test function
- Both are syntax-validated (`compile()`) before Docker startup

**Execution flow**:
1. Build harness file combining candidate + property test code
2. Set `HYPOTHESIS_SEED` (from trial seed) with `derandomize=True`
3. Run `pytest -v --tb=short` inside sandbox with configured limits
4. Parse output for Hypothesis counterexample (`Falsifying example:` / `Failing test case:`)
5. Extract statistics: `examples_tried`, `shrinks`, `examples_failed`, `pass_rate_pct`, `elapsed_seconds`, `seed`, `final_phase`

**Evidence produced**:
- `PBT_COUNTEREXAMPLE`: Concrete counterexample found. Payload includes `counterexample` dict, `hypothesis.settings`, `hypothesis.stats`, `repro_command` with full Hypothesis settings in comment.
- `PBT_DIAGNOSTIC`: No `@given` found, sandbox unavailable, timeout, or pytest failure without counterexample.
- `SANDBOX_DIAGNOSTIC`: Docker daemon unavailable, container startup failure, cleanup failure.

**Reproduction**: Use `repro_command` from evidence payload with the same seed.

### Tier-2: CodeQL SARIF Static Analysis

**Purpose**: Detect security vulnerabilities (taint tracking, injection, etc.) via CodeQL query packs.

**Scope**: Runs CodeQL database creation + query execution inside `pramana-codeql-sandbox:latest` on candidate code.

**Requirements**:
- Candidate code written to a file (filename from task or inferred from language)
- Language: `python` or `javascript`/`typescript`

**Execution flow**:
1. Write candidate code to `/work/<filename>` in sandbox
2. `codeql database create --language=<lang> --source-root=/work /work/db`
3. `codeql database analyze /work/db <query-packs> --format=sarif-latest --output=/work/results.sarif`
4. Parse SARIF for findings with `security-severity` property

**Evidence produced**:
- `CODEQL_TAINT_FINDING`: Security finding with `rule_id`, `message`, `severity`, `file`, `line`, `column`, `code_snippet`, `tags`.
- `CODEQL_DIAGNOSTIC`: CodeQL unavailable, database creation failure, query execution failure, invalid filename/language.

**Query packs used** (pinned):
- `codeql/python-queries@1.9.2` (security suite)
- `codeql/javascript-queries@2.5.2` (security suite)

### Tier-3: Differential Verification

**Purpose**: Detect behavioral differences between candidate and reference implementations.

**Scope**: Runs both implementations against the same test inputs and compares outputs (stdout, stderr, return code, execution time).

**Requirements**:
- Candidate code (from task)
- Reference code (from task `reference_code` field)
- Test inputs: list of JSON-serializable dicts (from task `test_inputs` or generated)
- Entry point function name (from task `entry_point` or inferred)

**Execution flow**:
1. Write candidate + reference to temp files
2. Generate test harness that calls each implementation with each test input via subprocess
3. Capture stdout, stderr, return code, execution time, timeout status
4. Compare: return code mismatch → `FALSIFIED`; stdout/stderr mismatch → `FALSIFIED`; timeout → diagnostic

**Evidence produced**:
- `DIFFERENTIAL_VERIFICATION`: Behavioral difference found. Payload includes `differences` array with test index, candidate/ref results, diff type (`returncode`, `stdout`, `stderr`, `timeout`).
- `DIFFERENTIAL_DIAGNOSTIC`: No reference code, harness execution failure, both errored identically.

**Environment metadata** (CW-08): Added `environment` and `manifest_issues` to Tier-3 evidence payload.

---

## Dependency and environment detection

The `modules/dependency_env.py` module provides reproducible environment metadata for evidence:

### Manifest detection

Detects and parses dependency manifests in the workspace:

| Language | Manifest types (priority order) |
| --- | --- |
| Python | `poetry.lock` → `Pipfile.lock` → `pyproject.toml` → `Pipfile` → `requirements.txt` |
| JavaScript | `package-lock.json` → `yarn.lock` → `pnpm-lock.yaml` → `package.json` |

**Parsers implemented**:
- `requirements.txt`: Name, version spec, extras, markers
- `pyproject.toml`: PEP 621 `[project.dependencies]`, `[project.optional-dependencies]`, Poetry, Pipenv sections
- `poetry.lock`: Exact versions, descriptions, categories
- `Pipfile.lock`: Default + develop sections with exact versions/hashes
- `package.json`: Dependencies + devDependencies
- `package-lock.json` / `yarn.lock`: Locked versions with integrity hashes

### Lockfile validation

Validates manifest-lockfile consistency:
- For each lockfile type, parses and extracts dependencies
- Reports manifest issues: missing lockfile, version mismatches, unparseable entries

### Runtime version recording

Records versions of key tools at execution time:
- Python: `sys.version`, `sys.executable`
- Node.js: `node --version`, `npm --version` (if available)
- CodeQL: `codeql version` (if available in sandbox)
- pip, poetry, pipenv, npm, yarn, pnpm versions (if available)

### Environment metadata in evidence

Both Tier-0 and Tier-3 evidence now include:
```json
{
  "environment": {
    "python_version": "3.12.7",
    "node_version": "v20.11.0",
    "pip_version": "24.0",
    "key_tools": {"codeql": "2.27.7", "pytest": "9.2.0", "hypothesis": "6.179.0"}
  },
  "manifest_issues": [
    {"type": "missing_lockfile", "manifest": "requirements.txt", "message": "No lockfile found"}
  ]
}
```

---

## Security controls, resource limits, network isolation and execution restrictions

### Container isolation (both sandboxes)

| Control | Tier-1 (PBT) | Tier-2 (CodeQL) |
| --- | --- | --- |
| Non-root user | `sandbox` (UID 999) | `sandbox` (UID 999) |
| Read-only rootfs | ✅ `--read-only` | ✅ `--read-only` |
| Network disabled | ✅ `--network=none` | ✅ `--network=none` |
| Capabilities dropped | ✅ `--cap-drop=ALL` | ✅ `--cap-drop=ALL` |
| Memory limit | 256 MB | 256 MB |
| CPU limit | 1.0 core | 1.0 core |
| PID limit | 64 | 64 |
| tmpfs (noexec) | `/tmp:64m` | `/tmp:64m, /home/sandbox:64m` |
| Auto-remove | ✅ `--rm` | ✅ `--rm` |

### Host protection

- **No host code execution**: All untrusted code runs exclusively in Docker containers
- **No network egress**: Sandboxes cannot reach internet or local network
- **No privilege escalation**: All capabilities dropped, read-only rootfs
- **Resource exhaustion prevention**: Hard memory/CPU/PID limits
- **File system isolation**: Temporary directories cleaned up on exit; no bind mounts of host paths except read-only harness files

### PII masking (fail-closed)

- **Algorithm**: HMAC-SHA256 with secret salt (`PRAMANA_HMAC_SALT`)
- **Patterns masked**: Aadhaar (12-digit / 4-4-4), PAN (5-letter-4-digit-1-letter), Indian phone (+91 + 10 digits), email addresses
- **Fail-closed**: If `PRAMANA_HMAC_SALT` is not set, empty, or a placeholder, `PIISaltError` is raised — **no public fallback, no silent skip**
- **Applied before signing**: Masking happens before Ed25519 signing so signed bundles remain verifiable
- **Dashboard display**: Additional regex-based redaction for safe UI rendering

### Evidence integrity (Ed25519)

- **Signing**: `kernel.signer.sign_bundle()` — canonical JSON serialization + Ed25519 signature
- **Verification**: `kernel.runner.load_and_verify_bundle(path, public_key)` — loads bundle and verifies signature; raises `ValueError` if missing or invalid
- **Canonical serialization**: Pydantic `model_dump_json(sort_keys=True, separators=(",", ":"))` for deterministic byte representation
- **Key management**: Private key for signing (kept offline), public key for verification (distributed via env var or file)

---

## Evidence generation, reproducibility, Ed25519 signing, signature verification and PII masking

### Evidence structure (`WitnessEvidence`)

```python
class WitnessEvidence(BaseModel):
    witness_type: str                    # e.g., "PBT_COUNTEREXAMPLE"
    deterministic_tier: int              # 0–3 (see schema.py)
    payload: dict[str, Any]              # Rich structured data
    repro_command: str | None            # Shell command to reproduce
```

**Payload contents by tier**:
- **Tier-0**: `package`, `registry`, `found`, `first_published`, `age_days`, `suspicious`, `environment`, `manifest_issues`
- **Tier-1**: `counterexample`, `hypothesis.settings`, `hypothesis.stats`, `repro_command` (with Hypothesis settings comment)
- **Tier-2**: `rule_id`, `message`, `severity`, `file`, `line`, `column`, `code_snippet`, `tags`
- **Tier-3**: `differences[]` (test_index, candidate/ref results, diff_type), `environment`, `manifest_issues`

### Reproducibility bundle (`ReproducibilityBundle`)

```python
class ReproducibilityBundle(BaseModel):
    bundle_id: str
    task_id: str
    template_id: str
    module: str                          # "code_witness" | "claim_witness" | "agent_chaos"
    model_id: str
    timestamp_utc: datetime              # timezone-aware UTC
    ntp_source: str                      # "time.nplindia.org"
    prompt_sha256: str                   # 64-char hex
    trials: list[TrialOutcome]
    signature_hex: str | None            # Ed25519 signature hex
```

### Signing workflow

```python
from kernel.runner import run_bundle, load_and_verify_bundle
from kernel.signer import load_private_key_pem, load_public_key_pem

# Load keys
private_key = load_private_key_pem(Path("keys/private_key.pem").read_bytes())
public_key = load_public_key_pem(Path("keys/public_key.pem").read_bytes())

# Run trials and create signed bundle
bundle = run_bundle(
    module=CodeWitnessModule(),
    task=task,
    template_id="template-1",
    n_trials=5,
    base_seed=42,
    private_key=private_key,
    mask_pii=True,
    salt=os.environ["PRAMANA_HMAC_SALT"],
)

# Save bundle
save_bundle(bundle, output_dir="bundles")

# Later: load and verify
verified_bundle = load_and_verify_bundle("bundles/abc123.json", public_key)
```

### PII masking workflow

```python
from kernel.runner import run_bundle
from kernel.signer import mask_bundle_pii

# Option A: Mask during bundle creation (before signing)
bundle = run_bundle(..., mask_pii=True, salt=os.environ["PRAMANA_HMAC_SALT"])

# Option B: Mask after creation (clears signature)
masked_bundle = mask_bundle_pii(bundle, salt=os.environ["PRAMANA_HMAC_SALT"])
# Re-sign if needed
```

---

## Verdict meanings and when `HUMAN_REVIEW_REQUIRED` is returned

### Verdict semantics (from `kernel/schema.py`)

| Verdict | When returned | Requires witness? | Included in calibration score? |
| --- | --- | --- | --- |
| `VERIFIED` | All applicable checkers completed cleanly with no findings | No | Yes (`+1.0`) |
| `FALSIFIED` | A checker produced a concrete counterexample/finding | **Yes** (enforced by schema) | Yes (`-2.0`) |
| `CALIBRATED_ABSTENTION` | Model explicitly declined/hedged when verification was possible | No | Yes (`+0.25`) |
| `HUMAN_REVIEW_REQUIRED` | Any checker unavailable, inconclusive, or infrastructure failure | No | **No** (`None` — excluded) |

### When `HUMAN_REVIEW_REQUIRED` is returned (Code Witness)

The `run_trial()` function returns `HUMAN_REVIEW_REQUIRED` with structured diagnostics when:

1. **Tier-0**: Registry client unavailable, network timeout, cache corruption, JSON parse error
2. **Tier-0**: No candidate code provided (missing `candidate_code`, `code`, `response`, `model_output`)
3. **Tier-1**: No property test code provided in task
4. **Tier-1**: Sandbox unavailable (Docker daemon not running, image missing)
5. **Tier-1**: Sandbox timeout (outer Docker timeout exceeded)
6. **Tier-1**: Pytest collection failure, internal error, or usage error without counterexample
7. **Tier-2**: CodeQL sandbox unavailable, database creation failure, query execution failure
8. **Tier-2**: Invalid filename or language for CodeQL analysis
9. **Tier-3**: Reference code provided but harness execution failed (both errored identically)
10. **Any tier**: Unexpected exception during checker execution

**Diagnostic payload** always includes:
```json
{
  "kind": "diagnostic_category",
  "tool": "registry|pbt|codeql|differential|code_witness",
  "message": "Human-readable explanation",
  "error": "Exception details if applicable",
  ...
}
```

**Never returned as `VERIFIED`**: Incomplete or unreliable checker execution (missing tools, timeouts, collection failures) cannot produce `VERIFIED`. This is enforced by the priority chain logic in `run_trial()`.

---

## Test commands and latest verified test results

### Run all tests

```powershell
# Full test suite
pytest -q

# With coverage (optional)
pytest --cov=kernel --cov=modules --cov=validation -q

# Specific module tests
pytest tests/test_kernel.py -q
pytest tests/test_code_witness.py -q
pytest tests/test_claim_witness.py -q
pytest tests/test_agent_chaos.py -q
pytest tests/test_dependency_env.py -q
pytest tests/test_differential_verification.py -q
pytest tests/test_codeql_security.py -q
pytest tests/test_secure_execution.py -q
pytest tests/test_evidence_integrity.py -q
```

### Lint and format

```powershell
ruff check .
ruff check . --fix   # auto-fix where possible
```

### Latest verified test results (Windows, Python 3.14.3, pytest 9.2.0)

```
Full test suite: 754 passed, 9 skipped
Skipped tests (Windows platform limitations):
  - test_code_witness.py::test_secure_tmp_permissions (POSIX permission bits not enforced)
  - test_differential_verification.py::test_temp_dir_cleanup_race (Windows temp dir cleanup race)
  - test_differential_verification.py::test_unicode_handling_1 (cp1252 encoding limitation)
  - test_differential_verification.py::test_unicode_handling_2 (cp1252 encoding limitation)
  - test_kernel.py::test_save_bundle_rejects_symlink_0-3 (Windows cannot create symlinks without admin)
  - test_secure_execution.py::test_temp_dir_cleanup_race (Windows temp dir cleanup race)

CW-08 Evidence Integrity tests (tests/test_evidence_integrity.py): 33 passed
  - Signature generation/verification: 6 tests
  - PII masking fail-closed: 4 tests
  - Evidence metadata completeness: 6 tests
  - Counterexample preservation: 4 tests
  - Infrastructure failure handling: 4 tests
  - PII masking fail-closed (edge cases): 3 tests
  - Verdict correctness: 6 tests

Ruff lint: Clean on core modules (code_witness.py, differential_verification.py, kernel/runner.py, demo/app.py)
```

---

## Streamlit dashboard Code Witness workflow

The integrated dashboard (`app.py` → `demo/app.py`) provides a five-page UI for working with reproducibility bundles:

### Pages

1. **Overview** — Aggregate calibration, fail@k, cost ratios across all bundles
2. **Bundles** — List, filter, inspect individual bundle trials and evidence
3. **Statistics** — Bootstrap confidence intervals, paired statistics, calibration curves
4. **Code Witness** — Run new Code Witness trials, view evidence, verify signatures
5. **Agent Chaos** — Offline agent fault-injection workflow (AC-09)

### Code Witness page workflow

1. **Load bundles**: Select `bundles/` directory; optionally provide Ed25519 public key (via `PRAMANA_PUBLIC_KEY_PATH` or `PRAMANA_PUBLIC_KEY_PEM`) for signature verification on load
2. **Inspect bundle**: View trial outcomes, verdicts, witness evidence with PII masking
3. **Run new trial**: Select task from `datasets/code_35.json`, configure tiers, run `run_bundle()`
4. **Verify evidence**: View `repro_command`, copy to reproduce counterexamples locally
5. **Export**: Download masked bundle JSON (signature cleared by masking; re-sign before sharing)

### Bundle signature verification in dashboard

```python
# In demo/app.py::load_bundle_directory()
public_key = load_public_key_from_env()
bundles = []
for path in bundle_paths:
    if public_key:
        bundle = load_and_verify_bundle(path, public_key)  # Raises on invalid sig
    else:
        bundle = load_bundle(path)  # No verification
    bundles.append(bundle)
```

**Tamper demonstration**: Built-in `tamper_bundle()` function modifies a loaded bundle while keeping the old signature — attempting to reload with `load_and_verify_bundle()` fails, demonstrating evidence integrity.

### PII-safe display

All bundle content rendered in the dashboard passes through `mask_pii_for_display()` which redacts:
- Aadhaar (12-digit / 4-4-4 format)
- PAN (5-letter-4-digit-1-letter)
- Indian phone numbers (+91 + 10 digits)
- Email addresses

---

## Deployment architecture, requirements and known hosting limitations

### Component architecture

```
┌─────────────────────────────────────────────────────────────┐
│                    Streamlit App (app.py)                    │
│  ┌─────────────┐  ┌─────────────┐  ┌─────────────────────┐  │
│  │  Overview   │  │  Bundles    │  │  Code Witness       │  │
│  │  Statistics │  │  Agent Chaos│  │  (run trials)       │  │
│  └──────┬──────┘  └──────┬──────┘  └──────────┬──────────┘  │
│         │                │                      │             │
│         └────────────────┼──────────────────────┘             │
│                          ▼                                    │
│              ┌─────────────────────┐                          │
│              │   kernel.runner     │                          │
│              │  run_trials,        │                          │
│              │  run_bundle,        │                          │
│              │  load_and_verify    │                          │
│              └──────────┬──────────┘                          │
│                         │                                     │
│         ┌───────────────┼───────────────┐                    │
│         ▼               ▼               ▼                    │
│  ┌─────────────┐  ┌─────────────┐  ┌─────────────┐          │
│  │Code Witness │  │Claim Witness│  │Agent Chaos  │          │
│  │(Tier 0-3)   │  │(NLI/Indic)  │  │(Simulated)  │          │
│  └──────┬──────┘  └─────────────┘  └─────────────┘          │
│         │                                                    │
│         ▼                                                    │
│  ┌─────────────┐  ┌─────────────────┐  ┌─────────────────┐  │
│  │Docker:      │  │Docker:          │  │No Docker        │  │
│  │pramana-     │  │pramana-         │  │(offline pilot/  │  │
│  │sandbox      │  │codeql-sandbox   │  │mock adapters)   │  │
│  └─────────────┘  └─────────────────┘  └─────────────────┘  │
└─────────────────────────────────────────────────────────────┘
```

### Hosting requirements

| Component | Requirement |
| --- | --- |
| Streamlit app | Python 3.11/3.12, dependencies from `pyproject.toml` |
| Tier-1/2 execution | **Docker daemon with Linux containers** (images must be pre-built) |
| Bundle storage | Local filesystem (`bundles/`) — no database required |
| LLM access | OpenRouter API key (for Claim Witness, generation flows) |
| Secrets | `PRAMANA_HMAC_SALT` (32+ chars), Ed25519 private key (offline only) |

### Known hosting limitations

| Platform | Limitation | Mitigation |
| --- | --- | --- |
| **Render, Heroku, Fly.io (default)** | No Docker daemon for nested containers | Use dedicated runner: self-hosted GitHub Actions, Kubernetes with Kata/gVisor, or separate VM with Docker |
| **GitHub Actions (ubuntu-latest)** | Docker available but ephemeral | Build images in CI, run tests in CI; for production use self-hosted runner |
| **AWS Lambda / Cloud Functions** | No Docker, execution time limits | Not supported for Tier-1/2; use ECS/Fargate with sidecar or EC2 |
| **Windows containers** | Sandboxes are Linux-only | Use WSL2 backend or Linux VM |
| **Shared Kubernetes** | Privileged containers often blocked | Use Kata Containers, gVisor, or dedicated node pool |

### What NOT to do in production

- ❌ **Do not mount host Docker socket** (`/var/run/docker.sock`) into the app container
- ❌ **Do not run untrusted code directly** in the Streamlit application process
- ❌ **Do not disable sandbox hardening flags** (network, capabilities, read-only, limits)
- ❌ **Do not use mutable image tags** (`:latest`) for sandbox images in production — pin digests
- ❌ **Do not store private keys or `PRAMANA_HMAC_SALT`** in container images or repo

### Recommended production pattern

```
┌──────────────────┐     gRPC/HTTP      ┌────────────────────┐
│  Streamlit App   │ ─────────────────► │  Runner Service    │
│  (no Docker)     │ ◄───────────────── │  (with Docker,     │
│                  │   Bundle JSON      │   sandbox images)  │
└──────────────────┘                    └────────────────────┘
         │                                       │
         ▼                                       ▼
┌──────────────────┐                    ┌────────────────────┐
│  Bundle Storage  │                    │  Docker Daemon     │
│  (S3, GCS, DB)   │                    │  (isolated)        │
└──────────────────┘                    └────────────────────┘
```

The runner service executes `run_bundle()` and returns the signed `ReproducibilityBundle` JSON to the dashboard. This keeps the public-facing app free of Docker dependencies and untrusted code execution.

---

## License

Apache License 2.0. See [LICENSE](LICENSE).