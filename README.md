# Pramana-Break

Witness-first verification benchmark for breaking LLM claims, code, and agents.
Pramana-Break measures not only whether a model gets an answer right, but whether an
independent deterministic witness can *prove it wrong*, and scores calibrated abstention
instead of rewarding confident hallucination.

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
  code_witness.py               Part 1: deterministic code execution witnesses
  claim_witness.py              Part 2: claim / Indic legal verification witnesses
  agent_chaos.py                Part 3: agent trajectory + chaos witnesses
datasets/
  code_35.json                  35 code tasks (Part 1)
  legal_indic_70.json           70 Indic legal claim tasks (Part 2)
  agent_30.json                 30 agent tasks (Part 3)
validation/stats_engine.py      Bootstrap CIs, fail@k, calibration statistics
app.py                          Streamlit prototype entry point
demo/prototype.py               Dashboard dispatch, masking, and bundle helpers
docker/sandbox.Dockerfile       Non-root Python 3.12 sandbox (pytest + hypothesis)
bundles/                        Generated ReproducibilityBundle JSONs (git-ignored)
tests/test_kernel.py            Kernel unit + integration tests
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

The LLM client defaults to `deepseek/deepseek-v4.1-flash-1214:free` via OpenRouter and
caches identical requests under `.llm_cache/` (disable with `PRAMANA_ENABLE_CACHE=false`).
HTTP 429/503 responses are retried with exponential backoff.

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

`kernel/schema.py` is **locked**: changes require a team-wide PR approved by all three owners.
See [CONTRIBUTING.md](CONTRIBUTING.md) for the exact rule.

## Security and ethics

Pramana-Break is **defensive-only**. All untrusted code and agent actions run in an
isolated, network-disabled, non-root Docker sandbox. PII (Aadhaar, PAN, Indian phone
numbers, email addresses) is masked with salted HMAC-SHA256 before storage or sharing,
in line with India's DPDP Act 2023 and CERT-In guidance. See [SECURITY.md](SECURITY.md).

## License

Apache License 2.0. See [LICENSE](LICENSE).
