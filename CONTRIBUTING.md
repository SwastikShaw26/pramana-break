# Contributing to Pramana-Break

Thanks for helping build a witness-first verification benchmark. This is a three-person
team project with strict file ownership so parallel work stays merge-friendly.

Before inspecting or changing project code, every coding agent must read the repository
root [AGENTS.md](AGENTS.md). It records the required branch and working-tree checks,
preservation rules, canonical app wiring, security boundaries, and handoff checklist.

## Branches and ownership

| Branch | Owner | Files you own |
| --- | --- | --- |
| `part1-kernel-code` | Part 1 | `kernel/__init__.py`, `kernel/signer.py`, `kernel/llm_client.py`, `kernel/runner.py`, `modules/code_witness.py`, `datasets/code_35.json`, `docker/`, `tests/test_kernel.py` |
| `part2-claims-indic` | Part 2 | `modules/claim_witness.py`, `datasets/legal_indic_70.json`, claim-specific tests |
| `part3-agent-stats` | Part 3 | `modules/agent_chaos.py`, `datasets/agent_30.json`, `validation/`, `demo/app.py`, stats/demo tests |

Shared infrastructure (`.github/`, `pyproject.toml`, `.gitignore`, `README.md`,
`SECURITY.md`, `CONTRIBUTING.md`, `LICENSE`) changes need at least one other owner's
review.

All work lands on `main` through a pull request from your branch. CI must be green
(`ruff check .` and `pytest`) and one other owner must approve before merge. Rebase on
`main` rather than merging `main` into your branch.

## Locked file: `kernel/schema.py`

`kernel/schema.py` defines the shared contract between all three workstreams. It is
**locked**:

- Do not edit it in feature PRs or "while you're in there".
- Any change requires a dedicated PR titled `schema: <reason>`, approved by **all three
  owners**, with CI green and a short migration note in the PR description.
- Additive, backwards-compatible changes (new optional field with a default, new helper
  property) still need the three-owner approval; renaming/removing fields, changing
  `Verdict` values, or changing `CALIBRATION_PAYOFF` requires a version bump and a
  coordinated update in every branch.
- Modules must not work around the schema with ad-hoc dicts; raise the need in an issue
  or the dedicated schema PR instead.

## Clean stubs

Until an owner implements their module, keep these files as clean typed stubs
(`NotImplementedError` bodies with typed signatures and docstrings):

- `modules/code_witness.py`, `modules/claim_witness.py`, `modules/agent_chaos.py`
- `validation/stats_engine.py`
- `demo/app.py`

Keep every stub importable and lint-clean.

## Development workflow

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -e ".[dev]"
Copy-Item .env.example .env   # never commit .env
ruff check .
pytest -q
```

Guidelines:

- Python >= 3.11, full type annotations, `pathlib.Path` for filesystem paths.
- Do not log or persist raw PII; use `kernel.signer.mask_pii` / `mask_bundle_pii`.
- Never run untrusted code outside the isolated Docker sandbox from `docker/`.
- Keep dependencies minimal; propose new ones in an issue first and pin them in
  `pyproject.toml`.
- Add tests for new behavior; kernel changes belong in `tests/test_kernel.py`.
- Write commit messages in the imperative mood (e.g. `schema: add cost_ratio property`).
- Never commit `.env`, keys, `.llm_cache/`, databases, SARIF output, or generated
  `bundles/*.json`.

## Reporting issues

Use GitHub issues for bugs and design questions. For security vulnerabilities follow
[SECURITY.md](SECURITY.md) instead of opening a public issue.
