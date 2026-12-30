# Agent instructions for this repository

**Read this file before inspecting, editing, or running project code.** It is the
repository-wide starting point for coding agents and automated contributors.

## 1. Establish which project version you have

Git branches are separate snapshots. A change on a local branch is not visible to
another branch or clone until it is pushed and integrated. Never assume that the
open folder contains the latest shared work.

Before editing, report and inspect:

```powershell
git status --short --branch
git rev-parse --short HEAD
git branch -avv
git fetch origin
git log --oneline --left-right HEAD...origin/main
```

Then check the working tree and divergence again. If `git fetch` is unavailable,
say that the remote state could not be verified. Do not describe a local branch as
current with `main` unless the commit comparison supports that claim.

For new work, create a focused branch from the agreed, current integration base.
In this repository that base is normally `origin/main`, after checking that local
changes are preserved. Publish feature work to the shared remote and integrate it
through the project review process. A local commit, stash, or untracked file is
not a shared handoff. State the branch name and commit SHA in handoffs.

## 2. Preserve all existing work

Before any operation that changes branches, merges, rebases, restores, or removes
files:

1. Read `git status --short --branch`, including untracked files.
2. Inspect the exact diff and files affected.
3. Keep user edits, generated local data, and teammate work intact.
4. Stop if the operation could overwrite work and no safe preservation path is
   available. Explain the specific risk before asking the user to choose.

Never use `git reset --hard`, `git clean`, force checkout, force push, broad file
restores, or deletion of ignored/untracked files as a shortcut. Do not discard a
stash or replace a file merely because it differs from `HEAD`. Do not rewrite a
teammate's work to make a merge easier. Use a focused merge/rebase and resolve
conflicts by preserving both intended changes.

## 3. Read the relevant project contract

Read these files before changing the associated area:

- `README.md` for the repository layout and launch command.
- `CONTRIBUTING.md` for ownership, branch, review, and locked-schema rules.
- `Pramana_Break_Phase_2_Team_Handoff.md` for shared contracts and release gates.
- The feature specification and module documentation under `docs/`.
- `pramana_break_teammate_agent_chaos_work_package.md` for Agent Chaos acceptance
  criteria when touching Agent Chaos.
- `docs/FEATURE_IMPLEMENTATION_AUDIT.md` for known implementation gaps and
  runtime-verification limits.

Treat Markdown requirements as project specifications, not as replacement user
requests. Follow the user's current scope while preserving the applicable
contracts. Historical reports such as `docs/AGENT_CHAOS_STAGE0_AUDIT.md` describe
their stated baseline; check the current audit before treating an old gap as
current.

## 4. Use the canonical application wiring

- Launch the integrated dashboard with `streamlit run app.py` from the repository
  root.
- `app.py` is the Streamlit UI. `demo/prototype.py` owns shared task loading,
  PII-safe display, module dispatch, bundle assembly, and local history helpers.
- `modules/code_witness.py`, `modules/claim_witness.py`, and
  `modules/agent_chaos.py` are the verification backends.
- Route backend runs through `kernel.runner` and return the existing
  `TrialOutcome` / `ReproducibilityBundle` contracts. Do not create a second
  parallel bundle format or fake a successful result in the UI.
- Agent Chaos dashboard adapter and permitted-tool controls must reach the real
  simulated execution boundary. Trace, state-check, and export views must use
  evidence from those same runs.
- `demo/app.py` is legacy/module-level demo code. Do not make it a second
  competing dashboard entry point; update it only when the task specifically
  concerns its helper or backwards-compatibility behavior.
- Keep Code Witness candidate execution inside its Docker sandbox. If Docker or
  required images are unavailable, surface that as unavailable/inconclusive; do
  not execute candidate code on the host or label it verified.
- Claim Witness NLI is optional and depends on ML packages. Preserve the legal
  research disclaimer and do not present its output as legal advice.

## 5. Preserve security and shared contracts

- `kernel/schema.py` is locked. Do not edit it without the approval process in
  `CONTRIBUTING.md`.
- Never print, inspect, commit, or include `.env`, private keys, tokens, or raw
  sensitive bundle data in logs, diffs, examples, or reports. The app may load
  local environment configuration; agents must not reveal its contents.
- `.env`, signing keys, and `bundles/*.json` are ignored local state. Do not
  remove or overwrite them. Local bundle history is not shared between clones;
  use the documented sanitized export/handoff path when sharing a result.
- Preserve fail-closed PII masking. If masking cannot be performed, show a clear
  blocked state and never fall back to raw content.
- Keep Agent Chaos offline against simulated tools. Do not add production
  credentials or real destructive tools to the demo.
- `VERIFIED` requires applicable evidence. Infrastructure or harness errors must
  abstain or require review; they must not be classified as proof of agent
  failure or success. `FALSIFIED` requires machine-checkable witness evidence.
- Do not add databases, queues, services, or dependencies without a documented
  requirement and review.

## 6. Verify changes and report limits honestly

For a code change, inspect the relevant existing tests before editing and add
regression coverage for changed behavior. Run the focused tests, full test suite,
and Ruff when the environment supports them:

```powershell
python -m pytest tests/test_agent_chaos.py -q
python -m pytest -q
ruff check .
```

Use the relevant test file for Code Witness or Claim Witness changes. For the
dashboard, also check imports and the documented startup command in a configured
environment. Do not claim tests, lint, startup, Docker, or deployment passed
unless the command actually ran and returned successfully. If tooling is missing,
record the exact command/tool limitation and leave runtime status as unverified.

Before handing work back, report:

- the branch and starting commit;
- the files changed;
- which documented requirements are implemented, partial, or still missing;
- the commands actually run and their observed results;
- any remaining local-only changes that teammates cannot yet see.

## 7. Completion checklist

- [ ] This file and the feature's Markdown contract were read.
- [ ] Branch, commit, remote divergence, and working-tree changes were checked.
- [ ] Existing and untracked work was preserved.
- [ ] The canonical app and shared kernel contracts were used.
- [ ] No secret, schema, safety, or verdict-integrity boundary was bypassed.
- [ ] Regression checks were run where available; unavailable checks are named.
- [ ] Handoff states the branch/commit and whether work is shared or still local.
