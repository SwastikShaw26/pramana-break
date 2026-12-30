# Incident: separate branches showed separate project versions

**Date investigated:** 2026-12-30  
**Repository:** `pramana-break`  
**Impact:** A project checkout showed an older dashboard while another line of work contained the five-page prototype and its integration changes. The task datasets and local saved bundles were still on disk.

## Summary

The project was not erased. The checked-out branch and the newer remote `main` branch had diverged. Git does not combine branch contents automatically: each checkout shows the files and commits reachable from its currently selected branch, plus that checkout's uncommitted edits. Work becomes visible to the other branch after it is pushed and merged, or otherwise deliberately integrated.

In the investigated checkout, the active branch was `feature/agent-chaos-upgrades`. Its latest commit was `f09ae51`. The remote-tracking branch `origin/main` was at `84041d0`, with seven commits that were not in the active branch. The local `main` branch was also behind `origin/main` by seven commits. The feature branch had no configured upstream branch in the branch listing, so its commits were local to this repository clone and were not published under a matching remote branch at that time.

The screenshots show the five-page prototype. The inspected `origin/main` tree contains a root `app.py` and `demo/prototype.py` for that prototype. The active feature branch did not contain either file. Its `demo/app.py` was the older single-page proof-pack dashboard. The screenshots are therefore consistent with the prototype having been developed on the other line of work and never integrated into this feature checkout.

## Evidence from the repository

These observations were made from Git metadata and files in the shared workspace:

| Observation | Evidence | Meaning |
| --- | --- | --- |
| Active checkout was not `main` | `git status --short --branch` reported `## feature/agent-chaos-upgrades` | Opening this folder showed the feature branch's tree. |
| Feature branch ended at `f09ae51` | `git log --all --graph --decorate --oneline` | This branch contains the Agent Chaos upgrade commits. |
| Remote `main` had newer integration work | `origin/main` was `84041d0`; `git log --left-right HEAD...origin/main` showed seven commits only on the remote-main side | The two lines had not been integrated into one another. |
| Local `main` was stale too | `git branch -avv` showed local `main` at `f622c4e`, marked `[origin/main: behind 7]` | Switching to local `main` alone would still show the older tree until it was fast-forwarded. |
| Screenshot app files were absent from the feature tree | `git diff --name-status HEAD..origin/main` showed `A app.py` and `A demo/prototype.py` | Those files existed in the remote-main snapshot but not in the active branch snapshot. |
| The feature branch was not shown on the remote | `git branch -avv` listed local `feature/agent-chaos-upgrades` without an `origin/feature/agent-chaos-upgrades` counterpart | Its commits were not visible to another clone through that remote branch at investigation time. |
| Worktree count was one in this clone | `git worktree list --porcelain` returned only `D:/Projects/pramana-break` | No second local worktree was registered in this clone; this does not say anything about other people's clones. |
| Project data remained | `datasets/` contained `agent_30.json`, `agent_chaos_scenarios.json`, `code_35.json`, and `legal_indic_70.json`; `bundles/` contained 13 JSON files | The datasets and screenshot-era bundle history had not been deleted from this checkout. |

Relevant remote-main commits included:

- `126be49` — redesigned Agent Chaos and statistics.
- `b15e138` — integrated Claim Witness offline modes into the dashboard.
- `0668748` — fixed dashboard and test line-length issues.
- `e08ad5b` — wired Claim Witness inputs, fail-closed preview, signing labels, and acceptance tests.
- `84041d0` — merged the Claim Witness work into `main`.

The active feature branch had its own later Agent Chaos work, including `682f8b2`, `526766e`, and `3b7aff5`. Those commits and the remote-main work were on diverged lines; neither line automatically included all changes from the other.

## What happened in practical terms

1. Work was committed on more than one branch. A commit changes only the branch that currently points to it.
2. The feature branch added Agent Chaos work. Separately, the remote `main` branch gained dashboard and Claim Witness integration work, including the root Streamlit entry point visible in the screenshots.
3. The feature branch was not rebased or merged with those remote-main commits. The local `main` pointer was not updated either.
4. Opening the feature-branch checkout therefore displayed its older dashboard files. It did not display the root app from remote `main` because that file was not in the active branch tree.
5. Some generated state, such as local bundle JSON, is ignored by Git. Ignored files can appear in one developer's local directory without being part of a commit or appearing in another developer's clone. In this incident the bundle files were present locally, but this is still a separate sharing boundary to manage.

This is the expected isolation model of Git branches. A branch is a line of history, not a live shared folder. A local edit is even narrower: it is visible in that working directory, but not in a commit until it is staged and committed; it is not visible to another clone until pushed or otherwise shared.

## What is not established

- The Git evidence does not establish which person authored each screenshot or whether each person used a separate clone, a different branch, or an uncommitted local copy.
- The single worktree listing describes only this clone. Other clones and machines are not represented.
- The evidence does not show that Git deleted the datasets or bundles. The listed files existed in the workspace during this investigation.
- The screenshot does not itself prove that the app was launched from the same checkout currently open in this workspace.

## Why the app looked different

The screenshot's navigation entries are `Overview`, `Code Witness`, `Claim Witness`, `Agent Chaos`, and `Saved Bundles`. Those correspond to the newer root `app.py` and `demo/prototype.py` found in `origin/main`. The feature branch's tracked dashboard at its tip was `demo/app.py`, a different, single-page dashboard. Running `streamlit run demo/app.py` from the feature branch therefore selected a different application entry point from `streamlit run app.py` in the newer main tree.

There was also an uncommitted edit to `demo/app.py` in the workspace when this was investigated. It did not account for the screenshot's separate root `app.py`/`demo/prototype.py` architecture. Uncommitted edits are local state and can make two checkouts on the same branch look different as well.

## Recovery and safe integration procedure

Before switching branches or integrating them, preserve local edits and inspect the destination. Do not use a blanket reset or checkout-overwrite command to "make it match"; that can discard work.

For the current repository, the safe sequence is:

```powershell
git status --short --branch
git diff -- demo/app.py
git fetch origin
git log --oneline --left-right HEAD...origin/main
```

Then make a deliberate integration choice with the team:

- If the feature branch's Agent Chaos work is still needed, publish that branch and open a pull request into `main`, resolving conflicts against the current `origin/main` version. Review the final combined tree and run the repository's CI checks before merging.
- If the immediate goal is only to run the already-integrated prototype, use a clean checkout/worktree of `origin/main` and launch the root entry point with `streamlit run app.py`. Keep the feature branch and its work intact while doing so.
- If local edits are not committed, first save them as a focused commit or stash after inspecting exactly what will be saved. A stash is local to one clone and is not a team handoff.

Do not copy just `app.py` into the feature branch and assume the app is integrated. The prototype has supporting code in `demo/prototype.py` and depends on the compatible versions of modules, schema, signer, datasets, and configuration from the same integration line.

## Prevention: make shared work visible

### Start each task from a known branch and revision

At task start, every contributor should report the branch and commit they are using:

```powershell
git status --short --branch
git rev-parse --short HEAD
git fetch origin
git branch -avv
```

For new work, create a named branch from the current shared base. Avoid continuing on an old local `main` or a stale feature branch without checking whether `origin/main` moved.

### Publish work and integrate it

- Commit coherent work locally.
- Push the branch to the shared remote so other contributors can fetch it.
- Open a pull request against the agreed integration branch.
- Keep the pull request current with `main` and resolve conflicts before merge.
- After merge, contributors update their local base with `git fetch` and a deliberate fast-forward/rebase workflow.
- State the branch and commit SHA in handoffs. “It is done on my machine” is not a shared handoff.

### Coordinate shared integration files

`demo/app.py` was assigned to the Part 3 owner in `CONTRIBUTING.md`; the newer integrated prototype adds a root `app.py` and `demo/prototype.py`. A dashboard is a shared integration surface because it imports all module backends. Agree on one canonical launch command and owner for that surface, and route changes from other workstreams through a pull request rather than each branch carrying a different app entry point.

The project's existing contribution guide calls for pull requests into `main`, CI, and another owner's review. Keep that rule visible in the task kickoff and review checklist. Ownership prevents conflicting edits; it does not make another branch's commits automatically appear.

### Treat local data and secrets separately

`bundles/*.json` and `.env` are ignored by Git. That is useful for generated or sensitive local state, but it means another contributor will not receive those files through a normal code pull. For reproducible demos, provide a documented generation command or a sanitized, intentionally tracked fixture. Never solve missing data by committing secrets or sensitive bundles.

## Quick checklist when someone says “my work is gone”

1. Run `git status --short --branch` and note the branch.
2. Check `git log --oneline --decorate -10` and `git branch -avv`.
3. Run `git fetch origin` and compare the current branch to `origin/main`.
4. Search both the current tree and remote-main tree for the expected file (`git ls-tree -r --name-only HEAD` and `git ls-tree -r --name-only origin/main`).
5. Inspect ignored/untracked state with `git status --short --ignored` when local data is involved.
6. Preserve uncommitted work before changing branches.
7. Integrate through the agreed PR/merge workflow and verify the app's documented entry point.

## Bottom line

The supported explanation is branch divergence plus unintegrated work, with a different app entry point in the newer remote-main tree. The project had multiple versions because the branch histories had not been brought together. The fix for recurrence is explicit branch coordination, publishing commits, and merging reviewed work into one shared integration branch—not assuming a local branch is a shared folder.
