# Security Policy

## Defensive-only scope

Pramana-Break is a **defensive** evaluation and verification project. It exists to
measure whether LLM outputs can be independently verified, to reward calibrated
abstention, and to surface failure modes in a controlled research setting.

Out of scope and never accepted:

- Offensive payloads, exploit chains, credential theft, or malware generation.
- Running untrusted code or agent actions on a developer host or in CI runners.
- Real personal data (Aadhaar, PAN, phone numbers, emails) in datasets, prompts,
  bundles, or tests. Use synthetic or consented, de-identified fixtures only.
- Using the project to harass, surveil, dox, or deanonymize any person.

## Isolated execution

All candidate code and agent actions MUST execute inside the provided containers:

- Tier-1 Hypothesis PBT: `docker/sandbox.Dockerfile` (`pramana-sandbox:latest`);
- Tier-2 CodeQL analysis: `docker/codeql-sandbox.Dockerfile`
  (`pramana-codeql-sandbox:latest`).

Both containers run with:

- a non-root `sandbox` user;
- networking disabled (`--network none`);
- a read-only root filesystem with a bounded `--tmpfs /tmp`;
- CPU, memory, and PID limits (`--cpus 1 --pids-limit 128`, with `--memory 256m`
  for PBT and `--memory 2g` for CodeQL so the evaluator has at least 384 MiB heap);
- a hard timeout enforced by the caller, followed by explicit `docker rm --force` cleanup;
- only the temporary candidate workspace mounted read-only at `/work`, no Docker
  socket, and no secrets in the environment.

The Dockerfiles are a starter baseline. Treat any change to them as security-sensitive
and request review from all three team owners. CodeQL must never run on the host.

## PII masking (DPDP Act 2023 / CERT-In)

Before a `ReproducibilityBundle` is persisted, exported, or shared, mask personal data:

- `kernel/signer.mask_pii()` and `mask_bundle_pii()` detect Indian Aadhaar numbers,
  PAN, Indian mobile numbers, and email addresses.
- Matching values are replaced by `[REDACTED:<KIND>:<16-hex-digest>]` where the digest
  is HMAC-SHA256 keyed by `PRAMANA_HMAC_SALT`. Masking is deterministic per salt so
  duplicate mentions remain linkable for evaluation without revealing the raw value.
- Keep `PRAMANA_HMAC_SALT` secret and rotate it if leaked. `.env`, `*.pem`, `*.key`,
  `.llm_cache/`, and generated `bundles/*.json` are git-ignored.
- Masking changes bundle content, so `mask_bundle_pii()` clears `signature_hex`.
  In `kernel.runner.run_bundle(..., mask_pii=True, private_key=...)` masking happens
  **before** signing so the exported bundle stays verifiable.

Data-protection notes for contributors:

- Collect the minimum data needed; prefer synthetic datasets.
- Do not paste raw model prompts containing user data into issues, PRs, or logs.
- Report any suspected personal-data exposure immediately and delete the artifact.

## Secrets and signing keys

- Never commit `.env`, API keys, or Ed25519 private keys (`*.pem`, `*.key`).
- Use `.env.example` as the template; generate a long random `PRAMANA_HMAC_SALT`.
- Verify bundles with the public key only; keep private keys offline or in a secret
  manager. `verify_bundle()` recomputes canonical sorted JSON excluding `signature_hex`.

## Reporting a vulnerability

Do not open a public issue for a vulnerability. Contact the maintainers privately
(e.g. via the repository's security advisory channel) with reproduction steps and
impact. We aim to acknowledge within 72 hours and to credit reporters unless they
prefer to remain anonymous. Please do not test against systems you do not own.
