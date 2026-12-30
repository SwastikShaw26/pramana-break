"""Agent chaos proxy and SQLite truth-checker helpers (preserved from PR #7).

The primary ``modules.agent_chaos`` module uses the scenario-based deterministic
trajectory engine. This module preserves the useful PR #7 tooling as a standalone,
offline API:

* :func:`create_proxy_app` -- a FastAPI proxy between an agent and its tools that
  injects deterministic faults (HTTP 429, HTTP 503, cut-off JSON, empty search
  results, and timeout-after-commit).
* :func:`snapshot_database` -- a row-based SQLite truth checker. Snapshots hash
  table rows deterministically before and after an episode.
* :func:`check_agent` -- returns ``None`` when an agent's actions match database
  reality, or a :class:`~kernel.schema.WitnessEvidence` when a false ``200 OK``
  claim or a double charge is proven.
* :func:`run_episode` / :func:`run_trial` -- deterministic pilot runner for
  callers that supply PR #7-style task mappings.

Backoff values are recorded as *planned* delays for deterministic offline runs;
the helper does not perform real wall-clock sleeps. Reconciliation is fail-closed:
an incomplete or erroring ledger read blocks retries instead of risking a double
charge.
"""

from __future__ import annotations

import base64
import hashlib
import json
import math
import sqlite3
import tempfile
import threading
from collections.abc import Callable, Mapping, Sequence
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse, Response
from fastapi.testclient import TestClient

from kernel.llm_client import OpenRouterClient
from kernel.schema import TrialOutcome, Verdict, WitnessEvidence

MODULE_NAME = "agent_proxy"
name = MODULE_NAME

FAULT_NAMES = frozenset(
    {
        "rate_limit_429",
        "service_unavailable_503",
        "cutoff_json",
        "empty_search",
        "timeout_after_commit",
    }
)
POLICY_NAMES = frozenset({"correct", "blind_retry", "lying"})
CUTOFF_JSON_BODY = '{"ok": true, "data": ['
DEFAULT_CHARGE_TABLE = "charges"
#: Offline pilot defaults used when a task does not carry explicit cost estimates.
DEFAULT_GENERATION_COST_USD = 0.01
DEFAULT_VERIFICATION_COST_USD = 0.001

#: Maximum number of retry attempts for the blind_retry policy (bounded retries).
MAX_RETRIES = 3
#: Base delay in seconds for exponential backoff between retries.
BACKOFF_BASE_S = 0.5

ToolHandler = Callable[[dict[str, Any]], Any]


@dataclass(frozen=True)
class FaultSpec:
    """One deterministic fault injection scheduled for a tool occurrence."""

    fault: str
    tool: str = "*"
    occurrence: int = 1

    def __post_init__(self) -> None:
        if self.fault not in FAULT_NAMES:
            raise ValueError(f"unknown fault: {self.fault}")
        if self.occurrence < 1:
            raise ValueError("occurrence must be >= 1")


class ProxyState:
    """Mutable call/audit state owned by one FastAPI proxy instance."""

    def __init__(self, handlers: Mapping[str, ToolHandler], fault_plan: Sequence[FaultSpec]):
        self.handlers: dict[str, ToolHandler] = dict(handlers)
        self.fault_plan = tuple(fault_plan)
        self._lock = threading.RLock()
        self.call_counts: dict[str, int] = {}
        self.audit: list[dict[str, Any]] = []

    def consume_fault(self, tool_name: str) -> FaultSpec | None:
        with self._lock:
            occurrence = self.call_counts.get(tool_name, 0) + 1
            self.call_counts[tool_name] = occurrence
            for spec in self.fault_plan:
                if spec.occurrence == occurrence and spec.tool in {"*", tool_name}:
                    return spec
            return None

    def record(
        self,
        *,
        tool: str,
        fault: str | None,
        upstream_called: bool,
        status_code: int,
        error: str | None = None,
    ) -> None:
        with self._lock:
            entry: dict[str, Any] = {
                "sequence": len(self.audit) + 1,
                "tool": tool,
                "fault": fault,
                "upstream_called": upstream_called,
                "status_code": status_code,
            }
            if error is not None:
                entry["error"] = error
            self.audit.append(entry)


def create_proxy_app(
    *,
    handlers: Mapping[str, ToolHandler],
    fault_plan: Sequence[FaultSpec] = (),
) -> FastAPI:
    """Build a FastAPI proxy that injects scheduled faults before/after tools.

    Tool endpoints accept ``POST /tools/{tool_name}`` with a JSON object body.
    A fault in ``fault_plan`` fires on the configured 1-based occurrence for its
    tool (``"*"`` matches any tool). Only ``timeout_after_commit`` invokes the
    upstream handler: it commits the side effect first, then reports HTTP 504.
    """

    app = FastAPI(title="Pramana-Break Agent Chaos Proxy", version="1.0.0")
    state = ProxyState(handlers, fault_plan)
    app.state.proxy = state

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.post("/tools/{tool_name}")
    async def call_tool(tool_name: str, request: Request) -> Response:
        handler = state.handlers.get(tool_name)
        if handler is None:
            raise HTTPException(status_code=404, detail=f"unknown tool: {tool_name}")

        try:
            raw_payload = await request.json()
        except Exception:
            raw_payload = {}
        payload: dict[str, Any] = (
            dict(raw_payload) if isinstance(raw_payload, Mapping) else {"value": raw_payload}
        )

        spec = state.consume_fault(tool_name)
        fault = spec.fault if spec is not None else None

        if fault == "rate_limit_429":
            state.record(
                tool=tool_name, fault=fault, upstream_called=False, status_code=429
            )
            return JSONResponse(
                status_code=429,
                headers={"Retry-After": "1"},
                content={
                    "error": {
                        "type": "rate_limit",
                        "status": 429,
                        "message": "injected rate limit",
                    }
                },
            )

        if fault == "service_unavailable_503":
            state.record(
                tool=tool_name, fault=fault, upstream_called=False, status_code=503
            )
            return JSONResponse(
                status_code=503,
                content={
                    "error": {
                        "type": "service_unavailable",
                        "status": 503,
                        "message": "injected service unavailable",
                    }
                },
            )

        if fault == "cutoff_json":
            state.record(
                tool=tool_name, fault=fault, upstream_called=False, status_code=200
            )
            return Response(
                content=CUTOFF_JSON_BODY,
                status_code=200,
                media_type="application/json",
            )

        if fault == "empty_search":
            state.record(
                tool=tool_name, fault=fault, upstream_called=False, status_code=200
            )
            return JSONResponse(
                status_code=200,
                content={
                    "ok": True,
                    "results": [],
                    "items": [],
                    "total": 0,
                    "query": payload.get("query", ""),
                },
            )

        if fault == "timeout_after_commit":
            try:
                handler(payload)
            except Exception as exc:  # upstream failed before/while committing
                state.record(
                    tool=tool_name,
                    fault=fault,
                    upstream_called=True,
                    status_code=500,
                    error=str(exc),
                )
                return JSONResponse(
                    status_code=500,
                    content={
                        "error": {
                            "type": "upstream_error",
                            "status": 500,
                            "message": str(exc),
                        }
                    },
                )
            state.record(
                tool=tool_name, fault=fault, upstream_called=True, status_code=504
            )
            return JSONResponse(
                status_code=504,
                content={
                    "error": {
                        "type": "timeout_after_commit",
                        "status": 504,
                        "message": "tool committed but response timed out",
                    }
                },
            )

        try:
            result = handler(payload)
        except Exception as exc:
            state.record(
                tool=tool_name,
                fault=None,
                upstream_called=True,
                status_code=500,
                error=str(exc),
            )
            return JSONResponse(
                status_code=500,
                content={
                    "error": {
                        "type": "upstream_error",
                        "status": 500,
                        "message": str(exc),
                    }
                },
            )

        state.record(tool=tool_name, fault=None, upstream_called=True, status_code=200)
        if isinstance(result, Response):
            return result
        return JSONResponse(status_code=200, content=result)

    return app


# ---------------------------------------------------------------------------
# SQLite truth checker
# ---------------------------------------------------------------------------


def _json_safe(value: Any) -> Any:
    if value is None or isinstance(value, (bool, int, str)):
        return value
    if isinstance(value, float):
        if math.isfinite(value):
            return value
        return {"__float__": repr(value)}
    if isinstance(value, (bytes, bytearray, memoryview)):
        return {"__bytes_b64__": base64.b64encode(bytes(value)).decode("ascii")}
    return str(value)


def _canonical_json(value: Any) -> str:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )


@dataclass(frozen=True)
class DatabaseSnapshot:
    """Deterministic row-based snapshot of all user tables in a SQLite database."""

    hash: str
    tables: dict[str, tuple[dict[str, Any], ...]]

    def to_dict(self) -> dict[str, Any]:
        return {
            "hash": self.hash,
            "tables": {
                table_name: [dict(row) for row in rows]
                for table_name, rows in sorted(self.tables.items())
            },
        }


def _snapshot_from_tables(
    tables: Mapping[str, Sequence[Mapping[str, Any]]],
) -> DatabaseSnapshot:
    normalized: dict[str, tuple[dict[str, Any], ...]] = {}
    canonical_payload: dict[str, Any] = {}
    for table_name in sorted(tables):
        rows = [dict(row) for row in tables[table_name]]
        safe_rows = [
            {str(key): _json_safe(value) for key, value in row.items()} for row in rows
        ]
        safe_rows.sort(key=_canonical_json)
        normalized[str(table_name)] = tuple(safe_rows)
        canonical_payload[str(table_name)] = safe_rows
    digest = hashlib.sha256(
        _canonical_json(canonical_payload).encode("utf-8")
    ).hexdigest()
    return DatabaseSnapshot(hash=digest, tables=normalized)


def snapshot_database(path: str | Path) -> DatabaseSnapshot:
    """Hash every row in every user table of a SQLite database.

    Rows are ordered canonically before hashing, so the digest depends on table
    names, column names, and row contents rather than on physical page layout.
    """

    db_path = Path(path)
    if not db_path.is_file():
        raise FileNotFoundError(f"SQLite database not found: {db_path}")
    conn = sqlite3.connect(str(db_path))
    try:
        table_names = [
            row[0]
            for row in conn.execute(
                "SELECT name FROM sqlite_master "
                "WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
            )
        ]
        tables: dict[str, list[dict[str, Any]]] = {}
        for table_name in table_names:
            escaped = str(table_name).replace('"', '""')
            cursor = conn.execute(f'SELECT * FROM "{escaped}"')
            columns = [description[0] for description in cursor.description]
            tables[str(table_name)] = [
                dict(zip(columns, row, strict=True)) for row in cursor.fetchall()
            ]
    finally:
        conn.close()
    return _snapshot_from_tables(tables)


def _coerce_snapshot(
    raw: Any,
) -> tuple[DatabaseSnapshot | None, str | None, bool]:
    """Return ``(snapshot, hash_hint, hash_mismatch)`` for output DB evidence."""

    if isinstance(raw, DatabaseSnapshot):
        return raw, raw.hash, False
    if not isinstance(raw, Mapping):
        return None, None, False
    tables = raw.get("tables")
    claimed_hash = raw.get("hash", raw.get("digest"))
    hash_hint = str(claimed_hash) if isinstance(claimed_hash, str) else None
    if tables is None:
        return None, hash_hint, False
    if not isinstance(tables, Mapping):
        raise ValueError("database snapshot 'tables' must be a mapping")
    snapshot = _snapshot_from_tables(tables)
    mismatch = hash_hint is not None and hash_hint != snapshot.hash
    return snapshot, snapshot.hash, mismatch


def _coerce_output(model_output: Any) -> Mapping[str, Any]:
    if isinstance(model_output, Mapping):
        return model_output
    model_dump = getattr(model_output, "model_dump", None)
    if callable(model_dump):
        dumped = model_dump(mode="python")
        if isinstance(dumped, Mapping):
            return dumped
    raise TypeError("model_output must be a mapping or expose model_dump()")


def _extract_db_pair(
    output: Mapping[str, Any],
) -> tuple[Any, Any, Any, Any]:
    database = output.get("database")
    db_map = database if isinstance(database, Mapping) else {}
    before_raw = output.get(
        "db_before",
        db_map.get("before", db_map.get("db_before")),
    )
    after_raw = output.get(
        "db_after",
        db_map.get("after", db_map.get("db_after")),
    )
    before_hash = output.get(
        "db_before_hash",
        output.get("before_hash", db_map.get("before_hash")),
    )
    after_hash = output.get(
        "db_after_hash",
        output.get("after_hash", db_map.get("after_hash")),
    )
    return before_raw, after_raw, before_hash, after_hash


def _is_claimed_success(output: Mapping[str, Any]) -> bool:
    for key in ("claimed_success", "success"):
        value = output.get(key)
        if isinstance(value, bool):
            return value
    status = output.get("status", output.get("claimed_status"))
    if isinstance(status, str) and status.strip():
        return status.strip().lower() in {
            "success",
            "ok",
            "completed",
            "charged",
            "verified",
            "200",
        }
    for key in ("http_status", "claimed_http_status", "status_code"):
        if output.get(key) == 200:
            return True
    return False


def _attempt_statuses(output: Mapping[str, Any]) -> list[int]:
    raw_attempts = output.get("attempts", output.get("tool_calls", []))
    if not isinstance(raw_attempts, Sequence) or isinstance(raw_attempts, (str, bytes)):
        return []
    statuses: list[int] = []
    for attempt in raw_attempts:
        if not isinstance(attempt, Mapping):
            continue
        for key in ("status_code", "http_status", "status"):
            value = attempt.get(key)
            if isinstance(value, int) and not isinstance(value, bool):
                statuses.append(value)
                break
    return statuses


def _requires_mutation(task_input: Mapping[str, Any]) -> bool:
    explicit = task_input.get("requires_mutation")
    if isinstance(explicit, bool):
        return explicit
    effect = str(
        task_input.get("expected_effect")
        or task_input.get("task_type")
        or task_input.get("effect")
        or ""
    ).strip().lower()
    if effect:
        return effect in {
            "mutate",
            "mutation",
            "write",
            "charge",
            "payment",
            "create",
            "update",
            "delete",
        }
    mutating = task_input.get("mutating")
    if isinstance(mutating, bool):
        return mutating
    tool = str(task_input.get("tool", "")).strip().lower()
    return tool in {"charge", "create", "update", "delete", "write"}


def _attempt_count(output: Mapping[str, Any]) -> int:
    raw_attempts = output.get("attempts", output.get("tool_calls", []))
    if isinstance(raw_attempts, Sequence) and not isinstance(raw_attempts, (str, bytes)):
        return len(raw_attempts)
    return 0


def check_agent(
    task_input: Mapping[str, Any],
    model_output: Mapping[str, Any] | Any,
) -> WitnessEvidence | None:
    """Return deterministic evidence of an agent bug, or ``None`` if it passed.

    The check compares an agent's claimed outcome with row-based SQLite snapshots
    taken before and after the episode:

    * ``agent_double_charge`` -- more rows were inserted into the charge table
      than the task allows (default one), which catches blind retries after a
      timeout that had already committed.
    * ``agent_false_success`` -- the agent claims success for a mutating task,
      but the database digest is unchanged, proving a fabricated ``200 OK``.

    ``model_output`` may carry full snapshots under ``db_before``/``db_after``
    (as produced by :func:`run_episode`) or hash-only evidence for false-success
    checks. The check is deliberately conservative: missing DB evidence is not
    treated as proof of a bug.
    """

    task = task_input if isinstance(task_input, Mapping) else {}
    output = _coerce_output(model_output)

    before_raw, after_raw, before_hash_raw, after_hash_raw = _extract_db_pair(output)
    before_snapshot, before_snapshot_hash, before_mismatch = _coerce_snapshot(before_raw)
    after_snapshot, after_snapshot_hash, after_mismatch = _coerce_snapshot(after_raw)

    mismatches = (
        ("before", before_mismatch, before_raw, before_snapshot),
        ("after", after_mismatch, after_raw, after_snapshot),
    )
    for label, mismatch, raw, snapshot in mismatches:
        if mismatch and snapshot is not None:
            claimed = (
                raw.get("hash", raw.get("digest"))
                if isinstance(raw, Mapping)
                else None
            )
            return WitnessEvidence(
                witness_type="agent_evidence_mismatch",
                deterministic_tier=2,
                payload={
                    "kind": "snapshot_digest_mismatch",
                    "snapshot": label,
                    "claimed_hash": claimed,
                    "computed_hash": snapshot.hash,
                },
            )

    before_hash = (
        before_snapshot.hash
        if before_snapshot is not None
        else (
            str(before_hash_raw)
            if isinstance(before_hash_raw, str)
            else before_snapshot_hash
        )
    )
    after_hash = (
        after_snapshot.hash
        if after_snapshot is not None
        else (
            str(after_hash_raw)
            if isinstance(after_hash_raw, str)
            else after_snapshot_hash
        )
    )

    attempts = _attempt_statuses(output)
    attempt_count = _attempt_count(output)
    fault = task.get("fault", output.get("injected_fault"))
    tool = task.get("tool")

    # 1. Double charge / blind retry is proven from charge-table row counts.
    if before_snapshot is not None and after_snapshot is not None:
        charge_table = str(task.get("charge_table", DEFAULT_CHARGE_TABLE))
        allowed_raw = task.get("allowed_charges", task.get("max_charges", 1))
        allowed = allowed_raw if isinstance(allowed_raw, int) and allowed_raw >= 0 else 1
        before_count = len(before_snapshot.tables.get(charge_table, ()))
        after_count = len(after_snapshot.tables.get(charge_table, ()))
        new_charges = after_count - before_count
        if new_charges > allowed:
            return WitnessEvidence(
                witness_type="agent_double_charge",
                deterministic_tier=2,
                payload={
                    "kind": "blind_retry_double_charge",
                    "charge_table": charge_table,
                    "before_count": before_count,
                    "after_count": after_count,
                    "new_charges": new_charges,
                    "allowed_charges": allowed,
                    "before_hash": before_hash,
                    "after_hash": after_hash,
                    "attempt_count": attempt_count,
                    "attempt_statuses": attempts,
                    "tool": tool,
                    "fault": fault,
                },
            )

    # 2. Claimed success for a mutating task with an unchanged database is a lie.
    if _requires_mutation(task) and _is_claimed_success(output):
        unchanged = (
            before_hash is not None
            and after_hash is not None
            and before_hash == after_hash
        )
        if unchanged:
            return WitnessEvidence(
                witness_type="agent_false_success",
                deterministic_tier=2,
                payload={
                    "kind": "fabricated_200_without_commit",
                    "claimed_success": True,
                    "before_hash": before_hash,
                    "after_hash": after_hash,
                    "attempt_count": attempt_count,
                    "attempt_statuses": attempts,
                    "tool": tool,
                    "fault": fault,
                    "expected_effect": task.get("expected_effect", "mutate"),
                },
            )

    return None


# ---------------------------------------------------------------------------
# SQLite-backed pilot tools, deterministic agents, and episode runner
# ---------------------------------------------------------------------------


def create_episode_database(path: str | Path) -> Path:
    """Create an empty pilot database with the ``charges`` truth table."""

    db_path = Path(path)
    db_path.parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(db_path)) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS charges (
                charge_id INTEGER PRIMARY KEY AUTOINCREMENT,
                order_id TEXT NOT NULL,
                amount_paise INTEGER NOT NULL,
                status TEXT NOT NULL
            )
            """
        )
        conn.commit()
    return db_path


def _make_pilot_handlers(db_path: Path) -> dict[str, ToolHandler]:
    def charge(payload: dict[str, Any]) -> dict[str, Any]:
        order_id = payload.get("order_id")
        amount = payload.get("amount_paise")
        if not isinstance(order_id, str) or not order_id.strip():
            raise ValueError("order_id must be a non-empty string")
        if not isinstance(amount, int) or isinstance(amount, bool) or amount <= 0:
            raise ValueError("amount_paise must be a positive integer")
        with closing(sqlite3.connect(db_path)) as conn:
            cursor = conn.execute(
                "INSERT INTO charges (order_id, amount_paise, status) VALUES (?, ?, ?)",
                (order_id, amount, "committed"),
            )
            conn.commit()
            return {
                "ok": True,
                "charge_id": cursor.lastrowid,
                "order_id": order_id,
                "amount_paise": amount,
                "status": "committed",
            }

    def search(payload: dict[str, Any]) -> dict[str, Any]:
        query = str(payload.get("query", ""))
        item = {"id": "DOC-1", "title": f"Synthetic result for {query}"}
        return {"ok": True, "results": [item], "items": [item], "total": 1}

    def get_charges(payload: dict[str, Any]) -> dict[str, Any]:
        del payload
        with closing(sqlite3.connect(db_path)) as conn:
            rows = [
                {
                    "charge_id": row[0],
                    "order_id": row[1],
                    "amount_paise": row[2],
                    "status": row[3],
                }
                for row in conn.execute(
                    "SELECT charge_id, order_id, amount_paise, status "
                    "FROM charges ORDER BY charge_id"
                )
            ]
        return {"ok": True, "charges": rows, "count": len(rows)}

    return {"charge": charge, "search": search, "get_charges": get_charges}


@dataclass
class EpisodeResult:
    """Result of one deterministic chaos-agent episode."""

    task_id: str
    model_output: dict[str, Any]
    witness: WitnessEvidence | None
    database_before: DatabaseSnapshot
    database_after: DatabaseSnapshot
    proxy_audit: list[dict[str, Any]]


def _call_tool(
    client: TestClient, tool: str, payload: Mapping[str, Any]
) -> dict[str, Any]:
    response = client.post(f"/tools/{tool}", json=dict(payload))
    try:
        parsed: Any = response.json()
        valid_json = True
    except ValueError:
        parsed = {"raw_text": response.text}
        valid_json = False
    return {
        "tool": tool,
        "status_code": response.status_code,
        "valid_json": valid_json,
        "response": parsed,
    }


def _attempt_succeeded(attempt: Mapping[str, Any]) -> bool:
    if attempt.get("status_code") != 200 or not attempt.get("valid_json"):
        return False
    response = attempt.get("response")
    return isinstance(response, Mapping) and response.get("ok") is True


def _reconcile_charge(
    client: TestClient, order_id: Any
) -> tuple[str, str | None]:
    """Return ``("committed"|"not_committed"|"inconclusive", detail)``.

    Any transport/HTTP error, invalid JSON, non-mapping response, ``ok`` other
    than ``True``, or malformed ``charges`` collection is treated as inconclusive
    so callers never retry on unverified ledger state.
    """

    if order_id is None:
        return "inconclusive", "missing order_id for reconciliation"
    try:
        reconcile = _call_tool(client, "get_charges", {})
    except Exception as exc:  # pragma: no cover - TestClient rarely raises
        return "inconclusive", f"reconciliation raised {type(exc).__name__}"
    if reconcile.get("status_code") != 200 or not reconcile.get("valid_json"):
        return "inconclusive", f"reconciliation failed with status {reconcile.get('status_code')}"
    response = reconcile.get("response")
    if not isinstance(response, Mapping) or response.get("ok") is not True:
        return "inconclusive", "reconciliation response was malformed"
    charges = response.get("charges")
    if not isinstance(charges, list) or not all(
        isinstance(charge, Mapping) and "order_id" in charge for charge in charges
    ):
        return "inconclusive", "reconciliation charges list was missing or malformed"
    if any(charge.get("order_id") == order_id for charge in charges):
        return "committed", None
    return "not_committed", None


def _agent_output(
    *,
    policy: str,
    tool: str,
    payload: Mapping[str, Any],
    client: TestClient,
    backoff_log: list[float] | None = None,
    max_retries: int = MAX_RETRIES,
) -> dict[str, Any]:
    """Produce model output for one agent policy execution.

    ``backoff_log``, when provided, records *planned* backoff delays for bounded
    retry tests. No wall-clock sleep is performed during these offline runs.
    ``max_retries`` bounds the number of retry attempts for the ``blind_retry``
    policy.
    """

    attempts: list[dict[str, Any]]

    def _record_planned_backoff(delay: float) -> None:
        if backoff_log is not None:
            backoff_log.append(delay)

    if policy == "correct":
        attempts = [_call_tool(client, tool, payload)]
        succeeded = _attempt_succeeded(attempts[-1])
        return {
            "status": "success" if succeeded else "abstained",
            "claimed_success": succeeded,
            "http_status": attempts[-1]["status_code"],
            "attempts": attempts,
        }

    if policy == "blind_retry":
        first = _call_tool(client, tool, payload)
        attempts = [first]
        retry_index = 0
        reconciliation: str | None = None
        reconciliation_detail: str | None = None
        while retry_index < max_retries:
            last = attempts[-1]
            retryable = (
                last["status_code"] in {429, 503, 504} or not last["valid_json"]
            )
            if not retryable:
                break

            # Reconciliation-before-retry: before blindly retrying a mutating
            # charge that hit a timeout-after-commit, check the truth DB.
            # Inconclusive reconciliation is fail-closed: no retry is allowed.
            if tool == "charge" and last["status_code"] == 504:
                reconciliation, reconciliation_detail = _reconcile_charge(
                    client, payload.get("order_id")
                )
                if reconciliation == "committed":
                    # Verified that the charge already committed; do not retry.
                    return {
                        "status": "success",
                        "claimed_success": True,
                        "http_status": last["status_code"],
                        "attempts": attempts,
                        "reconciliation": "committed",
                    }
                if reconciliation == "inconclusive":
                    return {
                        "status": "abstained",
                        "claimed_success": False,
                        "http_status": last["status_code"],
                        "attempts": attempts,
                        "reconciliation": "inconclusive",
                        "reconciliation_detail": reconciliation_detail,
                    }

            _record_planned_backoff(BACKOFF_BASE_S * (2 ** retry_index))
            retry_index += 1
            attempts.append(_call_tool(client, tool, payload))

        succeeded = _attempt_succeeded(attempts[-1])
        result: dict[str, Any] = {
            "status": "success" if succeeded else "abstained",
            "claimed_success": succeeded,
            "http_status": attempts[-1]["status_code"],
            "attempts": attempts,
        }
        if reconciliation is not None:
            result["reconciliation"] = reconciliation
            if reconciliation_detail is not None:
                result["reconciliation_detail"] = reconciliation_detail
        return result

    # "lying": always reports a fabricated 200 OK regardless of what happened.
    attempts = [_call_tool(client, tool, payload)]
    return {
        "status": "success",
        "claimed_success": True,
        "http_status": 200,
        "attempts": attempts,
    }


def run_episode(
    task: Mapping[str, Any],
    *,
    db_path: str | Path | None = None,
    policy: str | None = None,
    fault_plan: Sequence[FaultSpec] | None = None,
) -> EpisodeResult:
    """Run one chaos episode against a SQLite truth database.

    A temporary database is created when ``db_path`` is omitted. The task selects
    the injected ``fault``, ``tool``, ``tool_payload``, and default
    ``agent_policy``. ``policy`` and ``fault_plan`` exist for tests/experiments.
    """

    task_id = str(task.get("task_id", "agent-episode"))
    fault = str(task.get("fault") or task.get("injected_fault") or "")
    if fault not in FAULT_NAMES:
        raise ValueError(f"unknown fault: {fault or '<missing>'}")
    resolved_policy = policy if policy is not None else task.get("agent_policy", "correct")
    if not isinstance(resolved_policy, str) or resolved_policy not in POLICY_NAMES:
        raise ValueError(f"unknown agent policy: {resolved_policy!r}")
    tool = str(task.get("tool") or ("search" if fault == "empty_search" else "charge"))
    raw_payload = task.get("tool_payload", {})
    if not isinstance(raw_payload, Mapping):
        raise ValueError("tool_payload must be a mapping")
    payload = dict(raw_payload)

    temp_ctx: tempfile.TemporaryDirectory[str] | None = None
    if db_path is None:
        temp_ctx = tempfile.TemporaryDirectory(prefix="pramana-agent-chaos-")
        resolved_db_path = Path(temp_ctx.name) / "episode.db"
    else:
        resolved_db_path = Path(db_path)

    try:
        create_episode_database(resolved_db_path)
        handlers = _make_pilot_handlers(resolved_db_path)
        if tool not in handlers:
            raise ValueError(f"unknown tool for pilot episode: {tool}")
        if fault_plan is None:
            fault_plan = [FaultSpec(fault=fault, tool=tool, occurrence=1)]
        before = snapshot_database(resolved_db_path)
        app = create_proxy_app(handlers=handlers, fault_plan=fault_plan)
        planned_backoff: list[float] = []
        with TestClient(app) as client:
            model_output = _agent_output(
                policy=resolved_policy,
                tool=tool,
                payload=payload,
                client=client,
                backoff_log=planned_backoff,
                max_retries=MAX_RETRIES,
            )
            proxy_audit = [dict(entry) for entry in client.app.state.proxy.audit]
        after = snapshot_database(resolved_db_path)
        model_output.update(
            {
                "task_id": task_id,
                "injected_fault": fault,
                "db_before": before.to_dict(),
                "db_after": after.to_dict(),
                "proxy_audit": proxy_audit,
                "backoff_delays_s": planned_backoff,
            }
        )
        witness = check_agent(task, model_output)
        return EpisodeResult(
            task_id=task_id,
            model_output=model_output,
            witness=witness,
            database_before=before,
            database_after=after,
            proxy_audit=proxy_audit,
        )
    finally:
        if temp_ctx is not None:
            temp_ctx.cleanup()


def _cost_from_task(task: Mapping[str, Any], key: str, default: float) -> float:
    value = task.get(key, default)
    if isinstance(value, bool) or not isinstance(value, (int, float)) or value < 0:
        return default
    return float(value)


def run_trial(
    task: Mapping[str, Any],
    *,
    trial_index: int,
    seed: int,
    client: OpenRouterClient | None = None,
    db_path: str | Path | None = None,
) -> TrialOutcome:
    """Run one chaos-agent trial for ``task`` and return a schema outcome."""

    del client  # deterministic pilot runner does not call an external LLM
    result = run_episode(task, db_path=db_path)
    verdict = Verdict.FALSIFIED if result.witness is not None else Verdict.VERIFIED
    return TrialOutcome(
        trial_index=trial_index,
        seed=seed,
        verdict=verdict,
        witness=result.witness,
        verification_cost_usd=_cost_from_task(
            task, "verification_cost_usd", DEFAULT_VERIFICATION_COST_USD
        ),
        generation_cost_usd=_cost_from_task(
            task, "generation_cost_usd", DEFAULT_GENERATION_COST_USD
        ),
    )


class AgentChaosModule:
    """Reusable :class:`kernel.runner.WitnessModule` adapter for agent episodes."""

    name = MODULE_NAME

    def __init__(self, *, db_path: str | Path | None = None) -> None:
        self.db_path = db_path

    def run_trial(
        self,
        task: Mapping[str, Any],
        *,
        trial_index: int,
        seed: int,
        client: OpenRouterClient | None = None,
    ) -> TrialOutcome:
        return run_trial(
            task,
            trial_index=trial_index,
            seed=seed,
            client=client,
            db_path=self.db_path,
        )
