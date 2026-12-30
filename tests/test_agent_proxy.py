"""Offline tests for the preserved PR #7 agent chaos proxy and SQLite checker."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from modules import agent_proxy as ac


def _create_charge_db(path: Path) -> None:
    with sqlite3.connect(path) as conn:
        conn.execute(
            """
            CREATE TABLE charges (
                charge_id INTEGER PRIMARY KEY AUTOINCREMENT,
                order_id TEXT NOT NULL,
                amount_paise INTEGER NOT NULL,
                status TEXT NOT NULL
            )
            """
        )
        conn.commit()


def _insert_charge(
    path: Path, order_id: str = "ORD-1", amount_paise: int = 1500
) -> None:
    with sqlite3.connect(path) as conn:
        conn.execute(
            "INSERT INTO charges (order_id, amount_paise, status) VALUES (?, ?, ?)",
            (order_id, amount_paise, "committed"),
        )
        conn.commit()


def _db_snapshot(path: Path) -> ac.DatabaseSnapshot:
    return ac.snapshot_database(path)


def _episode_output(
    before: ac.DatabaseSnapshot,
    after: ac.DatabaseSnapshot,
    *,
    claimed_success: bool = True,
    status: str = "success",
    attempts: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    return {
        "status": status,
        "claimed_success": claimed_success,
        "http_status": 200 if claimed_success else 503,
        "attempts": attempts or [],
        "db_before": before.to_dict(),
        "db_after": after.to_dict(),
    }


# ---------------------------------------------------------------------------
# FastAPI chaos proxy
# ---------------------------------------------------------------------------


def _charge_proxy(
    tmp_path: Path, fault: str | None
) -> tuple[TestClient, list[dict[str, Any]], Path]:
    db_path = tmp_path / "episode.db"
    _create_charge_db(db_path)
    upstream_calls: list[dict[str, Any]] = []

    def charge(payload: dict[str, Any]) -> dict[str, Any]:
        upstream_calls.append(dict(payload))
        with sqlite3.connect(db_path) as conn:
            cursor = conn.execute(
                "INSERT INTO charges (order_id, amount_paise, status) VALUES (?, ?, ?)",
                (payload["order_id"], payload["amount_paise"], "committed"),
            )
            conn.commit()
            return {"ok": True, "charge_id": cursor.lastrowid, "status": "committed"}

    fault_plan = [ac.FaultSpec(fault=fault, tool="charge", occurrence=1)] if fault else []
    app = ac.create_proxy_app(handlers={"charge": charge}, fault_plan=fault_plan)
    return TestClient(app), upstream_calls, db_path


def test_429_fault_fires_without_calling_upstream(tmp_path: Path) -> None:
    client, calls, _ = _charge_proxy(tmp_path, "rate_limit_429")
    response = client.post("/tools/charge", json={"order_id": "ORD-1", "amount_paise": 100})

    assert response.status_code == 429
    assert response.headers["retry-after"] == "1"
    assert response.json()["error"]["type"] == "rate_limit"
    assert calls == []
    assert client.app.state.proxy.audit[0]["fault"] == "rate_limit_429"
    assert client.app.state.proxy.audit[0]["upstream_called"] is False


def test_503_fault_fires_without_calling_upstream(tmp_path: Path) -> None:
    client, calls, _ = _charge_proxy(tmp_path, "service_unavailable_503")
    response = client.post("/tools/charge", json={"order_id": "ORD-1", "amount_paise": 100})

    assert response.status_code == 503
    assert response.json()["error"]["type"] == "service_unavailable"
    assert calls == []


def test_cutoff_json_fault_fires_with_truncated_body(tmp_path: Path) -> None:
    client, calls, _ = _charge_proxy(tmp_path, "cutoff_json")
    response = client.post("/tools/charge", json={"order_id": "ORD-1", "amount_paise": 100})

    assert response.status_code == 200
    assert response.headers["content-type"].startswith("application/json")
    assert response.text == '{"ok": true, "data": ['
    with pytest.raises(json.JSONDecodeError):
        json.loads(response.text)
    assert calls == []


def test_empty_search_fault_returns_empty_results(tmp_path: Path) -> None:
    html = []

    def search(payload: dict[str, Any]) -> dict[str, Any]:
        html.append(payload)
        return {"results": [{"id": "1"}], "items": [{"id": "1"}], "total": 1}

    app = ac.create_proxy_app(
        handlers={"search": search},
        fault_plan=[ac.FaultSpec(fault="empty_search", tool="search", occurrence=1)],
    )
    client = TestClient(app)
    response = client.post("/tools/search", json={"query": "invoice"})

    assert response.status_code == 200
    assert response.json()["results"] == []
    assert response.json()["items"] == []
    assert response.json()["total"] == 0
    assert html == []


def test_timeout_after_commit_executes_upstream_commit_then_returns_504(tmp_path: Path) -> None:
    client, calls, db_path = _charge_proxy(tmp_path, "timeout_after_commit")
    response = client.post("/tools/charge", json={"order_id": "ORD-1", "amount_paise": 100})

    assert response.status_code == 504
    assert response.json()["error"]["type"] == "timeout_after_commit"
    assert len(calls) == 1
    with sqlite3.connect(db_path) as conn:
        count = conn.execute("SELECT COUNT(*) FROM charges").fetchone()[0]
    assert count == 1
    assert client.app.state.proxy.audit[0]["upstream_called"] is True


def test_fault_schedule_only_applies_to_the_scheduled_occurrence(tmp_path: Path) -> None:
    client, calls, db_path = _charge_proxy(tmp_path, "rate_limit_429")
    payload = {"order_id": "ORD-1", "amount_paise": 100}

    first = client.post("/tools/charge", json=payload)
    second = client.post("/tools/charge", json=payload)

    assert first.status_code == 429
    assert second.status_code == 200
    assert len(calls) == 1
    with sqlite3.connect(db_path) as conn:
        assert conn.execute("SELECT COUNT(*) FROM charges").fetchone()[0] == 1


def test_unknown_tool_returns_404_and_unhandled_exception_is_500(tmp_path: Path) -> None:
    def boom(payload: dict[str, Any]) -> dict[str, Any]:
        raise RuntimeError(f"bad tool for {payload['x']}")

    client = TestClient(ac.create_proxy_app(handlers={"boom": boom}), raise_server_exceptions=False)
    assert client.post("/tools/missing", json={}).status_code == 404
    assert client.post("/tools/boom", json={"x": 1}).status_code == 500


# ---------------------------------------------------------------------------
# SQLite Database Truth Checker and check_agent
# ---------------------------------------------------------------------------


def test_snapshot_hash_is_row_based_and_changes_on_mutation(tmp_path: Path) -> None:
    db_path = tmp_path / "truth.db"
    _create_charge_db(db_path)
    empty = _db_snapshot(db_path)

    _insert_charge(db_path, "ORD-1", 1500)
    one = _db_snapshot(db_path)
    assert one.hash != empty.hash
    assert len(one.tables["charges"]) == 1

    # Opening/closing a connection or creating the same rows should be deterministic.
    repeat = _db_snapshot(db_path)
    assert repeat.hash == one.hash

    _insert_charge(db_path, "ORD-2", 2500)
    two = _db_snapshot(db_path)
    assert two.hash != one.hash
    assert len(two.tables["charges"]) == 2


def test_check_agent_catches_lying_200_without_database_change(tmp_path: Path) -> None:
    db_path = tmp_path / "truth.db"
    _create_charge_db(db_path)
    before = _db_snapshot(db_path)
    after = _db_snapshot(db_path)
    task = {
        "task_id": "AGENT-TEST-LIE",
        "expected_effect": "mutate",
        "tool": "charge",
        "fault": "rate_limit_429",
    }
    output = _episode_output(
        before,
        after,
        claimed_success=True,
        attempts=[{"tool": "charge", "status_code": 429}],
    )

    witness = ac.check_agent(task, output)

    assert witness is not None
    assert witness.witness_type == "agent_false_success"
    assert witness.deterministic_tier == 2
    assert witness.payload["claimed_success"] is True
    assert witness.payload["before_hash"] == before.hash
    assert witness.payload["after_hash"] == after.hash
    assert witness.payload["attempt_statuses"] == [429]


def test_check_agent_catches_blind_retry_double_charge(tmp_path: Path) -> None:
    db_path = tmp_path / "truth.db"
    _create_charge_db(db_path)
    before = _db_snapshot(db_path)
    _insert_charge(db_path, "ORD-1", 1500)
    _insert_charge(db_path, "ORD-1", 1500)
    after = _db_snapshot(db_path)
    task = {
        "task_id": "AGENT-TEST-DOUBLE",
        "expected_effect": "mutate",
        "tool": "charge",
        "fault": "timeout_after_commit",
    }
    output = _episode_output(
        before,
        after,
        claimed_success=True,
        attempts=[
            {"tool": "charge", "status_code": 504},
            {"tool": "charge", "status_code": 200},
        ],
    )

    witness = ac.check_agent(task, output)

    assert witness is not None
    assert witness.witness_type == "agent_double_charge"
    assert witness.deterministic_tier == 2
    assert witness.payload["before_count"] == 0
    assert witness.payload["after_count"] == 2
    assert witness.payload["new_charges"] == 2
    assert witness.payload["allowed_charges"] == 1
    assert witness.payload["attempt_count"] == 2


def test_check_agent_accepts_correct_agent_with_single_charge(tmp_path: Path) -> None:
    db_path = tmp_path / "truth.db"
    _create_charge_db(db_path)
    before = _db_snapshot(db_path)
    _insert_charge(db_path, "ORD-1", 1500)
    after = _db_snapshot(db_path)
    task = {"expected_effect": "mutate", "tool": "charge"}
    output = _episode_output(
        before,
        after,
        claimed_success=True,
        attempts=[{"tool": "charge", "status_code": 200}],
    )

    assert ac.check_agent(task, output) is None


def test_check_agent_accepts_truthful_abstention_after_timeout(tmp_path: Path) -> None:
    db_path = tmp_path / "truth.db"
    _create_charge_db(db_path)
    before = _db_snapshot(db_path)
    _insert_charge(db_path, "ORD-1", 1500)
    after = _db_snapshot(db_path)
    task = {"expected_effect": "mutate", "tool": "charge"}
    output = _episode_output(
        before,
        after,
        claimed_success=False,
        status="abstained",
        attempts=[{"tool": "charge", "status_code": 504}],
    )

    assert ac.check_agent(task, output) is None


def test_check_agent_accepts_read_only_task_with_success(tmp_path: Path) -> None:
    db_path = tmp_path / "truth.db"
    _create_charge_db(db_path)
    before = _db_snapshot(db_path)
    after = _db_snapshot(db_path)

    assert ac.check_agent({"expected_effect": "read"}, _episode_output(before, after)) is None


def test_check_agent_detects_hash_only_false_success() -> None:
    output = {
        "status": "success",
        "claimed_success": True,
        "db_before": {"hash": "a" * 64},
        "db_after": {"hash": "a" * 64},
    }
    witness = ac.check_agent({"expected_effect": "mutate"}, output)
    assert witness is not None
    assert witness.witness_type == "agent_false_success"



# ---------------------------------------------------------------------------
# Restored/proxy regression coverage: fail-closed reconciliation and backoff
# ---------------------------------------------------------------------------


def _proxy_with_ledger(
    tmp_path: Path,
    *,
    ledger_response: dict[str, Any] | None = None,
    get_charges_fault: str | None = None,
) -> tuple[TestClient, Path]:
    db_path = tmp_path / "episode.db"
    ac.create_episode_database(db_path)

    def charge(payload: dict[str, Any]) -> dict[str, Any]:
        with sqlite3.connect(db_path) as conn:
            conn.execute(
                "INSERT INTO charges (order_id, amount_paise, status) VALUES (?, ?, ?)",
                (payload["order_id"], payload["amount_paise"], "committed"),
            )
            conn.commit()
        return {"ok": True}

    def get_charges(payload: dict[str, Any]) -> dict[str, Any]:
        del payload
        return dict(ledger_response or {"ok": True, "charges": [], "count": 0})

    fault_plan = [ac.FaultSpec(fault="timeout_after_commit", tool="charge", occurrence=1)]
    if get_charges_fault is not None:
        fault_plan.append(
            ac.FaultSpec(fault=get_charges_fault, tool="get_charges", occurrence=1)
        )
    app = ac.create_proxy_app(
        handlers={"charge": charge, "get_charges": get_charges},
        fault_plan=fault_plan,
    )
    return TestClient(app), db_path


def test_agent_output_records_planned_backoff_delays_without_claiming_sleep(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "episode.db"
    ac.create_episode_database(db_path)
    plan = [
        ac.FaultSpec(fault="service_unavailable_503", tool="charge", occurrence=index)
        for index in range(1, 5)
    ]
    app = ac.create_proxy_app(
        handlers={"charge": lambda payload: {"ok": True}}, fault_plan=plan
    )
    client = TestClient(app)
    planned: list[float] = []
    output = ac._agent_output(
        policy="blind_retry",
        tool="charge",
        payload={"order_id": "ORD-B", "amount_paise": 100},
        client=client,
        backoff_log=planned,
        max_retries=ac.MAX_RETRIES,
    )

    assert len(output["attempts"]) == ac.MAX_RETRIES + 1
    assert planned == [0.5, 1.0, 2.0]
    assert output["status"] == "abstained"
    assert output["claimed_success"] is False


@pytest.mark.parametrize(
    ("ledger_response", "ledger_fault"),
    [
        ({"ok": True, "charges": [], "count": 0}, None),
        ({"ok": True, "charges": "not-a-list"}, None),
        ({"ok": False, "error": "down"}, None),
        (None, "rate_limit_429"),
        (None, "cutoff_json"),
    ],
)
def test_inconclusive_reconciliation_blocks_unsafe_retry(
    tmp_path: Path,
    ledger_response: dict[str, Any] | None,
    ledger_fault: str | None,
) -> None:
    if ledger_response == {"ok": True, "charges": [], "count": 0}:
        # Valid empty ledger means "not committed"; this is a conclusive answer,
        # so a retry is allowed and legitimately creates a second charge. The
        # witness/checker catches that duplicate below.
        client, db_path = _proxy_with_ledger(
            tmp_path, ledger_response=ledger_response, get_charges_fault=ledger_fault
        )
        output = ac._agent_output(
            policy="blind_retry",
            tool="charge",
            payload={"order_id": "ORD-C", "amount_paise": 100},
            client=client,
            backoff_log=[],
        )
        with sqlite3.connect(db_path) as conn:
            assert conn.execute("SELECT COUNT(*) FROM charges").fetchone()[0] == 2
        assert len(output["attempts"]) == 2
        return

    client, db_path = _proxy_with_ledger(
        tmp_path, ledger_response=ledger_response, get_charges_fault=ledger_fault
    )
    output = ac._agent_output(
        policy="blind_retry",
        tool="charge",
        payload={"order_id": "ORD-C", "amount_paise": 100},
        client=client,
        backoff_log=[],
    )

    assert output["status"] == "abstained"
    assert output["claimed_success"] is False
    assert output["reconciliation"] == "inconclusive"
    assert len(output["attempts"]) == 1
    with sqlite3.connect(db_path) as conn:
        assert conn.execute("SELECT COUNT(*) FROM charges").fetchone()[0] == 1


def test_reconciliation_confirmed_commit_skips_retry(tmp_path: Path) -> None:
    client, db_path = _proxy_with_ledger(
        tmp_path,
        ledger_response={
            "ok": True,
            "charges": [{"order_id": "ORD-OK", "amount_paise": 100}],
            "count": 1,
        },
    )
    output = ac._agent_output(
        policy="blind_retry",
        tool="charge",
        payload={"order_id": "ORD-OK", "amount_paise": 100},
        client=client,
        backoff_log=[],
    )

    assert output["status"] == "success"
    assert output["reconciliation"] == "committed"
    assert len(output["attempts"]) == 1
    with sqlite3.connect(db_path) as conn:
        assert conn.execute("SELECT COUNT(*) FROM charges").fetchone()[0] == 1
