"""1.229.0: AI is opt-in per workspace, within a monthly budget, and can need a second administrator's approval."""

from __future__ import annotations

from datetime import UTC, datetime

import pytest
from alembic import command
from sqlalchemy import text

from argus.core.models import DEFAULT_WORKSPACE_ID
from argus.storage.db import Database
from argus.storage.migrate import alembic_config, head_revision, upgrade_database
from tests.conftest import database_url
from tests.test_analyst import claude  # noqa: F401 (fixture)
from tests.test_cases import new_case


@pytest.fixture
def ai_client(make_client, claude, monkeypatch):  # noqa: F811
    from argus.api import analyst_routes
    from argus.security.ratelimit import SlidingWindowLimiter

    monkeypatch.setattr(analyst_routes, "_limiter", SlidingWindowLimiter(limit=100, window=60))
    return make_client(anthropic_api_key="own-test-key", ai_default="off")


def _key(c, name, role):
    r = c.post("/api/keys", json={"name": name, "role": role})
    assert r.status_code == 201, r.text
    return {"Authorization": f"Bearer {r.json()['key']}"}


def _brief(c, case_id, **headers):
    return c.post(f"/api/cases/{case_id}/analyst", json={"task": "brief", "acknowledged": True}, headers=headers)


def test_ai_is_off_until_an_administrator_turns_it_on(ai_client, claude):  # noqa: F811
    c = ai_client
    status = c.get("/api/analyst").json()
    assert status["available"] and status["enabled"] is False  # a key is set, but this workspace hasn't opted in
    case = new_case(c).json()
    c.post(f"/api/cases/{case['id']}/items", json={"kind": "note", "title": "Tip", "body": "A donor called."})
    off = _brief(c, case["id"])
    assert off.status_code == 403 and "off in this workspace" in off.json()["detail"]
    assert not claude.requests  # nothing left Argus

    analyst = _key(c, "dana", "analyst")
    assert c.get("/api/ai/policy", headers=analyst).json()["enabled"] is False
    assert c.put("/api/ai/policy", json={"enabled": True}, headers=analyst).status_code == 403  # admins only
    on = c.put("/api/ai/policy", json={"enabled": True, "monthly_budget_usd": None}).json()
    assert on["enabled"] is True and on["default"] is False and on["server_default"] == "off"
    assert _brief(c, case["id"]).status_code == 200 and len(claude.requests) == 1
    assert c.get("/api/ai/policy").json()["requests"] == 1

    (entry,) = [e for e in c.get("/api/audit?limit=200").json() if e["action"] == "ai.policy"]
    assert entry["details"]["enabled"] is True and entry["details"]["was_enabled"] is False
    assert c.put("/api/ai/policy", json={"enabled": True, "monthly_budget_usd": -1}).status_code == 422


def test_the_monthly_budget_stops_requests_once_used_up(ai_client, claude):  # noqa: F811
    c = ai_client
    case = new_case(c).json()
    c.post(f"/api/cases/{case['id']}/items", json={"kind": "note", "title": "Tip", "body": "A donor called."})
    c.put("/api/ai/policy", json={"enabled": True, "monthly_budget_usd": 5})
    ws = DEFAULT_WORKSPACE_ID
    c.portal.call(lambda: c.app.state.ai_usage.record(workspace_id=ws, task="brief", model="m", via="own_key",
                                                      input_tokens=1, output_tokens=1, cost_usd=5.0, credits=0))  # fmt: skip
    policy = c.get("/api/ai/policy").json()
    assert policy["spent_usd"] == 5.0 and policy["budget_left_usd"] == 0
    used_up = _brief(c, case["id"])
    assert used_up.status_code == 429 and "budget" in used_up.json()["detail"] and not claude.requests
    c.put("/api/ai/policy", json={"enabled": True, "monthly_budget_usd": 20})
    assert _brief(c, case["id"]).status_code == 200 and len(claude.requests) == 1
    assert c.get("/api/analyst").json()["budget_left_usd"] <= 15


def test_sending_to_the_ai_can_need_a_second_administrator(ai_client, claude):  # noqa: F811
    c = ai_client
    c.put("/api/ai/policy", json={"enabled": True})
    bob = _key(c, "bob", "admin")
    assert c.put("/api/approval-policy", json={"actions": ["ai.send"]}).json()["actions"] == ["ai.send"]
    assert c.get("/api/analyst").json()["approval"] is True
    case = new_case(c).json()
    c.post(f"/api/cases/{case['id']}/items", json={"kind": "note", "title": "Tip", "body": "A donor called."})
    asked = _brief(c, case["id"])
    assert asked.status_code == 202 and asked.json()["approval"]["action"] == "ai.send" and not claude.requests
    approval = asked.json()["approval"]["id"]
    assert c.post(f"/api/approvals/{approval}/approve", json={}, headers=bob).status_code == 200
    assert _brief(c, case["id"], **{"X-Argus-Approval": approval}).status_code == 200 and len(claude.requests) == 1
    assert _brief(c, case["id"], **{"X-Argus-Approval": approval}).status_code == 403  # used once only


def test_the_server_default_can_turn_ai_on_for_workspaces_that_never_chose(make_client):
    c = make_client(ai_default="on")
    assert c.get("/api/ai/policy").json() | {"since": None} == {
        "enabled": True, "monthly_budget_usd": None, "updated_at": None, "updated_by": None, "default": True,
        "spent_usd": 0.0, "requests": 0, "since": None, "budget_left_usd": None, "approval": False,
        "server_default": "on"}  # fmt: skip
    c.put("/api/ai/policy", json={"enabled": False})
    assert c.get("/api/ai/policy").json()["enabled"] is False  # a workspace's own choice wins


@pytest.fixture
async def db(tmp_path):
    database = Database(database_url(tmp_path, "m.db"))
    yield database
    await database.dispose()


async def test_workspaces_that_already_used_ai_keep_it(db):
    async with db.engine.begin() as conn:
        await conn.run_sync(lambda c: command.upgrade(alembic_config(c), "0065"))
        now = datetime(2026, 12, 1, tzinfo=UTC)
        for ws in ("ws_used", "ws_new"):
            await conn.execute(text("INSERT INTO workspaces (id, name, slug, created_at) VALUES (:id, :id, :id, :at)"),
                               {"id": ws, "at": now})  # fmt: skip
        for i, ws in enumerate(("ws_used", "ws_used", "ws_gone")):  # ws_gone: usage kept after it was deleted
            await conn.execute(text(
                "INSERT INTO ai_usage (id, workspace_id, task, model, via, input_tokens, output_tokens, cost_usd, "
                "credits, created_at) VALUES (:id, :ws, 'brief', 'm', 'own_key', 1, 1, 0.1, 0, :at)"
            ), {"id": f"ai_{i}", "ws": ws, "at": now})  # fmt: skip
    assert await upgrade_database(db) == head_revision()
    async with db.engine.connect() as conn:
        rows = (await conn.execute(text("SELECT workspace_id, enabled, monthly_budget_usd FROM workspace_ai"))).all()
    assert [tuple(r) for r in rows] == [("ws_used", True, None)]
