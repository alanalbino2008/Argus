"""AI requests on a server that charges for Argus (1.136.0): they take the workspace's credits, are refunded
when they fail, are refused when the credits run out, and every request is recorded with its cost."""

from __future__ import annotations

import pytest

from argus.accounts import ai_billing, connect_client, hosted
from argus.intel.analyst import AnalystError
from tests.test_accounts_signin import clock  # noqa: F401 - the authenticator's clock
from tests.test_accounts_signin import server as accounts_server  # noqa: F401
from tests.test_hosted_plans import (  # noqa: F401
    CASE,
    charging,
    server,
    sign_up,
    stripe_fake,
)

BRIEF = {"summary": "A summary.", "key_findings": [], "gaps": [], "next_steps": [], "cautions": []}


@pytest.fixture
def claude(monkeypatch):
    calls = []

    async def fake_ai(task, material):
        calls.append(task)
        if calls[-1] == task and getattr(fake_ai, "fail", False):
            raise AnalystError(503, "Anthropic could not be reached")
        return {"output": BRIEF, "model": "claude-opus-5-5", "via": "own_key", "credits": None, "cut_off": False,
                "usage": {"input_tokens": 12_000, "output_tokens": 3_000, "cost_usd": 0.108}}  # fmt: skip

    monkeypatch.setattr(connect_client, "ai_access", lambda: "own_key")
    monkeypatch.setattr(connect_client, "ai", fake_ai)
    fake_ai.calls = calls
    return fake_ai


def brief(b, case_id):
    return b.post(f"/api/cases/{case_id}/analyst", json={"task": "brief", "acknowledged": True})


def test_ai_requests_use_the_workspaces_credits(server, clock, claude):  # noqa: F811
    charging(server)
    b = sign_up(server, clock)
    b.post("/api/plan/trial")
    assert b.get("/api/plan").json()["credits"]["available"] == 50  # the trial's allowance
    case = b.post("/api/cases", json=CASE).json()
    b.post(f"/api/cases/{case['id']}/items", json={"kind": "note", "title": "Tip", "body": "A donor called."})
    status = b.get("/api/analyst").json()
    assert status["charged"] is True and status["credits"]["brief"] == 10
    preview = b.get(f"/api/cases/{case['id']}/analyst/preview?task=brief").json()
    assert preview["price"] == 10 and preview["credits_available"] == 50

    done = brief(b, case["id"])
    assert done.status_code == 200, done.text
    assert done.json()["credits"] == {"charged": 10, "available": 40}
    assert b.get("/api/plan").json()["credits"]["available"] == 40

    claude.fail = True  # a failed request gives its credits back
    assert brief(b, case["id"]).status_code == 503
    assert b.get("/api/plan").json()["credits"]["available"] == 40
    claude.fail = False

    server.app.state.settings.ai_credit_prices = "brief=45"
    try:  # not enough left: refused before anything is sent
        sent = len(claude.calls)
        refused = brief(b, case["id"])
        assert refused.status_code == 402 and "used its credits" in refused.json()["detail"]
        assert len(claude.calls) == sent
    finally:
        server.app.state.settings.ai_credit_prices = ""

    month = server.portal.call(server.app.state.ai_usage.month)
    assert month["requests"] == 1 and month["credits"] == 10 and month["by_task"]["brief"]["cost_usd"] == 0.108


def test_the_owners_workspace_is_never_charged(server, clock, claude):  # noqa: F811
    charging(server)
    from tests.test_accounts_signin import claim_owner

    b, _, _ = claim_owner(server, clock)
    case = b.post("/api/cases", json=CASE).json()
    b.post(f"/api/cases/{case['id']}/items", json={"kind": "note", "title": "Tip", "body": "A donor called."})
    done = brief(b, case["id"])
    assert done.status_code == 200 and done.json()["credits"] is None
    month = server.portal.call(server.app.state.ai_usage.month)
    assert month["requests"] == 1 and month["credits"] == 0  # recorded, not charged


async def test_not_charged_without_hosted_plans_or_without_the_servers_key(monkeypatch):
    class App:
        class state:
            class settings:
                hosted_plans, edition = False, "server"

    monkeypatch.setattr(connect_client, "ai_access", lambda: "own_key")
    assert await ai_billing.billed_account(App, "ws") is None
    App.state.settings.hosted_plans = True
    monkeypatch.setattr(connect_client, "ai_access", lambda: "connect")
    assert await ai_billing.billed_account(App, "ws") is None
    hosted.forget()
