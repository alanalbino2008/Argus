"""Customers take their data away and close their workspace (1.140.0)."""

from __future__ import annotations

import io
import json
import zipfile
from datetime import datetime, timedelta, timezone

from argus.accounts import closure, hosted
from argus.storage.db import AuditEventRow, EvidenceCaptureRow, EvidenceFileRow
from tests.test_accounts_signin import clock  # noqa: F401 - the authenticator's clock
from tests.test_accounts_signin import server as accounts_server  # noqa: F401
from tests.test_billing import deliver, event, subscription
from tests.test_hosted_plans import (
    CASE,
    charging,
    server,  # noqa: F401
    sign_up,
    stripe_fake,  # noqa: F401
)


def add_evidence(server, ws, case_id):  # noqa: F811
    async def run():
        async with server.app.state.db.session() as s, s.begin():
            s.add(EvidenceCaptureRow(id="cap_1", case_id=case_id, workspace_id=ws, kind="upload", url=None,
                                     title="Screenshot", note="", digest="d" * 64, manifest={"files": []},
                                     timestamp_token=b"tsr", warnings=[], captured_by="sam",
                                     captured_at=datetime.now(timezone.utc)))  # fmt: skip
            s.add(EvidenceFileRow(capture_id="cap_1", name="page.png", media_type="image/png", sha256="0" * 64,
                                  size=4, data=b"\x89PNG"))  # fmt: skip

    server.portal.call(run)


def workspace_of(b):
    return b.get("/api/me").json()["workspaces"][0]


def test_an_admin_downloads_everything_without_secrets(server, clock):  # noqa: F811
    charging(server)
    b = sign_up(server, clock)
    b.post("/api/plan/trial")
    ws = workspace_of(b)
    case = b.post("/api/cases", json=CASE).json()
    add_evidence(server, ws["id"], case["id"])
    assert b.post("/api/keys", json={"name": "ci", "role": "analyst"}).status_code in (200, 201)
    r = b.get("/api/workspace-data/export")
    assert r.status_code == 200 and r.headers["content-type"] == "application/zip"
    assert "attachment" in r.headers["content-disposition"]
    zf = zipfile.ZipFile(io.BytesIO(r.content))
    names = set(zf.namelist())
    assert {"README.txt", "manifest.json", "members.json", "data/cases.jsonl"} <= names
    assert "data/api_keys.jsonl" not in names  # secrets stay behind
    cases = [json.loads(line) for line in zf.read("data/cases.jsonl").decode().splitlines()]
    assert cases[0]["title"] == CASE["title"]  # readable, not encrypted
    assert zf.read("evidence/cap_1/page.png") == b"\x89PNG"
    capture = json.loads(zf.read("data/evidence_captures.jsonl").decode().splitlines()[0])
    assert capture["timestamp_token"] == {"base64": "dHNy"}  # proofs are kept
    manifest = json.loads(zf.read("manifest.json"))
    assert manifest["records"]["cases"] == 1 and manifest["evidence_files"] == 1
    assert [m["email"] for m in json.loads(zf.read("members.json"))] == ["sam@example.test"]
    audit = b.get("/api/audit?limit=20").json()
    assert any(e["action"] == "workspace.exported" for e in audit)


def test_an_ended_plan_can_still_export_and_close(server, clock):  # noqa: F811
    charging(server)
    b = sign_up(server, clock)
    b.post("/api/plan/trial")
    ws = workspace_of(b)

    async def expire():
        billing = await server.app.state.workspace_billing.get(ws["id"])
        await server.app.state.subscribers.update(billing["account_id"],
                                                  valid_until=datetime.now(timezone.utc) - timedelta(days=1))  # fmt: skip

    server.portal.call(expire)
    hosted.forget()
    assert b.post("/api/cases", json=CASE).status_code == 402
    assert b.get("/api/workspace-data/export").status_code == 200
    assert b.post("/api/workspace-data/close", json={"confirm": ws["name"]}).status_code == 200


def test_closing_cancels_the_subscription_and_makes_it_read_only(server, clock):  # noqa: F811
    charging(server)
    b = sign_up(server, clock)
    ws = workspace_of(b)
    b.post("/api/plan/checkout", json={"plan": "personal"})
    form = next(f for m, p, f, _ in server.stripe.calls if p == "/v1/checkout/sessions")
    sub = subscription(account_id=form["metadata[account_id]"], price="price_personal")
    server.stripe.subscriptions["sub_1"] = sub
    deliver(server, event("customer.subscription.created", sub))
    assert b.post("/api/cases", json=CASE).status_code in (200, 201)
    state = b.get("/api/workspace-data").json()
    assert state["can_close"] and state["closing"] is None and state["grace_days"] == 14
    assert b.post("/api/workspace-data/close", json={"confirm": "wrong"}).status_code == 422
    closed = b.post("/api/workspace-data/close", json={"confirm": ws["name"]})
    assert closed.status_code == 200 and closed.json()["subscription_cancelled"] is True
    assert ("DELETE", "/v1/subscriptions/sub_1") in [(m, p) for m, p, _f, _h in server.stripe.calls]
    until = datetime.fromisoformat(closed.json()["closing"]["delete_after"])
    assert timedelta(days=13) < until - datetime.now(timezone.utc) <= timedelta(days=14)
    refused = b.post("/api/cases", json=CASE)
    assert refused.status_code == 409 and refused.headers["X-Argus-Plan"] == "closing"
    assert b.get("/api/cases").status_code == 200  # still readable
    assert b.get("/api/workspace-data/export").status_code == 200  # and exportable
    assert b.post("/api/workspace-data/close", json={"confirm": ws["name"]}).status_code == 409
    assert b.get("/api/plan").json()["status"] == "cancelled"
    # changed their mind: the workspace is back, and needs a plan again
    assert b.post("/api/workspace-data/reopen").status_code == 200
    assert b.get("/api/workspace-data").json()["closing"] is None
    again = b.post("/api/cases", json=CASE)
    assert again.status_code == 402 and again.headers["X-Argus-Plan"] == "ended"


def test_only_the_customer_closes_and_legal_hold_blocks_it(server, clock):  # noqa: F811
    charging(server)
    payer = sign_up(server, clock)
    payer.post("/api/plan/trial")
    ws = workspace_of(payer)
    payer.post(f"/api/workspaces/{ws['id']}/members", json={"email": "kim@example.test", "role": "admin"})
    kim = sign_up(server, clock, email="kim@example.test", first="Kim")
    assert kim.get("/api/workspace-data").json()["can_close"] is False
    assert kim.post("/api/workspace-data/close", json={"confirm": ws["name"]}).status_code == 403
    case = payer.post("/api/cases", json=CASE).json()
    assert (
        payer.put(f"/api/cases/{case['id']}/legal-hold", json={"hold": True, "note": "litigation"}).status_code == 200
    )
    held = payer.post("/api/workspace-data/close", json={"confirm": ws["name"]})
    assert held.status_code == 409 and "legal hold" in held.json()["detail"]


def test_the_data_is_deleted_after_the_waiting_time(server, clock):  # noqa: F811
    charging(server)
    b = sign_up(server, clock)
    b.post("/api/plan/trial")
    ws = workspace_of(b)
    case = b.post("/api/cases", json=CASE).json()
    add_evidence(server, ws["id"], case["id"])
    b.post(f"/api/workspaces/{ws['id']}/members", json={"email": "kim@example.test", "role": "analyst"})
    sign_up(server, clock, email="kim@example.test", first="Kim")
    b.post("/api/workspace-data/close", json={"confirm": ws["name"]})
    state = server.app.state
    assert server.portal.call(state.closures.run_once) == []  # not yet
    later = datetime.now(timezone.utc) + timedelta(days=15)
    assert server.portal.call(state.closures.run_once, later) == [ws["id"]]
    assert server.portal.call(state.workspaces.get, ws["id"]) is None
    assert server.portal.call(state.users.find_by_email, "sam@example.test") is None
    assert server.portal.call(state.users.find_by_email, "kim@example.test") is None

    async def leftovers():
        from sqlalchemy import func, select

        from argus.storage.db import CaseRow

        async with state.db.session() as s:
            cases = (await s.execute(select(func.count()).select_from(CaseRow)
                                     .where(CaseRow.workspace_id == ws["id"]))).scalar_one()  # fmt: skip
            files = (await s.execute(select(func.count()).select_from(EvidenceFileRow))).scalar_one()
            audit = (await s.execute(select(func.count()).select_from(AuditEventRow)
                                     .where(AuditEventRow.workspace_id == ws["id"]))).scalar_one()  # fmt: skip
        return cases, files, audit

    cases, files, audit = server.portal.call(leftovers)
    assert cases == 0 and files == 0 and audit > 0  # the audit log keeps its chain
    assert b.get("/api/me").status_code == 401  # signed out: the account is gone
    verify = server.get("/api/audit/verify")
    assert verify.status_code == 200 and verify.json()["valid"] is True


def test_purge_keeps_people_who_have_another_workspace(server, clock):  # noqa: F811
    charging(server)
    sam = sign_up(server, clock)
    ws = workspace_of(sam)
    kim = sign_up(server, clock, email="kim@example.test", first="Kim")
    kim_user = server.portal.call(server.app.state.users.find_by_email, "kim@example.test")
    server.portal.call(server.app.state.workspaces.set_member, ws["id"], kim_user["id"], "analyst", "test")
    counts = server.portal.call(closure.purge, server.app.state.db, ws["id"])
    assert counts["users"] == 1  # Sam only: Kim still has her own workspace
    assert kim.get("/api/me").status_code == 200


def test_a_member_deletes_their_own_account(server, clock):  # noqa: F811
    charging(server)
    payer = sign_up(server, clock)
    payer.post("/api/plan/trial")
    ws = workspace_of(payer)
    payer.post(f"/api/workspaces/{ws['id']}/members", json={"email": "jo@example.test", "role": "analyst"})
    jo = sign_up(server, clock, email="jo@example.test", first="Jo")
    assert jo.post("/api/account/delete", json={"confirm": "nope@example.test"}).status_code == 422
    assert jo.post("/api/account/delete", json={"confirm": "JO@example.test"}).json() == {"deleted": True}
    assert jo.get("/api/me").status_code == 401
    assert [m["email"] for m in payer.get(f"/api/workspaces/{ws['id']}/members").json()] == ["sam@example.test"]
    refused = payer.post("/api/account/delete", json={"confirm": "sam@example.test"})
    assert refused.status_code == 409 and "close it" in refused.json()["detail"]


def test_closing_is_only_for_charged_workspaces(make_client):
    c = make_client()
    assert c.get("/api/workspace-data").json()["can_close"] is False
    assert c.post("/api/workspace-data/close", json={"confirm": "Default"}).status_code == 404
    assert c.get("/api/workspace-data/export").status_code == 200  # any administrator can still export
