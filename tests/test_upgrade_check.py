"""1.252.0: ``argus --check-upgrade`` and the owner console's "Upgrading to Argus 2.0" card: defaults that change,
API keys still calling replaced v1 routes, workers, migrations."""

from __future__ import annotations

import asyncio
import json
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

from sqlalchemy import delete, text, update

from argus.cli.console import check_upgrade_cli
from argus.storage import upgrade_check
from argus.storage.db import ApiKeyRow, JobWorkerRow
from tests.conftest import ADMIN_KEY
from tests.test_billing import fake_stripe  # noqa: F401 - the stand-in for Stripe
from tests.test_owner_console import clock, console, set_up, sign_in  # noqa: F401 - fixtures


def _settings(c, **changes):
    base = c.app.state.settings
    values = {name: getattr(base, name) for name in ("knowledge_graph", "scans_on_workers", "dns_history",
                                                     "page_index", "role")}  # fmt: skip
    return SimpleNamespace(**{**values, **changes})


def _run(c, env=None, **changes):
    state = c.app.state  # on the app's own event loop: its database connections belong to it
    return c.portal.call(upgrade_check.run, _settings(c, **changes), state.db, state.keys, env or {})


def _items(report):
    return {i["code"]: i for i in report["items"]}


PREVIEWS_OFF = {"knowledge_graph": False, "scans_on_workers": False, "dns_history": False, "page_index": False}


def test_previews_that_2_0_turns_on_are_named_with_how_to_keep_them_off(client):
    on = _items(_run(client))  # 2.0.0's own defaults
    assert all(on[code]["status"] == "ok" and on[code]["title"].endswith("already on") for code in PREVIEWS_OFF)
    report = _run(client, **PREVIEWS_OFF)  # as a 1.2xx installation with the previews off
    items = _items(report)
    assert report["target"] == "2.0.0" and report["version"]
    for code, var in (("knowledge_graph", "ARGUS_KNOWLEDGE_GRAPH"), ("scans_on_workers", "ARGUS_SCANS_ON_WORKERS"),
                      ("dns_history", "ARGUS_DNS_HISTORY"), ("page_index", "ARGUS_PAGE_INDEX")):  # fmt: skip
        assert items[code]["status"] == "changes" and "turns on in 2.0" in items[code]["title"]
        assert f"{var}=false" in items[code]["fix"]
    assert "completed scans are not in the graph yet" in items["knowledge_graph"]["detail"]
    assert "capture(s) will be indexed" in items["page_index"]["detail"]

    kept = _items(_run(client, env={"ARGUS_DNS_HISTORY": "false"}, **{**PREVIEWS_OFF, "knowledge_graph": True}))
    assert kept["dns_history"]["title"].endswith("off by your setting") and "stays off" in kept["dns_history"]["detail"]
    assert kept["knowledge_graph"]["status"] == "ok"


def test_the_database_must_be_current(client):
    assert _items(_run(client))["database"]["status"] == "ok"

    async def behind():
        async with client.app.state.db.session() as s:
            await s.execute(text("UPDATE alembic_version SET version_num = '0078'"))
            await s.commit()

    client.portal.call(behind)
    item = _items(_run(client))["database"]
    assert item["status"] == "action" and "0078" in item["detail"] and "argus --migrate" in item["fix"]


def test_api_only_servers_need_workers_before_scans_move_to_them(client):
    assert _items(_run(client))["workers"]["status"] == "ok"  # role all: it runs its own worker

    async def forget():  # this test server's own worker
        async with client.app.state.db.session() as s:
            await s.execute(delete(JobWorkerRow))
            await s.commit()

    client.portal.call(forget)
    lonely = _run(client, role="api")
    assert _items(lonely)["workers"]["status"] == "action" and not lonely["ready"]
    off = _run(client, env={"ARGUS_SCANS_ON_WORKERS": "false"}, role="api", scans_on_workers=False)
    assert _items(off)["workers"]["status"] == "ok"

    async def worker():
        now = datetime.now(UTC)
        async with client.app.state.db.session() as s:
            s.add(JobWorkerRow(id="w-1", host="node-a", role="worker", kinds=["scan.run"], concurrency=4, running=0,
                               started_at=now, seen_at=now))  # fmt: skip
            await s.commit()

    client.portal.call(worker)
    assert _items(_run(client, role="api"))["workers"]["status"] == "ok"


def test_keys_still_calling_replaced_v1_routes_are_listed(client):
    assert _items(_run(client))["api_v1"]["status"] == "ok"
    made = client.post("/api/keys", json={"name": "SIEM connector", "role": "viewer"}).json()
    other = {"Authorization": f"Bearer {made['key']}"}
    assert client.get("/api/v2/cases", headers=other).status_code == 200  # v2 is not recorded
    assert _items(_run(client))["api_v1"]["status"] == "ok"
    assert client.get("/api/cases", headers=other).status_code == 200  # replaced by /api/v2/cases
    item = _items(_run(client))["api_v1"]
    assert item["status"] == "action" and "SIEM connector" in item["detail"]
    assert [k["name"] for k in item["keys"]] == ["SIEM connector"]
    assert "key" not in item["keys"][0] and made["key"] not in json.dumps(item)  # never the key itself
    listed = {k["name"]: k for k in client.get("/api/keys").json()}["SIEM connector"]
    assert listed["v1_used_at"]

    async def long_ago():
        async with client.app.state.db.session() as s:
            await s.execute(update(ApiKeyRow).where(ApiKeyRow.name == "SIEM connector")
                            .values(v1_used_at=datetime.now(UTC) - timedelta(days=31)))  # fmt: skip
            await s.commit()

    client.portal.call(long_ago)
    assert _items(_run(client))["api_v1"]["status"] == "ok"  # only the last 30 days count


def test_recorded_at_most_once_an_hour(client):
    made = client.post("/api/keys", json={"name": "Poller", "role": "viewer"}).json()
    headers = {"Authorization": f"Bearer {made['key']}"}
    client.get("/api/cases", headers=headers)

    async def stamp():
        async with client.app.state.db.session() as s:
            return (await s.execute(text("SELECT v1_used_at FROM api_keys WHERE name = 'Poller'"))).scalar_one()

    first = client.portal.call(stamp)
    client.get("/api/cases", headers=headers)
    assert client.portal.call(stamp) == first


def test_the_command_line(client, monkeypatch, capsys):
    monkeypatch.setenv("ARGUS_BOOTSTRAP_ADMIN_KEY", ADMIN_KEY)
    code = asyncio.run(check_upgrade_cli(as_json=True))
    report = json.loads(capsys.readouterr().out)
    assert code == (0 if report["ready"] else 1) and report["target"] == "2.0.0"
    code = asyncio.run(check_upgrade_cli(as_json=False))
    out = capsys.readouterr().out
    assert "→ 2.0.0" in out and "Knowledge graph: already on" in out


def test_the_owner_console_card(console, clock):  # noqa: F811
    c = console
    assert c.get("/api/owner/console/upgrade-check").status_code in (401, 403, 404)  # the console hides itself
    secret, _ = set_up(c, clock)
    sign_in(c, clock, secret)
    report = c.get("/api/owner/console/upgrade-check").json()
    assert report["target"] == "2.0.0" and {i["code"] for i in report["items"]} >= {"database", "api_v1", "workers"}
    assert [i["status"] for i in report["items"]] == sorted((i["status"] for i in report["items"]),
                                                            key={"action": 0, "changes": 1, "ok": 2}.get)  # fmt: skip
