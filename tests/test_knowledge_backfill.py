"""Adding earlier scans to the knowledge graph and checking every scan is in it (1.209.0)."""

from __future__ import annotations

import asyncio

from sqlalchemy import delete

from argus.cli.console import knowledge_backfill_cli
from argus.core.graph import IntelligenceGraph
from argus.core.models import EntityType, Investigation, InvestigationStatus, ScanConfig
from argus.core.settings import get_settings
from argus.knowledge import backfill
from argus.knowledge.store import KnowledgeGraph
from argus.security.crypto import SecretBox
from argus.storage import InvestigationRepository
from argus.storage.db import KnowledgeClaimRow
from tests.conftest import database_url
from tests.test_billing import fake_stripe  # noqa: F401 - the stand-in for Stripe
from tests.test_knowledge_graph import KEY, _graph, _scan, db  # noqa: F401 - fixture
from tests.test_owner_console import clock, console, set_up, sign_in  # noqa: F401 - fixtures


async def _scans(db):  # noqa: F811
    """Three completed scans with findings, one failed and one that found nothing."""
    for inv, email in (("inv_a", "a@example.com"), ("inv_b", "b@example.com"), ("inv_c", "c@example.com")):
        await _scan(db, inv, _graph(email=email, person=f"Person {inv}"))
    repo = InvestigationRepository(db)
    await repo.save_investigation(Investigation(id="inv_failed", name="x", status=InvestigationStatus.FAILED,
                                                config=ScanConfig(target="x.example", target_type=EntityType.DOMAIN)))  # fmt: skip
    await _scan(db, "inv_empty", IntelligenceGraph())


async def test_the_backfill_adds_earlier_scans_repairs_and_checks(db):  # noqa: F811
    await _scans(db)
    kg = KnowledgeGraph(db, SecretBox(KEY))
    repo = InvestigationRepository(db)
    await kg.ingest("ws_default", "inv_a", await repo.load_graph("inv_a"))  # added when it finished
    await kg.ingest("ws_default", "inv_b", await repo.load_graph("inv_b"))
    async with db.session() as s, s.begin():  # inv_b's adding was interrupted part way
        await s.execute(delete(KnowledgeClaimRow).where(KnowledgeClaimRow.investigation_id == "inv_b",
                                                        KnowledgeClaimRow.kind == "link"))  # fmt: skip
    assert await backfill.status(db) == {"scans": 3, "added": 2, "left": 1}  # inv_c; the empty one doesn't count

    result = await backfill.run(repo, kg, pause=0)
    assert result == {"checked": 3, "filled": 2, "claims_added": 6 + 2, "claims_missing": 0, "incomplete": 0,
                      "incomplete_scans": [], "finished": True}  # fmt: skip
    assert await backfill.status(db) == {"scans": 3, "added": 3, "left": 0}
    for inv in ("inv_a", "inv_b", "inv_c"):
        assert (await kg.check("ws_default", inv, await repo.load_graph(inv)))["missing"] == 0

    again = await backfill.run(repo, kg, pause=0)  # a second run only reads
    assert again["checked"] == 3 and again["filled"] == 0 and again["claims_added"] == 0


async def test_check_only_counts_what_is_missing_and_adds_nothing(db):  # noqa: F811
    await _scans(db)
    kg = KnowledgeGraph(db, SecretBox(KEY))
    repo = InvestigationRepository(db)
    await kg.ingest("ws_default", "inv_a", await repo.load_graph("inv_a"))
    result = await backfill.run(repo, kg, pause=0, check_only=True)
    assert result == {"checked": 3, "filled": 0, "claims_added": 0, "claims_missing": 6 + 6, "incomplete": 2,
                      "incomplete_scans": ["inv_b", "inv_c"], "finished": True}  # fmt: skip
    assert await backfill.status(db) == {"scans": 3, "added": 1, "left": 2}  # nothing was added


async def test_the_command_line_rehearses_the_backfill_on_a_copy(db, tmp_path, monkeypatch):  # noqa: F811
    """`argus --knowledge-backfill`: run against a copy of production before the real thing; exit 1 until every
    scan is complete."""
    await _scans(db)
    monkeypatch.setenv("ARGUS_DATABASE_URL", database_url(tmp_path, "kg.db"))
    monkeypatch.setenv("ARGUS_ENCRYPTION_KEY", KEY)
    get_settings.cache_clear()
    assert await knowledge_backfill_cli(check_only=True) == 1  # three scans, none in it
    assert await backfill.status(db) == {"scans": 3, "added": 0, "left": 3}
    assert await knowledge_backfill_cli(check_only=False) == 0  # added and checked
    assert await backfill.status(db) == {"scans": 3, "added": 3, "left": 0}
    assert await knowledge_backfill_cli(check_only=True) == 0
    kg = KnowledgeGraph(db, SecretBox(KEY))  # the command sealed its keys with the same encryption key
    assert (await kg.check("ws_default", "inv_a", await InvestigationRepository(db).load_graph("inv_a")))[
        "missing"
    ] == 0


async def test_a_stopped_backfill_carries_on_next_time(db):  # noqa: F811
    await _scans(db)
    kg = KnowledgeGraph(db, SecretBox(KEY))
    repo = InvestigationRepository(db)
    stop = asyncio.Event()
    real = kg.reconcile

    async def then_stop(*args):
        result = await real(*args)
        stop.set()  # asked to stop after the first scan
        return result

    kg.reconcile = then_stop
    first = await backfill.run(repo, kg, stop, pause=0)
    assert first["checked"] == 1 and not first["finished"]
    kg.reconcile = real
    second = await backfill.run(repo, kg, pause=0)
    assert second["checked"] == 3 and second["filled"] == 2 and second["finished"]
    assert (await backfill.status(db))["left"] == 0


async def test_a_scan_that_stays_incomplete_is_named(db, monkeypatch):  # noqa: F811
    await _scans(db)
    kg = KnowledgeGraph(db, SecretBox(KEY))
    real = kg._write

    async def drops_inv_b(workspace_id, wanted, claims):
        if claims and claims[0]["investigation_id"] == "inv_b":
            claims = claims[:-1]  # a write that loses a claim
        return await real(workspace_id, wanted, claims)

    monkeypatch.setattr(kg, "_write", drops_inv_b)
    result = await backfill.run(InvestigationRepository(db), kg, pause=0)
    assert result["incomplete"] == 1 and result["incomplete_scans"] == ["inv_b"] and result["filled"] == 3


def test_the_knowledge_graph_in_the_owner_console(console, clock):  # noqa: F811
    c = console
    secret, _ = set_up(c, clock)
    sign_in(c, clock, secret)
    state = c.app.state
    state.settings.knowledge_graph = False  # on by default from 2.0.0: see what the console says when it's off
    off = c.get("/api/owner/console/knowledge-graph").json()
    assert off["enabled"] is False and off["running"] is None and off["last"] is None
    assert c.post("/api/owner/console/knowledge-graph/backfill").status_code == 409
    health = {h["name"] for h in c.get("/api/owner/console/overview").json()["health"]}
    assert "Knowledge graph" not in health  # nothing said while it's off

    c.portal.call(_scans, state.db)
    state.settings.knowledge_graph = True
    try:
        line = {h["name"]: h for h in c.get("/api/owner/console/overview").json()["health"]}["Knowledge graph"]
        assert line["status"] == "warn" and line["detail"].startswith("3 of 3 completed scan(s)")
        job = c.post("/api/owner/console/knowledge-graph/backfill")
        assert job.status_code == 202
        done = c.get(f"/api/owner/console/jobs/{job.json()['job']['id']}?wait=20").json()
        assert done["status"] == "done" and done["result"]["checked"] == 3 and done["result"]["filled"] == 3
        kg = c.get("/api/owner/console/knowledge-graph").json()
        assert kg["enabled"] and kg["scans"] == {"scans": 3, "added": 3, "left": 0}
        assert kg["graph"]["claims"] == 18 and kg["last"]["result"]["incomplete"] == 0
        line = {h["name"]: h for h in c.get("/api/owner/console/overview").json()["health"]}["Knowledge graph"]
        assert line["status"] == "ok"
        trail = c.get("/api/owner/console/activity").json()
        events = trail if isinstance(trail, list) else trail.get("events", trail.get("items", []))
        assert any(e.get("action") == "owner.knowledge_backfill" for e in events)
    finally:
        state.settings.knowledge_graph = False
