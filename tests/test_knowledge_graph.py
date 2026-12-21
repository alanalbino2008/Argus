"""The workspace knowledge graph (1.208.0): normalised values, keyed lookups, dated and sourced claims."""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime
from types import SimpleNamespace

import pytest
from sqlalchemy import func, select

from argus.core.graph import IntelligenceGraph
from argus.core.models import Entity, EntityType, Investigation, InvestigationStatus, Relation, RelationType, ScanConfig
from argus.core.settings import Settings
from argus.knowledge.normalise import normalise, partial_date, shared, validity
from argus.knowledge.store import PLAIN, KnowledgeGraph
from argus.security.crypto import SecretBox
from argus.storage import Database, InvestigationRepository
from argus.storage.db import KnowledgeClaimRow, KnowledgeEntityRow, KnowledgeKeyRow, WorkspaceRow
from argus.storage.migrate import upgrade_database
from tests.conftest import database_url

KEY = "knowledge-graph-test-key-0123456789abcdef"
WHEN = datetime(2026, 12, 1, tzinfo=UTC)


# ---------------------------------------------------------------------------- normalising
@pytest.mark.parametrize("kind,value,expected", [
    ("phone", "+44 20 7946 0000", "+442079460000"),
    ("phone", "+44 (0)20-7946-0000", "+442079460000"),
    ("phone", "020 7946 0000", "02079460000"),  # no country code: its digits
    ("email", " Alice@Bücher.EXAMPLE ", "alice@xn--bcher-kva.example"),
    ("domain", "Bücher.Example.", "xn--bcher-kva.example"),
    ("subdomain", "WWW.Example.com", "www.example.com"),
    ("ip_address", "2001:0db8:0000:0000::0001", "2001:db8::1"),
    ("ip_address", "10.0.0.7/24", "10.0.0.0/24"),
    ("url", "HTTPS://Example.com:443", "https://example.com/"),
    ("url", "http://example.com:8080/Path?q=1#top", "http://example.com:8080/Path?q=1"),
    ("asn", "as15169", "AS15169"),
    ("crypto_wallet", "0xAbCdEf", "0xabcdef"),
    ("crypto_wallet", "1BoatSLRHtKNngkdXEeobR76b53LETtpyT", "1BoatSLRHtKNngkdXEeobR76b53LETtpyT"),  # base58: as is
    ("certificate", "AB:CD:EF:01", "abcdef01"),
    ("vulnerability", "cve-2021-44228", "CVE-2021-44228"),
    ("person", "  John   SMITH ", "john smith"),
    ("person", "", ""),
])  # fmt: skip
def test_values_are_put_in_one_form(kind, value, expected):
    assert normalise(kind, value) == expected


def test_identifiers_are_shared_and_names_are_not():
    assert all(shared(t) for t in ("email", "phone", "domain", "crypto_wallet", "username"))
    assert not any(shared(t) for t in ("person", "organization", "location", "generic"))


def test_when_a_fact_was_true():
    assert validity({"appointed": "2004-05-01", "resigned": "2012-11-30"}) == ("2004-05-01", "2012-11-30")
    assert validity({"valid_from": "2025-01-02T00:00:00+00:00", "valid_to": "2026-01-02"}) == (
        "2025-01-02",
        "2026-01-02",
    )
    assert validity({"appointed": "2019", "resigned": None}) == ("2019", None)
    assert validity({"date": "2009-07"}) == ("2009-07", "2009-07")  # a record of one date: true then
    assert validity({"note": "nothing"}) == (None, None)
    assert partial_date("13/05/2009") is None and partial_date("2009-13") is None and partial_date(None) is None


# ---------------------------------------------------------------------------- the store
@pytest.fixture
async def db(tmp_path):
    database = Database(database_url(tmp_path, "kg.db"))
    await upgrade_database(database)
    async with database.session() as s, s.begin():
        s.add(WorkspaceRow(id="ws_other", name="Other", slug="other", created_at=WHEN))
    yield database
    await database.dispose()


async def _scan(db: Database, inv_id: str, graph: IntelligenceGraph, workspace: str = "ws_default") -> None:
    repo = InvestigationRepository(db)
    await repo.save_investigation(Investigation(
        id=inv_id, name=inv_id, workspace_id=workspace, status=InvestigationStatus.COMPLETED,
        node_count=graph.node_count, edge_count=graph.edge_count,
        config=ScanConfig(target="acme.example", target_type=EntityType.DOMAIN)))  # fmt: skip
    graph.investigation_id = inv_id
    await repo.save_graph(graph)


def _graph(email: str = "Alice@Example.com", person: str = "Alice Smith") -> IntelligenceGraph:
    graph = IntelligenceGraph()
    mail = Entity.create(EntityType.EMAIL, email, source_module="hibp")
    who = Entity.create(EntityType.PERSON, person, source_module="companies_house")
    firm = Entity.create(EntityType.ORGANIZATION, "Acme Ltd", source_module="companies_house")
    domain = Entity.create(EntityType.DOMAIN, "acme.example", source_module="core")
    for e in (mail, who, firm, domain):
        e.first_seen = WHEN
        graph.add_entity(e)
    graph.add_relation(Relation.create(who.id, firm.id, RelationType.OFFICER_OF,
                                       metadata={"appointed": "2004-05-01", "resigned": "2012-11-30"}))  # fmt: skip
    graph.add_relation(Relation.create(mail.id, who.id, RelationType.BELONGS_TO))
    return graph


async def test_a_scan_becomes_dated_sourced_claims(db):
    kg = KnowledgeGraph(db, SecretBox(KEY))
    await _scan(db, "inv_1", _graph())
    result = await kg.ingest("ws_default", "inv_1", await InvestigationRepository(db).load_graph("inv_1"))
    assert result == {"entities": 4, "new_entities": 4, "claims": 6}  # four seen, two links

    # Found by any spelling of the value.
    [alice] = await kg.find("ws_default", "email", "  ALICE@example.COM")
    assert alice["value"] == "alice@example.com" and alice["shared"] and alice["first_seen"].startswith("2026-12-01")
    seen = next(c for c in alice["claims"] if c["kind"] == "seen")
    assert seen["source"] == "hibp" and seen["reliability"] == "D" and seen["investigation_id"] == "inv_1"

    [person] = await kg.find("ws_default", "person", "alice smith")
    assert not person["shared"]  # a name stays with its scan
    officer = next(c for c in person["claims"] if c["predicate"] == "OFFICER_OF")
    assert (officer["valid_from"], officer["valid_to"]) == ("2004-05-01", "2012-11-30")
    assert officer["source"] == "companies_house" and officer["reliability"] == "B"  # a register

    again = await kg.ingest("ws_default", "inv_1", await InvestigationRepository(db).load_graph("inv_1"))
    assert again == {"entities": 4, "new_entities": 0, "claims": 0}  # adding a scan twice changes nothing
    assert await kg.counts("ws_default") == {"entities": 4, "claims": 6, "scans": 1}


async def test_identifiers_join_scans_and_names_do_not(db):
    kg = KnowledgeGraph(db, SecretBox(KEY))
    repo = InvestigationRepository(db)
    await _scan(db, "inv_1", _graph())
    await _scan(db, "inv_2", _graph(email="alice@EXAMPLE.com"))
    for inv in ("inv_1", "inv_2"):
        await kg.ingest("ws_default", inv, await repo.load_graph(inv))
    [alice] = await kg.find("ws_default", "email", "alice@example.com")
    assert {c["investigation_id"] for c in alice["claims"] if c["kind"] == "seen"} == {"inv_1", "inv_2"}
    people = await kg.find("ws_default", "person", "Alice Smith")
    assert len(people) == 2  # two scans' Alice Smiths: never one person without an analyst's say-so
    assert await kg.counts("ws_default") == {"entities": 6, "claims": 12, "scans": 2}  # email and domain shared


async def test_lookups_are_keyed_per_workspace_and_the_key_is_sealed(db):
    kg = KnowledgeGraph(db, SecretBox(KEY))
    await _scan(db, "inv_1", _graph())
    await _scan(db, "inv_9", _graph(), workspace="ws_other")
    await kg.ingest("ws_default", "inv_1", await InvestigationRepository(db).load_graph("inv_1"))
    await kg.ingest("ws_other", "inv_9", await InvestigationRepository(db).load_graph("inv_9"))
    async with db.session() as s:
        hashes = {r.workspace_id: r.lookup for r in (await s.scalars(
            select(KnowledgeEntityRow).where(KnowledgeEntityRow.type == "email"))).all()}  # fmt: skip
        keys = (await s.scalars(select(KnowledgeKeyRow))).all()
    assert hashes["ws_default"] != hashes["ws_other"]  # the same address means nothing across workspaces
    unkeyed = hashlib.sha256(b"email\x00alice@example.com").hexdigest()
    assert unkeyed not in hashes.values()  # a guess can't be hashed and looked up without the key
    assert all(k.sealed.startswith("v1:") for k in keys)  # sealed with the encryption key
    assert await kg.find("ws_other", "email", "alice@example.com") != []
    assert [e["id"] for e in await kg.find("ws_default", "email", "alice@example.com")] != \
        [e["id"] for e in await kg.find("ws_other", "email", "alice@example.com")]  # fmt: skip


async def test_the_key_survives_rotating_the_encryption_key(db):
    await _scan(db, "inv_1", _graph())
    graph = await InvestigationRepository(db).load_graph("inv_1")
    await KnowledgeGraph(db, SecretBox(KEY)).ingest("ws_default", "inv_1", graph)
    rotated = KnowledgeGraph(db, SecretBox("a-brand-new-encryption-key-0123456789abcdef", [KEY]))
    assert len(await rotated.find("ws_default", "email", "alice@example.com")) == 1  # hashes still match
    async with db.session() as s:
        sealed = (await s.get(KnowledgeKeyRow, "ws_default")).sealed
    new_box = SecretBox("a-brand-new-encryption-key-0123456789abcdef")
    assert new_box.open(sealed, "kg-lookup-key:ws_default")["k"]  # re-sealed with the new key


async def test_without_an_encryption_key_the_key_is_kept_and_sealed_later(db):
    await _scan(db, "inv_1", _graph())
    await KnowledgeGraph(db, None).ingest("ws_default", "inv_1", await InvestigationRepository(db).load_graph("inv_1"))
    async with db.session() as s:
        assert (await s.get(KnowledgeKeyRow, "ws_default")).sealed.startswith(PLAIN)
    assert len(await KnowledgeGraph(db, SecretBox(KEY)).find("ws_default", "email", "alice@example.com")) == 1
    async with db.session() as s:
        assert (await s.get(KnowledgeKeyRow, "ws_default")).sealed.startswith("v1:")


async def test_deleting_a_scan_deletes_its_claims_and_what_only_it_found(db):
    kg = KnowledgeGraph(db, SecretBox(KEY))
    repo = InvestigationRepository(db)
    await _scan(db, "inv_1", _graph())
    await _scan(db, "inv_2", _graph(email="bob@example.com", person="Bob Jones"))
    for inv in ("inv_1", "inv_2"):
        await kg.ingest("ws_default", inv, await repo.load_graph(inv))
    assert await repo.delete_investigation("inv_1")
    assert await kg.find("ws_default", "email", "alice@example.com") == []  # only inv_1 had found it
    assert await kg.find("ws_default", "person", "Alice Smith") == []
    [domain] = await kg.find("ws_default", "domain", "acme.example")  # inv_2 found it too
    assert {c["investigation_id"] for c in domain["claims"]} == {"inv_2"}
    async with db.session() as s:
        left = await s.scalar(select(func.count()).select_from(KnowledgeClaimRow)
                              .where(KnowledgeClaimRow.investigation_id == "inv_1"))  # fmt: skip
    assert left == 0


async def test_a_large_scan_goes_in_quickly(db):
    graph = IntelligenceGraph()
    for i in range(1500):
        e = Entity.create(EntityType.SUBDOMAIN, f"host{i}.acme.example")
        graph.add_entity(e)
        ip = Entity.create(EntityType.IP_ADDRESS, f"10.0.{i // 250}.{i % 250}")
        graph.add_entity(ip)
        graph.add_relation(Relation.create(e.id, ip.id, RelationType.RESOLVES_TO))
    await _scan(db, "inv_big", graph)
    kg = KnowledgeGraph(db, SecretBox(KEY))
    result = await kg.ingest("ws_default", "inv_big", await InvestigationRepository(db).load_graph("inv_big"))
    assert result == {"entities": 3000, "new_entities": 3000, "claims": 4500}


# ---------------------------------------------------------------------------- in the app
def test_finished_scans_go_in_by_a_job_when_it_is_on(make_client):
    import asyncio

    from argus.api import server
    from argus.jobs.handlers import KNOWLEDGE_INGEST

    client = make_client(knowledge_graph="true", encryption_key=KEY)
    app = client.app

    async def scenario() -> dict:
        await _scan(app.state.db, "inv_app", _graph())
        inv = await app.state.repo.get_investigation("inv_app")
        await server._into_knowledge_graph(app, SimpleNamespace(investigation=inv))
        await server._into_knowledge_graph(app, SimpleNamespace(investigation=inv))  # once, however often asked
        queued = await app.state.jobs.by_key("kg-ingest:inv_app")
        assert queued["kind"] == KNOWLEDGE_INGEST and queued["workspace_id"] == "ws_default"
        for _ in range(200):  # the app's own worker runs it
            job = await app.state.jobs.get(queued["id"])
            if job["status"] in ("done", "failed", "dead"):
                return job
            await asyncio.sleep(0.05)
        raise AssertionError(f"the job didn't finish: {job}")

    job = client.portal.call(scenario)
    assert job["status"] == "done" and job["result"] == {"entities": 4, "new_entities": 4, "claims": 6, "to_review": 0}
    assert client.portal.call(app.state.knowledge.counts) == {"entities": 4, "claims": 6, "scans": 1}


def test_nothing_is_added_while_it_is_off(make_client):
    from argus.api import server

    assert Settings.model_fields["knowledge_graph"].default is True  # on by default from 2.0.0
    client = make_client(knowledge_graph="false")
    app = client.app

    async def scenario() -> None:
        await _scan(app.state.db, "inv_off", _graph())
        inv = await app.state.repo.get_investigation("inv_off")
        await server._into_knowledge_graph(app, SimpleNamespace(investigation=inv))
        assert await app.state.jobs.by_key("kg-ingest:inv_off") is None
        running = inv.model_copy(update={"status": InvestigationStatus.FAILED})
        app.state.settings.knowledge_graph = True
        try:
            await server._into_knowledge_graph(app, SimpleNamespace(investigation=running))
        finally:
            app.state.settings.knowledge_graph = False
        assert await app.state.jobs.by_key("kg-ingest:inv_off") is None  # only finished scans

    client.portal.call(scenario)


async def test_closing_an_account_exports_the_graph_without_its_key_and_deletes_it(db):
    import json
    import zipfile

    from argus.accounts import closure

    kg = KnowledgeGraph(db, SecretBox(KEY))
    await _scan(db, "inv_9", _graph(), workspace="ws_other")
    await _scan(db, "inv_1", _graph())
    await kg.ingest("ws_other", "inv_9", await InvestigationRepository(db).load_graph("inv_9"))
    await kg.ingest("ws_default", "inv_1", await InvestigationRepository(db).load_graph("inv_1"))
    path = await closure.export(db, {"id": "ws_other", "name": "Other"}, [])
    try:
        with zipfile.ZipFile(path) as zf:
            names = set(zf.namelist())
            entities = [json.loads(line) for line in zf.read("data/kg_entities.jsonl").splitlines()]
    finally:
        path.unlink()
    assert "data/kg_keys.jsonl" not in names and "data/kg_claims.jsonl" in names
    assert "alice@example.com" in {e["value"] for e in entities}
    await closure.purge(db, "ws_other")
    assert await kg.counts("ws_other") == {"entities": 0, "claims": 0, "scans": 0}
    async with db.session() as s:
        assert await s.get(KnowledgeKeyRow, "ws_other") is None
    assert (await kg.counts("ws_default"))["entities"] == 4  # another workspace's graph is untouched


async def test_a_scan_can_be_checked_against_the_graph(db):
    from sqlalchemy import delete

    kg = KnowledgeGraph(db, SecretBox(KEY))
    repo = InvestigationRepository(db)
    await _scan(db, "inv_1", _graph())
    graph = await repo.load_graph("inv_1")
    assert await kg.check("ws_default", "inv_1", graph) == {"expected": 6, "present": 0, "missing": 6}
    await kg.ingest("ws_default", "inv_1", graph)
    assert await kg.check("ws_default", "inv_1", graph) == {"expected": 6, "present": 6, "missing": 0}
    async with db.session() as s, s.begin():
        await s.execute(delete(KnowledgeClaimRow).where(KnowledgeClaimRow.predicate == "OFFICER_OF"))
    assert await kg.check("ws_default", "inv_1", graph) == {"expected": 6, "present": 5, "missing": 1}
    assert (await kg.ingest("ws_default", "inv_1", graph))["claims"] == 1  # only what was missing is added
    assert (await kg.check("ws_default", "inv_1", graph))["missing"] == 0


async def test_the_same_fact_twice_in_a_scan_is_one_claim(db):
    graph = _graph()
    # Two spellings the scan keeps apart (Unicode and punycode) and the knowledge graph knows are one domain.
    for value, day in (("bücher.example", 1), ("xn--bcher-kva.example", 2)):
        e = Entity.create(EntityType.DOMAIN, value, source_module="core")
        e.first_seen = datetime(2026, 11, day, tzinfo=UTC)
        graph.add_entity(e)
    await _scan(db, "inv_1", graph)
    kg = KnowledgeGraph(db, SecretBox(KEY))
    result = await kg.ingest("ws_default", "inv_1", await InvestigationRepository(db).load_graph("inv_1"))
    assert result == {"entities": 5, "new_entities": 5, "claims": 7}  # one more entity, one more claim
    [domain] = await kg.find("ws_default", "domain", "BÜCHER.example")
    assert domain["first_seen"].startswith("2026-11-01") and domain["last_seen"].startswith("2026-11-02")
