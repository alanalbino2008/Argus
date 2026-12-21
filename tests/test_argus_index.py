"""The Argus Index (1.216.0): captured pages searchable by word, with each address's history and a WARC export."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import select, update

from argus.collect.index import changes, fold, parse, same_page, snippet, words
from argus.evidence.capture import Capture, build
from argus.storage.db import EvidenceCaptureRow, IndexPageRow, IndexTermRow
from tests.test_cases import keys, new_case


@pytest.fixture
def client(make_client):
    return make_client(page_index="true", monitors_enabled="false", notifications_enabled="false",
                       report_schedules_enabled="false")  # fmt: skip


def _web(url: str, text: str, title: str = "A page") -> Capture:
    files = {"page.html": ("text/html", f"<title>{title}</title><p>{text}</p>".encode()),
             "text.txt": ("text/plain", text.encode()),
             "page.warc": ("application/warc", f"WARC/1.1\r\nWARC-Target-URI: {url}\r\n\r\n{text}\r\n\r\n".encode())}  # fmt: skip
    manifest, digest = build({"kind": "web_capture", "url": url, "title": title, "method": "test"}, files)
    return Capture(manifest, digest, files)


def _upload(name: str, media: str, data: bytes) -> Capture:
    files = {name: (media, data)}
    manifest, digest = build({"kind": "upload", "original_filename": name, "method": "upload"}, files)
    return Capture(manifest, digest, files)


def _add(client, case_id: str, capture: Capture, ago_days: int = 0) -> str:
    app = client.app

    async def go() -> str:
        added = await app.state.cases.add_capture(case_id, "ws_default", capture, by="admin")
        if ago_days:
            async with app.state.db.session() as s, s.begin():
                await s.execute(update(EvidenceCaptureRow).where(EvidenceCaptureRow.id == added["id"])
                                .values(captured_at=datetime.now(UTC) - timedelta(days=ago_days)))  # fmt: skip
        return added["id"]

    return client.portal.call(go)


def _tick(client) -> int:
    return client.portal.call(client.app.state.index.tick)


def _search(client, q: str, headers=None, **params) -> dict:
    r = client.get("/api/v2/index", params={"q": q, **params}, headers=headers or {})
    assert r.status_code == 200, r.text
    return r.json()


def test_words_queries_and_addresses():
    assert fold("Café ÉLAN") == "cafe elan" and words("Acme-Bank's 2 wire transfers, £5,000") == [
        "acme", "bank", "wire", "transfers", "000"]  # fmt: skip
    q = parse('wire "Acme Bank" -refund -Acme')
    assert q.terms == ["acme", "bank", "wire"] and q.phrases == ["acme bank"] and q.without == ["refund"]
    assert parse('"" -x').empty
    assert same_page("HTTPS://Acme.Example:443/#top") == same_page("https://acme.example") == "https://acme.example"
    assert same_page("http://acme.example:8080/a?b=1") == "http://acme.example:8080/a?b=1"
    text = "Lorem " * 80 + "Send the wire to Acme Bank today." + " ipsum" * 80
    shown = snippet(text, parse('"acme bank"'))
    assert "Acme Bank" in shown and shown.startswith("…") and shown.endswith("…") and len(shown) < 240
    diff = changes("Price: 10\nContact us", "Price: 12\nContact us\nNew branch")
    assert diff["added"] == 2 and diff["removed"] == 1 and diff["removed_lines"] == ["Price: 10"]


def test_pages_are_indexed_and_found(client):
    case = new_case(client).json()
    first = _add(client, case["id"], _web("https://shop.example/", "Send the wire transfer to Acme Bank account 1234"))
    _add(client, case["id"], _web("https://blog.example/", "Acme announced a new bank holiday schedule"))
    _add(client, case["id"], _upload("notes.txt", "text/plain", b"Call Acme Bank about the refund"))
    _add(client, case["id"], _upload("photo.png", "image/png", b"\x89PNG fake"))
    assert _search(client, "acme")["status"]["waiting"] == 4
    assert _tick(client) == 4 and _tick(client) == 0
    found = _search(client, "acme bank")
    assert found["total"] == 3 and found["status"] == {"captures": 4, "indexed": 3, "without_text": 1, "waiting": 0}
    phrase = _search(client, '"acme bank"')
    assert {i["title"] for i in phrase["items"]} == {"A page", "notes.txt"}
    item = next(i for i in phrase["items"] if i["capture_id"] == first)
    assert item["url"] == "https://shop.example/" and item["case"]["title"] == case["title"]
    assert "Acme Bank" in item["snippet"] and item["kind"] == "web"
    assert [i["title"] for i in _search(client, '"acme bank" -refund')["items"]] == ["A page"]
    assert _search(client, "ACMÉ  WIRE")["total"] == 1  # any case, accents folded
    assert _search(client, "nothing-like-this")["total"] == 0
    custody = client.get(f"/api/evidence/{first}").json()["custody"]
    assert "indexed" in [c["action"] for c in custody]  # Argus reading the capture is on the record


def test_the_index_hides_words_and_follows_deletes(client):
    case = new_case(client).json()
    capture = _add(client, case["id"], _web("https://shop.example/", "Unusual wording zebracorn"))
    _tick(client)

    async def rows():
        async with client.app.state.db.session() as s:
            pages = (await s.scalars(select(IndexPageRow))).all()
            terms = (await s.scalars(select(IndexTermRow))).all()
        return pages, terms

    pages, terms = client.portal.call(rows)
    assert len(pages) == 1 and len(terms) == 3 and all(len(t.term_key) == 32 for t in terms)
    assert not any("zebracorn" in t.term_key for t in terms) and "shop" not in pages[0].url_key
    assert client.delete(f"/api/cases/{case['id']}").status_code in (200, 204)
    assert client.portal.call(rows) == ([], [])
    assert capture and _search(client, "zebracorn")["total"] == 0


def test_need_to_know_and_one_case(client):
    open_case = new_case(client).json()
    secret = new_case(client, title="Source: insider", restricted=True).json()
    _add(client, open_case["id"], _web("https://a.example/", "The ledger shows payments"))
    _add(client, secret["id"], _web("https://b.example/", "The ledger the source gave us"))
    _tick(client)
    as_jo, as_vic = keys(client)
    assert _search(client, "ledger")["total"] == 2
    assert [i["url"] for i in _search(client, "ledger", as_jo)["items"]] == ["https://a.example/"]
    assert [i["url"] for i in _search(client, "ledger", as_vic)["items"]] == ["https://a.example/"]
    assert [i["url"] for i in _search(client, "ledger", case_id=secret["id"])["items"]] == ["https://b.example/"]
    assert _search(client, "ledger", as_jo, case_id=secret["id"])["total"] == 0


def test_history_and_export_of_one_address(client):
    case = new_case(client).json()
    secret = new_case(client, title="Source: insider", restricted=True).json()
    url = "https://shop.example/offer"
    old = _add(client, case["id"], _web(url, "Offer\nPrice: 10 EUR\nCall now"), ago_days=30)
    _add(client, case["id"], _web(url + "#top", "Offer\nPrice: 10 EUR\nCall now"), ago_days=20)  # unchanged
    _add(client, secret["id"], _web(url, "Offer\nPrice: 12 EUR\nCall now\nNew: crypto accepted"), ago_days=1)
    _add(client, case["id"], _web("https://elsewhere.example/", "Offer"))
    _tick(client)
    r = client.get("/api/v2/index/history", params={"url": "HTTPS://shop.example/offer"})
    history = r.json()["items"]
    assert [h.get("changed") for h in history] == [None, False, True] and history[0]["capture_id"] == old
    assert history[2]["changes"]["added_lines"] == ["Price: 12 EUR", "New: crypto accepted"]
    assert history[2]["changes"]["removed_lines"] == ["Price: 10 EUR"]
    as_jo, as_vic = keys(client)
    assert client.get("/api/v2/index/history", params={"url": url}, headers=as_jo).json()["count"] == 2
    exported = client.get("/api/v2/index/export", params={"url": url})
    assert exported.status_code == 200 and exported.headers["content-type"] == "application/warc"
    assert exported.headers["argus-captures"] == "3" and exported.content.count(b"WARC/1.1") == 3
    assert client.get("/api/v2/index/export", params={"url": url}, headers=as_jo).headers["argus-captures"] == "2"
    assert client.get("/api/v2/index/export", params={"url": url}, headers=as_vic).status_code == 403  # viewers
    assert client.get("/api/v2/index/export", params={"url": "https://never.example/"}).status_code == 404
    custody = client.get(f"/api/evidence/{old}").json()["custody"]
    assert [c["action"] for c in custody].count("exported") == 2


def test_on_by_default_and_can_be_turned_off(make_client):
    assert (
        make_client(
            monitors_enabled="false", notifications_enabled="false", report_schedules_enabled="false"
        ).app.state.settings.page_index
        is True
    )  # from 2.0.0
    off = make_client(
        monitors_enabled="false", notifications_enabled="false", report_schedules_enabled="false", page_index="false"
    )
    assert off.app.state.settings.page_index is False
    for path in ("/api/v2/index?q=a", "/api/v2/index/history?url=https://a.example"):
        assert off.get(path).status_code == 404
