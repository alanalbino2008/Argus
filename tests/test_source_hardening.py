"""1.192.0: the 1.184-1.191 sources, hardened: one source failing keeps the others, keys stay out of errors,
a short username never claims someone else's commits, every register keeps a share of the records, and the FAA
register is downloaded to disk and swapped in whole."""

from __future__ import annotations

import io
import zipfile
from typing import Any

from pydantic import SecretStr

from argus.core.models import Entity, EntityType, ScanConfig
from argus.core.runctx import ModuleRunReport, current_run
from argus.core.settings import get_settings
from argus.intel import aircraft_register as faa
from argus.intel import subjects as S
from argus.modules.identity.app_publishers import AppPublishersModule, apple_developers
from argus.modules.identity.code_hosts import is_holder
from argus.modules.identity.people_data import PeopleDataModule
from argus.modules.identity.podcasts import PodcastsModule
from argus.modules.identity.political_donations import PoliticalDonationsModule, _amount
from argus.security.secrets import redact
from tests.test_modules_offline import FakeResponse, FakeSession


def person(name: str = "Jane Doe") -> Entity:
    return Entity.create(EntityType.PERSON, name, depth=0)


def cfg(entity: Entity, **hints: Any) -> ScanConfig:
    return ScanConfig(target=entity.value, target_type=entity.type, hints=hints)


async def run(module, entity, session, config) -> ModuleRunReport:
    report = ModuleRunReport(module.name, entity.id)
    token = current_run.set(report)
    try:
        assert [x async for x in module.run(entity, session, config)] == []
    finally:
        current_run.reset(token)
    return report


def test_every_register_keeps_a_share_of_the_records():
    items = [("US aircraft register (FAA)", {"n": i}) for i in range(30)] + [("People data", {"n": "pdl"})]
    kept = S.fair_share(items, total=10)
    assert len(kept) == 10 and ("People data", {"n": "pdl"}) in kept
    assert [x for x in kept if x[0] != "People data"] == items[:9]  # the rest in their own order
    entity = person()
    entity.metadata.update(aircraft=[{"register": "US aircraft register (FAA)", "about": f"N{i}", "url": f"https://x/{i}"}
                                     for i in range(60)],
                           people_data=[{"register": "Commercial people data (People Data Labs)", "about": "match"}])  # fmt: skip
    records = S._record_candidates(entity, {"kind": "name", "value": "Jane Doe"}, "inv")
    assert len(records) == S.MAX_RECORDS
    assert any(r["facts"]["record"].startswith("Commercial people data") for r in records)


def test_a_short_username_inside_an_address_proves_nothing():
    assert not is_holder("jo", "", "John Smith", "johnsmith@example.com")
    assert is_holder("jo", "", "jo", "x@example.com")  # the name is the handle itself
    assert is_holder("jsmith", "", "", "j.smith.dev@example.com")
    assert not is_holder("dev", "", "Someone", "developer@example.com")


async def test_one_donations_register_failing_keeps_the_other_and_hides_the_key(monkeypatch):
    monkeypatch.setattr(get_settings(), "fec_api_key", SecretStr("fec-secret-key-123"))
    row = {"contributor_name": "DOE, JANE", "contributor_city": "CLEVELAND", "contributor_state": "OH",
           "contribution_receipt_amount": "1,250.50", "contribution_receipt_date": "2024-03-01"}  # fmt: skip
    session = FakeSession({r"open\.fec\.gov": FakeResponse(200, {"results": [row]}),
                           r"electoralcommission": FakeResponse(200, "<html>maintenance</html>")})  # fmt: skip
    entity = person()
    report = await run(PoliticalDonationsModule(), entity, session, cfg(entity))
    [record] = entity.metadata["donations"]
    assert record["total"] == 1250.5 and record["town"] == "Cleveland"
    assert len(report.errors) == 1 and report.errors[0].startswith("Electoral Commission")
    assert "fec-secret-key-123" not in redact("GET https://api.open.fec.gov/?api_key=fec-secret-key-123")


async def test_a_refused_key_is_reported_not_silent(monkeypatch):
    monkeypatch.setattr(get_settings(), "fec_api_key", SecretStr("expired"))
    session = FakeSession({r"open\.fec\.gov": FakeResponse(403, {"error": "API_KEY_INVALID"}),
                           r"electoralcommission": FakeResponse(200, {"Result": []})})  # fmt: skip
    entity = person()
    report = await run(PoliticalDonationsModule(), entity, session, cfg(entity))
    assert report.errors == ["FEC: HTTP 403"] and "donations" not in entity.metadata


def test_amounts_read_from_numbers_and_text():
    assert (_amount(250), _amount("£1,000.50"), _amount(None), _amount("n/a")) == (250.0, 1000.5, 0.0, 0.0)


async def test_one_app_store_failing_keeps_the_other():
    page = '<a href="/store/apps/details?id=com.janedoe.notes">Notes</a>'
    session = FakeSession({r"itunes\.apple\.com": FakeResponse(200, "not json"),
                           r"developer\?id=": FakeResponse(200, page)})  # fmt: skip
    entity = person()
    report = await run(AppPublishersModule(), entity, session, cfg(entity))
    [play] = entity.metadata["apps"]
    assert play["register"] == "Google Play developer" and play["domains"] == ["janedoe.com"]
    assert report.errors and report.errors[0].startswith("App Store")


def test_a_store_website_must_be_a_web_address():
    rows = [
        {"artistName": "Jane Doe", "artistId": 1, "trackName": "A", "sellerUrl": "javascript:alert(1)"},
        {"artistName": "Jane Doe", "artistId": 2, "trackName": "B", "sellerUrl": "https://janedoe.example"},
    ]
    assert [d.get("website") for d in apple_developers("Jane Doe", rows)] == [None, "https://janedoe.example"]


class BrokenFeed(FakeResponse):
    async def read(self) -> bytes:
        raise ConnectionResetError("feed host hung up")


async def test_one_podcast_feed_failing_keeps_every_show():
    results = [{"artistName": "Jane Doe", "collectionName": f"Show {i}", "feedUrl": f"https://feeds.example/{i}"}
               for i in (1, 2)]  # fmt: skip
    feed = b"<rss><channel><link>https://show2.example</link></channel></rss>"
    session = FakeSession({r"itunes\.apple\.com": FakeResponse(200, {"results": results}),
                           r"feeds\.example/1": BrokenFeed(200, b""), r"feeds\.example/2": FakeResponse(200, feed)})  # fmt: skip
    entity = person()
    report = await run(PodcastsModule(), entity, session, cfg(entity))
    shows = entity.metadata["podcasts"]
    assert [s["show"] for s in shows] == ["Show 1", "Show 2"] and shows[1]["website"] == "https://show2.example"
    assert report.errors[0].startswith("podcast feed")


async def test_an_unreadable_match_score_is_no_match(monkeypatch):
    monkeypatch.setattr(get_settings(), "pdl_api_key", SecretStr("pdl-key"))
    session = FakeSession({r"peopledatalabs": FakeResponse(200, {"likelihood": "high", "data": {"full_name": "x"}})})
    entity = person()
    await run(PeopleDataModule(), entity, session, cfg(entity, people_data_basis="fraud"))
    assert "people_data" not in entity.metadata


class Content:
    def __init__(self, data: bytes, chunk: int = 4096):
        self.data, self.chunk = data, chunk

    async def iter_chunked(self, _size: int):
        for i in range(0, len(self.data), self.chunk):
            yield self.data[i : i + self.chunk]


class Download(FakeResponse):
    def __init__(self, data: bytes):
        super().__init__(200, data)
        self.content = Content(data)


class Http:
    def __init__(self, response: FakeResponse):
        self.response = response

    def get(self, url: str, **_: Any):
        from tests.test_modules_offline import _Ctx

        return _Ctx(self.response)


def register_zip(owner: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("MASTER.txt", f"N-NUMBER,NAME,TYPE REGISTRANT,CITY\n12345,{owner},1,AKRON\n")
        z.writestr("ACFTREF.txt", "CODE,MFR,MODEL\n")
    return buf.getvalue()


async def test_the_register_is_streamed_to_disk_and_a_bad_download_keeps_the_copy(tmp_path, monkeypatch):
    monkeypatch.setattr(faa, "_folder", lambda: tmp_path)
    monkeypatch.setattr(get_settings(), "faa_registry_file", None)
    monkeypatch.setattr(get_settings(), "faa_registry_url", "https://registry.example/ReleasableAircraft.zip")
    master = await faa.ensure(Http(Download(register_zip("DOE JANE"))))
    assert master is not None and "DOE JANE" in master.read_text()
    assert not list(tmp_path.glob("*.part"))  # nothing half-written left behind
    monkeypatch.setattr(faa, "REFRESH", 0)  # due for a refresh
    monkeypatch.setattr(faa, "MAX_DOWNLOAD", 100)  # and the download is far larger than the register can be
    assert await faa.ensure(Http(Download(register_zip("ROE JOHN")))) == master
    assert "DOE JANE" in master.read_text()  # the copy on disk is kept
