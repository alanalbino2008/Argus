"""1.196.0: sources replayed on recordings of their real answers, and the recorder itself."""

from __future__ import annotations

import base64
from pathlib import Path
from typing import Any

import pytest

from argus.intel import source_recordings as R
from tests.test_modules_offline import FakeResponse

RECORDINGS = sorted((Path(__file__).parent / "recordings").glob("*.recording.json.gz"))


@pytest.mark.parametrize("path", RECORDINGS, ids=[p.name.split(".")[0] for p in RECORDINGS])
async def test_each_source_still_finds_what_it_found_live(path):
    """Every recording in tests/recordings: replayed, the source asks for exactly what it asked for live and
    finds at least as much. Record a source again (argus --record-source) when its site changes."""
    recording = R.load(path)
    result = await R.replay(recording)
    assert result["missed"] == []  # it asked for nothing that was not asked live
    assert R.found_count(result) >= recording["found_then"] > 0


async def replayed(name: str) -> dict[str, Any]:
    return await R.replay(R.load(Path(__file__).parent / "recordings" / f"{name}.recording.json.gz"))


async def test_real_app_store_answer():
    [dev] = (await replayed("app_publishers"))["entity"].metadata["apps"]
    assert dev["register"] == "App Store developer" and dev["name"] == "Marco Arment"
    assert {"marco.org", "marcoarment.com"} <= set(dev["domains"]) and dev["apps"]


async def test_real_podcast_directory_and_feed():
    [show] = (await replayed("podcasts"))["entity"].metadata["podcasts"]
    assert show["show"] == "Accidental Tech Podcast" and {"Casey Liss", "John Siracusa"} <= set(show["co_hosts"])
    assert show["website"].startswith("https://") and show["owner"] == "Marco Arment"


async def test_real_electoral_commission_answer():
    groups = (await replayed("political_donations"))["entity"].metadata["donations"]
    assert all(g["register"].startswith("UK political donations") and g["name"].startswith("John") for g in groups)
    assert {g["count"] for g in groups} == {20, 21}
    assert all(g["currency"] == "GBP" and g["count"] >= 1 and g["total"] > 0 for g in groups)


async def test_real_gitlab_answers():
    found = (await replayed("code_hosts"))["found"]
    assert any(e.value == "https://gitlab.com/sytses" for e in found)
    assert any(e.type.value == "email" for e in found)  # an address the account's own commits are authored with


def test_keys_are_never_part_of_a_request():
    key = R.request_key("get", "https://api.example.org/v1/search?b=2&api_key=SECRET", {"a": "1", "token": "x"})
    assert key == "GET https://api.example.org/v1/search?a=1&b=2"


class Stream:
    def __init__(self, body: bytes):
        self.body, self.at = body, 0

    async def read(self, n: int = -1) -> bytes:
        end = len(self.body) if n < 0 else self.at + n
        chunk, self.at = self.body[self.at : end], min(end, len(self.body))
        return chunk

    async def iter_chunked(self, n: int):
        while chunk := await self.read(n):
            yield chunk


class Live(FakeResponse):
    def __init__(self, body: bytes):
        super().__init__(200, body, {"Content-Type": "application/rss+xml"})
        self.content = Stream(body)


class Ctx:
    def __init__(self, response: Any):
        self.response = response

    async def __aenter__(self) -> Any:
        return self.response

    async def __aexit__(self, *exc: Any) -> None:
        return None


class Http:
    def __init__(self, routes: dict[str, bytes]):
        self.routes = routes

    def request(self, method: str, url: str, **_: Any) -> Ctx:
        return Ctx(Live(self.routes[url]))


async def test_the_recorder_keeps_what_was_read_and_the_replay_gives_it_back():
    feed = b"<rss>" + b"x" * 100_000
    recorder = R.Recorder(Http({"https://feeds.example/show": feed, "https://api.example/x": b'{"ok": true}'}))
    async with recorder.get("https://feeds.example/show", headers={"X-Api-Key": "SECRET"}) as resp:
        head = await resp.content.read(1000)  # a source reading only the start of a feed
    async with recorder.get("https://api.example/x", params={"api_key": "SECRET", "q": "jane"}) as resp:
        assert await resp.json() == {"ok": True}
    first, second = recorder.exchanges
    assert base64.b64decode(first["body"]) == head == feed[:1000]  # what was read, not the whole feed
    assert second["key"] == "GET https://api.example/x?q=jane" and "SECRET" not in str(recorder.exchanges)
    replay = R.Replay(recorder.exchanges)
    async with replay.get("https://api.example/x", params={"api_key": "OTHER", "q": "jane"}) as resp:
        assert resp.status == 200 and await resp.json() == {"ok": True}
    async with replay.get("https://api.example/x", params={"q": "jane"}) as resp:
        assert resp.status == 404  # each answer is given once, as live
    async with replay.get("https://feeds.example/show") as resp:
        assert await resp.content.read(5) == b"<rss>"
    assert replay.missed == ["GET https://api.example/x?q=jane"]


def test_junk_is_not_a_recording(tmp_path):
    bad = tmp_path / "x.recording.json.gz"
    bad.write_bytes(b"not gzip")
    with pytest.raises(R.RecordingError):
        R.load(bad)
    with pytest.raises(R.RecordingError):
        R.module_class("no_such_source")
