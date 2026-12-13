"""1.187.0: GitLab, Codeberg and Bitbucket accounts, the addresses their commits use, and their time zone."""

from __future__ import annotations

from argus.core.models import Entity, EntityType, ScanConfig
from argus.intel import subjects as S
from argus.modules.identity.code_hosts import CodeHostsModule, is_holder, offset_of, summarise
from tests.test_modules_offline import FakeResponse, FakeSession


def test_offsets_and_holder():
    assert offset_of("2023-01-03T21:14:05.000+01:00") == "+01:00"
    assert offset_of("2023-01-03T21:14:05+0530") == "+05:30"
    assert offset_of("2023-01-03T21:14:05Z") is None
    assert is_holder("jdoe", "Jane Doe", "Jane Doe", "jane@home.example")
    assert is_holder("jdoe", "", "someone", "jdoe@home.example")
    assert not is_holder("jdoe", "Jane Doe", "Raj Patel", "raj@example.org")  # a contributor
    assert not is_holder("jdoe", "Jane Doe", "renovate[bot]", "bot@renovateapp.com")


def test_summary_keeps_the_holder_only():
    commits = [("Jane Doe", "jane@home.example", "2024-01-01T10:00:00+01:00"),
               ("Jane Doe", "jane@home.example", "2024-01-02T10:00:00+01:00"),
               ("Jane Doe", "123+jdoe@users.noreply.gitlab.com", "2024-01-03T10:00:00+00:00"),
               ("Raj Patel", "raj@example.org", "2024-01-04T10:00:00-05:00")]  # fmt: skip
    s = summarise("jdoe", "Jane Doe", commits)
    assert s["emails"] == [("jane@home.example", 2)] and s["names"] == ["Jane Doe"]
    assert s["timezone"]["usual_offset"] == "+01:00" and s["timezone"]["commits"] == 3


GITLAB = {
    r"gitlab\.com/api/v4/users/7/projects": FakeResponse(200, [{"id": 70}, {"id": 71, "forked_from_project": {"id": 1}}]),
    r"gitlab\.com/api/v4/projects/70/repository/commits": FakeResponse(200, [
        {"author_name": "Jane Doe", "author_email": "jane@home.example", "authored_date": "2024-01-01T10:00:00.000+01:00"}]),
    r"gitlab\.com/api/v4/users/7$": FakeResponse(200, {"location": "Leeds", "public_email": "", "created_at": "2015-02-03T00:00:00Z"}),
    r"gitlab\.com/api/v4/users$": FakeResponse(200, [{"id": 7, "name": "Jane Doe", "web_url": "https://gitlab.com/jdoe"}]),
    r"codeberg\.org/api/v1/users/jdoe/repos": FakeResponse(200, [{"full_name": "jdoe/notes", "fork": False}]),
    r"codeberg\.org/api/v1/repos/jdoe/notes/commits": FakeResponse(200, [
        {"commit": {"author": {"name": "Jane Doe", "email": "jd@codeberg.example", "date": "2024-02-02T09:00:00+01:00"}}}]),
    r"codeberg\.org/api/v1/users/jdoe$": FakeResponse(200, {"full_name": "Jane Doe", "email": "", "location": "Leeds, UK"}),
}  # fmt: skip


class ParamSession(FakeSession):
    def get(self, url, params=None, **kw):
        return super().get(url, **kw)


async def test_module_yields_accounts_and_addresses():
    user = Entity.create(EntityType.USERNAME, "jdoe", depth=0)
    assert CodeHostsModule().can_handle(user)
    session = ParamSession(GITLAB)  # Bitbucket answers 404: no workspace
    items = [x async for x in CodeHostsModule().run(user, session, ScanConfig(target="jdoe", target_type=user.type))]
    entities = [x for x in items if isinstance(x, Entity)]
    accounts = {e.value: e for e in entities if e.type == EntityType.SOCIAL_PROFILE}
    assert set(accounts) == {"https://gitlab.com/jdoe", "https://codeberg.org/jdoe"}
    assert accounts["https://gitlab.com/jdoe"].metadata["profile"]["location"] == "Leeds"
    assert accounts["https://codeberg.org/jdoe"].metadata["timezone"]["usual_offset"] == "+01:00"
    emails = {e.value: e.metadata["host"] for e in entities if e.type == EntityType.EMAIL}
    assert emails == {"jane@home.example": "GitLab", "jd@codeberg.example": "Codeberg"}
    assert not any("/projects/71/" in u for u in session.requested)  # forks are not read
    assert "code_hosts" in S.SEARCHES["username"]["modules"]
