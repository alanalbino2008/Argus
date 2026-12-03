"""Every data source is set up from the owner console (1.145.0): the breach provider, the dark-web index and
paste monitor addresses, the SEC EDGAR contact and the evidence timestamp authority, applied live."""

from __future__ import annotations

from argus.intel.darkweb import DarkWebSources
from argus.modules.corporate.registers import SecEdgarModule
from tests.test_billing import fake_stripe  # noqa: F401
from tests.test_owner_console import clock, console, set_up  # noqa: F401

NEW = ["breach_provider", "breach_provider_url", "darkweb_index_url", "paste_monitor_url", "sec_user_agent",
       "evidence_timestamp_url"]  # fmt: skip


def test_the_sources_section_has_them(console, clock):  # noqa: F811
    set_up(console, clock)
    rows = {r["name"]: r for r in console.get("/api/owner/console/config").json()["settings"]}
    for name in NEW:
        assert rows[name]["section"] == "sources", name
    breach = rows["breach_provider"]
    assert breach["kind"] == "choice" and breach["value"] == "none"
    assert breach["labels"]["hibp"] == "Have I Been Pwned"
    assert rows["darkweb_index_url"]["kind"] == "url"


def test_they_apply_at_once(console, clock):  # noqa: F811
    set_up(console, clock)
    settings = console.app.state.settings
    assert not SecEdgarModule.is_configured()
    saved = console.put("/api/owner/console/config", json={"values": {
        "breach_provider": "custom", "breach_provider_url": "https://breach.example.com/search",
        "breach_provider_api_key": "breach-key-123456", "darkweb_index_url": "https://ahmia.example.com",
        "paste_monitor_url": "https://paste.example.com/", "sec_user_agent": "Example Ltd security@example.com",
        "evidence_timestamp_url": "https://freetsa.org/tsr"}})  # fmt: skip
    assert saved.status_code == 200, saved.text
    assert settings.breach_provider == "custom" and settings.breach_provider_url == "https://breach.example.com/search"
    sources = DarkWebSources(settings)
    assert sources.capabilities()["darkweb_index"] and sources.capabilities()["paste_monitor"]
    assert SecEdgarModule.is_configured()  # scans pick it up from the next one
    assert settings.evidence_timestamp_url == "https://freetsa.org/tsr"
    assert console.put("/api/owner/console/config", json={"values": {"sec_user_agent": None}}).status_code == 200
    assert not SecEdgarModule.is_configured()  # cleared: back to the deployment's (none)


def test_bad_values_are_caught(console, clock):  # noqa: F811
    set_up(console, clock)
    for name, value in [("breach_provider", "someone"), ("darkweb_index_url", "ahmia.example.com"),
                        ("paste_monitor_url", "javascript:alert(1)"), ("evidence_timestamp_url", "ftp://tsa.example"),
                        ("sec_user_agent", "no email here")]:  # fmt: skip
        r = console.put("/api/owner/console/config", json={"values": {name: value}})
        assert r.status_code == 422, (name, r.text)


def test_the_app_files_are_revalidated_on_every_load(make_client):
    """After an upgrade a browser must never pair the new page with old scripts (1.145.1)."""
    c = make_client()
    for path in ("/static/js/main.js", "/static/styles.css", "/static/js/api.js"):
        r = c.get(path)
        assert r.status_code == 200 and r.headers["cache-control"] == "no-cache", path
        again = c.get(path, headers={"If-None-Match": r.headers["etag"]})
        assert again.status_code == 304 and again.headers["cache-control"] == "no-cache", path
    assert c.get("/").headers["cache-control"] == "no-cache"
