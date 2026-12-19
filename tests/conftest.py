"""Shared fixtures: an isolated database and an authenticated API client per test.

Set ``ARGUS_TEST_DATABASE_URL`` (e.g. ``postgresql+asyncpg://argus:argus@localhost/argus_test``)
to run the whole suite against PostgreSQL instead of SQLite; the schema is wiped before each test.
"""

import asyncio
import os

import pytest
from fastapi.testclient import TestClient

from argus.api import server
from argus.core.settings import get_settings

ADMIN_KEY = "argus_test-admin-key-0123456789abcdefghijklmnopqrstu"
PG_URL = os.environ.get("ARGUS_TEST_DATABASE_URL")


def database_url(tmp_path, name: str) -> str:
    return PG_URL or f"sqlite+aiosqlite:///{tmp_path / name}"


@pytest.fixture(autouse=True)
def _no_field_keys_left_over():
    """Field keys live in the process (1.243.0): a test that turns field encryption on mustn't leave it on."""
    yield
    from argus.security import keyring

    keyring.reset()


@pytest.fixture(autouse=True)
def _no_live_username_catalog(monkeypatch):
    """Tests never download the community username catalog unless they opt in."""
    from argus.intel import sanctions
    from argus.modules.identity import catalog, maigret_catalog

    monkeypatch.setenv("ARGUS_USERNAME_CATALOG_URL", "")
    monkeypatch.setenv("ARGUS_USERNAME_CATALOG_EXTRA_URL", "")
    monkeypatch.setenv("ARGUS_SANCTIONS_SDN_URL", "")  # nor the sanctions lists
    monkeypatch.setenv("ARGUS_UK_SANCTIONS_URL", "")
    monkeypatch.setenv("ARGUS_UN_SANCTIONS_URL", "")
    for name in ("EU", "CANADA", "SWISS", "AUSTRALIA"):
        monkeypatch.setenv(f"ARGUS_{name}_SANCTIONS_URL", "")
    # "Run now" cooldowns would stop tests that run a watch several times; tests of the cooldown set it.
    monkeypatch.setenv("ARGUS_WATCH_RUN_COOLDOWN_SECONDS", "0")
    # Searches are spaced out to keep within the search plan's rate; tests of the spacing set it to 1.
    monkeypatch.setenv("ARGUS_WEB_SEARCH_PER_SECOND", "50")
    # AI is opt-in per workspace (1.229.0); tests use it unless they test the opt-in, which set it to off.
    monkeypatch.setenv("ARGUS_AI_DEFAULT", "on")
    get_settings.cache_clear()
    catalog.reset()
    maigret_catalog.reset()
    from argus.intel import watchlists
    from argus.security.ratelimit import reset_all

    reset_all()  # rate limiters are per process: each test starts with none of the others' requests

    sanctions.reset()
    watchlists.reset()
    yield
    catalog.reset()
    maigret_catalog.reset()
    sanctions.reset()
    watchlists.reset()
    get_settings.cache_clear()


@pytest.fixture(autouse=True)
def _fresh_postgres_schema() -> None:
    """With a PostgreSQL test database, start every test from an empty schema."""
    if PG_URL:
        from sqlalchemy import text
        from sqlalchemy.ext.asyncio import create_async_engine
        from sqlalchemy.pool import NullPool

        async def wipe():
            engine = create_async_engine(PG_URL, poolclass=NullPool)
            async with engine.begin() as conn:
                await conn.execute(text("DROP SCHEMA public CASCADE"))
                await conn.execute(text("CREATE SCHEMA public"))
            await engine.dispose()

        asyncio.run(wipe())


@pytest.fixture
def make_client(tmp_path, monkeypatch):
    """Factory so tests can tweak settings (env vars) before the app starts."""
    clients = []

    def _make(**env):
        monkeypatch.setenv("ARGUS_DATABASE_URL", database_url(tmp_path, "api.db"))
        monkeypatch.setenv("ARGUS_BOOTSTRAP_ADMIN_KEY", ADMIN_KEY)
        # Tests never reach live breach sources unless they opt in.
        monkeypatch.setenv("ARGUS_EXPOSURE_MONITORING_ENABLED", "false")
        for k, v in env.items():
            monkeypatch.setenv(f"ARGUS_{k.upper()}", str(v))
        get_settings.cache_clear()
        cm = TestClient(server.app)
        c = cm.__enter__()
        c.headers["Authorization"] = f"Bearer {ADMIN_KEY}"
        clients.append(cm)
        return c

    yield _make
    for cm in clients:
        cm.__exit__(None, None, None)
    server.INVESTIGATIONS.clear()
    server.SCAN_TASKS.clear()
    get_settings.cache_clear()


@pytest.fixture
def client(make_client):
    return make_client()


@pytest.fixture(autouse=True)
def _no_live_captures_of_confirmed_accounts(monkeypatch):
    """Confirming a person's account captures its page; tests never fetch real sites (a test that wants
    the capture replaces this with its own fake)."""
    from argus.api import subject_routes
    from argus.evidence.capture import CaptureError

    async def no_capture(url, settings, route=None):
        raise CaptureError("Captures are switched off in tests")

    monkeypatch.setattr(subject_routes, "capture_url", no_capture)
