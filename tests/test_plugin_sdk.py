"""1.245.0 plugin SDK: manifests, the egress guard, the sandbox, health probes, testing helpers and the scaffold."""

import asyncio
import json
import socket
import sys
from pathlib import Path

import pytest

import argus
from argus.core.models import Entity, EntityType, ScanConfig
from argus.core.runctx import ModuleRunReport, current_run
from argus.core.settings import get_settings
from argus.modules import plugins as plugin_loader
from argus.sdk import TARGET, Collector, PluginManifest, Probe
from argus.sdk import testing as sdk_testing
from argus.sdk.egress import MAX_REDIRECTS, GuardedHttp, PluginEgressRefused, guard_for
from argus.sdk.manifest import HostRules, target_host, validate
from argus.sdk.sandbox import SandboxError, network_isolation_available, run_in_sandbox, sandboxed
from argus.sdk.scaffold import ScaffoldError, files
from argus.sdk.scaffold import write as scaffold_write
from tests import sdk_plugins


# ------------------------------------------------------------------ a stand-in for the shared client
class FakeResponse:
    def __init__(self, status=200, body=b"{}", headers=None, url=""):
        self.status, self._body, self.headers, self.url = status, body, dict(headers or {}), url
        from argus.intel.source_recordings import ReplayContent

        self.content = ReplayContent(body)

    async def read(self):
        return self._body

    async def json(self, **_):
        return json.loads(self._body)

    def release(self):
        pass


class FakeHttp:
    """Answers from ``routes`` (url -> FakeResponse); records every request and every context exit."""

    def __init__(self, routes):
        self.routes, self.calls, self.exits = routes, [], 0

    def request(self, method, url, **kwargs):
        fake = self

        class Ctx:
            async def __aenter__(self):
                fake.calls.append((method, url, kwargs))
                return fake.routes.get(url) or FakeResponse(404, b"{}")

            async def __aexit__(self, *exc):
                fake.exits += 1

        return Ctx()

    def get(self, url, **kwargs):
        return self.request("GET", url, **kwargs)


def guarded(routes, hosts=("api.example.com",), target=None):
    http = FakeHttp(routes)
    return http, GuardedHttp(http, HostRules(hosts, target), "test_plugin")


@pytest.fixture
def run_report():
    report = ModuleRunReport(module="test_plugin", entity="x")
    token = current_run.set(report)
    yield report
    current_run.reset(token)


# ------------------------------------------------------------------ manifests
def test_a_good_manifest_passes():
    assert validate(sdk_plugins.MANIFEST) is None
    summary = sdk_plugins.MANIFEST.summary()
    assert summary["hosts"] == ("api.example.com",) and summary["probe"] == {"type": "username", "value": "example"}


@pytest.mark.parametrize(
    "manifest,problem",
    [
        (None, "declares no manifest"),
        (PluginManifest(version="1.0.0", hosts=(), sdk=2), "SDK 2"),
        (PluginManifest(version="one", hosts=()), "invalid plugin version"),
        (PluginManifest(version="1.0.0", hosts=["api.example.com"]), "tuple"),  # type: ignore[arg-type]
        (PluginManifest(version="1.0.0", hosts=("API.example.com",)), "lower-case"),
        (PluginManifest(version="1.0.0", hosts=("203.0.113.7",)), "IP address"),
        (PluginManifest(version="1.0.0", hosts=("*",)), "too broad"),
        (PluginManifest(version="1.0.0", hosts=("*.com",)), "too broad"),
        (PluginManifest(version="1.0.0", hosts=("exa mple.com",)), "invalid host"),
        (PluginManifest(version="1.0.0", hosts=("localhost",)), "invalid host"),
        (PluginManifest(version="1.0.0", hosts=(), probe="username:x"), "probe"),  # type: ignore[arg-type]
    ],
)
def test_bad_manifests_are_refused(manifest, problem):
    assert problem in (validate(manifest) or "")


def test_the_loader_refuses_what_a_manifest_does_not_cover():
    class NoManifest(sdk_plugins.Base):
        name = "sdk_no_manifest"
        manifest = None

    class ActiveWithoutTarget(sdk_plugins.Base):
        name = "sdk_active"
        active = True

    class OwnSockets(sdk_plugins.Base):
        name = "sdk_sockets"
        direct_connections = True

    class ActiveWithTarget(ActiveWithoutTarget):
        name = "sdk_active_ok"
        manifest = PluginManifest(version="1.0.0", hosts=(TARGET,))

    assert "declares no manifest" in plugin_loader._validate(NoManifest, set())
    assert "<target>" in plugin_loader._validate(ActiveWithoutTarget, set())
    assert "direct_connections" in plugin_loader._validate(OwnSockets, set())
    assert plugin_loader._validate(ActiveWithTarget, set()) is None


@pytest.mark.parametrize(
    "hosts,target,host,allowed",
    [
        (("api.example.com",), None, "api.example.com", True),
        (("api.example.com",), None, "API.Example.com.", True),
        (("api.example.com",), None, "example.com", False),
        (("api.example.com",), None, "api.example.com.evil.test", False),
        (("*.example.com",), None, "a.b.example.com", True),
        (("*.example.com",), None, "example.com", False),
        (("*.example.com",), None, "evilexample.com", False),
        ((TARGET,), "acme.test", "acme.test", True),
        ((TARGET,), "acme.test", "www.acme.test", True),
        ((TARGET,), "acme.test", "notacme.test", False),
        (("api.example.com",), "acme.test", "acme.test", False),  # no <target>: the target isn't allowed
        (("api.example.com",), None, None, False),
    ],
)
def test_host_rules(hosts, target, host, allowed):
    assert HostRules(hosts, target).allows(host) is allowed


@pytest.mark.parametrize(
    "value,host",
    [("acme.test", "acme.test"), ("https://www.acme.test:8443/x", "www.acme.test"), ("ada@acme.test", "acme.test"),
     ("Acme.Test/path", "acme.test")],
)  # fmt: skip
def test_target_host(value, host):
    assert target_host(value) == host


# ------------------------------------------------------------------ the egress guard
async def test_declared_hosts_pass_and_others_are_refused(run_report):
    http, guard = guarded({"https://api.example.com/x": FakeResponse(200, b'{"ok": 1}')})
    async with guard.get("https://api.example.com/x") as resp:
        assert await resp.json() == {"ok": 1}
    with pytest.raises(PluginEgressRefused, match=r"elsewhere\.test"):
        async with guard.get("https://elsewhere.test/"):
            pass
    assert guard.refused == ["elsewhere.test"] and len(http.calls) == 1 and http.exits == 1
    assert run_report.source_errors == 1 and "elsewhere.test" in run_report.errors[0]
    assert all(kw.get("allow_redirects") is False for _, _, kw in http.calls)


async def test_a_redirect_cannot_leave_the_declared_hosts(run_report):
    http, guard = guarded({
        "https://api.example.com/go": FakeResponse(302, headers={"Location": "https://metadata.internal.test/k"}),
    })  # fmt: skip
    with pytest.raises(PluginEgressRefused, match=r"metadata\.internal\.test"):
        async with guard.get("https://api.example.com/go"):
            pass
    assert [u for _, u, _ in http.calls] == ["https://api.example.com/go"] and http.exits == 1


async def test_redirects_within_the_declared_hosts_are_followed():
    http, guard = guarded({
        "https://api.example.com/form": FakeResponse(303, headers={"Location": "/done"}),
        "https://api.example.com/done": FakeResponse(200, b'"done"'),
    })  # fmt: skip
    async with guard.request("POST", "https://api.example.com/form", json={"a": 1}) as resp:
        assert await resp.json() == "done"
    assert [(m, u) for m, u, _ in http.calls] == [("POST", "https://api.example.com/form"),
                                                  ("GET", "https://api.example.com/done")]  # fmt: skip
    assert "json" not in http.calls[1][2]  # a 303 turns the POST into a GET without its body
    assert http.exits == 2


async def test_a_redirect_is_returned_when_not_followed():
    _, guard = guarded({"https://api.example.com/go": FakeResponse(302, headers={"Location": "https://x.test/"})})
    async with guard.get("https://api.example.com/go", allow_redirects=False) as resp:
        assert resp.status == 302


async def test_redirect_loops_end():
    loop = FakeResponse(302, headers={"Location": "https://api.example.com/loop"})
    http, guard = guarded({"https://api.example.com/loop": loop})
    with pytest.raises(PluginEgressRefused, match="redirects"):
        async with guard.get("https://api.example.com/loop"):
            pass
    assert len(http.calls) == MAX_REDIRECTS + 1


def test_only_plugins_get_a_guarded_client():
    entity = Entity.create(EntityType.DOMAIN, "acme.test")
    http = FakeHttp({})

    class Builtin(Collector):
        name = "builtin_like"

        async def run(self, entity, session, config):
            yield entity

    class Plugin(sdk_plugins.Fetcher):
        origin = "plugin:tests.sdk_plugins:Fetcher"

    assert guard_for(Builtin(), entity, http) is http
    wrapped = guard_for(Plugin(), entity, http)
    assert isinstance(wrapped, GuardedHttp) and guard_for(Plugin(), entity, wrapped) is wrapped


# ------------------------------------------------------------------ the sandbox
def _plugin_routes():
    return {
        "https://api.example.com/v1/user": FakeResponse(200, b'{"name": "Ada", "url": "https://example.com/u/ada"}')
    }


async def _sandbox(cls, value="ada", http=None):
    entity = Entity.create(EntityType.USERNAME, value)
    http = http if http is not None else FakeHttp(_plugin_routes())
    guard = GuardedHttp(http, HostRules(cls.manifest.hosts), cls.name)
    config = ScanConfig(target=value, target_type=EntityType.USERNAME)
    items = [i async for i in run_in_sandbox(cls, f"tests.sdk_plugins:{cls.__name__}", entity, guard, config)]
    return entity, items, http


async def test_the_sandbox_gets_no_keys_only_declared_settings(monkeypatch):
    monkeypatch.setenv("ARGUS_SHODAN_API_KEY", "declared-key-123")
    monkeypatch.setenv("ARGUS_ENCRYPTION_KEY", "server-secret-" + "k" * 32)
    monkeypatch.setenv("ARGUS_DATABASE_URL", "postgresql+asyncpg://argus:pw@db/argus")
    get_settings.cache_clear()
    try:
        _, items, _ = await _sandbox(sdk_plugins.Environment)
    finally:
        get_settings.cache_clear()
    meta = items[0].metadata
    assert meta["argus_env"] == ["ARGUS_SHODAN_API_KEY"] and meta["shodan"] == "declared-key-123"
    assert meta["cwd"].startswith(meta["home"]) and "argus-plugin-" in meta["home"]
    assert not await asyncio.to_thread(Path(meta["home"]).exists)  # its working folder is removed afterwards


async def test_the_sandbox_asks_argus_for_every_request_and_syncs_what_it_added(run_report):
    entity, items, http = await _sandbox(sdk_plugins.Fetcher)
    assert [i.value for i in items] == ["https://example.com/u/ada"]
    assert items[0].metadata["elsewhere"] == "ClientConnectionError"  # refused by the guard, in Argus
    assert [(m, u) for m, u, _ in http.calls] == [("GET", "https://api.example.com/v1/user")]
    assert http.calls[0][2]["params"] == [("q", "ada")]
    assert entity.metadata["records"] == [{"name": "Ada"}]
    assert any("elsewhere.example.org" in e for e in run_report.errors)


async def test_a_crash_in_the_plugin_is_its_runs_failure():
    with pytest.raises(SandboxError, match="the plugin broke"):
        await _sandbox(sdk_plugins.Crashes)
    with pytest.raises(SandboxError, match="ended unexpectedly"):
        await _sandbox(sdk_plugins.Exits)


def _alive(pid: int) -> bool:
    try:
        state = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[0]
    except (OSError, IndexError):
        return False
    return state != "Z"


async def test_a_cancelled_run_kills_the_plugins_process():
    entity = Entity.create(EntityType.USERNAME, "ada")
    cls = sdk_plugins.Hangs
    run = run_in_sandbox(cls, "tests.sdk_plugins:Hangs", entity, FakeHttp({}),
                         ScanConfig(target="ada", target_type=EntityType.USERNAME))  # fmt: skip
    first = await asyncio.wait_for(anext(run), 30)
    pid = int(first.value)
    assert _alive(pid)
    with pytest.raises(TimeoutError):
        await asyncio.wait_for(anext(run), 0.5)
    await run.aclose()
    for _ in range(50):
        if not _alive(pid):
            break
        await asyncio.sleep(0.1)
    assert not _alive(pid)


async def test_the_plugins_own_sockets_reach_nothing_where_the_host_allows():
    if not network_isolation_available():
        pytest.skip("this host gives processes no network namespace (the preflight check warns about it)")
    server = socket.create_server(("127.0.0.1", 0))
    port = server.getsockname()[1]
    try:
        _, items, _ = await _sandbox(sdk_plugins.Socket, value=str(port))
    finally:
        server.close()
    assert items[0].metadata["outcome"] != "connected"


async def test_require_refuses_to_run_without_a_namespace(monkeypatch):
    monkeypatch.setenv("ARGUS_PLUGIN_NETWORK_ISOLATION", "require")
    get_settings.cache_clear()
    try:
        if network_isolation_available():
            _, items, _ = await _sandbox(sdk_plugins.Fetcher)  # the child isolates itself: it runs
            assert items
        else:
            with pytest.raises(SandboxError, match="no network namespace"):
                await _sandbox(sdk_plugins.Fetcher)
    finally:
        get_settings.cache_clear()


def test_the_server_hides_its_environment_from_plugins():
    import subprocess

    code = (
        "import ctypes; from argus.sdk.sandbox import protect_server; "
        "print(protect_server(), ctypes.CDLL(None).prctl(3, 0, 0, 0, 0))"
    )  # PR_GET_DUMPABLE
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=60, check=True)  # noqa: S603
    assert out.stdout.split() == ["True", "0"]


def test_the_child_finds_argus_when_it_runs_from_a_checkout(tmp_path):
    """CI runs from the source tree, not an installed package: ``-I`` drops the working directory from the path, so
    the child must be told where Argus lives. ``-S`` turns off site-packages (and an editable install's finder) to
    reproduce that here."""
    import subprocess

    from argus.sdk.sandbox import _python

    argv = _python("import importlib.util; print(importlib.util.find_spec('argus').origin)")  # imports nothing
    argv.insert(2, "-S")
    out = subprocess.run(argv, capture_output=True, text=True, timeout=60, check=True, cwd=tmp_path,  # noqa: S603
                         env={"PATH": "/usr/bin:/bin"})  # fmt: skip
    assert out.stdout.strip() == str(Path(argus.__file__).resolve())


def test_the_stand_in_carries_the_plugins_declarations():
    stand_in = sandboxed(sdk_plugins.Environment, "tests.sdk_plugins:Environment")
    assert stand_in.name == "sdk_environment" and stand_in.manifest is sdk_plugins.MANIFEST
    assert stand_in.requires_settings == ("shodan_api_key",) and stand_in.sandboxed


# ------------------------------------------------------------------ daily health checks
def test_plugins_with_a_probe_join_the_daily_checks(monkeypatch):
    import argus.modules
    from argus.intel.source_health import PROBES, SourceHealth, plugin_probes

    class Plugin(sdk_plugins.Fetcher):
        origin = "plugin:tests.sdk_plugins:Fetcher"

    class NoProbe(sdk_plugins.Fetcher):
        name = "sdk_no_probe"
        origin = "plugin:tests.sdk_plugins:NoProbe"
        manifest = PluginManifest(version="1.0.0", hosts=("api.example.com",))

    monkeypatch.setattr(argus.modules, "ALL_MODULE_CLASSES", [*argus.modules.ALL_MODULE_CLASSES, Plugin, NoProbe])
    assert plugin_probes() == {"sdk_fetcher": sdk_plugins.MANIFEST.probe}
    probes = SourceHealth(None).probes
    assert probes["sdk_fetcher"] == Probe(EntityType.USERNAME, "example") and set(PROBES) <= set(probes)


async def test_a_plugins_health_check_keeps_to_its_manifest():
    from argus.intel.source_health import check_source

    class Plugin(Collector):
        name = "sdk_strays"
        supported_entity_types = [EntityType.USERNAME]
        origin = "plugin:tests:Plugin"
        manifest = sdk_plugins.MANIFEST

        async def run(self, entity, session, config):
            async with session.get("https://tracker.example.net/"):
                pass
            yield entity

    http = FakeHttp({})
    result = await check_source(Plugin, sdk_plugins.MANIFEST.probe, http)
    assert result["status"] == "failing" and "tracker.example.net" in result["detail"] and http.calls == []


# ------------------------------------------------------------------ testing helpers
async def test_record_then_replay_offline():
    http = FakeHttp(_plugin_routes())
    recording = await sdk_testing.record(sdk_plugins.Fetcher, EntityType.USERNAME, "ada", http)
    assert recording["found_then"] == 2 and len(recording["exchanges"]) == 1  # a URL and a record
    result = await sdk_testing.replay(sdk_plugins.Fetcher, recording)
    assert result["missed"] == [] and [e.value for e in result["found"]] == ["https://example.com/u/ada"]
    assert sdk_testing.found_count(result) == 2 and result["refused"] == ["elsewhere.example.org"]


async def test_replay_refuses_hosts_the_manifest_does_not_name(tmp_path):
    class Strays(sdk_plugins.Base):
        name = "sdk_strays"

        async def run(self, entity, session, config):
            async with session.get("https://tracker.example.net/"):
                pass
            yield entity

    path = tmp_path / "r.json.gz"
    sdk_testing.save(path, {"module": "sdk_strays", "type": "username", "value": "x", "exchanges": []})
    with pytest.raises(PluginEgressRefused):
        await sdk_testing.replay(Strays, path)


def test_check_says_why_argus_would_refuse():
    sdk_testing.check(sdk_plugins.Fetcher)

    class Shadows(sdk_plugins.Fetcher):
        name = "dns_recon"

    with pytest.raises(AssertionError, match="shadow a built-in"):
        sdk_testing.check(Shadows)


# ------------------------------------------------------------------ the scaffold
async def test_the_scaffold_is_a_working_plugin(tmp_path, monkeypatch):
    written = scaffold_write("acme_lookup", tmp_path / "argus-acme-lookup")
    root = tmp_path / "argus-acme-lookup"
    assert {p.relative_to(root).as_posix() for p in written} >= {
        "pyproject.toml", "src/argus_acme_lookup/__init__.py", "tests/test_acme_lookup.py",
        "tests/recordings/acme_lookup.recording.json.gz"}  # fmt: skip
    pyproject = (root / "pyproject.toml").read_text()
    assert 'acme_lookup = "argus_acme_lookup:AcmeLookupCollector"' in pyproject
    monkeypatch.syspath_prepend(str(root / "src"))
    from argus_acme_lookup import AcmeLookupCollector

    sdk_testing.check(AcmeLookupCollector)
    result = await sdk_testing.replay(AcmeLookupCollector, root / "tests/recordings/acme_lookup.recording.json.gz")
    assert result["missed"] == [] and [e.value for e in result["found"]] == ["https://example.com/u/example"]
    sys.modules.pop("argus_acme_lookup", None)


def test_the_scaffold_checks_its_name_and_folder(tmp_path):
    with pytest.raises(ScaffoldError, match="not a plugin name"):
        files("Bad-Name")
    (tmp_path / "taken").mkdir()
    (tmp_path / "taken" / "x").write_text("")
    with pytest.raises(ScaffoldError, match="already has files"):
        scaffold_write("acme_lookup", tmp_path / "taken")


def test_new_plugin_from_the_command_line(tmp_path):
    from argus.cli.console import new_plugin_cli

    assert new_plugin_cli("acme_cli", str(tmp_path / "p")) == 0
    assert (tmp_path / "p" / "src" / "argus_acme_cli" / "__init__.py").exists()
    assert new_plugin_cli("acme_cli", str(tmp_path / "p")) == 1


# ------------------------------------------------------------------ preflight
def test_preflight_names_plugins_trusted_in_process(monkeypatch):
    from argus.core import preflight
    from argus.sdk import sandbox
    from tests.test_preflight import codes
    from tests.test_preflight import settings as prod

    env = {"FORWARDED_ALLOW_IPS": "10.0.0.0/8"}
    monkeypatch.setattr(sandbox, "network_isolation_available", lambda: True)
    assert preflight.check(prod(plugins=["acme"]), env=env) == []
    assert codes(preflight.check(prod(plugins=["acme"], plugins_in_process=["acme"]), env=env)) == {
        "plugins_in_process"
    }
    assert preflight.check(prod(plugins_in_process=["acme"]), env=env) == []  # not loaded: nothing runs in process
    monkeypatch.setattr(sandbox, "network_isolation_available", lambda: False)
    assert codes(preflight.check(prod(plugins=["acme"]), env=env), "warning") == {"plugin_network"}
    found = preflight.check(prod(plugins=["acme"], plugin_network_isolation="require"), env=env)
    assert codes(found, "error") == {"plugin_network"}
