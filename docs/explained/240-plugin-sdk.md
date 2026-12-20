# The plugin SDK: building your own collectors, safely

Argus has loaded third-party collectors (plugins) since early on: a Python package that names a collector class
in its `argus.modules` entry point, switched on by listing it in `ARGUS_PLUGINS`. Until 1.245.0 a plugin ran inside
the server, with everything the server has: every API key, the database, the network. Installing one meant trusting
its author as much as you trust Argus.

From 1.245.0 there is a proper SDK for writing plugins, and plugins run in a sandbox.

## What a plugin declares

Every plugin now carries a **manifest** on its collector class:

```python
from argus.sdk import Collector, Entity, EntityType, PluginManifest, Probe

class AcmeLookup(Collector):
    name = "acme_lookup"
    supported_entity_types = [EntityType.USERNAME]
    manifest = PluginManifest(
        version="1.2.0",
        hosts=("api.acme.example",),          # every host it may contact
        licence="MIT",
        personal_data=True,                    # it collects facts about people
        probe=Probe(EntityType.USERNAME, "example"),  # what its daily health check asks
    )
```

- **`hosts`** lists every host the plugin may contact, exactly (`api.acme.example`) or with its subdomains
  (`*.acme.example`). A collector that contacts the scanned target itself (an *active* one) adds `"<target>"`.
  Anything else is refused, including where a redirect leads: Argus follows redirects itself, one hop at a time,
  and checks each. IP addresses and over-broad patterns (`*`, `*.com`) aren't accepted.
- **`personal_data`** is shown to administrators next to the plugin, for records of processing.
- **`probe`** puts the plugin into the [daily source health checks](188-source-health.md), like the built-in
  sources: if the plugin stops finding a public record it should find, it shows as failing.
- **`sdk`** (default 1) is the plugin interface version it was built for. A plugin built for an SDK this Argus doesn't
  support is refused with a clear message instead of failing oddly.

A plugin without a manifest is refused at start-up, and listed as rejected (with the reason) in **Settings →
Plugins**. So are plugins that would open their own connections (`direct_connections`) or are active without
`"<target>"`.

## The sandbox

Each run of a plugin happens in a **separate process**:

- It starts with a **minimal environment**: no Argus settings or keys, a fresh empty working folder (removed
  afterwards). The only settings it receives are the ones it declares in `requires_settings`, handed over on its
  input, never on its command line.
- **Where the host allows, it has no network of its own** (a Linux network namespace with nothing in it). Every
  request goes back to Argus over its input and output, where it passes the manifest's host check and then the
  shared client's protections: rate limits, retries, egress routes, the private-address guard and quotas.
- It has **resource limits**: memory, CPU time, open files, no core dumps.
- Anything the plugin prints goes to a log, not into the conversation with Argus, so a stray `print` can't confuse
  it. If the plugin crashes, hangs past the scan's time limit or misbehaves (too many results, oversized messages),
  its process is killed and the run counts as failed, like any source that fails.
- While any sandboxed plugin is loaded, the server makes its own process **non-dumpable**, so a plugin running as the
  same user can't read the server's environment through `/proc` even on hosts without namespaces.

Plugins you wrote yourself, or have audited, can be trusted to run inside the server instead:
`ARGUS_PLUGINS_IN_PROCESS='["acme_lookup"]'`. The preflight check warns about each one, and Settings marks them
**in process**. Their requests still keep to their manifest's hosts.

`ARGUS_PLUGIN_NETWORK_ISOLATION` chooses what happens where the host gives processes no network namespace (common
in Docker with its default seccomp profile): `prefer` (the default) runs the plugin anyway, its requests through
Argus still checked, and logs a warning once; `require` refuses to run it. The preflight check says which applies.

## Writing one

```bash
argus --new-plugin acme_lookup
cd argus-acme-lookup && pip install -e ".[test]" && pytest
```

writes a working package: `pyproject.toml` with the entry point, a collector with its manifest, and a test that runs
on a **recorded answer**, so it passes without the network. To test against real answers, record them once:

```python
from argus.sdk import testing
recording = await testing.record(AcmeLookup, EntityType.USERNAME, "example")
testing.save(Path("tests/recordings/acme_lookup.recording.json.gz"), recording)
```

and replay them in tests as often as you like:

```python
result = await testing.replay(AcmeLookup, Path("tests/recordings/acme_lookup.recording.json.gz"))
assert result["missed"] == [] and testing.found_count(result) >= 1
```

Both run the collector with the same host check as Argus, so a request to a host the manifest doesn't name fails
the test, not production. Keys in query strings and headers are never written into a recording.
`testing.check(AcmeLookup)` fails if Argus would refuse to load the plugin, and says why.

The SDK's stable surface is what `argus.sdk` exports (`Collector`, `Entity`, `EntityType`, `Relation`,
`RelationType`, `ScanConfig`, `PluginManifest`, `Probe`, `TARGET`, `SDK_VERSION`) plus `argus.sdk.testing`.
Anything else in Argus may change between releases.

## For people upgrading

Existing plugins need a manifest before they load on 1.245.0: add `manifest = PluginManifest(version=...,
hosts=(...))` listing the hosts they contact. A plugin that reads settings Argus has but doesn't declare in
`requires_settings` won't see them in the sandbox; declare them. Built-in collectors are unaffected.

The full threat model is in [security review 245](../security-reviews/245-plugin-sdk.md).
