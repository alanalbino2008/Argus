"""``argus --new-plugin NAME``: a working plugin package to start from.

It writes a package with an entry point, a collector that declares its manifest, and a test that runs on a recorded
answer, so ``pip install -e ".[test]" && pytest`` passes before the author changes a line.
"""

from __future__ import annotations

import base64
import gzip
import json
import re
from pathlib import Path

from argus import __version__
from argus.intel.source_recordings import request_key

NAME = re.compile(r"^[a-z][a-z0-9_]{2,47}$")
EXAMPLE_URL = "https://api.example.com/v1/lookup"


class ScaffoldError(ValueError):
    pass


def _class_name(name: str) -> str:
    return "".join(part.capitalize() for part in name.split("_")) + "Collector"


def files(name: str) -> dict[str, str]:
    """The package's files, by path relative to its folder."""
    if not NAME.match(name):
        raise ScaffoldError(f"{name!r} is not a plugin name (lower-case letters, digits and _, 3 to 48 characters)")
    package, cls, dist = f"argus_{name}", _class_name(name), f"argus-{name.replace('_', '-')}"
    major_minor = ".".join(__version__.split(".")[:2])
    return {
        "pyproject.toml": f'''[build-system]
requires = ["setuptools>=69"]
build-backend = "setuptools.build_meta"

[project]
name = "{dist}"
version = "0.1.0"
description = "An Argus collector"
requires-python = ">=3.12"
license = "MIT"
dependencies = ["argus-osint>={major_minor}"]

[project.optional-dependencies]
test = ["pytest>=8.0.0", "pytest-asyncio>=0.23.0"]

[tool.pytest.ini_options]
asyncio_mode = "auto"

[project.entry-points."argus.modules"]
{name} = "{package}:{cls}"

[tool.setuptools.package-data]
{package} = ["py.typed"]
''',
        f"src/{package}/__init__.py": f'''"""{cls}: an Argus collector. Replace the example with your service."""

from argus.sdk import Collector, Entity, EntityType, PluginManifest, Probe

LOOKUP_URL = "{EXAMPLE_URL}"


class {cls}(Collector):
    name = "{name}"
    description = "Looks a username up on example.com"
    supported_entity_types = [EntityType.USERNAME]
    attack_techniques = ("T1593.001",)  # search social media (see argus/intel/attack.py for the list)
    manifest = PluginManifest(
        version="0.1.0",
        hosts=("api.example.com",),  # every host this collector contacts; any other is refused
        licence="MIT",
        personal_data=True,  # it collects facts about people
        probe=Probe(EntityType.USERNAME, "example"),  # a public record the daily health check should find
    )

    async def run(self, entity, session, config):
        async with session.get(LOOKUP_URL, params={{"user": entity.value}}) as resp:
            if resp.status != 200:
                return
            data = await resp.json()
        for profile in data.get("profiles", []):
            yield Entity.create(EntityType.URL, str(profile["url"]), depth=entity.depth + 1,
                                source_module=self.name, metadata={{"platform": "example.com"}})
''',
        f"src/{package}/py.typed": "",
        f"tests/test_{name}.py": f'''"""Runs the collector on a recorded answer: no network. Record a real one with argus.sdk.testing.record."""

from pathlib import Path

from argus.sdk import testing
from {package} import {cls}

RECORDING = Path(__file__).parent / "recordings" / "{name}.recording.json.gz"


def test_argus_would_load_it():
    testing.check({cls})


async def test_finds_the_profile_it_found_when_recorded():
    result = await testing.replay({cls}, RECORDING)
    assert result["missed"] == [] and result["refused"] == []
    assert [e.value for e in result["found"]] == ["https://example.com/u/example"]
''',
        "README.md": f'''# {dist}

An Argus collector.

```bash
pip install -e ".[test]"
pytest
```

To use it, install it next to Argus and allow it: `ARGUS_PLUGINS='["{name}"]'`. It runs in a sandbox with no keys
or settings of its own and may contact only the hosts its manifest lists.
''',
    }


def recording(name: str) -> bytes:
    """The example test's recorded answer."""
    body = json.dumps({"profiles": [{"url": "https://example.com/u/example"}]}).encode()
    data = {"module": name, "type": "username", "value": "example", "argus": __version__, "recorded_at": "",
            "seconds": 0, "found_then": 1, "errors_then": [],
            "exchanges": [{"method": "GET", "key": request_key("GET", EXAMPLE_URL, {"user": "example"}),
                           "status": 200, "content_type": "application/json",
                           "body": base64.b64encode(body).decode()}]}  # fmt: skip
    return gzip.compress(json.dumps(data, indent=1).encode(), mtime=0)


def write(name: str, folder: Path) -> list[Path]:
    """Write the package into ``folder`` (which must not exist yet, or be empty)."""
    if folder.exists() and any(folder.iterdir()):
        raise ScaffoldError(f"{folder} already has files in it")
    written = []
    for rel, text in files(name).items():
        path = folder / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        written.append(path)
    rec = folder / "tests" / "recordings" / f"{name}.recording.json.gz"
    rec.parent.mkdir(parents=True, exist_ok=True)
    rec.write_bytes(recording(name))
    written.append(rec)
    return written
