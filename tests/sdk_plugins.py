"""Plugins the SDK tests run in the sandbox (kept out of test_* so the child process imports only this)."""

import asyncio
import os
import socket
import sys

from argus.sdk import Collector, Entity, EntityType, PluginManifest, Probe

MANIFEST = PluginManifest(version="1.0.0", hosts=("api.example.com",), licence="MIT",
                          probe=Probe(EntityType.USERNAME, "example"))  # fmt: skip


class Base(Collector):
    description = "SDK test plugin"
    supported_entity_types = [EntityType.USERNAME]
    manifest = MANIFEST


class Environment(Base):
    """Reports what it can see of the process it runs in."""

    name = "sdk_environment"
    requires_settings = ("shodan_api_key",)

    async def run(self, entity, session, config):
        print("this goes to stderr, not the channel")
        sys.stdout.write("so does this\n")
        argus = sorted(k for k in os.environ if k.startswith("ARGUS_"))
        yield Entity.create(EntityType.USERNAME, "env", metadata={
            "argus_env": argus, "shodan": os.environ.get("ARGUS_SHODAN_API_KEY", ""),
            "cwd": os.getcwd(), "home": os.environ.get("HOME", ""),
        })  # fmt: skip


class Fetcher(Base):
    """Asks Argus for one declared host and one undeclared one; adds a record to the person it ran on."""

    name = "sdk_fetcher"

    async def run(self, entity, session, config):
        async with session.get("https://api.example.com/v1/user", params={"q": entity.value}) as resp:
            data = await resp.json()
        try:
            async with session.get("https://elsewhere.example.org/") as resp:
                outcome = f"answered {resp.status}"
        except Exception as exc:
            outcome = type(exc).__name__
        entity.metadata.setdefault("records", []).append({"name": data["name"]})
        yield Entity.create(EntityType.URL, data["url"], metadata={"elsewhere": outcome}, depth=entity.depth + 1)


class Socket(Base):
    """Tries a connection of its own to the port named in the entity's value."""

    name = "sdk_socket"

    async def run(self, entity, session, config):
        try:
            socket.create_connection(("127.0.0.1", int(entity.value)), timeout=3).close()
            outcome = "connected"
        except OSError as exc:
            outcome = type(exc).__name__
        yield Entity.create(EntityType.USERNAME, "socket", metadata={"outcome": outcome})


class Crashes(Base):
    name = "sdk_crashes"

    async def run(self, entity, session, config):
        raise RuntimeError("the plugin broke")
        yield  # pragma: no cover


class Hangs(Base):
    name = "sdk_hangs"

    async def run(self, entity, session, config):
        yield Entity.create(EntityType.USERNAME, str(os.getpid()))
        await asyncio.sleep(3600)


class Exits(Base):
    name = "sdk_exits"

    async def run(self, entity, session, config):
        os._exit(7)
        yield  # pragma: no cover
