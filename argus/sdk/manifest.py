"""A plugin's manifest: what it is, which hosts it talks to, what it collects, and how it is checked daily."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import asdict, dataclass, field
from typing import Any

from argus.sdk.probe import Probe

SDK_VERSION = 1  # the major version of the plugin interface; a plugin built for another is refused
SUPPORTED_SDKS = frozenset({1})
TARGET = "<target>"  # in ``hosts``: the scanned entity's own host and its subdomains (active collectors)
_LABEL = r"(?!-)[a-z0-9-]{1,63}(?<!-)"
HOST = re.compile(rf"^(\*\.)?{_LABEL}(\.{_LABEL})+$")
VERSION = re.compile(r"^\d+\.\d+(\.\d+)?([.+-][0-9A-Za-z.+-]+)?$")


@dataclass(frozen=True)
class PluginManifest:
    """Declared by every plugin as ``manifest = PluginManifest(...)`` on its collector class.

    ``hosts`` lists every host the plugin may contact, exactly (``api.example.com``) or with its subdomains
    (``*.example.com``), plus ``"<target>"`` for collectors that contact the scanned entity itself. Requests to any
    other host are refused, including where a redirect leads.
    """

    version: str
    hosts: tuple[str, ...]
    sdk: int = SDK_VERSION
    licence: str = ""  # an SPDX identifier, e.g. "MIT" or "Apache-2.0"
    author: str = ""
    homepage: str = ""
    personal_data: bool = False  # collects facts about people (shown to admins, for records of processing)
    probe: Probe | None = None  # what the daily health check asks, about a public record it should find
    settings: tuple[str, ...] = field(default=())  # documentation: the ARGUS_* settings it needs

    def summary(self) -> dict[str, Any]:
        data = asdict(self)
        data["probe"] = None if self.probe is None else {"type": self.probe.type.value, "value": self.probe.value}
        return data


def validate(manifest: object) -> str | None:
    """A reason the manifest is unacceptable, or None."""
    if not isinstance(manifest, PluginManifest):
        return "declares no manifest (manifest = argus.sdk.PluginManifest(...) on the collector class)"
    if manifest.sdk not in SUPPORTED_SDKS:
        return f"built for plugin SDK {manifest.sdk}; this Argus supports SDK {sorted(SUPPORTED_SDKS)}"
    if not VERSION.match(manifest.version or ""):
        return f"invalid plugin version {manifest.version!r}"
    if not isinstance(manifest.hosts, tuple):
        return "hosts must be a tuple of host names"
    for host in manifest.hosts:
        problem = _host_problem(host)
        if problem:
            return problem
    if manifest.probe is not None and not isinstance(manifest.probe, Probe):
        return "probe must be an argus.sdk.Probe"
    return None


def _host_problem(host: object) -> str | None:
    if host == TARGET:
        return None
    if not isinstance(host, str) or host != host.lower():
        return f"host {host!r} must be a lower-case host name"
    try:
        ipaddress.ip_address(host)
        return f"host {host!r} is an IP address: name the host"
    except ValueError:
        pass
    if host in ("*", "*.*") or (host.startswith("*.") and host.count(".") < 2):
        return f"host {host!r} is too broad: name the service's own domain"
    if not HOST.match(host):
        return f"invalid host {host!r}"
    return None


class HostRules:
    """Whether a plugin may contact a host, from its manifest (and the scanned entity, for ``<target>``)."""

    def __init__(self, hosts: tuple[str, ...], target: str | None = None):
        self.exact = {h for h in hosts if h != TARGET and not h.startswith("*.")}
        self.suffixes = tuple(h[1:] for h in hosts if h.startswith("*."))  # ".example.com"
        self.target = (target or "").lower().rstrip(".") if TARGET in hosts else ""

    def allows(self, host: str | None) -> bool:
        if not host:
            return False
        host = host.lower().rstrip(".")
        if host in self.exact or any(host.endswith(s) for s in self.suffixes):
            return True
        return bool(self.target) and (host == self.target or host.endswith("." + self.target))


def target_host(value: str) -> str:
    """The host in an entity's value (a domain, a URL, an email's domain)."""
    from urllib.parse import urlsplit

    value = value.strip().lower()
    if "://" in value:
        return urlsplit(value).hostname or ""
    if "@" in value:
        return value.rsplit("@", 1)[1]
    return value.split("/", 1)[0].split(":", 1)[0]
