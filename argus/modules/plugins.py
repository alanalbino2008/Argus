"""Third-party collector plugins via Python entry points.

A plugin is an installed package that advertises a ``BaseModule`` subclass::

    # the plugin's pyproject.toml
    [project.entry-points."argus.modules"]
    crtsh_plus = "argus_crtsh_plus:CrtShPlusModule"

Security model - a plugin is arbitrary code running with the server's privileges:

* **Off by default.** Nothing loads unless its entry-point name is listed in
  ``ARGUS_PLUGINS`` (e.g. ``ARGUS_PLUGINS='["crtsh_plus"]'``). Installing a
  package is not enough to activate it.
* **Validated.** It must subclass ``BaseModule``, have a unique, well-formed
  name that does not shadow a built-in module, and declare only real ATT&CK
  technique IDs.
* **Isolated failures.** A plugin that fails to import or validate is reported
  (``GET /api/plugins``) instead of preventing Argus from starting.
* **Audited.** Plugins loaded at startup are written to the audit log.
* **Declared (1.245.0).** Every plugin carries a manifest (``argus.sdk.PluginManifest``): its version, the SDK it
  was built for, every host it may contact, its licence, whether it collects personal data and the probe its daily
  health check asks. Requests to any other host are refused.
* **Sandboxed (1.245.0).** Each run happens in a child process with no keys, settings or database of its own and,
  where the host allows, no network (``argus.sdk.sandbox``). ``ARGUS_PLUGINS_IN_PROCESS`` names plugins trusted to
  run in the server process instead.
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from importlib.metadata import entry_points

from argus.core.settings import get_settings
from argus.intel.attack import TECHNIQUES
from argus.modules.base import BaseModule
from argus.sdk.manifest import TARGET
from argus.sdk.manifest import validate as validate_manifest
from argus.sdk.sandbox import protect_server, sandboxed

logger = logging.getLogger("argus.plugins")

ENTRY_POINT_GROUP = "argus.modules"
NAME_PATTERN = re.compile(r"^[a-z][a-z0-9_]{2,47}$")


@dataclass
class PluginReport:
    allowed: list[str] = field(default_factory=list)
    loaded: dict[str, str] = field(default_factory=dict)  # module name -> "package:object"
    errors: dict[str, str] = field(default_factory=dict)  # entry point name -> reason
    available: list[str] = field(default_factory=list)  # installed but not allowlisted
    manifests: dict[str, dict] = field(default_factory=dict)  # module name -> manifest summary, sandboxed or not


def _validate(cls: object, builtin_names: set[str]) -> str | None:
    """Return a reason the class is unacceptable, or None if it is a valid module."""
    if not isinstance(cls, type) or not issubclass(cls, BaseModule) or cls is BaseModule:
        return "entry point is not a BaseModule subclass"
    if not NAME_PATTERN.match(cls.name or ""):
        return f"invalid module name {cls.name!r} (lowercase letters, digits and _ only)"
    if cls.name in builtin_names:
        return f"module name {cls.name!r} would shadow a built-in module"
    if not cls.supported_entity_types:
        return "module declares no supported_entity_types"
    unknown = [t for t in cls.attack_techniques if t not in TECHNIQUES]
    if unknown:
        return f"unknown ATT&CK technique id(s): {unknown}"
    problem = validate_manifest(getattr(cls, "manifest", None))
    if problem:
        return problem
    if cls.active and TARGET not in cls.manifest.hosts:
        return 'an active collector must list "<target>" in its manifest\'s hosts'
    if cls.direct_connections:
        return "plugins may not open their own connections (direct_connections): use the session they are given"
    return None


def discover_plugins(builtin_names: set[str]) -> tuple[list[type[BaseModule]], PluginReport]:
    """Load allowlisted plugin modules. Never raises: problems are reported instead."""
    settings = get_settings()
    allowed = set(settings.plugins)
    in_process = set(settings.plugins_in_process)
    report = PluginReport(allowed=sorted(allowed))
    classes: list[type[BaseModule]] = []
    for ep in entry_points(group=ENTRY_POINT_GROUP):
        if ep.name not in allowed:
            report.available.append(ep.name)
            continue
        try:
            cls = ep.load()
        except Exception as exc:
            report.errors[ep.name] = f"failed to import: {exc!r}"
            logger.error("Plugin %s failed to import: %r", ep.name, exc)
            continue
        problem = _validate(cls, builtin_names | {c.name for c in classes})
        if problem:
            report.errors[ep.name] = problem
            logger.error("Plugin %s rejected: %s", ep.name, problem)
            continue
        cls.origin = f"plugin:{ep.value}"
        loaded = cls if ep.name in in_process else sandboxed(cls, ep.value)
        loaded.origin = cls.origin
        classes.append(loaded)
        report.loaded[cls.name] = ep.value
        report.manifests[cls.name] = {**cls.manifest.summary(), "sandboxed": loaded is not cls}
        logger.warning("Loaded third-party plugin module %r from %s", cls.name, ep.value)
    if any(m["sandboxed"] for m in report.manifests.values()) and not protect_server():
        logger.warning("Couldn't make the server process non-dumpable: a sandboxed plugin without a network "
                       "namespace could read the server's environment")  # fmt: skip
    for name in sorted(allowed - {ep.name for ep in entry_points(group=ENTRY_POINT_GROUP)}):
        report.errors[name] = "allowlisted but no such plugin is installed"
    return classes, report
