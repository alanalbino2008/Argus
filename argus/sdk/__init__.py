"""The Argus plugin SDK: the stable surface a third-party collector is built on.

A plugin is a Python package whose collector subclasses :class:`Collector`, declares a :class:`PluginManifest`
and is advertised as an entry point in the ``argus.modules`` group. ``argus --new-plugin NAME`` writes a working
skeleton; :mod:`argus.sdk.testing` replays recorded answers so its tests never touch the network. Only the names
exported here are covered by the SDK version; anything else in Argus may change without notice.
"""

from argus.core.http import HttpClient
from argus.core.models import Entity, EntityType, Relation, RelationType, ScanConfig
from argus.modules.base import BaseModule
from argus.sdk.manifest import SDK_VERSION, TARGET, PluginManifest
from argus.sdk.probe import Probe

Collector = BaseModule  # the SDK's name for a collector's base class

__all__ = [
    "SDK_VERSION",
    "TARGET",
    "BaseModule",
    "Collector",
    "Entity",
    "EntityType",
    "HttpClient",
    "PluginManifest",
    "Probe",
    "Relation",
    "RelationType",
    "ScanConfig",
]
