"""The plugin egress guard: a plugin's requests reach only the hosts its manifest names.

Wraps the shared HTTP client for one plugin run. Redirects are followed here, hop by hop, so a redirect can't take a
request to a host the manifest doesn't name; everything else (rate limits, retries, the private-address guard,
egress routes) is the shared client's.
"""

from __future__ import annotations

from typing import Any
from urllib.parse import urljoin, urlsplit

from argus.core.runctx import report_error
from argus.sdk.manifest import HostRules

MAX_REDIRECTS = 5
REDIRECTS = {301, 302, 303, 307, 308}


class PluginEgressRefused(PermissionError):
    """A plugin asked for a host its manifest doesn't name."""


class _GuardedRequest:
    def __init__(self, guard: GuardedHttp, method: str, url: str, kwargs: dict[str, Any]):
        self.guard, self.method, self.url, self.kwargs = guard, method, url, kwargs
        self._ctx: Any = None

    async def _send(self) -> Any:
        """Enter the inner client's request hop by hop; the last hop's context stays open until we exit."""
        method, url, kwargs = self.method.upper(), str(self.url), dict(self.kwargs)
        follow = kwargs.pop("allow_redirects", True)
        for _ in range(MAX_REDIRECTS + 1):
            self.guard.check(url)
            ctx = self.guard.http.request(method, url, allow_redirects=False, **kwargs)
            resp = await ctx.__aenter__()
            location = resp.headers.get("Location") if resp.status in REDIRECTS else None
            if not follow or not location:
                self._ctx = ctx
                return resp
            await ctx.__aexit__(None, None, None)
            url = urljoin(url, location)
            if resp.status == 303 or (resp.status in (301, 302) and method == "POST"):
                method = "GET"
                kwargs.pop("data", None)
                kwargs.pop("json", None)
        raise PluginEgressRefused(f"more than {MAX_REDIRECTS} redirects")

    async def __aenter__(self) -> Any:
        return await self._send()

    async def __aexit__(self, *exc: Any) -> None:
        ctx, self._ctx = self._ctx, None
        if ctx is not None:
            await ctx.__aexit__(*exc)

    def __await__(self):
        return self._send().__await__()


class GuardedHttp:
    """The shared client as one plugin sees it."""

    def __init__(self, http: Any, rules: HostRules, plugin: str):
        self.http, self.rules, self.plugin = http, rules, plugin
        self.refused: list[str] = []

    def __getattr__(self, name: str) -> Any:  # stats, limiter: the shared client's
        return getattr(self.http, name)

    def check(self, url: str) -> None:
        host = urlsplit(url).hostname
        if not self.rules.allows(host):
            self.refused.append(host or url[:100])
            error = PluginEgressRefused(f"plugin {self.plugin} may not contact {host or 'that address'} "
                                        "(not in its manifest's hosts)")  # fmt: skip
            report_error(host or "unknown", error)
            raise error

    def request(self, method: str, url: str, **kwargs: Any) -> _GuardedRequest:
        return _GuardedRequest(self, method, url, kwargs)

    def get(self, url: str, **kwargs: Any) -> _GuardedRequest:
        return self.request("GET", url, **kwargs)

    def head(self, url: str, **kwargs: Any) -> _GuardedRequest:
        return self.request("HEAD", url, **kwargs)

    def post(self, url: str, **kwargs: Any) -> _GuardedRequest:
        return self.request("POST", url, **kwargs)


def guard_for(module: Any, entity: Any, http: Any) -> Any:
    """The client a module run gets: the shared one for built-in collectors, a guarded one for plugins."""
    from argus.sdk.manifest import target_host

    manifest = getattr(module, "manifest", None)
    if manifest is None or not str(getattr(module, "origin", "builtin")).startswith("plugin:"):
        return http
    if isinstance(http, GuardedHttp):
        return http
    return GuardedHttp(http, HostRules(tuple(manifest.hosts), target_host(str(entity.value))), module.name)
