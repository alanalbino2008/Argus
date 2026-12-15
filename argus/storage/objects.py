"""Evidence files in S3-compatible object storage (1.206.0): AWS S3, MinIO, Cloudflare R2, Backblaze B2, Wasabi,
Ceph, Google Cloud Storage's S3 interface.

Argus signs its own requests (AWS Signature Version 4) with ``aiohttp``, which it already uses, rather than
depend on an SDK. It needs five calls: put, get, delete, list and a bucket check.

**What the bucket sees.** Only ciphertext. Each file is sealed with the installation's encryption key
(``ARGUS_ENCRYPTION_KEY``, AES-256-GCM) before it leaves Argus, bound to the object's key so objects can't be
swapped. Object keys are ``evidence/<workspace>/<capture>/<random>``: no file names, which can say whose
passport it is. Whoever holds the bucket, a cloud provider or a thief with its credentials, gets neither the
files nor their names.

**What traces and logs see.** The operation and the outcome, never a key.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import logging
import os
from collections.abc import AsyncIterator
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any
from urllib.parse import quote, urlsplit

import aiohttp
from defusedxml import ElementTree as SafeET
from yarl import URL

from argus.observability import tracing

logger = logging.getLogger("argus.objects")

EMPTY_SHA256 = hashlib.sha256(b"").hexdigest()
S3_NS = "{http://s3.amazonaws.com/doc/2006-03-01/}"
SEALED_PREFIX = b"AOB1"  # sealed object format, version 1
RETRIES = 3
BACKOFF = 0.5  # seconds before the 2nd attempt; 3x that before the 3rd


class ObjectStoreError(RuntimeError):
    """The object store couldn't be reached or refused a request: nothing is known about the object."""


class ObjectDamaged(ValueError):
    """An object was read but isn't what Argus stored there (altered, swapped, or sealed with another key)."""


@dataclass(frozen=True)
class ListedObject:
    key: str
    size: int
    last_modified: datetime


# ---------------------------------------------------------------------------- signing
def _hmac(key: bytes, text: str) -> bytes:
    return hmac.new(key, text.encode(), hashlib.sha256).digest()


def _uri(path: str) -> str:
    """S3's canonical URI: each segment percent-encoded once, slashes kept."""
    return quote(path, safe="/-_.~")


def _query(params: dict[str, str]) -> str:
    return "&".join(f"{quote(k, safe='-_.~')}={quote(v, safe='-_.~')}" for k, v in sorted(params.items()))


def sign(method: str, host: str, path: str, params: dict[str, str], headers: dict[str, str], payload_hash: str, *,
         access_key: str, secret_key: str, region: str, now: datetime, service: str = "s3") -> dict[str, str]:  # fmt: skip
    """The headers to send, with ``Authorization``: AWS Signature Version 4 over every header given, ``host``,
    ``x-amz-date`` and ``x-amz-content-sha256``."""
    amz_date = now.strftime("%Y%m%dT%H%M%SZ")
    day = amz_date[:8]
    out = {**headers, "host": host, "x-amz-date": amz_date, "x-amz-content-sha256": payload_hash}
    canonical = {k.lower().strip(): " ".join(str(v).split()) for k, v in out.items()}
    names = sorted(canonical)
    signed = ";".join(names)
    request = "\n".join([
        method, _uri(path), _query(params), "".join(f"{n}:{canonical[n]}\n" for n in names), signed, payload_hash,
    ])  # fmt: skip
    scope = f"{day}/{region}/{service}/aws4_request"
    to_sign = "\n".join(["AWS4-HMAC-SHA256", amz_date, scope, hashlib.sha256(request.encode()).hexdigest()])
    key = _hmac(_hmac(_hmac(_hmac(f"AWS4{secret_key}".encode(), day), region), service), "aws4_request")
    signature = hmac.new(key, to_sign.encode(), hashlib.sha256).hexdigest()
    out["Authorization"] = (
        f"AWS4-HMAC-SHA256 Credential={access_key}/{scope}, SignedHeaders={signed}, Signature={signature}"
    )
    out.pop("host")  # aiohttp sends Host itself, the same value
    return out


# ---------------------------------------------------------------------------- the store
class S3Store:
    """One bucket. ``endpoint`` is the service's address (``https://s3.eu-west-2.amazonaws.com``,
    ``http://minio:9000``); ``path_style`` addresses the bucket in the path (MinIO and most self-hosted stores)
    rather than as a sub-domain."""

    def __init__(self, *, endpoint: str, bucket: str, region: str, access_key: str, secret_key: str,
                 path_style: bool = True, prefix: str = "", timeout: float = 120.0):  # fmt: skip
        parts = urlsplit(endpoint.rstrip("/"))
        if parts.scheme not in ("http", "https") or not parts.netloc:
            raise ValueError("The object store's endpoint is an http:// or https:// address")
        self.scheme, self.netloc = parts.scheme, parts.netloc.lower()
        if parts.port in ({"http": 80, "https": 443}[parts.scheme],):  # sent without it, so signed without it
            self.netloc = self.netloc.rsplit(":", 1)[0]
        self.base_path = parts.path.rstrip("/")
        self.bucket, self.region, self.path_style = bucket, region, path_style
        self.prefix = prefix.strip("/") + "/" if prefix.strip("/") else ""
        self._access, self._secret = access_key, secret_key
        self._timeout = aiohttp.ClientTimeout(total=timeout, connect=10)
        self._session: aiohttp.ClientSession | None = None

    def describe(self) -> str:
        """Where the files go, for people: never the credentials."""
        return f"bucket {self.bucket} at {self.scheme}://{self.netloc}{self.base_path}"

    async def close(self) -> None:
        if self._session is not None and not self._session.closed:
            await self._session.close()
        self._session = None

    def _client(self) -> aiohttp.ClientSession:
        if self._session is None or self._session.closed:
            self._session = aiohttp.ClientSession(timeout=self._timeout)
        return self._session

    def _target(self, key: str | None) -> tuple[str, str]:
        """(host, path) of the bucket, or of one object in it."""
        name = f"/{self.prefix}{key}" if key is not None else "/"
        if self.path_style:
            return self.netloc, f"{self.base_path}/{self.bucket}{name if key is not None else ''}"
        return f"{self.bucket}.{self.netloc}", f"{self.base_path}{name}"

    async def _call(self, op: str, method: str, key: str | None, *, params: dict[str, str] | None = None,
                    body: bytes = b"", ok: tuple[int, ...] = (200,)) -> tuple[int, bytes]:  # fmt: skip
        params = params or {}
        host, path = self._target(key)
        payload_hash = hashlib.sha256(body).hexdigest() if body else EMPTY_SHA256
        url = URL(f"{self.scheme}://{host}{_uri(path)}" + (f"?{_query(params)}" if params else ""), encoded=True)
        with tracing.span(f"object {op}", kind=tracing.SpanKind.CLIENT, child_only=True,
                          attributes={"argus.object.operation": op}) as span:  # fmt: skip
            last: Exception | None = None
            for attempt in range(RETRIES):
                headers = sign(method, host, path, params, {"content-length": str(len(body))} if body else {},
                               payload_hash, access_key=self._access, secret_key=self._secret, region=self.region,
                               now=datetime.now(timezone.utc))  # fmt: skip
                try:
                    async with self._client().request(method, url, headers=headers, data=body or None) as r:
                        data = await r.read()
                        span.set_attribute("http.response.status_code", r.status)
                        if r.status in ok:
                            return r.status, data
                        if r.status < 500 and r.status != 429:
                            raise ObjectStoreError(
                                f"The object store refused {op}: HTTP {r.status} {_code(data, r.status)}".rstrip()
                            )
                        last = ObjectStoreError(
                            f"The object store failed {op}: HTTP {r.status} {_code(data, r.status)}".rstrip()
                        )
                except (aiohttp.ClientError, asyncio.TimeoutError, OSError) as exc:
                    last = ObjectStoreError(f"The object store didn't answer {op} ({type(exc).__name__})")
                if attempt < RETRIES - 1:
                    await asyncio.sleep(BACKOFF * 3**attempt)
            raise last or ObjectStoreError(f"The object store failed {op}")

    # -------------------------------------------------------------------- operations
    async def put(self, key: str, data: bytes) -> None:
        await self._call("put", "PUT", key, body=data)

    async def get(self, key: str) -> bytes | None:
        """The object's bytes, or None if there is no such object."""
        status, data = await self._call("get", "GET", key, ok=(200, 404))
        return data if status == 200 else None

    async def delete(self, key: str) -> None:
        await self._call("delete", "DELETE", key, ok=(200, 204, 404))

    async def check(self) -> None:
        """Raise ObjectStoreError unless the bucket is there and these credentials may use it."""
        await self._call("check", "HEAD", None)

    async def list(self, prefix: str = "") -> AsyncIterator[ListedObject]:
        """Every object whose key starts with ``prefix``, a page (up to 1000) at a time."""
        params = {"list-type": "2", "prefix": self.prefix + prefix}
        while True:
            _, body = await self._call("list", "GET", None, params=params)
            root = SafeET.fromstring(body)
            for item in root.iter(f"{S3_NS}Contents"):
                key = item.findtext(f"{S3_NS}Key") or ""
                if not key.startswith(self.prefix):
                    continue
                stamp = (item.findtext(f"{S3_NS}LastModified") or "").replace("Z", "+00:00")
                yield ListedObject(key[len(self.prefix):], int(item.findtext(f"{S3_NS}Size") or 0),
                                   datetime.fromisoformat(stamp) if stamp else datetime.now(timezone.utc))  # fmt: skip
            token = root.findtext(f"{S3_NS}NextContinuationToken")
            if (root.findtext(f"{S3_NS}IsTruncated") or "").lower() != "true" or not token:
                return
            params = {**params, "continuation-token": token}


PLAIN = {301: "(wrong region or endpoint)", 400: "(bad request)", 403: "(access denied: check the access key)",
         404: "(no such bucket)", 429: "(slow down)"}  # fmt: skip


def _code(body: bytes, status: int = 0) -> str:
    """S3's error code (``NoSuchBucket``, ``AccessDenied``...): never its message, which can quote the key. A
    HEAD reply has no body: then what the status means."""
    try:
        code = (SafeET.fromstring(body).findtext("Code") or "") if body else ""
    except Exception:  # noqa: BLE001 - not XML: say nothing more
        code = ""
    return code or PLAIN.get(status, "")


# ---------------------------------------------------------------------------- sealed evidence
class EvidenceObjects:
    """Evidence files in a bucket, sealed with the installation's key before they leave Argus."""

    def __init__(self, store: S3Store, box: Any):
        if not getattr(box, "available", False):
            raise ValueError("Evidence in object storage needs ARGUS_ENCRYPTION_KEY: files are encrypted before upload")
        self.store, self.box = store, box

    @staticmethod
    def new_key(workspace_id: str, capture_id: str) -> str:
        return f"evidence/{workspace_id or '_'}/{capture_id}/{os.urandom(12).hex()}"

    async def put(self, key: str, data: bytes) -> None:
        await self.store.put(key, SEALED_PREFIX + self.box.seal_bytes(data, f"argus-evidence:{key}"))

    async def get(self, key: str) -> bytes | None:
        """The file, None if the object is gone; ObjectDamaged if it isn't what was stored."""
        blob = await self.store.get(key)
        if blob is None:
            return None
        if not blob.startswith(SEALED_PREFIX):
            raise ObjectDamaged("The object isn't one Argus sealed")
        try:
            return bytes(self.box.open_bytes(blob[len(SEALED_PREFIX) :], f"argus-evidence:{key}"))
        except Exception as exc:  # any failure to open is damage
            raise ObjectDamaged("The object couldn't be opened: altered, moved, or sealed with another key") from exc

    async def get_many(self, keys: list[str], *, limit: int = 8) -> dict[str, bytes | None]:
        gate = asyncio.Semaphore(limit)

        async def one(key: str) -> tuple[str, bytes | None]:
            async with gate:
                return key, await self.get(key)

        return dict(await asyncio.gather(*(one(k) for k in keys)))

    async def delete(self, keys: list[str], *, limit: int = 8) -> int:
        """Delete these objects; the number that couldn't be (the sweep removes them later)."""
        gate = asyncio.Semaphore(limit)

        async def one(key: str) -> bool:
            async with gate:
                try:
                    await self.store.delete(key)
                    return True
                except ObjectStoreError:
                    return False

        return sum(1 for done in await asyncio.gather(*(one(k) for k in keys)) if not done)

    async def close(self) -> None:
        await self.store.close()


def from_settings(settings: Any, box: Any) -> EvidenceObjects | None:
    """The configured object store, or None. ``ARGUS_EVIDENCE_STORE=s3`` needs every ``ARGUS_S3_*`` setting; with
    ``database`` and the settings still given, the store is kept for reading, so files can be moved back."""
    given = settings.s3_endpoint or settings.s3_bucket
    if settings.evidence_store != "s3" and not given:
        return None
    missing = [name for name, value in (("ARGUS_S3_ENDPOINT", settings.s3_endpoint), ("ARGUS_S3_BUCKET", settings.s3_bucket),
               ("ARGUS_S3_ACCESS_KEY_ID", settings.s3_access_key_id),
               ("ARGUS_S3_SECRET_ACCESS_KEY", settings.s3_secret_access_key)) if not value]  # fmt: skip
    if missing:
        raise ValueError(f"Object storage needs {', '.join(missing)}")
    store = S3Store(endpoint=settings.s3_endpoint, bucket=settings.s3_bucket, region=settings.s3_region,
                    access_key=settings.s3_access_key_id, secret_key=settings.s3_secret_access_key.get_secret_value(),
                    path_style=settings.s3_path_style, prefix=settings.s3_prefix)  # fmt: skip
    return EvidenceObjects(store, box)
