"""Certificate Transparency logs, read directly (1.214.0).

Every publicly trusted certificate is published in Certificate Transparency logs. Argus used to ask
crt.sh, a free search over those logs that is often overloaded; this module reads the logs themselves:

* **RFC 6962 logs**: ``ct/v1/get-sth`` gives the tree size, ``ct/v1/get-entries`` the entries;
* **static CT logs** (c2sp.org/static-ct-api, the tiled logs most operators now run): ``checkpoint``
  gives the tree size, and ``tile/data/<N>`` 256 entries at a time, served as plain files.

Which logs exist comes from the list Chrome uses (``log_list.json``). A snapshot ships with Argus and is
refreshed from the live list when it can be.

Only what brand watch needs is read from each certificate: its DNS names, issuer, validity and serial
number. Certificates are parsed with a small DER reader rather than a full X.509 library: a log entry for
a precertificate holds only the to-be-signed part, which X.509 libraries do not read on its own.
Argus reads the logs; it does not audit them (tree signatures and inclusion proofs are not checked).
"""

from __future__ import annotations

import base64
import gzip
import hashlib
import json
import struct
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from importlib import resources
from typing import Any

import aiohttp

LOG_LIST_URL = "https://www.gstatic.com/ct/log_list/v3/log_list.json"
TILE = 256  # entries in a full static-CT data tile
FOLLOWED_STATES = ("usable", "qualified", "readonly")
SAN = bytes.fromhex("551d11")  # 2.5.29.17 subjectAltName
CN = bytes.fromhex("550403")  # 2.5.4.3 commonName
ORG = bytes.fromhex("55040a")  # 2.5.4.10 organizationName


class CtError(Exception):
    """A log could not be read, or sent something that is not what the protocol describes."""


class RateLimited(CtError):
    def __init__(self, message: str, wait: float | None = None):
        super().__init__(message)
        self.wait = wait  # seconds the log asked readers to wait (Retry-After), if it said


def _retry_after(value: str | None, now: datetime | None = None) -> float | None:
    if not value:
        return None
    if value.strip().isdigit():
        return float(value.strip())
    try:
        from email.utils import parsedate_to_datetime

        moment = parsedate_to_datetime(value)
    except (TypeError, ValueError):
        return None
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=UTC)
    return max((moment - (now or datetime.now(UTC))).total_seconds(), 0.0)


# ----------------------------------------------------------------------------- DER
def _tlv(data: bytes, pos: int) -> tuple[int, int, int]:
    """(tag, start of value, end of value) of the element at ``pos``."""
    if pos + 2 > len(data):
        raise CtError("truncated certificate")
    tag = data[pos]
    if tag & 0x1F == 0x1F:
        raise CtError("unsupported tag")
    length = data[pos + 1]
    pos += 2
    if length & 0x80:
        count = length & 0x7F
        if not 0 < count <= 4 or pos + count > len(data):
            raise CtError("bad length")
        length = int.from_bytes(data[pos : pos + count], "big")
        pos += count
    end = pos + length
    if end > len(data):
        raise CtError("truncated certificate")
    return tag, pos, end


def _children(data: bytes, start: int, end: int) -> Iterator[tuple[int, int, int, int]]:
    """(tag, value start, value end, element start) of each element in ``data[start:end]``."""
    pos = start
    while pos < end:
        tag, vstart, vend = _tlv(data, pos)
        yield tag, vstart, vend, pos
        pos = vend


def _time(data: bytes, tag: int, start: int, end: int) -> str:
    text = data[start:end].decode("ascii", "replace").rstrip("Z")
    try:
        if tag == 0x17:  # UTCTime, YYMMDDHHMMSS
            moment = datetime.strptime(text[:12], "%y%m%d%H%M%S")
        else:  # GeneralizedTime, YYYYMMDDHHMMSS
            moment = datetime.strptime(text[:14], "%Y%m%d%H%M%S")
    except ValueError:
        return ""
    return moment.replace(tzinfo=UTC).isoformat()


def _string(data: bytes, start: int, end: int) -> str:
    raw = data[start:end]
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.decode("latin-1")


def _name(data: bytes, start: int, end: int) -> dict[str, str]:
    """commonName and organizationName of an X.501 Name."""
    found: dict[str, str] = {}
    for _t, rdn_s, rdn_e, _ in _children(data, start, end):  # SET OF AttributeTypeAndValue
        for _t2, atv_s, atv_e, _ in _children(data, rdn_s, rdn_e):
            parts = list(_children(data, atv_s, atv_e))
            if len(parts) < 2:
                continue
            oid = data[parts[0][1] : parts[0][2]]
            key = "cn" if oid == CN else "o" if oid == ORG else None
            if key and key not in found:
                found[key] = _string(data, parts[1][1], parts[1][2])
    return found


@dataclass(frozen=True)
class Cert:
    names: tuple[str, ...]  # DNS names (subjectAltName, and the common name when it is a host name)
    issuer: str
    not_before: str
    not_after: str
    key: str  # issuer and serial number, hashed: the same for a precertificate and its certificate


def read_tbs(data: bytes, start: int = 0, end: int | None = None) -> Cert:
    """The fields Argus needs from a TBSCertificate (the element at ``data[start:end]``)."""
    tag, s, e = _tlv(data, start)
    if tag != 0x30:
        raise CtError("not a certificate")
    fields = list(_children(data, s, e))
    if fields and fields[0][0] == 0xA0:  # explicit version
        fields = fields[1:]
    if len(fields) < 6:
        raise CtError("certificate too short")
    serial, _sig, issuer, validity, subject = fields[0], fields[1], fields[2], fields[3], fields[4]
    issuer_names = _name(data, issuer[1], issuer[2])
    times = list(_children(data, validity[1], validity[2]))
    not_before = _time(data, times[0][0], times[0][1], times[0][2]) if times else ""
    not_after = _time(data, times[1][0], times[1][1], times[1][2]) if len(times) > 1 else ""
    names: list[str] = []
    for tag, fs, _fe, _ in fields[6:]:
        if tag != 0xA3:  # [3] extensions
            continue
        _t, xs, xe = _tlv(data, fs)
        for _t2, es, ee, _ in _children(data, xs, xe):
            ext = list(_children(data, es, ee))
            if not ext or data[ext[0][1] : ext[0][2]] != SAN:
                continue
            value = ext[-1]  # OCTET STRING holding GeneralNames (after the optional critical flag)
            _t3, gs, ge = _tlv(data, value[1])
            for gtag, ns, ne, _ in _children(data, gs, ge):
                if gtag == 0x82:  # [2] dNSName
                    names.append(data[ns:ne].decode("ascii", "replace"))
    common = _name(data, subject[1], subject[2]).get("cn", "")
    if common and "." in common and " " not in common:
        names.append(common)
    clean = tuple(dict.fromkeys(n.strip().lower().rstrip(".") for n in names if n.strip()))
    issuer_text = ", ".join(v for v in (issuer_names.get("o"), issuer_names.get("cn")) if v)
    key = hashlib.sha256(data[issuer[3] : issuer[2]] + data[serial[1] : serial[2]]).hexdigest()
    return Cert(clean, issuer_text[:300], not_before, not_after, key)


def read_certificate(der: bytes) -> Cert:
    """The fields Argus needs from a DER certificate."""
    tag, s, _e = _tlv(der, 0)
    if tag != 0x30:
        raise CtError("not a certificate")
    return read_tbs(der, s)


# ----------------------------------------------------------------------------- log entries
@dataclass(frozen=True)
class Entry:
    index: int
    timestamp: int  # milliseconds since 1970, when the log promised to include it
    precert: bool
    cert: Cert | None  # None when the certificate could not be read (kept so the position still moves)


def _u24(data: bytes, pos: int) -> tuple[int, int]:
    if pos + 3 > len(data):
        raise CtError("truncated entry")
    return int.from_bytes(data[pos : pos + 3], "big"), pos + 3


def _u16(data: bytes, pos: int) -> tuple[int, int]:
    if pos + 2 > len(data):
        raise CtError("truncated entry")
    return int.from_bytes(data[pos : pos + 2], "big"), pos + 2


def _signed_entry(data: bytes, pos: int) -> tuple[int, bool, Cert | None, int]:
    """Read a TimestampedEntry up to and including its extensions: (timestamp, precert, cert, next position)."""
    if pos + 10 > len(data):
        raise CtError("truncated entry")
    timestamp, entry_type = struct.unpack(">QH", data[pos : pos + 10])
    pos += 10
    if entry_type == 0:  # x509_entry
        length, pos = _u24(data, pos)
        body, precert = (pos, pos + length), False
    elif entry_type == 1:  # precert_entry: issuer_key_hash[32], TBSCertificate
        pos += 32
        length, pos = _u24(data, pos)
        body, precert = (pos, pos + length), True
    else:
        raise CtError(f"unknown entry type {entry_type}")
    if body[1] > len(data):
        raise CtError("truncated entry")
    try:
        cert = read_tbs(data, body[0], body[1]) if precert else read_certificate(data[body[0] : body[1]])
    except (CtError, IndexError, ValueError):
        cert = None
    pos = body[1]
    ext_len, pos = _u16(data, pos)
    return timestamp, precert, cert, pos + ext_len


def read_leaf(index: int, leaf_input: bytes) -> Entry:
    """An RFC 6962 MerkleTreeLeaf (``get-entries``' ``leaf_input``)."""
    if len(leaf_input) < 2 or leaf_input[0] != 0 or leaf_input[1] != 0:
        raise CtError("unknown leaf version")
    timestamp, precert, cert, _ = _signed_entry(leaf_input, 2)
    return Entry(index, timestamp, precert, cert)


def read_tile(first: int, data: bytes) -> list[Entry]:
    """The TileLeaf entries of a static-CT data tile, the first being entry ``first``."""
    entries, pos, index = [], 0, first
    while pos < len(data):
        timestamp, precert, cert, pos = _signed_entry(data, pos)
        if precert:  # the full precertificate, then the chain
            length, pos = _u24(data, pos)
            pos += length
        chain, pos = _u16(data, pos)
        pos += chain
        if pos > len(data):
            raise CtError("truncated tile")
        entries.append(Entry(index, timestamp, precert, cert))
        index += 1
    return entries


def tile_path(n: int, width: int = TILE) -> str:
    """``tile/data/x001/x234/067`` for tile 1234067; ``.p/<width>`` for a partial tile."""
    digits = f"{n:03d}"
    digits = "0" * (-len(digits) % 3) + digits
    groups = [digits[i : i + 3] for i in range(0, len(digits), 3)]
    path = "/".join([*(f"x{g}" for g in groups[:-1]), groups[-1]])
    return f"tile/data/{path}" + (f".p/{width}" if width < TILE else "")


# ----------------------------------------------------------------------------- the log list
@dataclass(frozen=True)
class LogInfo:
    id: str  # the log's id (base64 of its key's hash)
    name: str
    operator: str
    kind: str  # "rfc6962" or "tiled"
    url: str  # where it is read: the RFC 6962 base URL, or the static-CT monitoring prefix
    state: str
    start: datetime | None  # the certificates it takes expire in [start, end)
    end: datetime | None
    mmd: int  # seconds: how long the log may take to include an entry it promised


def _date(value: Any) -> datetime | None:
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00")) if value else None
    except ValueError:
        return None


def parse_log_list(document: dict[str, Any]) -> list[LogInfo]:
    logs = []
    for operator in document.get("operators") or []:
        for kind, key in (("rfc6962", "logs"), ("tiled", "tiled_logs")):
            for log in operator.get(key) or []:
                url = log.get("url") if kind == "rfc6962" else log.get("monitoring_url")
                state = next(iter(log.get("state") or {}), "")
                interval = log.get("temporal_interval") or {}
                if not url or not log.get("log_id"):
                    continue
                logs.append(LogInfo(str(log["log_id"]), str(log.get("description") or log.get("name") or url),
                                    str(operator.get("name") or ""), kind, str(url).rstrip("/") + "/", state,
                                    _date(interval.get("start_inclusive")), _date(interval.get("end_exclusive")),
                                    int(log.get("mmd") or 86400)))  # fmt: skip
    return logs


def bundled_log_list() -> dict[str, Any]:
    loaded: dict[str, Any] = json.loads(resources.files("argus").joinpath("data/ct_log_list.json").read_text())
    return loaded


def followed(logs: list[LogInfo], now: datetime, only: list[str] | None = None) -> list[LogInfo]:
    """The logs that can take certificates issued now: trusted (or about to be), and not past their window.

    ``only`` restricts it to logs named by URL, id or name (empty: all of them)."""
    wanted = {o.strip().rstrip("/").lower() for o in only or [] if o.strip()}
    out = []
    for log in logs:
        if log.state not in FOLLOWED_STATES or (log.end is not None and log.end <= now - timedelta(days=1)):
            continue
        if wanted and not {log.url.rstrip("/").lower(), log.id.lower(), log.name.lower()} & wanted:
            continue
        out.append(log)
    return out


# ----------------------------------------------------------------------------- reading
async def _get(http: Any, url: str, *, binary: bool = False, params: dict[str, Any] | None = None) -> Any:
    try:
        async with http.get(url, params=params, timeout=aiohttp.ClientTimeout(total=60)) as resp:
            if resp.status == 429 or resp.status == 503:
                raise RateLimited(f"{resp.status} from {url}", _retry_after(resp.headers.get("Retry-After")))
            if resp.status == 404:
                raise FileNotFoundError(url)
            if resp.status != 200:
                raise CtError(f"{resp.status} from {url}")
            return await resp.read() if binary else await resp.json(content_type=None)
    except (TimeoutError, aiohttp.ClientError, OSError, ValueError) as exc:
        if isinstance(exc, FileNotFoundError):
            raise
        raise CtError(f"{type(exc).__name__} reading {url}") from exc


async def tree_size(http: Any, log: LogInfo) -> int:
    """How many entries the log has published."""
    if log.kind == "rfc6962":
        sth = await _get(http, log.url + "ct/v1/get-sth")
        if not isinstance(sth, dict) or not isinstance(sth.get("tree_size"), int):
            raise CtError("unexpected tree head")
        return int(sth["tree_size"])
    try:
        text = (await _get(http, log.url + "checkpoint", binary=True)).decode("utf-8", "replace")
    except FileNotFoundError as exc:
        raise CtError("no checkpoint") from exc
    lines = text.split("\n")
    if len(lines) < 3 or not lines[1].isdigit():
        raise CtError("unexpected checkpoint")
    return int(lines[1])


async def read_entries(http: Any, log: LogInfo, start: int, size: int, batch: int) -> list[Entry]:
    """Entries from ``start`` (fewer than asked when the log sends fewer; never past ``size``)."""
    if start >= size:
        return []
    if log.kind == "rfc6962":
        end = min(start + batch, size) - 1
        try:
            body = await _get(http, log.url + "ct/v1/get-entries", params={"start": start, "end": end})
        except FileNotFoundError as exc:
            raise CtError("get-entries not found") from exc
        rows = body.get("entries") if isinstance(body, dict) else None
        if not isinstance(rows, list) or not rows:
            raise CtError("no entries")
        out = []
        for i, row in enumerate(rows[: end - start + 1]):
            try:
                leaf = base64.b64decode(str(row.get("leaf_input") or ""), validate=True)
                out.append(read_leaf(start + i, leaf))
            except (CtError, ValueError) as exc:
                raise CtError(f"entry {start + i}: {exc}") from exc
        return out
    n = start // TILE
    full = (n + 1) * TILE <= size
    width = TILE if full else size - n * TILE
    try:
        data = await _get(http, log.url + tile_path(n, width), binary=True)
    except FileNotFoundError:
        if full:
            raise CtError(f"tile {n} not found") from None
        # a partial tile may be gone once the full one exists
        data = await _get(http, log.url + tile_path(n), binary=True)
    if data[:2] == b"\x1f\x8b":  # some logs send the tile gzipped without saying so
        try:
            data = gzip.decompress(data)
        except (OSError, EOFError) as exc:
            raise CtError(f"tile {n}: bad gzip") from exc
    entries = read_tile(n * TILE, data)
    return [e for e in entries if start <= e.index < size]
