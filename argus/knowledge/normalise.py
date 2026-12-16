"""One spelling per value (1.208.0), so the knowledge graph can tell that two findings are the same thing.

``+44 20 7946 0000`` and ``+44 (0)20-7946-0000`` are one phone number; ``Bücher.example`` and
``xn--bcher-kva.example`` are one domain; ``Alice@Example.COM`` and ``alice@example.com`` are one address. Each
value is put into a single form for its type before it is looked up or stored:

* **phones** in international E.164 form (``+442079460000``) when they carry their country code, else as
  their digits;
* **domains** in lower case and punycode, without a trailing dot; **emails** the same, as a whole;
* **IP addresses** in their shortest standard form, **URLs** with the scheme and host normalised;
* everything else with Unicode normalised (NFKC), spaces collapsed and case folded.

Only **identifiers** are shared across a workspace's cases: an email address, a domain, a phone number or a
wallet is the same thing wherever it is found. **Names** (people, organisations, places, anything generic) are
kept per scan: two people called John Smith are not one person, and Argus never merges people without an
analyst's say-so.

Nothing here reaches the network.
"""

from __future__ import annotations

import ipaddress
import re
import unicodedata
from urllib.parse import urlsplit, urlunsplit

import idna
import phonenumbers

# Values that mean the same thing wherever they are found: shared across the workspace.
IDENTIFIERS = frozenset({
    "domain", "subdomain", "ip_address", "asn", "email", "phone", "url", "social_profile", "username",
    "certificate", "crypto_wallet", "dns_record", "vulnerability", "breach", "technology", "port",
})  # fmt: skip
MAX_LENGTH = 2000
_SPACES = re.compile(r"\s+")
_HEX = re.compile(r"^[0-9a-f:]+$")
_DEFAULT_PORTS = {"http": 80, "https": 443}


def shared(entity_type: str) -> bool:
    """Whether values of this type are one thing across the whole workspace (identifiers), or per scan (names)."""
    return entity_type in IDENTIFIERS


def _text(value: str) -> str:
    return _SPACES.sub(" ", unicodedata.normalize("NFKC", value)).strip()


def _host(host: str) -> str:
    host = host.strip().rstrip(".").lower()
    if not host or host.isascii():
        return host
    try:
        return idna.encode(host, uts46=True).decode("ascii")
    except idna.IDNAError:
        return host


def _phone(value: str) -> str:
    try:
        number = phonenumbers.parse(value, None)
    except phonenumbers.NumberParseException:
        number = None
    if number is not None and phonenumbers.is_possible_number(number):
        return phonenumbers.format_number(number, phonenumbers.PhoneNumberFormat.E164)
    digits = re.sub(r"\D", "", value)
    return ("+" if value.strip().startswith("+") else "") + digits if digits else ""


def _url(value: str) -> str:
    try:
        parts = urlsplit(value.strip())
        port = parts.port
    except ValueError:
        return _text(value)
    if not parts.scheme or not parts.hostname:
        return _text(value)
    scheme = parts.scheme.lower()
    host = _host(parts.hostname)
    if ":" in host:
        host = f"[{host}]"
    netloc = host if port in (None, _DEFAULT_PORTS.get(scheme)) else f"{host}:{port}"
    return urlunsplit((scheme, netloc, parts.path or "/", parts.query, ""))


def _ip(value: str) -> str:
    text = value.strip()
    try:
        return (
            ipaddress.ip_network(text, strict=False).compressed
            if "/" in text
            else ipaddress.ip_address(text).compressed
        )
    except ValueError:
        return text.lower()


def normalise(entity_type: str, value: str) -> str:
    """``value`` in the single form used for its type; empty when there's nothing to keep."""
    text = _text(str(value or ""))[:MAX_LENGTH]
    if not text:
        return ""
    if entity_type in ("domain", "subdomain"):
        return _host(text)
    if entity_type == "email":
        local, at, domain = text.rpartition("@")
        return f"{local.lower()}@{_host(domain)}" if at and local else text.lower()
    if entity_type == "phone":
        return _phone(text)
    if entity_type == "ip_address":
        return _ip(text)
    if entity_type == "asn":
        digits = text.upper().removeprefix("AS").strip()
        return f"AS{int(digits)}" if digits.isdigit() else text.upper()
    if entity_type in ("url", "social_profile") and "://" in text:
        return _url(text)
    if entity_type == "crypto_wallet":
        lower = text.lower()
        # Ethereum-style hex and bech32 addresses don't depend on case; base58 ones (most Bitcoin) do.
        return lower if lower.startswith(("0x", "bc1", "tb1", "ltc1")) else text
    if entity_type == "certificate":
        compact = text.lower().replace(" ", "")
        return compact.replace(":", "") if _HEX.match(compact) else text.casefold()
    if entity_type == "vulnerability":
        return text.upper()
    return text.casefold()


# ---------------------------------------------------------------------------- dates
_PARTIAL = re.compile(r"^\s*(\d{4})(?:-(\d{2}))?(?:-(\d{2}))?")
# Pairs of metadata keys that say when something began and ended. The first pair found is used.
RANGES = (("valid_from", "valid_to"), ("appointed", "resigned"), ("since", "until"), ("start_date", "end_date"),
          ("created", "expires"))  # fmt: skip


def partial_date(value: object) -> str | None:
    """``2019``, ``2019-03`` or ``2019-03-14`` from a date or timestamp, keeping only as much as it says; None
    when it isn't one. Kept as text so that "2019" means the year, not 1 January."""
    found = _PARTIAL.match(str(value or ""))
    if not found:
        return None
    year, month, day = found.groups()
    if not 1000 <= int(year) <= 2999 or (month and not 1 <= int(month) <= 12) or (day and not 1 <= int(day) <= 31):
        return None
    return "-".join(p for p in (year, month, day) if p)


def validity(metadata: dict[str, object]) -> tuple[str | None, str | None]:
    """When a fact was true, from what its source said: (from, to), either of which may be unknown.

    A range (an officer appointed in 2004 and resigned in 2012, a certificate valid from one date to another) is
    used as it is. A record with a single date (``date``) was true on that date."""
    for start, end in RANGES:
        began, ended = partial_date(metadata.get(start)), partial_date(metadata.get(end))
        if began or ended:
            return began, ended
    on = partial_date(metadata.get("date"))
    return on, on
