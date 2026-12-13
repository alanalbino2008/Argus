"""Evidence the client already holds: an email the person sent them, the export of a chat with them, a file
they sent. Read for what it says about the person, never about the client.

* **An email** (.eml, "Show original" / "Download message"): the From, Reply-To, Return-Path and Sender
  addresses, the display name, the servers it passed through and the first public IP address (webmail often
  hides it, some providers add it as X-Originating-IP), the signing domain (DKIM) and whether the From address
  was authenticated, the mail program, the sender's UTC offset (from the Date header), and contact details,
  links and wallet addresses written in the text.
* **A chat export**: WhatsApp (.txt, or the .zip with or without media), Telegram Desktop (result.json),
  Instagram and Facebook Messenger (message_1.json from the client's own data download). Only the other
  person's messages are read, and only for identifiers: their number (WhatsApp shows it when they aren't a
  saved contact), Telegram's permanent user number, email addresses, phone numbers, links, @handles, wallet
  addresses and payment details (IBAN, PayPal.me, Cash App, Revolut). When they write is counted by hour.
  The conversation itself is not kept by Argus beyond the file preserved as evidence.
* **A file they sent**: a photo's EXIF (camera, software, date and time with offset, GPS position, artist),
  a PDF's or Office document's author, last editor, company, software and dates.

Each detail becomes a suggestion to tick, with where it was found; the rest are listed as indicators.
"""

from __future__ import annotations

import email
import email.policy
import email.utils
import io
import ipaddress
import json
import re
import zipfile
from collections import Counter
from datetime import datetime, timezone
from typing import Any

from argus.intel.crypto import find_addresses
from argus.modules.discovery.document_metadata import parse_document

MAX_TEXT = 20 * 1024 * 1024  # a chat log or email read at most
MAX_FOUND = 150
MAX_INDICATORS = 200
EMAIL = re.compile(r"(?<![\w.+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}")
URL = re.compile(r"https?://[^\s<>\"'()\[\]]+", re.I)
BARE = re.compile(r"(?<![\w./])((?:wa\.me|t\.me|paypal\.me|cash\.app|revolut\.me|monzo\.me)/[^\s<>\"'()\[\]]+)", re.I)
PHONE = re.compile(r"(?<![\w+])\+\d[\d ()./-]{6,18}\d")
HANDLE = re.compile(r"(?<![\w@./])@([A-Za-z0-9_.]{3,30})\b")
IBAN = re.compile(r"\b([A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,4})?)\b")
CASHTAG = re.compile(r"(?<![\w$])\$([A-Za-z][A-Za-z0-9_]{2,19})\b")
SOCIAL = {"instagram.com", "facebook.com", "fb.com", "x.com", "twitter.com", "tiktok.com", "linkedin.com", "t.me",
          "github.com", "reddit.com", "youtube.com", "snapchat.com", "threads.net", "telegram.me", "vk.com",
          "pinterest.com", "twitch.tv", "onlyfans.com", "medium.com"}  # fmt: skip
PAYMENT = {"paypal.me": "PayPal", "cash.app": "Cash App", "revolut.me": "Revolut", "venmo.com": "Venmo",
           "buymeacoffee.com": "Buy Me a Coffee", "ko-fi.com": "Ko-fi", "monzo.me": "Monzo"}  # fmt: skip
NOT_THEIRS = {"google.com", "goo.gl", "maps.google.com", "maps.app.goo.gl", "apple.com", "whatsapp.com",
              "microsoft.com", "bit.ly", "tinyurl.com", "t.co", "youtu.be", "wikipedia.org", "amazon.com"}  # fmt: skip
WHATSAPP_LINE = re.compile(
    r"^\u200e?\[?(\d{1,4}[./-]\d{1,2}[./-]\d{2,4}),? (\d{1,2}[:.]\d{2})(?:[:.]\d{2})?\s?([AaPp]\.?[Mm]\.?)?\]?"
    r"\s?(?:-|\u2013)?\s?([^:]{1,80}?): (.*)$"
)
SKIP_MESSAGES = ("<Media omitted>", "<attached:", "This message was deleted", "image omitted", "video omitted",
                 "sticker omitted", "audio omitted", "Messages and calls are end-to-end encrypted",
                 "You deleted this message", "\u200eimage omitted")  # fmt: skip


class EvidenceError(ValueError):
    """The file can't be read as client evidence; the message is safe to show."""


class _Found:
    def __init__(self) -> None:
        self.found: list[dict[str, str]] = []
        self.indicators: list[dict[str, str]] = []

    def add(self, field: str, value: Any, where: str, note: str) -> None:
        text = " ".join(str(value or "").split())[:300]
        if field == "usernames":
            text = text.lstrip("@")
        if field == "emails":
            text = text.lower()
        if not text or len(self.found) >= MAX_FOUND:
            return
        if any(f["field"] == field and f["value"].casefold() == text.casefold() for f in self.found):
            return
        self.found.append({"field": field, "value": text, "source": where, "note": note})

    def indicator(self, kind: str, value: Any, where: str, note: str = "") -> None:
        text = " ".join(str(value or "").split())[:300]
        if not text or len(self.indicators) >= MAX_INDICATORS:
            return
        if any(i["kind"] == kind and i["value"] == text for i in self.indicators):
            return
        self.indicators.append({"kind": kind, "value": text, "where": where, "note": note})

    def text(self, body: str, where: str, *, note: str) -> None:
        """Identifiers written in ``body``: email addresses, phones, links, handles, wallets, payment details."""
        for m in EMAIL.findall(body):
            self.add("emails", m, where, f"an email address {note}")
        for m in PHONE.findall(body):
            if sum(c.isdigit() for c in m) >= 8:
                self.add("phones", m, where, f"a phone number {note}")
        for url in [*URL.findall(body), *(f"https://{b}" for b in BARE.findall(body))]:
            self.link(url.rstrip(".,;:!?"), where, note)
        for h in HANDLE.findall(body):
            if not h.endswith("."):
                self.add("usernames", h, where, f"a handle {note}")
        for w in find_addresses(body, limit=20):
            self.indicator("wallet", w.value, where, f"{w.label} address {note} (checksum {w.checksum})")
        for m in IBAN.findall(body):
            compact = m.replace(" ", "")
            if _iban_ok(compact):
                self.indicator("payment", compact, where, f"a bank account (IBAN) {note}")
        for m in CASHTAG.findall(body):
            self.indicator("payment", f"${m}", where, f"a Cash App $cashtag {note}")

    def link(self, url: str, where: str, note: str) -> None:
        hm = re.match(r"https?://([^/:?#]+)", url, re.I)
        host = re.sub(r"^www\.", "", hm.group(1).lower()) if hm else ""
        if not host or host in NOT_THEIRS:
            return
        if host == "wa.me":
            digits = re.sub(r"\D", "", url.split("wa.me/", 1)[-1].split("?")[0])
            if len(digits) >= 8:
                self.add("phones", "+" + digits, where, f"a WhatsApp number linked {note}")
            return
        if host in PAYMENT:
            self.indicator("payment", url, where, f"a {PAYMENT[host]} link {note}")
            return
        if host in SOCIAL or any(host.endswith("." + s) for s in SOCIAL):
            self.add("profiles", url, where, f"an account linked {note}")
        else:
            self.add("websites", url, where, f"a link {note}")


def _iban_ok(iban: str) -> bool:
    if not 15 <= len(iban) <= 34:
        return False
    moved = iban[4:] + iban[:4]
    try:
        return int("".join(str(int(c, 36)) for c in moved)) % 97 == 1
    except ValueError:
        return False


def _public_ip(text: str) -> bool:
    try:
        return ipaddress.ip_address(text).is_global
    except ValueError:
        return False


# ---------------------------------------------------------------------------- email
RECEIVED_IP = re.compile(r"\[(?:IPv6:)?([0-9a-fA-F:.]{7,45})\]|\(([0-9]{1,3}(?:\.[0-9]{1,3}){3})\)")


def _looks_like_email(data: bytes) -> bool:
    head = data[:8192].decode("utf-8", errors="ignore")
    return bool(re.search(r"^(Received|From|Return-Path|Delivered-To|MIME-Version):", head, re.M)) and bool(
        re.search(r"^(From|Subject|Date):", head, re.M | re.I)
    )


def read_email(data: bytes) -> dict[str, Any]:
    msg = email.message_from_bytes(data[:MAX_TEXT], policy=email.policy.default)
    f = _Found()
    facts: dict[str, Any] = {}
    sender = email.utils.parseaddr(str(msg.get("From") or ""))
    if sender[1]:
        f.add("emails", sender[1], "the email's From header", "the address the email was sent from")
    if sender[0] and "@" not in sender[0]:
        f.add("names", sender[0], "the email's From header", "the name the email was sent under")
    for header, note in (("Reply-To", "where replies go: in scams often the real address, unlike From"),
                         ("Return-Path", "where bounces go (the envelope sender)"),
                         ("Sender", "the account that actually sent it, on behalf of From"),
                         ("X-Sender", "the sending account, added by the mail server")):  # fmt: skip
        for _, addr in email.utils.getaddresses([str(v) for v in msg.get_all(header) or []]):
            if addr and "@" in addr:
                f.add("emails", addr, f"the email's {header} header", note)
    from_domain = sender[1].rsplit("@", 1)[-1].lower() if "@" in sender[1] else ""

    for header in ("X-Originating-IP", "X-Sender-IP", "X-Source-IP", "X-Real-IP"):
        for value in msg.get_all(header) or []:
            ip = str(value).strip("[] ")
            if _public_ip(ip):
                f.indicator(
                    "ip",
                    ip,
                    f"the email's {header} header",
                    "the sender's own IP address, added by their mail provider",
                )
    received = [str(v) for v in msg.get_all("Received") or []]
    hops = []
    for line in received:
        ips = [a or b for a, b in RECEIVED_IP.findall(line)]
        public = [ip for ip in ips if _public_ip(ip)]
        by = re.search(r"\bby\s+([A-Za-z0-9.-]+)", line)
        hops.append({"ips": public, "by": by.group(1) if by else ""})
    facts["hops"] = len(received)
    if hops:  # the bottom Received line is the first server the message reached
        first = next((h for h in reversed(hops) if h["ips"]), None)
        if first:
            f.indicator("ip", first["ips"][0], "the first Received header (the earliest server)",
                        "the first public address in the chain: the sender, or their provider's server")  # fmt: skip
    for value in msg.get_all("DKIM-Signature") or []:
        m = re.search(r"\bd=([A-Za-z0-9.-]+)", str(value))
        if m:
            f.indicator("domain", m.group(1).lower(), "the DKIM signature", "the domain that signed the email")
            facts.setdefault("signed_by", []).append(m.group(1).lower())
    auth = " ".join(str(v) for v in msg.get_all("Authentication-Results") or [])
    for check in ("spf", "dkim", "dmarc"):
        m = re.search(rf"\b{check}=(\w+)", auth, re.I)
        if m:
            facts[check] = m.group(1).lower()
    warnings = []
    if (
        from_domain
        and facts.get("signed_by")
        and not any(from_domain.endswith(d) or d.endswith(from_domain) for d in facts["signed_by"])
    ):
        warnings.append(f"The From address ({from_domain}) isn't the domain that signed the email "
                        f"({', '.join(facts['signed_by'])}): it may be forged, or sent through another service.")  # fmt: skip
    if facts.get("dmarc") == "fail" or facts.get("spf") == "fail":
        warnings.append("The receiving server recorded a failed SPF or DMARC check: the From address may be forged.")
    mid = re.search(r"@([A-Za-z0-9.-]+)>?\s*$", str(msg.get("Message-ID") or ""))
    if mid:
        f.indicator("domain", mid.group(1).lower(), "the Message-ID", "the system that created the email")
    for header in ("X-Mailer", "User-Agent", "X-MimeOLE"):
        if msg.get(header):
            f.indicator(
                "software", str(msg.get(header)), f"the email's {header} header", "the program it was written in"
            )
    date = str(msg.get("Date") or "")
    try:
        when = email.utils.parsedate_to_datetime(date)
    except (TypeError, ValueError, IndexError):
        when = None
    if when is not None and when.tzinfo is not None:
        off = when.utcoffset()
        if off is not None:
            minutes = int(off.total_seconds() // 60)
            facts["sent"] = when.isoformat()
            f.indicator("utc_offset", f"{'+' if minutes >= 0 else '-'}{abs(minutes) // 60:02d}:{abs(minutes) % 60:02d}",
                        "the email's Date header", "the time zone of the computer or service that sent it")  # fmt: skip
    facts["subject"] = str(msg.get("Subject") or "")[:200]
    body_parts = []
    for part in msg.walk():
        if part.get_content_type() in ("text/plain", "text/html") and not part.is_attachment():
            try:
                body_parts.append(str(part.get_content()))
            except (LookupError, ValueError):
                continue
        elif part.is_attachment():
            facts.setdefault("attachments", []).append(str(part.get_filename() or "")[:120])
    body = re.sub(r"<[^>]+>", " ", "\n".join(body_parts))[:MAX_TEXT]
    f.text(body, "the email's text", note="written in the email")
    return {"kind": "email", "label": "Email", "found": f.found, "indicators": f.indicators, "facts": facts,
            "warnings": warnings}  # fmt: skip


# ---------------------------------------------------------------------------- chats
def _chat_result(kind: str, label: str, people: Counter[str], other: str, messages: list[tuple[str, str, str]],
                 hours: Counter[int], f: _Found, warnings: list[str], extra: dict[str, Any] | None = None) -> dict[str, Any]:  # fmt: skip
    facts = {"participants": [p for p, _ in people.most_common(10)], "other": other,
             "their_messages": sum(1 for who, _, _ in messages if who == other),
             "messages": len(messages), "hours": [hours.get(h, 0) for h in range(24)], **(extra or {})}  # fmt: skip
    if messages:
        dates = [d for _, d, _ in messages if d]
        if dates:
            facts["first"], facts["last"] = min(dates), max(dates)
    busiest = [h for h, _ in hours.most_common(3)]
    if sum(hours.values()) >= 20:
        quiet = _quiet_window(hours)
        f.indicator("activity", f"most active {', '.join(f'{h:02d}:00' for h in sorted(busiest))}; quiet {quiet}",
                    "when their messages were sent", "in the client's phone time: a long quiet window is usually sleep")  # fmt: skip
    return {"kind": kind, "label": label, "found": f.found, "indicators": f.indicators, "facts": facts,
            "warnings": warnings}  # fmt: skip


def _quiet_window(hours: Counter[int]) -> str:
    best, start = 0, 0
    for s in range(24):
        n = 0
        while n < 24 and hours.get((s + n) % 24, 0) == 0:
            n += 1
        if n > best:
            best, start = n, s
    return f"{start:02d}:00 to {(start + best) % 24:02d}:00" if best else "none"


def _pick(people: Counter[str], other: str) -> str | None:
    if not other:
        return None
    want = other.strip().casefold()
    return next((p for p in people if p.casefold() == want), None)


def read_whatsapp(text: str, other: str) -> dict[str, Any]:
    rows: list[tuple[str, str, str, str]] = []
    for line in text.splitlines():
        m = WHATSAPP_LINE.match(line)
        if m:
            day, clock, ampm, who, body = m.groups()
            hour = int(re.split(r"[:.]", clock)[0])
            if ampm:
                hour = hour % 12 + (12 if ampm.lower().startswith("p") else 0)
            rows.append((who.strip().lstrip("\u200e"), day, f"{hour:02d}", body))
        elif rows:  # a message running over several lines
            last = rows[-1]
            rows[-1] = (last[0], last[1], last[2], last[3] + "\n" + line)
    if not rows:
        raise EvidenceError("No messages found: upload the chat exported from WhatsApp (Export chat), as .txt or .zip")
    people = Counter(r[0] for r in rows)
    chosen = _pick(people, other)
    if chosen is None:
        return {"needs_participant": [p for p, _ in people.most_common(20)]}
    f = _Found()
    hours: Counter[int] = Counter()
    if re.fullmatch(r"\+?[\d ()-]{8,20}", chosen):
        f.add("phones", chosen, "the chat's sender name", "their WhatsApp number (they aren't saved as a contact)")
    else:
        f.add("names", chosen, "the chat's sender name", "the name the client saved them under, or their WhatsApp name")
    messages = []
    for who, day, clock, body in rows:
        messages.append((who, _iso_day(day), body))
        if who != chosen or any(body.strip().startswith(s) for s in SKIP_MESSAGES):
            continue
        hours[int(clock)] += 1
        f.text(body, f"their WhatsApp message of {day}", note="they sent in the chat")
    return _chat_result("whatsapp", "WhatsApp chat", people, chosen, messages, hours, f, [])


def _iso_day(day: str) -> str:
    parts = re.split(r"[./-]", day)
    if len(parts) != 3:
        return ""
    a, b, c = parts
    if len(a) == 4:
        y, mo, d = a, b, c
    else:
        y = c if len(c) == 4 else f"20{c}"
        d, mo = (a, b) if int(b) <= 12 else (b, a)  # day first unless the second number can't be a month
    try:
        return datetime(int(y), int(mo), int(d)).date().isoformat()
    except ValueError:
        return ""


def _flat(text: Any) -> str:
    if isinstance(text, str):
        return text
    if isinstance(text, list):
        return "".join(t if isinstance(t, str) else str((t or {}).get("text") or "") for t in text)
    return ""


def read_telegram(d: dict[str, Any], other: str) -> dict[str, Any]:
    msgs = [m for m in d.get("messages") or [] if isinstance(m, dict) and m.get("type") == "message" and m.get("from")]
    if not msgs:
        raise EvidenceError("No messages in this Telegram export: export the chat from Telegram Desktop as JSON")
    people = Counter(str(m["from"]) for m in msgs)
    chosen = _pick(people, other)
    if chosen is None:
        return {"needs_participant": [p for p, _ in people.most_common(20)]}
    f = _Found()
    hours: Counter[int] = Counter()
    f.add("names", chosen, "the Telegram chat", "the name shown for them in Telegram")
    ids = {str(m.get("from_id")) for m in msgs if str(m.get("from")) == chosen and m.get("from_id")}
    for uid in ids:
        f.indicator("telegram_id", uid.removeprefix("user"), "the Telegram export (from_id)",
                    "their permanent Telegram user number: it stays the same when they change name or username")  # fmt: skip
    messages = []
    for m in msgs:
        who, date = str(m["from"]), str(m.get("date") or "")
        messages.append((who, date[:10], ""))
        if who != chosen:
            continue
        if len(date) >= 13 and date[11:13].isdigit():
            hours[int(date[11:13])] += 1
        where = f"their Telegram message of {date[:10]}"
        for ent in m.get("text_entities") or []:
            t, val = (ent or {}).get("type"), str((ent or {}).get("text") or "")
            if t == "mention":
                f.add("usernames", val, where, "a Telegram username they sent")
            elif t == "phone":
                f.add("phones", val, where, "a phone number they sent")
            elif t == "text_link" and ent.get("href"):
                f.link(str(ent["href"]), where, "they sent in the chat")
        f.text(_flat(m.get("text")), where, note="they sent in the chat")
    return _chat_result("telegram", "Telegram chat", people, chosen, messages, hours, f, [])


def _fix(value: Any) -> str:
    text = str(value or "")
    try:
        return text.encode("latin-1").decode("utf-8")
    except (UnicodeEncodeError, UnicodeDecodeError):
        return text


def read_meta_chat(d: dict[str, Any], other: str) -> dict[str, Any]:
    msgs = [m for m in d.get("messages") or [] if isinstance(m, dict) and m.get("sender_name")]
    if not msgs:
        raise EvidenceError("No messages in this conversation file")
    people = Counter(_fix(m["sender_name"]) for m in msgs)
    chosen = _pick(people, other)
    if chosen is None:
        return {"needs_participant": [p for p, _ in people.most_common(20)]}
    f = _Found()
    f.add("names", chosen, "the conversation's sender name", "the name on their Instagram or Facebook account")
    hours: Counter[int] = Counter()
    messages = []
    for m in msgs:
        who = _fix(m["sender_name"])
        ts = m.get("timestamp_ms")
        when = datetime.fromtimestamp(ts / 1000, tz=timezone.utc) if isinstance(ts, (int, float)) else None
        messages.append((who, when.date().isoformat() if when else "", ""))
        if who != chosen:
            continue
        if when:
            hours[when.hour] += 1
        where = f"their message of {when.date().isoformat() if when else 'unknown date'}"
        f.text(_fix(m.get("content")), where, note="they sent in the conversation")
        share = (m.get("share") or {}).get("link")
        if share:
            f.link(str(share), where, "they shared in the conversation")
    warnings = ["Times are in UTC (Meta exports store UTC), not the client's phone time."]
    return _chat_result(
        "messenger", "Instagram or Messenger conversation", people, chosen, messages, hours, f, warnings
    )


# ---------------------------------------------------------------------------- files
GPS_REF = {"N": 1, "S": -1, "E": 1, "W": -1}


def _ratio(v: Any) -> float:
    try:
        return float(v)
    except (TypeError, ValueError, ZeroDivisionError):
        return 0.0


def read_image(data: bytes) -> dict[str, Any]:
    from PIL import ExifTags, Image, UnidentifiedImageError

    try:
        img = Image.open(io.BytesIO(data))
        exif = img.getexif()
        size = img.size
    except (UnidentifiedImageError, OSError, ValueError) as exc:
        raise EvidenceError("That image can't be read") from exc
    f = _Found()
    tags = {ExifTags.TAGS.get(k, str(k)): v for k, v in exif.items()}
    sub = {ExifTags.TAGS.get(k, str(k)): v for k, v in exif.get_ifd(0x8769).items()} if exif else {}
    gps = {ExifTags.GPSTAGS.get(k, str(k)): v for k, v in exif.get_ifd(0x8825).items()} if exif else {}
    camera = " ".join(str(tags.get(k) or "").strip("\x00 ") for k in ("Make", "Model")).strip()
    if camera:
        f.indicator("camera", camera, "the photo's EXIF", "the camera or phone that took it")
    if tags.get("Software"):
        f.indicator("software", str(tags["Software"]).strip("\x00 "), "the photo's EXIF", "the software that saved it")
    taken = str(sub.get("DateTimeOriginal") or tags.get("DateTime") or "").strip("\x00 ")
    if taken:
        f.indicator("taken", taken + (f" {sub['OffsetTimeOriginal']}" if sub.get("OffsetTimeOriginal") else ""),
                    "the photo's EXIF", "when it was taken, by the device's clock")  # fmt: skip
    if sub.get("OffsetTimeOriginal"):
        f.indicator(
            "utc_offset",
            str(sub["OffsetTimeOriginal"]).strip("\x00 "),
            "the photo's EXIF",
            "the device's time zone when it was taken",
        )
    for tag in ("Artist", "Copyright", "XPAuthor"):
        val = tags.get(tag)
        if isinstance(val, bytes):
            val = val.decode("utf-16-le", errors="ignore") if tag == "XPAuthor" else val.decode(errors="ignore")
        if val and str(val).strip("\x00 "):
            f.add(
                "names",
                str(val).strip("\x00 "),
                f"the photo's EXIF ({tag})",
                "the name the camera or software writes into its photos",
            )
    if gps.get("GPSLatitude") and gps.get("GPSLongitude"):
        try:
            lat = sum(_ratio(x) / 60**i for i, x in enumerate(gps["GPSLatitude"])) * GPS_REF.get(
                str(gps.get("GPSLatitudeRef")), 1
            )
            lon = sum(_ratio(x) / 60**i for i, x in enumerate(gps["GPSLongitude"])) * GPS_REF.get(
                str(gps.get("GPSLongitudeRef")), 1
            )
        except TypeError:
            lat = lon = 0.0
        if lat or lon:
            f.indicator(
                "gps", f"{lat:.5f}, {lon:.5f}", "the photo's EXIF (GPS)", "where the photo was taken, by the device"
            )
    warnings = []
    if not tags and not gps:
        warnings.append("No hidden data: WhatsApp, Instagram, Facebook and most apps remove it when a photo is sent. "
                        "A photo sent as a file or by email often keeps it. A photo with none may still be someone "
                        "else's: run an image search on it from the case.")  # fmt: skip
    return {"kind": "image", "label": "Photo", "found": f.found, "indicators": f.indicators,
            "facts": {"size": f"{size[0]}x{size[1]}", "format": img.format or ""}, "warnings": warnings}  # fmt: skip


def read_document(data: bytes) -> dict[str, Any]:
    facts = parse_document(data)
    f = _Found()
    kind = "PDF" if data.startswith(b"%PDF") else "document"
    for i, author in enumerate(facts.get("authors") or []):
        f.add("names", author, f"the {kind}'s properties", "the author" if i == 0 else "the last person to edit it")
    if facts.get("company"):
        f.add(
            "employer", facts["company"], f"the {kind}'s properties", "the organisation the software is registered to"
        )
    for s in facts.get("software") or []:
        f.indicator("software", s, f"the {kind}'s properties", "the program that made it")
    for key in ("created", "modified"):
        if facts.get(key):
            f.indicator(
                "taken", f"{key} {facts[key]}", f"the {kind}'s properties", f"when it was {key}, by the author's clock"
            )
    warnings = [] if facts else [f"The {kind} has no author or software recorded."]
    return {"kind": "document", "label": kind if kind == "PDF" else "Office document", "found": f.found,
            "indicators": f.indicators, "facts": {k: v for k, v in facts.items() if k in ("title",)}, "warnings": warnings}  # fmt: skip


# ---------------------------------------------------------------------------- entry
def read(data: bytes, filename: str = "", other: str = "") -> dict[str, Any]:
    """What one piece of client evidence says about the person. Returns ``{"needs_participant": [...]}`` for a
    chat when it isn't said which participant is the person."""
    name = filename.casefold()
    if data[:4] == b"PK\x03\x04":
        try:
            z = zipfile.ZipFile(io.BytesIO(data))
        except zipfile.BadZipFile as exc:
            raise EvidenceError("That ZIP file can't be opened") from exc
        chats = [
            n for n in z.namelist() if n.lower().endswith(".txt") and ("chat" in n.lower() or len(z.namelist()) < 3)
        ]
        if chats:  # WhatsApp's export with media
            info = z.getinfo(chats[0])
            if info.file_size > MAX_TEXT:
                raise EvidenceError("The chat log is larger than 20 MB")
            return read_whatsapp(z.read(info).decode("utf-8-sig", errors="replace"), other)
        if any(n == "[Content_Types].xml" or n == "meta.xml" for n in z.namelist()):
            return read_document(data)
        raise EvidenceError("Argus doesn't recognise this ZIP: upload a WhatsApp chat export, or an Office document")
    if data.startswith(b"%PDF"):
        return read_document(data)
    if data[:3] == b"\xff\xd8\xff" or data[:8] == b"\x89PNG\r\n\x1a\n" or data[:4] in (b"II*\x00", b"MM\x00*") or (
        data[:4] == b"RIFF" and data[8:12] == b"WEBP") or data[4:12] in (b"ftypheic", b"ftypmif1"):  # fmt: skip
        return read_image(data)
    if name.endswith(".eml") or _looks_like_email(data):
        return read_email(data)
    text = data[:MAX_TEXT].decode("utf-8-sig", errors="replace")
    if text.lstrip().startswith("{"):
        try:
            d = json.loads(text)
        except ValueError as exc:
            raise EvidenceError("That JSON file can't be read") from exc
        if isinstance(d, dict) and "messages" in d and "participants" in d:
            return read_meta_chat(d, other)
        if isinstance(d, dict) and "messages" in d:
            return read_telegram(d, other)
        raise EvidenceError("Argus doesn't recognise this JSON: upload Telegram's result.json or a Meta message_1.json")
    if any(WHATSAPP_LINE.match(ln) for ln in text.splitlines()[:20]):
        return read_whatsapp(text, other)
    raise EvidenceError("Argus doesn't recognise this file. It reads emails (.eml), WhatsApp, Telegram, Instagram and "
                        "Messenger chat exports, photos, PDFs and Office documents.")  # fmt: skip


def suggestion(record_id: str, item: dict[str, str]) -> dict[str, Any]:
    import hashlib

    from argus.intel.subjects import SUGGESTION_LABELS

    sid = (
        "s_"
        + hashlib.sha256(f"evidence|{record_id}|{item['field']}|{item['value'].casefold()}".encode()).hexdigest()[:12]
    )
    return {"id": sid, "field": item["field"], "label": SUGGESTION_LABELS[item["field"]], "value": item["value"],
            "why": item["note"], "via": "evidence", "from": item["source"], "candidate": None, "evidence": record_id,
            "status": "pending"}  # fmt: skip
