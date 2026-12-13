"""1.179.0: evidence from the client: an email from the person, a chat export, a file they sent."""

from __future__ import annotations

import io
import json
import zipfile

import pytest
from PIL import Image

from argus.intel import client_evidence as CE
from tests.test_subjects import create, sj  # noqa: F401  (fixture)

EML = b"""Received: from mail.example.net (mail.example.net [203.0.113.9])
\tby mx.client.example (Postfix) with ESMTPS id 1; Mon, 3 Nov 2026 21:15:03 +0000
Received: from [192.168.1.20] (host-81-2-69-160.example.com [81.2.69.160])
\tby mail.example.net with ESMTPSA; Mon, 3 Nov 2026 21:15:01 +0000
Authentication-Results: mx.client.example; spf=pass smtp.mailfrom=example.net; dkim=pass header.d=example.net; dmarc=pass
DKIM-Signature: v=1; a=rsa-sha256; d=example.net; s=sel; b=abc
X-Originating-IP: [81.2.69.160]
From: "Captain Mark Ellis" <mark.ellis@example.net>
Reply-To: real.person@example.org
To: client@example.com
Subject: My situation
Date: Mon, 3 Nov 2026 22:14:58 +0100
Message-ID: <abc123@mail.example.net>
X-Mailer: Microsoft Outlook 16.0
MIME-Version: 1.0
Content-Type: text/plain; charset=utf-8

Please send it to my wallet 1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2 or IBAN GB82 WEST 1234 5698 7654 32.
My other number is +44 7700 900123 and my page https://www.instagram.com/mark.ellis.official
"""

WHATSAPP = """03/11/2026, 21:15 - Messages and calls are end-to-end encrypted.
03/11/2026, 21:15 - Client Name: Hello
03/11/2026, 21:16 - +44 7700 900456: Hi dear, email me at mark.private@example.org
it is safer there
04/11/2026, 09:02 - +44 7700 900456: <Media omitted>
04/11/2026, 23:40 - +44 7700 900456: pay here paypal.me/x https://paypal.me/markellis and add me @markellis_real
04/11/2026, 23:41 - Client Name: ok, my email is client.self@example.com
"""

IOS = """[03/11/2026, 21:15:03] Jane Client: hi
[03/11/2026, 21:16:10] Mark: wa.me/447700900789 is my work line
"""

TELEGRAM = {"name": "Mark", "type": "personal_chat", "messages": [
    {"id": 1, "type": "message", "date": "2026-11-03T21:15:00", "from": "Mark E", "from_id": "user123456789",
     "text": ["contact ", {"type": "mention", "text": "@mark_alt"}, " or mark.tg@example.org"],
     "text_entities": [{"type": "plain", "text": "contact "}, {"type": "mention", "text": "@mark_alt"}]},
    {"id": 2, "type": "message", "date": "2026-11-03T21:16:00", "from": "Client", "from_id": "user1",
     "text": "my number +44 7700 900999"},
]}  # fmt: skip

META = {"participants": [{"name": "Mark Ellis"}, {"name": "Client"}], "messages": [
    {"sender_name": "Mark Ellis", "timestamp_ms": 1762204500000, "content": "write to mark.ig@example.org"},
    {"sender_name": "Client", "timestamp_ms": 1762204600000, "content": "client.ig@example.com"},
]}  # fmt: skip


def jpeg_with_exif() -> bytes:
    img = Image.new("RGB", (40, 30), "red")
    exif = Image.Exif()
    exif[0x010F] = "Apple"  # Make
    exif[0x0110] = "iPhone 13"  # Model
    exif[0x013B] = "Mark Ellis"  # Artist
    gps = {1: "N", 2: (53.0, 48.0, 0.0), 3: "W", 4: (1.0, 32.0, 24.0)}
    exif[0x8825] = gps
    buf = io.BytesIO()
    img.save(buf, "JPEG", exif=exif)
    return buf.getvalue()


def test_email_headers():
    r = CE.read(EML, "message.eml")
    got = {(f["field"], f["value"]) for f in r["found"]}
    assert {("emails", "mark.ellis@example.net"), ("emails", "real.person@example.org"), ("names", "Captain Mark Ellis"),
            ("phones", "+44 7700 900123"), ("wallets", "1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2"), ("profiles", "https://www.instagram.com/mark.ellis.official")} <= got  # fmt: skip
    assert ("emails", "client@example.com") not in got  # the To header is the client
    ind = {(i["kind"], i["value"]) for i in r["indicators"]}
    assert {("ip", "81.2.69.160"), ("domain", "example.net"), ("software", "Microsoft Outlook 16.0"),
            ("utc_offset", "+01:00"),
            ("payment", "GB82WEST12345698765432")} <= ind  # fmt: skip
    assert not any(v.startswith("192.168.") for _, v in ind)
    assert r["facts"]["spf"] == "pass" and not r["warnings"]
    forged = CE.read(EML.replace(b"d=example.net; s=sel", b"d=mailer.example; s=sel"))
    assert any("isn't the domain that signed" in w for w in forged["warnings"])


def test_whatsapp_reads_only_their_side():
    first = CE.read(WHATSAPP.encode(), "WhatsApp Chat with +44 7700 900456.txt")
    assert first == {"needs_participant": ["+44 7700 900456", "Client Name"]}
    r = CE.read(WHATSAPP.encode(), "chat.txt", other="+44 7700 900456")
    got = {(f["field"], f["value"]) for f in r["found"]}
    assert {
        ("phones", "+44 7700 900456"),
        ("emails", "mark.private@example.org"),
        ("usernames", "markellis_real"),
    } <= got
    assert ("emails", "client.self@example.com") not in got
    assert ("payment", "https://paypal.me/markellis") in {(i["kind"], i["value"]) for i in r["indicators"]}
    assert r["facts"]["their_messages"] == 3 and r["facts"]["first"] == "2026-11-03"
    assert r["facts"]["hours"][23] == 1 and r["facts"]["hours"][9] == 0  # media skipped

    ios = CE.read(IOS.encode(), other="mark")
    assert ("phones", "+447700900789") in {(f["field"], f["value"]) for f in ios["found"]}
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("WhatsApp Chat with Mark.txt", IOS)
        z.writestr("IMG-0001.jpg", b"\xff\xd8\xff")
    assert CE.read(buf.getvalue(), "WhatsApp Chat.zip", other="Mark")["kind"] == "whatsapp"


def test_telegram_and_meta_chats():
    r = CE.read(json.dumps(TELEGRAM).encode(), "result.json", other="Mark E")
    got = {(f["field"], f["value"]) for f in r["found"]}
    assert {("usernames", "mark_alt"), ("emails", "mark.tg@example.org"), ("names", "Mark E")} <= got
    assert ("phones", "+44 7700 900999") not in got
    assert ("telegram_id", "123456789") in {(i["kind"], i["value"]) for i in r["indicators"]}
    m = CE.read(json.dumps(META).encode(), "message_1.json", other="Mark Ellis")
    got = {(f["field"], f["value"]) for f in m["found"]}
    assert ("emails", "mark.ig@example.org") in got and ("emails", "client.ig@example.com") not in got


def test_files_they_sent():
    r = CE.read(jpeg_with_exif(), "photo.jpg")
    ind = {i["kind"]: i["value"] for i in r["indicators"]}
    assert ind["camera"] == "Apple iPhone 13" and ind["gps"] == "53.80000, -1.54000"
    assert ("names", "Mark Ellis") in {(f["field"], f["value"]) for f in r["found"]}
    plain = io.BytesIO()
    Image.new("RGB", (10, 10)).save(plain, "PNG")
    assert "No hidden data" in CE.read(plain.getvalue(), "x.png")["warnings"][0]
    pdf = b"%PDF-1.4\n1 0 obj << /Author (Mark Ellis) /Producer (Microsoft Word) /Company (Acme Shipping) >> endobj\n%%EOF"
    d = CE.read(pdf, "letter.pdf")
    got = {(f["field"], f["value"]) for f in d["found"]}
    assert ("names", "Mark Ellis") in got


@pytest.mark.parametrize("data", [b"just some text", b'{"a": 1}', b"PK\x03\x04broken"])
def test_unrecognised_files_are_refused(data):
    with pytest.raises(CE.EvidenceError):
        CE.read(data, "x.bin")


def test_in_a_case(sj):  # noqa: F811
    c, _scans, case_id = sj
    sid = create(c, case_id).json()["id"]
    base = f"/api/cases/{case_id}/subjects/{sid}/evidence"
    up = {"file": ("chat.txt", WHATSAPP.encode(), "text/plain")}
    assert c.post(base, files=up, data={"source": "short"}).status_code == 422
    ask = c.post(base, files=up, data={"source": "Chat exported by the client on 05/11/2026"})
    assert ask.status_code == 200 and ask.json()["needs_participant"][0] == "+44 7700 900456"
    r = c.post(base, files=up, data={"source": "Chat exported by the client on 05/11/2026", "other": "+44 7700 900456"})
    assert r.status_code == 201, r.text
    body = r.json()
    ev = body["evidence"]
    assert ev["kind"] == "whatsapp" and ev["capture"] and ev["other"] == "+44 7700 900456"
    pending = [x for x in body["subject"]["suggestions"] if x.get("evidence") == ev["id"]]
    assert {"mark.private@example.org", "markellis_real"} <= {x["value"] for x in pending}
    assert all(x["via"] == "evidence" for x in pending) and body["suggested"] == len(pending)
    captures = c.get(f"/api/cases/{case_id}").json()
    assert ev["capture"] in json.dumps(captures)  # kept as case evidence
    again = c.post(
        base, files=up, data={"source": "Chat exported by the client on 05/11/2026", "other": "+44 7700 900456"}
    )
    assert again.status_code == 409
    eml = c.post(
        base, files={"file": ("m.eml", EML, "message/rfc822")}, data={"source": "Email forwarded by the client"}
    )
    assert eml.status_code == 201 and eml.json()["evidence"]["kind"] == "email"

    gone = c.delete(f"{base}/{ev['id']}")
    assert gone.status_code == 200 and not any(x.get("evidence") == ev["id"] for x in gone.json()["suggestions"])
    assert [x["kind"] for x in gone.json()["client_evidence"]] == ["email"]
    assert c.delete(f"{base}/{ev['id']}").status_code == 404
