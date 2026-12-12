"""The person's own data exports: what their accounts hold about them, as starting points for the search.

Every large platform lets its users download a copy of their account ("Download your information", Google
Takeout, LinkedIn's data archive, X's archive). That copy holds what no outside search can see: every email
address and phone number on the account, the usernames and names it had before, the jobs and schools on it,
the other networks linked to it and the apps signed in with it.

For researching yourself, or a person who hands you their export, it is the richest starting point there is.
This reads one export (a ZIP file) and lists what it says about the **account owner**:

* names, usernames (and earlier ones), email addresses (and earlier ones), phone numbers;
* the account's own address, and the websites and other accounts it lists;
* the town it gives, and its employers and schools (LinkedIn's dated positions, Facebook's work and education);
* the apps and websites signed in with it, and the places it was used from (town and country only: IP
  addresses are not kept).

**Only the owner's own files are opened.** Contacts, friends, followers, connections, messages, comments and
posts are about other people, and are never read: each platform's reader names the files it opens, and
everything else in the archive is left unread (and counted). Nothing found is added by itself: each detail is a
suggestion, with the file it came from, for the analyst to accept or dismiss. The archive itself isn't kept;
its SHA-256 hash is, with the list of files read.
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import re
import zipfile
from collections import Counter
from collections.abc import Callable
from datetime import datetime, timezone
from typing import Any

MAX_UPLOAD = 100 * 1024 * 1024  # exports with photos and videos are larger: ask for the one without
MAX_MEMBER = 20 * 1024 * 1024  # decompressed, per file read
MAX_FILES_READ = 60
MAX_FOUND = 200
MAX_APPS = 100
MAX_PLACES = 30
PLATFORMS = ("Google", "Facebook", "Instagram", "LinkedIn", "X", "TikTok", "Snapchat")
FIELD_NOTE = {
    "names": "a name on the account", "usernames": "a username of the account", "emails": "an email address on the account",
    "phones": "a phone number on the account", "profiles": "the account itself", "websites": "a website the account lists",
    "city": "the town the account gives", "employer": "the current job on the account",
    "past_employers": "an earlier job on the account", "schools": "a school or university on the account",
}  # fmt: skip
EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
PHONE_AFTER = re.compile(r"(?:phone|sms|mobile)[^+\d]{0,40}(\+?\d[\d ()-]{6,20}\d)", re.I)
X_HOSTS = ("t.co",)  # X's own link shortener: not a website of theirs


class ExportError(ValueError):
    """The file can't be read as an export; the message is safe to show."""


def _fix(value: Any) -> str:
    """Meta's exports write UTF-8 text as if it were Latin-1 ("JosÃ©"): undo that."""
    text = str(value or "").strip()
    try:
        return text.encode("latin-1").decode("utf-8")
    except (UnicodeEncodeError, UnicodeDecodeError):
        return text


def _year(value: Any) -> str:
    if isinstance(value, (int, float)) and value > 0:
        try:
            return str(datetime.fromtimestamp(value, tz=timezone.utc).year)
        except (OverflowError, OSError, ValueError):
            return ""
    m = re.search(r"(19|20)\d{2}", str(value or ""))
    return m.group(0) if m else ""


class _Reader:
    def __init__(self, z: zipfile.ZipFile):
        self.z = z
        self.names = [n for n in z.namelist() if not n.endswith("/")]
        self.read_files: list[str] = []
        self.found: list[dict[str, str]] = []
        self.apps: list[dict[str, str]] = []
        self.places: Counter[str] = Counter()
        self.positions: list[dict[str, str]] = []
        self.platforms: list[str] = []

    # -------------------------------------------------------------------------------- reading files
    def find(self, *suffixes: str) -> list[str]:
        """Members whose path ends with one of ``suffixes`` (case-insensitive), in archive order."""
        low = [s.lower() for s in suffixes]
        return [n for n in self.names if any(n.lower().endswith(s) for s in low)]

    def raw(self, name: str) -> bytes:
        if len(self.read_files) >= MAX_FILES_READ:
            raise ExportError("The export has more files to read than Argus reads at once")
        with self.z.open(name) as stream:
            data = stream.read(MAX_MEMBER + 1)
        if len(data) > MAX_MEMBER:
            return b""  # a file this large isn't a profile: skipped
        self.read_files.append(name)
        return data

    def json(self, name: str) -> Any:
        text = self.raw(name).decode("utf-8", errors="replace")
        if name.lower().endswith(".js"):  # X: "window.YTD.account.part0 = [...]"
            text = text[text.find("=") + 1 :] if "=" in text.split("\n", 1)[0] else text
        try:
            return json.loads(text)
        except ValueError:
            return None

    def csv(self, name: str, first_column: str) -> list[dict[str, str]]:
        """A LinkedIn CSV: some begin with notes before the header row."""
        text = self.raw(name).decode("utf-8-sig", errors="replace")
        lines = text.splitlines()
        start = next((i for i, ln in enumerate(lines) if ln.startswith(first_column)), None)
        if start is None:
            return []
        return [{k.strip(): (v or "").strip() for k, v in row.items() if k} for row in
                csv.DictReader(io.StringIO("\n".join(lines[start:])))]  # fmt: skip

    def add(self, field: str, value: Any, source: str, note: str = "") -> None:
        text = " ".join(_fix(value).split())[:300]
        if field == "usernames":
            text = text.lstrip("@")
        if not text or len(self.found) >= MAX_FOUND:
            return
        if any(f["field"] == field and f["value"].casefold() == text.casefold() for f in self.found):
            return
        self.found.append({"field": field, "value": text, "source": source, "note": note or FIELD_NOTE[field]})

    def app(self, name: Any, source: str, since: Any = "") -> None:
        text = " ".join(_fix(name).split())[:120]
        if text and len(self.apps) < MAX_APPS and text.casefold() not in {a["name"].casefold() for a in self.apps}:
            self.apps.append({"name": text, "source": source, "since": _year(since)})

    def place(self, *parts: Any) -> None:
        text = ", ".join(p for p in (_fix(x) for x in parts) if p)
        if text:
            self.places[text[:120]] += 1

    # -------------------------------------------------------------------------------- the platforms
    def google(self) -> bool:
        if not any(n.startswith("Takeout/") for n in self.names):
            return False
        for name in self.find("Profile/Profile.json"):
            d = self.json(name) or {}
            src = "Google Takeout (Profile.json)"
            self.add("names", d.get("displayName") or (d.get("name") or {}).get("formattedName"), src)
            for e in d.get("emails") or []:
                self.add("emails", (e or {}).get("value"), src)
        for name in self.find("SubscriberInfo.html"):
            text = re.sub(r"<[^>]+>", " ", self.raw(name).decode("utf-8", errors="replace"))
            src = "Google Takeout (Google Account, subscriber information)"
            for m in EMAIL.findall(text):
                self.add("emails", m, src, "an email address on the account (its own, or for recovery)")
            for m in PHONE_AFTER.findall(text):
                self.add("phones", m, src, "a phone number on the account (for sign-in or recovery)")
        for name in self.find("channels/channel.csv"):
            for row in self.csv(name, "Channel ID"):
                if row.get("Channel ID"):
                    self.add("profiles", f"https://www.youtube.com/channel/{row['Channel ID']}",
                             "Google Takeout (YouTube channel.csv)", "their YouTube channel")  # fmt: skip
                self.add("names", row.get("Channel title") or row.get("Channel Title"), "Google Takeout (YouTube channel.csv)",
                         "the name of their YouTube channel")  # fmt: skip
        return True

    def facebook(self) -> bool:
        files = self.find("profile_information/profile_information.json")
        if not files:
            return False
        for name in files:
            p = (self.json(name) or {}).get("profile_v2") or {}
            src = "Facebook export (profile_information.json)"
            self.add("names", (p.get("name") or {}).get("full_name"), src)
            for n in [*(p.get("previous_names") or []), *(p.get("other_names") or [])]:
                self.add("names", (n or {}).get("name"), src, "an earlier or other name on the account")
            emails = p.get("emails") or {}
            for e in emails.get("emails") or []:
                self.add("emails", e, src)
            for e in emails.get("previous_emails") or []:
                self.add("emails", e, src, "an email address the account had before")
            for ph in p.get("phone_numbers") or []:
                self.add("phones", (ph or {}).get("phone_number"), src)
            if p.get("username"):
                self.add("usernames", p["username"], src)
            if p.get("profile_uri"):
                self.add("profiles", p["profile_uri"], src)
            for w in p.get("websites") or []:
                self.add("websites", (w or {}).get("address"), src)
            self.add("city", (p.get("current_city") or {}).get("name"), src)
            home = (p.get("hometown") or {}).get("name")
            if home:
                self.place(home)
            for s in (p.get("screen_names") or {}).get("screen_names") or []:
                for n in (s or {}).get("names") or []:
                    self.add(
                        "usernames",
                        (n or {}).get("name"),
                        src,
                        f"their {s.get('service_name') or 'other'} name, listed on Facebook",
                    )
            for w in p.get("work_experiences") or []:
                employer = _fix((w or {}).get("employer"))
                if not employer:
                    continue
                current = not w.get("end_timestamp")
                self.add("employer" if current else "past_employers", employer, src)
                self.positions.append({"org": employer, "title": _fix(w.get("title")), "from": _year(w.get("start_timestamp")),
                                       "to": "" if current else _year(w.get("end_timestamp")), "source": src})  # fmt: skip
            for e in p.get("education_experiences") or []:
                self.add("schools", (e or {}).get("name"), src)
        for name in self.find("apps_and_websites.json"):
            for a in (self.json(name) or {}).get("installed_apps_v2") or []:
                self.app((a or {}).get("name"), "Facebook export (apps and websites)", (a or {}).get("added_timestamp"))
        for name in self.find("account_activity.json"):
            for a in (self.json(name) or {}).get("account_activity_v2") or []:
                self.place((a or {}).get("city"), (a or {}).get("country"))
        return True

    def instagram(self) -> bool:
        files = self.find("personal_information/personal_information.json")
        if not files:
            return False
        for name in files:
            src = "Instagram export (personal_information.json)"
            for u in (self.json(name) or {}).get("profile_user") or []:
                m = (u or {}).get("string_map_data") or {}

                def val(key: str, m: dict[str, Any] = m) -> str:
                    return _fix((m.get(key) or {}).get("value"))

                self.add("names", val("Name"), src)
                self.add("emails", val("Email"), src)
                self.add("phones", val("Phone Number"), src)
                if val("Username"):
                    self.add("usernames", val("Username"), src)
                    self.add("profiles", f"https://www.instagram.com/{val('Username')}", src)
                self.add("websites", val("Website"), src)
        return True

    def linkedin(self) -> bool:
        if not self.find("Profile.csv") or not (self.find("Positions.csv") or self.find("Email Addresses.csv")):
            return False
        for name in self.find("Profile.csv"):
            src = "LinkedIn export (Profile.csv)"
            for row in self.csv(name, "First Name"):
                full = " ".join(x for x in (row.get("First Name"), row.get("Last Name")) if x)
                self.add("names", full, src)
                if row.get("Maiden Name"):
                    self.add("names", " ".join(x for x in (row.get("First Name"), row["Maiden Name"]) if x), src,
                             "their name with the maiden name on the account")  # fmt: skip
                self.add("city", (row.get("Geo Location") or "").split(",")[0], src)
                for w in re.findall(r"https?://[^\s,\]\[]+", row.get("Websites") or ""):
                    self.add("websites", w, src)
                for h in re.split(r"[,\s\[\]]+", row.get("Twitter Handles") or ""):
                    if h:
                        self.add("usernames", h, src, "their X (Twitter) handle, listed on LinkedIn")
        for name in self.find("Email Addresses.csv"):
            for row in self.csv(name, "Email Address"):
                self.add("emails", row.get("Email Address"), "LinkedIn export (Email Addresses.csv)")
        for name in self.find("PhoneNumbers.csv"):
            for row in self.csv(name, "Extension") or self.csv(name, "Number"):
                self.add("phones", row.get("Number"), "LinkedIn export (PhoneNumbers.csv)")
        for name in self.find("Positions.csv"):
            src = "LinkedIn export (Positions.csv)"
            for row in self.csv(name, "Company Name"):
                org = row.get("Company Name") or ""
                if not org:
                    continue
                current = not row.get("Finished On")
                self.add("employer" if current else "past_employers", org, src)
                self.positions.append({"org": org, "title": row.get("Title") or "", "from": _year(row.get("Started On")),
                                       "to": "" if current else _year(row.get("Finished On")), "source": src})  # fmt: skip
                if row.get("Location"):
                    self.place(row["Location"])
        for name in self.find("Education.csv"):
            for row in self.csv(name, "School Name"):
                self.add("schools", row.get("School Name"), "LinkedIn export (Education.csv)")
        return True

    def x(self) -> bool:
        files = self.find("data/account.js")
        if not files:
            return False
        for name in files:
            src = "X archive (account.js)"
            for item in self.json(name) or []:
                a = (item or {}).get("account") or {}
                self.add("emails", a.get("email"), src)
                if a.get("username"):
                    self.add("usernames", a["username"], src)
                    self.add("profiles", f"https://x.com/{a['username']}", src)
                self.add("names", a.get("accountDisplayName"), src)
        for name in self.find("data/profile.js"):
            for item in self.json(name) or []:
                d = ((item or {}).get("profile") or {}).get("description") or {}
                site = str(d.get("website") or "")
                if site and not any(h in site for h in X_HOSTS):
                    self.add("websites", site, "X archive (profile.js)")
                if d.get("location"):
                    self.place(d["location"])
        for name in self.find("data/screen-name-change.js"):
            for item in self.json(name) or []:
                c = ((item or {}).get("screenNameChange") or {}).get("screenNameChange") or {}
                self.add(
                    "usernames",
                    c.get("changedFrom"),
                    "X archive (screen-name-change.js)",
                    "a username the account had before",
                )
        for name in self.find("data/phone-number.js"):
            for item in self.json(name) or []:
                self.add("phones", ((item or {}).get("device") or {}).get("phoneNumber"), "X archive (phone-number.js)")
        for name in self.find("data/connected-application.js"):
            for item in self.json(name) or []:
                a = (item or {}).get("connectedApplication") or {}
                self.app(a.get("name"), "X archive (connected applications)", a.get("approvedAt"))
        return True

    def tiktok(self) -> bool:
        files = self.find("user_data.json") + self.find("user_data_tiktok.json")
        if not files:
            return False
        for name in files:
            d = self.json(name) or {}
            prof = ((d.get("Profile") or {}).get("Profile Information") or {}).get("ProfileMap") or {}
            src = "TikTok export (user_data.json)"
            if prof.get("userName"):
                self.add("usernames", prof["userName"], src)
                self.add("profiles", f"https://www.tiktok.com/@{prof['userName']}", src)
            self.add("names", prof.get("displayName"), src)
            self.add("emails", prof.get("emailAddress"), src)
            self.add("phones", prof.get("telephoneNumber"), src)
        return True

    def snapchat(self) -> bool:
        files = self.find("json/account.json")
        if not files:
            return False
        for name in files:
            basic = (self.json(name) or {}).get("Basic Information") or {}
            src = "Snapchat export (account.json)"
            self.add("usernames", basic.get("Username"), src)
            self.add("names", basic.get("Name"), src)
        for name in self.find("json/account_history.json"):
            d = self.json(name) or {}
            src = "Snapchat export (account_history.json)"
            for e in d.get("Display Name Change") or []:
                self.add("names", (e or {}).get("Display Name"), src, "a name the account had")
            for e in d.get("Email Change") or []:
                self.add("emails", (e or {}).get("Email Address"), src, "an email address the account had")
            for e in d.get("Mobile Number Change") or []:
                self.add("phones", (e or {}).get("Mobile Number"), src, "a phone number the account had")
        return True


READERS: dict[str, Callable[[_Reader], bool]] = {
    "Google": _Reader.google, "Facebook": _Reader.facebook, "Instagram": _Reader.instagram,
    "LinkedIn": _Reader.linkedin, "X": _Reader.x, "TikTok": _Reader.tiktok, "Snapchat": _Reader.snapchat,
}  # fmt: skip


def read(data: bytes, filename: str = "") -> dict[str, Any]:
    """What one export says about its owner. Raises :class:`ExportError` when it isn't one Argus can read."""
    if len(data) > MAX_UPLOAD:
        raise ExportError("The export is larger than 100 MB: download it again without photos and videos")
    try:
        z = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile as exc:
        raise ExportError("That isn't a ZIP file: upload the export as the platform gave it") from exc
    with z:
        r = _Reader(z)
        current = ""
        try:
            for current, reader in READERS.items():
                if reader(r):
                    r.platforms.append(current)
        except (KeyError, AttributeError, TypeError, RuntimeError, zipfile.BadZipFile, NotImplementedError) as exc:
            # a file laid out differently from the format Argus knows (or an encrypted archive)
            raise ExportError(f"Part of the {current} export couldn't be read ({type(exc).__name__})") from exc
        if not r.platforms:
            raise ExportError("Argus doesn't recognise this export. It reads Google Takeout and the exports of Facebook, "
                              "Instagram, LinkedIn, X, TikTok and Snapchat (choose the JSON format where offered).")  # fmt: skip
        unread = len(r.names) - len(set(r.read_files))
    return {
        "platforms": r.platforms, "filename": filename[:200], "size": len(data),
        "sha256": hashlib.sha256(data).hexdigest(), "files_read": r.read_files, "files_unread": unread,
        "found": r.found, "apps": r.apps, "positions": r.positions[:50],
        "places": [{"place": p, "count": n} for p, n in r.places.most_common(MAX_PLACES)],
    }  # fmt: skip


def suggestion(export_id: str, item: dict[str, str]) -> dict[str, Any]:
    """One detail from an export, as a suggestion to accept or dismiss."""
    from argus.intel.subjects import SUGGESTION_LABELS

    sid = (
        "s_"
        + hashlib.sha256(f"export|{export_id}|{item['field']}|{item['value'].casefold()}".encode()).hexdigest()[:12]
    )
    return {"id": sid, "field": item["field"], "label": SUGGESTION_LABELS[item["field"]], "value": item["value"],
            "why": item["note"], "via": "export", "from": item["source"], "candidate": None, "export": export_id,
            "status": "pending"}  # fmt: skip
