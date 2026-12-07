"""Dates as people read and type them: DD/MM/YYYY.

What Argus writes for a person to read (case notes, summaries, the browser) shows a day as DD/MM/YYYY, a
month as MM/YYYY and a moment as DD/MM/YYYY HH:MM (UTC). What it stores and what the API returns stay ISO
8601 (YYYY-MM-DD), the one form every machine reads the same way.

A date typed by a person is read day first (DD/MM/YYYY, with "/", "-", "." or spaces between); a date
written the ISO way (YYYY-MM-DD, as the API and older clients send) is read as well. Nothing is read
month first: 03/01/2019 is the 3rd of January.
"""

from __future__ import annotations

import re
from datetime import date, datetime
from typing import Any

_ISO_DAY = re.compile(r"^(\d{4})-(\d{2})-(\d{2})")
_ISO_MONTH = re.compile(r"^(\d{4})-(\d{2})$")
_ISO_TIME = re.compile(r"^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2})")
_TYPED = re.compile(r"^\s*(\d{1,2})\s*[/.\- ]\s*(\d{1,2})\s*[/.\- ]\s*(\d{4})\s*$")
PROMPT = "Give the date as DD/MM/YYYY"


def parse_day(text: Any) -> date:
    """A typed date: DD/MM/YYYY (or D/M/YYYY, with - or . between), or YYYY-MM-DD. Raises ValueError."""
    value = str(text or "").strip()
    try:
        if m := _TYPED.match(value):
            return date(int(m[3]), int(m[2]), int(m[1]))
        if re.fullmatch(r"\d{4}-\d{2}-\d{2}", value):
            return date.fromisoformat(value)
    except ValueError as exc:
        raise ValueError(f"{value} is not a date: {PROMPT}") from exc
    raise ValueError(PROMPT)


def dmy(value: Any, *, time: bool = False) -> str:
    """A date (or an ISO string) for a person to read: DD/MM/YYYY, MM/YYYY for a month, and with ``time``
    DD/MM/YYYY HH:MM for a moment. Anything else is returned as it is ("" for nothing)."""
    if value is None or value == "":
        return ""
    if isinstance(value, datetime):
        return value.strftime("%d/%m/%Y %H:%M" if time else "%d/%m/%Y")
    if isinstance(value, date):
        return value.strftime("%d/%m/%Y")
    text = str(value).strip()
    if time and (m := _ISO_TIME.match(text)):
        return f"{m[3]}/{m[2]}/{m[1]} {m[4]}:{m[5]}"
    if m := _ISO_DAY.match(text):
        return f"{m[3]}/{m[2]}/{m[1]}"
    if m := _ISO_MONTH.match(text):
        return f"{m[2]}/{m[1]}"
    return text
