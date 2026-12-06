"""When an account is active: the hours of the day it posts at, and whether two accounts keep the same hours.

People post on a daily rhythm: they sleep, work and have free evenings at the same hours whichever site they
use. Two accounts of one person are busy at the same hours of the day; an account eight hours apart from the
confirmed ones is probably someone else's, often in another country.

From an account's public post times (all in UTC) this works out:

* how many posts fall in each hour of the day (``hours_utc``);
* its **busiest hours** and its **quiet stretch**: the six hours in a row with the fewest posts, often
  when its owner sleeps. Sleep is mostly between 01:00 and 07:00 local time, so the quiet stretch hints
  at the owner's time zone. Only a hint: someone who posts only in the evening is as quiet at work;
* the **centre** of its activity in the day (the circular mean of its post hours), which two accounts
  are compared by: it does not depend on guessing when the owner sleeps;
* how alike two accounts' hours are (``alike``, from 0 to 1): the cosine similarity of their hour counts,
  each hour smoothed with its neighbours so a post at 21:58 and one at 22:03 count as the same habit.

A few posts say little, so nothing is compared with fewer than ``MIN_POSTS`` on either side. Matching hours
support an identification and never make one: millions of people in one time zone keep similar hours.
"""

from __future__ import annotations

import math
import re
from typing import Any

MIN_POSTS = 15
ALIKE = 0.85  # this alike or more: the same daily rhythm
UNALIKE = 0.35  # this little alike, with the quiet stretches far apart: probably a different routine
QUIET_HOURS = 6
SLEEP_START_LOCAL = 1  # the quiet stretch usually starts around 01:00 local time
_STAMP = re.compile(r"^\d{4}-\d{2}-\d{2}T(\d{2}):\d{2}")


def profile(stamps: list[str], source: str) -> dict[str, Any] | None:
    """The hours profile of an account from its post times (ISO 8601, UTC); None with too few posts."""
    hours: dict[int, int] = {}
    dates = []
    for stamp in stamps:
        match = _STAMP.match(str(stamp))
        if not match or not str(stamp).endswith(("Z", "+00:00")):
            continue  # only UTC times: a local time without its offset would shift the hours
        hours[int(match.group(1))] = hours.get(int(match.group(1)), 0) + 1
        dates.append(str(stamp)[:10])
    total = sum(hours.values())
    if total < MIN_POSTS:
        return None
    return describe(hours) | {"source": source, "first_post": min(dates), "last_post": max(dates)}


def describe(hours: dict[int, int]) -> dict[str, Any]:
    """Busiest hours, the quiet stretch and the time zone it hints at, for an hour count."""
    total = sum(hours.values())
    busiest = sorted(hours, key=lambda h: -hours[h])[:3]

    def posts(start: int, width: int) -> int:
        return sum(hours.get((start + i) % 24, 0) for i in range(width))

    # The quietest six hours; among equally quiet ones, the one in the middle of the quiet run.
    quiet = min(range(24), key=lambda start: (posts(start, QUIET_HOURS), posts(start - 1, QUIET_HOURS + 2),
                                              posts(start - 2, QUIET_HOURS + 4)))  # fmt: skip
    offset = (SLEEP_START_LOCAL - quiet) % 24
    offset = offset - 24 if offset > 12 else offset
    return {"hours_utc": {str(h): hours[h] for h in sorted(hours)}, "posts": total, "busiest_utc": busiest,
            "quiet_utc": [quiet, (quiet + QUIET_HOURS) % 24], "likely_utc_offset": offset}  # fmt: skip


def _smooth(hours: dict[str, int] | dict[int, int]) -> list[float]:
    counts = {int(k): v for k, v in hours.items()}
    raw = [float(counts.get(h, 0)) for h in range(24)]
    return [raw[(h - 1) % 24] * 0.5 + raw[h] + raw[(h + 1) % 24] * 0.5 for h in range(24)]


def alike(a: dict[str, Any], b: dict[str, Any]) -> float | None:
    """How alike two accounts' daily hours are (0-1); None when either has too few posts to tell."""
    if min(int(a.get("posts") or 0), int(b.get("posts") or 0)) < MIN_POSTS:
        return None
    va, vb = _smooth(a.get("hours_utc") or {}), _smooth(b.get("hours_utc") or {})
    norm = math.sqrt(sum(x * x for x in va)) * math.sqrt(sum(x * x for x in vb))
    return round(sum(x * y for x, y in zip(va, vb, strict=True)) / norm, 2) if norm else None


def centre(hours: dict[str, int] | dict[int, int]) -> float | None:
    """The centre of an account's activity in the day (hours UTC, 0-24): the circular mean of its post hours,
    so 23:00 and 01:00 average to midnight, not noon."""
    x = sum(int(n) * math.cos(2 * math.pi * int(h) / 24) for h, n in hours.items())
    y = sum(int(n) * math.sin(2 * math.pi * int(h) / 24) for h, n in hours.items())
    if math.hypot(x, y) < 1e-9:
        return None  # spread evenly round the clock: no centre
    return (math.atan2(y, x) * 24 / (2 * math.pi)) % 24


def hours_apart(a: dict[str, Any], b: dict[str, Any]) -> float:
    """How many hours apart the centres of two accounts' activity are (0-12)."""
    ca, cb = centre(a.get("hours_utc") or {}), centre(b.get("hours_utc") or {})
    if ca is None or cb is None:
        return 0.0
    gap = abs(ca - cb) % 24
    return round(min(gap, 24 - gap), 1)


def combine(profiles: list[dict[str, Any]]) -> dict[str, Any] | None:
    """One profile from several accounts' hours (the confirmed accounts together)."""
    hours: dict[int, int] = {}
    for p in profiles:
        for h, n in (p.get("hours_utc") or {}).items():
            hours[int(h)] = hours.get(int(h), 0) + int(n)
    return describe(hours) if sum(hours.values()) >= MIN_POSTS else None


def utc(offset: int) -> str:
    return "UTC" if offset == 0 else f"UTC{offset:+d}"
