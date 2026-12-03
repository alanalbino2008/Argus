"""What each plan includes, for workspaces on a server that charges for Argus (see ``hosted``).

| Feature | Personal | Professional | Business |
|---|---|---|---|
| Investigations, cases, evidence, link chart, exports | yes | yes | yes |
| Monitoring and watches (scheduled scans; account, person, breach, fingerprint and brand watches; scheduled reports) | | yes | yes |
| Branded reports (your logo and colours) | | yes | yes |
| Playbooks | | yes | yes |

The free trial includes everything an individual can buy (Professional), so people see it all. A feature a
plan lacks answers ``403`` with ``upgrade`` and says which plans include it. What is already there stays
readable: only starting or changing those things waits.
"""

from __future__ import annotations

import re

LABELS = {
    "monitoring": "Monitoring and watches",
    "branded_reports": "Branded reports",
    "playbooks": "Playbooks",
    "team": "Team tools",
}
# writes that need a feature (reading what already exists is always allowed)
GATED: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"^/api/monitors(/|$)"), "monitoring"),
    (re.compile(r"^/api/cases/[^/]+/watches(/|$)"), "monitoring"),
    (re.compile(r"^/api/exposure/watches(/|$)"), "monitoring"),
    (re.compile(r"^/api/cases/[^/]+/subjects/[^/]+/watch$"), "monitoring"),
    (re.compile(r"^/api/reports/schedules(/|$)"), "monitoring"),
    (re.compile(r"^/api/fingerprint-watches(/[^/]+(/run)?)?$"), "monitoring"),
    (re.compile(r"^/api/brand-watches(/[^/]+(/run)?)?$"), "monitoring"),
    (re.compile(r"^/api/reports/branding(/|$)"), "branded_reports"),
    (re.compile(r"^/api/cases/[^/]+/playbooks$"), "playbooks"),
]  # members and seats are checked where people are added (hosted.check_seat)


def needed(path: str) -> str | None:
    """The feature a write to ``path`` needs, if any."""
    return next((feature for pattern, feature in GATED if pattern.match(path)), None)
