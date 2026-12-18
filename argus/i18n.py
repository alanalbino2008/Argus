"""The interface's languages, for the few words the server writes into what the analyst edits (1.239.0).

The browser translates the interface itself (``frontend/src/i18n.ts``). The server uses the same catalogues,
``argus/web/locales/<code>.json``, for text it creates in the analyst's language: a report template's headings and
hints. A sentence a catalogue doesn't have stays in English.
"""

from __future__ import annotations

import json
from functools import cache
from pathlib import Path
from typing import Any

LOCALES = Path(__file__).parent / "web" / "locales"
# code -> (name in itself, direction); frontend/src/i18n.ts and argus/web/js/lang.js keep the same list
LANGUAGES: dict[str, tuple[str, str]] = {
    "en": ("English", "ltr"),
    "ar": ("العربية", "rtl"),
    "es": ("Español", "ltr"),
    "fr": ("Français", "ltr"),
}


def known(code: str | None) -> str:
    """``code`` when Argus has that language, otherwise English."""
    return code if code in LANGUAGES else "en"


@cache
def catalogue(code: str) -> dict[str, Any]:
    code = known(code)
    if code == "en":
        return {}
    data = json.loads((LOCALES / f"{code}.json").read_text(encoding="utf-8"))
    return data if isinstance(data, dict) else {}


def translate(text: str, code: str | None) -> str:
    entry = catalogue(known(code)).get(text)
    return entry if isinstance(entry, str) and entry else text
