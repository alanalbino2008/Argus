"""The US civil aircraft register (FAA), searched by owner name from the FAA's own weekly download.

Every US-registered aircraft is on the FAA register with its registered owner's name and address. The FAA
publishes the whole register as a free download, *ReleasableAircraft.zip*, updated daily: ``MASTER.txt`` (one
line per aircraft) and ``ACFTREF.txt`` (the make and model for each model code).

Argus downloads it from ``ARGUS_FAA_REGISTRY_URL`` (or reads a saved copy, ``ARGUS_FAA_REGISTRY_FILE``: the zip
or a folder holding ``MASTER.txt``), keeps it on disk, refreshes it weekly, and scans it for a name. The file is
large (about 60 MB zipped), so it is read line by line and never held in memory whole, and only when a person's
name is searched. Off unless one of the two settings is given.
"""

from __future__ import annotations

import asyncio
import csv
import io
import logging
import os
import tempfile
import time
import zipfile
from pathlib import Path
from typing import Any

import aiohttp

from argus.core.settings import get_settings
from argus.intel.names import similarity

log = logging.getLogger(__name__)
REFRESH = 7 * 86400
MAX_DOWNLOAD = 400 * 1024 * 1024  # the zip is about 60 MB: anything this large is not the register
MAX_UNZIPPED = 2 * 1024 * 1024 * 1024  # and MASTER.txt about 200 MB: guards against a zip bomb
MATCH = 0.92
MAX_RECORDS = 15
PEOPLE = {"1": "Individual", "4": "Co-owned", "9": "Non-citizen co-owned"}
PAGE = "https://registry.faa.gov/AircraftInquiry/Search/NNumberResult?nNumberTxt={}"
_lock: asyncio.Lock | None = None
_models: dict[str, str] = {}


def _folder() -> Path:
    return Path(tempfile.gettempdir()) / "argus-faa"


def configured() -> bool:
    s = get_settings()
    return bool(s.faa_registry_url or s.faa_registry_file)


def _master_path() -> Path | None:
    """Where MASTER.txt is: a saved copy, or the extracted download."""
    s = get_settings()
    if s.faa_registry_file:
        given = Path(s.faa_registry_file)
        if given.is_dir():
            return given / "MASTER.txt" if (given / "MASTER.txt").exists() else None
        if given.suffix.lower() == ".zip" and given.exists():
            return _extract(given)
        return given if given.exists() else None
    master = _folder() / "MASTER.txt"
    return master if master.exists() else None


def _extract(archive: Path) -> Path | None:
    """MASTER.txt and ACFTREF.txt out of the zip. Each is written beside its final name and then swapped in,
    so a search reading the register while it is refreshed sees the old file or the new one, never half."""
    out = _folder()
    out.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(archive) as z:
        for member in z.infolist():
            base = Path(member.filename).name.upper()
            if base not in ("MASTER.TXT", "ACFTREF.TXT"):
                continue
            if member.file_size > MAX_UNZIPPED:
                raise zipfile.BadZipFile(f"{base} is {member.file_size} bytes: larger than the register can be")
            target = out / base.replace(".TXT", ".txt")
            part = target.with_suffix(".part")
            with z.open(member) as src, part.open("wb") as dst:
                while chunk := src.read(1 << 20):
                    dst.write(chunk)
            os.replace(part, target)
    master = out / "MASTER.txt"
    return master if master.exists() else None


async def ensure(http: Any) -> Path | None:
    """The register on disk, downloaded or refreshed when a week old. None when off or unavailable."""
    global _lock
    s = get_settings()
    if s.faa_registry_file:
        return await asyncio.to_thread(_master_path)
    if not s.faa_registry_url:
        return None
    _lock = _lock or asyncio.Lock()
    async with _lock:
        master = _folder() / "MASTER.txt"
        if master.exists() and time.time() - master.stat().st_mtime < REFRESH:
            return master
        try:
            _folder().mkdir(parents=True, exist_ok=True)
            archive = _folder() / "ReleasableAircraft.zip"
            part = archive.with_suffix(".part")
            async with http.get(s.faa_registry_url) as resp:
                if resp.status != 200:
                    log.warning("FAA register download answered %s", resp.status)
                    return master if master.exists() else None
                size = 0
                with part.open("wb") as f:  # streamed to disk: the zip is never held in memory whole
                    async for chunk in resp.content.iter_chunked(1 << 20):
                        size += len(chunk)
                        if size > MAX_DOWNLOAD:
                            raise OSError(f"the download passed {MAX_DOWNLOAD} bytes: not the register")
                        f.write(chunk)
            os.replace(part, archive)
            extracted = await asyncio.to_thread(_extract, archive)
            _models.clear()  # make and model names are read again from the new ACFTREF.txt
            return extracted
        except (aiohttp.ClientError, OSError, TimeoutError, zipfile.BadZipFile) as exc:
            # a failed refresh keeps the copy already on disk
            log.warning("FAA register download failed: %s", exc)
            return master if master.exists() else None


def _load_models(master: Path) -> dict[str, str]:
    if _models:
        return _models
    ref = master.with_name("ACFTREF.txt")
    if ref.exists():
        with ref.open(encoding="latin-1", newline="") as f:
            for row in csv.reader(f):
                if len(row) >= 3 and row[0].strip() and row[0].strip() != "CODE":
                    _models[row[0].strip()] = " ".join(f"{row[1].strip()} {row[2].strip()}".split())
    return _models


def _person(raw: str) -> str:
    """The register writes "SURNAME GIVEN MIDDLE": return "Given Middle Surname"."""
    words = raw.split()
    if len(words) < 2:
        return raw.title()
    return " ".join([*words[1:], words[0]]).title()


def _date(raw: str) -> str:
    raw = raw.strip()
    return f"{raw[:4]}-{raw[4:6]}-{raw[6:8]}" if len(raw) == 8 and raw.isdigit() else ""


def search_file(master: Path, name: str) -> list[dict[str, Any]]:
    """Aircraft registered to a person of this name (as owner or co-owner), from MASTER.txt."""
    words = name.upper().split()
    if len(words) < 2:
        return []
    surname = words[-1].encode()
    models = _load_models(master)
    out: list[dict[str, Any]] = []
    with master.open("rb") as f:
        header = next(f, b"").decode("latin-1")
        cols = {c.strip().upper(): i for i, c in enumerate(next(csv.reader(io.StringIO(header)), []))}

        def col(row: list[str], key: str) -> str:
            i = cols.get(key)
            return row[i].strip() if i is not None and i < len(row) else ""

        for line in f:
            if surname not in line.upper():
                continue
            row = next(csv.reader(io.StringIO(line.decode("latin-1"))), [])
            owners = [col(row, "NAME"), *(col(row, f"OTHER NAMES({n})") for n in range(1, 6))]
            match = next((o for o in owners if o and max(similarity(name, _person(o), kind="person"),
                                                          similarity(name, o.title(), kind="person")) >= MATCH), None)  # fmt: skip
            if match is None or (col(row, "TYPE REGISTRANT") not in PEOPLE and match == owners[0]):
                continue
            n_number = "N" + col(row, "N-NUMBER")
            out.append({k: v for k, v in {
                "register": "US aircraft register (FAA)", "name": _person(match), "n_number": n_number,
                "aircraft": models.get(col(row, "MFR MDL CODE"), ""), "year": col(row, "YEAR MFR"),
                "registrant": PEOPLE.get(col(row, "TYPE REGISTRANT"), "Co-owner") if match == owners[0] else "Co-owner",
                "street": " ".join(x for x in (col(row, "STREET"), col(row, "STREET2")) if x).title(),
                "town": col(row, "CITY").title(), "state": col(row, "STATE"), "zip": col(row, "ZIP CODE")[:5],
                "certificate_issued": _date(col(row, "CERT ISSUE DATE")), "expires": _date(col(row, "EXPIRATION DATE")),
                "url": PAGE.format(n_number[1:]),
            }.items() if v})  # fmt: skip
            if len(out) >= MAX_RECORDS:
                break
    for r in out:
        what = " ".join(x for x in (r.get("year"), r.get("aircraft")) if x) or "an aircraft"
        r["about"] = f"{r['n_number']}: {what}, registered to them ({r['registrant'].lower()})" + (
            f" since {r['certificate_issued']}" if r.get("certificate_issued") else ""
        )
        r["date"] = r.get("certificate_issued", "")
    return out
