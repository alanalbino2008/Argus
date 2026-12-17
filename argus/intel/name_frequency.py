"""How many people share a name (1.224.0), for scoring v2: the same rare name says more than the same "John Smith".

From two public-domain US files, imported as local copies (:mod:`argus.collect.registers`, ``ARGUS_REGISTERS``
including ``names``):

* **surnames**: every surname at least 100 people gave in the 2010 Census, with how many did (US Census Bureau);
* **first names**: every first name given to at least 5 babies of one sex in a year since 1880, summed over the
  years (US Social Security Administration).

:func:`namesakes` estimates how many people in the US have a full name: the population times the share with the
first name times the share with the surname. It is an estimate (first names and surnames are not independent, and
people born abroad aren't in the first-name file), good for telling a one-in-a-country name from a common one.

Every process that scores holds both tables in memory, compactly: a sorted array of 8-byte hashes of the names and
an array of their counts (about 4 MB for both), refreshed when a newer import is finished. Names in neither file,
and names in other scripts, return None: scoring then falls back to the built-in list of common names
(:func:`argus.intel.names.commonness`).
"""

from __future__ import annotations

import asyncio
import hashlib
import logging
from array import array
from bisect import bisect_left
from dataclasses import dataclass
from typing import Any

from sqlalchemy import func, select

from argus.intel.names import fold, person_tokens

logger = logging.getLogger("argus.names")

US_POPULATION = 335_000_000
CENSUS_PEOPLE = 294_977_800  # people the 2010 surname file counts (Smith: 2,442,977 = 828.19 per 100,000)
REFRESH_SECONDS = 600.0
CREDITS = (
    "Surname counts: US Census Bureau, 2010 Census (public domain)",
    "First-name counts: US Social Security Administration (public domain)",
)
REGISTERS = {"surname": "census_surnames", "given": "ssa_names"}


@dataclass(frozen=True)
class Table:
    hashes: array  # sorted 64-bit hashes of folded names
    counts: array  # how many people, in the same order
    total: int  # everyone counted (the share's denominator)
    version: int  # the import it came from

    def count(self, name: str) -> int | None:
        key = _hash(name)
        at = bisect_left(self.hashes, key)
        return int(self.counts[at]) if at < len(self.hashes) and self.hashes[at] == key else None


_tables: dict[str, Table] = {}


def _hash(name: str) -> int:
    return int.from_bytes(hashlib.blake2b(fold(name).encode(), digest_size=8).digest(), "big")


def build(rows: list[tuple[str, int]], *, version: int = 0, total: int | None = None) -> Table:
    """A table from (name, count) pairs."""
    pairs = sorted((_hash(name), max(0, int(count))) for name, count in rows if name)
    hashes, counts = array("Q"), array("Q")
    for key, count in pairs:
        if hashes and hashes[-1] == key:
            counts[-1] += count  # the same name folded (accents dropped)
            continue
        hashes.append(key)
        counts.append(count)
    return Table(hashes, counts, total if total is not None else sum(counts), version)


def install(kind: str, table: Table | None) -> None:
    """Use ``table`` for ``kind`` ("surname" or "given"); None forgets it."""
    if table is None:
        _tables.pop(kind, None)
    else:
        _tables[kind] = table


def loaded() -> dict[str, int]:
    """How many names each table holds (empty when none is loaded)."""
    return {kind: len(t.hashes) for kind, t in _tables.items()}


def namesakes(name: str) -> int | None:
    """About how many people in the US have this full name, or None when it can't be told (no tables, a name of one
    word, or either part in neither file)."""
    if "surname" not in _tables or "given" not in _tables:
        return None
    words = person_tokens(name)
    if len(words) < 2:
        return None
    given = _tables["given"].count(words[0])
    # "O'Brien" is OBRIEN in the Census file, and "Van der Berg" VANDERBERG: try the last words run together too.
    surname = next((n for n in (_tables["surname"].count("".join(words[-k:])) for k in (1, 2, 3)
                                if k < len(words)) if n), None)  # fmt: skip
    if not given or not surname:
        return None
    share = (given / max(1, _tables["given"].total)) * (surname / max(1, _tables["surname"].total))
    return max(1, round(US_POPULATION * share))


async def refresh(db: Any) -> bool:
    """Load the latest finished import of each file, if newer than the one held. True when anything changed."""
    from argus.storage.db import RegisterImportRow, RegisterRecordRow

    changed = False
    for kind, register in REGISTERS.items():
        async with db.session() as s:
            latest = (await s.execute(
                select(func.max(RegisterImportRow.id)).where(RegisterImportRow.register == register,
                                                            RegisterImportRow.status == "ok")
            )).scalar_one_or_none()  # fmt: skip
            if latest is None:
                continue
            current = _tables.get(kind)
            if current is not None and current.version == latest:
                continue
            rows = (await s.execute(
                select(RegisterRecordRow.record_id, RegisterRecordRow.data).where(RegisterRecordRow.register == register)
            )).all()  # fmt: skip
        pairs = [(str(r[0]), int((r[1] or {}).get("count") or 0)) for r in rows]
        # Everyone the 2010 Census counted with a surname (its shares are of this), listed or not.
        total = CENSUS_PEOPLE if kind == "surname" else None
        install(kind, build(pairs, version=latest, total=total))
        changed = True
        logger.info("Name frequencies: %s names loaded (%s)", f"{len(pairs):,}", kind)
    return changed


async def run_forever(db: Any) -> None:
    """Keep the tables current in this process (another process imports the files)."""
    while True:
        try:
            await refresh(db)
        except Exception:  # a failed read keeps the tables held and tries again later
            logger.exception("Name frequencies could not be read")
        await asyncio.sleep(REFRESH_SECONDS)
