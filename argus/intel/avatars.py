"""Profile-picture fingerprints: the same photo on two sites is strong evidence of one person.

People reuse their profile picture across platforms far more consistently than their handle. Argus
fetches each account's picture **on the server** (through the case's route, never in the
investigator's browser) and computes a *perceptual hash* (dHash): a 64-bit fingerprint that
survives resizing and recompression, so the same photo served at different sizes by GitHub and
Reddit still matches, while different photos do not.

Pictures that carry no identity are ignored, so they never link strangers:

* blank and single-colour images (most sites' default avatar);
* the default pictures that are not plain: Gravatar's grey silhouette, X/Twitter's default, Mastodon's
  "missing" picture, Reddit's default Snoos and Twitch's defaults, recognised by their address
  (``DEFAULT_URL``) and by their fingerprint (``DEFAULT_PICTURES``);
* images too small, too large or not images at all.

A **mirrored** copy matches too: selfies are often flipped left to right by the camera or an app.

Matches are only ever made between accounts on *different* platforms (:func:`same_platform`), so two
users who both kept one site's default picture are never linked. A match is graded **strong**, not
verified: someone can copy another person's photo.
"""

from __future__ import annotations

import asyncio
import io
import re
from typing import Any

from PIL import Image, UnidentifiedImageError

MAX_AVATAR = 2 * 1024 * 1024
MAX_PIXELS = 16_000_000
MATCH_DISTANCE = 6  # of 64 bits; re-encoded copies of one photo are typically 0-4 apart
# Default pictures that are not a flat colour (fingerprinted from the sites' own files, 2026).
DEFAULT_PICTURES = {
    "14284c8696cc0f03",  # Gravatar "mystery person"
    "4c327169713369c4",  # X/Twitter default profile picture
    "2bd4f0e871322408",  # Mastodon "missing.png"
    "38c4d1f4d4e87979",  # Reddit's default Snoos (every colour gives this fingerprint)
    "324d9696cc3323c4",  # Twitch default
}
DEFAULT_URL = re.compile(r"default_profile|/avatars/defaults/|avatar_default|user-default-pictures|missing\.png|"
                         r"[?&]d=(mp|mm|mystery|blank)\b|default[-_]?avatar|/default\.(png|jpe?g|gif|svg)|"
                         r"placeholder|anonymous[-_]?(user|avatar)", re.I)  # fmt: skip


def fingerprint(data: bytes) -> str | None:
    """dHash of an image as 16 hex digits, or None if it says nothing about identity."""
    try:
        with Image.open(io.BytesIO(data)) as img:
            width, height = img.size
            if width < 16 or height < 16 or width * height > MAX_PIXELS:
                return None
            img.seek(0)  # first frame of an animated avatar
            grey = img.convert("L").resize((9, 8), Image.Resampling.LANCZOS)
            pixels = list(grey.tobytes())  # 72 grey levels, row by row
    except (UnidentifiedImageError, OSError, ValueError, Image.DecompressionBombError, EOFError):
        return None
    if max(pixels) - min(pixels) < 12:  # blank or a flat colour: a default avatar
        return None
    bits = 0
    for row in range(8):
        for col in range(8):
            bits = (bits << 1) | (pixels[row * 9 + col] > pixels[row * 9 + col + 1])
    ones = bin(bits).count("1")
    if ones <= 3 or ones >= 61:  # a plain gradient: too little detail to tell people apart
        return None
    return f"{bits:016x}"


def distance(a: str, b: str) -> int:
    return bin(int(a, 16) ^ int(b, 16)).count("1")


def mirrored(h: str) -> str:
    """The fingerprint of the picture flipped left to right, worked out from the fingerprint itself.

    Each bit says whether a pixel is brighter than its right-hand neighbour; flipped, the row runs the other
    way, so its bits are reversed and inverted (pixels exactly as bright as their neighbour aside: the
    matching distance allows for those)."""
    value = int(h, 16)
    out = 0
    for row in range(8):
        bits = (value >> (8 * (7 - row))) & 0xFF
        flipped = int(f"{bits:08b}"[::-1], 2) ^ 0xFF
        out = (out << 8) | flipped
    return f"{out:016x}"


def is_default(h: str | None) -> bool:
    return bool(h) and any(distance(h, d) <= MATCH_DISTANCE for d in DEFAULT_PICTURES)  # type: ignore[arg-type]


def picture_match(a: str | None, b: str | None) -> str | None:
    """ "same", "mirrored" (one is the other flipped) or None. Default pictures never match."""
    if not a or not b or is_default(a) or is_default(b):
        return None
    if distance(a, b) <= MATCH_DISTANCE:
        return "same"
    return "mirrored" if distance(a, mirrored(b)) <= MATCH_DISTANCE else None


def same_picture(a: str | None, b: str | None) -> bool:
    return picture_match(a, b) is not None


def same_platform(a: str | None, b: str | None) -> bool:
    """Two accounts on one site: their pictures are never compared (both may be that site's default)."""
    pa, pb = str(a or "").strip().lower(), str(b or "").strip().lower()
    return bool(pa) and pa == pb


async def fetch_fingerprint(session: Any, url: str | None) -> str | None:
    """Download a profile picture (HTTPS only, up to 2 MB) and fingerprint it. Never raises."""
    if not url or not url.startswith("https://") or DEFAULT_URL.search(url):
        return None  # no picture, or the site's default one
    try:
        async with session.get(url, headers={"Accept": "image/*"}) as resp:
            if resp.status != 200:
                return None
            content = getattr(resp, "content", None)
            data = await content.read(MAX_AVATAR + 1) if content is not None else await resp.read()
    except asyncio.CancelledError:
        raise
    except Exception:  # noqa: BLE001 - a missing picture is never worth failing a profile for
        return None
    if len(data) > MAX_AVATAR:
        return None
    found = await asyncio.to_thread(fingerprint, data)
    return None if is_default(found) else found
