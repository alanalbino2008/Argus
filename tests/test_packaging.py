"""Every file the app needs at run time must be in the installed package, not only in the source tree.

Tests and local runs read the source tree, so a file missing from ``package-data`` goes unnoticed until
it is deployed: the vendored fonts were missing from every image until 1.128.1 (the interface fell back
to system fonts and the browser logged 404s)."""

from __future__ import annotations

import fnmatch
from pathlib import Path

import pytest

tomllib = pytest.importorskip("tomllib")  # Python 3.11+; the check is the same on every version

ROOT = Path(__file__).resolve().parents[1]


def _matches(rel: str, patterns: list[str]) -> bool:
    # setuptools globs do not cross directories: "web/vendor/*" does not include "web/vendor/fonts/x".
    return any(fnmatch.fnmatchcase(rel, p) and rel.count("/") == p.count("/") for p in patterns)


def test_every_runtime_file_is_packaged():
    patterns = tomllib.loads((ROOT / "pyproject.toml").read_text())["tool"]["setuptools"]["package-data"]["argus"]
    missing = [
        f.relative_to(ROOT / "argus").as_posix()
        for f in (ROOT / "argus").rglob("*")
        if f.is_file() and "__pycache__" not in f.parts and f.suffix not in (".py", ".pyc")
        and not _matches(f.relative_to(ROOT / "argus").as_posix(), patterns)
    ]  # fmt: skip
    assert not missing, f"add these to [tool.setuptools.package-data] in pyproject.toml: {missing}"


def test_built_wheel_contains_the_fonts(tmp_path):
    import subprocess
    import sys
    import zipfile

    pytest.importorskip("build")
    subprocess.run([sys.executable, "-m", "build", "--wheel", "--outdir", str(tmp_path), str(ROOT)],  # noqa: S603
                   check=True, capture_output=True)  # fmt: skip
    names = zipfile.ZipFile(next(tmp_path.glob("*.whl"))).namelist()
    assert "argus/web/vendor/fonts/fonts.css" in names
    assert any(n.endswith("inter-latin-wght-normal.woff2") for n in names)


def test_the_accepted_pillow_advisory_stays_unreachable():
    """CI's audit accepts CVE-2026-137940 (a crash in Pillow's ImageMath) only because nothing here uses it."""
    assert [str(p) for p in (ROOT / "argus").rglob("*.py") if "ImageMath" in p.read_text(encoding="utf-8")] == []
