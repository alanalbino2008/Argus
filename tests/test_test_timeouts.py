"""1.197.0: a stalled test fails after a time limit, naming itself, instead of holding CI until the job is cancelled."""

from __future__ import annotations

import subprocess
import sys
import textwrap


def test_every_test_has_a_time_limit(request):
    assert request.config.pluginmanager.hasplugin("timeout")
    assert 30 <= float(request.config.getini("timeout")) <= 300


def test_a_stalled_test_fails_and_the_rest_still_run(tmp_path):
    (tmp_path / "test_stall.py").write_text(
        textwrap.dedent("""
        import asyncio

        async def test_waits_forever():
            await asyncio.Event().wait()

        def test_after():
            assert True
    """)
    )
    args = [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "-o", "asyncio_mode=auto", "--timeout=2"]
    run = subprocess.run([*args, str(tmp_path)], capture_output=True, text=True, timeout=120)  # noqa: S603
    assert run.returncode == 1
    assert "FAILED" in run.stdout and "test_waits_forever" in run.stdout and "Timeout" in run.stdout
    assert "1 failed, 1 passed" in run.stdout
