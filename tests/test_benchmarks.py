"""The benchmark script (1.207.0): what it measures is real work, and --check catches a big slowdown only."""

from __future__ import annotations

import json
from pathlib import Path

from argus.intel.query import run_query
from benchmarks import run as bench


def _result(units: dict[str, float], database: str = "sqlite") -> dict:
    return {"database": database, "units": units, "seconds": {k: v / 10 for k, v in units.items()},
            "machine_unit_seconds": 0.1, "python": "3.12", "at": "now"}  # fmt: skip


def test_the_benchmark_graph_and_queries_do_real_work():
    graph = bench.build_graph(domains=5, per_domain=3)
    assert graph.node_count == 5 * (1 + 3 * 2 + 1)
    # A query that matched nothing would time nothing: both benchmark queries must find something.
    assert run_query(graph, 'type:subdomain value~"^host1"')["count"] == 5
    assert run_query(graph, "type:subdomain -[RESOLVES_TO]-> type:ip_address")["count"] == 15


def test_check_flags_a_big_slowdown_but_not_noise_or_drift():
    baseline = _result({"graph.build": 3.0, "tiny": 0.1, "drift": 1.0})
    now = _result({"graph.build": 9.0, "tiny": 0.3, "drift": 2.0})
    slower = bench.check(now, baseline, tolerance=2.5)
    assert len(slower) == 1 and slower[0].startswith("graph.build: 9.00 units, baseline 3.00 (3.0x)")
    # 3x on a benchmark of a few milliseconds is under the noise floor; 2x is within the tolerance.


def test_check_leaves_database_benchmarks_alone_on_another_database():
    baseline = _result({"db.list": 0.1, "jobs.round": 20.0, "graph.build": 3.0})
    now = _result({"db.list": 5.0, "jobs.round": 90.0, "graph.build": 3.1}, database="postgresql")
    assert bench.check(now, baseline, tolerance=2.5) == []
    assert len(bench.check({**now, "database": "sqlite"}, baseline, tolerance=2.5)) == 2


def test_check_ignores_benchmarks_missing_from_either_side():
    assert bench.check(_result({"new": 50.0}), _result({"old": 1.0}), tolerance=2.5) == []


def test_main_writes_results_and_fails_the_check_when_slower(tmp_path: Path, monkeypatch, capsys):
    monkeypatch.setattr(bench, "RESULTS", tmp_path / "results.json")
    monkeypatch.setattr(bench, "BASELINE", tmp_path / "baseline.json")
    monkeypatch.setattr(bench, "run", lambda: _result({"graph.build": 3.0}))
    assert bench.main(["--check"]) == 1  # no baseline yet
    assert bench.main(["--save-baseline"]) == 0
    assert json.loads((tmp_path / "baseline.json").read_text())["units"] == {"graph.build": 3.0}
    assert bench.main(["--check"]) == 0
    monkeypatch.setattr(bench, "run", lambda: _result({"graph.build": 12.0}))
    assert bench.main(["--check"]) == 1
    assert "SLOWER: graph.build" in capsys.readouterr().out
    assert json.loads((tmp_path / "results.json").read_text())["units"] == {"graph.build": 12.0}


async def test_database_benchmarks_run_and_clean_up(tmp_path: Path):
    from sqlalchemy import text

    from argus.storage import Database

    url = f"sqlite+aiosqlite:///{tmp_path}/bench.db"
    out = await bench.database_benchmarks(url)
    assert set(out) == {"db.list_investigations_5k", "jobs.enqueue_claim_finish_200"}
    assert all(v > 0 for v in out.values())
    db = Database(url)
    try:
        async with db.session() as s:
            assert (await s.execute(text("SELECT count(*) FROM jobs"))).scalar() == 0
            assert (await s.execute(text("SELECT count(*) FROM investigations"))).scalar() == 0
    finally:
        await db.dispose()
