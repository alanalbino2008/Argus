"""Argus benchmarks (1.207.0): how long the work that grows with a customer's data takes.

    python benchmarks/run.py                 # run, print, write benchmarks/results.json
    python benchmarks/run.py --check         # also fail if anything is much slower than benchmarks/baseline.json
    python benchmarks/run.py --save-baseline # make this run the baseline

Each result is in **machine units**: its time divided by the time a fixed pure-Python workload takes on the same
computer, measured first. A laptop and a CI runner of different speeds then give comparable numbers, so CI can
catch a change that makes something several times slower without failing because its runner is slow today.

``--check`` fails when a benchmark takes more than ``--tolerance`` (default 2.5) times its baseline. That is
deliberately loose: it catches a slow query, an accidental N+1 or a quadratic loop, not a 10% drift.

With ``ARGUS_TEST_DATABASE_URL`` set, the database benchmarks run on that database (PostgreSQL), else on SQLite
in a temporary folder.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import platform
import statistics
import sys
import tempfile
import time
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT.parent))

from argus.core.graph import IntelligenceGraph  # noqa: E402
from argus.core.models import Entity, EntityType, Relation, RelationType  # noqa: E402

RESULTS, BASELINE = ROOT / "results.json", ROOT / "baseline.json"


# ---------------------------------------------------------------------------- timing
def calibrate() -> float:
    """Seconds a fixed pure-Python workload takes here (the best of five): the unit results are given in."""

    def work() -> int:
        total = 0
        table: dict[int, int] = {}
        for i in range(400_000):
            table[i % 1000] = table.get(i % 1000, 0) + i
            total += len(str(i))
        return total + sum(table.values())

    best = []
    for _ in range(5):
        start = time.perf_counter()
        work()
        best.append(time.perf_counter() - start)
    return min(best)


def best_of(repeat: int, fn: Callable[[], Any]) -> float:
    times = []
    for _ in range(repeat):
        start = time.perf_counter()
        fn()
        times.append(time.perf_counter() - start)
    return statistics.median(times)


async def best_of_async(repeat: int, fn: Callable[[], Awaitable[Any]]) -> float:
    times = []
    for _ in range(repeat):
        start = time.perf_counter()
        await fn()
        times.append(time.perf_counter() - start)
    return statistics.median(times)


# ---------------------------------------------------------------------------- the graph
def build_graph(domains: int = 400, per_domain: int = 12) -> IntelligenceGraph:
    """A large scan: ``domains`` domains, each with subdomains resolving to shared IPs, plus emails and accounts."""
    graph = IntelligenceGraph()
    for d in range(domains):
        domain = Entity.create(EntityType.DOMAIN, f"company{d}.example")
        graph.add_entity(domain, is_seed=d == 0)
        for s in range(per_domain):
            sub = Entity.create(EntityType.SUBDOMAIN, f"host{s}.company{d}.example")
            ip = Entity.create(EntityType.IP_ADDRESS, f"10.{d % 250}.{s}.{(d * 7 + s) % 250}")
            graph.add_entity(sub)
            graph.add_entity(ip)
            graph.add_relation(Relation.create(sub.id, domain.id, RelationType.SUBDOMAIN_OF))
            graph.add_relation(Relation.create(sub.id, ip.id, RelationType.RESOLVES_TO))
        email = Entity.create(EntityType.EMAIL, f"admin@company{d}.example")
        graph.add_entity(email)
        graph.add_relation(Relation.create(domain.id, email.id, RelationType.BELONGS_TO))
    return graph


def graph_benchmarks() -> dict[str, float]:
    from argus.intel.query import run_query

    out = {"graph.build_10k": best_of(3, build_graph)}
    graph = build_graph()
    out["graph.to_dict_10k"] = best_of(5, graph.to_dict)
    out["query.type_filter"] = best_of(5, lambda: run_query(graph, 'type:subdomain value~"^host1"'))
    out["query.traversal"] = best_of(5, lambda: run_query(graph, "type:subdomain -[RESOLVES_TO]-> type:ip_address"))
    return out


# ---------------------------------------------------------------------------- evidence sealing
def sealing_benchmarks() -> dict[str, float]:
    from argus.security.crypto import SecretBox

    box = SecretBox("benchmark-encryption-key-0123456789abcdef")
    data = os.urandom(8 * 1024 * 1024)
    sealed = box.seal_bytes(data, "argus-evidence:bench")
    return {"evidence.seal_8mb": best_of(5, lambda: box.seal_bytes(data, "argus-evidence:bench")),
            "evidence.open_8mb": best_of(5, lambda: box.open_bytes(sealed, "argus-evidence:bench"))}  # fmt: skip


# ---------------------------------------------------------------------------- the database
async def database_benchmarks(url: str) -> dict[str, float]:
    from sqlalchemy import text

    from argus.jobs.queue import JobQueue
    from argus.storage import Database
    from argus.storage.db import InvestigationRow
    from argus.storage.migrate import upgrade_database
    from argus.storage.repository import InvestigationRepository

    db = Database(url)
    await upgrade_database(db)
    out: dict[str, float] = {}
    try:
        async with db.session() as s, s.begin():
            await s.execute(text("DELETE FROM jobs WHERE kind = 'bench.job'"))
            await s.execute(text("DELETE FROM investigations WHERE id LIKE 'bench!_%' ESCAPE '!'"))
            start = datetime(2026, 1, 1, tzinfo=UTC)
            for i in range(5000):
                s.add(InvestigationRow(id=f"bench_{i:05d}", workspace_id="ws_default", target=f"t{i}.example",
                                       target_type="domain", status="completed", created_at=start + timedelta(minutes=i),
                                       node_count=i % 100, edge_count=0, data={"name": f"scan {i}"}))  # fmt: skip
        repo = InvestigationRepository(db)
        out["db.list_investigations_5k"] = await best_of_async(
            5, lambda: repo.list_investigations(workspace_id="ws_default", limit=50, offset=2500)
        )

        queue = JobQueue(db)

        async def jobs_round() -> None:
            for _ in range(200):
                await queue.enqueue("bench.job")
            while (job := await queue.claim("bench:1", ["bench.job"], 60)) is not None:
                await queue.complete(job.id, "bench:1", {})

        out["jobs.enqueue_claim_finish_200"] = await best_of_async(3, jobs_round)
    finally:
        async with db.session() as s, s.begin():
            await s.execute(text("DELETE FROM jobs WHERE kind = 'bench.job'"))
            await s.execute(text("DELETE FROM investigations WHERE id LIKE 'bench!_%' ESCAPE '!'"))
        await db.dispose()
    return out


# ---------------------------------------------------------------------------- running
def run() -> dict[str, Any]:
    unit = calibrate()
    seconds: dict[str, float] = {}
    seconds.update(graph_benchmarks())
    seconds.update(sealing_benchmarks())
    url = os.environ.get("ARGUS_TEST_DATABASE_URL")
    # In memory where the system has it, so the job numbers measure Argus rather than this computer's disk.
    # (TemporaryDirectory makes its own private, randomly named folder there.)
    shm = "/dev/shm"  # noqa: S108
    with tempfile.TemporaryDirectory(dir=shm if Path(shm).is_dir() else None) as tmp:
        seconds.update(asyncio.run(database_benchmarks(url or f"sqlite+aiosqlite:///{tmp}/bench.db")))
    return {"machine_unit_seconds": round(unit, 4), "database": "postgresql" if url else "sqlite",
            "python": platform.python_version(), "at": datetime.now(UTC).isoformat(timespec="seconds"),
            "seconds": {k: round(v, 4) for k, v in seconds.items()},
            "units": {k: round(v / unit, 3) for k, v in seconds.items()}}  # fmt: skip


NOISE = 0.25  # machine units: a difference smaller than this is timer noise, whatever the ratio


def check(result: dict[str, Any], baseline: dict[str, Any], tolerance: float) -> list[str]:
    """The benchmarks more than ``tolerance`` times slower than the baseline (in machine units).

    A benchmark also has to be at least ``NOISE`` units slower, so one that takes a few milliseconds isn't failed
    by a busy moment on the runner."""
    slower = []
    same_database = result.get("database") == baseline.get("database")
    for name, base in baseline.get("units", {}).items():
        if not same_database and name.startswith(("db.", "jobs.")):
            continue  # a baseline from SQLite says nothing about PostgreSQL, and the reverse
        now = result["units"].get(name)
        if now is not None and base > 0 and now > base * tolerance and now - base >= NOISE:
            slower.append(f"{name}: {now:.2f} units, baseline {base:.2f} ({now / base:.1f}x)")
    return slower


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--check", action="store_true", help="fail if much slower than the baseline")
    parser.add_argument("--tolerance", type=float, default=2.5)
    parser.add_argument("--save-baseline", action="store_true")
    args = parser.parse_args(argv)
    result = run()
    width = max(len(k) for k in result["units"])
    print(f"machine unit: {result['machine_unit_seconds']} s  (Python {result['python']}, {result['database']})")
    for name, units in result["units"].items():
        print(f"  {name:<{width}}  {result['seconds'][name] * 1000:9.1f} ms  {units:8.2f} units")
    RESULTS.write_text(json.dumps(result, indent=2) + "\n")
    if args.save_baseline:
        BASELINE.write_text(json.dumps({k: result[k] for k in ("python", "database", "units")}, indent=2) + "\n")
        print(f"baseline saved to {BASELINE}")
    if args.check:
        if not BASELINE.exists():
            print("no baseline: run with --save-baseline first")
            return 1
        slower = check(result, json.loads(BASELINE.read_text()), args.tolerance)
        for line in slower:
            print(f"SLOWER: {line}")
        return 1 if slower else 0
    return 0


if __name__ == "__main__":
    sys.exit(main())
