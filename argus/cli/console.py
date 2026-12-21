"""Command-line interface (CLI) for Argus OSINT Platform with Rich styling."""

from __future__ import annotations

import argparse
import asyncio
import ipaddress
import os
import re
import sys
from datetime import UTC
from pathlib import Path
from typing import Any

from rich.console import Console
from rich.panel import Panel
from rich.progress import BarColumn, Progress, SpinnerColumn, TextColumn, TimeElapsedColumn
from rich.table import Table

from argus.core.engine import ArgusEngine
from argus.core.events import Event, EventType, event_bus
from argus.core.models import EntityType, ScanConfig

console = Console()

BANNER = r"""[bold cyan]
    ___     ____     ______  __  __   _____
   /   |   / __ \   / ____/ / / / /  / ___/
  / /| |  / /_/ /  / / __  / / / /   \__ \
 / ___ | / _, _/  / /_/ / / /_/ /   ___/ /
/_/  |_|/_/ |_|   \____/  \____/   /____/
[/bold cyan]
[dim cyan]» Next-Generation OSINT & Graph Link Analysis Platform «[/dim cyan]
"""


def detect_target_type(target: str) -> EntityType:
    """Smart heuristic to auto-detect entity type from user string input."""
    target_clean = target.strip()

    # 1. IP Address
    try:
        ipaddress.ip_address(target_clean)
        return EntityType.IP_ADDRESS
    except ValueError:
        pass

    # 2. Cryptocurrency wallet (checksum verified, so a random string is never mistaken for one)
    from argus.intel.crypto import classify

    if classify(target_clean) is not None:
        return EntityType.CRYPTO_WALLET

    # 2. Email Address
    if re.match(r"^[^@]+@[^@]+\.[^@]+$", target_clean):
        return EntityType.EMAIL

    # 3. Domain or Subdomain
    if re.match(r"^[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$", target_clean) and not target_clean.startswith("@"):
        return EntityType.DOMAIN

    # 4. Phone Number
    if re.match(r"^\+?[0-9\s().-]{7,20}$", target_clean) and sum(c.isdigit() for c in target_clean) >= 7:
        return EntityType.PHONE

    # 5. A company name ("Acme Holdings Ltd") or a person's full name ("Jane Roe")
    from argus.intel.names import LEGAL_FORMS

    words = target_clean.split()
    if len(words) >= 2 and all(re.fullmatch(r"[^\W\d_][\w.'&,-]*", w) for w in words):
        if words[-1].lower().strip(".,") in LEGAL_FORMS - {"the", "and", "group"}:
            return EntityType.ORGANIZATION
        return EntityType.PERSON

    # 5. Default to Username
    return EntityType.USERNAME


async def run_cli_scan(
    target: str,
    entity_type_str: str | None = None,
    max_depth: int = 2,
    enabled_modules: list | None = None,
    export_json: str | None = None,
    export_csv: str | None = None,
    allow_private: bool = False,
    passive_only: bool = False,
):
    """Run an investigation directly from the terminal with real-time Rich UI."""
    console.print(BANNER)

    # Detect entity type if not explicitly supplied
    entity_type = EntityType(entity_type_str.lower()) if entity_type_str else detect_target_type(target)

    if not allow_private:
        from argus.security.network import validate_scan_target

        try:
            validate_scan_target(target, entity_type)
        except ValueError as exc:
            console.print(
                f"[bold red]✗ {exc}[/bold red]\n[dim]Use --allow-private only for authorised internal assessments.[/dim]"
            )
            sys.exit(2)

    console.print(
        Panel(
            f"[bold white]Target:[/bold white] [green]{target}[/green]   "
            f"[bold white]Detected Type:[/bold white] [yellow]{entity_type.value.upper()}[/yellow]   "
            f"[bold white]Max Recursion Depth:[/bold white] [magenta]{max_depth}[/magenta]",
            title="[bold cyan]Investigation Parameters[/bold cyan]",
            border_style="cyan",
        )
    )

    config = ScanConfig(
        target=target,
        target_type=entity_type,
        max_depth=max_depth,
        enabled_modules=enabled_modules,
        concurrency_limit=15,
        timeout_seconds=10.0,
        allow_private_targets=allow_private,
        passive_only=passive_only,
    )

    engine = ArgusEngine(config)

    # Real-time event listener for CLI output
    async def cli_event_listener(event: Event):
        if event.type == EventType.ENTITY_DISCOVERED:
            data = event.data.get("entity", {})
            etype = data.get("type", "entity").upper()
            label = data.get("label", "")
            mod = event.data.get("source_module", "")
            console.print(
                f"[dim]{event.timestamp.strftime('%H:%M:%S')}[/dim] [bold green]+[/bold green] [{etype}] [white]{label}[/white] [dim](via {mod})[/dim]"
            )

    event_bus.subscribe_all(cli_event_listener)

    console.print("\n[bold yellow]⚡ Launching recursive reconnaissance pipeline...[/bold yellow]\n")

    with Progress(
        SpinnerColumn(),
        TextColumn("[bold cyan]{task.description}[/bold cyan]"),
        BarColumn(),
        TimeElapsedColumn(),
        console=console,
    ) as progress:
        task = progress.add_task("[cyan]Investigating attack surface...", total=None)
        graph = await engine.start()
        progress.update(task, completed=100, description="[bold green]✓ Investigation Complete[/bold green]")

    # Print summary results table
    table = Table(title=f"Discovered Intelligence Topology: {target}", border_style="cyan")
    table.add_column("Category", style="cyan", justify="left")
    table.add_column("Count", style="green", justify="right")
    table.add_column("Sample Entities", style="white", justify="left")

    analytics = graph.compute_analytics()
    for category, count in analytics.get("entities_by_type", {}).items():
        sample_nodes = [e.label for e in graph.get_all_entities() if e.type.value == category][:3]
        samples_str = ", ".join(sample_nodes)
        if count > 3:
            samples_str += f", +{count - 3} more"
        table.add_row(category.upper(), str(count), samples_str)

    console.print("\n", table)

    # Top Pivots / Hubs
    hubs = analytics.get("top_hubs", [])
    if hubs:
        hubs_table = Table(title="Top Graph Pivots & High-Degree Hubs", border_style="magenta")
        hubs_table.add_column("Entity Label", style="white")
        hubs_table.add_column("Type", style="yellow")
        hubs_table.add_column("Connections", style="green", justify="right")
        for hub in hubs[:5]:
            hubs_table.add_row(hub["label"], hub["type"].upper(), str(hub["degree"]))
        console.print(hubs_table)

    # Exports
    if export_json:
        import json

        # Write off the event loop: file I/O blocks.
        await asyncio.to_thread(Path(export_json).write_text, json.dumps(graph.to_dict(), indent=2), "utf-8")
        console.print(f"\n[green]✓ Graph exported to JSON:[/green] {export_json}")

    if export_csv:
        await asyncio.to_thread(Path(export_csv).write_text, graph.to_maltego_csv(), "utf-8")
        console.print(f"[green]✓ Maltego CSV exported to:[/green] {export_csv}")

    console.print(
        f"\n[bold green]Done.[/bold green] Discovered [bold]{graph.node_count}[/bold] entities and [bold]{graph.edge_count}[/bold] relationships."
    )


async def load_demo_cli() -> None:
    from argus.core.settings import get_settings
    from argus.demo import DEMO_TARGET, load_demo
    from argus.storage.db import Database
    from argus.storage.migrate import upgrade_database
    from argus.storage.repository import InvestigationRepository

    db = Database(get_settings().database_url)
    try:
        await upgrade_database(db)
        inv_id = await load_demo(InvestigationRepository(db))
    finally:
        await db.dispose()
    console.print(f"[bold green]✓ Demo investigation loaded:[/bold green] {DEMO_TARGET} ({inv_id})")
    console.print(f"[dim]Open the web UI → History, or visit /?inv={inv_id}[/dim]")


async def reset_authenticator_cli(email: str) -> int:
    """Clear an account's authenticator app and recovery codes; its next sign-in sets them up again."""
    from argus.core.settings import get_settings
    from argus.security.auth import SYSTEM
    from argus.storage.db import Database
    from argus.storage.security_repo import AuditLog
    from argus.storage.user_repo import UserRepository

    db = Database(get_settings().database_url)
    try:
        users = UserRepository(db)
        user = await users.find_by_email(email.strip().lower())
        if user is None:
            console.print(f"[red]No account with the email {email}[/red]")
            return 1
        await users.reset_authenticator(user["id"])
        await AuditLog(db).record(SYSTEM, "account.mfa_reset", user["id"], details={"via": "cli"})
        console.print(
            f"[green]{email}: signed out everywhere; the next sign-in sets up the authenticator again.[/green]"
        )
        return 0
    finally:
        await db.dispose()


async def create_api_key_cli(name: str, role: str) -> None:
    """Out-of-band key creation (first setup, or recovery if every admin key is lost)."""
    from argus.core.settings import get_settings
    from argus.security.auth import SYSTEM, Role
    from argus.storage.db import Database
    from argus.storage.migrate import upgrade_database
    from argus.storage.security_repo import ApiKeyRepository, AuditLog

    db = Database(get_settings().database_url)
    try:
        await upgrade_database(db)
        record, key = await ApiKeyRepository(db).create(name, Role(role), created_by="cli")
        await AuditLog(db).record(
            SYSTEM, "key.create", record["id"], details={"name": name, "role": role, "via": "cli"}
        )
    finally:
        await db.dispose()
    console.print(
        Panel(
            f"[bold white]{key}[/bold white]\n\n[dim]id {record['id']} · role {role} · shown once, store it securely[/dim]",
            title=f"[bold green]API key created: {name}[/bold green]",
            border_style="green",
        )
    )


async def migrate_cli(wait_seconds: float = 90.0) -> str | None:
    """Apply database migrations and exit (run before the API starts, e.g. as an init container).

    Waits for the database to accept connections - in a fresh deployment PostgreSQL may still be
    starting - instead of failing and being restarted with an ever-growing back-off.
    """
    import time

    from argus.core.settings import get_settings
    from argus.storage import Database
    from argus.storage.migrate import upgrade_database

    deadline = time.monotonic() + wait_seconds
    while True:
        db = Database(get_settings().database_url)
        try:
            return await upgrade_database(db)
        except (OSError, ConnectionError) as exc:  # refused / DNS not ready / reset
            if time.monotonic() >= deadline:
                raise
            console.print(f"[yellow]Database not reachable yet ({type(exc).__name__}); retrying...[/yellow]")
            await asyncio.sleep(2)
        finally:
            await db.dispose()


async def check_platforms_cli() -> dict:
    """Verify every username-platform signature against live sites (needs internet access)."""
    import aiohttp

    from argus.core.http import HttpClient
    from argus.modules.identity.username_hunter import get_platforms, verify_platforms
    from argus.security.network import GuardedResolver, configured_proxy_hosts

    config = ScanConfig(target="platform-check", target_type=EntityType.USERNAME, timeout_seconds=15.0)
    connector = aiohttp.TCPConnector(limit=40, resolver=GuardedResolver(trusted_hosts=configured_proxy_hosts()))
    async with aiohttp.ClientSession(connector=connector, trust_env=True) as raw:
        rows = await verify_platforms(get_platforms(), HttpClient(raw, max_retries=1), config)
    table = Table(title="Username platform signatures", show_lines=False)
    for column in ("Platform", "Category", "Known account", "Status"):
        table.add_column(column)
    colours = {"ok": "green", "false_negative": "yellow", "false_positive": "red", "error": "magenta"}
    for r in rows:
        table.add_row(
            r["name"], r["category"], r.get("known") or "-", f"[{colours.get(r['status'], 'white')}]{r['status']}"
        )
    console.print(table)
    counts = {
        s: sum(r["status"] == s for r in rows) for s in ("ok", "false_negative", "false_positive", "error", "untested")
    }
    console.print(" · ".join(f"{k}: {v}" for k, v in counts.items()))
    return {"summary": counts, "platforms": rows}


def _backup_password(confirm: bool) -> str:
    import getpass

    password = os.environ.get("ARGUS_BACKUP_PASSWORD") or getpass.getpass("Backup password: ")
    if confirm and not os.environ.get("ARGUS_BACKUP_PASSWORD") and getpass.getpass("Again: ") != password:
        raise SystemExit("The passwords don't match")
    return password


async def record_source_cli(name: str, probe: str | None, out: str | None) -> int:
    """--record-source: run one source live and save its requests and answers."""
    from pathlib import Path

    from argus.core.models import EntityType
    from argus.core.settings import get_settings
    from argus.intel import source_recordings as R
    from argus.intel.account_watch import client
    from argus.intel.source_health import PROBES

    default = PROBES.get(name)
    kind = default.type if default else EntityType.PERSON
    value = probe or (default.value if default else "")
    if not value:
        console.print(f"[red]Give --probe: {name} has no default search[/red]")
        return 2
    try:
        async with client(get_settings(), None) as http:
            recording = await R.record(name, kind, value, http)
    except R.RecordingError as exc:
        console.print(f"[red]{exc}[/red]")
        return 2
    path = Path(out or f"{name}.recording.json.gz")
    R.save(path, recording)
    console.print(f"Recorded {len(recording['exchanges'])} requests for {name} ({value}): it found "
                  f"{recording['found_then']} then. Saved to {path}")  # fmt: skip
    for error in recording["errors_then"]:
        console.print(f"[yellow]  {error}[/yellow]")
    return 0


async def replay_source_cli(path: str) -> int:
    """--replay-source: what a source finds in a recording."""
    from pathlib import Path

    from argus.intel import source_recordings as R

    try:
        recording = R.load(Path(path))
        result = await R.replay(recording)
    except R.RecordingError as exc:
        console.print(f"[red]{exc}[/red]")
        return 2
    entity = result["entity"]
    console.print(f"{recording['module']} on {recording['value']} (recorded {recording.get('recorded_at')}, "
                  f"Argus {recording.get('argus')}): {R.found_count(result)} found")  # fmt: skip
    for found in result["found"]:
        console.print(f"  {found.type.value}: {found.label or found.value}")
    for field, value in entity.metadata.items():
        if isinstance(value, list):
            for item in value:
                about = item.get("about") if isinstance(item, dict) else item
                console.print(f"  {field}: {about}")
    for error in result["errors"]:
        console.print(f"[yellow]  {error}[/yellow]")
    for missed in result["missed"]:
        console.print(f"[yellow]  not in the recording: {missed}[/yellow]")
    return 0


def backup_cli(args: argparse.Namespace) -> int:
    """argus --backup-to / --backup-check / --backup-restore (password: ARGUS_BACKUP_PASSWORD, or asked)."""
    from argus.core.settings import get_settings
    from argus.storage import backup

    settings = get_settings()
    try:
        if args.backup_to:
            result = backup.create(settings, Path(args.backup_to), backup.new_key(_backup_password(confirm=True)))
            console.print(f"[green]Backup written:[/green] {result['file']} ({result['size'] / 1e6:.1f} MB)")
        elif args.backup_check:
            info = backup.check(Path(args.backup_check), _backup_password(confirm=False), work_dir=Path.cwd(),
                                known_revisions=backup.known_revisions())  # fmt: skip
            console.print(f"[green]The backup is complete and readable.[/green] Made {info['created_at']} by Argus "
                          f"{info['argus_version']} on {info['computer']}: {info['counts']}")  # fmt: skip
        else:
            info = backup.stage_restore(settings, Path(args.backup_restore), _backup_password(confirm=False),
                                        backup.known_revisions())  # fmt: skip
            console.print(f"[green]Ready to restore the backup made {info['created_at']}.[/green] It takes over the "
                          "next time Argus starts; the current data is kept in a before-restore folder.")  # fmt: skip
    except backup.BackupError as exc:
        console.print(f"[red]{exc}[/red]")
        return 1
    return 0


async def query_cli(text: str, source: str, as_json: bool) -> int:
    """Run an AQL query against a stored investigation or an exported graph; prints a table."""
    import json
    from pathlib import Path

    from argus.core.graph import IntelligenceGraph
    from argus.intel.query import QueryError, run_query

    path = Path(source)
    if path.suffix.lower() == ".json" and await asyncio.to_thread(path.is_file):
        graph: IntelligenceGraph | None = IntelligenceGraph.from_dict(
            json.loads(await asyncio.to_thread(path.read_text, "utf-8"))
        )
    else:
        from argus.core.settings import get_settings
        from argus.storage.db import Database
        from argus.storage.repository import InvestigationRepository

        db = Database(get_settings().database_url)
        try:
            graph = await InvestigationRepository(db).load_graph(source)
        finally:
            await db.dispose()
    if graph is None:
        console.print(f"[red]No investigation or graph file named {source}[/red]")
        return 2
    try:
        result = run_query(graph, text)
    except QueryError as exc:
        console.print(f"[red]Query error:[/red] {exc}")
        if exc.position is not None:
            console.print(f"  {text}\n  {' ' * exc.position}[red]^[/red]")
        return 1
    if as_json:
        print(json.dumps(result, indent=2, default=str))
        return 0
    if result["kind"] == "count":
        console.print(f"[bold]{result['count']}[/bold] matching entities")
        return 0
    if result["kind"] == "groups":
        table = Table(title=f"{result['count']} entities by group")
        table.add_column("Group")
        table.add_column("Count", justify="right")
        for group in result["groups"]:
            table.add_row(group["key"], str(group["count"]))
        console.print(table)
        return 0
    if result["kind"] == "paths":
        labels = {r["id"]: r["label"] for r in result["rows"]}
        for e in graph.get_all_entities():
            labels.setdefault(e.id, e.label)
        for route in result["paths"]:
            console.print(f"[cyan]{route['hops']} hops:[/cyan] " + "  →  ".join(labels[n] for n in route["nodes"]))
    table = Table(title=f"{result['count']} matches ({result['elapsed_ms']} ms)")
    columns = [c for c in ("type", "label", "degree", "confidence", "key_score") if any(c in r for r in result["rows"])]
    for column in columns:
        table.add_column(column)
    for row in result["rows"]:
        table.add_row(*(str(row.get(c, "")) for c in columns))
    console.print(table)
    return 0


def new_plugin_cli(name: str, folder: str | None) -> int:
    from pathlib import Path

    from argus.sdk.scaffold import ScaffoldError, write

    target = Path(folder or f"argus-{name.replace('_', '-')}")
    try:
        written = write(name, target)
    except (ScaffoldError, OSError) as exc:
        console.print(f"[red]{exc}[/red]")
        return 1
    console.print(f"[green]Wrote {len(written)} files to {target}[/green]")
    console.print(f"Next: cd {target} && pip install -e '.[test]' && pytest")
    return 0


def verify_report_cli(path: str, trusted_key: str | None) -> int:
    """0: genuine and unaltered (and signed by the given key, if one was given); 1 otherwise."""
    from pathlib import Path

    from argus.reports.signing import verify

    result = verify(Path(path).read_bytes(), trusted_key)
    if not result["valid"]:
        console.print(f"[red]NOT VALID[/red]: {result['problem']}")
        return 1
    console.print(f"[green]Valid[/green]: unaltered since it was signed by key {result['key_id']}")
    if result["trusted"] is False:
        console.print(f"[red]But not by the key you trust[/red] ({trusted_key})")
        return 1
    if result["trusted"] is None:
        console.print("Compare the key id with the one published by the organisation that issued the report.")
    else:
        console.print("[green]Signed by the key you trust.[/green]")
    console.print(f"SHA-256 of the file: {result['sha256']}")
    return 0


def compare_leads_cli(cases_path: str, cassette_path: str, *, replay: bool, budget: int, out: str | None) -> int:
    """Compare leads from profiles with the person search on consented test cases (docs/explained/167)."""
    import json as _json
    from pathlib import Path

    from argus.intel import compare

    try:
        cases = compare.load_cases(Path(cases_path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        console.print(f"[red]{exc}[/red]")
        return 2
    path = Path(cassette_path)
    if replay and not path.exists():
        console.print(f"[red]No cassette at {path}: record one first (without --replay)[/red]")
        return 2
    cassette = compare.Cassette(_json.loads(path.read_text(encoding="utf-8")) if path.exists() else None, replay=replay)
    try:
        report = asyncio.run(_compare_leads(cases, cassette, budget))
    except compare.CompareError as exc:
        console.print(f"[red]{exc}[/red]")
        return 2
    if not replay:
        path.write_text(cassette.dump(), encoding="utf-8")
    text = compare.as_markdown(report)
    if out:
        Path(out).write_text(text, encoding="utf-8")
        Path(out).with_suffix(".json").write_text(_json.dumps(report, indent=1, default=str), encoding="utf-8")
    console.print(text, soft_wrap=True, markup=False, highlight=False)
    return 0


def scoring_check_cli(source: str, *, min_precision: float | None, max_calibration_error: float | None) -> int:
    """Measure scoring v1 and v2 on a labelled set (a file from ``GET /api/v2/scoring/labelled``, or ``simulated``):
    exit 1 when v2 misses a target (docs/explained/220)."""
    import json as _json
    from pathlib import Path

    from argus.intel import scoring_quality as Q

    try:
        examples = Q.simulate() if source == "simulated" else Q.load(_json.loads(Path(source).read_text("utf-8")))
    except (OSError, ValueError) as exc:
        console.print(f"[red]{exc}[/red]")
        return 2
    targets = {
        k: v for k, v in (("precision", min_precision), ("calibration_error", max_calibration_error)) if v is not None
    }
    report = Q.report(examples)
    console.print(f"{report['examples']} examples" + ("" if report["enough"] else " (too few to judge)"))
    for side in ("v1", "v2"):
        m = report[side]
        p = m["likely"]["precision"]
        console.print(f"{side}: precision of likely {'-' if p is None else f'{p:.1%}'} ({m['likely']['count']} called likely), "
                      f"calibration error {m['calibration_error']:.1%}, Brier {m['brier']:.3f}", markup=False)  # fmt: skip
    missed = Q.misses(report["v2"], targets)
    for line in missed:
        console.print(f"[red]v2 misses: {line}[/red]")
    return 1 if missed else 0


async def _compare_leads(cases: list[dict[str, Any]], cassette: Any, budget: int) -> dict[str, Any]:
    from datetime import datetime

    from fastapi import HTTPException

    from argus.accounts import web_search
    from argus.accounts.connect_client import SEARCH_ENGINES, available, own_key
    from argus.api.opsec_routes import route_for
    from argus.core.settings import get_settings
    from argus.intel import account_watch, compare
    from argus.storage.db import CaseRow, Database
    from argus.storage.repository import InvestigationRepository
    from argus.storage.subject_repo import SubjectRepository
    from argus.storage.subscriber_repo import AppStateRepository
    from argus.storage.vault_store import VaultService

    settings = get_settings()
    keys = {p: own_key(p) for p in SEARCH_ENGINES}
    searching = available("web_search")
    db = Database(settings.database_url)
    try:
        await VaultService(db, AppStateRepository(db)).load()
        subjects, investigations = SubjectRepository(db), InvestigationRepository(db)

        async def load(case: dict[str, Any]) -> tuple[dict[str, Any], list[str], int]:
            subject = await subjects.get(case["subject_id"], case["case_id"])
            if subject is None:
                raise compare.CompareError(f"{case['label']}: no such person in case {case['case_id']}")
            data = await subjects.data(case["subject_id"]) or {}
            names = list((data.get("known") or {}).get("names") or []) or [subject["name"]]
            requests = 0
            for step in (data.get("run") or {}).get("steps") or []:
                inv = (
                    await investigations.get_investigation(step["investigation_id"])
                    if step.get("investigation_id")
                    else None
                )
                requests += int(((inv.http_stats if inv else {}) or {}).get("requests") or 0)
            return data, names, requests

        now = datetime.now(UTC).isoformat()
        if cassette.replay:
            return await compare.run(cases, load, cassette, None, None, budget=budget, at=now)
        per_case: list[dict[str, Any]] = []
        for case in cases:  # each case through its own route, as Argus would
            async with db.session() as session:
                row = await session.get(CaseRow, case["case_id"])
            try:
                route = route_for(settings, {"egress": row.egress, "opsec_mode": row.opsec_mode} if row else None, None)
            except HTTPException as exc:
                raise compare.CompareError(f"{case['label']}: {exc.detail}") from exc
            async with account_watch.client(settings, route) as http:

                async def fetch(
                    url: str, headers: dict[str, str], body: str | None = None, http: Any = http
                ) -> tuple[int, str]:
                    try:
                        call = (
                            http.post(url, data=body, headers=headers)
                            if body is not None
                            else http.get(url, headers=headers, allow_redirects=True)
                        )
                        async with call as resp:
                            return resp.status, (await resp.text(errors="replace"))[
                                :3_000_000
                            ] if resp.status == 200 else ""
                    except Exception:  # noqa: BLE001 - recorded as unreadable
                        return 0, ""

                async def search(query: str, http: Any = http) -> list[dict[str, Any]]:
                    try:
                        found = await web_search.search(http, query, keys, settings.serpapi_engines)
                    except Exception:  # noqa: BLE001 - recorded as finding nothing
                        return []
                    return list((found.get("web") or {}).get("results") or [])

                one = await compare.run([case], load, cassette, fetch, search if searching else None, budget=budget,
                                        at=now)  # fmt: skip
            per_case += one["cases"]
        return {"at": now, "budget": budget, "replay": False, "missing": cassette.missing, "cases": per_case,
                "totals": {"search": compare.total(per_case, "search"), "leads": compare.total(per_case, "leads")}}  # fmt: skip
    finally:
        await db.dispose()


async def integrity_cli() -> int:
    """0: everything is whole; 1: problems found (each listed)."""
    from types import SimpleNamespace

    from argus.core.settings import get_settings
    from argus.storage import integrity
    from argus.storage.case_repo import CaseRepository
    from argus.storage.db import Database
    from argus.storage.security_repo import AuditLog
    from argus.storage.subscriber_repo import AppStateRepository
    from argus.storage.vault_store import VaultService

    db = Database(get_settings().database_url)
    try:
        state = AppStateRepository(db)
        await VaultService(db, state).load()  # so a locked vault is known, not misread as damage
        result = await integrity.run(SimpleNamespace(db=db, audit=AuditLog(db), cases=CaseRepository(db)))
    finally:
        await db.dispose()
    for check in result["checks"]:
        mark = (
            "[yellow]skipped[/yellow]"
            if check.get("skipped")
            else "[green]ok[/green]"
            if check["ok"]
            else "[red]PROBLEMS[/red]"
        )
        console.print(f"{check['name']:<12} {mark}  {check['detail']} ({check['seconds']} s)")
        for problem in check["problems"]:
            console.print(f"    - {problem}")
        if check["count"] > len(check["problems"]):
            console.print(f"    … and {check['count'] - len(check['problems'])} more")
    console.print(
        "[green]Everything is whole.[/green]" if result["ok"] else f"[red]{result['problems']} problem(s) found.[/red]"
    )
    return 0 if result["ok"] else 1


async def knowledge_backfill_cli(check_only: bool) -> int:
    """Add every completed scan to the knowledge graph and check it (1.209.0), or with ``check_only`` just count
    what's missing. 0: every scan is complete; 1: some are not (listed)."""
    from argus.core.settings import get_settings
    from argus.knowledge import backfill
    from argus.knowledge.store import KnowledgeGraph
    from argus.security.crypto import secret_box_from_settings
    from argus.storage.db import Database
    from argus.storage.repository import InvestigationRepository
    from argus.storage.subscriber_repo import AppStateRepository
    from argus.storage.vault_store import VaultService

    settings = get_settings()
    db = Database(settings.database_url)
    try:
        await VaultService(db, AppStateRepository(db)).load()  # scans in a vault are read like the server reads them
        before = await backfill.status(db)
        console.print(f"{before['scans']} completed scan(s), {before['left']} not in the knowledge graph yet"
                      + (" (checking only: nothing is added)" if check_only else ""))  # fmt: skip
        done = await backfill.run(InvestigationRepository(db), KnowledgeGraph(db, secret_box_from_settings(settings)),
                                  check_only=check_only)  # fmt: skip
    finally:
        await db.dispose()
    console.print(f"Checked {done['checked']} scan(s); filled in {done['filled']} ({done['claims_added']} claim(s) "
                  f"added); {done['claims_missing']} claim(s) missing")  # fmt: skip
    if done["incomplete"]:
        console.print(f"[red]{done['incomplete']} scan(s) incomplete:[/red] " + ", ".join(done["incomplete_scans"]))
        return 1
    console.print("[green]Every completed scan is complete in the knowledge graph.[/green]")
    return 0


def verify_audit_cli(path: str, trusted_key: str | None) -> int:
    """0: the audit export is intact and signed (by the given public key, if one was given); 1 otherwise."""
    from pathlib import Path

    from argus.security.audit_export import VerificationError, verify

    try:
        result = verify(Path(path).read_bytes(), trusted_key)
    except (VerificationError, ValueError, KeyError) as exc:
        console.print(f"[red]NOT VALID[/red]: {exc}")
        return 1
    console.print(f"[green]Valid[/green]: {result['entries']} entries (ids {result['first_id']} to "
                  f"{result['last_id']}), unaltered since exported by {result['exported_by']} at {result['exported_at']}")  # fmt: skip
    console.print(f"Signed by key {result['key_id']}" + (" (the key you trust)" if result["trusted_key_checked"]
                  else ": compare it with the key published at /api/report-signing-key"))  # fmt: skip
    if result["complete_chain"]:
        console.print("The entries form an unbroken part of the chain.")
    else:
        console.print(f"{result['gaps']} gap(s) between entries: entries of other workspaces or outside the filters.")
    head = result.get("head") or {}
    console.print(f"Chain head at export: entry {head.get('id')}, hash {head.get('hash')}")
    anchors = result.get("anchors") or {}
    if anchors.get("in_manifest"):
        console.print(f"Trusted timestamps: {anchors['checked']} anchored entr{'y' if anchors['checked'] == 1 else 'ies'} "
                      f"in this export still match (of {anchors['in_manifest']} anchors in the manifest; newest "
                      f"{anchors['latest']}). Check a token's signature with openssl ts -verify.")  # fmt: skip
    return 0


def preflight_cli() -> int:
    """Print every production finding for the current configuration; 1 if any is an error."""
    from argus.core import preflight
    from argus.core.settings import get_settings

    findings = preflight.check(get_settings())
    errors = [f for f in findings if f.level == "error"]
    for f in findings:
        mark = "[red]ERROR  [/red]" if f.level == "error" else "[yellow]WARNING[/yellow]"
        console.print(f"{mark} {f.code}: {f.message}\n         fix: {f.fix}")
    if not findings:
        console.print("[green]Ready for production: no findings.[/green]")
    elif not errors:
        console.print(f"[green]No errors[/green] ({len(findings)} warning(s)): safe to start in production.")
    else:
        console.print(
            f"[red]{len(errors)} error(s):[/red] with ARGUS_ENVIRONMENT=production the server will not start."
        )
    return 1 if errors else 0


async def check_upgrade_cli(as_json: bool) -> int:
    """What Argus 2.0 changes on this installation and what to do first (1.252.0). 0: ready; 1: something to do."""
    from argus.core.settings import get_settings
    from argus.storage import upgrade_check
    from argus.storage.db import Database
    from argus.storage.security_repo import ApiKeyRepository

    settings = get_settings()
    db = Database(settings.database_url)
    try:
        report = await upgrade_check.run(settings, db, ApiKeyRepository(db))
    finally:
        await db.dispose()
    if as_json:
        import json

        print(json.dumps(report, indent=2))
        return 0 if report["ready"] else 1
    console.print(f"Argus {report['version']} → {report['target']}\n")
    marks = {"action": "[red]ACTION [/red]", "changes": "[yellow]CHANGES[/yellow]", "ok": "[green]OK     [/green]"}
    for item in report["items"]:
        console.print(f"{marks[item['status']]} {item['title']}", highlight=False)
        console.print(f"        {item['detail']}", highlight=False, markup=False)
        if item["fix"] and item["status"] != "ok":
            console.print(f"        → {item['fix']}", highlight=False, markup=False)
    console.print("")
    if report["ready"]:
        console.print(f"[green]Ready for {report['target']}[/green] ({report['changes']} change(s) to know about; "
                      "see docs/UPGRADING-2.0.md).")  # fmt: skip
        return 0
    console.print(f"[red]{report['actions']} thing(s) to do[/red] before upgrading to {report['target']} "
                  "(see docs/UPGRADING-2.0.md).")  # fmt: skip
    return 1


def cli_entrypoint():
    """Command line parser."""
    parser = argparse.ArgumentParser(
        prog="argus",
        description="Argus - Advanced OSINT Platform & Relationship Graphing Engine",
    )
    parser.add_argument("target", nargs="?", help="Target seed (Domain, Username, Email, or IP)")
    parser.add_argument("-t", "--type", choices=[t.value for t in EntityType], help="Target entity type")
    parser.add_argument("-d", "--depth", type=int, default=2, help="Max recursive enrichment depth (default: 2)")
    parser.add_argument("-m", "--modules", help="Comma-separated module names to execute")
    parser.add_argument("--export-json", help="Export investigation graph as JSON file")
    parser.add_argument("--export-csv", help="Export relationships as Maltego CSV format")
    parser.add_argument("--serve", action="store_true", help="Launch the interactive Web Dashboard & API server")
    parser.add_argument(
        "--worker",
        action="store_true",
        help="Run a worker: take queued background jobs from the database and run them (no web server)",
    )
    parser.add_argument(
        "--scheduler",
        action="store_true",
        help="Run the scheduled background checks (monitors, reports, alerts) with no web server; "
        "several can run, and one at a time is elected to do the work",
    )
    parser.add_argument("--port", type=int, default=8000, help="Web server port (default: 8000)")
    parser.add_argument("--host", default="127.0.0.1", help="Web server host (default: 127.0.0.1)")
    parser.add_argument(
        "--allow-private",
        action="store_true",
        help="Permit private/internal targets (authorised internal assessments only)",
    )
    parser.add_argument(
        "--create-api-key", metavar="NAME", help="Create an API key in the configured database and print it once"
    )
    parser.add_argument(
        "--reset-authenticator", metavar="EMAIL",
        help="Break-glass: the account with this email sets up its authenticator app again at the next sign-in "
             "(signs it out everywhere). For a lost phone AND lost recovery codes, after checking who is asking.",
    )  # fmt: skip
    parser.add_argument(
        "--load-demo",
        action="store_true",
        help="Load the built-in fictional demo investigation into the database",
    )
    parser.add_argument(
        "--passive-only",
        action="store_true",
        help="Skip modules that contact the target's own systems (bug bounty programmes that forbid active testing)",
    )
    parser.add_argument(
        "--migrate",
        action="store_true",
        help="Apply database migrations to ARGUS_DATABASE_URL, then exit (for deployment jobs)",
    )
    parser.add_argument(
        "--check-platforms",
        action="store_true",
        help="Verify every username-platform signature against live sites, then exit",
    )
    parser.add_argument(
        "--query",
        metavar="AQL",
        help='Run an Argus Query Language query (with --on), e.g. "type:domain -> type:ip_address | limit 20"',
    )
    parser.add_argument("--on", metavar="ID_OR_FILE", help="With --query: an investigation id or a --export-json file")
    parser.add_argument("--query-json", action="store_true", help="With --query: print the raw JSON result")
    parser.add_argument("--platforms-report", metavar="FILE", help="With --check-platforms: write a JSON report")
    parser.add_argument("--backup-to", metavar="FOLDER", help="Make an encrypted backup into FOLDER, then exit")
    parser.add_argument(
        "--backup-check", metavar="FILE", help="Open a backup with its password and check it, then exit"
    )
    parser.add_argument(
        "--backup-restore", metavar="FILE", help="Prepare a restore from a backup (it takes over at the next start)"
    )
    parser.add_argument(
        "--compare-leads",
        metavar="CASES",
        help="Compare leads from profiles with the person search on consented test cases (a JSON file), then exit",
    )
    parser.add_argument(
        "--cassette",
        metavar="FILE",
        default="leads-cassette.json",
        help="With --compare-leads: where requests and answers are kept",
    )
    parser.add_argument(
        "--replay", action="store_true", help="With --compare-leads: replay the cassette instead of the live web"
    )
    parser.add_argument(
        "--budget", type=int, default=20, help="With --compare-leads: requests per case for the leads pass"
    )
    parser.add_argument(
        "--compare-out", metavar="FILE", help="With --compare-leads: write the report (Markdown, and JSON beside it)"
    )
    parser.add_argument("--scoring-check", metavar="FILE",
                        help="Measure candidate scoring on a labelled set (a file, or 'simulated'); exit 1 when "
                             "scoring v2 misses a target, then exit")  # fmt: skip
    parser.add_argument("--min-precision", type=float, help="With --scoring-check: the precision of likely to meet")
    parser.add_argument("--max-calibration-error", type=float,
                        help="With --scoring-check: the largest calibration error allowed")  # fmt: skip
    parser.add_argument(
        "--record-source",
        metavar="SOURCE",
        help="Run one source (e.g. podcasts) against the live site and save every request and answer, then exit",
    )
    parser.add_argument(
        "--probe", metavar="VALUE", help="With --record-source: what to search for (default: its health-check figure)"
    )
    parser.add_argument(
        "--recording", metavar="FILE", help="With --record-source: where to save it (default: SOURCE.recording.json.gz)"
    )
    parser.add_argument(
        "--replay-source", metavar="FILE", help="Replay a source recording and print what the source finds, then exit"
    )
    parser.add_argument("--new-plugin", metavar="NAME",
                        help="Write a working plugin package (collector, manifest, recorded test), then exit")  # fmt: skip
    parser.add_argument("--plugin-dir", metavar="FOLDER",
                        help="With --new-plugin: where to write it (default: ./argus-NAME)")  # fmt: skip
    parser.add_argument("--verify-report", metavar="FILE", help="Check a signed case report, then exit")
    parser.add_argument("--verify-audit", metavar="FILE", help="Check an audit log export (JSON Lines), then exit")
    parser.add_argument("--preflight", action="store_true",
                        help="Check this configuration is safe for production (exit 1 on errors), then exit")  # fmt: skip
    parser.add_argument("--check", action="store_true",
                        help="Check the database, its references, the audit chain and all evidence, then exit")  # fmt: skip
    parser.add_argument("--check-upgrade", action="store_true",
                        help="Say what upgrading to Argus 2.0 changes here and what to do first (exit 1 if "
                             "something must be done), then exit")  # fmt: skip
    parser.add_argument("--json", action="store_true", help="With --check-upgrade: print the report as JSON")
    parser.add_argument("--knowledge-backfill", action="store_true",
                        help="Add every completed scan to the knowledge graph and check each is complete (exit 1 if "
                             "any is not), then exit: rehearse it on a copy of production first")  # fmt: skip
    parser.add_argument("--check-only", action="store_true",
                        help="With --knowledge-backfill: count what's missing, add nothing")  # fmt: skip
    parser.add_argument(
        "--report-key", metavar="KEY",
        help="With --verify-report: the issuer's public key or key id; with --verify-audit: its public key",
    )  # fmt: skip
    parser.add_argument(
        "--role",
        choices=["viewer", "analyst", "admin"],
        default="analyst",
        help="Role for --create-api-key (default: analyst)",
    )

    args = parser.parse_args()

    if args.compare_leads:
        raise SystemExit(compare_leads_cli(args.compare_leads, args.cassette, replay=args.replay, budget=args.budget,
                                           out=args.compare_out))  # fmt: skip
    if args.scoring_check:
        raise SystemExit(scoring_check_cli(args.scoring_check, min_precision=args.min_precision,
                                           max_calibration_error=args.max_calibration_error))  # fmt: skip
    if args.record_source:
        raise SystemExit(asyncio.run(record_source_cli(args.record_source, args.probe, args.recording)))
    if args.replay_source:
        raise SystemExit(asyncio.run(replay_source_cli(args.replay_source)))
    if args.new_plugin:
        raise SystemExit(new_plugin_cli(args.new_plugin, args.plugin_dir))
    if args.verify_report:
        raise SystemExit(verify_report_cli(args.verify_report, args.report_key))
    if args.verify_audit:
        raise SystemExit(verify_audit_cli(args.verify_audit, args.report_key))
    if args.preflight:
        raise SystemExit(preflight_cli())
    if args.check:
        raise SystemExit(asyncio.run(integrity_cli()))
    if args.check_upgrade:
        raise SystemExit(asyncio.run(check_upgrade_cli(args.json)))
    if args.knowledge_backfill:
        raise SystemExit(asyncio.run(knowledge_backfill_cli(args.check_only)))

    if args.migrate:
        revision = asyncio.run(migrate_cli(float(os.environ.get("ARGUS_MIGRATE_WAIT_SECONDS", "90"))))
        console.print(f"[green]Database schema at revision {revision}[/green]")
        return

    if args.backup_to or args.backup_check or args.backup_restore:
        raise SystemExit(backup_cli(args))

    if args.check_platforms:
        report = asyncio.run(check_platforms_cli())
        if args.platforms_report:
            import json
            from pathlib import Path

            Path(args.platforms_report).write_text(json.dumps(report, indent=2), encoding="utf-8")
        return

    if args.load_demo:
        asyncio.run(load_demo_cli())
        return

    if args.query:
        if not args.on:
            parser.error("--query needs --on <investigation id or exported JSON file>")
        raise SystemExit(asyncio.run(query_cli(args.query, args.on, args.query_json)))

    if args.reset_authenticator:
        raise SystemExit(asyncio.run(reset_authenticator_cli(args.reset_authenticator)))

    if args.create_api_key:
        asyncio.run(create_api_key_cli(args.create_api_key, args.role))
        return

    if args.worker:
        from argus.jobs.runner import run_worker

        os.environ["ARGUS_ROLE"] = "worker"
        console.print(BANNER)
        console.print("[bold cyan]Starting an Argus worker: it runs queued background jobs until stopped[/bold cyan]")
        raise SystemExit(asyncio.run(run_worker()))

    if args.scheduler:
        from argus.jobs.runner import run_scheduler

        os.environ["ARGUS_ROLE"] = "scheduler"
        console.print(BANNER)
        console.print("[bold cyan]Starting an Argus scheduler: it runs the scheduled checks while it is the "
                      "elected leader, until stopped[/bold cyan]")  # fmt: skip
        raise SystemExit(asyncio.run(run_scheduler()))

    if args.serve or (not args.target and "--serve" in sys.argv):
        import uvicorn

        console.print(BANNER)
        console.print(
            f"[bold cyan]Starting Argus Web Interface & Graph Server on http://{args.host}:{args.port}[/bold cyan]"
        )
        # Argus writes its own access log (route templates, request ids, no query strings).
        uvicorn.run("argus.api.server:app", host=args.host, port=args.port, reload=False, access_log=False)
        return

    if not args.target:
        parser.print_help()
        sys.exit(1)

    mods = [m.strip() for m in args.modules.split(",")] if args.modules else None
    asyncio.run(
        run_cli_scan(
            target=args.target,
            entity_type_str=args.type,
            max_depth=args.depth,
            enabled_modules=mods,
            export_json=args.export_json,
            export_csv=args.export_csv,
            allow_private=args.allow_private,
            passive_only=args.passive_only,
        )
    )


if __name__ == "__main__":
    cli_entrypoint()
