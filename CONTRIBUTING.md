# Contributing to Argus

> Argus is proprietary software (see [`LICENSE`](LICENSE)). Contributions are accepted only by prior
> written agreement with the copyright holder. This guide documents the workflow for those authorised
> to work on the codebase.

## Development setup

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements-dev.txt && pip install -e . --no-deps
pre-commit install          # ruff, formatting, mypy and secret checks before every commit
```

## Quality gates (all enforced in CI)

Tool versions are pinned in `requirements-dev.txt` so local runs, pre-commit and CI agree.

```bash
ruff check argus tests clients packaging    # lint, incl. bandit security rules
ruff format argus tests clients packaging   # formatting
mypy argus                                  # static types
pytest --cov=argus                          # tests; fails below 85 % coverage
ARGUS_TEST_DATABASE_URL=postgresql+asyncpg://user:pw@localhost/argus_test pytest   # same suite on PostgreSQL
```

CI also installs the Helm chart on a Kubernetes cluster, checks every page against WCAG 2.2 AA
(`tests/test_accessibility.py`), and builds and scans the container image.

## Changing the interface

Existing pages live in `argus/web/js/` (plain JavaScript modules, no build). New interface code is written in
TypeScript with Preact in `frontend/src/` and built into `argus/web/js/app/`, which is committed so that
installing Argus never needs Node:

```
cd frontend
npm ci              # exact versions from package-lock.json
npm run check       # tsc, strict
npm test            # unit tests (node:test)
npm run build       # writes argus/web/js/app/; commit the result with your change
```

CI rebuilds and fails if `argus/web/js/app/` differs from what the sources build to, and
`tests/test_frontend.py` catches a stale build even without Node.

## Changing dependencies

The image installs **`requirements.lock`** (exact versions, SHA-256 hashes), not `pyproject.toml`.
After adding or changing a dependency in `pyproject.toml`, re-lock with the command at the top of
the lock file:

```bash
uv pip compile pyproject.toml --extra postgres --generate-hashes --universal --python-version 3.12 -o requirements.lock
```

To upgrade a single package, add `--upgrade-package <name>`. CI fails if the lock is stale, and audits
the locked versions for known CVEs.

Tests never touch the internet: collectors are exercised with recorded-style API
responses (`tests/test_modules_offline.py`), and network behaviour against local servers.

## Changing the database schema

1. Edit the ORM models in `argus/storage/db.py`.
2. Generate a migration and **review it** (autogenerate is a draft, not gospel):

   ```bash
   python - <<'PY'
   from alembic import command
   from sqlalchemy import create_engine
   from argus.storage.migrate import alembic_config
   with create_engine("sqlite:///scratch.db").begin() as conn:
       command.upgrade(alembic_config(conn), "head")
       command.revision(alembic_config(conn), message="describe the change", autogenerate=True, rev_id="0002")
   PY
   ```

3. `tests/test_migrations.py` fails if models and migrations ever disagree.

Migrations run automatically when the server starts.

## Writing a collector module

Subclass `argus.modules.base.BaseModule`, implement `run()` as an async generator yielding
`Entity` and `Relation` objects, use the provided `session` (`HttpClient`: retries, rate limits
and the SSRF guard come for free), call `self.report_error()` / `self.report_ok()` for non-HTTP
sources, and add a parsing test with recorded responses.

## Writing a plugin (separate package)

```toml
# your-plugin/pyproject.toml
[project.entry-points."argus.modules"]
my_collector = "my_package.module:MyCollectorModule"
```

Then enable it explicitly: `ARGUS_PLUGINS='["my_collector"]'`. The class must subclass `BaseModule`,
use a unique lowercase name, and declare only real ATT&CK technique IDs. Check `GET /api/plugins`.

## Releasing

1. Bump `__version__` in `argus/__init__.py` (the single source of truth), the Python client's
   version, and the chart's `version` and `appVersion` in `deploy/helm/argus/Chart.yaml`.
2. Add a `## [x.y.z]` section to `CHANGELOG.md`.
3. Once CI is green on `main`, either tag and push (`git tag vX.Y.Z && git push origin vX.Y.Z`) or,
   from the browser, open **Actions → Release → Run workflow** on `main` and enter `X.Y.Z`; the
   workflow then creates the tag on the commit it tested.

The release workflow verifies that the tag matches the version and runs the tests. It then publishes:
- the wheel and sdist as a GitHub release, with notes taken from the changelog;
- `ghcr.io/<owner>/argus:X.Y.Z`, signed with Sigstore, with SLSA build provenance and a CycloneDX
  SBOM attached to the release;
- the Helm chart, to `oci://ghcr.io/<owner>/charts` and as a release asset.

## Reporting security issues

Please follow [`SECURITY.md`](SECURITY.md) — never open a public issue for a vulnerability.
