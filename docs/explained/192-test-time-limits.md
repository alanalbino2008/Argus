# Tests that stall fail fast

When a CI job reaches its own time limit, GitHub cancels it, and the log shows neither which test was running
nor why it stopped. On 14 December 2026 the PostgreSQL job for 1.192.0 stalled halfway through the suite and held
CI for 30 minutes. The tests in that part of the suite passed on their own, and the same tests passed in the next
run. With no name and no stack to go on, there was nothing to fix.

From 1.197.0 each test has a time limit of its own: **120 seconds**, set in `pyproject.toml`
(`[tool.pytest.ini_options] timeout`), using pytest-timeout. The slowest test takes about 5 seconds, so only a
test that has stopped making progress reaches it.

A test that reaches it:

- **fails, named**, with the stack of every thread at the moment it stopped, showing what it was waiting for;
- does not stop the rest: the suite carries on and reports every other result.

This applies everywhere the suite runs: on your machine, in each CI test job (SQLite on Python 3.10–3.13, and
PostgreSQL), and in the release workflow's test step. pytest-timeout is in `requirements-dev.txt`.

To give a test longer, mark it with `@pytest.mark.timeout(seconds)`. To turn the limit off for one local run, use
`pytest --timeout=0` (for example under a debugger).
