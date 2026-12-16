"""Modules import on their own, whatever was imported before them.

The knowledge graph builds on storage, and storage once imported the knowledge graph back: importing
``argus.knowledge.store`` first, as a script or a benchmark might, failed with a circular import. The web app
never noticed, because it loads storage first. Each import here runs in a fresh interpreter.
"""

from __future__ import annotations

import pkgutil
import subprocess
import sys
from pathlib import Path

import pytest

import argus.collect
import argus.knowledge

ROOT = Path(__file__).resolve().parents[1]
KNOWLEDGE = sorted(
    f"{package.__name__}.{m.name}"
    for package in (argus.knowledge, argus.collect)  # the knowledge graph, and own collection (1.214.0)
    for m in pkgutil.iter_modules(package.__path__)
)


def _fresh(code: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, "-c", code], cwd=ROOT, capture_output=True, text=True, timeout=60)  # noqa: S603


@pytest.mark.parametrize("module", KNOWLEDGE)
def test_each_knowledge_graph_module_imports_first(module):
    done = _fresh(f"import {module}")
    assert done.returncode == 0, done.stderr


def test_a_query_runs_before_anything_else_is_imported():
    # run_query checks for clauses that belong to the knowledge graph, which imports it.
    done = _fresh("from argus.core.graph import IntelligenceGraph\n"
                  "from argus.intel.query import run_query\n"
                  "print(run_query(IntelligenceGraph(), 'type:domain')['count'])")  # fmt: skip
    assert done.returncode == 0, done.stderr
    assert done.stdout.strip() == "0"
