"""Generated part of the official Python client (1.251.0): ``clients/python/argus_client/api.py``.

From Argus' OpenAPI document it writes a ``TypedDict`` for every schema (for type checkers and editors) and
``OPERATIONS``, every operation's path parameters, query parameters and body, which ``ArgusClient.call()`` and the
``argus-remote`` command line check before sending anything.

Write it with ``python -m argus.api.sdk_python --write``; a test fails while it is out of date.
"""

from __future__ import annotations

import argparse
import keyword
import re
import sys
from pathlib import Path
from typing import Any

from argus.api.sdk_typescript import METHODS

PATH = Path(__file__).resolve().parents[2] / "clients" / "python" / "argus_client" / "api.py"


def type_name(name: str) -> str:
    clean = re.sub(r"[^A-Za-z0-9_]", "_", name)
    clean = clean if re.match(r"^[A-Za-z_]", clean) else f"T_{clean}"
    return f"{clean}_" if keyword.iskeyword(clean) else clean


def py(schema: dict[str, Any] | None) -> str:
    """A JSON Schema as a Python type expression (kept as a string annotation, so 3.10 can import the module)."""
    if not schema:
        return "Any"
    if "$ref" in schema:
        return type_name(schema["$ref"].rsplit("/", 1)[-1])
    for key in ("anyOf", "oneOf"):
        if key in schema:
            return " | ".join(dict.fromkeys(py(s) for s in schema[key])) or "Any"
    if "allOf" in schema:
        parts = schema["allOf"]
        return py(parts[0]) if len(parts) == 1 else "dict[str, Any]"
    if "const" in schema:
        return f"Literal[{schema['const']!r}]"
    if "enum" in schema:
        # Sorted: some enums come from sets, whose order changes from one process to the next.
        values = sorted(schema["enum"], key=repr)
        return f"Literal[{', '.join(repr(v) for v in values)}]" if values else "Any"
    kind = schema.get("type")
    if isinstance(kind, list):
        return " | ".join(py({**schema, "type": k}) for k in kind)
    simple = {"string": "str", "integer": "int", "number": "float", "boolean": "bool", "null": "None"}
    if kind in simple:
        return simple[kind]
    if kind == "array":
        return f"list[{py(schema.get('items'))}]"
    if kind == "object" or "properties" in schema or "additionalProperties" in schema:
        extra = schema.get("additionalProperties")
        if not schema.get("properties") and isinstance(extra, dict) and extra:
            return f"dict[str, {py(extra)}]"
        return "dict[str, Any]"
    return "Any"


def _typed_dict(name: str, schema: dict[str, Any]) -> list[str]:
    if not schema.get("properties") and schema.get("type") not in (None, "object"):
        return [f"{name}: TypeAlias = {py(schema)!r}"]  # an enum or a plain value, not an object
    props = schema.get("properties") or {}
    required = set(schema.get("required") or [])
    fields = []
    for field, child in props.items():
        kind = py(child)
        fields.append(f"    {field!r}: {(kind if field in required else f'NotRequired[{kind}]')!r},")
    doc = " ".join(str(schema.get("description") or "").split())[:200]
    out = [f"# {doc}"] if doc else []
    if not fields:
        out.append(f"{name} = TypedDict({name!r}, {{}})")
    else:
        out += [f"{name} = TypedDict(", f"    {name!r},", "    {", *("    " + f for f in fields), "    },", ")"]
    return out


def _operation(op: dict[str, Any]) -> dict[str, Any]:
    params = op.get("parameters") or []
    body = op.get("requestBody") or {}
    content = body.get("content") or {}
    kind = None
    body_type = None
    if "application/json" in content:
        kind = "json"
        body_type = py(content["application/json"].get("schema"))
    elif content:
        kind = "form"
    return {
        "path": tuple(p["name"] for p in params if p.get("in") == "path"),
        "query": tuple(p["name"] for p in params if p.get("in") == "query"),
        "required_query": tuple(p["name"] for p in params if p.get("in") == "query" and p.get("required")),
        "body": kind,
        "body_required": bool(body.get("required")),
        "body_type": body_type,
        "summary": " ".join(str(op.get("summary") or "").split())[:120],
        "deprecated": bool(op.get("deprecated")),
    }


def generate(openapi: dict[str, Any]) -> str:
    schemas = (openapi.get("components") or {}).get("schemas") or {}
    out = [
        '"""Generated from Argus\' OpenAPI document by ``python -m argus.api.sdk_python --write``. Don\'t edit by hand.',
        "",
        "Every schema as a ``TypedDict`` (annotations are strings, read by type checkers only), and ``OPERATIONS``:",
        "each operation's path and query parameters and body, as ``ArgusClient.call()`` checks them.",
        '"""',
        "",
        "# ruff: noqa",
        "# fmt: off",
        "from __future__ import annotations",
        "",
        "from typing import TYPE_CHECKING, Any, Literal, TypeAlias, TypedDict",
        "",
        "if TYPE_CHECKING:",
        "    from typing_extensions import NotRequired",
        "",
        '__all__ = ["OPERATIONS"]',
        "",
    ]
    for name in sorted(schemas):
        out += _typed_dict(type_name(name), schemas[name])
        out.append("")
    out.append("OPERATIONS: dict[str, dict[str, Any]] = {")
    for path, item in sorted((openapi.get("paths") or {}).items()):
        for method in METHODS:
            if method in item:
                out.append(f"    {f'{method.upper()} {path}'!r}: {_operation(item[method])!r},")
    out.append("}")
    out.append("")
    return "\n".join(out)


def current() -> str:
    from argus.api import server

    return generate(server.app.openapi())


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Write or check clients/python/argus_client/api.py")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args(argv)
    text = current()
    if args.write:
        PATH.write_text(text)
        print(f"Wrote {PATH}")
        return 0
    if not PATH.exists() or PATH.read_text() != text:
        print(
            "clients/python/argus_client/api.py is out of date: python -m argus.api.sdk_python --write", file=sys.stderr
        )
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
