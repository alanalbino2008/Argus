"""TypeScript types for the official TypeScript client (1.250.0), generated from the OpenAPI document.

``clients/typescript/src/api.ts`` holds an interface for every schema and an ``Operations`` map: for each operation
(``"GET /api/cases"``), its path parameters, query parameters, request body and successful answer. The client's
``request()`` is typed by it, so a wrong path, a missing parameter or a misspelt field is a compile error.

Write it with ``python -m argus.api.sdk_typescript --write``; a test fails while it is out of date.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

PATH = Path(__file__).resolve().parents[2] / "clients" / "typescript" / "src" / "api.ts"
METHODS = ("get", "post", "put", "patch", "delete")
_IDENT = re.compile(r"^[A-Za-z_$][A-Za-z0-9_$]*$")


def type_name(name: str) -> str:
    """A schema's name as a TypeScript identifier (FastAPI names some ``Body_x-Input``)."""
    clean = re.sub(r"[^A-Za-z0-9_]", "_", name)
    return clean if re.match(r"^[A-Za-z_]", clean) else f"T_{clean}"


def _key(name: str) -> str:
    return name if _IDENT.match(name) else json.dumps(name)


def _doc(text: str | None, indent: str) -> str:
    if not text:
        return ""
    first = " ".join(str(text).split())[:300].replace("*/", "* /")
    return f"{indent}/** {first} */\n"


def ts(schema: dict[str, Any] | None, indent: str = "") -> str:
    """A JSON Schema (OpenAPI 3.1 flavour) as a TypeScript type."""
    if not schema:
        return "unknown"
    if "$ref" in schema:
        return type_name(schema["$ref"].rsplit("/", 1)[-1])
    for key in ("anyOf", "oneOf"):
        if key in schema:
            options = list(dict.fromkeys(ts(s, indent) for s in schema[key]))
            return " | ".join(f"({o})" if " | " in o or "=>" in o else o for o in options) or "unknown"
    if "allOf" in schema:
        parts = [ts(s, indent) for s in schema["allOf"]]
        return " & ".join(parts) if parts else "unknown"
    if "const" in schema:
        return json.dumps(schema["const"])
    if "enum" in schema:
        # Sorted: some enums come from sets, whose order changes from one process to the next.
        return " | ".join(sorted(json.dumps(v) for v in schema["enum"])) or "never"
    kind = schema.get("type")
    if isinstance(kind, list):
        return " | ".join(ts({**schema, "type": k}, indent) for k in kind)
    if kind == "string":
        return "string"
    if kind in ("integer", "number"):
        return "number"
    if kind == "boolean":
        return "boolean"
    if kind == "null":
        return "null"
    if kind == "array":
        item = ts(schema.get("items"), indent)
        return f"({item})[]" if " " in item else f"{item}[]"
    if kind == "object" or "properties" in schema or "additionalProperties" in schema:
        props = schema.get("properties") or {}
        extra = schema.get("additionalProperties")
        if not props:
            if isinstance(extra, dict) and extra:
                return f"Record<string, {ts(extra, indent)}>"
            return "Record<string, unknown>"
        required = set(schema.get("required") or [])
        inner = indent + "  "
        lines = ["{"]
        for name, child in props.items():
            lines.append(_doc(child.get("description"), inner).rstrip("\n"))
            optional = "" if name in required else "?"
            lines.append(f"{inner}{_key(name)}{optional}: {ts(child, inner)};")
        if isinstance(extra, dict) and extra:
            lines.append(f"{inner}[key: string]: unknown;")
        lines.append(f"{indent}}}")
        return "\n".join(line for line in lines if line)
    return "unknown"


def _params(op: dict[str, Any], where: str, indent: str) -> str | None:
    params = [p for p in op.get("parameters") or [] if p.get("in") == where]
    if not params:
        return None
    inner = indent + "  "
    lines = ["{"]
    for p in params:
        optional = "" if p.get("required") else "?"
        lines.append(f"{inner}{_key(p['name'])}{optional}: {ts(p.get('schema'), inner)};")
    lines.append(f"{indent}}}")
    return "\n".join(lines)


def _body(op: dict[str, Any], indent: str) -> tuple[str, bool] | None:
    body = op.get("requestBody")
    if not body:
        return None
    content = body.get("content") or {}
    if "application/json" in content:
        return ts(content["application/json"].get("schema"), indent), bool(body.get("required"))
    return "FormData", bool(body.get("required"))  # uploads


def _response(op: dict[str, Any], indent: str) -> str:
    for status, response in sorted((op.get("responses") or {}).items()):
        if not str(status).startswith("2"):
            continue
        if str(status) == "204":
            return "void"
        content = response.get("content") or {}
        if "application/json" in content:
            return ts(content["application/json"].get("schema"), indent)
        return "unknown" if content else "void"
    return "unknown"


def generate(openapi: dict[str, Any]) -> str:
    schemas = (openapi.get("components") or {}).get("schemas") or {}
    out = [
        "// Generated from Argus' OpenAPI document by `python -m argus.api.sdk_typescript --write`. Don't edit by hand.",
        "/* eslint-disable */",
        "",
    ]
    for name in sorted(schemas):
        schema = schemas[name]
        if schema.get("description"):
            out.append(_doc(schema["description"], "").rstrip("\n"))
        body = ts(schema)
        if body.startswith("{"):
            out.append(f"export interface {type_name(name)} {body}")
        else:
            out.append(f"export type {type_name(name)} = {body};")
        out.append("")
    out.append("/** Every operation: its path and query parameters, request body and successful answer. */")
    out.append("export interface Operations {")
    for path, item in sorted((openapi.get("paths") or {}).items()):
        for method in METHODS:
            op = item.get(method)
            if op is None:
                continue
            if op.get("summary") or op.get("description"):
                out.append(_doc(op.get("summary") or op.get("description"), "  ").rstrip("\n"))
            if op.get("deprecated"):
                out.append("  /** @deprecated */")
            out.append(f"  {json.dumps(f'{method.upper()} {path}')}: {{")
            for where in ("path", "query"):
                block = _params(op, where, "    ")
                if block:
                    params = [p for p in op.get("parameters") or [] if p.get("in") == where]
                    optional = "" if where == "path" or any(p.get("required") for p in params) else "?"
                    out.append(f"    {where}{optional}: {block};")
            request_body = _body(op, "    ")
            if request_body:
                kind, required = request_body
                out.append(f"    body{'' if required else '?'}: {kind};")
            out.append(f"    response: {_response(op, '    ')};")
            out.append("  };")
    out.append("}")
    out.append("")
    out.append("export type OperationKey = keyof Operations;")
    out.append("")
    return "\n".join(out)


def current() -> str:
    from argus.api import server

    return generate(server.app.openapi())


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Write or check clients/typescript/src/api.ts")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args(argv)
    text = current()
    if args.write:
        PATH.write_text(text)
        print(f"Wrote {PATH}")
        return 0
    if not PATH.exists() or PATH.read_text() != text:
        print(
            "clients/typescript/src/api.ts is out of date: python -m argus.api.sdk_typescript --write", file=sys.stderr
        )
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
