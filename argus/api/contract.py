"""The API contract (1.249.0): what clients may rely on, written down and checked on every change.

``docs/api-contract.json`` holds a compact summary of every operation in the OpenAPI document: its parameters (where,
whether required, which type), its request body's fields, and the fields of its successful responses, to three
levels deep. A test compares it with the running code:

* a **breaking change** (an operation removed; a parameter or body field newly required; a type changed; a field
  that a response used to have now missing; a different success status) fails, whatever the snapshot says;
* any other difference (something added) fails too until the snapshot is written again, so every change to the
  API is visible in review as a change to that file.

Write it with ``python -m argus.api.contract --write`` (refused when the change is breaking, unless
``--allow-breaking`` is given on purpose, which belongs with a new major version or a deprecation that has run out).
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

FORMAT = "argus-api-contract-v1"
PATH = Path(__file__).resolve().parents[2] / "docs" / "api-contract.json"
METHODS = ("get", "post", "put", "patch", "delete")
DEPTH = 3


def _resolve(schema: dict[str, Any], components: dict[str, Any]) -> dict[str, Any]:
    seen = 0
    while "$ref" in schema and seen < 20:
        schema = components.get(schema["$ref"].rsplit("/", 1)[-1], {})
        seen += 1
    return schema


def shape(schema: dict[str, Any] | None, components: dict[str, Any], depth: int = DEPTH) -> Any:
    """A schema reduced to what a client depends on: types, field names, which fields are required."""
    if not schema:
        return "any"
    schema = _resolve(schema, components)
    for key in ("anyOf", "oneOf"):
        if key in schema:
            options = [shape(s, components, depth) for s in schema[key]]
            nullable = any(o == "null" for o in options)
            options = [o for o in options if o != "null"]
            if len(options) == 1:
                return {"nullable": options[0]} if nullable else options[0]
            return {"union": sorted(options, key=lambda o: json.dumps(o, sort_keys=True)), "nullable": nullable}
    if "allOf" in schema and len(schema["allOf"]) == 1:
        return shape(schema["allOf"][0], components, depth)
    kind = schema.get("type")
    if kind == "array":
        return {"array": shape(schema.get("items"), components, depth - 1) if depth > 0 else "any"}
    if kind == "object" or "properties" in schema:
        props = schema.get("properties") or {}
        if not props or depth <= 0:
            return "object"
        return {"object": {name: shape(child, components, depth - 1) for name, child in sorted(props.items())},
                "required": sorted(schema.get("required") or [])}  # fmt: skip
    if "enum" in schema:
        return {"enum": sorted(str(v) for v in schema["enum"])}
    return kind or "any"


def _body(op: dict[str, Any], components: dict[str, Any]) -> Any:
    body = op.get("requestBody")
    if not body:
        return None
    content = body.get("content") or {}
    media = next((m for m in ("application/json", "multipart/form-data", "application/x-www-form-urlencoded")
                  if m in content), next(iter(content), None))  # fmt: skip
    return {"required": bool(body.get("required")), "media": media,
            "schema": shape((content.get(media) or {}).get("schema"), components)}  # fmt: skip


def _responses(op: dict[str, Any], components: dict[str, Any]) -> dict[str, Any]:
    found: dict[str, Any] = {}
    for status, response in sorted((op.get("responses") or {}).items()):
        if not str(status).startswith("2"):
            continue
        content = response.get("content") or {}
        media = "application/json" if "application/json" in content else next(iter(content), None)
        found[str(status)] = shape((content.get(media) or {}).get("schema"), components) if media else None
    return found


def build(openapi: dict[str, Any]) -> dict[str, Any]:
    """The contract of an OpenAPI document."""
    components = (openapi.get("components") or {}).get("schemas") or {}
    operations: dict[str, Any] = {}
    for path, item in sorted((openapi.get("paths") or {}).items()):
        for method in METHODS:
            op = item.get(method)
            if op is None:
                continue
            params = {f"{p['in']}:{p['name']}": {"required": bool(p.get("required")),
                                                  "type": shape(p.get("schema"), components)}
                      for p in op.get("parameters") or [] if p.get("in") in ("path", "query", "header")}  # fmt: skip
            entry: dict[str, Any] = {"params": dict(sorted(params.items())), "responses": _responses(op, components)}
            body = _body(op, components)
            if body:
                entry["body"] = body
            operations[f"{method.upper()} {path}"] = entry
    return {"format": FORMAT, "operations": operations}


# ---------------------------------------------------------------------------- comparing
def _fields_lost(old: Any, new: Any, where: str, out: list[str]) -> None:
    """Response side: every field a client could read before must still be there, with the same type."""
    if old == new or old in ("any", None):
        return
    if isinstance(old, dict) and "nullable" in old and len(old) == 1:
        old = old["nullable"]
    if isinstance(new, dict) and "nullable" in new and len(new) == 1:
        new = new["nullable"]  # a field that may now be null where it never was: tolerated, documented
    if isinstance(old, dict) and "object" in old:
        if not (isinstance(new, dict) and "object" in new):
            if new != "object":
                out.append(f"{where}: was an object, now {json.dumps(new)}")
            return
        for name, child in old["object"].items():
            if name not in new["object"]:
                out.append(f"{where}.{name}: removed from the response")
            else:
                _fields_lost(child, new["object"][name], f"{where}.{name}", out)
        return
    if isinstance(old, dict) and "array" in old:
        if isinstance(new, dict) and "array" in new:
            _fields_lost(old["array"], new["array"], f"{where}[]", out)
        else:
            out.append(f"{where}: was a list, now {json.dumps(new)}")
        return
    if isinstance(old, dict) and "enum" in old and isinstance(new, dict) and "enum" in new:
        return  # a response may gain values (clients must tolerate unknown ones); losing values is fine for readers
    if old == "object" and isinstance(new, dict) and "object" in new:
        return
    if old != new:
        out.append(f"{where}: type changed from {json.dumps(old)} to {json.dumps(new)}")


def _input_tightened(old: Any, new: Any, where: str, out: list[str]) -> None:
    """Request side: nothing a client sends today may become refused (newly required, other type, fewer values)."""
    if old == new or new in ("any", None):
        return
    if isinstance(new, dict) and "object" in new:
        old_fields = old["object"] if isinstance(old, dict) and "object" in old else {}
        old_required = set(old.get("required") or []) if isinstance(old, dict) else set()
        out.extend(f"{where}.{name}: newly required" for name in sorted(set(new.get("required") or []) - old_required))
        for name, child in new["object"].items():
            if name in old_fields:
                _input_tightened(old_fields[name], child, f"{where}.{name}", out)
        return
    if isinstance(old, dict) and "enum" in old and isinstance(new, dict) and "enum" in new:
        out.extend(f"{where}: no longer accepts {value!r}" for value in sorted(set(old["enum"]) - set(new["enum"])))
        return
    if isinstance(new, dict) and "nullable" in new and len(new) == 1:
        _input_tightened(old.get("nullable", old) if isinstance(old, dict) else old, new["nullable"], where, out)
        return
    if isinstance(old, dict) and "nullable" in old and len(old) == 1:
        out.append(f"{where}: no longer accepts null")
        return
    if isinstance(old, dict) and "array" in old and isinstance(new, dict) and "array" in new:
        _input_tightened(old["array"], new["array"], f"{where}[]", out)
        return
    if json.dumps(old, sort_keys=True) != json.dumps(new, sort_keys=True) and not (
        old == "integer" and new == "number"
    ):
        out.append(f"{where}: type changed from {json.dumps(old)} to {json.dumps(new)}")


def breaking(old: dict[str, Any], new: dict[str, Any]) -> list[str]:
    """Every way ``new`` would break a client written against ``old``."""
    problems: list[str] = []
    for key, before in old.get("operations", {}).items():
        after = new.get("operations", {}).get(key)
        if after is None:
            problems.append(f"{key}: removed")
            continue
        for name, param in after["params"].items():
            was = before["params"].get(name)
            if param["required"] and not (was and was["required"]):
                problems.append(f"{key}: parameter {name} is newly required")
            if was:
                _input_tightened(was["type"], param["type"], f"{key}: parameter {name}", problems)
        old_body, new_body = before.get("body"), after.get("body")
        if new_body:
            if new_body["required"] and not (old_body and old_body["required"]):
                problems.append(f"{key}: a request body is newly required")
            if old_body and old_body.get("media") != new_body.get("media"):
                problems.append(f"{key}: the body is now {new_body.get('media')}, was {old_body.get('media')}")
            _input_tightened(old_body["schema"] if old_body else {"object": {}, "required": []}, new_body["schema"],
                             f"{key}: body", problems)  # fmt: skip
        old_ok, new_ok = before.get("responses") or {}, after.get("responses") or {}
        if old_ok and new_ok and not set(old_ok) & set(new_ok):
            problems.append(f"{key}: answers {sorted(new_ok)}, was {sorted(old_ok)}")
        for status, response in old_ok.items():
            if status in new_ok:
                _fields_lost(response, new_ok[status], f"{key} → {status}", problems)
    return problems


def current() -> dict[str, Any]:
    from argus.api import server

    return build(server.app.openapi())


def load(path: Path | None = None) -> dict[str, Any]:
    return dict(json.loads((path or PATH).read_text()))


def dump(contract: dict[str, Any]) -> str:
    return json.dumps(contract, indent=1, sort_keys=True) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Check or write the API contract (docs/api-contract.json)")
    parser.add_argument("--write", action="store_true", help="write the contract from the code")
    parser.add_argument("--allow-breaking", action="store_true", help="write it even though the change is breaking")
    args = parser.parse_args(argv)
    now = current()
    before = load() if PATH.exists() else {"operations": {}}
    problems = breaking(before, now)
    for problem in problems:
        print(f"BREAKING  {problem}", file=sys.stderr)
    if args.write:
        if problems and not args.allow_breaking:
            print("Not written: the change is breaking (see above)", file=sys.stderr)
            return 1
        PATH.write_text(dump(now))
        print(f"Wrote {PATH} ({len(now['operations'])} operations)")
        return 0
    if problems:
        return 1
    if now != before:
        print("The API changed (nothing breaking): write the contract with --write", file=sys.stderr)
        return 1
    print(f"The API matches its contract ({len(now['operations'])} operations)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
