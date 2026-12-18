"""Working together on a case (1.235.0): who else has it open, comments and @mentions, the inbox, the activity feed.

Everything here goes through the case's own visibility check first, so a restricted case stays invisible to
everyone it isn't shared with: they can't comment on it, be @mentioned in it, see who has it open or read its
activity. A notification about a case its recipient can no longer open is not shown to them.

``GET /cases/{id}/live`` is a long poll. It records that the caller has the case open, then waits, for up to
``wait`` seconds, for the case to change (a ``case`` signal, which reaches every server of the deployment). It
answers with who has the case open and two versions, one for the case and one for its comments, so the page can
offer to refresh rather than redraw under the analyst's hands.
"""

from __future__ import annotations

import asyncio
import contextlib
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field

from argus.api.case_routes import _case
from argus.api.deps import WorkspaceContext, audit, in_workspace, throttle
from argus.security.auth import Role
from argus.security.ratelimit import SlidingWindowLimiter
from argus.storage.collab_repo import MAX_BODY, MAX_MENTIONS, CommentLimit

router = APIRouter(prefix="/api", tags=["collaboration"])
VIEWER = Depends(in_workspace(Role.VIEWER))
ANALYST = Depends(in_workspace(Role.ANALYST))

LIVE_WAIT = 25.0
TABS = {"overview", "timeline", "chart", "map", "table", "activity", "evidence", "people", "report", "other"}
_comment_limiter = SlidingWindowLimiter(limit=30, window=60, name="case_comments")  # per person per minute


def _collab(request: Request) -> Any:
    return request.app.state.collab


async def _people(request: Request, ws: WorkspaceContext, case: dict[str, Any]) -> list[dict[str, Any]]:
    """Everyone who can open the case: the workspace's active members, narrowed to the owner and the people it
    is shared with when the case is restricted."""
    members = await request.app.state.workspaces.members(ws.id)
    allowed = {case["created_by"], *case.get("members", [])} if case.get("restricted") else None
    people = []
    for m in members:
        email = str(m.get("email") or "")
        if not email or m.get("disabled") or (allowed is not None and email not in allowed):
            continue
        people.append({"id": email, "name": str(m.get("name") or "") or email, "role": m.get("role")})
    return people


def _names(people: list[dict[str, Any]]) -> dict[str, str]:
    return {p["id"]: p["name"] for p in people}


async def _target(request: Request, case: dict[str, Any], target_type: str, target_id: str) -> str:
    """Check that a comment's target is in the case; returns a short label for it (for the audit trail)."""
    repo = request.app.state.cases
    if target_type == "case":
        if target_id not in ("", case["id"]):
            raise HTTPException(status_code=422, detail="That is not this case")
        return "case"
    if target_type == "item":
        item = await repo.get_item(target_id, case["id"])
        if item is None:
            raise HTTPException(status_code=404, detail="Item not found in this case")
        return f"{item['kind']} item"
    if not any(c["id"] == target_id for c in await repo.captures(case["id"])):
        raise HTTPException(status_code=404, detail="Evidence not found in this case")
    return "evidence"


def _check_mentions(mentions: list[str], people: list[dict[str, Any]]) -> list[str]:
    known = _names(people)
    clean = list(dict.fromkeys(m.strip() for m in mentions if m.strip()))
    unknown = [m for m in clean if m not in known]
    if unknown:
        raise HTTPException(status_code=422, detail="You can only @mention people who can open this case")
    return clean[:MAX_MENTIONS]


def _clean_body(body: str) -> str:
    text = body.replace("\r\n", "\n").strip()
    if not text:
        raise HTTPException(status_code=422, detail="Write something first")
    return text[:MAX_BODY]


class CommentIn(BaseModel):
    target_type: Literal["case", "item", "capture"] = "case"
    target_id: str = Field("", max_length=64)
    parent_id: str | None = Field(None, max_length=32)
    body: str = Field(..., max_length=MAX_BODY)
    mentions: list[str] = Field(default_factory=list, max_length=MAX_MENTIONS)


class CommentEdit(BaseModel):
    body: str | None = Field(None, max_length=MAX_BODY)
    mentions: list[str] | None = Field(None, max_length=MAX_MENTIONS)
    resolved: bool | None = None


class InboxRead(BaseModel):
    ids: list[str] | None = Field(None, max_length=200)
    case_id: str | None = Field(None, max_length=32)


@router.get("/cases/{case_id}/people")
async def case_people(case_id: str, request: Request, ws: WorkspaceContext = VIEWER):
    """Who can be @mentioned in the case: everyone who can open it."""
    case = await _case(request, ws, case_id)
    return {"people": await _people(request, ws, case)}


@router.get("/cases/{case_id}/comments")
async def list_comments(case_id: str, request: Request, ws: WorkspaceContext = VIEWER):
    case = await _case(request, ws, case_id)
    collab = _collab(request)
    people = await _people(request, ws, case)
    await collab.mark_read(ws.id, ws.principal.name, case_id=case_id)
    return {"comments": await collab.comments(case_id), "names": _names(people),
            "version": await collab.comments_version(case_id), "you": ws.principal.name,
            "can_write": ws.role.rank >= Role.ANALYST.rank, "is_admin": ws.role == Role.ADMIN}  # fmt: skip


@router.post("/cases/{case_id}/comments", status_code=201)
async def add_comment(case_id: str, body: CommentIn, request: Request, ws: WorkspaceContext = ANALYST):
    case = await _case(request, ws, case_id)
    await throttle(_comment_limiter, f"{ws.id}:{ws.principal.name}", "Too many comments at once; wait a moment")
    text = _clean_body(body.body)
    people = await _people(request, ws, case)
    mentions = _check_mentions(body.mentions, people)
    target_id = case_id if body.target_type == "case" else body.target_id
    label = "reply" if body.parent_id else await _target(request, case, body.target_type, target_id)
    try:
        comment = await _collab(request).add_comment(
            workspace_id=ws.id, case_id=case_id, target_type=body.target_type, target_id=target_id,
            parent_id=body.parent_id, body=text, mentions=mentions, by=ws.principal.name)  # fmt: skip
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except CommentLimit as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    await audit(request, ws.principal, "case.comment", case_id,
                details={"comment": comment["id"], "on": label, "mentions": len(mentions)})  # fmt: skip
    return comment


@router.patch("/cases/{case_id}/comments/{comment_id}")
async def change_comment(case_id: str, comment_id: str, body: CommentEdit, request: Request,
                         ws: WorkspaceContext = ANALYST):  # fmt: skip
    """Edit your own comment's text, or resolve (or reopen) a thread."""
    case = await _case(request, ws, case_id)
    collab = _collab(request)
    out: dict[str, Any] | None = None
    try:
        if body.body is not None:
            people = await _people(request, ws, case)
            changed = await collab.edit_comment(comment_id, case_id, by=ws.principal.name,
                                                body=_clean_body(body.body),
                                                mentions=_check_mentions(body.mentions or [], people))  # fmt: skip
            if changed is None:
                raise HTTPException(status_code=404, detail="Comment not found")
            out = changed[0]
            await audit(request, ws.principal, "case.comment_edit", case_id, details={"comment": comment_id})
        if body.resolved is not None:
            out = await collab.resolve(comment_id, case_id, by=ws.principal.name, resolved=body.resolved)
            if out is None:
                raise HTTPException(status_code=404, detail="Comment not found")
            await audit(request, ws.principal, "case.comment_resolve", case_id,
                        details={"comment": comment_id, "resolved": body.resolved})  # fmt: skip
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    if out is None:
        raise HTTPException(status_code=422, detail="Nothing to change")
    return out


@router.delete("/cases/{case_id}/comments/{comment_id}", status_code=204)
async def remove_comment(case_id: str, comment_id: str, request: Request, ws: WorkspaceContext = ANALYST):
    await _case(request, ws, case_id)
    try:
        done = await _collab(request).delete_comment(comment_id, case_id, by=ws.principal.name,
                                                     admin=ws.role == Role.ADMIN)  # fmt: skip
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    if done is None:
        raise HTTPException(status_code=404, detail="Comment not found")
    await audit(request, ws.principal, "case.comment_delete", case_id, details={"comment": comment_id})


async def _wait_for_change(request: Request, case_id: str, seconds: float) -> None:
    if seconds <= 0:
        return
    heard = asyncio.Event()

    def listener(data: dict[str, Any]) -> None:
        if data.get("id") == case_id or data.get("resync"):
            heard.set()

    unsubscribe = request.app.state.db.signals.subscribe("case", listener)
    try:
        with contextlib.suppress(TimeoutError):
            await asyncio.wait_for(heard.wait(), seconds)
    finally:
        unsubscribe()


async def _live_state(request: Request, ws: WorkspaceContext, case_id: str) -> dict[str, Any]:
    case = await _case(request, ws, case_id)
    collab = _collab(request)
    people = _names(await _people(request, ws, case))
    viewers = [{**v, "name": people.get(v["who"], v["who"]), "you": v["who"] == ws.principal.name}
               for v in await collab.viewers(case_id)]  # fmt: skip
    return {"viewers": viewers, "case_version": case.get("updated_at") or "",
            "comments_version": await collab.comments_version(case_id)}  # fmt: skip


@router.get("/cases/{case_id}/live")
async def case_live(case_id: str, request: Request, ws: WorkspaceContext = VIEWER,
                    tab: str = Query("overview", max_length=16), wait: float = Query(0, ge=0, le=LIVE_WAIT),
                    case_version: str = Query("", max_length=64),
                    comments_version: str = Query("", max_length=64),
                    viewers: str = Query("", max_length=2000)):  # fmt: skip
    """Say you have the case open and hear when it changes. Pass back the versions (and the viewers' signature)
    you were last given: the answer comes as soon as any of them differs, or after ``wait`` seconds."""
    await _case(request, ws, case_id)
    await _collab(request).heartbeat(workspace_id=ws.id, case_id=case_id, who=ws.principal.name,
                                     tab=tab if tab in TABS else "other")  # fmt: skip
    state = await _live_state(request, ws, case_id)

    def same(s: dict[str, Any]) -> bool:
        return (s["case_version"] == case_version and s["comments_version"] == comments_version
                and _signature(s["viewers"]) == viewers)  # fmt: skip

    deadline = asyncio.get_running_loop().time() + wait
    while same(state) and (left := deadline - asyncio.get_running_loop().time()) > 0:
        if await request.is_disconnected():
            break
        await _wait_for_change(request, case_id, min(left, 5.0))  # look again every 5 s whatever happens
        state = await _live_state(request, ws, case_id)
    return {**state, "signature": _signature(state["viewers"])}


def _signature(viewers: list[dict[str, Any]]) -> str:
    return ",".join(f"{v['who']}@{v['tab']}" for v in viewers)


@router.delete("/cases/{case_id}/live", status_code=204)
async def leave_case(case_id: str, request: Request, ws: WorkspaceContext = VIEWER):
    """The page was closed: stop showing this person as having the case open."""
    await _case(request, ws, case_id)
    await _collab(request).leave(case_id, ws.principal.name)


@router.get("/cases/{case_id}/activity")
async def case_activity(case_id: str, request: Request, ws: WorkspaceContext = VIEWER,
                        limit: int = Query(100, ge=1, le=300)):  # fmt: skip
    """What has happened in the case, newest first: items and evidence added, comments, and the actions the
    audit log records for it, each in fixed words."""
    case = await _case(request, ws, case_id)
    repo, collab = request.app.state.cases, _collab(request)
    names = _names(await _people(request, ws, case))
    feed: list[dict[str, Any]] = await collab.audit_activity(ws.id, case_id, limit=limit)
    items = {i["id"]: i for i in await repo.items(case_id)}
    feed.extend({"id": f"item:{item['id']}", "at": item["created_at"], "who": item["created_by"], "kind": "item",
                 "text": f"added {_item_words(item, items)}", "ref": {"type": "item", "id": item["id"]}}
                for item in items.values())  # fmt: skip
    feed.extend({"id": f"capture:{cap['id']}", "at": cap["captured_at"], "who": cap["captured_by"], "kind": "capture",
                 "text": "captured evidence: " + (cap.get("title") or cap.get("url") or "a file")[:120],
                 "ref": {"type": "capture", "id": cap["id"]}}
                for cap in await repo.captures(case_id))  # fmt: skip
    for c in await collab.comments(case_id):
        target = c["target"]
        on = "the case" if target["type"] == "case" else (
            _item_words(items[target["id"]], items) if target["type"] == "item" and target["id"] in items else
            "evidence" if target["type"] == "capture" else "an item that was removed")  # fmt: skip
        verb = "replied about" if c["parent_id"] else "commented on"
        entry = {"id": f"comment:{c['id']}", "at": c["created_at"], "who": c["created_by"], "kind": "comment",
                 "text": f"{verb} {on}", "excerpt": "" if c["deleted"] else c["body"][:200]}  # fmt: skip
        if target["type"] != "case":
            entry["ref"] = dict(target)
        feed.append(entry)
    feed.sort(key=lambda e: str(e["at"] or ""), reverse=True)
    for entry in feed:
        entry["name"] = names.get(entry["who"], entry["who"])
    return {"activity": feed[:limit]}


def _short_name(item: dict[str, Any] | None) -> str:
    if item is None:
        return "something removed"
    if (item.get("data") or {}).get("protected"):
        return "a protected person"  # never named
    return f"“{str(item.get('title') or '').strip()[:60] or 'untitled'}”"


def _item_words(item: dict[str, Any], items: dict[str, dict[str, Any]] | None = None) -> str:
    """A few fixed words for an item: its kind and title, a link by its two ends, a protected person unnamed."""
    data = item.get("data") or {}
    if item["kind"] == "entity" and data.get("protected"):
        return "a protected person"
    if item["kind"] == "link":
        ends = [(items or {}).get(str(data.get(end) or "")) for end in ("from", "to")]
        return f"a link between {_short_name(ends[0])} and {_short_name(ends[1])}"
    title = str(item.get("title") or "").strip()[:120]
    kind = {"entity": "entity", "event": "event", "note": "note", "scan": "scan"}.get(item["kind"], "item")
    return f"{'an' if kind[0] in 'aeiou' else 'a'} {kind}" + (f" “{title}”" if title else "")


@router.get("/inbox")
async def inbox(request: Request, ws: WorkspaceContext = VIEWER, unread: bool = False,
                limit: int = Query(50, ge=1, le=100)):  # fmt: skip
    """Your notifications in this workspace: where you were @mentioned, and replies to your comments."""
    collab, cases = _collab(request), request.app.state.cases
    notes = await collab.inbox(ws.id, ws.principal.name, limit=limit, unread=unread)
    names = {str(m.get("email")): str(m.get("name") or "") or str(m.get("email"))
             for m in await request.app.state.workspaces.members(ws.id) if m.get("email")}  # fmt: skip
    titles: dict[str, str | None] = {}
    out = []
    for n in notes:
        if n["case_id"] not in titles:
            case = await cases.get(n["case_id"], workspace_id=ws.id, who=ws.principal.name)
            titles[n["case_id"]] = case["title"] if case else None
        if titles[n["case_id"]] is None:
            continue  # the case is gone or no longer shared with them
        out.append({**n, "case_title": titles[n["case_id"]], "actor_name": names.get(n["actor"], n["actor"])})
    count = 0
    for case_id in await collab.unread(ws.id, ws.principal.name):
        if case_id not in titles:
            case = await cases.get(case_id, workspace_id=ws.id, who=ws.principal.name)
            titles[case_id] = case["title"] if case else None
        count += titles[case_id] is not None
    return {"notifications": out, "unread": count}


@router.post("/inbox/read")
async def inbox_read(body: InboxRead, request: Request, ws: WorkspaceContext = VIEWER):
    marked = await _collab(request).mark_read(ws.id, ws.principal.name, ids=body.ids, case_id=body.case_id)
    return {"marked": marked}
