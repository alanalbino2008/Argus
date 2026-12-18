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
import re
from datetime import date
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field

from argus.api.case_routes import _case
from argus.api.deps import WorkspaceContext, audit, in_workspace, throttle
from argus.intel import ach
from argus.security.auth import Role
from argus.security.ratelimit import SlidingWindowLimiter
from argus.storage.board_repo import MAX_BODY as MAX_TASK_BODY
from argus.storage.board_repo import MAX_TASKS, MAX_TITLE, BoardLimit, StaleQuestion
from argus.storage.collab_repo import MAX_BODY, MAX_MENTIONS, CommentLimit

router = APIRouter(prefix="/api", tags=["collaboration"])
VIEWER = Depends(in_workspace(Role.VIEWER))
ANALYST = Depends(in_workspace(Role.ANALYST))

LIVE_WAIT = 25.0
TABS = {
    "overview",
    "timeline",
    "chart",
    "map",
    "table",
    "board",
    "report",
    "activity",
    "people",
    "data",
    "playbooks",
    "analyst",
}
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
async def list_comments(case_id: str, request: Request, ws: WorkspaceContext = VIEWER, seen: bool = False):
    """The case's comments. ``seen``: the caller has them on screen, so their mentions and replies are read."""
    case = await _case(request, ws, case_id)
    collab = _collab(request)
    people = await _people(request, ws, case)
    if seen:
        await collab.mark_read(ws.id, ws.principal.name, case_id=case_id, kinds=("mention", "reply"))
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
            "comments_version": await collab.comments_version(case_id),
            "board_version": await request.app.state.board.version(case_id)}  # fmt: skip


@router.get("/cases/{case_id}/live")
async def case_live(case_id: str, request: Request, ws: WorkspaceContext = VIEWER,
                    tab: str = Query("overview", max_length=16), wait: float = Query(0, ge=0, le=LIVE_WAIT),
                    case_version: str = Query("", max_length=64),
                    comments_version: str = Query("", max_length=64),
                    board_version: str = Query("", max_length=64),
                    viewers: str = Query("", max_length=2000)):  # fmt: skip
    """Say you have the case open and hear when it changes. Pass back the versions (and the viewers' signature)
    you were last given: the answer comes as soon as any of them differs, or after ``wait`` seconds."""
    await _case(request, ws, case_id)
    await _collab(request).heartbeat(workspace_id=ws.id, case_id=case_id, who=ws.principal.name,
                                     tab=tab if tab in TABS else "other")  # fmt: skip
    state = await _live_state(request, ws, case_id)

    def same(s: dict[str, Any]) -> bool:
        return (s["case_version"] == case_version and s["comments_version"] == comments_version
                and s["board_version"] == board_version and _signature(s["viewers"]) == viewers)  # fmt: skip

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
    for entry in feed:
        entry["phrase"] = {"phrase": entry["text"], "values": {}}
    items = {i["id"]: i for i in await repo.items(case_id)}
    feed.extend(_said({"id": f"item:{item['id']}", "at": item["created_at"], "who": item["created_by"], "kind": "item",
                       "ref": {"type": "item", "id": item["id"]}}, _say("added {what}", what=_item_words(item, items)))
                for item in items.values())  # fmt: skip
    feed.extend(_said({"id": f"capture:{cap['id']}", "at": cap["captured_at"], "who": cap["captured_by"],
                       "kind": "capture", "ref": {"type": "capture", "id": cap["id"]}},
                      _say("captured evidence: {title}", title=(cap.get("title") or cap.get("url") or "")[:120])
                      if (cap.get("title") or cap.get("url")) else _say("captured a file as evidence"))
                for cap in await repo.captures(case_id))  # fmt: skip
    feed.extend(_said({"id": f"question:{q['id']}", "at": q["created_at"], "who": q["created_by"], "kind": "question"},
                      _say("asked a question to weigh: “{question}”", question=q["question"][:120]))
                for q in await request.app.state.board.questions(case_id))  # fmt: skip
    feed.extend(_said({"id": f"task:{t['id']}", "at": t["created_at"], "who": t["created_by"], "kind": "task"},
                      _say("added a lead to the board: “{title}”", title=t["title"][:120]) if t["kind"] == "lead"
                      else _say("added a task to the board: “{title}”", title=t["title"][:120]))
                for t in await request.app.state.board.tasks(case_id))  # fmt: skip
    for c in await collab.comments(case_id):
        target = c["target"]
        on = _say("the case") if target["type"] == "case" else (
            _item_words(items[target["id"]], items) if target["type"] == "item" and target["id"] in items else
            _say("evidence") if target["type"] == "capture" else _say("an item that was removed"))  # fmt: skip
        said = _say("replied about {what}", what=on) if c["parent_id"] else _say("commented on {what}", what=on)
        entry = _said({"id": f"comment:{c['id']}", "at": c["created_at"], "who": c["created_by"], "kind": "comment",
                       "excerpt": "" if c["deleted"] else c["body"][:200]}, said)  # fmt: skip
        if target["type"] != "case":
            entry["ref"] = dict(target)
        feed.append(entry)
    feed.sort(key=lambda e: str(e["at"] or ""), reverse=True)
    for entry in feed:
        entry["name"] = names.get(entry["who"], entry["who"])
    return {"activity": feed[:limit]}


# A sentence of the activity feed: fixed English words with {places} for the values put in, so the browser can say
# it in the analyst's language (1.239.0). A value is the analyst's own text, or another such phrase. "text" keeps the
# English sentence, for API clients that don't translate.
Phrase = dict[str, Any]


def _say(phrase: str, **values: str | Phrase) -> Phrase:
    return {"phrase": phrase, "values": values}


def _words(said: Phrase) -> str:
    return re.sub(r"\{(\w+)\}", lambda m: (v if isinstance(v := said["values"].get(m.group(1), m.group(0)), str)
                                         else _words(v)), said["phrase"])  # fmt: skip


def _said(entry: dict[str, Any], said: Phrase) -> dict[str, Any]:
    return {**entry, "text": _words(said), "phrase": said}


def _short_name(item: dict[str, Any] | None) -> Phrase:
    if item is None:
        return _say("something removed")
    if (item.get("data") or {}).get("protected"):
        return _say("a protected person")  # never named
    title = str(item.get("title") or "").strip()[:60]
    return _say("“{title}”", title=title) if title else _say("an untitled item")


_KIND_PHRASES = {"entity": ("an entity", "an entity “{title}”"), "event": ("an event", "an event “{title}”"),
                 "note": ("a note", "a note “{title}”"), "scan": ("a scan", "a scan “{title}”")}  # fmt: skip


def _item_words(item: dict[str, Any], items: dict[str, dict[str, Any]] | None = None) -> Phrase:
    """A few fixed words for an item: its kind and title, a link by its two ends, a protected person unnamed."""
    data = item.get("data") or {}
    if item["kind"] == "entity" and data.get("protected"):
        return _say("a protected person")
    if item["kind"] == "link":
        ends = [(items or {}).get(str(data.get(end) or "")) for end in ("from", "to")]
        return _say("a link between {a} and {b}", a=_short_name(ends[0]), b=_short_name(ends[1]))
    title = str(item.get("title") or "").strip()[:120]
    bare, titled = _KIND_PHRASES.get(item["kind"], ("an item", "an item “{title}”"))
    return _say(titled, title=title) if title else _say(bare)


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


# ------------------------------------------------------------------------------------------------ the board (1.236.0)
_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
STATUS_WORDS = {"todo": "To do", "doing": "In progress", "done": "Done", "dropped": "Dropped"}


def _due(value: str | None) -> str | None:
    if not value:
        return None
    try:
        if not _DATE.match(value):
            raise ValueError
        date.fromisoformat(value)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail="Give the date as YYYY-MM-DD") from exc
    return value


async def _assignee(request: Request, ws: WorkspaceContext, case: dict[str, Any], who: str | None) -> str | None:
    if not who:
        return None
    if who not in _names(await _people(request, ws, case)):
        raise HTTPException(status_code=422, detail="Give the card to someone who can open this case")
    return who


class TaskIn(BaseModel):
    kind: Literal["lead", "task"] = "task"
    title: str = Field(..., max_length=MAX_TITLE)
    body: str = Field("", max_length=MAX_TASK_BODY)
    assignee: str | None = Field(None, max_length=128)
    due_on: str | None = Field(None, max_length=10)
    status: Literal["todo", "doing", "done", "dropped"] = "todo"
    target_type: Literal["item", "capture"] | None = None
    target_id: str | None = Field(None, max_length=64)


class TaskEdit(BaseModel):
    kind: Literal["lead", "task"] | None = None
    title: str | None = Field(None, max_length=MAX_TITLE)
    body: str | None = Field(None, max_length=MAX_TASK_BODY)
    assignee: str | None = Field(None, max_length=128)  # "" takes the card off whoever has it
    due_on: str | None = Field(None, max_length=10)  # "" clears the date
    status: Literal["todo", "doing", "done", "dropped"] | None = None
    index: int | None = Field(None, ge=0, le=MAX_TASKS)
    target_type: Literal["item", "capture"] | None = None
    target_id: str | None = Field(None, max_length=64)  # "" says the card is about nothing in particular


def _board(request: Request) -> Any:
    return request.app.state.board


async def _assigned(request: Request, ws: WorkspaceContext, case_id: str, task: dict[str, Any]) -> None:
    if task["assignee"] and task["assignee"] != ws.principal.name:
        await _collab(request).notify(workspace_id=ws.id, recipient=task["assignee"], kind="assigned", case_id=case_id,
                                      about=task["id"], actor=ws.principal.name, text=task["title"])  # fmt: skip


@router.get("/cases/{case_id}/board")
async def case_board(case_id: str, request: Request, ws: WorkspaceContext = VIEWER):
    """The case's leads and tasks, column by column. Looking at the board marks your new cards seen."""
    case = await _case(request, ws, case_id)
    await _collab(request).mark_read(ws.id, ws.principal.name, case_id=case_id, kinds=("assigned",))
    return {"tasks": await _board(request).tasks(case_id), "names": _names(await _people(request, ws, case)),
            "you": ws.principal.name, "can_write": ws.role.rank >= Role.ANALYST.rank,
            "version": await _board(request).version(case_id)}  # fmt: skip


@router.post("/cases/{case_id}/board", status_code=201)
async def add_task(case_id: str, body: TaskIn, request: Request, ws: WorkspaceContext = ANALYST):
    case = await _case(request, ws, case_id)
    title = " ".join(body.title.split())
    if not title:
        raise HTTPException(status_code=422, detail="Give the card a title")
    target_type = body.target_type if body.target_id else None
    if target_type:
        await _target(request, case, target_type, str(body.target_id))
    try:
        task = await _board(request).create(
            workspace_id=ws.id, case_id=case_id, by=ws.principal.name, kind=body.kind, title=title,
            body=body.body.strip(), assignee=await _assignee(request, ws, case, body.assignee),
            due_on=_due(body.due_on), target_type=target_type, target_id=body.target_id if target_type else None,
            status=body.status)  # fmt: skip
    except BoardLimit as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    await _assigned(request, ws, case_id, task)
    await audit(request, ws.principal, "case.task_add", case_id, details={"task": task["id"], "kind": task["kind"]})
    return task


@router.patch("/cases/{case_id}/board/{task_id}")
async def change_task(case_id: str, task_id: str, body: TaskEdit, request: Request, ws: WorkspaceContext = ANALYST):
    """Edit a card, give it to someone, or move it (``status`` and ``index``, its place in that column)."""
    case = await _case(request, ws, case_id)
    sent = body.model_dump(exclude_unset=True)
    changes: dict[str, Any] = {}
    if "kind" in sent and body.kind:
        changes["kind"] = body.kind
    if "title" in sent and body.title is not None:
        title = " ".join(body.title.split())
        if not title:
            raise HTTPException(status_code=422, detail="Give the card a title")
        changes["title"] = title
    if "body" in sent and body.body is not None:
        changes["body"] = body.body.strip()
    if "assignee" in sent:
        changes["assignee"] = await _assignee(request, ws, case, body.assignee)
    if "due_on" in sent:
        changes["due_on"] = _due(body.due_on)
    if "target_id" in sent:
        if body.target_id:
            kind = body.target_type or "item"
            await _target(request, case, kind, body.target_id)
            changes.update(target_type=kind, target_id=body.target_id)
        else:
            changes.update(target_type=None, target_id=None)
    moving = body.status is not None or body.index is not None
    if not changes and not moving:
        raise HTTPException(status_code=422, detail="Nothing to change")
    result = await _board(request).update(task_id, case_id, changes=changes, status=body.status, index=body.index)
    if result is None:
        raise HTTPException(status_code=404, detail="Card not found")
    task, before = result
    if "assignee" in changes and task["assignee"] != before["assignee"]:
        await _assigned(request, ws, case_id, task)
    if changes:
        await audit(request, ws.principal, "case.task_update", case_id,
                    details={"task": task_id, "fields": sorted(changes)})  # fmt: skip
    if task["status"] != before["status"]:
        await audit(request, ws.principal, "case.task_move", case_id,
                    details={"task": task_id, "from": before["status"], "to": task["status"]})  # fmt: skip
    return task


@router.delete("/cases/{case_id}/board/{task_id}", status_code=204)
async def remove_task(case_id: str, task_id: str, request: Request, ws: WorkspaceContext = ANALYST):
    await _case(request, ws, case_id)
    if await _board(request).delete(task_id, case_id) is None:
        raise HTTPException(status_code=404, detail="Card not found")
    await _collab(request).forget(task_id)
    await audit(request, ws.principal, "case.task_delete", case_id, details={"task": task_id})


# ------------------------------------------------------------------------------- competing hypotheses (1.237.0)
Level = Literal["high", "medium", "low"]
Rating = Literal["CC", "C", "N", "I", "II", "NA"]
MAX_QUESTION = 500


class HypothesisIn(BaseModel):
    id: str = Field(..., min_length=1, max_length=16)
    text: str = Field(..., max_length=ach.MAX_TEXT)


class EvidenceRef(BaseModel):
    type: Literal["item", "capture"]
    id: str = Field(..., min_length=1, max_length=64)


class EvidenceIn(BaseModel):
    id: str = Field(..., min_length=1, max_length=16)
    text: str = Field(..., max_length=ach.MAX_TEXT)
    credibility: Level = "medium"
    relevance: Level = "medium"
    ref: EvidenceRef | None = None


class QuestionIn(BaseModel):
    question: str = Field(..., max_length=MAX_QUESTION)
    hypotheses: list[HypothesisIn] = Field(default_factory=list, max_length=ach.MAX_HYPOTHESES)
    evidence: list[EvidenceIn] = Field(default_factory=list, max_length=ach.MAX_EVIDENCE)


class QuestionEdit(BaseModel):
    version: int | None = Field(None, ge=1)  # needed for anything but ``cells``
    question: str | None = Field(None, max_length=MAX_QUESTION)
    hypotheses: list[HypothesisIn] | None = Field(None, max_length=ach.MAX_HYPOTHESES)
    evidence: list[EvidenceIn] | None = Field(None, max_length=ach.MAX_EVIDENCE)
    ratings: dict[str, Rating] | None = Field(None, max_length=ach.MAX_HYPOTHESES * ach.MAX_EVIDENCE)
    cells: dict[str, Rating] | None = Field(None, max_length=200)  # single cells, merged into what is there now
    status: Literal["open", "concluded"] | None = None
    conclusion: str | None = Field(None, max_length=MAX_TASK_BODY)


def _with_analysis(question: dict[str, Any]) -> dict[str, Any]:
    return {**question, "analysis": ach.analyse(question)}


def _question_text(value: str) -> str:
    text = " ".join(value.split())
    if not text:
        raise HTTPException(status_code=422, detail="Write the question first")
    return text


async def _check_refs(request: Request, case: dict[str, Any], evidence: list[EvidenceIn],
                      known: list[dict[str, Any]]) -> None:  # fmt: skip
    """Evidence that points at something in the case must point at something that is there. Pointers already saved
    are left alone, so removing an item does not lock its question."""
    saved = {(e["ref"]["type"], e["ref"]["id"]) for e in known if e.get("ref")}
    for e in evidence:
        if e.ref is not None and (e.ref.type, e.ref.id) not in saved:
            await _target(request, case, e.ref.type, e.ref.id)


def _matrix(data: dict[str, Any]) -> dict[str, Any]:
    try:
        return ach.clean(data)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@router.get("/cases/{case_id}/questions")
async def case_questions(case_id: str, request: Request, ws: WorkspaceContext = VIEWER):
    """The questions weighed in the case, each with its matrix and what the matrix shows."""
    case = await _case(request, ws, case_id)
    return {"questions": [_with_analysis(q) for q in await _board(request).questions(case_id)],
            "names": _names(await _people(request, ws, case)), "can_write": ws.role.rank >= Role.ANALYST.rank}  # fmt: skip


@router.get("/cases/{case_id}/questions/{question_id}")
async def case_question(case_id: str, question_id: str, request: Request, ws: WorkspaceContext = VIEWER):
    await _case(request, ws, case_id)
    question = await _board(request).question(question_id, case_id)
    if question is None:
        raise HTTPException(status_code=404, detail="Question not found")
    return _with_analysis(question)


@router.post("/cases/{case_id}/questions", status_code=201)
async def add_question(case_id: str, body: QuestionIn, request: Request, ws: WorkspaceContext = ANALYST):
    case = await _case(request, ws, case_id)
    await _check_refs(request, case, body.evidence, [])
    data = _matrix({"hypotheses": [h.model_dump() for h in body.hypotheses],
                    "evidence": [e.model_dump() for e in body.evidence], "ratings": {}})  # fmt: skip
    try:
        question = await _board(request).add_question(workspace_id=ws.id, case_id=case_id, by=ws.principal.name,
                                                      question=_question_text(body.question), data=data)  # fmt: skip
    except BoardLimit as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    await audit(request, ws.principal, "case.question_add", case_id, details={"question": question["id"]})
    return _with_analysis(question)


@router.patch("/cases/{case_id}/questions/{question_id}")
async def change_question(case_id: str, question_id: str, body: QuestionEdit, request: Request,
                          ws: WorkspaceContext = ANALYST):  # fmt: skip
    """Change a question. Rating single cells (``cells``) applies to the question as it is now, so two people can
    rate at once. Anything else names the ``version`` it was made to; if someone saved since, the answer is 409
    with the question as it is now, to merge with."""
    case = await _case(request, ws, case_id)
    sent = body.model_dump(exclude_unset=True, exclude={"version", "cells"})
    sent = {k: v for k, v in sent.items() if v is not None}
    if not sent and not body.cells:
        raise HTTPException(status_code=422, detail="Nothing to change")
    if sent and body.version is None:
        raise HTTPException(status_code=422, detail="Say which version of the question you changed")
    current = await _board(request).question(question_id, case_id)
    if current is None:
        raise HTTPException(status_code=404, detail="Question not found")
    if body.evidence is not None:
        await _check_refs(request, case, body.evidence, current["evidence"])
    text = _question_text(body.question) if body.question is not None else None

    def change(now: dict[str, Any]) -> dict[str, Any]:
        matrix = {"hypotheses": now["hypotheses"], "evidence": now["evidence"], "ratings": dict(now["ratings"])}
        if body.hypotheses is not None:
            matrix["hypotheses"] = [h.model_dump() for h in body.hypotheses]
        if body.evidence is not None:
            matrix["evidence"] = [e.model_dump(exclude_none=True) for e in body.evidence]
        if body.ratings is not None:
            matrix["ratings"] = dict(body.ratings)
        if body.cells:
            matrix["ratings"].update(body.cells)
            for key, value in body.cells.items():
                if value == "NA":
                    matrix["ratings"].pop(key, None)
        out: dict[str, Any] = {"data": _matrix(matrix)}
        if text is not None:
            out["question"] = text
        if body.status is not None:
            out["status"] = body.status
        if body.conclusion is not None:
            out["conclusion"] = body.conclusion.strip()
        return out

    try:
        question = await _board(request).save_question(question_id, case_id, version=body.version if sent else None,
                                                       by=ws.principal.name, change=change)  # fmt: skip
    except StaleQuestion as exc:
        raise HTTPException(status_code=409, detail={"message": str(exc),
                                                     "current": _with_analysis(exc.current)}) from exc  # fmt: skip
    if question is None:
        raise HTTPException(status_code=404, detail="Question not found")
    if body.status == "concluded" and current["status"] != "concluded":
        await audit(request, ws.principal, "case.question_conclude", case_id, details={"question": question_id})
    elif sent:
        await audit(request, ws.principal, "case.question_update", case_id,
                    details={"question": question_id, "fields": sorted(sent)})  # fmt: skip
    if body.cells:  # in the audit trail, but not the activity feed: a matrix is rated many cells at a time
        await audit(request, ws.principal, "case.question_rate", case_id,
                    details={"question": question_id, "cells": len(body.cells)})  # fmt: skip
    return _with_analysis(question)


@router.delete("/cases/{case_id}/questions/{question_id}", status_code=204)
async def remove_question(case_id: str, question_id: str, request: Request, ws: WorkspaceContext = ANALYST):
    await _case(request, ws, case_id)
    if not await _board(request).delete_question(question_id, case_id):
        raise HTTPException(status_code=404, detail="Question not found")
    await audit(request, ws.principal, "case.question_delete", case_id, details={"question": question_id})
