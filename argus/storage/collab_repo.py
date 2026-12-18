"""Working together on a case (1.235.0): comments with @mentions, each person's inbox, and who has a case open.

* **Comments** sit on the case itself, on one of its items or on a piece of its evidence. A reply has a parent
  (one level: a reply to a reply joins the same thread). Only the author edits a comment; the author or an
  administrator deletes it, which blanks its text and keeps its place, so replies still make sense. A thread
  is resolved, and reopened, as a whole.
* **Notifications** go to the people @mentioned in a comment and to the author of the comment replied to. They
  are only ever read by their recipient, and only while that person can still open the case.
* **Presence** is a heartbeat: each open case page refreshes its row every few seconds, and a row older than
  :data:`PRESENT` no longer counts.
* **Activity** reads the audit log for the case, keeping only the actions in :data:`ACTIVITY` and describing
  each in fixed words. Nothing from an entry's details is shown, so no text typed into a search or a note
  reaches the feed.
"""

from __future__ import annotations

import secrets
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import delete, func, select, update

from argus.storage.db import AuditEventRow, CaseCommentRow, CasePresenceRow, Database, UserNotificationRow

MAX_BODY = 4000
MAX_MENTIONS = 20
MAX_COMMENTS = 2000  # per case
PRESENT = timedelta(seconds=45)
FORGET_PRESENCE = timedelta(minutes=10)
TARGETS = ("case", "item", "capture")
EXCERPT = 280

# Audit actions that belong in a case's activity feed, in the words shown for them. Adding an item is left out
# here: the item itself is in the feed, with its title.
ACTIVITY: dict[str, str] = {
    "case.create": "opened the case",
    "case.update": "changed the case details",
    "case.item_update": "edited an item",
    "case.item_delete": "removed an item",
    "case.report": "made a report",
    "case.export": "exported the case",
    "case.export_network": "exported the link chart",
    "case.export_places": "exported the places",
    "case.export_timeline": "exported the timeline",
    "case.export_profile": "exported a profile",
    "case.analyst": "asked the analyst",
    "case.analyst_note": "saved an analyst note",
    "case.document_read": "read a document",
    "case.geocode": "placed items on the map",
    "case.import_people": "imported people",
    "case.close_unready": "closed the case before it was ready",
    "case.task_update": "edited a card on the board",
    "case.task_move": "moved a card on the board",
    "case.task_delete": "removed a card from the board",
    "case.question_update": "changed a question's answers or evidence",
    "case.question_conclude": "concluded a question",
    "case.question_delete": "removed a question",
    "case.report_draft_add": "started a report in the report studio",
    "case.report_draft_delete": "removed a report from the report studio",
    "case.report_export": "exported a report from the report studio",
}


def _now() -> datetime:
    return datetime.now(UTC)


def _iso(value: datetime | None) -> str | None:
    if value is None:
        return None
    return (value if value.tzinfo else value.replace(tzinfo=UTC)).isoformat()


def _aware(value: datetime) -> datetime:
    return value if value.tzinfo else value.replace(tzinfo=UTC)


def excerpt(body: str) -> str:
    text = " ".join(body.split())
    return text if len(text) <= EXCERPT else text[: EXCERPT - 1].rstrip() + "…"


def _comment(row: CaseCommentRow) -> dict[str, Any]:
    deleted = row.deleted_at is not None
    return {"id": row.id, "case_id": row.case_id, "target": {"type": row.target_type, "id": row.target_id},
            "parent_id": row.parent_id, "body": "" if deleted else row.body,
            "mentions": [] if deleted else list(row.mentions or []), "created_by": row.created_by,
            "created_at": _iso(row.created_at), "edited_at": _iso(row.edited_at), "deleted": deleted,
            "resolved_at": _iso(row.resolved_at), "resolved_by": row.resolved_by}  # fmt: skip


def _note(row: UserNotificationRow) -> dict[str, Any]:
    return {"id": row.id, "kind": row.kind, "case_id": row.case_id, "comment_id": row.comment_id,
            "actor": row.actor, "excerpt": row.excerpt, "created_at": _iso(row.created_at),
            "read": row.read_at is not None}  # fmt: skip


class CommentLimit(ValueError):
    pass


class CollaborationRepository:
    def __init__(self, db: Database):
        self.db = db

    async def _changed(self, case_id: str, what: str) -> None:
        signals = getattr(self.db, "signals", None)
        if signals is not None:
            await signals.publish("case", {"id": case_id, "what": what})

    # ------------------------------------------------------------------ comments
    async def comments(self, case_id: str, limit: int = MAX_COMMENTS) -> list[dict[str, Any]]:
        async with self.db.session() as s:
            rows = (await s.scalars(select(CaseCommentRow).where(CaseCommentRow.case_id == case_id)
                                    .order_by(CaseCommentRow.created_at, CaseCommentRow.id).limit(limit))).all()  # fmt: skip
        return [_comment(r) for r in rows]

    async def comment(self, comment_id: str, case_id: str) -> dict[str, Any] | None:
        async with self.db.session() as s:
            row = await s.get(CaseCommentRow, comment_id)
        return _comment(row) if row is not None and row.case_id == case_id else None

    async def add_comment(self, *, workspace_id: str, case_id: str, target_type: str, target_id: str,
                          parent_id: str | None, body: str, mentions: list[str], by: str) -> dict[str, Any]:  # fmt: skip
        """Add a comment and the notifications it causes. A reply takes its parent's target and thread."""
        moment = _now()
        async with self.db.session() as s, s.begin():
            count = await s.scalar(select(func.count()).select_from(CaseCommentRow)
                                   .where(CaseCommentRow.case_id == case_id))  # fmt: skip
            if (count or 0) >= MAX_COMMENTS:
                raise CommentLimit(f"A case holds at most {MAX_COMMENTS} comments")
            parent = None
            if parent_id:
                parent = await s.get(CaseCommentRow, parent_id)
                if parent is None or parent.case_id != case_id:
                    raise LookupError("That comment is not in this case")
                if parent.parent_id:  # one level of replies: a reply to a reply joins the thread
                    parent = await s.get(CaseCommentRow, parent.parent_id) or parent
                target_type, target_id = parent.target_type, parent.target_id
            row = CaseCommentRow(id=f"cm_{secrets.token_hex(8)}", workspace_id=workspace_id, case_id=case_id,
                                 target_type=target_type, target_id=target_id[:64],
                                 parent_id=parent.id if parent else None, body=body[:MAX_BODY],
                                 mentions=mentions[:MAX_MENTIONS], created_by=by[:128], created_at=moment,
                                 changed_at=moment)  # fmt: skip
            s.add(row)
            if parent is not None and parent.resolved_at is not None:
                parent.resolved_at, parent.resolved_by = None, None  # a new reply reopens the thread
                parent.changed_at = moment
            recipients = {m: "mention" for m in mentions if m != by}
            if parent is not None:
                for author in {parent.created_by, *await self._thread_authors(s, parent.id)}:
                    if author != by:
                        recipients.setdefault(author, "reply")
            for who, kind in recipients.items():
                s.add(UserNotificationRow(id=f"nt_{secrets.token_hex(8)}", workspace_id=workspace_id,
                                          recipient=who[:128], kind=kind, case_id=case_id, comment_id=row.id,
                                          actor=by[:128], excerpt=excerpt(body), created_at=moment))  # fmt: skip
            out = _comment(row)
        await self._changed(case_id, "comments")
        return {**out, "notified": sorted(recipients)}

    @staticmethod
    async def _thread_authors(s: Any, thread_id: str) -> set[str]:
        return set((await s.scalars(select(CaseCommentRow.created_by).where(CaseCommentRow.parent_id == thread_id,
                                                                            CaseCommentRow.deleted_at.is_(None)))).all())  # fmt: skip

    async def edit_comment(self, comment_id: str, case_id: str, *, by: str, body: str,
                           mentions: list[str]) -> tuple[dict[str, Any], list[str]] | None:  # fmt: skip
        """The author's new text. Returns the comment and the people newly mentioned, who are notified."""
        moment = _now()
        async with self.db.session() as s, s.begin():
            row = await s.get(CaseCommentRow, comment_id)
            if row is None or row.case_id != case_id or row.deleted_at is not None:
                return None
            if row.created_by != by:
                raise PermissionError("Only the person who wrote a comment can change it")
            before = set(row.mentions or [])
            row.body, row.mentions = body[:MAX_BODY], mentions[:MAX_MENTIONS]
            row.edited_at = row.changed_at = moment
            fresh = [m for m in row.mentions if m not in before and m != by]
            for who in fresh:
                s.add(UserNotificationRow(id=f"nt_{secrets.token_hex(8)}", workspace_id=row.workspace_id,
                                          recipient=who[:128], kind="mention", case_id=case_id, comment_id=row.id,
                                          actor=by[:128], excerpt=excerpt(body), created_at=moment))  # fmt: skip
            out = _comment(row)
        await self._changed(case_id, "comments")
        return out, fresh

    async def delete_comment(self, comment_id: str, case_id: str, *, by: str, admin: bool) -> bool | None:
        """Blank a comment, keeping its place in the thread. None if it isn't there."""
        async with self.db.session() as s, s.begin():
            row = await s.get(CaseCommentRow, comment_id)
            if row is None or row.case_id != case_id:
                return None
            if row.created_by != by and not admin:
                raise PermissionError("Only the person who wrote a comment, or an administrator, can delete it")
            if row.deleted_at is None:
                row.deleted_at = row.changed_at = _now()
                row.body, row.mentions = "", []
            await s.execute(delete(UserNotificationRow).where(UserNotificationRow.comment_id == comment_id))
        await self._changed(case_id, "comments")
        return True

    async def resolve(self, comment_id: str, case_id: str, *, by: str, resolved: bool) -> dict[str, Any] | None:
        async with self.db.session() as s, s.begin():
            row = await s.get(CaseCommentRow, comment_id)
            if row is None or row.case_id != case_id:
                return None
            if row.parent_id:
                raise ValueError("Resolve the thread from its first comment")
            moment = _now()
            row.resolved_at, row.resolved_by = (moment, by[:128]) if resolved else (None, None)
            row.changed_at = moment
            out = _comment(row)
        await self._changed(case_id, "comments")
        return out

    async def comments_version(self, case_id: str) -> str:
        async with self.db.session() as s:
            count, latest = (await s.execute(select(func.count(), func.max(CaseCommentRow.changed_at))
                                             .where(CaseCommentRow.case_id == case_id))).one()  # fmt: skip
        return f"{count}:{_iso(latest) or ''}"

    # ------------------------------------------------------------------ notifications
    async def notify(self, *, workspace_id: str, recipient: str, kind: str, case_id: str, about: str, actor: str,
                     text: str) -> None:  # fmt: skip
        """One notification for one person (``about`` is the comment or the card it points at)."""
        async with self.db.session() as s, s.begin():
            s.add(UserNotificationRow(id=f"nt_{secrets.token_hex(8)}", workspace_id=workspace_id,
                                      recipient=recipient[:128], kind=kind, case_id=case_id, comment_id=about,
                                      actor=actor[:128], excerpt=excerpt(text), created_at=_now()))  # fmt: skip

    async def forget(self, about: str) -> None:
        """Drop the notifications that point at a comment or card that is gone."""
        async with self.db.session() as s, s.begin():
            await s.execute(delete(UserNotificationRow).where(UserNotificationRow.comment_id == about))

    async def inbox(
        self, workspace_id: str, who: str, *, limit: int = 50, unread: bool = False
    ) -> list[dict[str, Any]]:
        stmt = (select(UserNotificationRow).where(UserNotificationRow.workspace_id == workspace_id,
                                                  UserNotificationRow.recipient == who)
                .order_by(UserNotificationRow.created_at.desc()).limit(limit))  # fmt: skip
        if unread:
            stmt = stmt.where(UserNotificationRow.read_at.is_(None))
        async with self.db.session() as s:
            rows = (await s.scalars(stmt)).all()
        return [_note(r) for r in rows]

    async def unread(self, workspace_id: str, who: str) -> list[str]:
        """The cases of this person's unread notifications (one entry per notification), for the count."""
        async with self.db.session() as s:
            return list((await s.scalars(select(UserNotificationRow.case_id).where(
                UserNotificationRow.workspace_id == workspace_id, UserNotificationRow.recipient == who,
                UserNotificationRow.read_at.is_(None)).limit(500))).all())  # fmt: skip

    async def mark_read(self, workspace_id: str, who: str, ids: list[str] | None = None,
                        case_id: str | None = None, kinds: tuple[str, ...] = ()) -> int:  # fmt: skip
        """Mark this person's notifications read: the ones given, those of one case (of some kinds), or all."""
        stmt = update(UserNotificationRow).where(UserNotificationRow.workspace_id == workspace_id,
                                                 UserNotificationRow.recipient == who,
                                                 UserNotificationRow.read_at.is_(None))  # fmt: skip
        if ids is not None:
            stmt = stmt.where(UserNotificationRow.id.in_(ids[:200]))
        if case_id is not None:
            stmt = stmt.where(UserNotificationRow.case_id == case_id)
        if kinds:
            stmt = stmt.where(UserNotificationRow.kind.in_(kinds))
        async with self.db.session() as s, s.begin():
            result = await s.execute(stmt.values(read_at=_now()))
        return int(getattr(result, "rowcount", 0) or 0)

    # ------------------------------------------------------------------ presence
    async def heartbeat(self, *, workspace_id: str, case_id: str, who: str, tab: str) -> bool:
        """Record that this person has the case open. True when that is news to the others (they arrived,
        came back after a while, or moved to another tab), so their pages are told."""
        moment = _now()
        async with self.db.session() as s, s.begin():
            row = await s.get(CasePresenceRow, (case_id, who[:128]))
            news = row is None or _aware(row.seen_at) < moment - PRESENT or row.tab != tab[:16]
            if row is None:
                s.add(CasePresenceRow(case_id=case_id, who=who[:128], workspace_id=workspace_id, tab=tab[:16],
                                      seen_at=moment))  # fmt: skip
            else:
                row.tab, row.seen_at = tab[:16], moment
            await s.execute(delete(CasePresenceRow).where(CasePresenceRow.case_id == case_id,
                                                          CasePresenceRow.seen_at < moment - FORGET_PRESENCE))  # fmt: skip
        if news:
            await self._changed(case_id, "presence")
        return news

    async def leave(self, case_id: str, who: str) -> None:
        async with self.db.session() as s, s.begin():
            await s.execute(delete(CasePresenceRow).where(CasePresenceRow.case_id == case_id,
                                                          CasePresenceRow.who == who))  # fmt: skip
        await self._changed(case_id, "presence")

    async def viewers(self, case_id: str) -> list[dict[str, Any]]:
        since = _now() - PRESENT
        async with self.db.session() as s:
            rows = (await s.scalars(select(CasePresenceRow).where(CasePresenceRow.case_id == case_id,
                                                                  CasePresenceRow.seen_at >= since)
                                    .order_by(CasePresenceRow.who))).all()  # fmt: skip
        return [{"who": r.who, "tab": r.tab, "seen_at": _iso(r.seen_at)} for r in rows]

    # ------------------------------------------------------------------ activity
    async def audit_activity(self, workspace_id: str, case_id: str, limit: int = 200) -> list[dict[str, Any]]:
        async with self.db.session() as s:
            rows = (await s.execute(select(AuditEventRow.id, AuditEventRow.ts, AuditEventRow.actor_name,
                                           AuditEventRow.action)
                                    .where(AuditEventRow.workspace_id == workspace_id,
                                           AuditEventRow.resource == case_id,
                                           AuditEventRow.action.in_(list(ACTIVITY)),
                                           AuditEventRow.outcome == "success")
                                    .order_by(AuditEventRow.id.desc()).limit(limit))).all()  # fmt: skip
        return [{"id": f"audit:{r.id}", "at": r.ts, "who": r.actor_name, "kind": "action", "action": r.action,
                 "text": ACTIVITY[r.action]} for r in rows]  # fmt: skip
