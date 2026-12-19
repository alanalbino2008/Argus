// Working together on a case (1.235.0): who else has it open, comments and @mentions on whatever is selected,
// the case's activity feed, and each person's inbox.
//
// The page never redraws under the analyst's hands. A long poll (GET /cases/{id}/live) hears when the case
// changes; a change to the case shows a "Refresh" banner, a change to the comments reloads the comments panel and
// the activity feed, which only ever add to what is on screen.

import { number, t, tn } from "./i18n";
import { api, enc } from "@legacy/api.js";
import { confirmDialog, timeAgo, toast } from "@legacy/dom.js";
import { render } from "preact";
import { useEffect, useMemo, useRef, useState } from "preact/hooks";
import { Icon, rowsOf } from "./casetable";
import {
  type Activity, type Comment, type LiveState, type Notification, type Person, type Target, type Thread, type Viewer,
  INBOX_EVENT, initials, insertMention, mentionsIn, openThreads, say, splitMentions, targetOf, threadsFor, viewersText,
} from "./collabcore";
import { BOARD_EVENT } from "./boardcore";
import { current, select, showIn, subscribe } from "./selection";
import type { Case } from "./types";

export const COMMENTS_EVENT = "argus:case-comments";
const ORIGIN = "comments";
const LIVE_WAIT = 25;
const STALE_GRACE = 1500; // ms: a change the analyst made themselves is redrawn by then, so it raises no banner

const caseUrl = (id: string, rest: string): string => `/api/cases/${enc(id)}/${rest}`;

// ------------------------------------------------------------------------------------------------ presence
interface Live {
  caseId: string;
  base: string; // the case version the page shows
  tab: string;
  gen: number;
  el: HTMLElement | null;
  refresh: () => void;
  last: LiveState | null;
  stale: boolean;
}

let live: Live | null = null;
let generation = 0;

function LiveStrip({ viewers, stale, onRefresh }: { viewers: Viewer[]; stale: boolean; onRefresh: () => void }) {
  const others = viewers.filter((v) => !v.you);
  return (
    <>
      {others.length > 0 && (
        <div class="case-live">
          <span class="case-live-faces" aria-hidden="true">
            {others.slice(0, 5).map((v) => <span class="avatar sm" title={v.name} key={v.who}>{initials(v.name)}</span>)}
          </span>
          <span class="small">{viewersText(viewers)}</span>
        </div>
      )}
      <div role="status" class="case-stale-wrap">
        {stale && (
          <div class="case-stale">
            <Icon name="info" /><span>{t("Someone changed this case since you opened it.")}</span>
            <button type="button" class="btn sm" onClick={onRefresh}>{t("Refresh")}</button>
          </div>
        )}
      </div>
    </>
  );
}

function drawLive(): void {
  const l = live;
  if (!l?.el) return;
  render(<LiveStrip viewers={l.last?.viewers ?? []} stale={l.stale} onRefresh={() => l.refresh()} />, l.el);
}

const pause = (ms: number): Promise<void> => new Promise((resolve) => setTimeout(resolve, ms));

async function follow(gen: number): Promise<void> {
  let wait = 0; // the first look answers at once
  let failures = 0;
  while (live && live.gen === gen) {
    const l = live;
    if (document.hidden || !l.el || l.el.offsetParent === null) {
      // Another page, or the browser tab is in the background: stop saying they have the case open.
      await pause(5000);
      wait = 0;
      continue;
    }
    const last = l.last;
    const query = new URLSearchParams({ tab: l.tab, wait: String(wait) });
    if (last) {
      query.set("case_version", last.case_version);
      query.set("comments_version", last.comments_version);
      query.set("board_version", last.board_version);
      query.set("viewers", last.signature);
    }
    let state: LiveState;
    try {
      state = await api.get<LiveState>(caseUrl(l.caseId, `live?${query}`));
      failures = 0;
    } catch {
      failures += 1;
      await pause(Math.min(30000, 2000 * 2 ** Math.min(failures, 4)));
      continue;
    }
    if (!live || live.gen !== gen) return;
    if (last && state.comments_version !== last.comments_version) {
      window.dispatchEvent(new CustomEvent(COMMENTS_EVENT, { detail: { caseId: l.caseId } }));
    }
    if (last && state.board_version !== last.board_version) {
      window.dispatchEvent(new CustomEvent(BOARD_EVENT, { detail: { caseId: l.caseId } }));
    }
    l.last = state;
    drawLive();
    if (state.case_version !== l.base && !l.stale) {
      const seen = state.case_version;
      setTimeout(() => {
        if (live && live.gen === gen && live.base !== seen && live.last?.case_version === seen) {
          live.stale = true;
          drawLive();
        }
      }, STALE_GRACE);
    }
    wait = LIVE_WAIT;
  }
}

/** Show who else has the case open in `el` (in the case's header), and follow the case while it is open. */
export function mountLive(el: HTMLElement | null, c: Case & { updated_at?: string | null }, tab: string, refresh: () => void): void {
  const base = c.updated_at ?? "";
  if (live && live.caseId === c.id) {
    const moved = live.tab !== tab;
    Object.assign(live, { el, base, tab, refresh, stale: false });
    drawLive();
    if (moved) api.get(caseUrl(c.id, `live?tab=${enc(tab)}`)).catch(() => {}); // the others see the new tab now
    return;
  }
  teardownLive();
  generation += 1;
  live = { caseId: c.id, base, tab, gen: generation, el, refresh, last: null, stale: false };
  drawLive();
  void follow(generation);
}

/** Stop following the case (the analyst left it), and stop showing them as having it open. */
export function teardownLive(): void {
  if (!live) return;
  const { caseId, el } = live;
  live = null;
  generation += 1;
  if (el) render(null, el);
  api.del(caseUrl(caseId, "live")).catch(() => {});
}

// ------------------------------------------------------------------------------------------------ comments
interface CommentsReply {
  comments: Comment[];
  names: Record<string, string>;
  version: string;
  you: string;
  can_write: boolean;
  is_admin: boolean;
}

let panelOpen = false; // kept while the page is open, across tabs

function Body({ comment, names }: { comment: Comment; names: Record<string, string> }) {
  if (comment.deleted) return <p class="comment-body muted">{t("This comment was deleted.")}</p>;
  const tagged = comment.mentions.map((m) => names[m] ?? m);
  return (
    <p class="comment-body">
      {splitMentions(comment.body, tagged).map((s) => (s.mention ? <span class="mention">{s.text}</span> : s.text))}
    </p>
  );
}

interface ComposerProps {
  label: string;
  people: Person[];
  initial?: string;
  picked?: string[];
  submit: string;
  onSubmit: (body: string, mentions: string[]) => Promise<void>;
  onCancel?: () => void;
  autoFocus?: boolean;
  id: string;
}

function Composer({ label, people, initial = "", picked = [], submit, onSubmit, onCancel, autoFocus, id }: ComposerProps) {
  const [text, setText] = useState(initial);
  const [chosen, setChosen] = useState<string[]>(picked);
  const [busy, setBusy] = useState(false);
  const area = useRef<HTMLTextAreaElement>(null);
  useEffect(() => { if (autoFocus) area.current?.focus(); }, [autoFocus]);

  const mention = (who: string): void => {
    const person = people.find((p) => p.id === who);
    const el = area.current;
    if (!person || !el) return;
    const next = insertMention(text, el.selectionStart ?? text.length, person.name);
    setText(next.text);
    setChosen((list) => (list.includes(who) ? list : [...list, who]));
    requestAnimationFrame(() => { el.focus(); el.setSelectionRange(next.caret, next.caret); });
  };

  const send = async (e: Event): Promise<void> => {
    e.preventDefault();
    if (!text.trim() || busy) return;
    setBusy(true);
    try {
      await onSubmit(text, mentionsIn(text, chosen, people));
      setText("");
      setChosen([]);
    } catch (err) {
      toast((err as Error).message, "error");
    } finally {
      setBusy(false);
    }
  };

  return (
    <form class="comment-form" onSubmit={send}>
      <label class="small" for={id}>{label}</label>
      <textarea id={id} ref={area} class="input" rows={3} maxLength={4000} value={text}
        onInput={(e) => setText(e.currentTarget.value)}
        onKeyDown={(e) => { if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) void send(e); }} />
      <div class="comment-form-row">
        {people.length > 0 && (
          <>
            <label class="sr-only" for={`${id}-mention`}>{t("Mention someone")}</label>
            <select id={`${id}-mention`} class="select sm" value=""
              onChange={(e) => { mention(e.currentTarget.value); e.currentTarget.value = ""; }}>
              <option value="">{t("@ Mention…")}</option>
              {people.map((p) => <option value={p.id} key={p.id}>{p.name}</option>)}
            </select>
          </>
        )}
        <span class="spacer" />
        {onCancel && <button type="button" class="btn sm ghost" onClick={onCancel}>{t("Cancel")}</button>}
        <button type="submit" class="btn sm primary" disabled={busy || !text.trim()}>{busy ? t("Sending…") : submit}</button>
      </div>
    </form>
  );
}

interface ThreadProps {
  thread: Thread;
  data: CommentsReply;
  people: Person[];
  caseId: string;
  reload: () => Promise<void>;
}

function CommentView({ comment, data, people, caseId, reload, actions }: Omit<ThreadProps, "thread"> & { comment: Comment; actions?: preact.ComponentChildren }) {
  const [editing, setEditing] = useState(false);
  const mine = comment.created_by === data.you;
  const name = data.names[comment.created_by] ?? comment.created_by;
  const url = caseUrl(caseId, `comments/${enc(comment.id)}`);
  const remove = async (): Promise<void> => {
    const ok = await confirmDialog({ title: t("Delete this comment?"), message: t("Its text goes for good; replies stay."), confirm: t("Delete"), danger: true });
    if (!ok) return;
    try { await api.del(url); await reload(); } catch (err) { toast((err as Error).message, "error"); }
  };
  if (editing) {
    return (
      <Composer id={`edit-${comment.id}`} label={t("Edit your comment")} people={people} initial={comment.body} picked={comment.mentions}
        submit={t("Save")} autoFocus onCancel={() => setEditing(false)}
        onSubmit={async (body, mentions) => { await api.patch(url, { body, mentions }); setEditing(false); await reload(); }} />
    );
  }
  return (
    <article class="comment" aria-label={t("Comment by {name}", { name })}>
      <header class="comment-head">
        <span class="avatar sm" aria-hidden="true">{initials(name)}</span>
        <b>{name}</b>
        <span class="muted small">{timeAgo(comment.created_at)}{comment.edited_at && !comment.deleted ? ` · ${t("edited")}` : ""}</span>
      </header>
      <Body comment={comment} names={data.names} />
      <div class="comment-actions">
        {actions}
        {data.can_write && mine && !comment.deleted && <button type="button" class="btn sm ghost" onClick={() => setEditing(true)}>{t("Edit")}</button>}
        {data.can_write && (mine || data.is_admin) && !comment.deleted && <button type="button" class="btn sm ghost" onClick={remove}>{t("Delete")}</button>}
      </div>
    </article>
  );
}

function ThreadView({ thread, data, people, caseId, reload }: ThreadProps) {
  const [replying, setReplying] = useState(false);
  const root = thread.root;
  const resolved = Boolean(root.resolved_at);
  const toggle = async (): Promise<void> => {
    try { await api.patch(caseUrl(caseId, `comments/${enc(root.id)}`), { resolved: !resolved }); await reload(); }
    catch (err) { toast((err as Error).message, "error"); }
  };
  const resolvedBy = root.resolved_by ? data.names[root.resolved_by] ?? root.resolved_by : "";
  return (
    <li class={`comment-thread${resolved ? " resolved" : ""}`}>
      {resolved && <p class="small"><span class="pill"><Icon name="check" />{resolvedBy ? t("Resolved by {name}", { name: resolvedBy }) : t("Resolved")}</span></p>}
      <CommentView comment={root} data={data} people={people} caseId={caseId} reload={reload}
        actions={data.can_write && <>
          <button type="button" class="btn sm ghost" onClick={() => setReplying(true)}>{t("Reply")}</button>
          {!root.parent_id && <button type="button" class="btn sm ghost" onClick={toggle}>{resolved ? t("Reopen") : t("Resolve")}</button>}
        </>} />
      {thread.replies.length > 0 && (
        <ol class="comment-replies">
          {thread.replies.map((r) => <li key={r.id}><CommentView comment={r} data={data} people={people} caseId={caseId} reload={reload} /></li>)}
        </ol>
      )}
      {replying && (
        <Composer id={`reply-${root.id}`} label={t("Your reply")} people={people} submit={t("Reply")} autoFocus onCancel={() => setReplying(false)}
          onSubmit={async (body, mentions) => {
            await api.post(caseUrl(caseId, "comments"), { parent_id: root.id, body, mentions });
            setReplying(false);
            await reload();
          }} />
      )}
    </li>
  );
}

export function CommentsPanel({ c }: { c: Case }) {
  const [snap, setSnap] = useState(current());
  const [data, setData] = useState<CommentsReply | null>(null);
  const [people, setPeople] = useState<Person[]>([]);
  const [open, setOpen] = useState(panelOpen);
  const [error, setError] = useState("");
  useEffect(() => subscribe(setSnap), []);
  const rows = useMemo(() => rowsOf(c), [c]);

  const reload = async (): Promise<void> => {
    try {
      setData(await api.get<CommentsReply>(caseUrl(c.id, panelOpen ? "comments?seen=true" : "comments")));
      setError("");
    } catch (err) {
      setError((err as Error).message);
    }
  };
  useEffect(() => {
    void reload();
    const heard = (e: Event): void => { if ((e as CustomEvent).detail?.caseId === c.id) void reload(); };
    window.addEventListener(COMMENTS_EVENT, heard);
    return () => window.removeEventListener(COMMENTS_EVENT, heard);
  }, [c.id]);
  useEffect(() => {
    if (!open || !data?.can_write || people.length) return;
    api.get<{ people: Person[] }>(caseUrl(c.id, "people")).then((r) => setPeople(r.people.filter((p) => p.id !== data.you))).catch(() => {});
  }, [open, data?.can_write, c.id]);

  const target: Target = targetOf(c.id, snap.selected);
  const row = snap.selected ? rows.find((r) => r.ref.type === snap.selected!.type && r.ref.id === snap.selected!.id) : undefined;
  const about = row ? `${row.label}: ${row.what || t("(untitled)")}` : t("the case");
  const threads = data ? threadsFor(data.comments, target) : [];
  const count = openThreads(threads);
  const flip = (): void => {
    panelOpen = !open;
    setOpen(panelOpen);
    if (panelOpen) void reload().then(() => window.dispatchEvent(new CustomEvent(INBOX_EVENT)));
  };

  return (
    <section class="case-comments card" aria-label={t("Comments")}>
      <button type="button" class="case-comments-toggle" aria-expanded={open} aria-controls="case-comments-body" onClick={flip}>
        <Icon name="report" />
        <span>{t("Comments on {what}", { what: about })}</span>
        <span class="count">{count ? tn(count, "{n} open", "{n} open") : threads.length ? number(threads.length) : t("none yet")}</span>
        <Icon name="chevron" />
      </button>
      {open && (
        <div id="case-comments-body" class="case-comments-body">
          {error && <p class="error-text">{error}</p>}
          {!data && !error && <p class="muted small">{t("Loading…")}</p>}
          {data && (threads.length ? (
            <ol class="comment-threads">
              {threads.map((th) => <ThreadView key={th.root.id} thread={th} data={data} people={people} caseId={c.id} reload={reload} />)}
            </ol>
          ) : <p class="muted small">{t("No comments on {what} yet.", { what: about })}{snap.selected ? "" : ` ${t("Select something in any view to comment on it.")}`}</p>)}
          {data?.can_write && (
            <Composer id="comment-new" label={t("Comment on {what}", { what: about })} people={people} submit={t("Comment")}
              onSubmit={async (body, mentions) => {
                await api.post(caseUrl(c.id, "comments"), { target_type: target.type, target_id: target.id, body, mentions });
                await reload();
              }} />
          )}
        </div>
      )}
    </section>
  );
}

let commentsEl: HTMLElement | null = null;

export function mountComments(el: HTMLElement | null, c: Case): void {
  teardownComments();
  if (!el) return;
  el.textContent = "";
  render(<CommentsPanel c={c} />, el);
  commentsEl = el;
}

export function teardownComments(): void {
  if (commentsEl) render(null, commentsEl);
  commentsEl = null;
}

// ------------------------------------------------------------------------------------------------ activity
const ACTIVITY_ICON: Record<Activity["kind"], string> = { action: "history", item: "plus", capture: "eye", comment: "report", task: "check", question: "compare" };

export function ActivityFeed({ c }: { c: Case }) {
  const [feed, setFeed] = useState<Activity[] | null>(null);
  const [error, setError] = useState("");
  const load = async (): Promise<void> => {
    try { setFeed((await api.get<{ activity: Activity[] }>(caseUrl(c.id, "activity"))).activity); setError(""); }
    catch (err) { setError((err as Error).message); }
  };
  useEffect(() => {
    void load();
    const heard = (e: Event): void => { if ((e as CustomEvent).detail?.caseId === c.id) void load(); };
    window.addEventListener(COMMENTS_EVENT, heard);
    window.addEventListener(BOARD_EVENT, heard);
    return () => { window.removeEventListener(COMMENTS_EVENT, heard); window.removeEventListener(BOARD_EVENT, heard); };
  }, [c.id]);
  const show = (el: HTMLElement, ref: Target): void => {
    if (ref.type === "case") return;
    select({ type: ref.type, id: ref.id }, ORIGIN);
    showIn(el, "table");
  };
  if (error) return <p class="error-text">{error}</p>;
  if (!feed) return <p class="muted">{t("Loading…")}</p>;
  return (
    <div class="card card-pad">
      <div class="card-head"><h2><Icon name="history" />{t("Activity")} <span class="count">{feed.length}</span></h2>
        <button type="button" class="btn sm ghost" onClick={() => void load()}>{t("Reload")}</button></div>
      {feed.length ? (
        <ol class="activity-feed">
          {feed.map((e) => (
            <li key={e.id} class="activity-entry">
              <span class="ent-icon"><Icon name={ACTIVITY_ICON[e.kind]} /></span>
              <div class="list-main">
                <div><b>{e.name}</b> {e.phrase ? say(e.phrase) : e.text}</div>
                {e.excerpt && <div class="activity-excerpt">“{e.excerpt}”</div>}
                <div class="muted small">{timeAgo(e.at)}</div>
              </div>
              {e.ref && e.ref.type !== "case" && (
                <button type="button" class="btn sm ghost" onClick={(ev) => show(ev.currentTarget, e.ref!)}>{t("Show")}</button>
              )}
            </li>
          ))}
        </ol>
      ) : <div class="empty-hint"><Icon name="info" /><span>{t("Nothing has happened in this case yet.")}</span></div>}
    </div>
  );
}

let activityEl: HTMLElement | null = null;

export async function renderActivity(view: HTMLElement, c: Case): Promise<void> {
  teardownActivity();
  view.textContent = "";
  render(<ActivityFeed c={c} />, view);
  activityEl = view;
}

export function teardownActivity(): void {
  if (activityEl) render(null, activityEl);
  activityEl = null;
}

// ------------------------------------------------------------------------------------------------ inbox
interface InboxReply { notifications: Notification[]; unread: number }

function InboxList({ box, onOpen, onAllRead }: { box: InboxReply; onOpen: (n: Notification) => void; onAllRead: () => void }) {
  return (
    <div class="inbox">
      <div class="inbox-head">
        <h2 id="inbox-title">{t("Notifications")}</h2>
        {box.unread > 0 && <button type="button" class="btn sm ghost" onClick={onAllRead}>{t("Mark all read")}</button>}
      </div>
      {box.notifications.length ? (
        <ul class="inbox-list">
          {box.notifications.map((n) => (
            <li key={n.id}>
              <button type="button" class={`inbox-item${n.read ? "" : " unread"}`} onClick={() => onOpen(n)}>
                <span class="small"><b>{n.actor_name ?? n.actor}</b> {n.kind === "mention" ? t("mentioned you in") : n.kind === "assigned" ? t("gave you a card in") : n.kind === "break_glass" ? t("opened by break-glass") : t("replied in")} <b>{n.case_title}</b>{n.read ? "" : <span class="sr-only"> {t("(unread)")}</span>}</span>
                <span class="inbox-excerpt">{n.excerpt}</span>
                <span class="muted small">{timeAgo(n.created_at)}</span>
              </button>
            </li>
          ))}
        </ul>
      ) : <p class="muted small">{t("Nothing yet. When someone @mentions you in a case, or replies to you, it shows here.")}</p>}
    </div>
  );
}

let inbox: { button: HTMLButtonElement; badge: HTMLElement; panel: HTMLElement; openCase: (id: string) => void; timer: number } | null = null;

async function refreshInbox(): Promise<InboxReply | null> {
  if (!inbox || document.getElementById("signin")?.hidden === false) return null; // signed out: don't ask
  try {
    const box = await api.get<InboxReply>("/api/inbox?limit=20");
    inbox.badge.textContent = box.unread > 99 ? "99+" : String(box.unread);
    inbox.badge.hidden = box.unread === 0;
    inbox.button.setAttribute("aria-label", box.unread ? t("Notifications, {n} unread", { n: number(box.unread) }) : t("Notifications"));
    return box;
  } catch {
    return null;
  }
}

function closeInbox(): void {
  if (!inbox) return;
  inbox.panel.hidden = true;
  inbox.button.setAttribute("aria-expanded", "false");
  render(null, inbox.panel);
}

async function openInbox(): Promise<void> {
  if (!inbox) return;
  const box = await refreshInbox();
  if (!box || !inbox) return;
  const i = inbox;
  const draw = (b: InboxReply): void => render(
    <InboxList box={b}
      onOpen={(n) => {
        closeInbox();
        api.post("/api/inbox/read", { ids: [n.id] }).finally(() => void refreshInbox());
        i.openCase(n.case_id);
      }}
      onAllRead={async () => { await api.post("/api/inbox/read", {}); const next = await refreshInbox(); if (next) draw(next); }} />,
    i.panel);
  draw(box);
  i.panel.hidden = false;
  i.button.setAttribute("aria-expanded", "true");
  i.panel.querySelector<HTMLElement>("button, [tabindex]")?.focus();
}

/** The bell in the top bar: the unread count, looked at every minute, and the list when pressed. */
export function initInbox(button: HTMLButtonElement, badge: HTMLElement, panel: HTMLElement, openCase: (id: string) => void): void {
  if (inbox) window.clearInterval(inbox.timer);
  inbox = { button, badge, panel, openCase, timer: window.setInterval(() => void refreshInbox(), 60000) };
  button.addEventListener("click", () => (panel.hidden ? void openInbox() : closeInbox()));
  panel.addEventListener("keydown", (e) => { if (e.key === "Escape") { closeInbox(); button.focus(); } });
  document.addEventListener("click", (e) => {
    if (!panel.hidden && !panel.contains(e.target as Node) && !button.contains(e.target as Node)) closeInbox();
  });
  window.addEventListener(COMMENTS_EVENT, () => void refreshInbox());
  window.addEventListener(INBOX_EVENT, () => void refreshInbox());
  void refreshInbox();
}

/** Look at the count again now (after signing in, or switching workspace). */
export const updateInbox = (): void => { void refreshInbox(); };
