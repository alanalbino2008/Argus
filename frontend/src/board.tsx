// The case board (1.236.0): leads and tasks as cards in To do, In progress and Done, each with who has it, by
// when, and what in the case it is about. Cards move by dragging or, from the keyboard, with "Move to".

import { t } from "./i18n";
import { api, enc } from "@legacy/api.js";
import { confirmDialog, dmy, toast } from "@legacy/dom.js";
import { render } from "preact";
import { useEffect, useMemo, useState } from "preact/hooks";
import {
  BOARD_EVENT, COLUMNS, STATUS_NAMES, type Status, type Task, columnsOf, dropIndex, dueState, today,
} from "./boardcore";
import { Questions } from "./ach";
import { Icon, rowsOf } from "./casetable";
import type { Person } from "./collabcore";
import { INBOX_EVENT, initials } from "./collabcore";
import { current, select, showIn, subscribe } from "./selection";
import type { Case } from "./types";

const ORIGIN = "board";

interface BoardReply { tasks: Task[]; names: Record<string, string>; you: string; can_write: boolean; version: string }

const boardUrl = (id: string, rest = ""): string => `/api/cases/${enc(id)}/board${rest}`;

let onlyMine = false; // kept while the page is open
let dragging: string | null = null;

interface CardProps {
  task: Task;
  data: BoardReply;
  people: Person[];
  label: (task: Task) => string;
  caseId: string;
  reload: () => Promise<void>;
  on: string;
}

function Card({ task, data, people, label, caseId, reload, on }: CardProps) {
  const [editing, setEditing] = useState(false);
  const due = dueState(task, on);
  const who = task.assignee ? data.names[task.assignee] ?? task.assignee : "";
  const url = boardUrl(caseId, `/${enc(task.id)}`);
  const change = async (body: Record<string, unknown>): Promise<void> => {
    try { await api.patch(url, body); await reload(); } catch (err) { toast((err as Error).message, "error"); }
  };
  const remove = async (): Promise<void> => {
    if (!(await confirmDialog({ title: t("Remove this card?"), message: t("“{title}” goes from the board for good.", { title: task.title }), confirm: t("Remove"), danger: true }))) return;
    try { await api.del(url); await reload(); } catch (err) { toast((err as Error).message, "error"); }
  };
  if (editing) {
    return (
      <li class="board-card editing">
        <CardForm id={`edit-${task.id}`} people={people} initial={task} submit={t("Save")} onCancel={() => setEditing(false)}
          about={null}
          onSubmit={async (body) => { await api.patch(url, body); setEditing(false); await reload(); }} />
      </li>
    );
  }
  return (
    <li class="board-card" draggable={data.can_write} data-task={task.id}
      onDragStart={(e) => { dragging = task.id; e.dataTransfer?.setData("text/plain", task.id); }}
      onDragEnd={() => { dragging = null; }}>
      <div class="board-card-top">
        <span class={`pill${task.kind === "lead" ? " accent" : ""}`}>{task.kind === "lead" ? t("Lead") : t("Task")}</span>
        {due && <span class={`pill ${due === "overdue" ? "high" : "medium"}`}>{due === "overdue" ? t("Overdue") : t("Due today")}</span>}
      </div>
      <h4 class="board-card-title">{task.title}</h4>
      {task.body && <p class="board-card-body">{task.body}</p>}
      <div class="board-card-meta small">
        {who ? <span><span class="avatar sm" aria-hidden="true">{initials(who)}</span>{who}</span> : <span class="muted">{t("Nobody has it")}</span>}
        {task.due_on && <span><Icon name="history" />{task.status === "done" ? t("Was due {date}", { date: dmy(task.due_on) }) : t("Due {date}", { date: dmy(task.due_on) })}</span>}
      </div>
      {task.about && (
        <button type="button" class="link-button small board-card-about"
          onClick={(e) => { select(task.about, ORIGIN); showIn(e.currentTarget, "table"); }}>{t("About {what}", { what: label(task) })}</button>
      )}
      {data.can_write && (
        <div class="board-card-actions">
          <label class="sr-only" for={`move-${task.id}`}>{t("Move “{title}” to", { title: task.title })}</label>
          <select id={`move-${task.id}`} class="select sm" value=""
            onChange={(e) => { const to = e.currentTarget.value as Status; e.currentTarget.value = ""; if (to) void change({ status: to }); }}>
            <option value="">{t("Move to…")}</option>
            {(Object.keys(STATUS_NAMES) as Status[]).filter((s) => s !== task.status).map((s) => <option value={s} key={s}>{STATUS_NAMES[s]}</option>)}
          </select>
          {task.assignee !== data.you && <button type="button" class="btn sm ghost" onClick={() => void change({ assignee: data.you })}>{t("Take it")}</button>}
          <button type="button" class="btn sm ghost" onClick={() => setEditing(true)} aria-label={t("Edit “{title}”", { title: task.title })}>{t("Edit")}</button>
          <button type="button" class="btn sm ghost icon" onClick={remove} aria-label={t("Remove “{title}”", { title: task.title })}><Icon name="trash" /></button>
        </div>
      )}
    </li>
  );
}

interface FormProps {
  id: string;
  people: Person[];
  initial?: Partial<Task>;
  about: { ref: Task["about"]; label: string } | null;
  submit: string;
  onSubmit: (body: Record<string, unknown>) => Promise<void>;
  onCancel?: () => void;
}

function CardForm({ id, people, initial = {}, about, submit, onSubmit, onCancel }: FormProps) {
  const [kind, setKind] = useState(initial.kind ?? "task");
  const [title, setTitle] = useState(initial.title ?? "");
  const [body, setBody] = useState(initial.body ?? "");
  const [assignee, setAssignee] = useState(initial.assignee ?? "");
  const [dueOn, setDueOn] = useState(initial.due_on ?? "");
  const [linked, setLinked] = useState(false);
  const [busy, setBusy] = useState(false);
  const send = async (e: Event): Promise<void> => {
    e.preventDefault();
    if (!title.trim() || busy) return;
    setBusy(true);
    try {
      const out: Record<string, unknown> = { kind, title, body, assignee, due_on: dueOn };
      if (about && linked && about.ref) Object.assign(out, { target_type: about.ref.type, target_id: about.ref.id });
      await onSubmit(out);
      if (!initial.id) { setTitle(""); setBody(""); setLinked(false); }
    } catch (err) {
      toast((err as Error).message, "error");
    } finally {
      setBusy(false);
    }
  };
  return (
    <form class="board-form" onSubmit={send}>
      <div class="board-form-row">
        <label class="sr-only" for={`${id}-kind`}>{t("Kind")}</label>
        <select id={`${id}-kind`} class="select sm" value={kind} onChange={(e) => setKind(e.currentTarget.value as Task["kind"])}>
          <option value="task">{t("Task")}</option><option value="lead">{t("Lead")}</option>
        </select>
        <label class="sr-only" for={`${id}-title`}>{t("Title")}</label>
        <input id={`${id}-title`} class="input" maxLength={300} placeholder={kind === "lead" ? t("A lead to follow…") : t("Something to do…")}
          value={title} onInput={(e) => setTitle(e.currentTarget.value)} />
      </div>
      <label class="sr-only" for={`${id}-body`}>{t("Details")}</label>
      <textarea id={`${id}-body`} class="input" rows={2} maxLength={4000} placeholder={t("Details (optional)")} value={body}
        onInput={(e) => setBody(e.currentTarget.value)} />
      <div class="board-form-row">
        <label class="small" for={`${id}-who`}>{t("Who has it")}</label>
        <select id={`${id}-who`} class="select sm" value={assignee} onChange={(e) => setAssignee(e.currentTarget.value)}>
          <option value="">{t("Nobody yet")}</option>
          {people.map((p) => <option value={p.id} key={p.id}>{p.name}</option>)}
        </select>
        <label class="small" for={`${id}-due`}>{t("Due")}</label>
        <input id={`${id}-due`} class="input sm" type="date" value={dueOn} onInput={(e) => setDueOn(e.currentTarget.value)} />
        {about && (
          <label class="small board-about-check">
            <input type="checkbox" checked={linked} onChange={(e) => setLinked(e.currentTarget.checked)} /> {t("About {what}", { what: about.label })}
          </label>
        )}
        <span class="spacer" />
        {onCancel && <button type="button" class="btn sm ghost" onClick={onCancel}>{t("Cancel")}</button>}
        <button type="submit" class="btn sm primary" disabled={busy || !title.trim()}>{busy ? t("Saving…") : submit}</button>
      </div>
    </form>
  );
}

export function CaseBoard({ c }: { c: Case }) {
  const [data, setData] = useState<BoardReply | null>(null);
  const [people, setPeople] = useState<Person[]>([]);
  const [mine, setMine] = useState(onlyMine);
  const [snap, setSnap] = useState(current());
  const [error, setError] = useState("");
  const [over, setOver] = useState<Status | null>(null);
  const rows = useMemo(() => rowsOf(c), [c]);
  useEffect(() => subscribe(setSnap), []);

  const reload = async (): Promise<void> => {
    try {
      setData(await api.get<BoardReply>(boardUrl(c.id))); // looking at the board marks your new cards seen
      setError("");
      window.dispatchEvent(new CustomEvent(INBOX_EVENT));
    } catch (err) {
      setError((err as Error).message);
    }
  };
  useEffect(() => {
    void reload();
    api.get<{ people: Person[] }>(`/api/cases/${enc(c.id)}/people`).then((r) => setPeople(r.people)).catch(() => {});
    const heard = (e: Event): void => { if ((e as CustomEvent).detail?.caseId === c.id && !dragging) void reload(); };
    window.addEventListener(BOARD_EVENT, heard);
    return () => window.removeEventListener(BOARD_EVENT, heard);
  }, [c.id]);

  if (error) return <p class="error-text">{error}</p>;
  if (!data) return <p class="muted">{t("Loading…")}</p>;
  const on = today();
  const cols = columnsOf(data.tasks, mine ? data.you : null);
  const label = (task: Task): string => {
    const row = task.about ? rows.find((r) => r.ref.type === task.about!.type && r.ref.id === task.about!.id) : undefined;
    return row ? (row.protected ? t("a protected person") : row.what || row.label) : t("something removed");
  };
  const selected = snap.selected ? rows.find((r) => r.ref.type === snap.selected!.type && r.ref.id === snap.selected!.id) : undefined;
  const about = selected ? { ref: selected.ref as Task["about"], label: selected.protected ? t("the selected protected person") : selected.what || selected.label } : null;

  const drop = async (e: DragEvent, status: Status): Promise<void> => {
    e.preventDefault();
    setOver(null);
    const id = e.dataTransfer?.getData("text/plain") || dragging;
    dragging = null;
    if (!id) return;
    const target = (e.target as HTMLElement).closest<HTMLElement>("[data-task]");
    const before = target && target.dataset["task"] !== id ? target.dataset["task"] ?? null : null;
    try {
      await api.patch(boardUrl(c.id, `/${enc(id)}`), { status, index: dropIndex(cols[status], id, before) });
      await reload();
    } catch (err) {
      toast((err as Error).message, "error");
    }
  };

  const column = (status: Status, title: string) => (
    <section class={`board-column${over === status ? " over" : ""}`} aria-labelledby={`board-${status}`} key={status}
      onDragOver={(e) => { if (data.can_write) { e.preventDefault(); setOver(status); } }}
      onDragLeave={(e) => { if (!(e.currentTarget as HTMLElement).contains(e.relatedTarget as Node)) setOver(null); }}
      onDrop={(e) => void drop(e, status)}>
      <h3 id={`board-${status}`}>{title} <span class="count">{cols[status].length}</span></h3>
      {cols[status].length ? (
        <ol class="board-cards">
          {cols[status].map((task) => <Card key={task.id} task={task} data={data} people={people} label={label} caseId={c.id} reload={reload} on={on} />)}
        </ol>
      ) : <p class="muted small board-empty">{status === "todo" ? t("Nothing to do yet.") : t("No cards here.")}</p>}
    </section>
  );

  return (
    <div class="case-board">
      {data.can_write && (
        <div class="card card-pad">
          <div class="card-head"><h2><Icon name="plus" />{t("Add a card")}</h2></div>
          <CardForm id="board-new" people={people} about={about} submit={t("Add")}
            onSubmit={async (body) => { await api.post(boardUrl(c.id), body); await reload(); }} />
        </div>
      )}
      <div class="board-toolbar">
        <label class="small"><input type="checkbox" checked={mine} onChange={(e) => { onlyMine = e.currentTarget.checked; setMine(onlyMine); }} /> {t("Only cards given to me")}</label>
        {data.can_write && <span class="muted small">{t("Drag a card to move it, or use “Move to…”.")}</span>}
      </div>
      <div class="board-columns">{COLUMNS.map(([s, title]) => column(s, title))}</div>
      {cols.dropped.length > 0 && (
        <details class="board-dropped card card-pad">
          <summary>{t("Dropped")} <span class="count">{cols.dropped.length}</span></summary>
          <ol class="board-cards">
            {cols.dropped.map((task) => <Card key={task.id} task={task} data={data} people={people} label={label} caseId={c.id} reload={reload} on={on} />)}
          </ol>
        </details>
      )}
      <Questions c={c} rows={rows} about={about} />
    </div>
  );
}

let mounted: HTMLElement | null = null;

export async function renderBoard(view: HTMLElement, c: Case): Promise<void> {
  teardownBoard();
  view.textContent = "";
  render(<CaseBoard c={c} />, view);
  mounted = view;
}

export function teardownBoard(): void {
  if (mounted) render(null, mounted);
  mounted = null;
}
