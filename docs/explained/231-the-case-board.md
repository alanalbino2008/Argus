# The case board: leads and tasks as cards

A case collects leads to follow and things to do, and until 1.236.0 they lived in notes, where nobody could see at
a glance what was open, who had it, or what was late. From 1.236.0 each case has a **Board**: leads and tasks as
cards in three columns, **To do**, **In progress** and **Done**, each card with who has it, by when, and what in the
case it is about.

## A card

| Part | What it is |
|---|---|
| Kind | **Lead** (something to follow up) or **Task** (something to do) |
| Title and details | What it is, in a line, and anything more (optional) |
| Who has it | Anyone who can open the case, or nobody yet. **Take it** gives it to you |
| Due | A date. A card past its date shows **Overdue**, and one due today **Due today**, in words as well as colour; a card that is done or dropped is never overdue |
| About | Optionally, something in the case: an entity, a link, an event, a note, a scan or a piece of evidence. **About …** on the card selects it and opens it in the Table, so the linked views follow it |

To make a card about something, select it in any view first (the Timeline, Link chart, Map or Table), then tick
**About …** in **Add a card**. A protected person is never named on a card: it says "a protected person".

## Moving cards

- **Drag** a card to another column, or to another place in its column; or
- use **Move to…** on the card, which also offers **Dropped**, for a lead that went nowhere. Dropped cards are kept,
  folded away under the columns, so nobody follows the same dead end twice.

Moving a card to **Done** records when; moving it back clears that. Each column keeps its order, and everyone sees
the same order.

**Only cards given to me** narrows the board to your own cards.

## Working together

- **Giving someone a card** puts a notification in their inbox (the bell): *Ana Lyst gave you a card in Harbour
  leases*. Looking at the case's board marks it read. Giving a card to yourself sends nothing.
- **The board follows changes**: when anyone adds, moves or edits a card, everyone with the board open sees it
  within a moment, without reloading. A card being dragged is not moved under the pointer.
- **The activity feed** lists each card added, with its title, and each card edited, moved or removed, in fixed
  words.

Viewers can see the board; analysts and administrators can change it. A case's board holds up to 1,000 cards.

## Also in 1.236.0

Loading a case's comments no longer marks your notifications read: only opening the **Comments** panel does, and
only for mentions and replies there. Assignments are marked read by looking at the board.

## API

| Method and path | What it does | Role |
|---|---|---|
| `GET /api/cases/{id}/board` | Every card, the names to show, whether you can change them; marks your card notifications read | viewer |
| `POST /api/cases/{id}/board` | Add a card: `kind`, `title`, `body`, `assignee`, `due_on` (YYYY-MM-DD), `status`, `target_type` and `target_id` | analyst |
| `PATCH /api/cases/{id}/board/{tid}` | Change any of those; move with `status` and `index` (its place in that column, 0 = top); `""` clears `assignee`, `due_on` or `target_id` | analyst |
| `DELETE /api/cases/{id}/board/{tid}` | Remove a card | analyst |

`GET /api/cases/{id}/comments?seen=true` marks the case's mentions and replies read; `GET /api/cases/{id}/live`
now also answers with a `board_version`. Changes are written to the audit log as `case.task_add`,
`case.task_update`, `case.task_move` and `case.task_delete`, without the card's text.
