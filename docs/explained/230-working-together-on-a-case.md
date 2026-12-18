# Working together on a case: who's here, comments, @mentions and the activity feed

Until 1.235.0 a case was shared, but the people working on it couldn't see each other. Two analysts could work on
the same person at the same moment without knowing; a question for a colleague went into a note, or into another
tool; and the only record of what had happened was the audit log, which only administrators can read. From 1.235.0
a case shows who else has it open, takes comments on anything in it, tells people when they're @mentioned, and keeps
an activity feed everyone on the case can read.

## Who else has the case open

Under the case's title: **Also here: Ben Field (Map) and Ana Lyst (Table)**, with their initials. Each open case
page says it is there every few seconds; someone who hasn't said so for 45 seconds no longer counts. A page on
another view of Argus, or in a browser tab in the background, stops saying so.

The page also hears when the case changes. A change someone else makes shows **Someone changed this case since you
opened it. Refresh**: the page never redraws under you while you're reading or typing. New comments, though,
appear by themselves in the comments panel and the activity feed, because they only add to what is there.

## Comments

The Overview, Timeline, Link chart, Map and Table have a **Comments** panel under the bar. It is about **whatever
is selected**: a person, an organisation, a link, an event, a note, a scan or a piece of evidence. With nothing
selected, it is about the case as a whole. Its heading says what it is about and how many threads are still open.

- **Reply** to a comment to keep a conversation together. A reply to a reply joins the same thread.
- **Resolve** a thread once it's settled, and **Reopen** it if it isn't. A new reply reopens it by itself.
- **Edit** your own comments (they show "edited"). **Delete** your own, or anyone's if you're an administrator:
  the text goes, the comment's place in the thread stays, so the replies still make sense.

Viewers can read comments but not write them; analysts and administrators can do both. A case holds up to 2,000
comments of up to 4,000 characters each.

## @mentions and the inbox

**@ Mention…** under the comment box lists **the people who can open the case**: everyone in the workspace, or,
for a restricted case, only its owner and the people it's shared with. Choosing someone puts **@Their Name** into
the comment. Argus refuses to mention anyone who can't open the case, so a mention can never tell an outsider that
a restricted case exists.

The bell at the top of every page shows how many notifications you haven't read:

- **mentioned you**: someone @mentioned you in a comment (or edited a comment to mention you);
- **replied**: someone replied in a thread you started or wrote in.

Choosing one opens its case. Opening a case's comments marks that case's notifications read; **Mark all read**
does them all. If a case stops being shared with you, or is deleted, its notifications disappear from your inbox.

## The activity feed

The **Activity** tab lists what has happened in the case, newest first:

- items and evidence added, each with its title: *Ana Lyst added an entity "Jane Roe"*, *Ben Field added a link
  between "Jane Roe" and "Acme Ltd"*, *Ana Lyst captured evidence: Companies House filing*;
- comments and replies, with the first words of each and what they're about;
- the actions the audit log records for the case: the case opened, its details changed, an item edited or removed,
  a report or an export made, the AI analyst asked, a document read, places looked up, people imported.

Each action is described in **fixed words**. Nothing from an audit entry's details reaches the feed, so whatever
was typed into a search, a summary or a note stays where it was typed. A protected person (a child, for example) is
never named in the feed: they are "a protected person". **Show** next to an entry selects it and opens it in the
Table.

## What it is built from

| Part | Where |
|---|---|
| Comments, mentions, replies, resolving | `case_comments` (the text encrypted at rest, like notes) |
| Notifications | `user_notifications`, one row per person, with a short excerpt (encrypted) |
| Who has a case open | `case_presence`, one row per person per case, refreshed while they have it open |
| The activity feed | the audit log (an index on its workspace and resource), the case's items and evidence, and its comments |
| Hearing about changes | a `case` signal (PostgreSQL `NOTIFY`, as for scans since 1.204.0), so every server of a deployment hears it |

The page asks `GET /api/cases/{id}/live` with the versions it has. The server answers as soon as the case, its
comments or the people looking at it change, or after 25 seconds. That keeps one request open per open case page,
and nothing else.

## API

| Method and path | What it does | Role |
|---|---|---|
| `GET /api/cases/{id}/people` | Who can be @mentioned: everyone who can open the case | viewer |
| `GET /api/cases/{id}/comments` | Every comment, the names to show, whether you can write | viewer |
| `POST /api/cases/{id}/comments` | Comment on the case (`target_type` `case`), an item or evidence; or reply (`parent_id`); `mentions` lists sign-in names | analyst |
| `PATCH /api/cases/{id}/comments/{cid}` | Change your comment (`body`, `mentions`), or resolve or reopen a thread (`resolved`) | analyst |
| `DELETE /api/cases/{id}/comments/{cid}` | Delete your comment (any comment, for an administrator) | analyst |
| `GET /api/cases/{id}/live` | Say you have the case open (`tab`); with `wait`, wait for a change to the versions you pass | viewer |
| `DELETE /api/cases/{id}/live` | Say you've closed it | viewer |
| `GET /api/cases/{id}/activity` | The activity feed | viewer |
| `GET /api/inbox` | Your notifications in this workspace, and how many are unread | viewer |
| `POST /api/inbox/read` | Mark notifications read: some (`ids`), a case's (`case_id`) or all | viewer |

Every one of them goes through the case's own visibility check: a restricted case answers 404 to anyone it isn't
shared with. Comments, edits, resolving and deleting are written to the audit log as `case.comment`,
`case.comment_edit`, `case.comment_resolve` and `case.comment_delete`, without the comment's text.

## What comes next

Assignments (a lead or a task given to someone) arrive with the case board, which shows leads and tasks as cards.
A second review before a high-impact finding is confirmed already exists: **Second reviews** in the case's menu.
