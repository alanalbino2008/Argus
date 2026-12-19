# Need-to-know access: a lawful basis, break-glass and legal hold

Argus holds information about people. From 1.241.0 each case can say on what legal ground that information is
processed, restricted cases gain a controlled way in for emergencies, and a legal hold protects everything inside a
case, not only the case itself.

## A lawful basis for the case

Every case already states its purpose. A case can now also record its **lawful basis**: the ground in data-protection
law for processing people's data in it. The choices follow Article 6 of the UK and EU GDPR, plus the regimes that
investigators most often rely on:

| Code | Meaning |
|---|---|
| `consent` | The person consented |
| `contract` | A contract with the person |
| `legal_obligation` | A legal obligation |
| `vital_interests` | Someone's vital interests |
| `public_task` | A public task or official authority |
| `legitimate_interests` | Legitimate interests (with a balancing test) |
| `journalism` | Journalism in the public interest (the special purposes) |
| `law_enforcement` | Law enforcement |
| `legal_claims` | Establishing, exercising or defending legal claims |
| `other` | Something else, explained in the case's authorisation |

It is shown under the case's purpose ("No lawful basis recorded" when there is none) and set from **More → Lawful
basis**, or when the case is opened. Setting or changing it is in the audit log.

### When it is needed

Each workspace chooses (Settings → **Case access**):

- **Optional**: a case can record one, but doesn't have to.
- **Before a person is researched in the case**: adding a person, running a search on one, or the one-box
  **Investigate** needs a basis on the case first. A case with people in it keeps its basis: it can be changed, not
  removed.
- **For every case**: a case can't be opened without one.

Workspaces created from 1.241.0 on start at **before a person is researched**. Workspaces that already existed start
at **optional**, so nothing stops working the day you upgrade; an administrator chooses when to tighten it.

This is separate from, and in addition to, the stricter rule for commercial people data (People Data Labs), which
still needs its own recorded basis on the person.

## Break-glass into restricted cases

A restricted case can be opened only by its owner and the members they list, with no exception for administrators: a
journalist protecting a source needs the case hidden even from colleagues. That stays the default.

Some organisations also need a way in when the owner can't be reached: an incident, a regulator's or a court's demand,
someone who has left. An administrator can allow **break-glass** (Settings → **Case access**), and set how long an
opening lasts (4 hours unless changed, 24 at most). Allowing it raises an alert, so every administrator knows.

Then, in the same card, an administrator sees the restricted cases they are not on (only that each exists, whose it is
and its status, never its title or purpose) and can **Break glass…** on one, giving the reason. The opening is:

- **Read only.** They can read the case, its people and its evidence; they can't change, add or delete anything, and
  can't start searches. To work on it, the owner adds them as a member.
- **Never silent.** The audit log records it with the reason, each view of the case records that it came through
  break-glass, the workspace gets a **high** alert (which doesn't name the case's title), and the owner and every
  member get a notice in their inbox at once.
- **Ended early by the case's people.** The owner, any member, or the administrator themselves can end it from the
  banner on the case. It ends by itself when the time is up, when the case stops being restricted, or when the
  administrator is added as a member.
- **Recorded.** The case keeps a record of every opening (who, why, when, until when, who ended it).
- **Optionally two-person.** Protect **Open a restricted case by break-glass** in **Two-person approval**, and a
  second administrator must approve each opening.
- **Only the case.** It doesn't widen the knowledge graph's or the Argus Index's view across cases, which still leave
  restricted cases out for everyone who isn't on them.

One write is allowed through break-glass: putting the case on **legal hold**, because a hold only preserves (a
regulator's or a court's demand is a common reason to break glass). Taking a hold off is not. Break-glass cases'
AI-planned steps don't appear in **Review**, since they can't be run.

## Legal hold covers everything in the case

A case on legal hold could already not be deleted, by hand or by the retention policy. Now nothing inside it can be
deleted either: notes and items, evidence, people and their records, comments, board cards, questions, report drafts,
watches. Each such request is answered `409` with an explanation, until an administrator releases the hold. Leaving
the case's live view and ending a break-glass opening aren't deletions of anything kept, and still work.

## For API clients

- `POST /api/cases` and `PATCH /api/cases/{id}` take `lawful_basis` (one of the codes above; `""` clears it where the
  policy allows). `POST /api/investigate` takes it too. Cases return `lawful_basis` and `access` (`owner`, `member`,
  `workspace` or `break_glass`, with the grant as `break_glass`).
- `GET /api/case-access/policy` (anyone in the workspace) and `PUT /api/case-access/policy` (administrators):
  `require_basis` (`off`, `people`, `all`), `break_glass`, `break_glass_hours`.
- `GET /api/case-access/restricted` (administrators, when break-glass is allowed).
- `POST /api/cases/{id}/break-glass` with `reason` (20 characters at least) and optionally `hours`;
  `GET /api/cases/{id}/break-glass` for the record; `DELETE /api/cases/{id}/break-glass/{grant}` to end one.
- New audit actions: `case_policy.update`, `case.break_glass`, `case.break_glass_end`; `case.view` carries
  `break_glass` when the view came through a grant. New approval action: `case.break_glass`.

The security review of this change is in [docs/security-reviews/241-need-to-know-access.md](../security-reviews/241-need-to-know-access.md).
