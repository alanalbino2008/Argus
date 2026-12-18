# Review: what is waiting for you, on a phone

Some decisions shouldn't wait until you are back at a desk: a colleague needs a second administrator's approval to
go ahead, a lookalike domain has just gone live, or the AI analyst has proposed the next search in a case. From
1.240.0 the **Review** page gathers everything waiting for you in one list, made to be worked through with a thumb.

## Where it is

**Review** is in the navigation, with the number waiting on it. On a phone it is one of the four tabs at the bottom
(Overview, Cases, Review, Monitor); **Exposure** moved to **More** to make room. On a computer it joins the
side rail, and **People** moved to **More** so the rail stays at eight pages (it sits there with **Attack paths**,
the other page about one investigation; the key **U** still opens it). The key **V** opens Review on a
keyboard. The count refreshes every two minutes while Argus is open, and when you come back to the tab.

## What it lists

**Approvals** (administrators). Requests from other people for an action the workspace protects with two-person
approval: deleting a case, exporting one, revealing exposed data, running a planned step that searches a person or
uses a paid source, and so on. Each card shows what is asked, the reason given, who asked and when it expires.

- **Approve…** and **Reject…** ask once more, with a note for the record (optional), before anything is decided. An
  approval can't be taken back, so it is never one tap.
- You never see your own requests here: someone else must decide them. They are listed under **Your requests
  waiting for approval** instead, so you know they are pending.
- The "Approval needed" alert each request raises isn't listed again: the request is.

**Alerts** that are still open and are yours or nobody's, most severe first, then unseen before seen, then newest.
An alert someone else has taken is theirs.

- **Take it** assigns it to you and starts the investigation; **Seen** acknowledges one already yours.
- **Resolve** and **False positive** close it. Its full record (comments, history) is one tap away in **Monitor**.

**Planned steps** (analysts and administrators). Steps the AI analyst proposed in open cases you can open, waiting for
an investigator. Each shows the playbook, its target, the case, why it was proposed, and what it involves: a search
on a person, paid sources, a visit to the target's own site, a second administrator.

- **Run** starts it in the case, as from the case's AI analyst. A step that searches a person first asks you to
  confirm it is necessary and proportionate to the case's purpose, which is shown beside the box.
- Where the workspace protects planned steps, running one sends it for approval; it appears under your requests, and
  you run it again once someone has approved it.
- **Leave out** dismisses it. A restricted case's steps are only listed for the people who can open it, and a closed
  case's steps wait until it is reopened.

A viewer sees open alerts but can't act on them, and no approvals or steps.

## What it doesn't change

Review only reads; each button calls the same endpoint as the page the item belongs to, with the same checks: role,
case access, the two-person rule, budgets and the audit log. Nothing can be approved, triaged or run from Review that
couldn't be from Settings, Monitor or the case.

## Accessibility and languages

Every decision is a full-size target (44 px high on a phone). The page is in the accessibility check on a desktop, in
dark mode, on a phone, and in Arabic on both (99 views, WCAG 2.2 AA), and it is translated into Arabic, Spanish and
French like the case workspace. What the records say (alert headlines, playbook names, approval summaries) stays as
written.

## For API clients

`GET /api/review` returns `approvals` (for administrators), `waiting` (the caller's own pending requests), `alerts`
(each with a one-line `detail` instead of the structured summary), `steps` (with the case's title and purpose),
`can` (`decide`, `triage`, `run` for the caller's role) and `counts`. Act on them with the existing endpoints:
`POST /api/approvals/{id}/approve|reject`, `POST /api/alerts/{id}/acknowledge`, `PATCH /api/alerts/{id}`, and
`POST /api/cases/{id}/plans/{plan}/steps/{n}/run|dismiss`.
