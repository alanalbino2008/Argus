# AI controls per workspace: opt-in, a monthly budget and approvals

Before 1.229.0, any Argus server with a Claude key (its own, or an Argus account) let every workspace send case
material to the AI analyst. Each request needed the investigator's confirmation, but nobody could decide that a
workspace should not use AI at all, or cap what it spends.

From 1.229.0, **AI is opt-in per workspace**. Its administrators turn it on, can set a monthly budget, and can require
a second administrator's approval for every request.

## Where

**Settings → Workspace → AI analyst** (administrators):

- **Use the AI analyst in this workspace**: off, nothing is sent to Anthropic from this workspace, whatever anyone
  clicks. Turning it on asks for confirmation.
- **Monthly budget (US$)**: the most this workspace may spend on AI each calendar month, at Anthropic's list prices
  (the same figures as the owner console's *AI usage*). Empty means no cap.
- This month's requests and spend, and what is left of the budget.

The API is `GET /api/ai/policy` (anyone in the workspace) and `PUT /api/ai/policy` with
`{"enabled": true, "monthly_budget_usd": 50}` (administrators). Every change is written to the audit log as
`ai.policy`, with the old and new values.

## What is stopped, and how

Every AI request in Argus goes through one place (`ai_billing.run`): briefings, extractions, reports and
verifications in the case's AI analyst tab, the playbook briefing, reading a confirmed account, and a person's
dossier. Before anything is sent:

| Check | Answer |
|---|---|
| AI off in this workspace | 403: "The AI analyst is off in this workspace", nothing sent |
| Monthly budget used up | 429: says the budget and when it renews, nothing sent |
| `ai.send` protected (Two-person approval) | 202: an approval request goes to the other administrators |

The budget is checked before each request against what the month has cost so far, so the request that crosses the
line is allowed and the next one is refused. A request costs between a few cents and a few dollars, depending on
the size of the case.

## Two-person approval for AI

**Settings → Workspace → Two-person approval** has a new action: **Send case material to the AI analyst
(Anthropic)**. Ticked, each AI request needs another administrator's approval before it is sent, like deleting a
case or exporting its evidence. The approval is for that request (that case and task, or that person), works once
and lapses after 24 hours.

A playbook that ends with an AI briefing skips the briefing in such a workspace, and says why: ask for it from the
case's AI analyst tab, where the approval can be requested.

## For existing servers

- Workspaces that have **already used** the AI analyst keep it on (migration 0066 turns it on for every workspace
  with an AI request recorded).
- Every other workspace, and every new one, follows the server's default: **off**, unless the owner sets
  `ARGUS_AI_DEFAULT=on` (or owner console → AI analyst). A workspace's own choice always wins over the default.
- The analyst tab, the person search and playbooks show that AI is off, and where to turn it on.

## Why

AI sends case material, including notes about people, to a company outside the organisation. Whether that is
acceptable depends on the client, the contract and the law the team works under, so it is the workspace's decision,
recorded and auditable, not a server-wide switch. The budget stops a busy team, or a mistake, from running up a
bill nobody expected. Approvals give the four-eyes control many teams already use for exports.
