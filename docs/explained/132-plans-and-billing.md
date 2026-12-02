# Plans and billing: Argus as a service

1.131 let people create their own Argus accounts. 1.132 lets the owner of an Argus server charge them.

## What a new person sees

1. **Create an account** with an email and password, or Continue with Google or Microsoft. Then the
   authenticator app, as before.
2. **Your details** (every new account, however it was made): first name, last name, preferred name,
   and who the account is for: *Me*, or *A business* with its name, address and an optional VAT or tax
   number. A business's workspace takes the business's name. Asked once.
3. **Choose a plan** (only when the owner charges): a free trial with every Professional feature and
   no card, or Personal, Professional or Business on Stripe's payment page. *Decide later* goes into
   the app; nothing new can be started until a plan is chosen.

People invited to a workspace skip the plan: they join the workspace that invited them, which is
already paid for. An invitation also lets them sign up when sign-up is otherwise closed.

## What each plan allows

| | Personal | Professional | Business | Free trial |
|---|---|---|---|---|
| Investigations, cases, evidence, reports | ✓ | ✓ | ✓ | ✓ |
| Monitoring and watches, branded reports, playbooks | | ✓ | ✓ | ✓ |
| More people in the workspace | | | one seat each | up to 3 |

- **No plan yet:** the workspace can be read, nothing new can be started (HTTP 402,
  `X-Argus-Plan: required`).
- **Plan ended** (cancelled, unpaid after Stripe's retries, or trial over): read-only (402,
  `X-Argus-Plan: ended`). Exporting and deleting always work: people can take their data away.
- **A feature the plan lacks:** 403, `X-Argus-Plan: upgrade`, with which plans include it.
- The owner, platform administrators, the owner's workspaces and workspaces an administrator
  creates are never charged or limited.

## Settings → Plan and billing

The workspace's plan, its status and end or renewal date, how many people of how many seats, the
plans to change to, *Invoices and payment method* (Stripe's customer portal: card, invoices, seats,
cancel) and the billing details (personal or business, name, address, tax number). Only the person who
set up the workspace can change the plan; other members see it read-only.

## Adding and removing people (Business)

The business chooses how many people it pays for at checkout, and changes it any time in Settings →
Plan and billing (*People paid for*). Adding people is invoiced at once for the rest of the month; if
that payment fails, nothing changes. Removing people is credited to the next invoice; you can't pay for
fewer people than are in the workspace. Changing plan (say Personal to Professional) changes the
existing subscription instead of starting a second one. (1.133.0)

Invitations count too: when several invitations are out and the seats fill up, later ones can't join
until a seat is added.

## How it works

- Each signed-up workspace has a `workspace_billing` record (who set it up, personal or business,
  address) linked to a billing account, the same kind Argus Personal subscribers have. So Stripe's
  webhook, payments, renewals, failed payments, refunds and disputes all behave as they already did.
- One free trial per email address: deleting a workspace and making another doesn't give a new one.
- The plan check runs for every change in a workspace and is cached for 20 seconds; Stripe's webhook
  clears the cache, so a payment takes effect at once.

## Turning it on

Owner console → Plans (prices) and Payments (*Charge for Argus on this server*), or
`ARGUS_HOSTED_PLANS=true` with the Stripe settings. Step by step, including the Stripe dashboard:
[`docs/hosting/oracle-coolify.md`](../hosting/oracle-coolify.md#charge-for-argus-plans-and-stripe-optional).
