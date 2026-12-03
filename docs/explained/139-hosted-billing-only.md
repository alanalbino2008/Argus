# 139. Billing is hosted billing: the desktop account service is gone

1.138.0 removed the desktop app. 1.139.0 removes the server side that only it used, the **account
service**: the part of a server that signed licences for desktop copies, sold Argus Connect lookups
and team plans, and emailed desktop account holders.

## What was removed

* **Licences**: signing, renewing and checking them (`/api/accounts/token`, `/refresh`,
  `/public-key`, `/accept-terms`, `/sign-out`) and the desktop sign-up (`/api/accounts/signup`).
* **Argus Connect** (`/api/connect/*`): lookups and AI requests that a desktop copy made with the
  server's keys, paid in credits. Premium sources and the AI analyst use the server's own keys.
* **Team plans for desktop accounts**: invitations, the `/join-team` page, `/api/teams/*`. A
  hosted Business workspace adds members and seats as before.
* **Desktop account emails** (welcome, payment, reminder, password reset, the `/reset-password`
  page, unsubscribe links) and the privacy endpoints for desktop accounts. Stripe sends customers
  their receipts and failed-payment emails: turn them on in Stripe's settings.
* **The Bring-your-own-keys plan and credit packs** for sale. Plans are Free trial, Personal,
  Professional and Business.
* Settings: `ARGUS_ACCOUNT_SERVICE_ENABLED`, `ARGUS_ACCOUNT_SIGNUP_ENABLED`,
  `ARGUS_LICENCE_OFFLINE_DAYS`, `ARGUS_STRIPE_PRICE_BYOK`, `ARGUS_STRIPE_CREDIT_PACKS`,
  `ARGUS_BILLING_RETURN_URL`, `ARGUS_ACCOUNT_EMAILS_ENABLED`. They are ignored if still set (and the
  Helm chart still accepts their values).

## What moved onto hosted billing

These used to need the account service switched on, even on a server charging for Argus:

* the **Business** page (customers, revenue, credits, refunds and disputes) and the
  `/api/accounts` administration behind it: now there whenever *Charge for Argus on this server*
  (`ARGUS_HOSTED_PLANS`) is on;
* the **legal pages** (`/legal/...`): now served when charging, or when the public home page shows
  (sign-up open), since the home page links to them. Before, those links gave "not found";
* the owner's **payment alerts** and the payment lines of the daily summary;
* the owner console's **Legal documents** health check.

## Upgrading

Nothing to do for most servers. One case to check: a server **without** `ARGUS_ENCRYPTION_KEY`
sealed its owner console secrets with a key derived from `ARGUS_LICENCE_SIGNING_KEY`. Keep that
setting until you have set an encryption key and saved the secrets again; nothing else uses it.
Setting up a new owner now needs `ARGUS_ENCRYPTION_KEY` (Helm creates one).

The database keeps its tables (desktop devices, team invitations, account emails): nothing writes
them now, and old rows can be dropped by hand if you wish.
