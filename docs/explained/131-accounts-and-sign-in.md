# Argus accounts: email, password or Google or Microsoft, and an authenticator app

Until now a browser signed in to Argus with an API key (a long secret meant for scripts) or with single
sign-on. The owner console had its own, separate sign-in. Now people have **Argus accounts**, every one
protected by an authenticator app, and the API key goes back to being what it is good at: automation.

## What a person sees

**Sign in:** email and password, then the 6-digit code from their authenticator app. "Use a recovery
code instead" and "Forgot your password?" are on the same card.

**Create an account** (when the owner allows it): first name, last name, email, password. Argus emails
a 6-digit code to confirm the address, then shows a QR code for the authenticator app, then ten
recovery codes to save (copy or download; they must tick "I've saved my recovery codes" to continue).
They land in their own workspace, "Sam's workspace", as its admin.

**The top right shows their preferred name**, or their first name. Both are set in *Settings → Your
account*, along with the password, new recovery codes, and how many recovery codes are left.

## Continue with Google, Continue with Microsoft (1.131.0)

The sign-in page shows these buttons once the owner sets them up (owner console → Accounts and trials, or
`ARGUS_GOOGLE_CLIENT_ID`/`_SECRET` and `ARGUS_MICROSOFT_CLIENT_ID`/`_SECRET`). They are a first factor for
the same Argus account: after Google or Microsoft, Argus asks for the authenticator code.

How a sign-in finds its account:
1. **Already linked**: the provider's stable id for the person (never the email) opens that account.
2. **Same email, verified by the provider**: Google's `email_verified`; for Microsoft, personal accounts,
   or a work or school tenant that verified the domain (`xms_edov`). The sign-in is linked to that account.
   An unverified email from a Microsoft tenant is whatever its administrator typed, so it never opens an
   existing account. (This is the "nOAuth" attack.)
3. **No account**: with sign-up open, a new account and workspace, named from the provider's given and
   family names. An unverified address is confirmed with an emailed code first.

The owner's email never gets an account from a button; the owner claims it with the server's key first.
In *Settings → Your account*, people link Google or Microsoft to their account (whatever its email: the
link starts and ends in the same signed-in browser, and needs a fresh code), remove one (never the last
way in), or set a password on an account made with a button. Microsoft tokens from the multi-tenant
endpoint are checked against their own tenant: the issuer must be Microsoft's template with the token's
`tid`.

## The owner's account

The owner is whoever `ARGUS_OWNER_EMAIL` names. To create that account, open **`/?setup`** (for example
`https://argus.example.com/?setup`): a form that also asks for an administrator API key of the server. An
email address alone proves nothing, and anyone could otherwise get there first. After that the key is not
needed again.

Nothing on the sign-in page mentions an owner (1.131.1). The set-up form is only at `/?setup`, and signing up
with the owner's email anywhere else gets the same answer as any email that already has an account.

The owner console opens from the account menu with **no second sign-in**. Changing a console setting
still asks for a fresh authenticator code, as before. If the owner had set up the old console sign-in,
its authenticator entry and recovery codes move into the account, so the phone does not need a new
entry.

## Why an authenticator for everyone

Passwords get reused and phished. A 6-digit code from the person's phone means a leaked password is not
enough. Argus enforces it for every account, including people who sign in with Google or Microsoft
(`ARGUS_MFA_FOR_SINGLE_SIGN_ON`, on by default): after the identity provider, Argus asks for the code
from its own authenticator entry.

A half-finished sign-in (password typed, no code yet) is a short-lived session that can only do the next
step. Everything else answers 401.

## Protections

| Attack | Defence |
|---|---|
| Guessing passwords | Five wrong passwords lock the account for 15 minutes, and its holder is emailed. Sign-in attempts are also rate limited per address. |
| Finding out who has an account | Unknown emails get the same answer, after the same scrypt work, as wrong passwords. Password reset always answers "if the account exists, we sent a link". |
| A stolen or overheard code | Each code works once; the next sign-in needs a newer one. |
| A stolen recovery code | Each one works once, and using one emails the account holder. |
| A stolen session | Changing the password or making new recovery codes asks for a fresh code. "Sign out everywhere else" (Settings) ends every other session. |
| Weak passwords | At least 12 characters, not a common password, not the email. Stored with scrypt. |
| Fake sign-ups | Public sign-up is off by default (`ARGUS_PUBLIC_SIGNUP`) and needs email to confirm each address. |

A password reset by email ends every session but keeps the authenticator: the attacker who controls the
mailbox still needs the phone.

## If the phone and the recovery codes are both lost

On the server:

```bash
argus --reset-authenticator person@example.com
```

That ends their sessions; their next sign-in asks them to set up the authenticator again. It is
recorded in the activity log.

## API keys

API keys still work for scripts and integrations (`Authorization: Bearer ...`) and are made in
*Settings → API keys*. The sign-in page no longer accepts them once accounts are on (the owner email is
set, or public sign-up is open). Without either, the old sign-in page stays, so nothing changes for
deployments that have not set an owner.

## Settings

| Setting | Default | Meaning |
|---|---|---|
| `ARGUS_OWNER_EMAIL` | none | The owner's email; turns accounts on. |
| `ARGUS_PUBLIC_SIGNUP` | `false` | Anyone can create an account (needs `ARGUS_SMTP_HOST`). Also in the owner console. |
| `ARGUS_GOOGLE_CLIENT_ID`, `ARGUS_GOOGLE_CLIENT_SECRET` | none | Continue with Google. |
| `ARGUS_MICROSOFT_CLIENT_ID`, `ARGUS_MICROSOFT_CLIENT_SECRET` | none | Continue with Microsoft. |
| `ARGUS_MFA_FOR_SINGLE_SIGN_ON` | `true` | Ask for the authenticator code after Google, Microsoft and other single sign-on. |
| `ARGUS_ENCRYPTION_KEY` | none | Seals each authenticator secret. Required for accounts. |
