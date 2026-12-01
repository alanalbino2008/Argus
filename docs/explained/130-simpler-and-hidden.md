# Fewer buttons, a hidden owner console, and the demo that leaves

The first round of changes asked for after running Argus in production: make it simpler to use, hide what
does not concern a visitor, and stop showing things that are not the user's own results.

## One "New" button

Starting something used to mean finding the right button: **New investigation** in the top bar,
**Investigate a person** and **New case** on the Cases page, and watch buttons on other pages. Now there is
one **New** button (top right) with everything that starts work:

- **Investigate a domain or IP** (`N`): the attack-surface scan;
- **Investigate a person**: from a name, username, email, phone or profile link;
- **New case**: an empty case to collect evidence in;
- **Watch a term on the dark web** and **Watch a domain for exposure**.

People who can only view see why they can't create anything instead of buttons that fail. The Cases page
keeps its two starting buttons only while there are no cases yet.

A case had nine buttons in a row. It now shows the three used every day (**Capture a page**, **Add
evidence file**, **Case report**) and its status. Everything else is in **More**: scan for this case,
page history, reverse image search, safety, evidence bundle, legal hold, and the new **Delete case**. The API
could always delete a case; there was no button.

## Your name, and an account menu

The top right showed the name of the API key or the email address, and signed you out with a single
click. It now shows your **first name** when Argus knows it (from single sign-on), and opens a menu with:
- Settings;
- **Owner console** (for platform administrators);
- keyboard shortcuts;
- **Sign out**.

The owner's session is named after the owner, not the word "owner".

Both menus are proper ARIA menus: arrow keys, Esc, focus returns to the button. axe-core checks both in CI.

## The owner console is invisible

`/admin` was a well-known address that any visitor could open, and it confirmed a console existed. Now:

- **`/admin` just goes to the home page.**
- **`/owner` does the same for anyone who didn't open it from Argus.** A signed-in platform administrator
  chooses **Owner console** in the account menu. Argus then sets a signed cookie for 15 minutes and opens
  `/owner`.
- **Every `/api/owner/...` call answers "not found"** without that cookie or an owner session, exactly like
  a path that was never there.

The cookie is only a door. The console still asks for the owner's password and authenticator code. The
cookie's signing key is random, kept in the database (every replica accepts it), and needs no setting.

## The demo leaves when asked

**Try the demo** loads a fictional company, `acme-corp.example`, with a realistic attack surface. It stayed
in the workspace for good, so its "ransomware leak-site post" and "F" rating kept showing on the Executive
overview as if they were yours. Now a banner says so wherever you are, and **Remove demo data** (admins)
removes:
- its investigations;
- their ratings;
- its made-up breach and dark-web findings.

Real investigations, cases and watches are never touched; the demo has its own ids.

## Two bugs found on the way

- **Deleted scans kept their rating.** Deleting an investigation left its security rating, so it still
  appeared under Security ratings and on the Executive overview. The rating is now deleted with it.
- **A LinkedIn link got an "F".** **New investigation** accepted `https://www.linkedin.com/in/...`, scanned
  it as a "username", and the rating page graded it as an organisation. Now:
  - the infrastructure scanner turns a website's address into its domain (`https://acme.com/` →
    `acme.com`);
  - it refuses links to pages and profiles, pointing to **Investigate a person**;
  - only domains and IP addresses are ever rated. Ratings stored earlier for anything else are left out.

## Owner console review

- **Data sources** now also takes the free **GitHub token** and the **Have I Been Pwned** key, so every key
  the person search uses can be set there. They are encrypted, never shown again, and applied without a
  restart.
- The **Desktop app** section belongs to the downloadable personal edition. Argus is now hosted only, so it
  goes away with the plan and account changes that come next.
