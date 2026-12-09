# A profile Argus can't read: upload the copy you saved

LinkedIn, Instagram and Facebook show most of a profile only to visitors who are signed in. Argus doesn't sign
in to them and doesn't get around the sign-in. So its leads ([166](166-leads.md)) have nothing to start from,
beyond a short excerpt the analyst pastes.

From 1.173.0, an analyst can upload a copy of the profile they saved themselves while signed in with their own
account. Argus takes the leads from the whole page, not just the lines someone copied out.

## How to save the page

1. Open the profile in your browser while signed in.
2. Save it, using **either**:
   * Save page as… → "Web page, HTML only" (an `.html` file). This keeps the links, including those behind the
     site's own redirect (`linkedin.com/redir/redirect?url=…`), or
   * Print → Save as PDF.
3. In Argus: the person → **Leads from profiles** → the profile → **Upload a copy of the profile you saved**.
   Add the date you saved it if it wasn't today.

Only upload what you are allowed to use. The site's terms, and the law where you work, still apply to what you
save.

## What Argus does with it

* **The file is kept as evidence** in the case, like any upload: its SHA-256 hash, and a trusted timestamp when
  the timestamp authority answers. Taking it out of the leads later doesn't delete it: the case's evidence is
  never deleted.
* **Leads are taken from every paragraph.** For each one Argus records where it is on the page ("under
  'About', paragraph 1"). This covers DOIs, ORCID iDs, websites, quoted titles, and the links on the page.
  * **Outbound links** behind a site's redirect are followed to the real address.
  * **Links to other social profiles** are left out, as before.
* **The page counts as the person's own wording.** A page found later that mostly repeats it is treated as
  repeating the profile, not as independent support.
* **A kept lead cites the copy.** The case note gives the evidence number, its hash, who saved it and when, and
  where on the page the lead was.

## The checks on the copy

| Warning | Why |
|---|---|
| Saved from a different address | The browser records where the page was saved from (its "saved from" comment, or the page's own canonical address). If that isn't the profile marked theirs, it may be someone else's profile. |
| Looks like a sign-in page | Little text and a "Sign in" or "Join now": the page was saved before signing in. |
| Nothing could be read | A PDF of images (a scan) has no text to take leads from. |

A warning doesn't stop the upload. It is shown next to the copy, so the analyst decides.

## Limits

* **Only what was on the screen is saved.** Sections the site loads later ("Show all experience") are missing
  unless they were opened before saving.
* **A PDF keeps fewer links than HTML.** Printed pages often lose links, or keep only the ones written out in
  full.
* **A copy is only as current as the day it was saved.** Give the date you saved it, so the note says so.

## For the comparison harness

`argus --compare-leads` ([167](167-compare-leads.md)) uses saved copies too, so the leads it measures start
from the same page the analyst saw. A template for the test cases file is in
[`docs/examples/compare-cases.example.json`](../examples/compare-cases.example.json).
