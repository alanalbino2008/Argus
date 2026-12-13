# Official accounts listed on Wikidata

For many public figures (politicians, executives, journalists, academics, artists, athletes) Wikidata, the
structured database behind Wikipedia, lists the identifiers of their **official accounts**: X, Instagram,
Facebook, TikTok, YouTube, LinkedIn, GitHub, Mastodon, Bluesky, Google Scholar, ORCID, IMDb, and their website.
Editors cite sources for them and mark old ones as deprecated. From 1.186.0 Argus uses these lists in three ways.

| Starting from | What Argus asks | How strong the accounts found are |
|---|---|---|
| **A known account link** (x.com/…, github.com/…, a LinkedIn, YouTube channel or Bluesky profile) | Which Wikidata entry lists exactly this account | **Strong**: the entry is the same person as the known account, so its other accounts are too |
| **A known username** | Which entry lists it as an X, Instagram, GitHub or TikTok handle | **Probable**: a handle can be shared |
| **The person's name** | (Already searched by name.) The accounts a matching entry lists are now kept as links on it | Links to review: when the entry is confirmed as the person, its accounts are suggested |

The new source is **wikidata_accounts** (run from usernames and account links); the name search is part of
**public_records**. Only entries about people (instance of *human*) are used. Accounts Wikidata marks as
deprecated (no longer the person's) are skipped. The account searched from is not listed again.

## Limits

- Only people notable enough for Wikidata have an entry; most private individuals do not.
- Wikidata is edited by volunteers. The accounts are usually sourced, but an account found this way is still
  a finding to confirm, which is why none is graded *verified*.
- A YouTube link is looked up by its channel ID (youtube.com/channel/UC…), which is what Wikidata keeps; links
  of the form youtube.com/@name are not.
