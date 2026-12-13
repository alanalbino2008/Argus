# Likely usernames

People reuse handles, and the handle that finds a person's accounts is often one nobody wrote down. Argus
already searches every known username, the part before the @ of every known email address, the handle in
every known account link, and small variants of each (`jane.roe` for `jane_roe`). From 1.183.0 a
**Likely usernames** button on the person offers the handles left over, as suggestions.

## Where the guesses come from

| Guess | Example | Why it is worth trying |
|---|---|---|
| **One handle on several accounts found** but not confirmed yet | `starling9` on Reddit and X | Someone who looks like the person already uses it on two sites. Listed first |
| **The name of their website** | `janeroe.dev` gives `janeroe`; `jroe.github.io` gives `jroe` | People name their site after their handle, and the other way round |
| **Their name with the year of birth** | `janeroe84`, `janeroe1984`, `jroe84` (and `jane.roe`, `jane_roe` without a year) | The name search only checks these on GitHub, GitLab and Keybase. Accepted, they are searched on every site the username search covers |

Handles that are already searched (known usernames, email local parts, account-link handles) are not offered,
nor ones dismissed before. At most 15 are offered at a time.

## Guesses are never assumed

- Each guess is a **suggestion**, labelled *Likely username* with where it came from. None is ticked: the
  investigator ticks the ones worth searching.
- An accepted guess becomes a known username and is searched like any other.
- Every account found from a guessed username is graded **possible** at most, and marked as found from a
  guess, unless the account itself proves the link (graded verified, for example by a Keybase proof).
- Taking the username out of the known details forgets that it was a guess.
- Asking for guesses and accepting them are recorded in the audit log (`subject.guess_usernames`,
  `subject.learn`).

## What is not done

Argus does not check whether a guessed handle is "taken" on a site by trying to sign up or reset a password
with it: that touches the site as if the person were acting. The username search only reads public profile
pages.
