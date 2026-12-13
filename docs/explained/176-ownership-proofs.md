# Accounts that prove they belong together

"The same username on two sites" is weak: popular handles are taken by many people. Some services let people
**prove** that several accounts are theirs, and those proofs are as strong as evidence of shared ownership
gets. From 1.181.0 the person search looks for them with a new source, **ownership_proofs**, run from every
known username, account link and website.

## Keybase, looked up backwards

Keybase users prove they control their other accounts (GitHub, X, Reddit, Hacker News, a website) by posting
a statement signed with their key on each one. Keybase can be asked the question backwards: *which Keybase user
proved this account?* So from one known account Argus finds the Keybase user, every other account they proved,
and the fingerprint of their PGP key.

| Searched from | What the proofs count as |
|---|---|
| A known account link (github.com/…, x.com/…, reddit.com/user/…, Hacker News) | **Verified**: the person behind the known account signed the proofs |
| A known website | **Verified**: the proof is a DNS record or a file on the site |
| A bare username | Tried as a GitHub, X, Reddit and Hacker News name. Not verified: the proofs are theirs only if that account is, so they score like any other account found from a username |

The Keybase profile (name, place, bio) is scored against the known details like any account, and the PGP key
fingerprint is kept with it. The key can be looked up on key servers, which Argus already searches by email
address.

## Websites used as Bluesky handles

A Bluesky handle can be a domain (jane.example), which Bluesky only allows after checking the domain's DNS or
a file on the website. When a known website is someone's Bluesky handle, the Bluesky account is **verified**
as the website owner's.

## Already covered elsewhere

Mastodon links confirmed with `rel="me"`, verified links on Keybase profiles found by username, Docker Hub and
npm maintainers (with their publishing addresses) were already read by the account sources. They are graded
the same way.

## Limits

A proof shows that one person controls both accounts. Whether that person is the one researched still rests
on the account it was found from: a verified link from a wrong starting account is a verified link to a
stranger. Keybase is no longer widely used, so most searches find nothing there. When it does find something,
the link is unusually strong.
