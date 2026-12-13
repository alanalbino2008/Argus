# Code hosts beyond GitHub

Argus already reads a developer's public GitHub commits (`git_identity`): the addresses they commit with and
the time zone their computer is set to. Many developers also keep code on **GitLab**, on **Codeberg** (the
non-profit Forgejo host, popular with privacy-minded developers) or on **Bitbucket**, often under the same
username and often committing with a different, more personal address. From 1.187.0 a new source,
**code_hosts**, run from every username, reads those hosts' public APIs.

## What it finds, per host

| | GitLab | Codeberg | Bitbucket |
|---|---|---|---|
| The account and what it shows (name, place, website, bio, when opened) | Yes | Yes | The name only |
| Email addresses and names its own commits are authored with | Yes | Yes | Yes |
| Usual time zone, from the commits' UTC offsets | Yes | Yes | No (stored in UTC) |

- Only the account's **own** repositories are read, not forks, at most 4 of them and 30 commits each.
- Only commits whose author looks like the account holder count: the same name as the account, the username,
  or an address made from it. A contributor's or a bot's address is not taken for theirs.
- Private `noreply` addresses are skipped.
- Addresses found this way are searched further like any address found (breaches, other accounts, PGP keys).
- The time zone is compared with the known one, as for GitHub.

## Limits

- An account with the same username may belong to someone else: it is a finding to confirm, and so are the
  addresses its commits use.
- SourceHut has no public API without signing in, so it is not covered.
- Self-hosted GitLab or Forgejo servers are not searched.
