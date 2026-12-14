# A monthly limit on People Data Labs lookups

People Data Labs charges your account for every match it returns. 1.191.0 added it as a source, under your own
key and only for people with a recorded lawful basis. With many workspaces, or one bulk import of people with a
basis recorded, the bill could grow faster than anyone meant. From 1.195.0 each workspace has a monthly limit.

## The limit

**Owner console → Data sources → People Data Labs: lookups per workspace each month** (or
`ARGUS_PDL_MONTHLY_LOOKUPS`). The default is **100**. `0` is no limit.

- Each lookup is reserved before People Data Labs is asked, and counted against the workspace that runs the
  search. Two searches at once can't both take the last lookup.
- Only matches are counted, because they are all People Data Labs charges for. A search that finds no one (no
  match at the minimum likelihood), or that People Data Labs refuses (an expired key, no credits), is not counted.
- Once a workspace has used its lookups for the month, People Data Labs is not asked for it again until the next
  month. The search says so in its errors ("not asked: this workspace has used its 100 lookups for this month"),
  and every other source still runs.
- A lookup that was reserved but never settled (the server stopped mid-request) stops counting after an hour.

## Usage

**Owner console → Data sources** shows *People Data Labs this month*: how many lookups were charged since the 1st,
the limit, and the workspaces that used most, marked when they have reached it.

The count is kept when a workspace is closed and deleted, like the AI usage, for the server's own accounts.

A scan run from the command line, outside a server, is not counted: whoever runs it uses their own key directly.
