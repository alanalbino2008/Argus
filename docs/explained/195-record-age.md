# Older records count for less

A register entry describes a person as they were when it was made. A 2004 donation record gives the town and
employer the donor had in 2004. Until 1.200.0 a record from 2004 that named the person's known town counted as
much as one from last year. People move and change jobs, so an old record that happens to match says less about
whether it is the same person. Someone else of the same name may have lived there then.

## What changes

From 1.200.0 a record's score takes its age into account:

| Record's age | Score |
|---|---|
| under 10 years | unchanged |
| 10 to 19 years | 10 points less |
| 20 years or more | 20 points less |

- The age comes from the record's own date (a donation's latest date, a patent's filing date, a court case's
  date). An undated record is unchanged.
- **Age is never a conflict.** An old record isn't held against the match, and is never marked unlikely for
  being old. It just counts for less.
- Under its reasons, the record says how old it is: "from 2004 (22 years ago): the town, employer and phone may
  have changed since".
- When one register backs up another (1.194.0), the reason gives the other record's year: "another register gives
  the same town (Akron, OH: US political donations (FEC), 2008)".
- Accounts and web pages are not aged. Only register records are.

A confirmed record is never changed: age only affects how open records are ranked.
