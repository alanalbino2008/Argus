# Commercial people data, with a recorded lawful basis

Data brokers hold contact details, job histories and linked accounts gathered from many sources. They can
find what public sources cannot, but using them about a person needs a reason the law accepts: a lawful
basis under UK and EU data protection law, or a permissible purpose in the US. From 1.191.0 Argus can ask
**People Data Labs**, under your own contract with them, and only when both of these hold:

1. **The owner has set the key** (owner console → Data sources → *People Data Labs API key*, or
   `ARGUS_PDL_API_KEY`). Argus supplies no data of its own: the searches are billed to your People Data Labs
   account and covered by your agreement with them.
2. **The investigator has recorded a lawful basis on the person** (the person's known details → *Lawful basis
   for commercial people data*): preventing or detecting fraud, a legal claim, regulated due diligence,
   tracing a debtor, safeguarding, or the person's consent. Recording or changing it is written to the audit
   log with who did it, and the name is searched again with it.

Without both, the broker is never asked about the person.

## What it gives

One **record to check**, graded as a commercial data broker (**D**: compiled from many sources, often stale or
mixed up between people), with:
- People Data Labs' own match score (only matches of 6/10 or more are kept);
- the job title and employer, past jobs and education;
- the town and region, email addresses, phone numbers and linked accounts it lists.

The name is sent with the known town and employer to improve the match. Nothing it lists is searched
automatically: check the record first, then add what is right to the known details.

## Limits

- Brokers mix people up. A record is never a finding until checked against other sources.
- Only People Data Labs is supported. Others (Pipl, and US consumer reporting agencies under the FCRA) need
  contracts and checks of their own.
- The basis is recorded by the investigator; Argus does not check it. Your organisation remains responsible
  for having one.
