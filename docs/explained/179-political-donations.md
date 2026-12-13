# Political donations

Donations to parties and candidates above a threshold are public by law. For ordinary people they are one of
the few free records that say, with a date, **where someone lived and who they worked for**. From 1.184.0 the
person search looks the name up in two registers with a new source, **political_donations**.

| Register | What it publishes | Needs |
|---|---|---|
| **US Federal Election Commission** | Every contribution over $200 to a federal candidate, party or PAC: the donor's name, city, state, ZIP code, **employer and occupation**, the date, the amount and the recipient | A free api.data.gov key, `ARGUS_FEC_API_KEY` (owner console → Data sources → FEC API key) |
| **UK Electoral Commission** | Donations to parties above £11,180 and to MPs and other regulated donees above £500: the donor, the recipient, the amount and the date. Individual donors' addresses are not published | Nothing |

## What the investigator sees

Donations are grouped by the donor as the register describes them: the same name, town, employer and
occupation in the FEC, the same name in the UK register. Each group becomes one record on the person, for
example *US political donations (FEC): 7 donations ($2,350) to Example for Congress; Engineer, Acme Logistics
(2016-2024)*, with:

- the town and state, and the employer and occupation (FEC);
- how many donations, the total, the first and last year;
- the recipients;
- a link to the register's own page for the donations.

The record's employer and town are compared with the known details like any record: a group that names the
known employer, or is in the known town, scores higher. Groups in the known town are listed first.

## How strong a match is

A name is shared by many people, so each group is a **record to check**, never an identification. The FEC
groups are the more useful ones: the employer and town together usually settle whether it is the same person.
A UK group, with no address, rarely does on its own.

Employers given as "N/A", "None" or "Information requested" are treated as not given.

## Limits

- The FEC lists federal donations only: state and local donations are in each state's own register.
- Donations under the thresholds are not published anywhere.
- Other countries' registers are not searched yet.
