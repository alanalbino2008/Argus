# Patents and trademarks

A patent names each **inventor** with the town they lived in when it was filed, and the company it was
**assigned** to, usually their employer. It is a dated, official record of where someone lived, who they
worked for and who they worked with (the co-inventors). A trademark names its **owner**, sometimes a person.
From 1.185.0 the person search looks the name up with a new source, **patents_trademarks**.

| Source | What it finds for a name | Needs |
|---|---|---|
| **PatentsView** (USPTO) | Granted US patents: the inventor's city, state and country, the assignee, the title, the date and the co-inventors | A free key, `ARGUS_PATENTSVIEW_API_KEY` |
| **The Lens** | Patent documents from about 100 offices: the inventor's country of residence, the applicant, the title, the date | A token, `ARGUS_LENS_API_KEY` (free for non-commercial use; otherwise a Lens subscription) |
| **Web search** | Google Patents pages, and trademark pages on the public register mirrors (Trademarkia, USPTO.report, Justia), naming the exact name | Web search set up |

Both keys can also be set in the owner console (Data sources).

## What the investigator sees

Patents are grouped by the inventor as each patent describes them: the same town and the same assignee. Each
group is one record on the person, for example *US patents (USPTO, PatentsView): 4 patents assigned to Acme
Robotics Ltd; inventor in Leeds, GB: Battery cooling; Gripper (2019-2023)*, with the patent numbers, the
co-inventors and a link to the same search on Google Patents.

The assignee is compared with the known employer and past employers, and the town with the known town, like
any record. Groups in the known town are listed first.

Pages found through web search are listed as mentions of the person, like other register pages found that way.

## How strong a match is

Names are shared, and prolific inventors share common names too. Each group is a **record to check**. An
assignee that is the known employer, in the known town, is usually enough to settle it; a match on the name
alone is not.

## Not covered

- No trademark register offers a free search by owner name, so trademarks are only found through web search.
- Patent applications not yet published (the first 18 months) are not public anywhere.
