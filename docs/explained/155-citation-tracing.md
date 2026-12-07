# Citation tracing

An article says a person was appointed a director on a date. It cites a blog post, and the blog post cites
the Companies House record. Only the record is evidence of the fact. Everything in between repeats it, and
sometimes changes it on the way: a date slips, a name gets attached to the wrong company. **Trace
citations** (1.159.0) follows a passage's citations step by step and says, for each source, whether it
states the same facts. It stops when it reaches an original record.

## Where to find it

In **Read a document** (see [154](154-reading-documents.md)), each passage has a **Trace citations** button.
The trace runs in the background. The dialog shows it when it finishes, and the result is always kept in
the case as a note ("Citation trace: …").

## How it works

**1. What the passage cites** (`argus/intel/citations.py`, `citations`):

* its **footnotes**: a `[43]` linking to the page's reference list is resolved to that reference and the
  links in it. In a PDF, a `[15]` with no link is matched to the reference-list entry that starts with `[15]`;
* web addresses and **DOIs** written out in the passage or its reference;
* the **links** in the passage.

Footnotes and written-out sources come first. Links to other pages of the same site (an encyclopedia
linking to its article on a town) are topics, not sources, so they come last. Share buttons and mail links
are ignored. A link to an **Internet Archive copy** counts as the original source, with the archived copy
kept for when the original is gone.

**2. The facts of the claim** (`facts`): the names it names (the ones you searched for), its **dates**, its
**numbers** (amounts, company numbers) and years on their own. Dates are compared whatever their format:
"1 March 2019", "March 1, 2019", "2019-03-01" and "01/03/2019" are the same day. Numeric dates are read
day first, as in the UK and most of the world.

**3. Each cited source is preserved and read.** Every source is captured as evidence, like **Capture a page**
(with its fingerprint and chain of custody), then read as a document. A source that is gone (an error page
or unreachable) is read from the archived copy the citing page linked to, or else from the latest copy the
Internet Archive holds. The trace says when it used an archived copy, and of which date.

**4. Does it say the same thing?** (`support`) For each source:

| Result | Meaning |
|--------|---------|
| **states it** | every fact of the claim is in the source |
| **states part of it** | some are; the missing ones are listed |
| **does not state it** | none are, or only the dates and numbers without the person's name |

The paragraph that states the most facts is shown with its place and a link to it. A heading counts for the
paragraphs under it, so a register page headed "ACME WIDGETS LTD 01234567" states that number for every
line below.

**5. Follow the best source.** At each step up to four sources are checked. The trace then follows the
citations of the paragraph in the source that best supports the claim, preferring an original record, then
the source stating the most. It goes back at most three steps and reads at most ten sources in all. It stops
on reaching an **original record**: Companies House, Find a Tender and Contracts Finder, The Gazette,
legislation.gov.uk, BAILII and Find Case Law, the FCA and Charity Commission registers, SEC filings, US court
records, GLEIF, EUR-Lex, DOIs, and government sites (`.gov.uk`, `.gov` and their equivalents).

## The answer

| Answer | Meaning |
|--------|---------|
| Original record states it | the trail reaches an original record that states every fact |
| Original record states part | it reaches one, but some facts (listed) are not in it |
| Original record does not state it | an original record is cited but does not say this: the claim may be wrong, or the record may have changed (check its history) |
| No original record reached | other sources repeat it, but none leads to a record: look for the record itself |
| Sources do not state it | the cited sources do not say it |
| Nothing cited | the passage cites nothing that can be followed |
| Sources unreadable | none of the sources could be read, even from the Internet Archive |

The case note lists the claim, the facts checked, the answer, and every source at every step: what it
stated or did not, its place, whether it was an archived copy, and the evidence it was preserved as.

Matching is literal. A source that says the same thing in other words ("joined the board" for "appointed a
director") still counts for the names, dates and numbers it shares, but the trace does not judge meaning.
Read the passages it links to.

## API

* `POST /api/cases/{case_id}/citations/trace` with `capture_id`, `index` and `quote` (a passage as returned
  by Read a document, checked against the preserved copy), `terms` (the names the claim is about) and
  optionally `wait: true` to answer only when finished. Returns the case note (202), with the trace in
  `data.trace`.
* `GET /api/cases/{case_id}/citations/{item_id}`: the trace, running or finished.

Up to four traces a minute per user. The audit log records `case.citation_trace`.
