# Leads from a profile: search for the work, not the name

A search for a person's name returns namesakes. What their profile says they did is far more distinctive:
a publication, an ORCID iD, their own website and the organisations it links to. From 1.170.0, Argus uses each
profile marked theirs as a starting document. It takes the clues on it word for word, looks each one up where it
was published, and then looks for the person inside that record.

Each discovery is a short chain you can inspect:

> supplied profile → the exact clue on it → the original public record → what the record supports

## Where each clue is checked

| The clue on the profile | Where Argus looks | What it can establish | Independent? |
|---|---|---|---|
| A DOI (a publication) | The publisher's record at Crossref | Whether they are credited as an author, and the credit's exact wording | Yes: the publisher deposited the author list |
| An ORCID iD | The ORCID record | The name on it, the jobs and works it lists | No: its owner keeps it. Its works' DOIs become new clues, each checked at Crossref |
| A title in quotation marks (a project, a talk, an exhibition), or one you give | A web search for the exact title with the organisation the profile names ("Designer at Northline"), then the title alone; the first 3 pages found are read | Whether a page with that title names them, and how. A page naming only the organisation shows its part, not theirs | Yes, unless its wording mostly repeats the profile's |
| Their website (given on the profile) | The site | What they say about their work | No: it is their own. The organisations it links to become new clues |
| A page on another organisation's site | The page | Whether it names them, and how | Yes, unless its wording mostly repeats the profile's |

Clues are never inferred: a DOI, an ORCID iD (with its check digit verified), a web address or a title in
quotation marks that is written on the profile, or a title you give. Social sites are not taken as websites.

**Searching for the work before the person.** A search for the person's name returns namesakes; a search for
the exact title of something they worked on, with the organisation, often finds the one page that credits
everyone involved. A page found by the search but without the exact title is passed over. A programme or
schedule shows that a talk or event was scheduled, not that it happened, and the result says so.

**Outcomes.** *Credits them* or *names them* is a supported finding. Publishers often print authors by
their initials: a credit to "J. Doe" is reported as such and counts for less, because a namesake is likelier. *Doesn't credit them* isn't evidence
against: they may be credited under another name, or as part of a group. *Names the organisation, not them*
(or *doesn't name them* on an organisation's page) shows that the organisation was involved, but leaves their
part unresolved. It can be kept as a case note, without evidence about the profile. *Couldn't be
read* says why.

## Independent or self-reported

What someone says about themselves stays one claim, however many places repeat it. A page counts as
**independent** only if:

* it is on another site from their profiles, their own website and the accounts marked theirs; and
* its wording isn't mostly the profile's own: more than half of the page's passage repeats the profile, or
  what their own pages said when they were read.

Two profiles repeating the same biography are therefore one self-reported claim.

The same rule now applies to grading (see [165](165-grading.md)). Credibility **1** ("confirmed by other
sources") needs strong evidence from two or more independent sources. The finding itself is one source, however
many details it shows. Evidence from their own pages counts as that same source.

Also from 1.170.0: **the same profile picture** counts as moderate evidence that a finding is theirs, not strong.
Pictures are often reused, stock or logos, so a matching picture alone can't establish who owns an account.

## When a profile gives little

* **It asks visitors to sign in** (LinkedIn and Instagram often do): Argus says so. Paste an excerpt you are
  allowed to use, and its clues are taken from that.
* **There are no clues:** Argus asks one question: *"Do you know a project, publication or event they were
  involved in?"* Type the title (or a DOI, an ORCID iD, a website) under the profile. One answer is often worth
  more than dozens of accounts under the same name.

## Keeping a finding

**Keep as a finding** adds a case note with the whole chain, the exact passage, the time it was read and the
passage's SHA-256. For a profile that was found rather than given, it also adds evidence that the profile is
theirs under **Same person?**, recorded as independent or self-reported:

* an independent credit counts as strong evidence (moderate if it gives only the initials);
* a self-reported one counts as weak.

The source's suggested reliability goes with it (Crossref B, ORCID C, web pages C, a page that repeats the
profile D).

## Cost

Nothing is fetched until you choose a clue. A DOI, ORCID or website lookup is one request through the case's
route; a title is one web search (two if the search with the organisation finds nothing), plus up to 3 pages
read, stopping at the first that names them. New clues are listed, not followed. The dialog shows how many requests have been made and how many supported
findings they gave. Up to 12 lookups a minute per analyst.

## API

* `GET /api/cases/{case_id}/subjects/{subject_id}/leads` (Viewer): each profile marked theirs, with its
  `clues` (`kind`, `value`, `field`, `quote`, and `result` once looked up), any `limitation`, the `question`
  when there are no clues, and the totals (`followed`, `requests`, `supported`, `independent`).
* `POST .../leads/follow` (Analyst) with `candidate` and `clue`: looks it up. The result has `outcome`,
  `record`, `independent`, `independence`, `reliability`, `passage` (`quote`, `where`, `link`, `sha256`),
  `requests` and `next` (new clues).
* `POST .../leads/excerpt` (Analyst) with `candidate` and `text` (an empty `text` removes it).
* `POST .../leads/answer` (Analyst) with `candidate` and `text`: a title (or a DOI, ORCID iD or website) you
  know. Title results carry the `query` searched in `record`.
* `POST .../leads/{clue_id}/keep` (Analyst) with `candidate`: keeps a supported lead.

Audit actions: `subject.lead`, `subject.lead_excerpt`, `subject.lead_answer`, `subject.lead_keep`.

The module is `argus/intel/leads.py`. Titles need a web search key (Brave, Serper or SerpApi, in the owner
console → Data sources); the other clues need none.
