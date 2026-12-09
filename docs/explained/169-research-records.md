# Leads from research records: OpenAlex and public funders

Leads from profiles ([166](166-leads.md)) check a publication at Crossref, the publisher's record. From 1.174.0,
three more free records are checked. None of them needs a key.

## Where they were when it was published (OpenAlex)

After Crossref, the same DOI is looked up at [OpenAlex](https://openalex.org). OpenAlex lists each author's
institutions on that publication. That gives a **dated** place: where the person was in the year it was
published.

| What OpenAlex shows | What the lead says |
|---|---|
| An institution the profile names too | "OpenAlex lists them at Northline in 2021, the organisation their profile names." |
| Another institution | "...at University of Hull in 2014, which their profile doesn't name: a past employer, or a namesake." |
| No institution | Said so; the credit still stands. |

**Initials.** A credit by initials only ("J. Doe") is moderate evidence, because a namesake is likelier. If the
institution on the paper is also the organisation the profile names, the two together make it strong.

**A DOI Crossref doesn't know** (DataCite DOIs for datasets and software, for example) is looked up at
OpenAlex instead. A credit there is graded C, not B. OpenAlex builds its author lists from publishers' and
repositories' records, but it also matches authors itself.

## A title among publications, before any web search

A quoted title, or one the analyst gives, is looked up first among OpenAlex's publications.

- **The exact title, and them among the authors:** a credited finding, with where they were at the time.
- **The exact title, but not them:** "not credited". The title may name something else they worked on, so a
  web search still follows when Argus has a search key.
- **No publication with that title:** Argus searches the web, as before.

Without a search key, titles of publications are still checked. Only the web search needs the key.

## Funding at the organisation their profile names

When a profile names an employer ("Designer at Northline"), a **Funding at** lead is listed. Following it checks
two public registers of grants:

* **UKRI Gateway to Research** (UK research councils): people with exactly their first name and surname.
  - For each, the employer UKRI records is read. If it is the organisation the profile names, so is one of
    their projects, with its title and funding dates.
* **NIH RePORTER** (US National Institutes of Health): projects whose principal investigator has their name,
  at that organisation.

A match is graded B and counts as independent: the funder publishes who holds its grants, and where. It is also
a dated record (from when to when).

Finding nothing says nothing against them: most people never hold a grant. A funding lead alone doesn't stop
Argus asking for a project, publication or event.

## Not included

* **DBLP** (computer science publications) asks automated visitors to pass a browser check. Argus doesn't get
  around checks like that, so DBLP isn't used. OpenAlex covers most of the same papers.
* **EU CORDIS** has no simple public search for people.

## Cost

| Lead | Requests |
|---|---|
| DOI | 2: Crossref and OpenAlex |
| Title | 1 for OpenAlex, then the web search and up to 3 pages when it isn't a publication |
| Funding | 2 to 6: one UKRI search, up to 2 employers and 2 projects, and one NIH search |

The comparison harness ([167](167-compare-leads.md)) counts all of them, and follows funding leads last.
