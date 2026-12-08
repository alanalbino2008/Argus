# Checking coverage: what was searched, and the gap it leaves

"No result" means little until you know what was searched. Suppose you are checking who chaired a public
body in 2019. Argus finds a current biography and six articles naming the same person. A coverage check might
show that all six repeat one 2021 announcement, and that nothing searched reaches back to 2019. The most
useful finding is then the gap: more searches of today's web would only repeat the same account. The way to
close it is the body's own record from 2019, such as its annual report or archived minutes.

**Check coverage** (1.163.0) does this for one question: who held a **role** at an **organisation** in a
**period**.

## Where to find it

Case → **More case actions** → **Check coverage**. Give:

* the **role** (chair, director, chief executive...) and the **organisation**;
* **when**: a year (`2019`) or a day (`12/06/2019`);
* optionally, the **person** named so far;
* optionally, the organisation's **website**, so that its archived copies are checked.

The check is kept as a case note unless you untick it.

## What it searches

All searches go out through the case's network route:

| Search | Asks | Why |
|---|---|---|
| The current web | every engine with a key, for the organisation, the role and the person | What is online now |
| The news | Brave News and Google News, the same words | What was reported, while still online |
| The web, dated in the period | every engine that can limit results to dates, for the organisation and the role (not the person) | Who held the role *then* |
| The body's site, archived | the Internet Archive: its first copy of the home page, and every page and document it copied in the period | The body's own record as it stood |

## What it shows

**What was searched.** Each source in each search, with:

* what it covers: the place, the kind of records, and what it can hold (a search engine holds only pages still
  online; the Internet Archive holds copies from 1996, from when it first copied the site);
* its answer: **Answered** (with how many results), **No results**, **Did not answer** (and why: no credits,
  a refused key, a timeout), or **Not asked** (and why: no key, not switched on, or no date filter);
* the years its dated results span.

Whether a source answered matters: "no result in the 2020-2025 index" and "the 2018 register did not
answer" mean different things. A source that did not answer is listed as such, never as a negative finding.

**Accounts.** Results that repeat one account are grouped:

* they share wording (six words in a row);
* or they report the same dated event (the same full date, naming the person).

Each account is dated by its earliest copy. Six articles copying one announcement count as one account.

**Results.** Each result is dated from what its engine says of it and marked as in the period, before, after
or undated. Brave's dates with a time ("2021-03-03T09:00:00") are now read too; they were taken as undated
before, in the time-window search as well.

**The gap.** When nothing found is dated in the period, and the archive holds nothing from it, the check says
so. It names what the evidence starts with, for example: "Nothing searched covers 2019: the earliest dated
result is from 03/03/2021; the Internet Archive's first copy of northfield.example is from 15/03/2020."
It also says when every account naming the person is from after the period: such accounts show who held
the role later, not then.

**Where to look next**, the body's own records from the period first:

1. **Read** each archived page or document of the body's site from the period that looks like a record:
   minutes, annual reports, board and governance pages, PDFs. Documents come first.
2. **Browse** every archived copy of the site from that year.
3. **Search** for the annual report for that year (dated from the start of the period to the end of the
   next year, when such reports are published).
4. **Search** for minutes of meetings in the period, and **the news of the period** itself.

Nothing more is fetched until you choose one. A search opens the time-window search already filled in.

## Reading a passage against the question

**Read it against the question** opens Read a document with the question attached. Each passage then carries
an answer:

| Answer | Meaning |
|---|---|
| Names the person as the role | "Board meeting, 12 June 2019. Chair: Dr Jane Doe." |
| Names someone with the same initial and surname | "J. Doe, Chair": check it is them |
| Names someone else as the role | "Present: Mr John Smith (Chair), Dr Jane Doe": the chair is John Smith |
| Mentions the role without naming them | "The Chair welcomed members." |
| Mentions the person, but not in the role | |

The role is given to the name nearest it in the same sentence, so "Mr John Smith (Chair), Dr Jane Doe" is not
read as Jane Doe chairing. The answer also says whether the passage gives a year in the period, gives another
year, or gives none. Then check the document's own date, which Read a document shows. This is a reading aid:
read the passage itself before relying on it.

## API

`POST /api/cases/{case_id}/coverage` (Analyst) takes `role`, `organisation`, `when`, `person`, `site` and
`save`. It returns:

* `question`;
* `sources`: each with `name`, `search`, `searching`, `label`, `where`, `records`, `holds`, `status`
  (`answered`, `no_results`, `failed`, `not_asked`), `detail`, `results` and `years`;
* `results`: each with `date`, `period`, `years`, `names_person`, `about_period`, `account` and `searches`;
* `accounts`, `archive`, `gap`, `findings`, `next` and `item_id`.

It is audited as `case.coverage`.

`POST /api/cases/{case_id}/documents/read` takes an optional `question` (`role`, `organisation`, `when`,
`person`, `site`). Each passage then has an `answer`: `verdict` (`names_person`, `names_initials`,
`names_other`, `role_only`, `person_only` or `neither`), `names`, `in_period` and `summary`.

The module is `argus/intel/coverage.py`.
