# Director on a date, and withdrawing older confirmations

Two changes in 1.157.0: a check that answers "was this person a director of this company on this date?",
and a fix so findings confirmed before 1.156.0 can be rejected.

## Director on a date

A common question in due diligence, fraud and public-procurement work: was the person who won, signed or
approved something a director of the company at the time? For example, when a public contract was
awarded to it. In a case: **More case actions → Director on a date**.

**What you give.** The person's name, and either:

* a **Find a Tender award notice** (its id, like `012345-2026`, or its web address). The notice gives the
  date and, usually, the supplier's company number; or
* a **company number** and a **date**.

A date you type always wins over the notice's dates.

**Which date.** An award notice carries several dates, and they can be weeks apart:

| Date | Where it comes from |
|------|---------------------|
| Award decision | `awards[].date` in the notice |
| Contract signed | `contracts[].dateSigned` |
| Notice published | the notice's own date |

By default the award decision is used (the signature date when the notice gives no award date). You can
pick another. Which one matters is your call, so the answer always says which date was checked and lists
the others under "checks that could overturn this".

**What is read** (with the server's Companies House key, through the case's route):

* the company's profile;
* **every officer, current and resigned** (up to 100), with the dates each was appointed and resigned,
  their role, and their month and year of birth;
* the company's **officer filings**: appointments (AP01-AP04), resignations (TM01, TM02), changes of
  details and corrections (RP04 and other second filings);
* the award notice, from Find a Tender's public OCDS API (no key needed).

**How the answer is worked out** (`argus/intel/director_check.py`):

* Officers are matched on **surname and first forename** (an initial matches a full first name). The
  register writes names as "SMITH, John Michael"; filings as "Mr John Michael Smith". Both are understood.
  Only directors count: a company secretary of the same name is not a director.
* A director was **in post** on a date when they were appointed on or before it and had not resigned by
  it. On the day of resignation they are no longer in post.
* Two directors of the same name with **different dates of birth are two people**. The answer is then
  "more than one person of this name", not a yes or a no.

The verdict is one of: *director on that date*, *not a director on that date* (with the dates they were in
post), *more than one person of this name*, or *not on the register*.

**When it happened, and when it was filed.** An appointment takes effect on its date, but the public
register only shows it once the form is filed, sometimes weeks later. For each of the person's filings,
the date it **took effect** and the date it was **filed** are shown side by side, with a link to the filing
and to the form itself. A filing more than 14 days late is flagged. When the date checked falls between
the two, the answer says so: the change had happened, but nobody looking at the register that day could
have seen it.

**Checks that could overturn the answer.** Listed with every answer, most pressing first:

* the date is **within 30 days** of the appointment or resignation;
* the notice's **other dates** give a different picture;
* the notice's **supplier is a different company number** (a parent, a subsidiary, a similar name), or the
  notice names the supplier without a number;
* the appointment or resignation was **filed late**, or there are **corrections** on the record;
* **namesakes**, or no date of birth to tell people apart: match the date of birth, nationality and
  service address to the person you mean;
* the company is **dissolved or in liquidation**, so its last records may be incomplete;
* the company has more than 100 officers and not all were read;
* the register lists **appointed officers only**: a shadow or de facto director is not on it.

**Kept in the case.** By default the answer is saved as a note in the case, with the officers, filings,
checks and sources, and the audit log records the check (`case.director_check`). Untick "Keep the answer"
to look without saving.

The answer is a reading of the public record with its sources, not legal advice.

**API.** `POST /api/cases/{case_id}/checks/director` with `name` and any of `company_number`, `date`
(DD/MM/YYYY; YYYY-MM-DD is read too), `notice`, `basis` (`award`, `signed` or `published`) and `save`. It needs a Companies House
key (409 without one).

## Rejecting findings confirmed before 1.156.0

1.156.0 linked each confirmation to the case item it writes, so rejecting a confirmed finding can turn that
item into a "Withdrawn attribution" note. Findings confirmed earlier had no such link, and rejecting them
was refused (409).

They can now be rejected. Their case items are found by what they record: an entity item for this person
whose value is the finding (an account address, an email...), and the town item written from it. These are
turned into "Withdrawn attribution" notes like any other. The same value noted for another person is left
alone. Details learned from the finding (its picture, time zone, year of birth) are withdrawn unless another
confirmed finding, old or new, also supports them.

One difference: an older confirmation did not record whether the finding added itself to the known details
or was already there (typed in by the investigator). So the value itself (the account, email or phone)
stays in the known details. Remove it by editing the known details if it came only from that finding.
