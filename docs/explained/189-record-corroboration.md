# Records that back each other up

A name search finds records in many registers: donations, patents, aircraft, apps, podcasts, professional
registers, court cases and the rest. Each is graded *possible*, because names are shared: "Jane Doe" in the
aircraft register may not be the Jane Doe being searched.

But when two **independent** registers describe their Jane Doe the same way, both records are more likely to be
one real person, and more likely to be the person searched. A pilot in Akron, Ohio, and a donor in Akron, Ohio,
with the same name, from two unrelated government registers, are probably the same person.

From 1.194.0 Argus looks for that.

## What counts

For each open record, Argus checks whether a record from **another source** gives:

| Detail | Counted when |
| --- | --- |
| The town | the town **and** its state are the same. A town alone is too common: there are Springfields in most states. "Ohio" and "OH" are the same state. |
| The employer | the company names are the same, ignoring case, punctuation and endings such as Inc, LLC or Ltd. |
| The phone number | the last ten digits are the same. |

Each detail that matches is a reason **for** the record, shown with the others ("another register gives the same
town (Akron, OH: US aircraft register (FAA))"), and counts like any other agreement in its score. When the other
record is one you have confirmed, the reason says so ("a confirmed record gives the same town").

## What does not count

- **Records from the same source.** Two donations in one register, or a patent in PatentsView and the same patent
  in The Lens, are one source repeating itself.
- **Data broker records backing something up.** A broker such as People Data Labs compiles the very registers it
  would be checked against, so its agreement proves nothing. The other way round does count: a register can back
  up what a broker's record says.
- **Rejected records.** A record you rejected backs nothing up.

## Also fixed

Each record now carries the source that found it (for example `aircraft_owners` or `political_donations`), rather
than the source of the person it was found on. Grading and the checks above use it.
