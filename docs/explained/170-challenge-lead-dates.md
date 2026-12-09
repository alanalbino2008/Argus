# Challenging a finding with the dates leads found

Challenging a finding ([157](157-challenging-a-finding.md)) looks for the evidence that would show it is wrong. From
1.175.0 it also uses the records found from leads ([166](166-leads.md), [169](169-research-records.md)).

A credited publication, or a grant at their employer, is dated, and names where the person was. Those dates
can contradict a finding in two ways.

## Where they were, against the profile's own dates

When a profile states dated positions, each one is read: "Designer at Northline (2015 to present)",
"Assistant at Southgate Studio, 2010–2014". Every dated record the leads found is compared with them. The
records come from this profile's leads and from the leads of the person's other findings.

| A record from the leads | The profile says | Result |
|---|---|---|
| OpenAlex: at Northline, 2019 | Northline, 2015 to present | Fits: nothing said |
| OpenAlex: at Southgate Studio Ltd, 2012 | Southgate Studio, 2010 to 2014 | Fits (one name contains the other) |
| OpenAlex: at University of Hull, 2017 | Northline, 2015 to present | **Conflicts** |

A conflict doesn't say which is wrong. It could be a second post the profile leaves out, a namesake's paper
claimed by the profile or found by another lead, or a wrong date. The challenge names the record, its source,
and whether the credit was by initials only, so the analyst can check which.

Without dated positions on the profile there is nothing to compare, and the challenge says nothing about it.

## Work from before they could have written it

When their year of birth is known, each record from this profile's own leads is checked. A publication or
grant from before they were 16 conflicts. It is a namesake's work claimed on this profile, or the year of birth
is wrong.

## What counts

* Only records from leads that **support** them (credited or named). A lead that found nothing has no record
  to compare.
* Only records with a year and an organisation.
* Organisations are compared by name, ignoring case, with one name allowed inside the other ("Leeds" and
  "University of Leeds"). Two names for the same organisation with no words in common ("Northline" and
  "NL Design Ltd") show as a conflict. Check it before relying on it.

Each check run is listed under "Checked" in the challenge, whether it found anything or not.
