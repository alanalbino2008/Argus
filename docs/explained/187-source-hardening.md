# Hardening the new sources (1.184–1.191)

Eight sources were added in 1.184.0–1.191.0: political donations, patents and trademarks, Wikidata, other code
hosts, the FAA aircraft register, app stores, podcasts and People Data Labs. 1.192.0 is a review of all eight,
looking for the ways they could fail quietly or say something wrong. What changed:

## One source failing keeps the others

Several of these modules ask more than one place: donations ask the FEC and the Electoral Commission, patents
ask PatentsView, The Lens and the web search, apps ask the App Store and Google Play, and podcasts read up to
three feeds. Before, one of those answering with a broken page (a maintenance page instead of JSON, a feed host
hanging up) ended the whole module, and the records the others had found were lost. Now each is asked on its
own: a failure is recorded in the run's errors (shown on the run, and counted as *degraded*) and the rest of the
records are kept. Wikidata's lookups and Google Play's app pages are isolated the same way.

## Refused keys are reported

An expired or wrong key (the FEC, PatentsView, The Lens) used to look exactly like "no records": the source
answered 403 and the module returned nothing. Now any answer other than success is recorded as an error with
its HTTP status, so a key that stops working shows up on the run instead of quietly finding nothing.

## Keys never appear in errors

The FEC key travels in the address itself (`api_key=`), and a network error records the address. The FEC,
PatentsView, Lens and People Data Labs keys are now read the way other keys are, registered for redaction, so
every recorded error has them blanked out.

## A short username never claims someone else's commits

The code-hosts source keeps the commit addresses that look like the account holder's. One of its tests was
"the username appears inside the address", so for the username `jo` an address like `johnsmith@…` counted as
theirs. That test now needs a username of at least 5 characters; shorter ones must match the address or the
commit name exactly.

## Every register keeps a share of the records

A person's records (court cases, donations, patents, aircraft, apps, podcasts, broker data and the rest) were
capped at 30, taken in a fixed order, so someone with many aircraft or patents could push the later sources
(podcasts, People Data Labs) out entirely. Now up to 40 are kept, taken in turns: one from each register per
round, so every register that found something is shown.

## The FAA register is downloaded safely

The register download (about 60 MB) was read into memory whole and its files overwritten in place, so a search
running during the weekly refresh could read a half-written file. Now:
- the download is streamed to disk and stopped if it passes 400 MB (it is not the register);
- each file is extracted beside its final name and swapped in whole, so a search sees the old register or the
  new one, never half of each;
- a file in the zip claiming more than 2 GB is refused;
- a failed or refused download keeps the copy already on disk.

## Smaller fixes

- Donation amounts written as text (`"£1,000.50"`) are read, rather than ending the run.
- People Data Labs' match score, if it is not a number, counts as no match.
- A website the App Store lists is kept only when it is a web address (`https://…`).
