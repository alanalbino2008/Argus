# Only what is theirs, and only what you can act on

2.1.1 corrects three things in the person search: other people's email addresses among the findings, review alerts
that nobody could clear, and a card that became unreadable once a finding was marked **Theirs**.

## Other people's email addresses

Searching from an address at Gmail could list strangers' Gmail addresses as "found from" it. Argus looks at the
domain of an address, because a company's domain says a lot about the company. It did the same for `gmail.com`,
asked the public PGP keyserver who has a key there, and suggested everyone it named.

Now:

* **An email provider's domain is never searched.** Gmail, Outlook, Yahoo, iCloud, Proton and about a hundred others
  are recorded as the provider and left alone.
* **From an address, only its own PGP key counts.** Another address on the *same* key is still suggested: one key
  has one owner. An address on somebody else's key at the same domain is not.
* **Colleagues are not suggested as the person.** An address known only because it has a key at the same company
  domain stays in the scan, where it describes the company, and is not offered as one of theirs.

The addresses suggested by mistake disappear from **People** when you upgrade, along with the data breaches found
for them. Anything you had already marked *Theirs* or *Not theirs* stays as you decided. If a second address of
theirs disappears too (Argus can't tell older ones apart), **Search everything again** finds it.

## Pictures a site drew itself

GitHub draws a pattern of squares for an account without a photo. Searched for as a picture, it matched other
people's patterns, reported as "uses the same picture". Argus now recognises these patterns, doesn't search for them,
and doesn't compare them. Matches found earlier are taken out the next time that picture is searched
(**Search everything again**).

## Review alerts you can act on

"Second review needed" means: a finding was marked *Theirs*, it matters, and somebody **other than you** should check
it before the case relies on it ([how that works](162-second-review.md)). In a workspace with one analyst there is no
such person, so the alert could never be cleared. Now:

* **No alert when nobody else could review it.** The finding still shows *Awaiting another analyst*.
* **Alerts close by themselves** when the review is given, when the attribution is withdrawn, or when nobody is left
  who could review it. Argus checks when it starts and every hour, so alerts from before the upgrade close too.
* **Your own findings aren't in your Review list.** They are listed for the colleagues who can review them.
* The finding's button says **See the review** for whoever marked it, and **Review** for those who can.

What has not changed: a report still lists such a finding separately, as marked by one analyst, not as relied on.

## Buttons that leave room for the text

A finding marked *Theirs* has up to nine buttons. They took the whole width, leaving the text one letter wide. They
now sit on their own row under the text, and on other findings take at most half the card.
