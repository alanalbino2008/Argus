# More ways to find a person (1.152.0)

Four more sources for a person search. Each reaches a search engine or the Internet Archive, never the
person or their sites. Each result is a candidate for the investigator to confirm or reject.

## 1. The same picture: Google Lens and Yandex Images

`reverse_image` searches a confirmed profile picture (a profile marked "Theirs" shares its picture with
the person search) on every image search with a key:

| Engine | Through | Lists |
|---|---|---|
| TinEye | TinEye key | pages showing the **same picture** |
| Google Lens | SerpApi (`type=exact_matches`) | pages showing the **same picture** |
| Google Lens | Serper, when there is no SerpApi key | the same and **similar** pictures |
| Yandex Images | SerpApi | the same and **similar** pictures |

A page several engines found appears once and lists them all. The same picture on another account is
strong evidence (grade "strong"). A **similar** picture often shows someone else: those candidates are
graded "possible", score nothing for the picture, and say "Only a similar picture: may be someone else".
They come after the exact matches.

## 2. Posts and news

* `person_dorks` adds searches for **posts** that name the person on Instagram, TikTok, X, Threads and
  YouTube (`"Name" (site:instagram.com OR site:tiktok.com ...)`), **LinkedIn posts and articles**
  (`site:linkedin.com/posts OR site:linkedin.com/pulse`), and posts that mention or tag a known
  `@handle`. Up to 22 searches for a name and 4 for a username.
* `news_mentions` (new) searches **news only**: Brave News (`/news/search`, with the Brave key) and Google
  News (Serper's `/news`, or SerpApi's `google_news`), for `"Name"`, `"Name" "town"` and `"Name"
  "employer"`. The name must appear in the headline or summary. Articles naming the known town or
  employer come first. Each is a page candidate showing the publication and "News article". Stories
  grouped under another item (Google News) count on their own.

## 3. Archived copies of the pages found

`page_archive` (new) runs on every page a person search finds: web mentions, dorks, news, image
matches and pastes, at most 12 per search. It asks the Wayback Machine for the page's copies and reads
the newest one:

* first and last archived, and the number of different versions, shown as "Archived 2019-03-04 to
  2023-01-05 (2 versions)" with a link to the copy;
* the title and description, and the **email addresses** and **social accounts** it named. These
  become candidates of their own (confidence 0.4), and a known email address on the page makes the page
  score higher ("shows a known email address"). Role addresses (`news@`, `info@`...) and the site's own
  pages are left out.

This is what makes a **deleted** page still useful: a club's old member list, an edited story, a removed
paste.

## 4. Breaches and pastes in the person search

`hibp` was already run on every known email address, but its breaches weren't candidates in the person
search: they were only in the graph. (The case's separate **Breaches & reused passwords** panel, from
[119](119-breach-intelligence.md), is a different, on-demand lookup through the breach provider chosen in
the owner console; it is unchanged.) Now:

* each **breach** is a record candidate: "Data breach: Canva with jane@example.com", with the date,
  what was exposed and a link to Have I Been Pwned's page about it. A breach means the address had an
  account on that service and was in use by then. The breached services are kept on the address
  (`breached_services`);
* each **paste** that included the address (HIBP's `pasteaccount`, the same key) is a page candidate
  ("Paste that listed the address"). Pastes are usually deleted soon after, so `page_archive` reads
  the archived copy, and the addresses and accounts listed in it become candidates. That is how a
  breach leads to more details.

HIBP never reveals what was leaked (passwords, usernames): only that the address was in a breach and what
kinds of data it held. The person search uses only that. Leaked data itself (such as reused-password
hashes from a `custom` breach provider) stays in the Breaches panel, behind its own approval rules.

## Keys

Image search and Google News use the Serper and SerpApi keys from 1.151.0. Brave News uses the Brave
key, and breaches and pastes the HIBP key. Nothing else needs setting up.
