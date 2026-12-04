# Every search engine at once (1.151.0)

Until 1.150.0 every web search Argus made (`web_mentions`, `person_dorks`, `profile_snippets`) went to
one engine: Brave. Each engine crawls and ranks the web differently, so a page about a person that
Brave doesn't rank is often on Google's or Bing's first page, and the other way round. Now a web
search asks **every engine with a key set, at once**, and merges what they find.

## The engines

| Engine | Through | Owner console → Data sources |
|---|---|---|
| Brave | Brave Search API | Brave Search API key |
| Google | [Serper](https://serper.dev) (2,500 free searches, then from about $1 per 1,000) | Serper API key (Google) |
| Google | [SerpApi](https://serpapi.com), only when there is no Serper key | SerpApi API key, `google` in SerpApi engines |
| Bing | SerpApi | SerpApi API key, `bing` in SerpApi engines |
| DuckDuckGo | SerpApi | SerpApi API key, `duckduckgo` in SerpApi engines |
| Yandex | SerpApi (strong for Russian and Eastern European sites) | SerpApi API key, `yandex` in SerpApi engines |

**SerpApi engines** defaults to `google`. Each engine listed costs one SerpApi search per web search
(the free plan has 250 a month), so add Bing, DuckDuckGo or Yandex when your plan allows it. A person
search can make a few dozen web searches (18 for the name alone).

## Why not search Google directly?

Argus never loads a search engine's own result pages. Their terms forbid automated searches, they
answer with CAPTCHAs and block the server's address within a few searches, and doing it anyway would
put customers' searches at legal risk. Serper and SerpApi are licensed search APIs built for this:
they take the legal and technical burden, and answer in a stable format. Google's own API (the Custom
Search JSON API) is closed to new customers and shuts down on 1 January 2027, so it isn't offered.

## Merging (`argus/accounts/web_search.py`)

* The engines are asked in parallel; each keeps its own pacing (Brave to your plan's rate, Serper 5 a
  second, SerpApi 2) and retries a "too many requests" answer.
* Results are **interleaved by rank**: every engine's first result, then every engine's second... so
  no engine crowds out the others.
* The **same page** from several engines (`https://www.linkedin.com/in/x` and `https://linkedin.com/in/x/`)
  appears once, with `engines: ["brave", "google"]`, and keeps the fuller summary.
* A **failing engine** (no credits, key refused) doesn't lose the others' results: its error is shown
  with the scan's other source errors. Only when every engine fails does the search fail.
* The answer keeps the Brave Search API's shape, so every module that searches the web uses every
  engine without changing.

## Using agreement

`person_dorks` ranks what it finds by the known details a page names, then by **how many engines found
it**: a page several engines rank for a precise search (`"Jane Doe" "Royal Mail"`) is more likely to be
the right one. Each result records the engines that found it (`engines` in its details), and each dork
records how many results each engine gave (`dorks.searches[].engines`).

## Keys

`ARGUS_SERPER_API_KEY`, `ARGUS_SERPAPI_API_KEY` and `ARGUS_SERPAPI_ENGINES`, or the owner console, or
the Helm chart's `secrets.serperApiKey` / `secrets.serpapiApiKey`. Serper takes its key in a header;
SerpApi only as a query parameter, which goes over HTTPS and is never logged (Argus logs only hosts).
