# Recorded answers for sources

A source that reads a register or a web page is only as good as its reading of the real thing. Until 1.196.0 its
tests checked it against samples written by hand, which say how the site looked when the source was written. A
site that changed its pages went unnoticed until the daily health check (1.193.0) saw the source go quiet.

From 1.196.0 a source can be **recorded**: every request it made for one search and every answer it got, saved to
a file. Replayed, the source reads exactly what it read live, without the network.

## Recording a source

```bash
argus --record-source podcasts
```

This runs the source once against the live site and saves `podcasts.recording.json.gz`. By default it searches for
the public figure the daily health check uses for that source. Give `--probe` to search for someone else, and
`--recording FILE` to save somewhere else. It prints how much the source found and any errors it reported.

- **Keys are never saved.** Query parameters and headers that carry a key are left out, and requests are matched
  without them, so a recording made with one key replays with another or none.
- Only what the source read is kept. A source that reads the first part of a long feed saves that part, not the
  whole feed.
- A recording of a refusal (for example a site that answers *429 Too Many Requests*) is useless: record again
  later.

## Replaying one

```bash
argus --replay-source podcasts.recording.json.gz
```

This prints what the source finds in the recording, the errors it reports, and any request it made that is not
in the recording (answered as *404 Not Found*). A request not in the recording means the source now asks for
something it did not ask for live.

## In the tests

Recordings saved in `tests/recordings/` are replayed by `tests/test_source_recordings.py`. Each must replay with
no unrecorded request, and find at least what the source found live. Some have checks of their own: the App Store
developer and their websites, the podcast and its co-hosts, the GitLab account and its commit address, and the
Electoral Commission's donation groups.

1.196.0 ships recordings of the App Store, the podcast directory and feed, GitLab and the Electoral Commission.

## Sources that some networks cannot reach

The FAA aircraft register blocks some networks, and PatentsView does not answer from all of them. Neither could
be recorded where 1.196.0 was built. Record them where they can be reached, and add the files to
`tests/recordings/`:

```bash
argus --record-source aircraft_owners
```

```bash
argus --record-source patents_trademarks
```

Wikidata throttled the recording (*429*), so it is not shipped either; record it again the same way.

When a site changes, record the source again. If the new recording fails its test, the source's reading needs
fixing.
