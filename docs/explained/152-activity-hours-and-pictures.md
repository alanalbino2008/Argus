# When accounts are active, and the same picture on two sites

Two more ways to tell whether accounts belong to one person (1.155.0).

## Activity hours (`account_activity`)

People post on a daily rhythm: they sleep, work and have free evenings at the same hours whichever site they
use. Two accounts of one person are busy at the same hours of the day; an account whose day is centred eight
hours away from the confirmed accounts' is probably someone else's, often in another country.

**What is read.** For accounts on **Bluesky**, **Mastodon** (mastodon.social) and **GitHub**, the times of
their recent public activity, through each site's own public API: the latest posts and replies on Bluesky
(reposts of other people's posts are left out, since their time is someone else's), the latest posts on
Mastodon (boosts left out), and the public events of the last 90 days on GitHub (with the GitHub token when
one is set). Only the times are kept, as counts per hour of the day in UTC. Nothing is posted, followed or
liked, and no account is needed. Telegram channels, whose posting hours Argus already read, count too.

**What is worked out** (`argus/intel/activity_hours.py`), from 15 posts or more:

* the **busiest hours**;
* the **quiet stretch**: the six hours in a row with the fewest posts, often when the owner sleeps. Sleep
  is mostly between 01:00 and 07:00 local time, so the quiet stretch hints at the time zone, *roughly, give
  or take two hours*. It is only a hint: someone who posts only in the evening is as quiet at work;
* the **centre** of the account's day: the circular mean of its post hours (so 23:00 and 01:00 average to
  midnight, not noon).

**How it counts in the person search.** The confirmed accounts' hours are put together. An open account
with enough posts is compared with them:

* **alike** (85% or more, by the cosine similarity of their hour counts, each hour smoothed with its
  neighbours): "posts at the same hours of the day as the confirmed accounts" counts for it;
* **unalike** (35% or less) **and** its day centred 6 hours or more from theirs: "posts at other hours of
  the day" counts against it.

Anything in between counts for nothing. Matching hours support an identification and never make one:
millions of people in one time zone keep similar hours. The person's activity panel shows the quiet
stretch and the time zone it suggests, and each account card shows its own busiest and quiet hours.

Checked against real accounts when this was built: Bluesky's own account (a US West Coast company) came out
at about UTC−6 and Mastodon's (in Germany) at about UTC+2: each within two hours of the truth.

## The same picture on two sites: three fixes

Argus has compared profile pictures by fingerprint since early on (`argus/intel/avatars.py`): the same photo
on two sites is strong evidence of one owner, and groups accounts and raises their score. Three gaps were
closed:

* **Flipped copies match.** Selfies are often flipped left to right by the camera or an app. The flipped
  picture's fingerprint is worked out from the fingerprint itself, so a flipped copy now matches ("the same
  profile picture, flipped"). Tested: 37 of 40 flipped, recompressed and resized copies matched, and none of
  780 pairs of different pictures did.
* **Default pictures that are not plain never match.** Blank and single-colour defaults were already
  ignored, but some defaults are drawings: Gravatar's grey silhouette, X/Twitter's default, Mastodon's
  "missing" picture, Reddit's default Snoos (every colour gives the same fingerprint) and Twitch's. Two
  strangers who both kept one could have been linked. They are now recognised by their address (and not
  even downloaded) and by their fingerprint.
* **Only across sites.** The documentation said pictures were only compared between accounts on different
  sites; the person search did not enforce it. It does now, as the account dossiers already did.
