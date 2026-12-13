# Podcasts a person hosts, and Flickr profiles

## Podcasts

People who host a podcast publish their name as its author, and the show's feed often carries the owner's
own email address (`<itunes:owner>`: directories use it to confirm who owns the show) and its website. From
1.190.0 a new source, **podcasts**, run from every name, looks the person up in Apple's podcast directory
(its public search API, free, no key), then reads the start of up to three shows' feeds.

Each show is a **record to check**, with:
- the show, its co-hosts, number of episodes, genre and latest episode date;
- the show's website and language, from the feed;
- the feed owner's email address, only when the feed's owner is the person by name (a network's or a
  company's address is not taken for theirs).

Only the start of each feed is read (64 KB, before the episodes), and feeds are parsed with entity
definitions refused.

## Flickr profiles

Flickr accounts were already found from usernames. From 1.190.0 the profile is also read, like GitLab,
Reddit or Bluesky profiles: the real name, current city and hometown, occupation, the year the account was
opened, the website, and the Instagram, Facebook, Twitter, Tumblr or Pinterest accounts it links to. These
become findings as with any profile: the name, the place, the website as a domain, linked accounts to check.

## Limits

- Names are shared: each show is a record to check.
- Only Apple's directory is searched (most shows are listed there). Shows that hide the owner email, or
  list a network's, give no address.
- A Flickr profile shows only what its owner chose to fill in. Photos and their locations are not read.
