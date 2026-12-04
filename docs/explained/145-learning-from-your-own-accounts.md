# 145. Learning from the person's own accounts

When you add someone's profiles as known details, Argus searches from them: their handle on other
networks, the picture, the links. Before 1.146.0, what those profiles showed themselves was never offered
to you. A search returns the profile you gave too, but it isn't a new candidate (it's already known), so
it was set aside, with its town, employer, schools and links.

Now Argus treats it like an account you confirmed: what it shows that isn't known yet is offered as
suggestions to tick, marked *your known account*. Nothing is added until you tick it, and a suggestion you
dismiss stays dismissed.

## LinkedIn

LinkedIn shows Argus a sign-in page, so reading a LinkedIn profile needs one of:

* **SocialFetch** (Settings → Your API keys, or the owner console's Data sources): the whole public
  profile, with current and past jobs and education;
* **a web search key** (Brave, the same one the name and username searches use): what the search engine's
  result for that exact profile shows, usually the headline, current employer, education and location
  (see [109](109-profiles-behind-sign-in-walls.md)).

With neither, a LinkedIn profile is still used for its handle, but nothing on it can be read.
