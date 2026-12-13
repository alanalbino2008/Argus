# Aircraft registered to a person

Owning or co-owning an aircraft is on public record in the United States: the FAA publishes its whole civil
aircraft register, with each aircraft's owners and their registered address. From 1.188.0 a new source,
**aircraft_owners**, run from every name, looks the person up in it.

## How it works

- The FAA offers the register as one download (`ReleasableAircraft.zip`, about 60 MB, refreshed daily). Argus
  reads a copy of it rather than searching the FAA's site, so **no name is sent anywhere**.
- Either:
  - set `ARGUS_FAA_REGISTRY_URL` (or the owner console, Data sources → *FAA aircraft register*) to
    `https://registry.faa.gov/database/ReleasableAircraft.zip`: Argus downloads it on first use and again
    when its copy is a week old; or
  - save the file yourself and set `ARGUS_FAA_REGISTRY_FILE` to the zip, or to a folder holding
    `MASTER.txt` (and `ACFTREF.txt`, for the make and model). Use this where the server cannot reach the FAA.
- If neither is set, the source is off. If a refresh fails, the copy already on disk is kept.

## What it finds

Each aircraft registered to someone of that name, as owner or co-owner, becomes a **record to check**:

- the registration mark (N-number), the make, model and year;
- how it is registered: individual, co-owned, or as one of the other owners;
- the registered address (street, town, state, ZIP), so the town can be compared with what is known;
- when the registration was issued and when it expires;
- a link to the FAA's page for that aircraft.

Aircraft in the known town are listed first. Aircraft registered to a company, trust or partnership in the
person's name are not taken for theirs.

## Limits

- Names are shared: each aircraft is a record to check against the address, not a finding.
- Only the United States. The UK's register (G-INFO) and most others search by registration mark, not by
  owner, and offer no download.
- **Ships are not covered**: no public ship register searches by the owner's name (registers such as the UK
  Ship Register and the US Coast Guard's vessel documentation search by vessel name or number).
- The register lists the registered address, which may be a hangar, an agent or an old address.
