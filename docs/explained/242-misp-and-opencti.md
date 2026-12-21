# MISP and OpenCTI: asking your threat-intelligence platform, and telling it

Many teams keep what they know about threats in MISP or OpenCTI: which domains served a phishing kit, which IP
addresses a group used, how much they trust each indicator. Until 1.247.0 Argus could only hand those platforms a
file (the STIX export) or a feed for them to pull (TAXII). Now a workspace can connect them, and a case can ask them
directly.

## Connecting

Add a destination of type **MISP** or **OpenCTI** (Monitoring → Notifications → Add destination). Unlike the other
destinations they never receive alerts or reports; they are connections a case uses.

- **MISP**: the address and an automation key. Choose who events sent from Argus are shared with (your
  organisation only, by default), and whether Argus should **report sightings back**.
- **OpenCTI**: the address and an API token with read access.

**Check connection** asks the platform for its version, so you know the key works.

## In a case

The case overview gains a **Threat intelligence** card.

**Look up** takes the case's indicators (domains, host names, IP addresses, URLs, email addresses, AS numbers,
CVEs and certificate fingerprints) and asks each connection what it knows about them. For each one it knows, the
card shows where it came from (the MISP event, or the OpenCTI observable and who created it), its tags and score,
with a link to open it in the platform. The entity is also tagged `misp` or `opencti` in Argus. Tags apply
across the workspace, so you can write `tag:misp` in a query or a hunt; and, like every tagged entity, it appears
in the workspace's TAXII feed (the *tagged* collection).

Argus only counts a hit when the platform's value is exactly the one it asked about. MISP treats `%` as a
wildcard and OpenCTI's search is free text, so both can answer with near misses; those are dropped.

**Report sightings back** (MISP): when a case finds something MISP already holds, MISP gets one sighting of that
attribute from source *Argus*. Sightings are how a MISP community learns an indicator is still live. Each case
reports each attribute once, however often you look up.

**Send to MISP** turns the case's indicators into one MISP event, so analysts working in MISP can take them
further. It is deliberately cautious:

- it is **never published**: someone in MISP reviews it and publishes it;
- it is tagged **TLP:AMBER** and shared only as the connection says;
- `to_ids` is **off** on every attribute: OSINT findings are context, not detection rules, until a person decides
  otherwise;
- sending the same case again **adds** what is new instead of making a second event.

OpenCTI already ingests TAXII feeds, so cases reach OpenCTI through Argus's TAXII 2.1 feed.

## Who can do what

Viewers see what the platforms said. Looking up and sending need an analyst. Both are written to the audit log
(`investigation.intel_lookup`, and `investigation.export` with format `misp`).

## Data protection

Looking up sends the case's indicator values to your own platform, and sending copies them into it. Email
addresses can identify people. Use a platform your organisation controls, keep sharing at *your organisation only*
unless you mean to share, and bear in mind that what you send stays in MISP after Argus forgets it. In Argus, what
the platforms said is encrypted like the rest of the case, and it is deleted with the scan, with the connection,
or when a personal-data erasure removes the entity.

The security review is `docs/security-reviews/247-misp-and-opencti.md`.
