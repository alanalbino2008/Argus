# Subdomains when crt.sh is down

The subdomain finder used to ask crt.sh for the names on a domain's certificates, and HackerTarget for passive
DNS. crt.sh is free and has no key, but it is often slow or down. When it was, the scan simply had no certificate
names, and nothing said so beyond a failed source in the run report. 1.222.0 closes that gap. It is the last
part of Argus 2.0's Phase 2, which aims for crt.sh outages that leave no gaps.

## Three sources instead of one

1. **crt.sh first**, as before: it reads the most logs.
2. **Cert Spotter when crt.sh fails.** SSLMate's Cert Spotter searches its own copy of the CT logs. The passive DNS
   module already asked it on every domain scan, so the two modules now share one answer: Cert Spotter is asked at
   most once per scan and domain, whichever module asks first.
3. **What the workspace already saw.** The workspace's DNS history ([210](210-dns-history.md)) keeps the names
   its scans resolved. Names under the domain are added from there: they cost nothing and don't depend on anyone
   else's service.

Each subdomain now says which sources reported it (`discovery_sources`, for example `["crt.sh", "dns_history"]`).
The most-confirmed names come first when a domain has more than the 40 a scan keeps.

## Cert Spotter's terms

SSLMate allows "a limited number of unauthenticated queries per hour, for personal or evaluation purposes" and
asks production users to sign up and authenticate. A free plan exists: 10 whole-domain searches an hour.
- Set **Cert Spotter API key** in the owner console (Data sources), or `ARGUS_CERTSPOTTER_API_KEY`. Every request
  then carries it, from passive DNS, the subdomain finder and brand watch.
- After a "rate limited" answer, Argus leaves Cert Spotter alone for the time its `Retry-After` gives, or for 15
  minutes, instead of every scan asking again.

## Need-to-know

The DNS history is per workspace, and a scan acts for no one person, so it leaves out answers seen only by scans
in a restricted case. The exception is a scan's own answers. Another workspace's history is never read.

## Other changes

- The subdomain finder no longer sends a User-Agent that imitates a browser. It uses Argus's own, like every
  other module.
- Cost per search ([216](216-cost-per-search.md)) counts these lookups too:
  - `crtsh` and `certspotter` as live lookups;
  - `dns_history` as a local one.

## Files

- `argus/collect/ct_search.py`: crt.sh, Cert Spotter (shared per scan, key, pause after a rate limit), the DNS
  history.
- `argus/collect/resolver.py`, `argus/collect/dns_history.py` (`names_under`), `argus/knowledge/access.py`
  (`restricted_scans`).
- `argus/modules/infrastructure/subdomain_finder.py`, `argus/modules/discovery/passive_dns.py`.
- `argus/core/costs.py`: answers shared within a scan.
- Tests: `tests/test_subdomains_without_crtsh.py`.
