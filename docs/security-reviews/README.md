# Security reviews

Each part of Argus 2.0's trust and ecosystem work (Phase 5) gets a security review before it is released: what it
protects, who might attack it and how, what stops them, and which tests prove it. A review is updated when the part
changes.

| Release | Part | Review |
|---|---|---|
| 1.241.0 | Need-to-know access: lawful basis, break-glass, legal hold | [241-need-to-know-access.md](241-need-to-know-access.md) |
| 1.242.0 | Personal-data requests, records of processing, DPIA helper | [242-personal-data-requests.md](242-personal-data-requests.md) |
| 1.243.0 | Field encryption with customer-managed keys (AWS KMS, Google Cloud KMS, Azure Key Vault, Vault Transit) | [243-customer-managed-keys.md](243-customer-managed-keys.md) |
| 1.244.0 | SAML 2.0 single sign-on (signatures, replay, wrapping, login CSRF, XML parsing) | [244-saml-single-sign-on.md](244-saml-single-sign-on.md) |
| 1.245.0 | Plugin SDK: manifests, egress guard, process sandbox, health probes | [245-plugin-sdk.md](245-plugin-sdk.md) |
| 1.246.0 | Elastic channel and two-way Jira/ServiceNow tickets (sync scope, injection, loops) | [246-elastic-and-two-way-tickets.md](246-elastic-and-two-way-tickets.md) |
| 1.247.0 | MISP and OpenCTI connections: lookups, sightings, sending cases to MISP | [247-misp-and-opencti.md](247-misp-and-opencti.md) |
| 1.248.0 | RFC 3161 timestamps on the audit chain; Sigstore signatures and provenance for release files | [248-audit-timestamps-and-signed-releases.md](248-audit-timestamps-and-signed-releases.md) |
| 1.249.0 | API contract: Idempotency-Key replay, ETags and If-Match, deprecation headers, the contract check | [249-api-contract.md](249-api-contract.md) |
| 1.250.0 | TypeScript client: key handling, redirects, retries with idempotency keys, ETag cache, webhook verification, CORS for browser front ends, signed package | [250-typescript-client.md](250-typescript-client.md) |
| 1.251.0 | argus-remote and the generated Python client: key handling, terminal escapes, checked calls, offline webhook checks | [251-remote-cli.md](251-remote-cli.md) |
| 1.252.0 | The 2.0 upgrade check: what it reveals, who can see it, recording v1 use | [252-upgrade-check.md](252-upgrade-check.md) |
| 2.0.0 | Argus 2.0 defaults: features on for everyone, v1 deprecation dates, v2 stable, Helm chart 1.0.0 | [253-argus-2.md](253-argus-2.md) |
| 2.1.0 | The clients on API v2: break-glass in the v2 case list, the target filter, encrypted targets | [254-clients-on-v2.md](254-clients-on-v2.md) |
| 2.1.1 | Person search corrections: other people's addresses, generated pictures, review alerts | [255-person-search-corrections.md](255-person-search-corrections.md) |

How a review is written:

- **Assets**: what must stay confidential, intact or available.
- **Actors**: who uses the part, and who might abuse it (including a careless or compromised insider).
- **Threats**: grouped by STRIDE (spoofing, tampering, repudiation, information disclosure, denial of service,
  elevation of privilege), each with its mitigation and the test that covers it.
- **Residual risk**: what remains, and why it is accepted or how it is handled outside the software.
