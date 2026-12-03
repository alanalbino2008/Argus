# Subprocessors

**Version {{version}}.** The service providers **{{company}}** uses to provide Argus, what they do, and what information they receive. We'll update this list, with notice, before adding a provider (see the [Data Processing Agreement](/legal/dpa)).

| Provider | What for | What they receive | Where |
|---|---|---|---|
| {{hosting_provider}} | Hosting Argus, its database and backups | Everything in your account and workspace, encrypted at rest | {{hosting_location}} |
| {{email_provider}} | Sending account emails | Your email address and the email | {{email_location}} |
| Stripe | Payments and invoices | Your email, payment details (entered with Stripe directly) | United States, Ireland |
| Anthropic | The AI analyst (only when you use it) | The case material you choose to send | United States |
| Data sources (for example Companies House, OpenCorporates, CourtListener, Brave Search, TinEye, Shodan) | Lookups and scans you run | The lookup itself: a name, number, domain, address or image | Mostly United Kingdom and United States |

Data sources receive only the lookup itself, from our servers, with nothing that identifies you or your workspace.
