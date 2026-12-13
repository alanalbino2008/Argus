# Apps a person publishes

Independent developers usually publish apps under their own legal name: the stores show the developer by
that name, and Google Play, which must show traders' contact details under EU law, lists the email address,
postal address and sometimes phone number the developer gave it. From 1.189.0 a new source,
**app_publishers**, run from every name, looks the person up on both stores. No key is needed.

## What it finds

| | App Store | Google Play |
|---|---|---|
| Apps published under the name | Yes (Apple's public search API) | Yes (the developer page for that exact name) |
| When the first app came out and the last update | Yes | No |
| Bundle identifiers that name a domain (`com.example.app` → `example.com`) | Yes | Yes |
| Contact email, postal address, phone, website | No | Yes, from "About the developer" on up to three apps |

- Each developer is a **record to check**, with the apps, the dates, and any contact details or domains.
  Developers in the known town come first.
- Domains named by bundle identifiers are often the developer's own website (an app called
  `com.janedoeapps.trail` points to `janedoeapps.com`). Generic ones (`com.github.…`) are ignored.
- If Google Play shows a company's name in "About the developer", its contact details are not taken for the
  person's.

## Limits

- Names are shared and a developer name can belong to a company: every developer is a record to check.
- Google Play's developer page only exists for the exact name the developer used.
- Contact details are what the developer gave the store; many are a business address or a mailbox.
- Other stores (Microsoft, Amazon, Samsung, F-Droid) are not searched.
