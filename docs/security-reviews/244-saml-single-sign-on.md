# Security review: SAML 2.0 single sign-on (1.244.0)

Scope: signing people in with a SAML 2.0 identity provider (Web Browser SSO profile, started by Argus, request by
HTTP-Redirect, answer by HTTP-POST), alongside OIDC. Code: `argus/security/saml.py` (metadata, request, response
verification), `argus/api/saml_routes.py` (`/auth/saml/login`, `/auth/saml/acs`, `/auth/saml/metadata`),
`argus/api/auth_routes.py` (`complete_sign_in`, shared with OIDC), preflight checks in `argus/core/preflight.py`.
New dependency: signxml 5.4.0 (XML signatures) with lxml. Tests: `tests/test_saml.py`.

## Assets

- **Accounts and sessions**: a forged or misread assertion is a sign-in as anyone, including an administrator.
- **Roles and workspace memberships**, which follow the provider's groups.
- **The trust anchor**: the provider's signing certificates, from its metadata.
- **Availability of sign-in** for the whole organisation.

## Actors

- An **outside attacker** who can send any POST to the ACS URL and may hold captured answers or their own valid
  account at the same provider.
- A **user of the provider** who wants a higher role or someone else's account.
- Someone on the **network path** to the provider's metadata.
- A **misconfigured provider** (unsigned answers, transient ids, SHA-1).

## Threats and mitigations

| STRIDE | Threat | Mitigation | Test |
|---|---|---|---|
| Spoofing | Forged assertion (no signature, or signed by another key) | Signatures checked with signxml against the metadata's certificates only (`x509_cert`), never the key in the message; X.509 required | `test_unsigned_and_wrongly_signed_answers_are_refused` |
| Spoofing | Signature wrapping: a signed assertion kept for the check, an unsigned one read | Only `signed_xml` (the element the signature covers) is read; the signature must be a direct child of the response or of its single assertion; exactly one assertion; a second one, or one moved into extensions or inside the signature, is refused | `test_signature_wrapping_never_reads_the_unsigned_copy` |
| Spoofing | Comment truncation (`admin@x<!---->.evil`) read as `admin@x` | Values come from the canonical signed form, where comments are gone and text whole; values with child elements are refused | `test_comments_cannot_cut_a_value_short` |
| Spoofing | Replayed or unsolicited answer (IdP-initiated, or captured) | `InResponseTo` must equal the id of a request this server sent, stored hashed with its RelayState for 10 minutes and consumed on first use | `test_each_sign_in_answers_once`, `test_assertion_checks` |
| Spoofing | Answer meant for another service, or another URL | Audience must equal Argus's entity id (every AudienceRestriction); bearer confirmation's Recipient and the response's Destination must equal the ACS URL; issuer must equal the provider's entity id | `test_assertion_checks` |
| Spoofing | Login CSRF: the attacker's valid answer posted into a victim's browser | Over HTTPS a `SameSite=None; Secure; HttpOnly` cookie, path `/auth/saml`, binds the RelayState to the browser that started; a mismatch is refused | `test_the_browser_that_started_must_finish_over_https` |
| Spoofing | Same NameID at OIDC and SAML, or a local account, taken over | SAML users are keyed by issuer `saml:<entity id>` and NameID; transient NameIDs are refused (they'd create a new account each time); only never-signed-in SCIM records link by email, as for OIDC | `test_assertion_checks`, `test_sign_in_through_the_web_app` |
| Tampering | Altered attributes (email, groups) after signing | Digest mismatch fails verification | `test_changing_a_signed_assertion_breaks_it` |
| Tampering | Weak algorithms | SHA-1 signature and digest methods refused (signxml defaults) | `test_sha1_signatures_are_refused` |
| Tampering | Metadata swapped in transit, so the attacker's certificate is trusted | Metadata URL must be HTTPS (preflight error otherwise); the provider's sign-in URL must be HTTPS | `test_preflight_refuses_unsafe_saml_settings`, `test_metadata_is_read_strictly` |
| Tampering | Host header steering the entity id and ACS URL | Preflight requires `ARGUS_PUBLIC_URL` with SAML in production | `test_preflight_refuses_unsafe_saml_settings` |
| Repudiation | Disputed sign-ins | `auth.login` / `auth.first_factor` with `method: saml`; every refusal is `auth.sso_failed` with the reason and method | `test_refusals_are_explained_and_audited` |
| Information disclosure | XML external entities reading files or reaching internal hosts | DTDs and entities refused before parsing; parser has `resolve_entities=False`, `no_network=True`, no DTD loading | `test_dtds_and_entities_are_refused` |
| Information disclosure | Error details reaching the browser | The browser gets a code (`/?sso_error=…`); details go to the audit log only | `test_refusals_are_explained_and_audited` |
| Denial of service | Billion laughs, huge answers or metadata | No DTDs; 256 KiB answer and 1 MiB metadata limits; form field length limit; the shared sign-in rate limit (30 a minute per address) on both login and ACS | `test_dtds_and_entities_are_refused` |
| Denial of service | Bad signatures forcing metadata re-reads | A signature failure re-reads the metadata at most once a minute | `test_certificate_rollover_rereads_the_metadata` |
| Denial of service | A certificate rollover locking everyone out | Every signing certificate in the metadata is tried; the URL is re-read hourly and on an unknown signature | `test_certificate_rollover_rereads_the_metadata` |
| Elevation of privilege | Groups from an unverified source | Roles come only from attributes inside the signed assertion, through the same mapping as OIDC (`ARGUS_OIDC_*_GROUPS`, admin emails, default role or refusal) | `test_sign_in_through_the_web_app`, `test_groups_map_to_workspaces` |
| Elevation of privilege | Skipping Argus's own second factor | The SAML sign-in is the first factor, as with OIDC; `mfa_for_single_sign_on` still asks for the authenticator | `test_the_authenticator_step_still_follows` |
| Elevation of privilege | A session outliving the provider's | `SessionNotOnOrAfter` caps the session; one already past is refused | `test_the_provider_can_end_the_session_sooner`, `test_assertion_checks` |

## Dependency

signxml is the XML-DSig implementation most Python SAML stacks rely on; 5.4.0 is the newest release more than two
weeks old and has no known vulnerabilities (OSV). It is pinned exactly in `pyproject.toml` and hash-locked in
`requirements.lock` with lxml 6.2.1. Argus uses only its verifier, always with an explicit certificate, a fixed
signature location and one expected reference. Upgrades are deliberate.

## Residual risk

- **Metadata isn't signature-checked.** Argus trusts the metadata it reads over HTTPS (or that the operator pasted).
  Whoever controls the provider's metadata URL controls who can sign in, as with OIDC's discovery document.
- **No encrypted assertions.** The assertion is readable in the user's own browser (their own identity) and travels
  over HTTPS; encryption at the provider must be off. Argus refuses encrypted ones with a clear message.
- **Requests aren't signed; no single logout.** An attacker could send a victim to the provider with a request that
  names Argus; the answer still comes back to Argus's own ACS URL and is bound to the stored request and browser.
  Signing out of Argus doesn't end the provider's session.
- **Over plain HTTP (development only)** the browser-binding cookie isn't set, so login CSRF protection rests on the
  one-time RelayState alone. Production requires HTTPS.
- **Expired provider certificates are refused** (signxml checks validity dates). Some providers keep using a
  certificate past its date; the refusal names the cause, and the fix is at the provider.
- **The email the provider asserts is trusted as verified.** The provider is the organisation's own directory, set up
  by the operator; `ARGUS_OIDC_ALLOWED_DOMAINS` limits which domains may sign in.
