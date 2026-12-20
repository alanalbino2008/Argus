# SAML single sign-on

Argus has signed people in through an organisation's identity provider since early on, using OpenID Connect (OIDC).
Many organisations, especially those on older identity setups (Active Directory Federation Services, Shibboleth,
PingFederate) or with policies written around it, only offer SAML 2.0. From 1.244.0 Argus speaks SAML too, on its
own or alongside OIDC.

## How a sign-in goes

1. The person clicks **Continue with …** on the sign-in page. Argus sends their browser to the identity provider
   with a short request: "please sign this person in for Argus, and answer at this address". The request carries a
   random id that Argus remembers for ten minutes.
2. The person signs in at the provider as they always do (password, security key, phone approval, whatever the
   organisation requires).
3. The provider sends the browser back to Argus with a signed statement, the *assertion*: who the person is, their
   email and name, the groups they're in, and which request this answers.
4. Argus checks the statement (below), finds or creates the person's account, applies the same role, domain and
   workspace rules as OIDC, asks for the authenticator code if the server requires it, and the person is in.

## What Argus checks

The statement passes through the person's browser, so Argus trusts nothing in it until it has checked:

- **The signature**, against the certificates published in the provider's metadata, never a key the message offers
  itself. Old SHA-1 signatures are refused. Argus reads only the part the signature covers, which defeats the
  best-known attack on SAML (*signature wrapping*: keeping a valid signed part and adding an unsigned one beside it).
- **That it answers a request this server sent**, and that request hasn't been answered before. A captured answer
  can't be replayed, and an answer nobody asked for (an "IdP-initiated" sign-in) is refused.
- **That it's meant for Argus**: the audience is Argus's own entity id and the answer is addressed to Argus's own
  address.
- **That it's current**: within its validity window, with a minute's leeway for clocks.
- **That the browser finishing the sign-in is the one that started it** (over HTTPS), so nobody can sign someone
  else's browser into the attacker's own account.

If the provider says its session ends sooner than Argus's usual session length, the Argus session ends then too.

## Setting it up

1. Set `ARGUS_PUBLIC_URL` (SAML needs a fixed address).
2. At the identity provider, add Argus as an application from its metadata at
   `https://<your Argus>/auth/saml/metadata`, or by hand: the ACS (reply) URL is `https://<your Argus>/auth/saml/acs`
   and the entity id (identifier) is `https://<your Argus>/auth/saml/metadata`.
3. Have the provider send a persistent NameID (or set `ARGUS_SAML_SUBJECT` to an attribute holding a stable id, such
   as Entra's object id), the email, the display name and, for roles, the groups.
4. Give Argus the provider's metadata: `ARGUS_SAML_METADATA_URL` (best: re-read every hour, so certificate rollovers
   just work) or `ARGUS_SAML_METADATA_XML`.
5. Map groups to roles and workspaces with the same settings OIDC uses: `ARGUS_OIDC_ADMIN_GROUPS`,
   `ARGUS_OIDC_ANALYST_GROUPS`, `ARGUS_OIDC_VIEWER_GROUPS`, `ARGUS_OIDC_DEFAULT_ROLE`,
   `ARGUS_OIDC_WORKSPACE_GROUPS`, `ARGUS_OIDC_ALLOWED_DOMAINS`. `ARGUS_SAML_DISPLAY_NAME` labels the button.

Argus finds the email, name and groups under the names Entra ID, ADFS, Okta, Google, Keycloak and Shibboleth use;
`ARGUS_SAML_EMAIL_ATTRIBUTE`, `ARGUS_SAML_NAME_ATTRIBUTE` and `ARGUS_SAML_GROUPS_ATTRIBUTE` name others.

## What isn't supported

- **Encrypted assertions.** The answer already travels over HTTPS; turn assertion encryption off at the provider.
  Argus says so plainly if it receives one.
- **Signed requests and single logout.** Argus's requests aren't signed (most providers don't require it), and
  signing out of Argus ends the Argus session but not the provider's.
- **Sign-ins started at the provider** (from its app dashboard). Start at Argus instead; the provider's tile can
  link to `https://<your Argus>/auth/saml/login`.

The security review is in [docs/security-reviews/244-saml-single-sign-on.md](../security-reviews/244-saml-single-sign-on.md).
