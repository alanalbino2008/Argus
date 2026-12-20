"""SAML 2.0 single sign-on: the Web Browser SSO profile, started by Argus (service provider).

Works alongside OpenID Connect (argus.security.oidc) with any SAML 2.0 identity provider: Microsoft Entra ID,
Okta, ADFS, Google Workspace, PingFederate, Shibboleth, Keycloak... The request goes out with the HTTP-Redirect
binding, and the answer comes back to ``/auth/saml/acs`` with HTTP-POST.

Security properties
-------------------
* **Only answers to our own requests.** Every response must carry ``InResponseTo`` equal to the random id of a
  request this server sent and has not yet seen answered (stored hashed for 10 minutes and consumed once), so a
  captured response can't be replayed and an unrequested one (IdP-initiated) is refused.
* **Signatures checked with signxml** against the certificates in the provider's metadata, never against a key
  the message itself carries. SHA-1 is refused. Everything Argus reads comes from the element the signature
  covers (``signed_xml``), never from the document around it, which defeats signature-wrapping attacks; exactly
  one assertion is accepted, and encrypted assertions are refused with a clear message.
* **Strict assertion checks:** issuer equal to the provider's entity id, audience equal to ours, a bearer
  confirmation for our ACS URL that hasn't expired, NotBefore/NotOnOrAfter with 60 s leeway, an AuthnStatement,
  and the session limit the provider sets.
* **Safe XML:** no DTDs, entities or network access while parsing, a size limit, and values that contain comments
  or child elements are refused, so ``alice@example.com<!---->.evil.example`` can't be read as half of itself.
* **Login CSRF:** over HTTPS the browser that started the sign-in must finish it (a short-lived cookie bound to
  RelayState), so nobody can sign a victim's browser into the attacker's account.
"""

from __future__ import annotations

import asyncio
import base64
import re
import secrets
import time
import zlib
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import urlencode, urlsplit

import aiohttp
from cryptography import x509
from lxml import etree
from signxml import InvalidCertificate, InvalidInput, InvalidSignature, SignatureConfiguration, XMLVerifier

from argus.core.settings import Settings

PROTOCOL = "urn:oasis:names:tc:SAML:2.0:protocol"
ASSERTION = "urn:oasis:names:tc:SAML:2.0:assertion"
METADATA = "urn:oasis:names:tc:SAML:2.0:metadata"
DSIG = "http://www.w3.org/2000/09/xmldsig#"
NS = {"samlp": PROTOCOL, "saml": ASSERTION, "md": METADATA, "ds": DSIG}
REDIRECT_BINDING = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect"
POST_BINDING = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"
SUCCESS = "urn:oasis:names:tc:SAML:2.0:status:Success"
BEARER = "urn:oasis:names:tc:SAML:2.0:cm:bearer"
TRANSIENT = "urn:oasis:names:tc:SAML:2.0:nameid-format:transient"
PERSISTENT = "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent"

LEEWAY = timedelta(seconds=60)
METADATA_TTL = 3600.0
REFETCH_MIN_INTERVAL = 60.0  # a signature from an unknown certificate re-reads the metadata at most this often
MAX_RESPONSE_BYTES = 256 * 1024
MAX_METADATA_BYTES = 1024 * 1024

# Where the common providers put each fact, tried in order unless ARGUS_SAML_*_ATTRIBUTE names one.
EMAIL_ATTRIBUTES = (
    "email",
    "mail",
    "emailaddress",
    "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress",  # Entra ID, ADFS
    "urn:oid:0.9.2342.19200300.100.1.3",  # mail (eduPerson, Shibboleth, Keycloak)
    "User.email",
)
NAME_ATTRIBUTES = (
    "displayName",
    "name",
    "http://schemas.microsoft.com/identity/claims/displayname",
    "urn:oid:2.16.840.1.113730.3.1.241",  # displayName
    "cn",
)
GROUP_ATTRIBUTES = (
    "groups",
    "memberOf",
    "http://schemas.microsoft.com/ws/2008/06/identity/claims/groups",
    "http://schemas.microsoft.com/ws/2008/06/identity/claims/role",
    "urn:oid:1.3.6.1.4.1.5923.1.5.1.1",  # isMemberOf
    "Role",
)
DOCTYPE = re.compile(rb"<!DOCTYPE|<!ENTITY", re.IGNORECASE)


class SamlError(Exception):
    """A sign-in that must be refused. ``code`` is safe to show to the user."""

    def __init__(self, code: str, detail: str = ""):
        super().__init__(detail or code)
        self.code = code


# ---------------------------------------------------------------------------- XML helpers
def _secure_endpoint(url: str) -> bool:
    parts = urlsplit(url)
    if parts.scheme == "https":
        return bool(parts.hostname)
    return parts.scheme == "http" and parts.hostname in {"localhost", "127.0.0.1", "::1"}


def parse_xml(data: bytes, limit: int) -> etree._Element:
    """Parse untrusted XML: no DTD, no entities, no network, bounded size."""
    if len(data) > limit:
        raise SamlError("malformed", "the message is too large")
    if DOCTYPE.search(data):
        raise SamlError("malformed", "DTDs and entities are not accepted")
    parser = etree.XMLParser(resolve_entities=False, no_network=True, load_dtd=False, huge_tree=False)
    try:
        root = etree.fromstring(data, parser=parser)
    except etree.XMLSyntaxError as exc:
        raise SamlError("malformed", f"not well-formed XML: {exc}") from None
    if root.getroottree().docinfo.internalDTD is not None:
        raise SamlError("malformed", "DTDs are not accepted")
    return root


def _text(el: etree._Element | None, what: str, required: bool = True) -> str | None:
    """An element's text, refusing comments, processing instructions or child elements inside it."""
    if el is None:
        if required:
            raise SamlError("invalid_assertion", f"{what} is missing")
        return None
    if len(el):  # lxml counts comments and PIs as children too
        raise SamlError("invalid_assertion", f"{what} has nested content")
    return (el.text or "").strip()


def _instant(value: str | None, what: str) -> datetime | None:
    if not value:
        return None
    try:
        moment = datetime.fromisoformat(value.strip())
    except ValueError:
        raise SamlError("invalid_assertion", f"{what} is not a date and time") from None
    return moment if moment.tzinfo else moment.replace(tzinfo=UTC)


def _now() -> datetime:
    return datetime.now(UTC)


def _iso(moment: datetime) -> str:
    return moment.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


# ---------------------------------------------------------------------------- identity provider metadata
@dataclass(frozen=True)
class IdpMetadata:
    entity_id: str
    sso_url: str
    certificates: tuple[x509.Certificate, ...]


def parse_metadata(data: bytes) -> IdpMetadata:
    """The identity provider's entity id, its HTTP-Redirect sign-in URL and its signing certificates."""
    root = parse_xml(data, MAX_METADATA_BYTES)
    if root.tag == f"{{{METADATA}}}EntitiesDescriptor":
        entities = [
            e for e in root.iter(f"{{{METADATA}}}EntityDescriptor") if e.find("md:IDPSSODescriptor", NS) is not None
        ]
        if len(entities) != 1:
            raise SamlError("metadata", "the metadata must describe exactly one identity provider")
        root = entities[0]
    if root.tag != f"{{{METADATA}}}EntityDescriptor":
        raise SamlError("metadata", "not SAML metadata (no EntityDescriptor)")
    entity_id = (root.get("entityID") or "").strip()
    idp = root.find("md:IDPSSODescriptor", NS)
    if not entity_id or idp is None:
        raise SamlError("metadata", "no identity provider (IDPSSODescriptor) in the metadata")
    sso_url = next(
        (
            (s.get("Location") or "").strip()
            for s in idp.findall("md:SingleSignOnService", NS)
            if s.get("Binding") == REDIRECT_BINDING
        ),
        "",
    )
    if not sso_url:
        raise SamlError("metadata", "the provider offers no HTTP-Redirect sign-in (SingleSignOnService)")
    if not _secure_endpoint(sso_url):
        raise SamlError("metadata", "the provider's sign-in URL must use HTTPS")
    certs: list[x509.Certificate] = []
    for key in idp.findall("md:KeyDescriptor", NS):
        if key.get("use") not in (None, "signing"):
            continue
        for node in key.findall("ds:KeyInfo/ds:X509Data/ds:X509Certificate", NS):
            der = re.sub(r"\s+", "", node.text or "")
            try:
                certs.append(x509.load_der_x509_certificate(base64.b64decode(der, validate=True)))
            except ValueError:
                raise SamlError("metadata", "a signing certificate in the metadata can't be read") from None
    if not certs:
        raise SamlError("metadata", "the metadata names no signing certificate")
    return IdpMetadata(entity_id=entity_id, sso_url=sso_url, certificates=tuple(certs))


async def _http_get(url: str) -> bytes:
    timeout = aiohttp.ClientTimeout(total=10)
    async with aiohttp.ClientSession(timeout=timeout, trust_env=True) as s, s.get(url) as resp:
        if resp.status != 200:
            raise SamlError("provider_unreachable", f"metadata request returned HTTP {resp.status}")
        data = await resp.content.read(MAX_METADATA_BYTES + 1)
        if len(data) > MAX_METADATA_BYTES:
            raise SamlError("metadata", "the metadata is too large")
        return data


# ---------------------------------------------------------------------------- the verified sign-in
@dataclass
class SamlIdentity:
    issuer: str  # the provider's entity id
    subject: str  # NameID, or the configured attribute
    name_id_format: str | None
    attributes: dict[str, list[str]] = field(default_factory=dict)
    session_not_on_or_after: datetime | None = None

    def first(self, names: tuple[str, ...]) -> str | None:
        for name in names:
            for value in self.attributes.get(name, []):
                if value:
                    return value
        return None

    def every(self, names: tuple[str, ...]) -> list[str]:
        for name in names:
            if self.attributes.get(name):
                return [v for v in self.attributes[name] if v]
        return []


def claims_from(identity: SamlIdentity, settings: Settings) -> dict[str, Any]:
    """The same shape as OIDC claims, so one policy (domains, roles, workspaces) serves both."""
    pick = lambda configured, defaults: (configured,) if configured else defaults  # noqa: E731
    email = identity.first(pick(settings.saml_email_attribute, EMAIL_ATTRIBUTES))
    if email is None and identity.name_id_format == "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress":
        email = identity.subject
    return {
        "sub": identity.subject,
        "email": email,
        # The provider is the organisation's own directory, configured by the operator: the address it asserts
        # is the address it holds (SAML has no email_verified).
        "email_verified": bool(email),
        "name": identity.first(pick(settings.saml_name_attribute, NAME_ATTRIBUTES)),
        settings.oidc_role_claim: identity.every(pick(settings.saml_groups_attribute, GROUP_ATTRIBUTES)),
    }


class SamlProvider:
    """One identity provider, from its metadata (a URL Argus re-reads hourly, or the XML itself)."""

    def __init__(self, settings: Settings, fetch: Any = None):
        self.settings = settings
        self._fetch = fetch or _http_get
        self._metadata: IdpMetadata | None = None
        self._loaded_at = 0.0
        self._lock = asyncio.Lock()

    @property
    def display_name(self) -> str:
        return self.settings.saml_display_name

    def sp_entity_id(self, base_url: str) -> str:
        return self.settings.saml_entity_id or f"{base_url}/auth/saml/metadata"

    async def metadata(self, refresh: bool = False) -> IdpMetadata:
        async with self._lock:
            age = time.monotonic() - self._loaded_at
            stale = self._metadata is None or (self.settings.saml_metadata_url and age > METADATA_TTL)
            if refresh and self.settings.saml_metadata_url and age > REFETCH_MIN_INTERVAL:
                stale = True
            if stale:
                if self.settings.saml_metadata_url:
                    data = await self._fetch(self.settings.saml_metadata_url)
                else:
                    data = (self.settings.saml_metadata_xml or "").encode()
                self._metadata = parse_metadata(data)
                self._loaded_at = time.monotonic()
            if self._metadata is None:  # unreachable: loaded above
                raise SamlError("metadata", "no metadata")
            return self._metadata

    # ------------------------------------------------------------------ the request
    @staticmethod
    def new_request_id() -> str:
        return "_" + secrets.token_hex(20)  # an xs:ID must not start with a digit

    async def login_url(self, request_id: str, relay_state: str, acs_url: str, sp_entity_id: str) -> str:
        meta = await self.metadata()
        req = etree.Element(
            f"{{{PROTOCOL}}}AuthnRequest",
            nsmap={"samlp": PROTOCOL, "saml": ASSERTION},
            ID=request_id,
            Version="2.0",
            IssueInstant=_iso(_now()),
            Destination=meta.sso_url,
            AssertionConsumerServiceURL=acs_url,
            ProtocolBinding=POST_BINDING,
        )
        etree.SubElement(req, f"{{{ASSERTION}}}Issuer").text = sp_entity_id
        etree.SubElement(req, f"{{{PROTOCOL}}}NameIDPolicy", AllowCreate="true")
        packed = zlib.compressobj(9, zlib.DEFLATED, -15)  # raw DEFLATE, as the redirect binding requires
        body = packed.compress(etree.tostring(req)) + packed.flush()
        query = urlencode({"SAMLRequest": base64.b64encode(body).decode(), "RelayState": relay_state})
        return f"{meta.sso_url}{'&' if '?' in meta.sso_url else '?'}{query}"

    # ------------------------------------------------------------------ the response
    async def verify(self, saml_response: str, request_id: str, acs_url: str, sp_entity_id: str) -> SamlIdentity:
        """Check a SAMLResponse (as posted) and return who signed in. Raises SamlError."""
        try:
            raw = base64.b64decode(re.sub(r"\s+", "", saml_response), validate=True)
        except ValueError:
            raise SamlError("malformed", "SAMLResponse is not base64") from None
        root = parse_xml(raw, MAX_RESPONSE_BYTES)
        if root.tag != f"{{{PROTOCOL}}}Response":
            raise SamlError("malformed", "not a SAML Response")
        status = root.find("samlp:Status/samlp:StatusCode", NS)
        if status is None or status.get("Value") != SUCCESS:
            code = status.get("Value", "") if status is not None else ""
            inner = status.find("samlp:StatusCode", NS) if status is not None else None
            detail = f"{code} {inner.get('Value', '') if inner is not None else ''}".strip()
            raise SamlError("provider_denied", f"the identity provider refused the sign-in ({detail or 'no status'})")
        if root.find("saml:EncryptedAssertion", NS) is not None:
            raise SamlError("encrypted_assertion", "encrypted assertions aren't supported: turn encryption off at "
                            "the provider (the response travels over HTTPS)")  # fmt: skip
        meta = await self.metadata()
        try:
            signed = self._verified(root, raw, meta)
        except SamlError as exc:
            if exc.code != "bad_signature" or not self.settings.saml_metadata_url:
                raise
            meta = await self.metadata(refresh=True)  # the provider may have rolled its certificate over
            signed = self._verified(root, raw, meta)
        if signed.tag == f"{{{PROTOCOL}}}Response":
            if (signed.get("Destination") or acs_url) != acs_url:
                raise SamlError("invalid_assertion", "the response is addressed to another URL")
            if (signed.get("InResponseTo") or request_id) != request_id:
                raise SamlError("expired", "the response answers another sign-in")
            assertions = signed.findall("saml:Assertion", NS)
            if len(assertions) != 1:
                raise SamlError("invalid_assertion", "expected exactly one assertion")
            assertion = assertions[0]
        elif signed.tag == f"{{{ASSERTION}}}Assertion":
            assertion = signed
        else:
            raise SamlError("bad_signature", "the signature covers neither the response nor the assertion")
        return self._check_assertion(assertion, meta, request_id, acs_url, sp_entity_id)

    def _verified(self, root: etree._Element, raw: bytes, meta: IdpMetadata) -> etree._Element:
        """The element the provider's signature covers: the whole response, or else its one assertion."""
        if root.find("ds:Signature", NS) is not None:
            target = raw
        else:
            assertions = root.findall("saml:Assertion", NS)
            if len(assertions) != 1:
                raise SamlError("invalid_assertion", "expected exactly one assertion")
            if assertions[0].find("ds:Signature", NS) is None:
                raise SamlError("bad_signature", "neither the response nor the assertion is signed")
            target = etree.tostring(assertions[0])
        config = SignatureConfiguration(location="./", expect_references=1)
        problem = "no certificate in the metadata verifies the signature"
        for cert in meta.certificates:
            try:
                result = XMLVerifier().verify(target, x509_cert=cert, expect_config=config)
            except InvalidCertificate as exc:
                problem = f"the provider's certificate can't be used: {exc}"
                continue
            except (InvalidSignature, InvalidInput) as exc:
                problem = f"bad signature: {exc}"
                continue
            except (etree.LxmlError, ValueError, TypeError) as exc:  # e.g. a Signature that breaks the schema
                problem = f"bad signature: {type(exc).__name__}: {exc}"
                continue
            signed = result.signed_xml if not isinstance(result, list) else None
            if signed is None:
                raise SamlError("bad_signature", "expected one signed reference")
            return signed
        raise SamlError("bad_signature", problem[:300])

    def _check_assertion(
        self, a: etree._Element, meta: IdpMetadata, request_id: str, acs_url: str, sp_entity_id: str
    ) -> SamlIdentity:
        now = _now()
        if a.get("Version") != "2.0":
            raise SamlError("invalid_assertion", "not a SAML 2.0 assertion")
        if _text(a.find("saml:Issuer", NS), "Issuer") != meta.entity_id:
            raise SamlError("invalid_assertion", "the assertion comes from another issuer")
        subject = a.find("saml:Subject", NS)
        if subject is None:
            raise SamlError("invalid_assertion", "Subject is missing")
        name_id = subject.find("saml:NameID", NS)
        name_value = _text(name_id, "NameID", required=False)
        name_format = name_id.get("Format") if name_id is not None else None

        confirmed = False
        for conf in subject.findall("saml:SubjectConfirmation", NS):
            data = conf.find("saml:SubjectConfirmationData", NS)
            if conf.get("Method") != BEARER or data is None:
                continue
            not_after = _instant(data.get("NotOnOrAfter"), "SubjectConfirmationData NotOnOrAfter")
            not_before = _instant(data.get("NotBefore"), "SubjectConfirmationData NotBefore")
            if (
                data.get("Recipient") == acs_url
                and data.get("InResponseTo") == request_id
                and not_after is not None
                and now < not_after + LEEWAY
                and (not_before is None or not_before - LEEWAY <= now)
            ):
                confirmed = True
                break
        if not confirmed:
            raise SamlError("invalid_assertion", "no bearer confirmation for this sign-in, this URL and this time "
                            "(check the ACS URL and the server clocks)")  # fmt: skip

        conditions = a.find("saml:Conditions", NS)
        if conditions is None:
            raise SamlError("invalid_assertion", "Conditions are missing")
        not_before = _instant(conditions.get("NotBefore"), "Conditions NotBefore")
        not_after = _instant(conditions.get("NotOnOrAfter"), "Conditions NotOnOrAfter")
        if not_before is not None and now < not_before - LEEWAY:
            raise SamlError("invalid_assertion", "the assertion isn't valid yet (check the server clocks)")
        if not_after is not None and now >= not_after + LEEWAY:
            raise SamlError("expired", "the assertion has expired")
        restrictions = conditions.findall("saml:AudienceRestriction", NS)
        if not restrictions:
            raise SamlError("invalid_assertion", "the assertion names no audience")
        for restriction in restrictions:
            audiences = {_text(x, "Audience") for x in restriction.findall("saml:Audience", NS)}
            if sp_entity_id not in audiences:
                raise SamlError("invalid_assertion", f"the assertion is for another service, not {sp_entity_id}")

        authn = a.find("saml:AuthnStatement", NS)
        if authn is None:
            raise SamlError("invalid_assertion", "AuthnStatement is missing")
        session_end = _instant(authn.get("SessionNotOnOrAfter"), "SessionNotOnOrAfter")
        if session_end is not None and session_end <= now:
            raise SamlError("expired", "the provider's session has already ended")

        attributes: dict[str, list[str]] = {}
        for attr in a.findall("saml:AttributeStatement/saml:Attribute", NS):
            name = attr.get("Name") or ""
            values = []
            for value in attr.findall("saml:AttributeValue", NS):
                if len(value):  # structured values (and anything with comments) aren't used
                    continue
                values.append((value.text or "").strip())
            if name:
                attributes.setdefault(name, []).extend(values)
            friendly = attr.get("FriendlyName")
            if friendly and friendly != name:
                attributes.setdefault(friendly, []).extend(values)

        source = self.settings.saml_subject
        if source == "nameid":
            if not name_value:
                raise SamlError("invalid_assertion", "the assertion has no NameID")
            if name_format == TRANSIENT:
                raise SamlError("transient_nameid", "the provider sends a NameID that changes at every sign-in: "
                                "send a persistent one, or set ARGUS_SAML_SUBJECT to an attribute")  # fmt: skip
            subject_value = name_value
        else:
            subject_value = next((v for v in attributes.get(source, []) if v), "")
            if not subject_value:
                raise SamlError("invalid_assertion", f"the assertion has no {source} attribute")
        if len(subject_value) > 255:
            raise SamlError("invalid_assertion", "the user's id is longer than 255 characters")
        return SamlIdentity(
            issuer=meta.entity_id,
            subject=subject_value,
            name_id_format=name_format,
            attributes=attributes,
            session_not_on_or_after=session_end,
        )


def sp_metadata(entity_id: str, acs_url: str) -> bytes:
    """Argus's own metadata, for the identity provider's administrator to upload."""
    root = etree.Element(f"{{{METADATA}}}EntityDescriptor", nsmap={"md": METADATA}, entityID=entity_id)
    sp = etree.SubElement(
        root,
        f"{{{METADATA}}}SPSSODescriptor",
        AuthnRequestsSigned="false",
        WantAssertionsSigned="true",
        protocolSupportEnumeration=PROTOCOL,
    )
    etree.SubElement(sp, f"{{{METADATA}}}NameIDFormat").text = PERSISTENT
    etree.SubElement(
        sp, f"{{{METADATA}}}AssertionConsumerService", Binding=POST_BINDING, Location=acs_url, index="0",
        isDefault="true",
    )  # fmt: skip
    return etree.tostring(root, xml_declaration=True, encoding="UTF-8")


def configured(settings: Settings) -> bool:
    return bool(settings.saml_metadata_url or settings.saml_metadata_xml)
