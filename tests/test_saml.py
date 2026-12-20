"""SAML 2.0 single sign-on against a fake identity provider with a real key, real certificates and real
XML signatures (signxml), including the classic attacks on SAML service providers."""

from __future__ import annotations

import base64
import copy
import zlib
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import parse_qs, urlsplit

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from lxml import etree
from signxml import XMLSigner

from argus.core.settings import Settings
from argus.security import saml
from argus.security.saml import SamlError, SamlProvider, parse_metadata
from tests.conftest import ADMIN_KEY as ADMIN

IDP = "https://idp.example/saml"
SSO_URL = "https://idp.example/saml/sso"
BASE = "http://testserver"
ACS = f"{BASE}/auth/saml/acs"
SP_ID = f"{BASE}/auth/saml/metadata"
P, A = saml.PROTOCOL, saml.ASSERTION


def make_cert(name: str = "idp.example", days: int = 365, key: Any = None) -> tuple[Any, x509.Certificate]:
    key = key or rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    now = datetime.now(UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=days))
        .sign(key, hashes.SHA256())
    )
    return key, cert


def pem(cert: x509.Certificate) -> bytes:
    return cert.public_bytes(serialization.Encoding.PEM)


def metadata_xml(*certs: x509.Certificate, sso_url: str = SSO_URL) -> str:
    keys = "".join(
        f'<md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>'
        f"{base64.b64encode(c.public_bytes(serialization.Encoding.DER)).decode()}"
        f"</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>"
        for c in certs
    )
    return (
        f'<md:EntityDescriptor xmlns:md="{saml.METADATA}" xmlns:ds="{saml.DSIG}" entityID="{IDP}">'
        f'<md:IDPSSODescriptor protocolSupportEnumeration="{P}">{keys}'
        f'<md:SingleSignOnService Binding="{saml.POST_BINDING}" Location="{sso_url}/post"/>'
        f'<md:SingleSignOnService Binding="{saml.REDIRECT_BINDING}" Location="{sso_url}"/>'
        f"</md:IDPSSODescriptor></md:EntityDescriptor>"
    )


def iso(delta: timedelta = timedelta()) -> str:
    return (datetime.now(UTC) + delta).strftime("%Y-%m-%dT%H:%M:%SZ")


class LegacySigner(XMLSigner):
    """An old provider that still signs with SHA-1 (signxml won't, unless told)."""

    def check_deprecated_methods(self):
        return None


class FakeIdP:
    """Builds and signs the answers a real identity provider would post back."""

    def __init__(self):
        self.key, self.cert = make_cert()
        self.counter = 0

    def assertion(self, request_id: str, **o: Any) -> etree._Element:
        self.counter += 1
        attrs = {"email": [o.get("email", "dana@acme.example")], "displayName": [o.get("name", "Dana Whitfield")]}
        if o.get("groups") is not None:
            attrs["groups"] = list(o["groups"])
        attrs.update(o.get("attributes", {}))
        attr_xml = "".join(
            f'<saml:Attribute Name="{n}">'
            + "".join(f"<saml:AttributeValue>{v}</saml:AttributeValue>" for v in vs)
            + "</saml:Attribute>"
            for n, vs in attrs.items()
        )
        fmt = o.get("name_format", "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent")
        xml = (
            f'<saml:Assertion xmlns:saml="{A}" ID="_a{self.counter}" Version="2.0" IssueInstant="{iso()}">'
            f"<saml:Issuer>{o.get('issuer', IDP)}</saml:Issuer>"
            f'<saml:Subject><saml:NameID Format="{fmt}">{o.get("name_id", "user-42")}</saml:NameID>'
            f'<saml:SubjectConfirmation Method="{o.get("method", saml.BEARER)}">'
            f'<saml:SubjectConfirmationData InResponseTo="{o.get("in_response_to", request_id)}" '
            f'Recipient="{o.get("recipient", ACS)}" NotOnOrAfter="{o.get("confirm_until", iso(timedelta(minutes=5)))}"/>'
            f"</saml:SubjectConfirmation></saml:Subject>"
            f'<saml:Conditions NotBefore="{o.get("not_before", iso(-timedelta(minutes=1)))}" '
            f'NotOnOrAfter="{o.get("not_after", iso(timedelta(minutes=5)))}">'
            f"<saml:AudienceRestriction><saml:Audience>{o.get('audience', SP_ID)}</saml:Audience>"
            f"</saml:AudienceRestriction></saml:Conditions>"
            f'<saml:AuthnStatement AuthnInstant="{iso()}" SessionIndex="_s1"'
            + (f' SessionNotOnOrAfter="{o["session_until"]}"' if o.get("session_until") else "")
            + "><saml:AuthnContext><saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:"
            "PasswordProtectedTransport</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement>"
            f"<saml:AttributeStatement>{attr_xml}</saml:AttributeStatement></saml:Assertion>"
        )
        return etree.fromstring(xml)

    def sign(self, el: etree._Element, key: Any = None, cert: x509.Certificate | None = None, **kw: Any):
        signer = (LegacySigner if "sha1" in str(kw) else XMLSigner)(
            c14n_algorithm="http://www.w3.org/2001/10/xml-exc-c14n#", **kw
        )
        return signer.sign(el, key=key or self.key, cert=[pem(cert or self.cert)], reference_uri=el.get("ID"))

    def response(self, request_id: str, sign: str = "assertion", assertion: etree._Element | None = None,
                 status: str = saml.SUCCESS, **o: Any) -> etree._Element:  # fmt: skip
        a = assertion if assertion is not None else self.assertion(request_id, **o)
        if sign in ("assertion", "both"):
            a = self.sign(a)
        resp = etree.fromstring(
            f'<samlp:Response xmlns:samlp="{P}" xmlns:saml="{A}" ID="_r{self.counter}" Version="2.0" '
            f'IssueInstant="{iso()}" Destination="{ACS}" InResponseTo="{request_id}">'
            f"<saml:Issuer>{IDP}</saml:Issuer>"
            f'<samlp:Status><samlp:StatusCode Value="{status}"/></samlp:Status></samlp:Response>'
        )
        resp.append(a)
        if sign in ("response", "both"):
            resp = self.sign(resp)
        return resp


def encode(el: etree._Element | bytes) -> str:
    raw = el if isinstance(el, bytes) else etree.tostring(el)
    return base64.b64encode(raw).decode()


def request_of(location: str) -> tuple[etree._Element, str]:
    """What the identity provider reads from the redirect: the AuthnRequest and RelayState."""
    q = {k: v[0] for k, v in parse_qs(urlsplit(location).query).items()}
    xml = zlib.decompress(base64.b64decode(q["SAMLRequest"]), -15)
    return etree.fromstring(xml), q["RelayState"]


def settings(**over: Any) -> Settings:
    return Settings(saml_metadata_xml=over.pop("metadata", None) or metadata_xml(IDP_CERT), **over)


IDP_KEY, IDP_CERT = make_cert()


# ---------------------------------------------------------------------------- the provider on its own
@pytest.fixture
def idp() -> FakeIdP:
    fake = FakeIdP()
    fake.key, fake.cert = IDP_KEY, IDP_CERT
    return fake


async def verify(response: etree._Element | bytes, request_id: str = "_req1", **over: Any):
    provider = SamlProvider(settings(**over))
    return await provider.verify(encode(response), request_id, ACS, SP_ID)


async def test_a_signed_assertion_is_accepted_and_read(idp):
    who = await verify(idp.response("_req1", groups=["argus-analysts", "staff"]))
    assert (who.issuer, who.subject) == (IDP, "user-42")
    claims = saml.claims_from(who, Settings())
    assert claims["email"] == "dana@acme.example" and claims["email_verified"] is True
    assert claims["name"] == "Dana Whitfield" and claims["groups"] == ["argus-analysts", "staff"]


@pytest.mark.parametrize("where", ["response", "both"])
async def test_a_signed_response_is_accepted(idp, where):
    assert (await verify(idp.response("_req1", sign=where))).subject == "user-42"


async def test_unsigned_and_wrongly_signed_answers_are_refused(idp):
    with pytest.raises(SamlError) as e:
        await verify(idp.response("_req1", sign="none"))
    assert e.value.code == "bad_signature"
    other_key, other_cert = make_cert("attacker.example")
    forged = idp.response("_req1", sign="none")
    forged.remove(forged.find("saml:Assertion", saml.NS))
    forged.append(idp.sign(idp.assertion("_req1"), key=other_key, cert=other_cert))
    with pytest.raises(SamlError) as e:
        await verify(forged)  # a valid signature, but by a key the metadata doesn't name
    assert e.value.code == "bad_signature"


async def test_changing_a_signed_assertion_breaks_it(idp):
    resp = idp.response("_req1")
    email = resp.find(".//saml:Attribute[@Name='email']/saml:AttributeValue", saml.NS)
    email.text = "admin@acme.example"
    with pytest.raises(SamlError, match="bad signature"):
        await verify(resp)


async def test_signature_wrapping_never_reads_the_unsigned_copy(idp):
    """The attacker keeps the provider's signed assertion (so the signature checks out) and adds their own."""
    resp = idp.response("_req1", sign="response")
    evil = idp.assertion("_req1", name_id="admin", email="admin@acme.example")
    # 1) a second assertion next to the signed one: refused outright
    two = copy.deepcopy(resp)
    two.append(copy.deepcopy(evil))
    with pytest.raises(SamlError):
        await verify(two)
    # 2) the signed response moved inside, an unsigned one in its place: whatever passes, it's the signed one
    signed_assertion = idp.response("_req1", sign="assertion").find("saml:Assertion", saml.NS)
    wrapped = idp.response("_req1", sign="none", assertion=copy.deepcopy(evil))
    ext = etree.SubElement(wrapped, f"{{{P}}}Extensions")
    ext.append(signed_assertion)
    wrapped.insert(2, ext)
    with pytest.raises(SamlError):
        await verify(wrapped)
    # 3) the signed assertion's content moved into a child while the outer copy is changed
    moved = idp.response("_req1", sign="assertion")
    outer = moved.find("saml:Assertion", saml.NS)
    hidden = copy.deepcopy(outer)
    outer.find("saml:Subject/saml:NameID", saml.NS).text = "admin"
    outer.find("ds:Signature", saml.NS).find("ds:SignedInfo", saml.NS).getparent().append(hidden)
    with pytest.raises(SamlError):
        await verify(moved)


async def test_comments_cannot_cut_a_value_short(idp):
    """The 2018 comment-truncation bug: reading only the text before the comment gave the attacker another
    user's identity. Argus reads the canonical (signed) form, where the comment is gone and the value whole."""
    a = idp.assertion("_req1", name_id="admin@acme.example<!---->.evil.example")
    assert (await verify(idp.response("_req1", assertion=a))).subject == "admin@acme.example.evil.example"


async def test_dtds_and_entities_are_refused(idp):
    signed = etree.tostring(idp.response("_req1"))
    bomb = b'<?xml version="1.0"?><!DOCTYPE r [<!ENTITY a "aaaaaaaaaa">]>' + signed
    with pytest.raises(SamlError) as e:
        await verify(bomb)
    assert e.value.code == "malformed"
    with pytest.raises(SamlError):
        await verify(b"<" * (saml.MAX_RESPONSE_BYTES + 1))


@pytest.mark.parametrize(
    "over,code",
    [
        ({"audience": "https://another-service.example"}, "invalid_assertion"),
        ({"recipient": "https://evil.example/acs"}, "invalid_assertion"),
        ({"in_response_to": "_someone_elses_request"}, "invalid_assertion"),
        ({"issuer": "https://other-idp.example"}, "invalid_assertion"),
        ({"method": "urn:oasis:names:tc:SAML:2.0:cm:holder-of-key"}, "invalid_assertion"),
        ({"confirm_until": -timedelta(minutes=5)}, "invalid_assertion"),
        ({"not_after": -timedelta(minutes=5)}, "expired"),
        ({"not_before": timedelta(minutes=10)}, "invalid_assertion"),
        ({"session_until": -timedelta(minutes=1)}, "expired"),
        ({"name_format": saml.TRANSIENT}, "transient_nameid"),
    ],
)
async def test_assertion_checks(idp, over, code):
    # times are offsets from when the test runs, not from when pytest collected it
    over = {k: iso(v) if isinstance(v, timedelta) else v for k, v in over.items()}
    with pytest.raises(SamlError) as e:
        await verify(idp.response("_req1", **over))
    assert e.value.code == code


async def test_clock_skew_within_a_minute_is_tolerated(idp):
    assert await verify(idp.response("_req1", not_before=iso(timedelta(seconds=30))))


async def test_refusals_from_the_provider_and_encrypted_assertions(idp):
    with pytest.raises(SamlError) as e:
        await verify(idp.response("_req1", status="urn:oasis:names:tc:SAML:2.0:status:Responder"))
    assert e.value.code == "provider_denied"
    resp = idp.response("_req1", sign="none")
    resp.remove(resp.find("saml:Assertion", saml.NS))
    etree.SubElement(resp, f"{{{A}}}EncryptedAssertion")
    with pytest.raises(SamlError) as e:
        await verify(resp)
    assert e.value.code == "encrypted_assertion"


async def test_sha1_signatures_are_refused(idp):
    a = idp.sign(idp.assertion("_req1"), signature_algorithm="rsa-sha1", digest_algorithm="sha1")
    with pytest.raises(SamlError, match="bad signature"):
        await verify(idp.response("_req1", sign="none", assertion=a))


async def test_the_subject_can_come_from_an_attribute(idp):
    a = idp.assertion("_req1", name_format=saml.TRANSIENT, attributes={"objectid": ["9f1c-77"]})
    who = await verify(idp.response("_req1", assertion=a), saml_subject="objectid")
    assert who.subject == "9f1c-77"


async def test_certificate_rollover_rereads_the_metadata(idp):
    new_key, new_cert = make_cert("idp.example")
    served = {"xml": metadata_xml(IDP_CERT)}
    fetches = []

    async def fetch(url: str) -> bytes:
        fetches.append(url)
        return served["xml"].encode()

    provider = SamlProvider(Settings(saml_metadata_url="https://idp.example/metadata"), fetch)
    assert await provider.verify(encode(idp.response("_r1")), "_r1", ACS, SP_ID)
    served["xml"] = metadata_xml(IDP_CERT, new_cert)  # the provider publishes its next certificate
    provider._loaded_at -= saml.REFETCH_MIN_INTERVAL + 1
    rolled = idp.response("_r2", sign="none", assertion=idp.sign(idp.assertion("_r2"), key=new_key, cert=new_cert))
    assert (await provider.verify(encode(rolled), "_r2", ACS, SP_ID)).subject == "user-42"
    assert len(fetches) == 2
    # but a stream of bad signatures doesn't hammer the provider
    other_key, other_cert = make_cert("attacker.example")
    bad = idp.response("_r3", sign="none", assertion=idp.sign(idp.assertion("_r3"), key=other_key, cert=other_cert))
    for _ in range(3):
        with pytest.raises(SamlError):
            await provider.verify(encode(bad), "_r3", ACS, SP_ID)
    assert len(fetches) == 2


def test_metadata_is_read_strictly():
    meta = parse_metadata(metadata_xml(IDP_CERT).encode())
    assert meta.entity_id == IDP and meta.sso_url == SSO_URL and len(meta.certificates) == 1
    with pytest.raises(SamlError, match="HTTPS"):
        parse_metadata(metadata_xml(IDP_CERT, sso_url="http://idp.example/sso").encode())
    with pytest.raises(SamlError, match="no signing certificate"):
        parse_metadata(metadata_xml().encode())
    with pytest.raises(SamlError):
        parse_metadata(b'<!DOCTYPE x SYSTEM "http://evil.example/x.dtd"><x/>')


async def test_the_request_is_a_well_formed_redirect():
    provider = SamlProvider(settings())
    url = await provider.login_url("_req9", "relay-1", ACS, SP_ID)
    assert url.startswith(SSO_URL + "?")
    req, relay = request_of(url)
    assert relay == "relay-1" and req.get("ID") == "_req9" and req.get("AssertionConsumerServiceURL") == ACS
    assert req.find(f"{{{A}}}Issuer").text == SP_ID and req.get("Destination") == SSO_URL


def test_service_provider_metadata():
    root = etree.fromstring(saml.sp_metadata(SP_ID, ACS))
    acs = root.find("md:SPSSODescriptor/md:AssertionConsumerService", saml.NS)
    assert root.get("entityID") == SP_ID and acs.get("Location") == ACS and acs.get("Binding") == saml.POST_BINDING


# ---------------------------------------------------------------------------- through the web app
@pytest.fixture
def sso(make_client, idp):
    def make(**env):
        env.setdefault("mfa_for_single_sign_on", "false")
        return make_client(saml_metadata_xml=metadata_xml(IDP_CERT), monitors_enabled="false", **env)

    def login(client, return_to="/", **o):
        start = client.get("/auth/saml/login", params={"return_to": return_to}, follow_redirects=False)
        assert start.status_code == 303, start.text
        req, relay = request_of(start.headers["location"])
        resp = idp.response(req.get("ID"), **o)
        return client.post("/auth/saml/acs", data={"SAMLResponse": encode(resp), "RelayState": relay},
                           follow_redirects=False)  # fmt: skip

    return make, login


def browser(client):
    client.headers.pop("Authorization", None)
    return client


def test_sign_in_through_the_web_app(sso):
    make, login = sso
    client = make(saml_display_name="Okta", oidc_analyst_groups='["argus-analysts"]')
    assert client.get("/api/auth/config").json()["saml"] == {"enabled": True, "name": "Okta"}
    done = login(client, return_to="/?inv=inv_demo#/people", groups=["argus-analysts"])
    assert done.status_code == 303 and done.headers["location"] == "/?inv=inv_demo#/people"
    assert "argus_session=" in done.headers["set-cookie"]
    me = browser(client).get("/api/me").json()
    assert (me["name"], me["role"], me["auth"]) == ("dana@acme.example", "analyst", "session")
    client.headers["Authorization"] = f"Bearer {ADMIN}"
    logins = client.get("/api/audit", params={"action": "auth.login"}).json()
    assert logins[0]["details"]["method"] == "saml"


def test_each_sign_in_answers_once(sso):
    make, _ = sso
    client = make()
    start = client.get("/auth/saml/login", follow_redirects=False)
    req, relay = request_of(start.headers["location"])
    body = {"SAMLResponse": encode(FakeIdP_with(req.get("ID"))), "RelayState": relay}
    assert client.post("/auth/saml/acs", data=body, follow_redirects=False).headers["location"] == "/"
    replay = client.post("/auth/saml/acs", data=body, follow_redirects=False)
    assert replay.headers["location"] == "/?sso_error=expired"
    unsolicited = client.post("/auth/saml/acs", data={"SAMLResponse": body["SAMLResponse"]}, follow_redirects=False)
    assert unsolicited.headers["location"] == "/?sso_error=expired"


def FakeIdP_with(request_id: str) -> etree._Element:
    fake = FakeIdP()
    fake.key, fake.cert = IDP_KEY, IDP_CERT
    return fake.response(request_id)


def test_the_browser_that_started_must_finish_over_https(make_client):
    client = make_client(saml_metadata_xml=metadata_xml(IDP_CERT), public_url="https://argus.example",
                         mfa_for_single_sign_on="false", monitors_enabled="false")  # fmt: skip
    client.base_url = "https://argus.example"
    acs, sp = "https://argus.example/auth/saml/acs", "https://argus.example/auth/saml/metadata"
    fake = FakeIdP()
    fake.key, fake.cert = IDP_KEY, IDP_CERT

    def start() -> dict[str, str]:
        r = client.get("/auth/saml/login", follow_redirects=False)
        cookie = r.headers["set-cookie"].lower()
        assert "argus_saml=" in cookie and "samesite=none" in cookie and "secure" in cookie and "httponly" in cookie
        req, relay = request_of(r.headers["location"])
        resp = fake.response(req.get("ID"), recipient=acs, audience=sp)
        resp.set("Destination", acs)
        return {"SAMLResponse": encode(resp), "RelayState": relay}

    # Another browser posting a valid answer is refused: nobody can sign a victim in as themselves.
    body = start()
    client.cookies.clear()
    other = client.post("/auth/saml/acs", data=body, follow_redirects=False)
    assert other.headers["location"] == "/?sso_error=expired"
    # The browser that started it finishes it.
    done = client.post("/auth/saml/acs", data=start(), follow_redirects=False)
    assert done.headers["location"] == "/" and "argus_session=" in done.headers["set-cookie"]


def test_refusals_are_explained_and_audited(sso):
    make, login = sso
    client = make(oidc_allowed_domains='["corp.example"]')
    assert login(client).headers["location"] == "/?sso_error=domain_not_allowed"
    assert login(client, audience="https://elsewhere.example").headers["location"] == "/?sso_error=invalid_assertion"
    failures = client.get("/api/audit", params={"action": "auth.sso_failed"}).json()
    assert {f["details"]["reason"] for f in failures} >= {"domain_not_allowed", "invalid_assertion"}
    assert all(f["details"]["method"] == "saml" for f in failures)


def test_groups_map_to_workspaces(sso):
    make, login = sso
    client = make(oidc_workspace_groups='{"red-team": "red-team"}')
    assert client.post("/api/workspaces", json={"name": "Red team", "slug": "red-team"}).status_code in (200, 201)
    assert login(client, groups=["red-team"]).status_code == 303
    me = browser(client).get("/api/me").json()
    assert {w["slug"] for w in me["workspaces"]} >= {"default", "red-team"}


def test_the_authenticator_step_still_follows(sso):
    make, login = sso
    client = make(mfa_for_single_sign_on="true")
    done = login(client, return_to="/#/cases")
    assert done.headers["location"] == "/"  # the provider was the first factor; Argus asks for the code next
    assert browser(client).get("/api/me").status_code == 401


def test_the_provider_can_end_the_session_sooner(sso):
    make, login = sso
    client = make()
    done = login(client, session_until=iso(timedelta(minutes=20)))
    max_age = int(done.headers["set-cookie"].lower().split("max-age=")[1].split(";")[0])
    assert 18 * 60 < max_age <= 20 * 60


def test_saml_endpoints_404_when_not_configured(client):
    assert client.get("/auth/saml/login", follow_redirects=False).status_code == 404
    assert client.get("/auth/saml/metadata").status_code == 404
    assert client.post("/auth/saml/acs", data={"SAMLResponse": "x", "RelayState": "y"}).status_code == 404
    assert client.get("/api/auth/config").json()["saml"] == {"enabled": False, "name": "Single sign-on"}


def test_metadata_endpoint(sso):
    make, _ = sso
    client = make()
    r = client.get("/auth/saml/metadata")
    assert r.status_code == 200 and r.headers["content-type"].startswith("application/samlmetadata+xml")
    assert etree.fromstring(r.content).get("entityID") == SP_ID


def test_preflight_refuses_unsafe_saml_settings():
    from argus.core import preflight
    from tests.test_preflight import codes
    from tests.test_preflight import settings as prod

    env = {"FORWARDED_ALLOW_IPS": "10.0.0.0/8"}
    assert preflight.check(prod(saml_metadata_xml=metadata_xml(IDP_CERT)), env=env) == []
    assert preflight.check(prod(saml_metadata_url="https://idp.example/metadata"), env=env) == []
    found = codes(preflight.check(prod(saml_metadata_url="http://idp.example/metadata", saml_metadata_xml="<x/>",
                                       public_url=None), env=env), "error")  # fmt: skip
    assert {"saml_two_metadata", "saml_metadata_not_https", "saml_metadata_invalid", "saml_no_public_url"} <= found
