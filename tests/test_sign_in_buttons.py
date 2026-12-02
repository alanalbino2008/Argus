"""Continue with Google / Microsoft (1.131.0): the first factor of an Argus account, against fake providers
with real keys and signed tokens. The authenticator app is still asked for after every one."""

from __future__ import annotations

import json
import time
from datetime import datetime, timezone
from typing import Any
from urllib.parse import parse_qs, urlsplit

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from argus.api import account_auth_routes, social_routes
from argus.security.oidc import OidcError, pkce_challenge
from argus.security.ratelimit import SlidingWindowLimiter
from tests.test_accounts_signin import (
    ADMIN_KEY,
    ORIGIN,
    OWNER,
    PASSWORD,
    browser,
    clock,  # noqa: F401 - the authenticator's clock
    enrol,
)
from tests.test_accounts_signin import server as accounts_server  # noqa: F401

MS_TEMPLATE = "https://login.microsoftonline.com/{tenantid}/v2.0"
PERSONAL = social_routes.MICROSOFT_PERSONAL_TENANT
WORK = "11111111-2222-3333-4444-555555555555"


class FakeProvider:
    def __init__(self, name: str, issuer: str, published_issuer: str, client_id: str, secret: str):
        self.name, self.issuer, self.published, self.client_id, self.secret = (name, issuer, published_issuer,
                                                                               client_id, secret)  # fmt: skip
        self.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.codes: dict[str, dict[str, Any]] = {}

    async def fetch_json(self, url: str) -> dict[str, Any]:
        if url == f"{self.issuer}/.well-known/openid-configuration":
            return {"issuer": self.published, "authorization_endpoint": "https://idp.test/authorize",
                    "token_endpoint": "https://idp.test/token", "jwks_uri": "https://idp.test/jwks",
                    "token_endpoint_auth_methods_supported": ["client_secret_post"]}  # fmt: skip
        if url == "https://idp.test/jwks":
            public = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(self.key.public_key()))
            return {"keys": [{**public, "kid": "k1", "use": "sig", "alg": "RS256"}]}
        raise AssertionError(url)

    async def post_form(self, url, data, auth):
        assert data["client_id"] == self.client_id and data["client_secret"] == self.secret
        grant = self.codes.pop(data["code"], None)
        if grant is None or pkce_challenge(data["code_verifier"]) != grant["challenge"]:
            raise OidcError("token_exchange_failed", "invalid_grant")
        now = int(datetime.now(timezone.utc).timestamp())  # real time: the test clock moves time.time
        claims = {"aud": self.client_id, "iat": now, "exp": now + 300, "nonce": grant["nonce"], **grant["claims"]}
        token = jwt.encode({k: v for k, v in claims.items() if v is not None}, self.key, algorithm="RS256",
                           headers={"kid": "k1"})  # fmt: skip
        return {"id_token": token}

    def authorize(self, location: str, **claims: Any) -> tuple[str, str]:
        q = {k: v[0] for k, v in parse_qs(urlsplit(location).query).items()}
        assert q["client_id"] == self.client_id and q["code_challenge_method"] == "S256"
        code = f"code-{len(self.codes)}-{time.time_ns()}"
        self.codes[code] = {"nonce": q["nonce"], "challenge": q["code_challenge"], "claims": claims}
        return code, q["state"]


def google_claims(sub="g-1", email="sam@gmail.test", verified=True, **extra):
    return {"iss": "https://accounts.google.com", "sub": sub, "email": email, "email_verified": verified,
            "given_name": "Sam", "family_name": "Lee", **extra}  # fmt: skip


def microsoft_claims(sub="m-1", tid=PERSONAL, email="pat@outlook.test", **extra):
    return {"iss": MS_TEMPLATE.replace("{tenantid}", tid), "tid": tid, "sub": sub, "email": email,
            "name": "Pat Morgan", **extra}  # fmt: skip


@pytest.fixture
def server(accounts_server, monkeypatch):  # noqa: F811
    monkeypatch.setattr(social_routes, "_limiter", SlidingWindowLimiter(limit=1000, window=60))
    settings = accounts_server.app.state.settings
    from pydantic import SecretStr

    settings.google_client_id, settings.google_client_secret = "g-client", SecretStr("g-secret-123")
    settings.microsoft_client_id = "00000000-0000-0000-0000-00000000c1d0"
    settings.microsoft_client_secret = SecretStr("m-secret-123")
    google = FakeProvider("google", "https://accounts.google.com", "https://accounts.google.com", "g-client",
                          "g-secret-123")  # fmt: skip
    microsoft = FakeProvider("microsoft", "https://login.microsoftonline.com/common/v2.0", MS_TEMPLATE,
                             settings.microsoft_client_id, "m-secret-123")  # fmt: skip
    accounts_server.app.state.sign_in_buttons = None  # built afresh around these fakes
    accounts_server.app.state.sign_in_button_http = {
        "google": (google.fetch_json, google.post_form),
        "microsoft": (microsoft.fetch_json, microsoft.post_form),
    }
    accounts_server.idp = {"google": google, "microsoft": microsoft}
    return accounts_server


def press(server, b, provider, link=False, **claims):
    """Click the button, sign in at the provider, come back."""
    start = b.get(f"/auth/{provider}/login", params={"link": "true"} if link else None, follow_redirects=False)
    assert start.status_code == 303, start.text
    code, state = server.idp[provider].authorize(start.headers["location"], **claims)
    return b.get(f"/auth/{provider}/callback", params={"code": code, "state": state}, follow_redirects=False)


def test_the_sign_in_page_shows_the_buttons_the_owner_set_up(server):
    accounts = browser(server).get("/api/auth/config").json()["accounts"]
    assert accounts["providers"] == [{"id": "google", "name": "Google"}, {"id": "microsoft", "name": "Microsoft"}]
    server.app.state.settings.microsoft_client_secret = None
    assert [p["id"] for p in browser(server).get("/api/auth/config").json()["accounts"]["providers"]] == ["google"]
    assert browser(server).get("/auth/microsoft/login", follow_redirects=False).status_code == 404


def test_a_new_google_sign_in_creates_an_account_and_still_asks_for_the_authenticator(server, clock):  # noqa: F811
    server.app.state.settings.public_signup = True
    b = browser(server)
    back = press(server, b, "google", **google_claims())
    assert back.status_code == 303 and back.headers["location"] == "/"
    assert b.get("/api/signin/state").json()["stage"] == "enrol"  # Google is only the first factor
    assert b.get("/api/me").status_code == 401
    secret, _ = enrol(b, clock)
    me = b.get("/api/me").json()
    assert me["display_name"] == "Sam" and [w["name"] for w in me["workspaces"]] == ["Sam's workspace"]
    account = b.get("/api/account").json()
    assert account["has_password"] is False and [i["provider"] for i in account["linked"]] == ["google"]
    again = browser(server)  # next time: the code, not a new account
    press(server, again, "google", **google_claims())
    assert again.get("/api/signin/state").json()["stage"] == "mfa"
    assert again.post("/api/signin/code", json={"code": clock.code(secret)}).json()["stage"] == "full"


def test_sign_up_closed_means_no_account_from_a_button(server):
    back = press(server, browser(server), "google", **google_claims())
    assert back.headers["location"] == "/?sso_error=signup_closed"


def test_a_verified_email_signs_in_to_the_existing_account(server, clock):  # noqa: F811
    from tests.test_accounts_signin import claim_owner

    claim_owner(server, clock)
    b = browser(server)
    press(server, b, "google", **google_claims(sub="g-owner", email=OWNER))
    assert b.get("/api/signin/state").json()["stage"] == "mfa"  # the owner's account, with its authenticator


def test_an_unverified_email_never_opens_someone_elses_account(server, clock):  # noqa: F811
    from tests.test_accounts_signin import claim_owner

    claim_owner(server, clock)
    server.app.state.settings.public_signup = True
    # A work tenant can put any address on a user ("nOAuth"): no verified-domain claim, no link.
    b = browser(server)
    back = press(server, b, "microsoft", **microsoft_claims(tid=WORK, email=OWNER))
    assert back.headers["location"] == "/?sso_error=account_exists"
    assert b.get("/api/signin/state").json()["stage"] is None
    back = press(server, browser(server), "google", **google_claims(email=OWNER, verified=False))
    assert back.headers["location"] == "/?sso_error=account_exists"


def test_microsoft_personal_and_verified_work_accounts(server, clock):  # noqa: F811
    server.app.state.settings.public_signup = True
    b = browser(server)
    press(server, b, "microsoft", **microsoft_claims())
    assert b.get("/api/signin/state").json() == {"stage": "enrol", "email": "pat@outlook.test", "name": "Pat"}
    work = browser(server)
    press(server, work, "microsoft", **microsoft_claims(sub="w-1", tid=WORK, email="jo@corp.test", xms_edov=True))
    assert work.get("/api/signin/state").json()["stage"] == "enrol"


def test_an_unverified_work_address_is_confirmed_by_email_first(server):
    server.app.state.settings.public_signup = True
    b = browser(server)
    press(server, b, "microsoft", **microsoft_claims(sub="w-2", tid=WORK, email="kim@corp.test"))
    assert b.get("/api/signin/state").json()["stage"] == "verify"
    assert any(m["To"] == "kim@corp.test" for m in server.outbox)


def test_a_token_from_another_tenant_than_it_claims_is_refused(server):
    server.app.state.settings.public_signup = True
    claims = microsoft_claims(tid=WORK)
    claims["iss"] = MS_TEMPLATE.replace("{tenantid}", PERSONAL)  # says one tenant, signed for another
    back = press(server, browser(server), "microsoft", **claims)
    assert back.headers["location"] == "/?sso_error=invalid_token"


def test_a_login_started_for_one_button_cannot_finish_at_another(server):
    b = browser(server)
    start = b.get("/auth/google/login", follow_redirects=False)
    code, state = server.idp["google"].authorize(start.headers["location"], **google_claims())
    back = b.get("/auth/microsoft/callback", params={"code": code, "state": state}, follow_redirects=False)
    assert back.headers["location"] == "/?sso_error=expired"
    assert b.get("/auth/oidc/callback", params={"code": code, "state": state}).status_code == 404  # no SSO here


def test_link_google_from_settings_then_unlink(server, clock):  # noqa: F811
    from tests.test_accounts_signin import claim_owner

    b, _secret, _ = claim_owner(server, clock)
    assert b.post("/api/account/sign-ins/google").json() == {"url": "/auth/google/login?link=true"}
    assert browser(server).post("/api/account/sign-ins/google").status_code == 401  # signed in only
    back = press(server, b, "google", link=True, **google_claims(sub="g-9", email="personal@gmail.test"))
    assert back.headers["location"] == "/?linked=google#/settings"
    assert [i["provider"] for i in b.get("/api/account").json()["linked"]] == ["google"]
    other = browser(server)  # now Google opens the owner's account (then the code)
    press(server, other, "google", **google_claims(sub="g-9", email="personal@gmail.test"))
    assert other.get("/api/signin/state").json()["stage"] == "mfa"
    assert b.delete("/api/account/sign-ins/google").json() == {"unlinked": "google"}
    assert b.get("/api/account").json()["linked"] == []


def test_a_link_cannot_be_forced_on_someone_else(server, clock):  # noqa: F811
    """The attacker starts linking their Google to their own account and sends the victim the callback."""
    from tests.test_accounts_signin import claim_owner

    victim, _, _ = claim_owner(server, clock)
    server.app.state.settings.public_signup = True
    attacker = browser(server)
    press(server, attacker, "google", **google_claims(sub="a-1", email="eve@gmail.test"))
    enrol(attacker, clock)
    start = attacker.get("/auth/google/login", params={"link": "true"}, follow_redirects=False)
    code, state = server.idp["google"].authorize(start.headers["location"], **google_claims(sub="a-2"))
    back = victim.get("/auth/google/callback", params={"code": code, "state": state}, follow_redirects=False)
    assert "sso_error=expired" in back.headers["location"]
    assert victim.get("/api/account").json()["linked"] == []


def test_the_last_way_in_cannot_be_removed_and_a_password_can_be_added(server, clock):  # noqa: F811
    server.app.state.settings.public_signup = True
    b = browser(server)
    press(server, b, "google", **google_claims())
    enrol(b, clock)
    assert b.delete("/api/account/sign-ins/google").status_code == 409
    assert b.post("/api/account/password", json={"new_password": "sams new long pass phrase"}).status_code == 200
    assert b.delete("/api/account/sign-ins/google").status_code == 200
    again = browser(server)
    assert again.post(
        "/api/signin", json={"email": "sam@gmail.test", "password": "sams new long pass phrase"}
    ).json() == {"stage": "mfa"}


def test_the_owners_email_is_claimed_with_the_key_not_a_button(server):
    server.app.state.settings.public_signup = True
    back = press(server, browser(server), "google", **google_claims(email=OWNER))
    assert back.headers["location"] == "/?sso_error=account_exists"  # nothing hints at an owner
    assert ADMIN_KEY and PASSWORD and ORIGIN and account_auth_routes  # imported for the shared fixtures


def test_verified_email_rules():
    v = social_routes.verified_email
    assert v("google", {"email": "A@x.test", "email_verified": True}) == "a@x.test"
    assert v("google", {"email": "a@x.test", "email_verified": "true"}) is None  # a string is not a yes
    assert v("microsoft", {"email": "a@x.test", "tid": PERSONAL}) == "a@x.test"
    assert v("microsoft", {"email": "a@x.test", "tid": WORK}) is None
    assert v("microsoft", {"email": "a@x.test", "tid": WORK, "xms_edov": True}) == "a@x.test"
