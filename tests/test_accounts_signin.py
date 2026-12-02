"""Argus accounts (1.130.0): sign up and sign in with an email and a password, an authenticator app for every
account, lock-outs, recovery codes, password reset, the owner's account, and single sign-on's code step."""

from __future__ import annotations

import pytest
from starlette.testclient import TestClient

from argus.accounts import owner as owner_mod
from argus.api import account_auth_routes
from argus.security import totp
from argus.security.ratelimit import SlidingWindowLimiter
from tests.conftest import ADMIN_KEY
from tests.test_owner_console import Clock
from tests.test_sso import sso  # noqa: F401 - the fake identity provider

OWNER = "owner@argus.test"
PASSWORD = "the owners long pass phrase"
ORIGIN = {"Origin": "http://testserver"}


@pytest.fixture
def clock(monkeypatch):
    c = Clock()
    monkeypatch.setattr(totp.time, "time", lambda: c.now)
    return c


@pytest.fixture
def server(make_client, monkeypatch):
    """A server with an owner email and email set up; outgoing mail is captured, not sent."""
    for name in ("_signin_limiter", "_signup_limiter", "_mail_limiter"):
        monkeypatch.setattr(account_auth_routes, name, SlidingWindowLimiter(limit=1000, window=60))
    c = make_client(owner_email=OWNER, smtp_host="smtp.test", public_url="http://testserver",
                    encryption_key="k" * 40, monitors_enabled="false")  # fmt: skip
    c.outbox = []

    async def capture(message):
        c.outbox.append(message)
        from argus.notify.transport import Result

        return Result(True)

    monkeypatch.setattr(c.app.state.mailer.transport, "send_email", capture)
    return c


def browser(server):
    """A fresh browser: no API key, its own cookies, sharing the app's event loop."""
    b = TestClient(server.app, headers=ORIGIN)
    b.portal = server.portal
    return b


def enrol(b, clock):
    setup = b.post("/api/mfa/setup")
    assert setup.status_code == 200 and setup.json()["qr_svg"].startswith("<svg")
    secret = setup.json()["secret"]
    done = b.post("/api/mfa/setup/finish", json={"code": clock.code(secret)})
    assert done.status_code == 200, done.text
    return secret, done.json()["recovery_codes"]


def claim_owner(server, clock):
    b = browser(server)
    r = b.post("/api/signup", json={"email": OWNER, "password": PASSWORD, "first_name": "Alex", "last_name": "Owner",
                                    "setup_key": ADMIN_KEY})  # fmt: skip
    assert r.status_code == 201 and r.json() == {"stage": "enrol"}
    secret, codes = enrol(b, clock)
    return b, secret, codes


def test_the_owner_claims_their_account_with_the_servers_key(server, clock):
    b = browser(server)
    body = {"email": OWNER, "password": PASSWORD, "first_name": "Alex"}
    assert b.post("/api/signup", json=body).status_code == 403  # no key: anyone could claim the owner's email
    assert b.post("/api/signup", json={**body, "setup_key": "argus_wrong"}).status_code == 403
    b, _secret, codes = claim_owner(server, clock)
    assert len(codes) == 10
    me = b.get("/api/me").json()
    assert me["platform_admin"] is True and me["display_name"] == "Alex" and me["auth"] == "session"
    assert b.post("/api/signup", json={**body, "setup_key": ADMIN_KEY}).status_code == 409  # once


def test_half_signed_in_browsers_can_do_nothing_else(server, clock):
    b = browser(server)
    b.post("/api/signup", json={"email": OWNER, "password": PASSWORD, "first_name": "Alex", "setup_key": ADMIN_KEY})
    assert b.get("/api/signin/state").json()["stage"] == "enrol"
    for path in ("/api/me", "/api/investigations", "/api/cases", "/api/account"):
        assert b.get(path).status_code == 401, path


def test_sign_in_needs_the_password_then_a_fresh_code(server, clock):
    _, secret, _ = claim_owner(server, clock)
    b = browser(server)
    assert b.post("/api/signin", json={"email": OWNER, "password": "wrong password here"}).status_code == 401
    assert b.post("/api/signin", json={"email": "nobody@argus.test", "password": PASSWORD}).status_code == 401
    assert b.post("/api/signin", json={"email": OWNER, "password": PASSWORD}).json() == {"stage": "mfa"}
    assert b.get("/api/me").status_code == 401  # the password alone opens nothing
    assert b.post("/api/signin/code", json={"code": "000000"}).status_code == 401
    code = clock.code(secret)
    assert b.post("/api/signin/code", json={"code": code}).json()["stage"] == "full"
    assert b.get("/api/me").status_code == 200
    again = browser(server)  # the same code, intercepted, never works twice
    again.post("/api/signin", json={"email": OWNER, "password": PASSWORD})
    assert again.post("/api/signin/code", json={"code": code}).status_code == 401


def test_five_wrong_passwords_lock_the_account(server, clock):
    claim_owner(server, clock)
    b = browser(server)
    for _ in range(account_auth_routes.LOCK_AFTER):
        b.post("/api/signin", json={"email": OWNER, "password": "wrong password here"})
    locked = b.post("/api/signin", json={"email": OWNER, "password": PASSWORD})
    assert locked.status_code == 423  # even the right password, until it unlocks
    assert any("locked" in m["Subject"] for m in server.outbox)


def test_a_recovery_code_works_once(server, clock):
    _, _, codes = claim_owner(server, clock)
    for expected in (200, 401):
        b = browser(server)
        b.post("/api/signin", json={"email": OWNER, "password": PASSWORD})
        assert b.post("/api/signin/code", json={"code": codes[0]}).status_code == expected
    assert any("recovery code" in m["Subject"] for m in server.outbox)


def test_sign_up_is_by_invitation_unless_the_owner_opens_it(server, clock, make_client):
    b = browser(server)
    body = {"email": "sam@example.test", "password": "sams long pass phrase", "first_name": "Sam", "last_name": "Lee"}
    assert b.post("/api/signup", json=body).status_code == 403
    server.app.state.settings.public_signup = True
    r = b.post("/api/signup", json=body)
    assert r.status_code == 201 and r.json() == {"stage": "verify"}
    mail = next(m for m in server.outbox if m["To"] == "sam@example.test")
    code = mail["Subject"].rsplit(" ", 1)[1]
    assert b.post("/api/signup/verify", json={"code": "999999" if code != "999999" else "000000"}).status_code == 422
    assert b.post("/api/signup/verify", json={"code": code}).json() == {"stage": "enrol"}
    enrol(b, clock)
    me = b.get("/api/me").json()
    assert me["platform_admin"] is False and me["display_name"] == "Sam"
    assert [(w["name"], w["role"]) for w in me["workspaces"]] == [("Sam's workspace", "admin")]
    assert b.post("/api/signup", json=body).status_code == 409


def test_without_email_nobody_can_sign_up_publicly(server):
    server.app.state.settings.public_signup = True
    server.app.state.settings.smtp_host = None  # addresses could not be confirmed
    r = browser(server).post("/api/signup", json={"email": "x@example.test", "password": "a long pass phrase x",
                                                  "first_name": "X"})  # fmt: skip
    assert r.status_code == 403


def test_your_account_profile_and_security(server, clock):
    b, _secret, _ = claim_owner(server, clock)
    assert b.patch("/api/account", json={"preferred_name": "Lex"}).json() == {"display_name": "Lex"}
    assert b.get("/api/me").json()["display_name"] == "Lex"
    account = b.get("/api/account").json()
    assert account["owner"] is True and account["mfa_enrolled"] and account["recovery_left"] == 10
    assert any(s["current"] for s in account["sessions"])
    codes = b.post("/api/account/recovery-codes").json()["recovery_codes"]  # signed in moments ago: fresh enough
    assert len(codes) == 10
    changed = b.post("/api/account/password", json={"current_password": PASSWORD,
                                                    "new_password": "a brand new pass phrase"})  # fmt: skip
    assert changed.status_code == 200
    b2 = browser(server)
    assert b2.post("/api/signin", json={"email": OWNER, "password": PASSWORD}).status_code == 401


def test_password_reset_by_email_keeps_the_authenticator(server, clock):
    claim_owner(server, clock)
    b = browser(server)
    assert b.post("/api/password-reset", json={"email": OWNER}).status_code == 202
    assert b.post("/api/password-reset", json={"email": "nobody@argus.test"}).status_code == 202  # same answer
    link = next(m for m in server.outbox if "Reset" in m["Subject"]).get_content()
    token = link.split("?reset=")[1].split()[0]
    assert (
        b.post(
            "/api/password-reset/confirm", json={"token": token, "password": "new pass phrase after reset"}
        ).status_code
        == 200
    )
    assert (
        b.post("/api/password-reset/confirm", json={"token": token, "password": "another pass phrase x"}).status_code
        == 400
    )
    assert b.post("/api/signin", json={"email": OWNER, "password": "new pass phrase after reset"}).json() == {
        "stage": "mfa"
    }


def test_the_owners_account_opens_the_console_without_a_second_sign_in(server, clock):
    b, secret, _ = claim_owner(server, clock)
    assert b.post("/api/owner-gate").status_code == 200
    state = b.get("/api/owner/state").json()
    assert state["account"] is True and state["stage"] == "full" and state["email"] == OWNER
    assert b.get("/api/owner/security").json()["account"] is True
    assert b.post("/api/owner/confirm", json={"code": clock.code(secret)}).status_code == 200


def test_an_owner_with_the_old_console_sign_in_keeps_their_authenticator(server, clock):
    secret = totp.new_secret()
    box = owner_mod.box(server.app.state.settings)
    codes = owner_mod.new_recovery_codes()

    async def legacy():
        await server.app.state.owner.create(email=OWNER, password_hash="x", recovery_hashes=[owner_mod.recovery_hash(c) for c in codes],
                                            totp_sealed=box.seal({"secret": secret}, owner_mod.TOTP_CONTEXT))  # fmt: skip

    server.portal.call(legacy)
    b = browser(server)
    r = b.post("/api/signup", json={"email": OWNER, "password": PASSWORD, "first_name": "Alex", "setup_key": ADMIN_KEY})
    assert r.json() == {"stage": "mfa"}  # no new QR code: the same app entry
    assert b.post("/api/signin/code", json={"code": clock.code(secret)}).json()["stage"] == "full"
    other = browser(server)
    other.post("/api/signin", json={"email": OWNER, "password": PASSWORD})
    assert other.post("/api/signin/code", json={"code": codes[0]}).status_code == 200  # recovery codes moved too


def test_the_sign_in_page_offers_accounts_not_api_keys(server, make_client):
    config = browser(server).get("/api/auth/config").json()
    assert config["accounts"]["enabled"] is True and config["api_keys"] is False
    assert config["accounts"]["password_reset"] is True
    assert "owner" not in str(config)  # nothing on the sign-in page says this server has an owner


def test_the_owners_email_looks_like_any_taken_email(server, clock):
    server.app.state.settings.public_signup = True
    body = {"email": OWNER, "password": PASSWORD, "first_name": "Alex"}
    unclaimed = browser(server).post("/api/signup", json=body)
    assert unclaimed.status_code == 409 and "owner" not in unclaimed.text.lower()
    claim_owner(server, clock)
    assert browser(server).post("/api/signup", json=body).json() == unclaimed.json()


def test_single_sign_on_also_asks_for_an_authenticator_code(sso, clock):  # noqa: F811
    make, _idp, login = sso
    client = make(mfa_for_single_sign_on="true", encryption_key="k" * 40)
    client.headers.pop("Authorization", None)
    client.headers.update(ORIGIN)
    back = login(client, return_to="/cases", email="pat@example.test", email_verified=True)
    assert back.status_code == 303 and back.headers["location"] == "/"  # to the code step, not straight in
    assert client.get("/api/signin/state").json()["stage"] == "enrol"
    assert client.get("/api/me").status_code == 401
    secret, _ = enrol(client, clock)
    assert client.get("/api/me").status_code == 200
    client.post("/api/auth/logout")
    login(client, email="pat@example.test", email_verified=True)
    assert client.get("/api/signin/state").json()["stage"] == "mfa"  # set up once, asked every time
    assert client.post("/api/signin/code", json={"code": clock.code(secret)}).json()["stage"] == "full"
