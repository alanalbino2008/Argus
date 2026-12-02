"""Argus as a service (1.132.0): your details after signing up, plans for signed-up workspaces (a free trial,
Stripe), what a plan allows, seats and invitations."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from argus.accounts import hosted
from tests.test_accounts_signin import (
    OWNER,
    browser,
    claim_owner,
    clock,  # noqa: F401 - the authenticator's clock
    enrol,
)
from tests.test_accounts_signin import server as accounts_server  # noqa: F401
from tests.test_billing import SECRET, FakeStripe, deliver, event, subscription

CASE = {"title": "Fraud ring", "purpose": "Internal fraud investigation, ticket SEC-9", "confirmed": True}
MON = {"target": "example.com", "interval_hours": 24, "max_depth": 1, "purpose": "Own estate", "authorized": True}
ADDRESS = {"line1": "1 High Street", "city": "London", "postcode": "EC1A 1AA", "country": "GB"}


@pytest.fixture
def stripe_fake():
    s = FakeStripe()
    yield s
    s.shutdown()


@pytest.fixture
def server(accounts_server, stripe_fake):  # noqa: F811
    settings = accounts_server.app.state.settings
    settings.public_signup = True
    from pydantic import SecretStr

    settings.stripe_secret_key, settings.stripe_webhook_secret = SecretStr("sk_test_argus"), SecretStr(SECRET)
    settings.stripe_api_url = stripe_fake.url
    settings.stripe_price_personal, settings.stripe_price_professional = "price_personal", "price_pro"
    settings.stripe_price_business = "price_business"
    hosted.forget()
    accounts_server.stripe = stripe_fake
    yield accounts_server
    hosted.forget()


def sign_up(server, clock, email="sam@example.test", first="Sam"):  # noqa: F811
    b = browser(server)
    r = b.post("/api/signup", json={"email": email, "password": "sams long pass phrase", "first_name": first})
    assert r.status_code == 201, r.text
    code = next(m for m in reversed(server.outbox) if m["To"] == email)["Subject"].rsplit(" ", 1)[1]
    b.post("/api/signup/verify", json={"code": code})
    enrol(b, clock)
    return b


def charging(server, on=True):
    server.app.state.settings.hosted_plans = on
    hosted.forget()


def test_a_new_account_gives_its_details_once(server, clock):  # noqa: F811
    b = sign_up(server, clock)
    onboarding = b.get("/api/me").json()["onboarding"]
    assert onboarding["details"] is True and onboarding["customer"] is True and onboarding["plan"] is False
    business = {"first_name": "Sam", "last_name": "Lee", "preferred_name": "Sammy", "account_type": "business"}
    assert b.post("/api/account/details", json={**business, "business_name": "Lee Intel"}).status_code == 422
    saved = b.post("/api/account/details", json={**business, "business_name": "Lee Intel", "address": ADDRESS})
    assert saved.json() == {"saved": True, "display_name": "Sammy"}
    me = b.get("/api/me").json()
    assert me["onboarding"]["details"] is False and me["display_name"] == "Sammy"
    assert [w["name"] for w in me["workspaces"]] == ["Lee Intel"]
    details = b.get("/api/account/details").json()
    assert details["account_type"] == "business" and details["address"]["postcode"] == "EC1A 1AA"


def test_the_owner_is_never_asked(server, clock):  # noqa: F811
    b, _, _ = claim_owner(server, clock)
    assert b.get("/api/me").json()["onboarding"] is None


def test_without_charging_everything_is_free(server, clock):  # noqa: F811
    b = sign_up(server, clock)
    assert b.get("/api/plan").json() == {"managed": False, "charging": False}
    assert b.post("/api/cases", json=CASE).status_code in (200, 201)


def test_a_workspace_chooses_a_plan_before_working(server, clock):  # noqa: F811
    charging(server)
    b = sign_up(server, clock)
    assert b.get("/api/me").json()["onboarding"]["plan"] is True
    assert b.post("/api/cases", json=CASE).status_code == 402  # nothing starts without a plan
    plan = b.get("/api/plan").json()
    assert plan["chosen"] is False and plan["trial_available"] and plan["can_manage"]
    assert [p["plan"] for p in plan["plans"]] == ["personal", "professional", "business"]
    started = b.post("/api/plan/trial").json()
    assert started["started"] and started["status"] == "trialing" and "monitoring" in started["features"]
    assert b.post("/api/cases", json=CASE).status_code in (200, 201)
    assert b.post("/api/monitors", json=MON).status_code in (200, 201)  # the trial shows everything
    assert b.post("/api/plan/trial").status_code == 409  # once


def test_a_second_trial_follows_the_person_not_the_workspace(server, clock):  # noqa: F811
    charging(server)
    b = sign_up(server, clock)
    b.post("/api/plan/trial")
    ws = b.get("/api/me").json()["workspaces"][0]["id"]

    async def another():  # a second workspace for the same person, e.g. after deleting the first
        new = await server.app.state.workspaces.create("Again", created_by="sam@example.test")
        user = await server.app.state.users.find_by_email("sam@example.test")
        await server.app.state.workspaces.set_member(new["id"], user["id"], "admin", "test")
        await server.app.state.workspace_billing.ensure(new["id"], user["id"])
        return new["id"]

    second = server.portal.call(another)
    assert second != ws
    again = b.post("/api/plan/trial", headers={"X-Argus-Workspace": second}).json()
    assert again["started"] is False and "trial before" in again["detail"]


def test_an_ended_plan_is_read_only_but_data_can_leave(server, clock):  # noqa: F811
    charging(server)
    b = sign_up(server, clock)
    b.post("/api/plan/trial")
    case = b.post("/api/cases", json=CASE).json()
    ws = b.get("/api/me").json()["workspaces"][0]["id"]

    async def expire():
        billing = await server.app.state.workspace_billing.get(ws)
        await server.app.state.subscribers.update(billing["account_id"],
                                                  valid_until=datetime.now(timezone.utc) - timedelta(days=1))  # fmt: skip

    server.portal.call(expire)
    hosted.forget()
    refused = b.post("/api/cases", json=CASE)
    assert refused.status_code == 402 and refused.headers["X-Argus-Plan"] == "ended"
    assert b.get("/api/cases").status_code == 200  # still readable
    assert b.delete(f"/api/cases/{case['id']}").status_code in (200, 204)  # and removable


def test_paying_through_stripe(server, clock):  # noqa: F811
    charging(server)
    b = sign_up(server, clock)
    page = b.post("/api/plan/checkout", json={"plan": "personal"})
    assert page.status_code == 200 and page.json()["url"].startswith("https://checkout.stripe.com/")
    form = next(f for m, p, f, _ in server.stripe.calls if p == "/v1/checkout/sessions")
    ws = b.get("/api/me").json()["workspaces"][0]["id"]
    assert form["metadata[workspace_id]"] == ws and form["success_url"].endswith("/?plan=1&billing=done")
    account_id = form["metadata[account_id]"]
    assert b.post("/api/cases", json=CASE).status_code == 402  # not paid yet
    sub = subscription(account_id=account_id, price="price_personal")
    server.stripe.subscriptions["sub_1"] = sub
    assert deliver(server, event("customer.subscription.created", sub)).json()["applied"] is True
    plan = b.get("/api/plan").json()
    assert plan["plan"] == "personal" and plan["status"] == "active" and plan["has_billing"]
    assert b.post("/api/cases", json=CASE).status_code in (200, 201)
    upgrade = b.post("/api/monitors", json=MON)  # Personal has no monitoring
    assert upgrade.status_code == 403 and "Professional" in upgrade.json()["detail"]
    assert b.post("/api/plan/portal").json()["url"].startswith("https://billing.stripe.com/")


def test_only_the_payer_changes_the_plan(server, clock):  # noqa: F811
    charging(server)
    payer = sign_up(server, clock)
    payer.post("/api/plan/trial")
    ws = payer.get("/api/me").json()["workspaces"][0]
    assert payer.post(f"/api/workspaces/{ws['id']}/members",
                      json={"email": "kim@example.test", "role": "admin"}).status_code == 202  # fmt: skip
    kim = sign_up(server, clock, email="kim@example.test", first="Kim")
    me = kim.get("/api/me").json()
    assert [w["id"] for w in me["workspaces"]] == [ws["id"]]  # joined, no workspace of their own
    assert me["onboarding"]["customer"] is False and me["onboarding"]["plan"] is False
    assert kim.post("/api/plan/checkout", json={"plan": "business"}).status_code == 403


def test_invitations_let_people_sign_up_when_sign_up_is_closed(server, clock):  # noqa: F811
    b = sign_up(server, clock)
    server.app.state.settings.public_signup = False
    ws = b.get("/api/me").json()["workspaces"][0]["id"]
    stranger = browser(server).post("/api/signup", json={"email": "x@example.test", "password": "a long pass phrase x",
                                                         "first_name": "X"})  # fmt: skip
    assert stranger.status_code == 403
    assert (
        b.post(f"/api/workspaces/{ws}/members", json={"email": "jo@example.test", "role": "analyst"}).status_code == 202
    )
    assert any(m["To"] == "jo@example.test" and "invited you" in m["Subject"] for m in server.outbox)
    jo = sign_up(server, clock, email="jo@example.test", first="Jo")
    assert [(w["id"], w["role"]) for w in jo.get("/api/me").json()["workspaces"]] == [(ws, "analyst")]


def test_one_person_plans_have_no_seats_to_give(server, clock):  # noqa: F811
    charging(server)
    b = sign_up(server, clock)
    ws = b.get("/api/me").json()["workspaces"][0]["id"]
    b.post("/api/plan/checkout", json={"plan": "personal"})
    form = next(f for m, p, f, _ in server.stripe.calls if p == "/v1/checkout/sessions")
    sub = subscription(account_id=form["metadata[account_id]"], price="price_personal")
    server.stripe.subscriptions["sub_1"] = sub
    deliver(server, event("customer.subscription.created", sub))
    refused = b.post(f"/api/workspaces/{ws}/members", json={"email": "jo@example.test", "role": "analyst"})
    assert refused.status_code == 402 and "Business" in refused.json()["detail"]
    assert OWNER  # (shared fixtures)


def _pay(server, b, plan, price, seats=None):
    """Checkout, then Stripe's webhook for the new subscription."""
    b.post("/api/plan/checkout", json={"plan": plan, **({"seats": seats} if seats else {})})
    form = [f for m, p, f, _ in server.stripe.calls if p == "/v1/checkout/sessions"][-1]
    sub = subscription(account_id=form["metadata[account_id]"], price=price)
    if seats:
        sub["items"]["data"][0]["quantity"] = seats
    server.stripe.subscriptions["sub_1"] = sub
    assert deliver(server, event("customer.subscription.created", sub)).json()["applied"] is True
    hosted.forget()


def test_a_business_adds_people_later(server, clock):  # noqa: F811
    charging(server)
    owner = sign_up(server, clock)
    ws = owner.get("/api/me").json()["workspaces"][0]["id"]
    _pay(server, owner, "business", "price_business", seats=2)
    assert owner.get("/api/plan").json()["seats"] == 2
    add = lambda email: owner.post(f"/api/workspaces/{ws}/members", json={"email": email, "role": "analyst"})  # noqa: E731
    assert add("kim@example.test").status_code == 202
    sign_up(server, clock, email="kim@example.test", first="Kim")
    full = add("jo@example.test")
    assert full.status_code == 402 and "2 seats are taken" in full.json()["detail"]
    assert owner.post("/api/plan/seats", json={"seats": 1}).status_code == 409  # two people are in it
    more = owner.post("/api/plan/seats", json={"seats": 3})
    assert more.status_code == 200 and more.json()["seats"] == 3
    change = [f for m, p, f, _ in server.stripe.calls if m == "POST" and p == "/v1/subscriptions/sub_1"][-1]
    assert change["items[0][quantity]"] == "3" and change["proration_behavior"] == "always_invoice"
    assert change["payment_behavior"] == "error_if_incomplete"  # no seats unless paid for
    assert add("jo@example.test").status_code == 202


def test_an_invitation_waits_for_a_free_seat(server, clock):  # noqa: F811
    charging(server)
    owner = sign_up(server, clock)
    ws = owner.get("/api/me").json()["workspaces"][0]["id"]
    _pay(server, owner, "business", "price_business", seats=2)
    for email in ("a@example.test", "b@example.test"):  # two invitations out for one free seat
        assert owner.post(f"/api/workspaces/{ws}/members", json={"email": email, "role": "analyst"}).status_code == 202
    first = sign_up(server, clock, email="a@example.test", first="A")
    second = sign_up(server, clock, email="b@example.test", first="B")
    assert [w["id"] for w in first.get("/api/me").json()["workspaces"]] == [ws]
    assert ws not in [w["id"] for w in second.get("/api/me").json()["workspaces"]]


def test_changing_plan_changes_the_subscription_not_a_second_one(server, clock):  # noqa: F811
    charging(server)
    b = sign_up(server, clock)
    _pay(server, b, "personal", "price_personal")
    sessions = sum(1 for m, p, f, _ in server.stripe.calls if p == "/v1/checkout/sessions")
    changed = b.post("/api/plan/checkout", json={"plan": "professional"})
    assert changed.status_code == 200 and changed.json()["changed"] and changed.json()["plan"] == "professional"
    assert sum(1 for m, p, f, _ in server.stripe.calls if p == "/v1/checkout/sessions") == sessions
    assert b.post("/api/monitors", json=MON).status_code in (200, 201)  # Professional's features, at once
    assert b.post("/api/plan/seats", json={"seats": 3}).status_code == 409  # seats are a Business thing


def test_the_public_home_page(server, clock):  # noqa: F811
    settings = server.app.state.settings
    visitor = browser(server)
    page = visitor.get("/")
    assert page.status_code == 200 and "home.js" in page.text  # sign-up is open: the home page
    assert "home.js" not in visitor.get("/?signin").text and "home.js" not in visitor.get("/?signup=1").text
    info = visitor.get("/api/pricing").json()
    assert info["home_page"] and info["signup"] and info["charging"] is False and info["plans"] == []
    charging(server)
    from argus.api import plan_routes

    plan_routes._public.clear()
    info = visitor.get("/api/pricing").json()
    assert [p["plan"] for p in info["plans"]] == ["personal", "professional", "business"]
    assert "secret" not in str(info).lower() and "price_" not in str([p["price"] for p in info["plans"]])
    member = sign_up(server, clock)  # signed in: straight to the app
    assert "home.js" not in member.get("/").text
    settings.home_page = False
    assert "home.js" not in browser(server).get("/").text
    settings.home_page, settings.public_signup = True, False
    charging(server, False)
    assert "home.js" not in browser(server).get("/").text  # a private server: just the sign-in page
