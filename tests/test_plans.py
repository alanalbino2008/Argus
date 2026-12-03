"""Plans: what each includes, and Business accounts on the account service."""

from __future__ import annotations

from argus.accounts import features, hosted
from argus.accounts import licence as lic
from argus.storage.subscriber_repo import monthly_allowance
from tests import test_teams
from tests.test_account_emails import flush
from tests.test_accounts import GOOD_PHRASE

fake_stripe, service = test_teams.fake_stripe, test_teams.service  # the same fixtures
owner_with_team, payload, sign_in = test_teams.owner_with_team, test_teams.payload, test_teams.sign_in


def test_what_each_plan_includes():
    assert monthly_allowance("byok") == 0 and lic.PLANS["byok"]["max_devices"] == 1
    assert set(lic.PLANS["professional"]["features"]) == {"monitoring", "branded_reports", "playbooks"}
    assert (
        features.needed("/api/monitors") == "monitoring" and features.needed("/api/cases/c1/playbooks") == "playbooks"
    )
    assert features.needed("/api/reports/branding") == "branded_reports" and features.needed("/api/cases") is None
    message = hosted.upgrade_message("monitoring")
    assert "Professional and Business plans" in message and "Free trial" not in message
    token = lic.issue({"id": "a", "email": "a@b.test", "plan": "byok", "status": "active",
                       "valid_until": "2099-01-01T00:00:00+00:00"}, device_id="d" * 16, issuer="x",
                      private=lic.load_private_key(test_teams.PRIVATE), offline_days=14)  # fmt: skip
    assert payload(token)["features"] == [] and payload(token)["plan_label"] == "Bring your own keys"


# ---------------------------------------------------------------------------- Business
def test_business_checkout_and_catalogue(service, fake_stripe):
    c = service
    owner_with_team(c, fake_stripe)
    form = [x for x in fake_stripe.calls if x[1] == "/v1/checkout/sessions"][-1][2]
    assert form["line_items[1][price]"] == "price_setup" and form["line_items[1][quantity]"] == "1"  # one-off set-up
    plans = {p["plan"]: p for p in c.get("/api/billing/catalogue").json()["plans"]}
    assert plans["business"]["per_seat"] and "team" in plans["business"]["features"]
    assert plans["personal"]["features"] == []


def test_the_owner_creates_accounts(service, fake_stripe):
    c = service
    _acc, licence = owner_with_team(c, fake_stripe, seats=4)
    made = c.post("/api/teams/add", json={"licence": licence, "email": "nina@agency.example", "name": "Nina"})
    assert made.status_code == 200 and made.json()["created"] is True
    flush(c)
    mail = [m for m in c.outbox if m["To"] == "nina@agency.example"][-1]
    assert mail["Subject"] == "Olivia created an Argus account for you"
    body = mail.get_body(("plain",)).get_content()
    token = next(line for line in body.splitlines() if "/reset-password#token=" in line).split("#token=", 1)[1]
    assert sign_in(c, "nina@agency.example", "anything at all").status_code == 401  # no usable password yet
    chosen = c.post("/api/accounts/password-reset/confirm", json={"token": token, "password": "ninas own pass phrase"})
    assert chosen.status_code == 200
    nina_licence = sign_in(c, "nina@agency.example", "ninas own pass phrase", "device-nnnnnnnnnnnnnnnn").json()[
        "licence"
    ]
    assert payload(nina_licence)["plan"] == "business" and "team" in payload(nina_licence)["features"]
    flush(c)
    to_nina = [m["Subject"] for m in c.outbox if m["To"] == "nina@agency.example"]
    assert "Your Argus password was changed" not in to_nina  # her first password, not a change

    c.post("/api/accounts/signup", json={"email": "omar@agency.example", "password": GOOD_PHRASE})
    existing = c.post("/api/teams/add", json={"licence": licence, "email": "omar@agency.example"})
    assert existing.json()["invited"] is True  # an existing account is invited, never taken over
    assert [i["email"] for i in c.post("/api/teams/status", json={"licence": licence}).json()["invites"]] == [
        "omar@agency.example"]  # fmt: skip

    nina = payload(nina_licence)["sub"]
    out = c.post("/api/teams/sign-out-member", json={"licence": licence, "member_id": nina})
    assert out.status_code == 200 and "1 computer" in out.json()["detail"]
    assert c.post("/api/accounts/refresh", json={"licence": nina_licence}).status_code == 401  # lost laptop: locked out
    assert c.post("/api/teams/add", json={"licence": nina_licence, "email": "x@agency.example"}).status_code == 403
    actions = [e["action"] for e in c.get("/api/audit?limit=100").json()]
    assert {"team.add_member", "team.sign_out_member"} <= set(actions)
