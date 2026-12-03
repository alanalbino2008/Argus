"""Customers' welcome and trial emails (1.142.0)."""

from __future__ import annotations

from datetime import datetime, timedelta

from tests.test_accounts_signin import claim_owner, clock  # noqa: F401 - the authenticator's clock
from tests.test_accounts_signin import server as accounts_server  # noqa: F401
from tests.test_hosted_plans import (
    charging,
    server,  # noqa: F401
    sign_up,
    stripe_fake,  # noqa: F401
)


def mail_to(server, email):  # noqa: F811
    return [m for m in server.outbox if m["To"] == email]


def subjects(server, email):  # noqa: F811
    return [m["Subject"] for m in mail_to(server, email)]


def test_a_new_customer_is_welcomed_once(server, clock):  # noqa: F811
    charging(server)
    sign_up(server, clock)
    welcome = [m for m in mail_to(server, "sam@example.test") if m["Subject"] == "Welcome to Argus"]
    assert len(welcome) == 1
    body = welcome[0].get_content()
    assert "Hello Sam" in body and "free trial" in body and "http://testserver/?plan=1" in body
    from argus.accounts import customer_emails

    user = server.portal.call(server.app.state.users.find_by_email, "sam@example.test")
    assert server.portal.call(customer_emails.welcome, server.app, user) is False  # once


def test_someone_invited_is_welcomed_to_the_team(server, clock):  # noqa: F811
    charging(server)
    sam = sign_up(server, clock)
    sam.post("/api/plan/trial")
    ws = sam.get("/api/me").json()["workspaces"][0]["id"]
    sam.post(f"/api/workspaces/{ws}/members", json={"email": "kim@example.test", "role": "analyst"})
    sign_up(server, clock, email="kim@example.test", first="Kim")
    body = next(m for m in mail_to(server, "kim@example.test") if m["Subject"] == "Welcome to Argus").get_content()
    assert "joined your team's workspace" in body and "free trial" not in body


def test_no_welcome_without_charging_or_for_the_owner(server, clock):  # noqa: F811
    sign_up(server, clock)  # charging is off
    assert "Welcome to Argus" not in subjects(server, "sam@example.test")
    charging(server)
    claim_owner(server, clock)
    assert all(m["Subject"] != "Welcome to Argus" for m in server.outbox)


def trial(server, clock):  # noqa: F811
    charging(server)
    b = sign_up(server, clock)
    until = datetime.fromisoformat(b.post("/api/plan/trial").json()["valid_until"])
    server.outbox.clear()
    return b, until


def test_a_reminder_before_the_trial_ends_and_a_note_when_it_has(server, clock):  # noqa: F811
    _b, until = trial(server, clock)
    run = server.app.state.customer_emails.run_once
    assert server.portal.call(run, until - timedelta(days=5)) == []  # too early
    sent = server.portal.call(run, until - timedelta(days=2))
    assert [k for k, _ in sent] == ["trial_ending"]
    assert subjects(server, "sam@example.test") == ["Your Argus trial ends in 2 days"]
    assert server.portal.call(run, until - timedelta(days=1)) == []  # once
    assert [k for k, _ in server.portal.call(run, until + timedelta(hours=3))] == ["trial_ended"]
    ended = mail_to(server, "sam@example.test")[-1]
    assert ended["Subject"] == "Your Argus trial has ended" and "read-only" in ended.get_content()
    assert server.portal.call(run, until + timedelta(days=2)) == []  # once


def test_no_trial_emails_long_after_or_once_paid(server, clock):  # noqa: F811
    _b, until = trial(server, clock)
    run = server.app.state.customer_emails.run_once
    assert server.portal.call(run, until + timedelta(days=10)) == []  # long over: nothing
    account = server.portal.call(server.app.state.subscribers.list_accounts)[0]
    server.portal.call(lambda: server.app.state.subscribers.update(account["id"], plan="personal", status="active"))
    assert server.portal.call(run, until - timedelta(days=2)) == []


def test_the_owner_can_turn_them_off(server, clock):  # noqa: F811
    _b, until = trial(server, clock)
    server.app.state.settings.customer_emails = False
    assert server.portal.call(server.app.state.customer_emails.run_once, until - timedelta(days=2)) == []
    assert server.outbox == []
