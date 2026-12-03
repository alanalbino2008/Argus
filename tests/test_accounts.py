"""Billing accounts on a server that charges for Argus, and the password rules every account follows."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from argus.accounts.passwords import hash_password, verify_password, weakness


def test_passwords():
    stored = hash_password("correct horse battery")
    assert stored.startswith("scrypt$") and verify_password("correct horse battery", stored)
    assert not verify_password("correct horse batterY", stored) and not verify_password("x", "garbage")
    assert hash_password("same password!") != hash_password("same password!")  # salted
    assert weakness("short", "a@b.test") and weakness("jane.roe@example.org", "jane.roe@example.org")
    assert weakness("aaaaaaaaaaaa", "a@b.test") and weakness("password123", "a@b.test")
    assert weakness("correct horse battery", "jane@example.org") is None


@pytest.fixture
def service(make_client):
    return make_client(hosted_plans="true", public_url="http://testserver", monitors_enabled="false")


def billing_account(c, email="jane@example.org"):
    return c.portal.call(lambda: c.app.state.subscribers.create(
        email=email, name="Jane", password_hash="", plan="trial", status="trialing",
        valid_until=datetime.now(timezone.utc) + timedelta(days=14)))  # fmt: skip


def test_the_owner_manages_billing_accounts(service):
    acc = billing_account(service)["id"]
    assert [a["id"] for a in service.get("/api/accounts").json()] == [acc]
    changed = service.patch(f"/api/accounts/{acc}", json={"plan": "professional", "status": "active"}).json()
    assert (changed["plan"], changed["status"]) == ("professional", "active")
    assert service.patch(f"/api/accounts/{acc}", json={"plan": "byok"}).status_code == 422  # no such plan now
    assert service.post(f"/api/accounts/{acc}/credits", json={"amount": 25, "kind": "adjustment",
                                                              "detail": "goodwill"}).status_code == 200  # fmt: skip
    ledger = service.get(f"/api/accounts/{acc}/credits").json()["ledger"]
    assert any(e["delta"] == 25 for e in ledger)
    assert service.patch("/api/accounts/acc_x", json={"status": "active"}).status_code == 404
    actions = [e["action"] for e in service.get("/api/audit?limit=20").json()]
    assert {"account.update", "account.credits"} <= set(actions)


def test_account_administration_is_for_platform_admins(service):
    key = service.post("/api/keys", json={"name": "vic", "role": "viewer"}).json()["key"]
    assert service.get("/api/accounts", headers={"Authorization": f"Bearer {key}"}).status_code == 403


def test_only_on_a_server_that_charges(client):
    assert client.get("/api/accounts").status_code == 404


def test_the_desktop_account_service_is_gone(service):
    """Licences for the desktop app, its sign-in, password resets and teams went in 1.139.0."""
    for path in ("/api/accounts/token", "/api/accounts/signup", "/api/accounts/refresh", "/api/accounts/sign-out",
                 "/api/accounts/password-reset", "/api/connect/balance", "/api/teams/invite"):  # fmt: skip
        assert service.post(path, json={}).status_code in (404, 405), path
    assert service.get("/api/accounts/public-key").status_code == 404
    assert service.get("/join-team").status_code == 404 and service.get("/reset-password").status_code == 404


def test_the_python_client_can_manage_subscriptions(service):
    import sys
    from pathlib import Path

    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "clients" / "python"))
    from argus_client import ArgusClient

    billing_account(service)
    argus = ArgusClient(http=service)
    account = argus.subscription_accounts()[0]
    updated = argus.set_subscription(account["id"], plan="professional", status="active", billing_reference="cus_123")
    assert updated["plan"] == "professional" and updated["billing_reference"] == "cus_123"
    assert argus.add_credits(account["id"], 100, detail="paid by invoice")["purchased"] == 100
