"""Stripe Tax at checkout (1.141.0): VAT and sales tax worked out by Stripe, from the address and tax number."""

from __future__ import annotations

from argus.api import billing_routes
from argus.api.plan_routes import tax_id_type
from tests.test_accounts_signin import clock  # noqa: F401 - the authenticator's clock
from tests.test_accounts_signin import server as accounts_server  # noqa: F401
from tests.test_hosted_plans import (
    ADDRESS,
    charging,
    server,  # noqa: F401
    sign_up,
    stripe_fake,  # noqa: F401
)

BUSINESS = {"first_name": "Sam", "account_type": "business", "business_name": "Lee Intel", "address": ADDRESS}


def checkout_form(server):  # noqa: F811
    return [f for _m, p, f, _h in server.stripe.calls if p == "/v1/checkout/sessions"][-1]


def tax_on(server, on=True):  # noqa: F811
    server.app.state.settings.stripe_tax = on


def test_without_stripe_tax_checkout_is_unchanged(server, clock):  # noqa: F811
    charging(server)
    b = sign_up(server, clock)
    assert b.post("/api/plan/checkout", json={"plan": "personal"}).status_code == 200
    form = checkout_form(server)
    assert "automatic_tax[enabled]" not in form and "tax_id_collection[enabled]" not in form
    assert not [p for _m, p, _f, _h in server.stripe.calls if p == "/v1/customers"]


def test_stripe_tax_asks_for_the_address_and_tax_number(server, clock):  # noqa: F811
    charging(server)
    tax_on(server)
    b = sign_up(server, clock)  # a person: no address given in Argus, so Stripe's page asks for it
    assert b.post("/api/plan/checkout", json={"plan": "personal"}).status_code == 200
    form = checkout_form(server)
    assert form["automatic_tax[enabled]"] == "true" and form["tax_id_collection[enabled]"] == "true"
    assert form["billing_address_collection"] == "required"
    assert "customer_email" in form and "customer_update[address]" not in form


def test_a_business_starts_with_its_address_and_vat_number(server, clock):  # noqa: F811
    charging(server)
    tax_on(server)
    b = sign_up(server, clock)
    assert b.post("/api/account/details", json={**BUSINESS, "tax_id": "GB123456789"}).status_code == 200
    assert b.post("/api/plan/checkout", json={"plan": "professional"}).status_code == 200
    calls = {p: f for _m, p, f, _h in server.stripe.calls}
    customer = calls["/v1/customers"]
    assert customer["name"] == "Lee Intel" and customer["address[postal_code]"] == "EC1A 1AA"
    assert customer["address[country]"] == "GB" and customer["metadata[account_id]"]
    assert calls["/v1/customers/cus_prefilled/tax_ids"] == {"type": "gb_vat", "value": "GB123456789"}
    form = checkout_form(server)
    assert form["customer"] == "cus_prefilled" and "customer_email" not in form
    assert form["customer_update[address]"] == "auto" and form["customer_update[name]"] == "auto"
    assert b.get("/api/plan").json()["has_billing"] is True  # invoices and payment method from now on


def test_a_refused_tax_number_doesnt_stop_the_payment(server, clock):  # noqa: F811
    charging(server)
    tax_on(server)
    b = sign_up(server, clock)
    b.post("/api/account/details", json={**BUSINESS, "tax_id": "BAD-NUMBER"})
    page = b.post("/api/plan/checkout", json={"plan": "personal"})
    assert page.status_code == 200 and page.json()["url"].startswith("https://checkout.stripe.com/")
    assert checkout_form(server)["customer"] == "cus_prefilled"  # they can type the number on Stripe's page


def test_prices_say_whether_tax_is_added(server, clock, monkeypatch):  # noqa: F811
    monkeypatch.setattr(billing_routes, "_prices", {})
    charging(server)
    plans = {p["plan"]: p for p in server.get("/api/pricing").json()["plans"]}
    assert plans["professional"]["price"]["tax"] == "exclusive"
    assert plans["personal"]["price"]["tax"] is None


def test_tax_number_types():
    assert tax_id_type("gb") == "gb_vat" and tax_id_type("DE") == "eu_vat" and tax_id_type("GR") == "eu_vat"
    assert tax_id_type("US") is None and tax_id_type("") is None
