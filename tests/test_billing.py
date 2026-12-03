"""Payments: Stripe's webhook keeping workspaces' billing accounts up to date, and how Stripe is spoken to."""

from __future__ import annotations

import json
import threading
import time
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qsl, urlsplit

import pytest

from argus.accounts import stripe_billing as stripe
from argus.core.settings import Settings

SECRET = "whsec_test_secret"
PERIOD_END = int((datetime.now(timezone.utc) + timedelta(days=30)).timestamp())


# ---------------------------------------------------------------------------- a stand-in for Stripe
class FakeStripe(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self):
        self.calls: list[tuple[str, str, dict, dict]] = []  # method, path, form, headers
        self.subscriptions: dict[str, dict] = {}
        self.charges: dict[str, dict] = {}
        super().__init__(("127.0.0.1", 0), StripeHandler)
        threading.Thread(target=self.serve_forever, daemon=True).start()

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.server_address[1]}"


class StripeHandler(BaseHTTPRequestHandler):
    def _record(self, form):
        self.server.calls.append((self.command, urlsplit(self.path).path, form, dict(self.headers)))

    def do_GET(self):
        s, path = self.server, urlsplit(self.path)
        form = dict(parse_qsl(path.query))
        self._record(form)
        if self.headers.get("Authorization") != "Bearer sk_test_argus":
            return self._send(401, {"error": {"message": "Invalid API key"}})
        if path.path.startswith("/v1/prices/"):
            pid = path.path.rsplit("/", 1)[1]
            amounts = {"price_personal": (1500, "month"), "price_pro": (4900, "month"), "price_c500": (1000, None)}
            if pid not in amounts:
                return self._send(404, {"error": {"message": "No such price"}})
            amount, interval = amounts[pid]
            return self._send(200, {"id": pid, "unit_amount": amount, "currency": "gbp",
                                    "tax_behavior": "exclusive" if pid == "price_pro" else "unspecified",
                                    "recurring": {"interval": interval} if interval else None})  # fmt: skip
        if path.path.startswith("/v1/subscriptions/"):
            sub = s.subscriptions.get(path.path.rsplit("/", 1)[1])
            return self._send(200, sub) if sub else self._send(404, {"error": {"message": "No such subscription"}})
        if path.path == "/v1/prices":
            return self._send(200, {"object": "list", "data": []})
        if path.path.startswith("/v1/charges/"):
            charge = s.charges.get(path.path.rsplit("/", 1)[1])
            return self._send(200, charge) if charge else self._send(404, {"error": {"message": "No such charge"}})
        if path.path == "/v1/subscriptions":
            subs = [x for x in s.subscriptions.values() if x["customer"] == form.get("customer")]
            return self._send(200, {"data": subs})
        return self._send(404, {"error": {"message": "nope"}})

    def do_POST(self):
        form = dict(parse_qsl(self.rfile.read(int(self.headers.get("Content-Length", 0))).decode()))
        self._record(form)
        if self.path == "/v1/checkout/sessions":
            return self._send(200, {"id": "cs_test_1", "url": "https://checkout.stripe.com/c/pay/cs_test_1"})
        if self.path == "/v1/customers":
            return self._send(200, {"id": "cus_prefilled", "email": form.get("email")})
        if self.path.startswith("/v1/customers/") and self.path.endswith("/tax_ids"):
            if form.get("value", "").startswith("BAD"):
                return self._send(400, {"error": {"message": "Invalid value for gb_vat."}})
            return self._send(200, {"id": "txi_1", "type": form.get("type"), "value": form.get("value")})
        if self.path == "/v1/billing_portal/sessions":
            return self._send(200, {"url": "https://billing.stripe.com/p/session/test_1"})
        if self.path.startswith("/v1/subscriptions/"):  # change a plan or its seats in place
            sub = self.server.subscriptions.get(self.path.rsplit("/", 1)[1])
            if sub is None:
                return self._send(404, {"error": {"message": "No such subscription"}})
            item = sub["items"]["data"][0]
            if form.get("items[0][id]") != item["id"]:
                return self._send(400, {"error": {"message": "No such subscription item"}})
            item["price"] = {"id": form.get("items[0][price]", item["price"]["id"])}
            item["quantity"] = int(form.get("items[0][quantity]", item.get("quantity", 1)))
            return self._send(200, sub)
        return self._send(404, {"error": {"message": "nope"}})

    def do_DELETE(self):
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        self._record({})
        if self.path.startswith("/v1/customers/"):
            return self._send(200, {"id": self.path.rsplit("/", 1)[1], "deleted": True})
        if self.path.startswith("/v1/subscriptions/"):  # cancel now
            sub = self.server.subscriptions.get(self.path.rsplit("/", 1)[1])
            if sub is None:
                return self._send(404, {"error": {"message": "No such subscription"}})
            sub["status"] = "canceled"
            return self._send(200, sub)
        return self._send(404, {"error": {"message": "nope"}})

    def _send(self, status, payload):
        data = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args):
        pass


@pytest.fixture
def fake_stripe():
    s = FakeStripe()
    yield s
    s.shutdown()


@pytest.fixture
def service(make_client, fake_stripe, monkeypatch):
    from argus.api import billing_routes

    monkeypatch.setattr(billing_routes, "_prices", {})
    return make_client(hosted_plans="true", public_url="http://testserver", monitors_enabled="false",
                       stripe_secret_key="sk_test_argus", stripe_webhook_secret=SECRET, stripe_api_url=fake_stripe.url,
                       stripe_price_personal="price_personal", stripe_price_professional="price_pro")  # fmt: skip


def event(kind, obj, *, eid=None):
    return {"id": eid or f"evt_{time.time_ns()}", "type": kind, "livemode": False, "data": {"object": obj}}


def deliver(c, evt, *, secret=SECRET, stamp=None):
    body = json.dumps(evt).encode()
    return c.post("/api/billing/webhook", content=body,
                  headers={"Stripe-Signature": stripe.sign(body, secret, stamp), "Content-Type": "application/json"})  # fmt: skip


def subscription(sid="sub_1", status="active", price="price_personal", customer="cus_1", account_id=None, **extra):
    return {"id": sid, "object": "subscription", "status": status, "customer": customer,
            "metadata": {"account_id": account_id} if account_id else {},
            "items": {"data": [{"id": f"si_{sid}", "price": {"id": price}, "current_period_end": PERIOD_END}]},
            **extra}  # fmt: skip


# ---------------------------------------------------------------------------- the pieces
def test_webhook_signatures():
    body = b'{"id": "evt_1", "type": "invoice.paid"}'
    now = time.time()
    assert stripe.verify_event(body, stripe.sign(body, SECRET), SECRET)["id"] == "evt_1"
    for header, why in (("", "malformed"), (stripe.sign(body, "whsec_other"), "does not match"),
                        (stripe.sign(body + b" ", SECRET), "does not match"),
                        (stripe.sign(body, SECRET, int(now) - 600), "too old")):  # fmt: skip
        with pytest.raises(stripe.BillingError, match=why):
            stripe.verify_event(body, header, SECRET, now)
    # Stripe may sign with two secrets while one is being rotated
    both = stripe.sign(body, SECRET) + "," + stripe.sign(body, "whsec_other").split(",")[1]
    assert stripe.verify_event(body, both, SECRET)["type"] == "invoice.paid"


def test_what_is_on_sale_and_how_stripe_is_spoken_to():
    settings = Settings(stripe_price_personal="price_a")
    assert stripe.plan_prices(settings) == {"personal": "price_a"}
    assert stripe.plan_for_price(settings, "price_a") == "personal" and stripe.plan_for_price(settings, "x") is None
    form = stripe._form({"mode": "subscription", "line_items": [{"price": "p", "quantity": 1}],
                         "metadata": {"account_id": "acc_1"}, "skip": None, "flag": True})  # fmt: skip
    assert form == [("mode", "subscription"), ("line_items[0][price]", "p"), ("line_items[0][quantity]", "1"),
                    ("metadata[account_id]", "acc_1"), ("flag", "true")]  # fmt: skip
    old_api = {"current_period_end": PERIOD_END, "status": "active"}
    assert (
        stripe.period_end(old_api)
        == stripe.period_end(subscription())
        == datetime.fromtimestamp(PERIOD_END, tz=timezone.utc)
    )
    assert not stripe.enabled(settings)


# ---------------------------------------------------------------------------- the webhook
def account(c, plan="trial", status="trialing"):
    """A workspace's billing account (what choosing a plan creates)."""
    made = c.portal.call(lambda: c.app.state.subscribers.create(
        email="jane@example.org", name="Jane", password_hash="", plan=plan, status=status,
        valid_until=datetime.now(timezone.utc) + timedelta(days=14)))  # fmt: skip
    return made["id"]


def test_subscribing_renewing_failing_and_cancelling(service, fake_stripe):
    c = service
    acc = account(c)
    fake_stripe.subscriptions["sub_1"] = subscription(account_id=acc)
    unsigned = c.post("/api/billing/webhook", content=b"{}", headers={"Stripe-Signature": "t=1,v1=00"})
    assert unsigned.status_code == 400
    done = event("checkout.session.completed", {"id": "cs_test_1", "mode": "subscription", "customer": "cus_1",
                                                "subscription": "sub_1", "client_reference_id": acc,
                                                "metadata": {"account_id": acc}}, eid="evt_paid")  # fmt: skip
    assert deliver(c, done).json() == {"received": True, "applied": True}
    assert deliver(c, done).json()["duplicate"] is True  # re-sent: applied once only
    got = c.get(f"/api/accounts/{acc}").json()
    assert (got["plan"], got["status"], got["billing_reference"]) == ("personal", "active", "cus_1")
    assert got["valid_until"].startswith(datetime.fromtimestamp(PERIOD_END, tz=timezone.utc).date().isoformat())

    # an upgrade mid-month: the bigger allowance is there straight away
    balance = lambda: c.get(f"/api/accounts/{acc}/credits").json()  # noqa: E731
    assert balance()["allowance_remaining"] == 500
    fake_stripe.subscriptions["sub_1"] = subscription(price="price_pro", account_id=acc)
    deliver(c, event("customer.subscription.updated", subscription(account_id=acc)))  # stale copy: Stripe's now wins
    assert c.get(f"/api/accounts/{acc}").json()["plan"] == "professional"
    assert balance()["allowance_remaining"] == 2000 and balance()["allowance"] == 2000

    # a renewal payment fails: still usable while Stripe retries
    fake_stripe.subscriptions["sub_1"] = subscription(status="past_due", price="price_pro", account_id=acc)
    deliver(c, event("customer.subscription.updated", fake_stripe.subscriptions["sub_1"]))
    got = c.get(f"/api/accounts/{acc}").json()
    until = datetime.fromisoformat(got["valid_until"])
    assert got["status"] == "past_due" and until >= datetime.now(timezone.utc) + timedelta(days=6)

    # cancelled at the end of the period: Stripe sends "deleted" when the period is over
    ended = subscription(status="canceled", price="price_pro", account_id=acc, ended_at=int(time.time()))
    fake_stripe.subscriptions["sub_1"] = ended
    deliver(c, event("customer.subscription.deleted", ended))
    got = c.get(f"/api/accounts/{acc}").json()
    assert got["status"] == "cancelled" and datetime.fromisoformat(got["valid_until"]) <= datetime.now(timezone.utc)
    actions = [e["action"] for e in c.get("/api/audit?limit=100").json()]
    assert "billing.subscription" in actions
    assert all(h.get("Authorization") == "Bearer sk_test_argus" for *_x, h in fake_stripe.calls)


def test_an_old_subscription_ending_does_not_cancel_a_new_one(service, fake_stripe):
    c = service
    acc = account(c)
    fake_stripe.subscriptions["sub_new"] = subscription("sub_new", account_id=acc)
    deliver(c, event("customer.subscription.created", fake_stripe.subscriptions["sub_new"]))
    old = subscription("sub_old", status="canceled", account_id=acc, ended_at=int(time.time()))
    fake_stripe.subscriptions["sub_old"] = old
    deliver(c, event("customer.subscription.deleted", old))
    assert c.get(f"/api/accounts/{acc}").json()["status"] == "active"


def test_a_paid_credit_purchase_is_added_once(service):
    """Credits paid for in Stripe (a payment made with the account's id and a number of credits) are added once."""
    c = service
    acc = account(c, plan="personal", status="active")
    balance = lambda: c.get(f"/api/accounts/{acc}/credits").json()  # noqa: E731
    start = balance()["purchased"]
    unpaid = event("checkout.session.completed", {"id": "cs_2", "mode": "payment", "payment_status": "unpaid",
                                                  "customer": "cus_9", "metadata": {"account_id": acc, "credits": "500"}})  # fmt: skip
    deliver(c, unpaid)
    assert balance()["purchased"] == start  # a bank transfer still pending: nothing yet
    paid = event("checkout.session.async_payment_succeeded",
                 {**unpaid["data"]["object"], "payment_status": "paid"}, eid="evt_credits")  # fmt: skip
    assert deliver(c, paid).json()["applied"] is True
    assert deliver(c, paid).json()["duplicate"] is True
    assert balance()["purchased"] == start + 500  # added exactly once
    assert c.get(f"/api/accounts/{acc}").json()["billing_reference"] == "cus_9"


def test_events_that_do_not_apply(service):
    c = service
    other = deliver(c, event("invoice.created", {"id": "in_1"}))
    assert other.json() == {"received": True, "applied": False}
    stranger = deliver(c, event("customer.subscription.deleted", subscription("sub_x", customer="cus_unknown")))
    assert stranger.json()["applied"] is False


def test_only_on_a_server_that_charges(make_client):
    c = make_client(public_url="http://testserver", monitors_enabled="false")
    assert c.post("/api/billing/webhook", content=b"{}").status_code == 404
    for gone in ("/api/billing/catalogue", "/api/billing/checkout", "/api/billing/portal"):
        assert c.post(gone, json={}).status_code in (404, 405)
    charging = make_client(hosted_plans="true", public_url="http://testserver", monitors_enabled="false")
    assert charging.post("/api/billing/webhook", content=b"{}").status_code == 503  # no webhook secret yet
