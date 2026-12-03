"""The plans Argus sells on a server that charges for it (*Charge for Argus on this server*).

Each signed-up workspace has a billing account (a ``subscriber_accounts`` row) with a plan and a status.
Prices and monthly credits here are the defaults shown before Stripe is set up: the owner console changes
them (Settings → Plans), and Stripe's own prices win once it is connected.
"""

from __future__ import annotations

from typing import Any

FULL_STATUSES = {"trialing", "active", "past_due"}  # past_due: the payment is being retried; keep working
STATUSES = ("trialing", "active", "past_due", "cancelled", "suspended")

PRO_FEATURES = ["monitoring", "branded_reports", "playbooks"]
PLANS: dict[str, dict[str, Any]] = {
    # the trial shows everything an individual can buy, so people know what Professional offers
    "trial": {"label": "Free trial", "monthly_credits": 50, "price_monthly": 0, "features": PRO_FEATURES},
    "personal": {"label": "Personal", "monthly_credits": 500, "price_monthly": 19, "features": []},
    "professional": {"label": "Professional", "monthly_credits": 2000, "price_monthly": 49, "features": PRO_FEATURES},
    # one workspace pays per seat; members share its credits
    "business": {
        "label": "Business",
        "monthly_credits": 1000,
        "price_monthly": 29,  # per seat
        "per_seat": True,
        "features": [*PRO_FEATURES, "team"],
    },
}
