"""Plans: what each includes, and what a plan without a feature is told."""

from __future__ import annotations

from argus.accounts import features, hosted
from argus.accounts.plans import PLANS
from argus.storage.subscriber_repo import monthly_allowance


def test_what_each_plan_includes():
    assert list(PLANS) == ["trial", "personal", "professional", "business"]  # no desktop-only plans
    assert monthly_allowance("personal") == 500 and monthly_allowance("business", seats=3) == 3000
    assert set(PLANS["professional"]["features"]) == {"monitoring", "branded_reports", "playbooks"}
    assert PLANS["business"]["per_seat"] and "team" in PLANS["business"]["features"]
    assert (
        features.needed("/api/monitors") == "monitoring" and features.needed("/api/cases/c1/playbooks") == "playbooks"
    )
    assert features.needed("/api/reports/branding") == "branded_reports" and features.needed("/api/cases") is None
    message = hosted.upgrade_message("monitoring")
    assert "Professional and Business plans" in message and "Free trial" not in message
