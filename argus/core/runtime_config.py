"""Settings the owner changes from the owner console, without touching files or the terminal.

* **What can be changed** is a fixed list (``FIELDS``): payments, email, accounts and trials,
  the paid data sources' keys, plan allowances, and who may administer the server. Each has a
  label, help text and a check, so a typo is caught before it is saved.
* **Where it is kept**: in the database. Secrets (API keys, passwords) are encrypted with the
  owner's encryption, and are never shown back: only whether they are set and their last four
  characters.
* **Precedence**: a value set in the console wins over the deployment's own configuration
  (environment variables, Helm). Clearing it in the console goes back to the deployment's value.
* **Live**: every setting here is read when it is used, so a change applies at once, with no
  restart. Other servers of the same deployment pick it up within 30 seconds.
"""

from __future__ import annotations

import logging
import re
import weakref
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from pydantic import SecretStr, TypeAdapter, ValidationError

from argus.accounts.plans import PLANS
from argus.core.settings import Settings

logger = logging.getLogger(__name__)
STATE_KEY = "runtime_config"
CONTEXT = "runtime-config"


@dataclass(frozen=True)
class Setting:
    name: str
    section: str
    label: str
    help: str = ""
    kind: str = "text"  # text | secret | bool | int | choice | email | url
    choices: tuple[str, ...] = ()
    pattern: str = ""
    low: int | None = None
    high: int | None = None
    placeholder: str = ""
    extra: dict[str, Any] = field(default_factory=dict)


SECTIONS = {
    "payments": "Payments (Stripe)",
    "email": "Email",
    "accounts": "Accounts and trials",
    "sources": "Data sources",
    "ai": "AI analyst",
    "legal": "Legal",
    "alerts": "Alerts",
    "security": "Security",
}
PRICE = r"^(price_[A-Za-z0-9]+)?$"
FIELDS: list[Setting] = [
    Setting(
        "stripe_secret_key",
        "payments",
        "Stripe secret key",
        "Stripe dashboard → Developers → API keys. Starts with sk_live_ (real money) or sk_test_ (trying it out).",
        "secret",
        pattern=r"^(sk|rk)_(live|test)_\S+$",
    ),
    Setting(
        "stripe_webhook_secret",
        "payments",
        "Webhook signing secret",
        "Stripe → Developers → Webhooks → your endpoint → Signing secret (whsec_...).",
        "secret",
        pattern=r"^whsec_\S+$",
    ),
    Setting("stripe_price_personal", "payments", "Price: Personal", pattern=PRICE, placeholder="price_..."),
    Setting("stripe_price_professional", "payments", "Price: Professional", pattern=PRICE, placeholder="price_..."),
    Setting(
        "stripe_price_business",
        "payments",
        "Price: Business (per seat)",
        "A recurring per-seat price.",
        pattern=PRICE,
        placeholder="price_...",
    ),
    Setting(
        "stripe_price_business_setup",
        "payments",
        "Price: Business one-off set-up fee",
        "Optional, a one-off price.",
        pattern=PRICE,
        placeholder="price_...",
    ),
    Setting(
        "stripe_tax",
        "payments",
        "Collect tax with Stripe Tax",
        "Stripe adds VAT or sales tax at checkout and asks for the billing address and tax number. Turn on Stripe "
        "Tax and add your tax registrations in the Stripe dashboard first.",
        "bool",
    ),
    Setting(
        "smtp_host",
        "email",
        "Mail server (SMTP host)",
        "From your email provider, e.g. smtp.postmarkapp.com.",
        pattern=r"^[A-Za-z0-9.\-]*$",
    ),
    Setting("smtp_port", "email", "Port", "587 for STARTTLS (most providers), 465 for TLS.", "int", low=1, high=65535),
    Setting("smtp_security", "email", "Security", "", "choice", choices=("starttls", "tls", "none")),
    Setting("smtp_username", "email", "Username"),
    Setting("smtp_password", "email", "Password", "", "secret"),
    Setting("smtp_from", "email", "Sender", "e.g. Argus <hello@yourdomain.com>. Set up SPF and DKIM for its domain."),
    Setting(
        "customer_emails",
        "email",
        "Welcome and trial emails to customers",
        "A welcome, a reminder 3 days before a free trial ends, and a note when it has ended.",
        "bool",
    ),
    Setting("account_email_from", "email", "Sender of sign-in emails", "Leave empty to use the sender above."),
    Setting("support_email", "email", "Support address", "The contact in the legal documents.", "email"),
    Setting(
        "public_signup",
        "accounts",
        "Anyone can create an Argus account",
        "On this server, with their own workspace and an authenticator app. Needs Email set up (sign-ups confirm "
        "their address with a code). Off: only you and people invited to a workspace.",
        "bool",
    ),
    Setting(
        "home_page",
        "accounts",
        "Public home page",
        "Visitors who aren't signed in see a home page with what Argus does and its prices, with Sign in and "
        "Get started. Only when sign-up is open or plans are charged; otherwise / is the sign-in page.",
        "bool",
    ),
    Setting("home_tagline", "accounts", "Home page headline", "Leave empty for the default."),
    Setting(
        "hosted_plans",
        "payments",
        "Charge for Argus on this server",
        "New accounts choose a plan (a free trial first, then paid through Stripe) and work within it. Your own "
        "workspaces and ones you create are never charged. Off: everything is free.",
        "bool",
    ),
    Setting("price_currency", "payments", "Currency of shown prices", "e.g. USD, GBP, EUR.", pattern=r"^[A-Z]{3}$"),
    Setting(
        "google_client_id",
        "accounts",
        "Google sign-in: client ID",
        "Shows 'Continue with Google'. console.cloud.google.com → APIs & Services → Credentials → OAuth client ID "
        "(Web application), redirect URI https://<your domain>/auth/google/callback.",
        pattern=r"^[A-Za-z0-9.\-_]{0,255}$",
    ),
    Setting("google_client_secret", "accounts", "Google sign-in: client secret", "", "secret", pattern=r"^\S{8,256}$"),
    Setting(
        "microsoft_client_id",
        "accounts",
        "Microsoft sign-in: application (client) ID",
        "Shows 'Continue with Microsoft'. entra.microsoft.com → App registrations → New registration, for "
        "personal and work or school accounts, web redirect URI https://<your domain>/auth/microsoft/callback.",
        pattern=r"^([0-9a-fA-F-]{36})?$",
    ),
    Setting(
        "microsoft_client_secret",
        "accounts",
        "Microsoft sign-in: client secret value",
        "",
        "secret",
        pattern=r"^\S{8,256}$",
    ),
    Setting("trial_days", "accounts", "Free trial length (days)", "", "int", low=0, high=90),
    Setting(
        "closure_grace_days",
        "accounts",
        "Days before a closed workspace is deleted",
        "Customers can reopen or download it until then.",
        "int",
        low=1,
        high=90,
    ),
    Setting(
        "companies_house_api_key",
        "sources",
        "UK Companies House API key",
        "UK company register lookups (a free key).",
        "secret",
        pattern=r"^\S{8,256}$",
    ),
    Setting(
        "web_search_api_key",
        "sources",
        "Brave Search API key",
        "Pays for customers' web searches (Brave). Add Serper or SerpApi below to search Google, Bing and others too.",
        "secret",
        pattern=r"^\S{8,256}$",
    ),
    Setting(
        "web_search_per_second",
        "sources",
        "Brave searches per second",
        "What your Brave plan allows: 1 on the free plan, 20 or 50 on paid plans. Argus spaces its searches "
        "to stay within it, so Brave never refuses them.",
        "int",
        low=1,
        high=50,
    ),
    Setting(
        "serper_api_key",
        "sources",
        "Serper API key (Google)",
        "Adds Google's results to every web search, beside Brave's (serper.dev: 2,500 free searches). Argus asks "
        "every engine with a key at once and merges what they find.",
        "secret",
        pattern=r"^\S{8,256}$",
    ),
    Setting(
        "serpapi_api_key",
        "sources",
        "SerpApi API key",
        "Adds Bing, DuckDuckGo, Yandex (and Google, without a Serper key) to every web search (serpapi.com: 250 "
        "free searches a month).",
        "secret",
        pattern=r"^\S{8,256}$",
    ),
    Setting(
        "serpapi_engines",
        "sources",
        "SerpApi engines",
        "Which engines SerpApi searches, separated by commas: google, bing, duckduckgo, yandex. Each engine "
        "uses one SerpApi search per web search.",
        "text",
        pattern=r"^\s*(google|bing|duckduckgo|yandex)(\s*,\s*(google|bing|duckduckgo|yandex))*\s*$",
        placeholder="google, bing, duckduckgo",
    ),
    Setting(
        "whoxy_api_key",
        "sources",
        "Whoxy API key (domain registrations)",
        "Finds the websites a person registered, now or in the past, from WHOIS history: by their email "
        "address and by their name (whoxy.com: about $10 for 1,000 searches). Each search uses one.",
        "secret",
        pattern=r"^\S{8,256}$",
    ),
    Setting(
        "anthropic_api_key",
        "ai",
        "Claude (Anthropic) API key",
        "Pays for customers' AI analyst requests.",
        "secret",
        pattern=r"^sk-ant-\S+$",
    ),
    Setting(
        "analyst_model",
        "ai",
        "Model",
        "The Claude model for briefs, dossiers and reports. claude-opus-5-5 is the default: careful and "
        "accurate at a fair price. claude-fable-5-2 is the most capable and costs twice as much; "
        "claude-sonnet-5-5 costs half as much.",
        pattern=r"^(claude-[a-z0-9.-]{3,60})?$",
        placeholder="claude-opus-5-5",
    ),
    Setting(
        "analyst_model_reading",
        "ai",
        "Model for reading accounts and documents",
        "Reading a confirmed account and pulling entities out of documents. Argus checks every quote it "
        "returns, so a lighter model such as claude-sonnet-5-5 can do. Empty: the model above.",
        pattern=r"^(claude-[a-z0-9.-]{3,60})?$",
        placeholder="same as the model above",
    ),
    Setting(
        "analyst_effort",
        "ai",
        "How hard it thinks",
        "Higher is more thorough, slower and dearer. High suits investigations.",
        "choice",
        choices=("low", "medium", "high", "xhigh", "max"),
    ),
    Setting(
        "ai_default",
        "ai",
        "AI in workspaces that haven't chosen",
        "Off makes the AI analyst opt-in: each workspace's administrators turn it on (Settings → Workspace → AI "
        "analyst), and can set a monthly budget. Workspaces that have chosen keep their choice.",
        "choice",
        choices=("off", "on"),
    ),
    Setting(
        "analyst_cache",
        "ai",
        "Keep the case material cached",
        "Several AI requests on the same case within this time read its material from Anthropic's cache, at a "
        "twentieth of the price. The first request pays a quarter more (5 minutes) or double (1 hour). 1 hour "
        "suits teams that brief, draft and verify a case in one sitting.",
        "choice",
        choices=("off", "5m", "1h"),
    ),
    Setting(
        "ai_credit_prices",
        "ai",
        "Credits per AI request",
        "Where they differ from the defaults (brief 10, extract 10, report 20, dossier 10, read an "
        "account 5, verify a draft 10, plan next steps 10, translate a document 10; larger cases cost 2 more per 50,000 characters). Compare with the real cost under "
        "AI usage. E.g. brief=15,report=30",
        pattern=r"^(\s*(brief|extract|report|dossier|learn|verify|plan|translate)\s*=\s*\d{1,4}\s*)?(,\s*(brief|extract|report|dossier|learn|verify|plan|translate)\s*=\s*\d{1,4}\s*)*$",
        placeholder="brief=15,report=30",
    ),
    Setting(
        "opencorporates_api_key",
        "sources",
        "OpenCorporates API token",
        "Pays for customers' lookups in company registers of about 140 countries.",
        "secret",
        pattern=r"^\S{8,256}$",
    ),
    Setting(
        "courtlistener_api_key",
        "sources",
        "CourtListener API token",
        "Pays for customers' US court record searches (a free CourtListener account gives one).",
        "secret",
        pattern=r"^\S{8,256}$",
    ),
    Setting(
        "tineye_api_key",
        "sources",
        "TinEye API key",
        "Pays for customers' reverse image searches.",
        "secret",
        pattern=r"^\S{8,256}$",
    ),
    Setting(
        "socialfetch_api_key",
        "sources",
        "SocialFetch API key",
        "Reads public profiles behind sign-in walls (LinkedIn, X, Facebook, Instagram) as a logged-out visitor.",
        "secret",
        pattern=r"^\S{8,256}$",
    ),
    Setting(
        "github_token",
        "sources",
        "GitHub token",
        "Free (github.com → Settings → Developer settings → Personal access tokens, no scopes needed): GitHub "
        "accounts and commit emails, public code leaks, and a much higher request limit.",
        "secret",
        pattern=r"^\S{20,256}$",
    ),
    Setting(
        "hibp_api_key",
        "sources",
        "Have I Been Pwned API key",
        "Which public data breaches include an email address.",
        "secret",
        pattern=r"^\S{16,256}$",
    ),
    Setting(
        "shodan_api_key",
        "sources",
        "Shodan API key",
        "Full host data in infrastructure scans, and fingerprint pivots and watches.",
        "secret",
        pattern=r"^\S{8,256}$",
    ),
    Setting(
        "virustotal_api_key",
        "sources",
        "VirusTotal API key",
        "Domain, IP and file reputation.",
        "secret",
        pattern=r"^\S{8,256}$",
    ),
    Setting(
        "censys_api_token",
        "sources",
        "Censys API token",
        "Fingerprint pivots and watches on Censys.",
        "secret",
        pattern=r"^\S{8,256}$",
    ),
    Setting(
        "censys_organization_id",
        "sources",
        "Censys organisation id",
        "Optional: whose Censys credits are used (leave empty for the token's own).",
        pattern=r"^([0-9a-fA-F-]{36})?$",
    ),
    Setting(
        "certspotter_api_key",
        "sources",
        "Cert Spotter API key",
        "Recommended: Cert Spotter asks servers in production to sign up (a free plan exists). Used by brand watch, passive DNS, and for subdomains when crt.sh is down.",
        "secret",
        pattern=r"^\S{8,256}$",
    ),
    Setting(
        "hackertarget_api_key",
        "sources",
        "HackerTarget API key",
        "Optional: a higher limit for infrastructure pivots.",
        "secret",
        pattern=r"^\S{8,256}$",
    ),
    Setting(
        "fec_api_key",
        "sources",
        "FEC API key",
        "US political donations by name, with the donor's town, employer and occupation. Free from api.data.gov.",
        "secret",
        pattern=r"^\S{8,256}$",
    ),
    Setting(
        "pdl_api_key",
        "sources",
        "People Data Labs API key",
        "Commercial person data (contact details, jobs, linked accounts) under your own contract with People Data "
        "Labs. Used only for people whose investigator recorded a lawful basis for it.",
        "secret",
        pattern=r"^\S{16,256}$",
    ),
    Setting(
        "pdl_monthly_lookups",
        "sources",
        "People Data Labs: lookups per workspace each month",
        "People Data Labs charges your account for every match. Once a workspace has used this many in a month, "
        "it is not asked again until the next month. 0 is no limit.",
        "int",
        low=0,
        high=1_000_000,
    ),
    Setting(
        "brave_monthly_searches",
        "sources",
        "Brave Search: searches per workspace each month",
        "Each request is charged to your Brave account. Once a workspace has made this many in a month, Brave is "
        "not asked for it again until the next month. 0 is no limit; the requests are counted either way.",
        "int",
        low=0,
        high=10_000_000,
    ),
    Setting(
        "serper_monthly_searches",
        "sources",
        "Serper (Google): searches per workspace each month",
        "Each request is charged to your Serper account. Once a workspace has made this many in a month, Serper is "
        "not asked for it again until the next month. 0 is no limit; the requests are counted either way.",
        "int",
        low=0,
        high=10_000_000,
    ),
    Setting(
        "serpapi_monthly_searches",
        "sources",
        "SerpApi: searches per workspace each month",
        "Each request is charged to your SerpApi account. Once a workspace has made this many in a month, SerpApi is "
        "not asked for it again until the next month. 0 is no limit; the requests are counted either way.",
        "int",
        low=0,
        high=10_000_000,
    ),
    Setting(
        "tineye_monthly_searches",
        "sources",
        "TinEye: searches per workspace each month",
        "Each request is charged to your TinEye account. Once a workspace has made this many in a month, TinEye is "
        "not asked for it again until the next month. 0 is no limit; the requests are counted either way.",
        "int",
        low=0,
        high=10_000_000,
    ),
    Setting(
        "whoxy_monthly_lookups",
        "sources",
        "Whoxy: lookups per workspace each month",
        "Each request is charged to your Whoxy account. Once a workspace has made this many in a month, Whoxy is "
        "not asked for it again until the next month. 0 is no limit; the requests are counted either way.",
        "int",
        low=0,
        high=10_000_000,
    ),
    Setting(
        "socialfetch_monthly_lookups",
        "sources",
        "SocialFetch: lookups per workspace each month",
        "Each request is charged to your SocialFetch account. Once a workspace has made this many in a month, SocialFetch is "
        "not asked for it again until the next month. 0 is no limit; the requests are counted either way.",
        "int",
        low=0,
        high=10_000_000,
    ),
    Setting(
        "patentsview_api_key",
        "sources",
        "PatentsView API key",
        "US patents by inventor name: the inventor's town, the company it was assigned to, the date. Free from the "
        "USPTO.",
        "secret",
        pattern=r"^\S{8,256}$",
    ),
    Setting(
        "lens_api_key",
        "sources",
        "The Lens API token",
        "Patents from about 100 offices by inventor name. Free for non-commercial use; otherwise a subscription.",
        "secret",
        pattern=r"^\S{8,512}$",
    ),
    Setting(
        "opencellid_api_key",
        "sources",
        "OpenCelliD API key",
        "Cell tower locations in imported phone data.",
        "secret",
        pattern=r"^\S{8,256}$",
    ),
    Setting(
        "breach_provider",
        "sources",
        "Breach lookups",
        "Which data breaches an email address or username is in, for the People tab. Have I Been Pwned needs its key "
        "above; a custom provider needs its address and key below.",
        "choice",
        choices=("none", "hibp", "custom"),
        extra={"labels": {"none": "Off", "hibp": "Have I Been Pwned", "custom": "A custom provider"}},
    ),
    Setting(
        "breach_provider_url",
        "sources",
        "Custom breach provider address",
        "Its search endpoint; the email address or username is sent as the query parameter.",
        "url",
        pattern=r"^https?://[^\s/$.?#][^\s]*$",
        placeholder="https://api.example.com/search",
    ),
    Setting(
        "breach_provider_api_key",
        "sources",
        "Breach data provider API key",
        "For the custom breach provider above.",
        "secret",
        pattern=r"^\S{8,256}$",
    ),
    Setting(
        "darkweb_index_url",
        "sources",
        "Dark-web index address",
        "A JSON search API over onion-site titles and snippets (for example a self-hosted Ahmia). Empty: off.",
        "url",
        pattern=r"^https?://[^\s/$.?#][^\s]*$",
        placeholder="https://darkweb-index.example.com",
    ),
    Setting(
        "darkweb_index_api_key",
        "sources",
        "Dark-web index API key",
        "For the dark-web index above, if it needs one.",
        "secret",
        pattern=r"^\S{8,256}$",
    ),
    Setting(
        "paste_monitor_url",
        "sources",
        "Paste and leak-forum monitor address",
        "A JSON search API over paste sites and leak-forum posts. Empty: off.",
        "url",
        pattern=r"^https?://[^\s/$.?#][^\s]*$",
        placeholder="https://paste-monitor.example.com",
    ),
    Setting(
        "paste_monitor_api_key",
        "sources",
        "Paste and leak-forum monitor API key",
        "For the paste and leak-forum monitor above, if it needs one.",
        "secret",
        pattern=r"^\S{8,256}$",
    ),
    Setting(
        "faa_registry_url",
        "sources",
        "FAA aircraft register",
        "Aircraft registered to a person, with the registered address. Set to the FAA's download "
        "(https://registry.faa.gov/database/ReleasableAircraft.zip, about 60 MB, refreshed weekly). Empty: off.",
        "url",
        pattern=r"^https?://[^\s/$.?#][^\s]*$",
        placeholder="https://registry.faa.gov/database/ReleasableAircraft.zip",
    ),
    Setting(
        "sec_user_agent",
        "sources",
        "SEC EDGAR contact",
        "US companies' filings, free. The SEC asks every request to say who is asking: your organisation and an "
        "email address. Empty: off.",
        pattern=r"^\S.{0,150}\s\S+@\S+\.[A-Za-z]{2,}$",
        placeholder="Example Ltd security@example.com",
    ),
    Setting(
        "evidence_timestamp_url",
        "sources",
        "Evidence timestamp authority",
        "An RFC 3161 timestamp authority that proves when evidence was captured. Only fingerprints are sent, "
        "never the evidence. Empty: off.",
        "url",
        pattern=r"^https?://[^\s/$.?#][^\s]*$",
        placeholder="https://freetsa.org/tsr",
    ),
    Setting(
        "audit_timestamp_url",
        "security",
        "Audit timestamp authority",
        "An RFC 3161 timestamp authority that anchors the audit log every day, so a rewritten log can be told apart. "
        "Only the newest entry's hash is sent. Empty: the evidence authority, if set.",
        "url",
        pattern=r"^https?://[^\s/$.?#][^\s]*$",
        placeholder="https://freetsa.org/tsr",
    ),
    Setting("legal_company_name", "legal", "Business legal name", "As registered, e.g. Argus Intelligence Ltd."),
    Setting("legal_company_number", "legal", "Company number", "If registered (e.g. at Companies House)."),
    Setting("legal_company_address", "legal", "Registered address", "One line."),
    Setting("legal_contact_email", "legal", "Contact email", "For questions, refunds and reports of misuse.", "email"),
    Setting("legal_privacy_email", "legal", "Privacy contact", "Leave empty to use the contact email.", "email"),
    Setting("legal_governing_law", "legal", "Governing law", "e.g. England and Wales, Scotland, Ireland."),
    Setting(
        "legal_supervisory_authority",
        "legal",
        "Data protection regulator",
        "Where customers can complain, e.g. the Information Commissioner's Office (ico.org.uk).",
    ),
    Setting(
        "legal_hosting_provider",
        "legal",
        "Hosting provider | location",
        "e.g. Amazon Web Services | Ireland (EU). Listed in Subprocessors.",
    ),
    Setting("legal_email_provider", "legal", "Email provider | location", "e.g. Postmark | United States."),
    Setting(
        "legal_terms_version",
        "legal",
        "Published version",
        "Set a date (YYYY-MM-DD) to publish. Change it when the documents change: customers are asked to accept again.",
        pattern=r"^(\d{4}-\d{2}-\d{2})?$",
        placeholder="e.g. 2026-11-20",
    ),
    Setting("legal_reviewed", "legal", "A lawyer has reviewed these documents", "", "bool"),
    Setting(
        "owner_alerts_enabled",
        "alerts",
        "Email me when something needs attention",
        "Problems (and when they're fixed): payments, email, database, backups, disk space, background work.",
        "bool",
    ),
    Setting("owner_alert_email", "alerts", "Send alerts to", "Leave empty to use your owner email.", "email"),
    Setting("owner_alert_payments", "alerts", "Disputes and failed payments", "", "bool"),
    Setting("owner_alert_new_customers", "alerts", "Each new paying customer", "", "bool"),
    Setting(
        "owner_daily_summary",
        "alerts",
        "Daily summary",
        "Sign-ups, customers, payments and health, once a day.",
        "bool",
    ),
    Setting("owner_summary_hour", "alerts", "Summary hour (UTC)", "0 to 23.", "int", low=0, high=23),
    Setting(
        "mfa_for_single_sign_on",
        "security",
        "Single sign-on also asks for an Argus authenticator code",
        "On: everyone, however they sign in, gives a code from an authenticator app. Turn off only if your "
        "identity provider already enforces multi-factor authentication.",
        "bool",
    ),
    Setting(
        "admin_keys_allowed",
        "security",
        "API keys and other admins may administer the server",
        "Off: only you, signed in here, can manage accounts, the Business page and server settings.",
        "bool",
    ),
]
BY_NAME = {f.name: f for f in FIELDS}
PLAN_LIMITS = {"monthly_credits": (0, 1_000_000), "price_monthly": (0, 100_000)}
# each server's own (deployment) values, to go back to; the weak reference makes sure a new
# settings object never inherits the values of an old one that happened to share its id
_defaults_by: dict[int, tuple[weakref.ref[Settings], dict[str, Any]]] = {}
_plan_defaults: dict[str, dict[str, int]] = {}
_version: str = ""


class ConfigError(ValueError):
    pass


def _raw(value: Any) -> Any:
    return value.get_secret_value() if isinstance(value, SecretStr) else value


def validate(name: str, value: Any) -> Any:
    """The value as the setting stores it; raises ConfigError with a plain explanation."""
    spec = BY_NAME.get(name)
    if spec is None:
        raise ConfigError(f"{name} can't be changed here")
    if spec.kind == "bool":
        if not isinstance(value, bool):
            raise ConfigError(f"{spec.label}: choose on or off")
        return value
    if spec.kind == "int":
        try:
            number = int(value)
        except (TypeError, ValueError) as exc:
            raise ConfigError(f"{spec.label}: enter a whole number") from exc
        if (spec.low is not None and number < spec.low) or (spec.high is not None and number > spec.high):
            raise ConfigError(f"{spec.label}: between {spec.low} and {spec.high}")
        return number
    text = str(value if value is not None else "").strip()
    if len(text) > 1000 or any(ord(ch) < 32 for ch in text):
        raise ConfigError(f"{spec.label}: that doesn't look right")
    if spec.kind == "choice" and text not in spec.choices:
        raise ConfigError(f"{spec.label}: one of {', '.join(spec.choices)}")
    if spec.kind == "email" and text and not re.match(r"^[^@\s]{1,64}@[^@\s]{1,255}\.[A-Za-z]{2,}$", text):
        raise ConfigError(f"{spec.label}: enter an email address")
    if spec.pattern and text and not re.match(spec.pattern, text):
        raise ConfigError(f"{spec.label}: that doesn't look right ({spec.placeholder or 'check the format'})")
    return text


def _apply_one(settings: Settings, name: str, value: Any) -> None:
    annotation = Settings.model_fields[name].annotation
    if annotation is None:
        raise ValueError(f"{name} has no type")
    if value in ("", None) and BY_NAME[name].kind in ("secret", "text", "email", "url"):
        value = "" if annotation is str else None
    object.__setattr__(settings, name, TypeAdapter(annotation).validate_python(value))


def _apply_safely(settings: Settings, name: str, value: Any) -> None:
    try:
        _apply_one(settings, name, value)
    except (ValidationError, ValueError):  # a value that no longer fits: the deployment's stays
        object.__setattr__(settings, name, _defaults(settings)[name])


def _defaults(settings: Settings) -> dict[str, Any]:
    known = _defaults_by.get(id(settings))
    if known is None or known[0]() is not settings:
        for key in [k for k, (ref, _v) in _defaults_by.items() if ref() is None]:
            del _defaults_by[key]
        known = (weakref.ref(settings), {f.name: getattr(settings, f.name) for f in FIELDS})
        _defaults_by[id(settings)] = known
    return known[1]


def remember_defaults(settings: Settings) -> None:
    """The deployment's own values (taken once, before any console value is applied)."""
    _defaults(settings)
    if not _plan_defaults:
        _plan_defaults.update({p: {k: int(v.get(k, 0)) for k in PLAN_LIMITS} for p, v in PLANS.items()})


def apply(settings: Settings, stored: dict[str, Any] | None, box: Any) -> None:
    """Put the stored console values into effect (the deployment's values where none is set)."""
    global _version
    remember_defaults(settings)
    stored = stored or {}
    values = dict(stored.get("values") or {})
    if stored.get("sealed") and box.available:
        try:
            values.update(box.open(stored["sealed"], CONTEXT))
        except Exception:  # noqa: BLE001 - unreadable secrets (a lost key): the deployment's values stay
            logger.warning("The owner console's saved secrets could not be read; using the deployment's")
    for spec in FIELDS:
        _apply_safely(settings, spec.name, values[spec.name] if spec.name in values else _defaults(settings)[spec.name])
    for plan, limits in _plan_defaults.items():
        override = (stored.get("plans") or {}).get(plan) or {}
        for key, default in limits.items():
            PLANS[plan][key] = int(override.get(key, default))
    _version = str(stored.get("version") or "")


def version() -> str:
    return _version


def describe(settings: Settings, stored: dict[str, Any] | None) -> list[dict[str, Any]]:
    """Every setting for the console: current value (never a secret's), and where it comes from."""
    stored = stored or {}
    console = set((stored.get("values") or {}).keys()) | set(stored.get("secret_names") or [])
    out = []
    for spec in FIELDS:
        value = _raw(getattr(settings, spec.name))
        row: dict[str, Any] = {"name": spec.name, "section": spec.section, "label": spec.label, "help": spec.help,
                               "kind": spec.kind, "choices": list(spec.choices), "placeholder": spec.placeholder,
                               "source": "console" if spec.name in console else
                               ("deployment" if _raw(_defaults(settings).get(spec.name)) not in (None, "") else "default")}  # fmt: skip
        if spec.extra.get("labels"):
            row["labels"] = spec.extra["labels"]
        if spec.kind == "secret":
            row.update(set=bool(value), ends_with=str(value)[-4:] if value else None)
        else:
            row["value"] = value
        out.append(row)
    return out


def plans_view() -> list[dict[str, Any]]:
    """The plans for the console and the plans page."""
    return [{"plan": p, "label": v["label"], "monthly_credits": int(v.get("monthly_credits", 0)),
             "per_seat": bool(v.get("per_seat")), "price_monthly": int(v.get("price_monthly", 0)),
             "features": list(v.get("features", []))} for p, v in PLANS.items()]  # fmt: skip


def updated(stored: dict[str, Any] | None, changes: dict[str, Any], box: Any) -> dict[str, Any]:
    """The stored document with ``changes`` (``None`` = back to the deployment's value)."""
    stored = dict(stored or {})
    values = dict(stored.get("values") or {})
    secrets: dict[str, Any] = {}
    if stored.get("sealed") and box.available:
        try:
            secrets = dict(box.open(stored["sealed"], CONTEXT))
        except Exception:  # noqa: BLE001
            secrets = {}
    for name, value in changes.items():
        spec = BY_NAME.get(name)
        if spec is None:
            raise ConfigError(f"{name} can't be changed here")
        target = secrets if spec.kind == "secret" else values
        if value is None:
            target.pop(name, None)
        else:
            target[name] = validate(name, value)
    if secrets and not box.available:
        raise ConfigError("Secrets need this server's encryption key")
    stored["values"] = values
    stored["sealed"] = box.seal(secrets, CONTEXT) if secrets else ""
    stored["secret_names"] = sorted(secrets)
    stored["version"] = datetime.now(UTC).isoformat()
    return stored


def updated_plans(stored: dict[str, Any] | None, plans: dict[str, dict[str, Any]]) -> dict[str, Any]:
    stored = dict(stored or {})
    current = dict(stored.get("plans") or {})
    for plan, limits in plans.items():
        if plan not in PLANS:
            raise ConfigError(f"Unknown plan {plan}")
        entry = dict(current.get(plan) or {})
        for key, value in (limits or {}).items():
            if key not in PLAN_LIMITS:
                raise ConfigError(f"{key} can't be changed here")
            low, high = PLAN_LIMITS[key]
            try:
                number = int(value)
            except (TypeError, ValueError) as exc:
                raise ConfigError(f"{PLANS[plan]['label']}: {key.replace('_', ' ')} must be a whole number") from exc
            if not low <= number <= high:
                raise ConfigError(f"{PLANS[plan]['label']}: {key.replace('_', ' ')} between {low} and {high}")
            entry[key] = number
        current[plan] = entry
    stored["plans"] = current
    stored["version"] = datetime.now(UTC).isoformat()
    return stored
