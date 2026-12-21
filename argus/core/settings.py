"""Centralised runtime configuration (12-factor style).

Every setting can be overridden with an ``ARGUS_``-prefixed environment
variable or a local ``.env`` file, e.g.::

    ARGUS_DATABASE_URL=postgresql+asyncpg://argus:secret@db/argus
"""

from __future__ import annotations

import os
import socket
from datetime import date
from functools import lru_cache
from typing import Any, Literal
from urllib.parse import urlsplit

from pydantic import BaseModel, Field, SecretStr, ValidationInfo, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

# 2.0.0: when v1 routes that v2 replaces are deprecated, and the earliest they may stop working (a year later).
V1_DEPRECATED = date(2027, 1, 1)
V1_SUNSET = date(2028, 1, 1)


class EgressRoute(BaseModel):
    """A way out to the internet that hides where an investigator is (Tor, a VPN or proxy).

    ``url`` is an HTTP CONNECT proxy, e.g. Tor's ``HTTPTunnelPort`` (``http://127.0.0.1:9080``) or
    ``http://user:password@vpn-gateway:3128``. Only the name, kind and description are ever shown
    to users; the address and credentials stay with the operator.
    """

    name: str = Field(pattern=r"^[a-z0-9][a-z0-9-]{0,31}$")
    url: str
    kind: Literal["tor", "proxy"] = "proxy"
    anonymous: bool | None = None  # default: True for Tor, False for proxies (which may know who you are)
    description: str = ""

    @field_validator("url")
    @classmethod
    def _connect_proxy(cls, url: str) -> str:
        parts = urlsplit(url)
        if parts.scheme != "http" or not parts.hostname or not parts.port:
            raise ValueError("an egress route is an HTTP CONNECT proxy: http://host:port")
        return url

    @property
    def is_anonymous(self) -> bool:
        return self.kind == "tor" if self.anonymous is None else self.anonymous


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="ARGUS_", env_file=".env", extra="ignore")

    database_url: str = Field(
        default="sqlite+aiosqlite:///./argus.db",
        description="SQLAlchemy async URL. SQLite for single-node, PostgreSQL (asyncpg) for production.",
    )
    db_echo: bool = Field(default=False, description="Log every SQL statement (debugging only)")
    persist_flush_interval: float = Field(default=1.0, gt=0, description="Seconds between write-behind flushes")
    ws_queue_size: int = Field(default=2000, ge=10, description="Max buffered messages per WebSocket client")
    graph_cache_size: int = Field(
        default=16,
        ge=0,
        le=1000,
        description="Finished investigations' graphs kept in memory for read-only views (0: off)",
    )
    compress_responses: bool = Field(
        default=True, description="Gzip API responses over 1 KB (graphs and exports shrink 5-10x on the wire)"
    )

    # --- Security (Phase 3) ---------------------------------------------------------
    environment: Literal["development", "production"] = Field(
        default="development",
        description="'production' refuses to start with an unsafe configuration (see argus --preflight)",
    )
    auth_enabled: bool = Field(
        default=True, description="Require API keys. Disable ONLY for isolated local development."
    )
    api_docs_enabled: bool = Field(
        default=True,
        description="Serve the interactive API reference (/docs, /redoc, /openapi.json). Turn off to hide the API map",
    )
    bootstrap_admin_key: SecretStr | None = Field(
        default=None, description="Admin key to install on first start (otherwise one is generated and logged once)"
    )
    cors_origins: list[str] = Field(
        default_factory=list, description='Extra browser origins allowed to call the API, e.g. ["https://soc.example"]'
    )
    allow_private_targets: bool = Field(
        default=False, description="Permit scanning private/internal networks (authorised internal tests only)"
    )
    max_concurrent_scans: int = Field(default=5, ge=1, description="Scans allowed to run at once (whole server)")
    scans_per_minute: int = Field(default=10, ge=1, description="Scan launches allowed per API key per minute")
    api_requests_per_minute: int = Field(
        default=600, ge=0, description="API requests allowed per API key per minute (0 = unlimited)"
    )
    # --- Optional intelligence sources (modules stay disabled until a key is set) ---------
    virustotal_api_key: SecretStr | None = Field(default=None, description="VirusTotal v3 API key")
    hibp_api_key: SecretStr | None = Field(default=None, description="Have I Been Pwned v3 API key")
    breach_provider: str = Field(
        default="none",
        description="Credential breach provider for the People tab: 'none', 'hibp' (breach metadata only), or "
        "'custom' (a provider that returns reused-password hashes and can reveal, under approval)",
    )
    breach_provider_url: str = Field(
        default="",
        description="Custom breach provider endpoint; the identifier is sent as the 'query' parameter "
        "(e.g. https://api.example.com/search). Reached from the server only, through the case's route",
    )
    breach_provider_api_key: SecretStr | None = Field(
        default=None, description="API key for the custom breach provider (sent as Bearer, server-side only)"
    )
    breach_lookups_max: int = Field(
        default=25, ge=0, le=200, description="At most this many breach-provider look-ups per person search"
    )
    ransomware_feed_url: str | None = Field(
        default="https://api.ransomware.live/v2",
        description="Ransomware leak-site research feed (ransomware.live API); empty turns it off",
    )
    darkweb_index_url: str = Field(
        default="",
        description="Dark-web index search provider (a JSON search API over onion-site titles and snippets, e.g. a "
        "self-hosted Ahmia/Elasticsearch or a licensed index). The selector is sent as the 'q' parameter. Argus reads "
        "only this clearnet index; it never fetches an onion service itself. Empty turns dark-web index watches off",
    )
    darkweb_index_api_key: SecretStr | None = Field(
        default=None, description="API key for the dark-web index provider (sent as Bearer, server-side only)"
    )
    paste_monitor_url: str = Field(
        default="",
        description="Paste/leak-forum search provider (a JSON search API over paste sites and leak-forum indexes). "
        "The selector is sent as the 'q' parameter. Reached from the server only. Empty turns paste watches off",
    )
    paste_monitor_api_key: SecretStr | None = Field(
        default=None, description="API key for the paste/leak-forum provider (sent as Bearer, server-side only)"
    )
    darkweb_lookups_max: int = Field(
        default=100, ge=0, le=500, description="At most this many dark-web/paste results kept per selector check"
    )
    exposure_monitoring_enabled: bool = Field(default=True, description="Run the breach and dark-web exposure loop")
    exposure_poll_seconds: float = Field(
        default=300.0, gt=0, description="How often due exposure checks are looked for"
    )
    egress_routes: list[EgressRoute] = Field(
        default_factory=list,
        description='Routes that hide where investigations come from, e.g. [{"name": "tor", '
        '"url": "http://127.0.0.1:9080", "kind": "tor"}]',
    )
    egress_check_url: str = Field(
        default="https://check.torproject.org/api/ip",
        description="Returns the caller's address (and whether it is Tor) to test a route",
    )
    capture_browser: str = Field(
        default="auto",
        description="Headless Chromium/Chrome for evidence screenshots: 'auto' (find one), 'off', or a path",
    )
    capture_browser_sandbox: bool = Field(
        default=True,
        description="Chrome's own sandbox for the capture browser; turn off only where the kernel cannot provide "
        "it (some containers, Ubuntu 24.04 without user namespaces), at a security cost",
    )
    evidence_timestamp_url: str | None = Field(
        default=None,
        description="RFC 3161 timestamp authority for evidence (e.g. https://freetsa.org/tsr); only digests are sent",
    )
    # 2.0.0: v1 routes that v2 replaces are deprecated from 1 January 2027 and may stop a year later. Empty: no
    # deprecation headers at all.
    api_v1_deprecated: date | None = Field(
        default=V1_DEPRECATED,
        description="From this date, v1 routes that v2 replaces answer with a Deprecation header (RFC 9745); "
        "empty: none",
    )
    api_v1_sunset: date | None = Field(
        default=V1_SUNSET,
        description="The date v1 routes that v2 replaces may stop working, sent as a Sunset header (RFC 8594); "
        "empty: none",
    )

    @field_validator("api_v1_deprecated", "api_v1_sunset", mode="before")
    @classmethod
    def _empty_date(cls, value: object) -> object:
        return None if isinstance(value, str) and not value.strip() else value

    audit_timestamp_url: str | None = Field(
        default=None,
        description="RFC 3161 timestamp authority that anchors the audit chain's head (unset: the evidence authority); "
        "only the head's hash is sent",
    )
    audit_timestamp_hours: int = Field(
        default=24,
        ge=0,
        le=168,
        description="How often the audit chain's head is timestamped when it has grown (0 = off)",
    )
    evidence_max_upload_mb: int = Field(default=25, ge=1, le=200, description="Largest evidence file accepted")
    max_request_kb: int = Field(
        default=4096,
        ge=64,
        le=65536,
        description="Largest request body (JSON, forms) accepted; uploads use the evidence limit",
    )
    remediation_poll_seconds: float = Field(
        default=300.0, gt=0, description="How often overdue remediation tasks and expired acceptances are checked"
    )
    exposure_retention_days: int = Field(
        default=365, ge=30, description="Resolved exposure findings are deleted after this many days"
    )
    companies_house_api_key: SecretStr | None = Field(
        default=None,
        description="UK Companies House API key (without it the source is off)",
    )
    web_search_api_key: SecretStr | None = Field(
        default=None,
        description="Brave Search API key for web mentions of phone numbers and emails (without it: off)",
    )
    web_search_per_second: int = Field(
        default=1, ge=1, le=50, description="Searches a second the Brave plan allows (free plan: 1); Argus spaces them"
    )
    serper_api_key: SecretStr | None = Field(
        default=None, description="Serper API key: Google's results in every web search (without it: no Google)"
    )
    serpapi_api_key: SecretStr | None = Field(
        default=None, description="SerpApi API key: Google, Bing, DuckDuckGo or Yandex in every web search"
    )
    serpapi_engines: str = Field(
        default="google",
        pattern=r"^[a-z, ]{0,60}$",
        description="Which engines SerpApi searches (google, bing, duckduckgo, yandex): each costs a SerpApi search",
    )
    whoxy_api_key: SecretStr | None = Field(
        default=None, description="Whoxy API key: domains a person registered (reverse WHOIS history; without it: off)"
    )
    companies_house_officer_limit: int = Field(
        default=8, ge=0, le=35, description="Directors whose other companies are looked up per company (1 credit each)"
    )
    sec_user_agent: str = Field(
        default="", description="SEC EDGAR asks for 'Organisation contact@email' in every request; '' = EDGAR off"
    )
    offshore_leaks_url: str = Field(
        default="https://offshoreleaks.icij.org", description="ICIJ Offshore Leaks Database; '' = off"
    )
    crawl_max_pages: int = Field(
        default=40, ge=1, le=500, description="Most pages the website crawler reads on one site"
    )
    crawl_delay_seconds: float = Field(
        default=0.5, ge=0.0, le=30.0, description="Pause between the website crawler's pages, to spare the site"
    )
    gleif_url: str = Field(default="https://api.gleif.org/api/v1", description="Global LEI register (GLEIF); '' = off")
    france_registry_url: str = Field(default="https://recherche-entreprises.api.gouv.fr",
                                     description="France's company search (SIRENE / RNE); '' = off")  # fmt: skip
    norway_registry_url: str = Field(default="https://data.brreg.no/enhetsregisteret/api",
                                     description="Norway's company register (Brønnøysund); '' = off")  # fmt: skip
    finland_registry_url: str = Field(default="https://avoindata.prh.fi/opendata-ytj-api/v3",
                                      description="Finland's company register (PRH); '' = off")  # fmt: skip
    vault_idle_minutes: int = Field(
        default=15, ge=0, le=1440, description="Case vault: lock after this many minutes without activity; 0 = never"
    )
    # ---------------------------------------------------------------- AI analyst
    anthropic_api_key: SecretStr | None = Field(
        default=None,
        description="Claude API key for the AI analyst (case material goes straight to Anthropic)",
    )
    analyst_model: str = Field(
        default="claude-opus-5-5",
        max_length=100,
        description="Claude model for the AI analyst (pinned, so a new release can't change results or cost "
        "unannounced); '' = the newest Opus model available",
    )
    analyst_model_reading: str = Field(
        default="",
        max_length=100,
        description="Claude model for reading tasks (reading a confirmed account, pulling entities out of "
        "documents), whose answers Argus checks quote by quote; '' = the analyst model",
    )
    ai_credit_prices: str = Field(
        default="",
        max_length=200,
        description="Credits each AI request costs, where they differ from the defaults, e.g. brief=15,report=30",
    )
    analyst_effort: Literal["low", "medium", "high", "xhigh", "max"] = Field(
        default="high", description="How hard the AI analyst thinks: higher is more thorough, slower and dearer"
    )
    ai_default: Literal["on", "off"] = Field(
        default="off",
        description="Whether workspaces that haven't chosen use the AI analyst (1.229.0): off makes AI opt-in, "
        "turned on by each workspace's administrators",
    )
    analyst_cache: Literal["off", "5m", "1h"] = Field(
        default="5m",
        description="How long Anthropic keeps a case's material cached between AI requests (1.228.0): reading it "
        "again costs a twentieth, writing it a quarter more (5m) or double (1h)",
    )
    analyst_max_chars: int = Field(
        default=400_000, ge=10_000, le=2_000_000, description="Most case material (characters) sent in one request"
    )
    shodan_api_key: SecretStr | None = Field(default=None, description="Shodan API key (full host API)")
    censys_api_token: SecretStr | None = Field(
        default=None, description="Censys Platform personal access token: fingerprint pivots searched from Argus"
    )
    censys_organization_id: str | None = Field(
        default=None,
        description="Censys organisation (UUID) whose credits are used; unset uses the token's free wallet",
    )
    github_token: SecretStr | None = Field(
        default=None, description="GitHub token: enables public code-leak search (GitHub requires auth for code search)"
    )
    extra_platforms_file: str | None = Field(
        default=None, description="JSON file of extra username platforms (same format as argus/data/platforms.json)"
    )
    username_catalog_url: str = Field(
        default="https://raw.githubusercontent.com/WebBreacher/WhatsMyName/main/wmn-data.json",
        description="Community username catalog (WhatsMyName format) searched alongside the built-in sites; '' = off",
    )
    username_catalog_file: str | None = Field(
        default=None, description="A local copy of the community catalog (offline installs); used instead of the URL"
    )
    username_catalog_extra_url: str = Field(
        default="https://raw.githubusercontent.com/soxoj/maigret/main/maigret/resources/data.json",
        description="A second community username catalog (Maigret format), with more sites; '' = off",
    )
    username_catalog_extra_limit: int = Field(
        default=3000, ge=0, le=20000, description="Most sites taken from the second catalog (the most visited first)"
    )
    username_catalog_extra_file: str | None = Field(
        default=None, description="A local copy of the second catalog (offline installs); used instead of the URL"
    )
    # ---------------------------------------------------------------- charging for Argus
    licence_signing_key: SecretStr | None = Field(
        default=None,
        description="Before 1.139.0: kept only to read owner-console secrets saved with it (servers without "
        "ARGUS_ENCRYPTION_KEY). Nothing new uses it.",
    )
    trial_days: int = Field(default=14, ge=1, le=90, description="Charging for Argus: length of a free trial")
    closure_grace_days: int = Field(
        default=14, ge=1, le=90,
        description="Charging for Argus: days between a customer closing their workspace and its data being deleted",
    )  # fmt: skip
    opencorporates_api_key: SecretStr | None = Field(
        default=None, description="OpenCorporates API token: company registers of about 140 countries"
    )
    courtlistener_api_key: SecretStr | None = Field(
        default=None, description="CourtListener API token: US federal court dockets and opinions (free account)"
    )
    tineye_api_key: SecretStr | None = Field(
        default=None, description="TinEye API key: reverse image search (where else a picture appears)"
    )
    socialfetch_api_key: SecretStr | None = Field(
        default=None,
        description="SocialFetch API key: public profiles behind sign-in walls (LinkedIn, X, Facebook, Instagram), "
        "read by SocialFetch as a logged-out visitor. Optional; your own key, paid in SocialFetch credits",
    )
    fec_api_key: SecretStr | None = Field(
        default=None, description="FEC API key (free, api.data.gov): US political donations with donors' employers"
    )
    pdl_api_key: SecretStr | None = Field(
        default=None,
        description="People Data Labs API key (your own contract): commercial person data, only for people whose "
        "investigator recorded a lawful basis",
    )
    patentsview_api_key: SecretStr | None = Field(
        default=None, description="PatentsView API key (free, USPTO): US patents by inventor name"
    )
    lens_api_key: SecretStr | None = Field(
        default=None, description="The Lens API token: patents worldwide by inventor name (free for non-commercial use)"
    )
    opencellid_api_key: SecretStr | None = Field(
        default=None, description="OpenCellID API key: the approximate area of mobile cells in imported call records"
    )
    socialfetch_max_lookups: int = Field(
        default=20, ge=0, le=500, description="At most this many SocialFetch lookups per scan (each costs credits)"
    )
    wayback_url: str = Field(
        default="https://web.archive.org", description="The Internet Archive (page history); '' = off"
    )
    gazette_url: str = Field(
        default="https://www.thegazette.co.uk", description="The UK Gazette (insolvency notices); '' = off"
    )
    stripe_secret_key: SecretStr | None = Field(
        default=None, description="Charging for Argus: Stripe secret key (sk_live_... or sk_test_...) for payments"
    )
    stripe_webhook_secret: SecretStr | None = Field(
        default=None, description="Charging for Argus: the signing secret of the Stripe webhook (whsec_...)"
    )
    stripe_api_url: str = Field(default="https://api.stripe.com", description="Stripe's API (changed only in tests)")
    stripe_price_personal: str = Field(
        default="", description="Charging for Argus: Stripe price id of the Personal plan"
    )
    stripe_price_professional: str = Field(
        default="", description="Charging for Argus: Stripe price id of the Professional plan"
    )
    stripe_price_business: str = Field(
        default="", description="Charging for Argus: Stripe price id of the Business plan (priced per seat)"
    )
    stripe_price_business_setup: str = Field(
        default="", description="Charging for Argus: optional one-off Stripe price charged when a Business plan starts"
    )
    customer_emails: bool = Field(
        default=True,
        description="Charging for Argus: email customers a welcome, and before and when their free trial ends "
        "(needs a mail server)",
    )
    stripe_tax: bool = Field(
        default=False,
        description="Charging for Argus: Stripe Tax works out and collects sales tax and VAT at checkout (turn on "
        "Stripe Tax and register where you must collect tax in the Stripe dashboard first)",
    )
    owner_email: str = Field(
        default="", description="The email of this server's owner: the only person who can open the owner console"
    )
    admin_keys_allowed: bool = Field(
        default=True, description="API keys and other administrators may administer the platform (off: owner only)"
    )
    owner_session_hours: float = Field(default=8, ge=0.25, le=24, description="Owner console: longest session")
    owner_idle_minutes: float = Field(default=30, ge=5, le=240, description="Owner console: ends after this idle time")
    account_email_from: str = Field(
        default="",
        description="Sender of the email Argus sends itself: sign-in links, owner alerts (default: ARGUS_SMTP_FROM)",
    )
    support_email: str = Field(
        default="", description="Charging for Argus: support address shown in emails and replies"
    )
    legal_company_name: str = Field(default="", description="Legal documents: your business's legal name")
    legal_company_number: str = Field(default="", description="Legal documents: company registration number")
    legal_company_address: str = Field(default="", description="Legal documents: registered address")
    legal_contact_email: str = Field(default="", description="Legal documents: contact email")
    legal_privacy_email: str = Field(
        default="", description="Legal documents: privacy contact (default: contact email)"
    )
    legal_governing_law: str = Field(default="England and Wales", description="Legal documents: governing law")
    legal_supervisory_authority: str = Field(
        default="the Information Commissioner's Office (ico.org.uk)",
        description="Legal documents: data protection regulator",
    )
    legal_hosting_provider: str = Field(default="", description="Legal documents: hosting provider | location")
    legal_email_provider: str = Field(default="", description="Legal documents: email provider | location")
    legal_terms_version: str = Field(
        default="", description="Legal documents: published version (a date); empty = draft"
    )
    legal_reviewed: bool = Field(default=False, description="Legal documents: a lawyer has reviewed them")
    case_review_months: int = Field(
        default=12, ge=0, le=120, description="Remind about cases untouched for this many months (0: never)"
    )
    owner_alerts_enabled: bool = Field(
        default=True, description="Owner console: email the owner when something needs attention"
    )
    owner_alert_email: str = Field(
        default="", description="Owner alerts: where to send them (default: the owner's email)"
    )
    owner_alert_payments: bool = Field(default=True, description="Owner alerts: disputes and failed payments")
    owner_alert_new_customers: bool = Field(default=True, description="Owner alerts: each new paying customer")
    owner_daily_summary: bool = Field(default=False, description="Owner alerts: a short daily summary email")
    owner_summary_hour: int = Field(default=8, ge=0, le=23, description="Owner alerts: hour (UTC) of the daily summary")
    owner_alert_check_seconds: float = Field(
        default=300, ge=10, le=3600, description="Owner alerts: how often to check"
    )
    backup_dir: str = Field(
        default="", description="Automatic encrypted backups (SQLite databases): the folder they go to"
    )
    backup_password: SecretStr | None = Field(
        default=None, description="Password the automatic backups are encrypted with (needed to restore them)"
    )
    backup_every_hours: int = Field(default=24, ge=1, le=168, description="Automatic backups: how often")
    backup_keep: int = Field(default=14, ge=1, le=365, description="Automatic backups: how many to keep")
    # ---------------------------------------------------------------- cryptocurrency
    bitcoin_api_url: str = Field(
        default="https://mempool.space/api", description="Esplora-compatible Bitcoin API (mempool.space, Blockstream)"
    )
    evm_chains: dict[str, str] = Field(
        default_factory=lambda: {"ethereum": "https://eth.blockscout.com"},
        description='Blockscout instances to trace Ethereum-style addresses on, e.g. {"ethereum": ..., "base": ...}',
    )
    crypto_counterparties: int = Field(default=12, ge=1, le=50, description="Counterparty wallets kept per wallet")
    sanctions_sdn_url: str = Field(
        default="https://www.treasury.gov/ofac/downloads/sdn.csv", description="OFAC SDN list (CSV); '' = off"
    )
    sanctions_comments_url: str = Field(
        default="https://www.treasury.gov/ofac/downloads/sdn_comments.csv",
        description="OFAC SDN remarks continued (CSV), where long entries list more addresses",
    )
    sanctions_alt_url: str = Field(
        default="https://www.treasury.gov/ofac/downloads/alt.csv", description="OFAC SDN aliases (CSV)"
    )
    uk_sanctions_url: str = Field(
        default="https://sanctionslist.fcdo.gov.uk/docs/UK-Sanctions-List.csv",
        description="UK Sanctions List (CSV); '' = off",
    )
    un_sanctions_url: str = Field(
        default="https://scsanctions.un.org/resources/xml/en/consolidated.xml",
        description="UN Security Council Consolidated List (XML); '' = off",
    )
    eu_sanctions_url: str = Field(
        default="https://webgate.ec.europa.eu/fsd/fsf/public/files/xmlFullSanctionsList_1_1/content?token=dG9rZW4tMjAxNw",
        description="The EU's consolidated financial sanctions list (XML, the public link the EU publishes); '' = off",
    )
    canada_sanctions_url: str = Field(
        default="https://www.international.gc.ca/world-monde/assets/office_docs/international_relations-"
        "relations_internationales/sanctions/sema-lmes.xml",
        description="Canada's Consolidated Autonomous Sanctions List (XML); '' = off",
    )
    swiss_sanctions_url: str = Field(
        default="https://www.sesam.search.admin.ch/sesam-search-web/pages/downloadXmlGesamtliste.xhtml"
        "?lang=en&action=downloadXmlGesamtlisteAction",
        description="Switzerland's sanctions list from SECO (XML, about 50 MB); '' = off",
    )
    australia_sanctions_url: str = Field(
        default="https://www.dfat.gov.au/sites/default/files/regulation8_consolidated.xlsx",
        description="Australia's Consolidated List from DFAT (Excel); '' = off",
    )
    faa_registry_url: str = Field(
        default="",
        description="The FAA aircraft register download (https://registry.faa.gov/database/ReleasableAircraft.zip, "
        "about 60 MB, refreshed weekly); '' = off",
    )
    faa_registry_file: str | None = Field(
        default=None, description="A saved copy of the FAA aircraft register: the zip, or a folder holding MASTER.txt"
    )
    sanctions_file: str | None = Field(
        default=None,
        description="A folder of saved sanctions files for offline use: sdn.csv, sdn_comments.csv, alt.csv, "
        "UK-Sanctions-List.csv, consolidated.xml, eu-sanctions.xml, sema-lmes.xml, swiss-sanctions.xml, "
        "regulation8_consolidated.xlsx",
    )
    map_tile_url: str = Field(
        default="https://tile.openstreetmap.org/{z}/{x}/{y}.png",
        description="Map images (fetched by the server, never the browser); '' = maps without a background",
    )
    map_attribution: str = Field(default="© OpenStreetMap contributors", description="Credit shown on maps")
    geocoder_url: str = Field(
        default="https://nominatim.openstreetmap.org/search",
        description="Nominatim-compatible address look-up, used only when asked; '' = off",
    )
    account_watch_enabled: bool = Field(default=True, description="Re-read watched accounts and record changes")
    report_signing_key: SecretStr | None = Field(
        default=None,
        description="Base64 Ed25519 private key that signs case reports; unset: one is created and kept sealed",
    )
    watch_run_cooldown_seconds: float = Field(
        default=600.0, ge=0, description="Minimum time between runs of one brand or fingerprint watch started by hand"
    )
    api_key_max_lifetime_days: int = Field(
        default=0, ge=0, le=3650,
        description="Longest lifetime of a new API key in days; 0 allows keys that never expire",
    )  # fmt: skip
    pdl_monthly_lookups: int = Field(
        default=100,
        ge=0,
        le=1_000_000,
        description="People Data Labs lookups each workspace may make in a month (each match is charged to your "
        "People Data Labs account); 0 is no limit",
    )
    brave_monthly_searches: int = Field(
        default=0,
        ge=0,
        le=10_000_000,
        description="Brave searches each workspace may make in a month (each is charged to your Brave account); "
        "0 is no limit (still counted)",
    )
    serper_monthly_searches: int = Field(
        default=0,
        ge=0,
        le=10_000_000,
        description="Serper searches each workspace may make in a month (each is charged to your Serper account); "
        "0 is no limit (still counted)",
    )
    serpapi_monthly_searches: int = Field(
        default=0,
        ge=0,
        le=10_000_000,
        description="SerpApi searches each workspace may make in a month (each is charged to your SerpApi account); "
        "0 is no limit (still counted)",
    )
    tineye_monthly_searches: int = Field(
        default=0,
        ge=0,
        le=10_000_000,
        description="TinEye searches each workspace may make in a month (each is charged to your TinEye account); "
        "0 is no limit (still counted)",
    )
    whoxy_monthly_lookups: int = Field(
        default=0,
        ge=0,
        le=10_000_000,
        description="Whoxy lookups each workspace may make in a month (each is charged to your Whoxy account); "
        "0 is no limit (still counted)",
    )
    socialfetch_monthly_lookups: int = Field(
        default=0,
        ge=0,
        le=10_000_000,
        description="SocialFetch lookups each workspace may make in a month (each is charged to your SocialFetch account); "
        "0 is no limit (still counted)",
    )
    source_health_hours: int = Field(
        default=24,
        ge=0,
        le=24 * 30,
        description="How often each data source is asked about a known public record, to notice one that stops "
        "working (hours; 0 turns it off)",
    )
    source_health_pause: bool = Field(
        default=True,
        description="Scans skip a data source failing its health check twice running, until a check passes "
        "(checked again every hour while paused)",
    )
    api_key_expiry_warning_days: int = Field(
        default=14, ge=1, le=90, description="Warn the key's workspace this many days before it expires"
    )
    scim_token: SecretStr | None = Field(
        default=None,
        description="Bearer token the identity provider uses for SCIM provisioning (/scim/v2); unset: SCIM is off",
    )
    quota_scans_per_day: int = Field(
        default=0, ge=0, description="Default per-workspace limit: scans in 24 hours (0: none)"
    )
    quota_evidence_mb: int = Field(default=0, ge=0, description="Default per-workspace limit: MB of evidence (0: none)")
    quota_watches: int = Field(
        default=0, ge=0, description="Default per-workspace limit: brand and fingerprint watches"
    )
    quota_api_keys: int = Field(default=0, ge=0, description="Default per-workspace limit: active API keys (0: none)")
    shared_rate_limits: bool = Field(
        default=True,
        description="Count sign-in, unlock and other named rate limits in the database, so they hold across every replica",
    )
    brand_watch_enabled: bool = Field(
        default=True, description="Look for lookalike domains of watched brands in Certificate Transparency"
    )
    certspotter_api_key: SecretStr | None = Field(
        default=None,
        description="Cert Spotter API key (SSLMate asks production users to sign up; a free plan exists): brand watch, passive DNS, and subdomains when crt.sh is down",
    )
    # --- Certificate Transparency follower (1.214.0, Argus 2.0) ------------------------------
    registers: str = Field(
        default="",
        description="Local copies of open registers to import and keep current, comma-separated: gleif, "
        "companies_house, psc, sec, geonames, names ('' = none). In the database: GLEIF about 3 GB, Companies House "
        "5 GB, PSC 10 GB, GeoNames (cities1000) about 0.5 GB, names (US surname and first-name counts) about 0.1 GB",
    )
    geonames_files: str | None = Field(
        default=None,
        description="The folder holding the GeoNames files you saved (cities1000.zip and admin1CodesASCII.txt): "
        "Argus never downloads them, as GeoNames asks robots not to. Default: ARGUS_REGISTER_FILES",
    )
    register_refresh_days: int = Field(default=7, ge=1, le=90, description="Days between register imports")
    name_files: str | None = Field(
        default=None,
        description="The folder holding the Social Security first-name file you saved (names.zip): Argus never "
        "downloads it, as ssa.gov refuses automated requests. Default: ARGUS_REGISTER_FILES",
    )
    census_surnames_url: str = Field(
        default="https://www2.census.gov/topics/genealogy/2010surnames/names.zip",
        description="The US Census Bureau's surname file (every surname shared by 100 people or more)",
    )
    register_files: str | None = Field(
        default=None,
        description="A folder of saved register files to import instead of downloading (offline installs)",
    )
    register_download_dir: str | None = Field(
        default=None, description="Where downloads wait while they are imported (default: the system temp folder)"
    )
    register_max_download_gb: int = Field(default=20, ge=1, le=200, description="Largest register file to download")
    register_changes_keep_days: int = Field(default=730, ge=30, description="Days register changes are kept")
    gleif_golden_copy_url: str = Field(
        default="https://goldencopy.gleif.org/api/v2/golden-copies/publishes/latest",
        description="GLEIF's list of its latest golden copy files",
    )
    companies_house_download_url: str = Field(
        default="https://download.companieshouse.gov.uk", description="Companies House's bulk data downloads"
    )
    sec_tickers_url: str = Field(
        default="https://www.sec.gov/files/company_tickers_exchange.json",
        description="The SEC's list of listed companies (needs ARGUS_SEC_USER_AGENT)",
    )
    ct_follower: bool = Field(
        default=False,
        description="Read the Certificate Transparency logs directly and match brand watches as certificates "
        "appear, so a crt.sh outage leaves no gap (reads every new certificate: plan for its bandwidth)",
    )
    ct_log_list_url: str = Field(
        default="https://www.gstatic.com/ct/log_list/v3/log_list.json",
        description="Where the list of logs is refreshed from each day ('' = only the list Argus ships with)",
    )
    ct_logs: list[str] = Field(
        default_factory=list,
        description="Read only these logs (URL, id or name); empty: every log that takes certificates issued now",
    )
    ct_contact: str = Field(
        default="", max_length=200,
        description="A contact (email or URL) added to the User-Agent when reading logs: some logs slow down "
        "readers that give none",
    )  # fmt: skip
    # --- Scoring v2 (1.223.0, Argus 2.0) ---------------------------------------------------
    scoring: Literal["v1", "v2"] = Field(
        default="v1",
        description="How the person search scores candidates: v1 adds fixed points per agreement; v2 weighs each "
        "kind of evidence by how strongly it points to one owner and explains every score",
    )
    # --- DNS history (1.215.0, Argus 2.0) --------------------------------------------------
    dns_history: bool = Field(
        default=True,
        description="Keep every DNS answer scans and brand-watch triage see, with when it was first and last "
        "seen, for each workspace (looked up by name, by value or by registered domain)",
    )
    dns_history_keep_days: int = Field(
        default=365, ge=1, le=3650,
        description="How long answers seen outside a scan (brand-watch triage) are kept; a scan's go with the scan",
    )  # fmt: skip
    # --- Argus Index (1.216.0, Argus 2.0) -------------------------------------------------
    page_index: bool = Field(
        default=True,
        description="Index the text of every captured page so the workspace's evidence can be searched by word, "
        "with each address's change history and a WARC export",
    )
    fingerprint_watch_enabled: bool = Field(
        default=True, description="Re-run watched fingerprints' Shodan/Censys searches and alert on new servers"
    )
    account_watch_poll_seconds: float = Field(default=60.0, ge=5.0, description="How often due watches are looked for")
    username_catalog_ttl_hours: int = Field(default=168, ge=1, le=2160, description="How long the catalog is cached")
    plugins_in_process: list[str] = Field(
        default_factory=list,
        description="Plugins (entry-point names) trusted to run inside the server process instead of a sandbox",
    )
    plugin_network_isolation: Literal["prefer", "require"] = Field(
        default="prefer",
        description="Sandboxed plugins get a network of their own with nothing in it where the host allows; "
        "'require' refuses to run them where it doesn't",
    )
    plugins: list[str] = Field(
        default_factory=list,
        description='Entry-point names of third-party plugin modules to load, e.g. ["crtsh_plus"]. Empty = none.',
    )
    hackertarget_api_key: SecretStr | None = Field(
        default=None, description="HackerTarget API key: raises the free daily limit of reverse-IP/DNS pivots"
    )
    lookalike_max_candidates: int = Field(
        default=1500, ge=0, le=20000, description="Lookalike domains checked per scan (0 disables the check)"
    )
    monitors_enabled: bool = Field(default=True, description="Run the scheduler that re-scans monitored targets")
    monitor_poll_seconds: float = Field(
        default=60.0, ge=1, description="How often the scheduler checks for due monitors"
    )
    # --- Single sign-on (OpenID Connect) ---------------------------------------------------
    public_url: str | None = Field(
        default=None,
        description="External URL users open, e.g. https://argus.example.com (builds the OIDC redirect URI)",
    )
    oidc_issuer: str | None = Field(
        default=None,
        description="OIDC issuer, e.g. https://accounts.google.com or https://login.microsoftonline.com/<tenant>/v2.0",
    )
    oidc_client_id: str | None = Field(default=None, description="Client (application) id registered at the provider")
    oidc_client_secret: SecretStr | None = Field(default=None, description="Client secret (confidential client)")
    oidc_display_name: str = Field(default="Single sign-on", description="Button label, e.g. 'Microsoft' or 'Okta'")
    oidc_scopes: str = Field(default="openid email profile", description="Requested scopes")
    oidc_allowed_domains: list[str] = Field(
        default_factory=list, description='Only these email domains may sign in, e.g. ["acme.com"] (empty = any)'
    )
    require_case_authorization: bool = Field(
        default=False,
        description="Every new case must name its legal authorisation (warrant, court order, ticket or assessment)",
    )
    oidc_require_verified_email: bool = Field(
        default=True, description="Reject identities whose provider does not assert email_verified=true"
    )
    oidc_role_claim: str = Field(default="groups", description="ID-token claim holding group/role names")
    oidc_admin_groups: list[str] = Field(default_factory=list, description="Claim values that grant admin")
    oidc_analyst_groups: list[str] = Field(default_factory=list, description="Claim values that grant analyst")
    oidc_viewer_groups: list[str] = Field(default_factory=list, description="Claim values that grant viewer")
    oidc_default_role: Literal["viewer", "analyst", "none"] = Field(
        default="viewer",
        description="Role for users matching no group ('none' = refuse them). Ignored for existing users "
        "unless group mapping is configured.",
    )
    oidc_admin_emails: list[str] = Field(
        default_factory=list, description="Emails always granted admin (bootstrap the first administrators)"
    )
    oidc_default_workspace: str = Field(
        default="default",
        description="Workspace (slug) every SSO user joins with their resolved role; empty = none",
    )
    oidc_workspace_groups: dict[str, str] = Field(
        default_factory=dict,
        description='IdP group -> workspace slug, e.g. {"red-team": "red-team"}. Memberships of mapped '
        "workspaces follow the provider at every sign-in.",
    )
    # --- Single sign-on (SAML 2.0), alongside OIDC: the same domain, role and workspace rules (ARGUS_OIDC_*) ---
    saml_metadata_url: str | None = Field(
        default=None,
        description="The identity provider's SAML metadata URL (HTTPS; re-read hourly and when its certificate rolls)",
    )
    saml_metadata_xml: str | None = Field(
        default=None, description="The identity provider's SAML metadata itself, when there's no URL to read it from"
    )
    saml_entity_id: str | None = Field(
        default=None, description="Argus's entity id at the provider (default: <public URL>/auth/saml/metadata)"
    )
    saml_display_name: str = Field(default="Single sign-on", description="SAML button label, e.g. 'Okta' or 'ADFS'")
    saml_subject: str = Field(
        default="nameid",
        description="Where the stable user id comes from: 'nameid' (persistent NameID) or an attribute name",
    )
    saml_email_attribute: str = Field(default="", description="Attribute holding the email (empty: the usual names)")
    saml_name_attribute: str = Field(default="", description="Attribute holding the display name (empty: usual names)")
    saml_groups_attribute: str = Field(
        default="", description="Attribute holding group names for ARGUS_OIDC_*_GROUPS (empty: the usual names)"
    )
    public_signup: bool = Field(
        default=False,
        description="Anyone may create an Argus account (with their own workspace); needs email (SMTP) to "
        "confirm addresses. Off: only the owner and people invited to a workspace",
    )
    home_page: bool = Field(
        default=True,
        description="Show visitors who aren't signed in a public home page (features and prices) at /, when "
        "sign-up is open or plans are charged",
    )
    home_tagline: str = Field(default="", max_length=200, description="The home page's headline (empty: Argus's own)")
    hosted_plans: bool = Field(
        default=False,
        description="Charge for Argus on this server: each new account's workspace chooses a plan (a free trial, "
        "then paid through Stripe) and works within it. Off: everything is free for everyone",
    )
    price_currency: str = Field(default="USD", pattern=r"^[A-Z]{3}$", description="Currency of the shown prices")
    google_client_id: str | None = Field(
        default=None, description="'Continue with Google' on the sign-in page: the OAuth client ID (Google Cloud)"
    )
    google_client_secret: SecretStr | None = Field(default=None, description="That Google OAuth client's secret")
    microsoft_client_id: str | None = Field(
        default=None,
        description="'Continue with Microsoft' on the sign-in page: the application (client) ID of an app "
        "registration in Microsoft Entra for personal and work or school accounts",
    )
    microsoft_client_secret: SecretStr | None = Field(default=None, description="That app registration's secret")
    mfa_for_single_sign_on: bool = Field(
        default=True,
        description="People who sign in with single sign-on also give a code from an Argus authenticator app. "
        "Turn off only if your identity provider already enforces multi-factor authentication",
    )
    session_ttl_hours: float = Field(default=8.0, gt=0, le=24 * 30, description="Lifetime of a browser session")
    session_idle_minutes: float = Field(
        default=60.0,
        ge=0,
        le=24 * 60,
        description="A browser session ends after this long unused; 0: only its lifetime",
    )

    # --- Outbound notifications ------------------------------------------------------------
    encryption_key: SecretStr | None = Field(
        default=None,
        description="Encrypts webhook URLs and signing secrets at rest (random string, >= 32 characters)",
    )
    encryption_key_file: str | None = Field(
        default=None,
        description="File holding the encryption key, created on first start if missing (single-node installs)",
    )
    encryption_previous_keys: list[SecretStr] = Field(
        default_factory=list, description="Former encryption keys, still accepted for decryption during rotation"
    )

    # --- Field encryption and customer-managed keys (1.243.0) --------------------------------
    field_encryption: bool = Field(
        default=False,
        description="Encrypt case data in the database (titles, notes, targets, findings, evidence) with field "
        "keys wrapped by ARGUS_KMS_PROVIDER's key; turning it off decrypts it again",
    )
    kms_provider: Literal["local", "aws", "gcp", "azure", "vault"] = Field(
        default="local",
        description="Who holds the key that wraps field keys: local (derived from ARGUS_ENCRYPTION_KEY), aws (AWS "
        "KMS), gcp (Google Cloud KMS), azure (Azure Key Vault) or vault (HashiCorp Vault Transit)",
    )
    kms_key: str = Field(
        default="",
        description="The key: an AWS KMS key ARN or alias ARN, a Google projects/.../cryptoKeys/... name, an Azure "
        "Key Vault key URL, or a Vault Transit <mount>/<key name>",
    )
    kms_endpoint: str = Field(
        default="", description="The key service's address: Vault's (required), or a private/VPC endpoint"
    )
    kms_ca_file: str = Field(default="", description="A CA bundle for the key service's TLS certificate")
    kms_aws_region: str = Field(default="", description="AWS KMS region (else the key ARN's)")
    kms_aws_access_key_id: SecretStr | None = Field(
        default=None, description="AWS access key for KMS (else the standard AWS credential chain: env, EKS, ECS, EC2)"
    )
    kms_aws_secret_access_key: SecretStr | None = Field(default=None, description="That access key's secret")
    kms_gcp_credentials_file: str = Field(
        default="",
        description="A Google service account key file (else GOOGLE_APPLICATION_CREDENTIALS, else the "
        "metadata server: GKE workload identity, Compute Engine, Cloud Run)",
    )
    kms_azure_tenant_id: str = Field(default="", description="Azure tenant (else AZURE_TENANT_ID)")
    kms_azure_client_id: str = Field(default="", description="Azure app or managed identity client id")
    kms_azure_client_secret: SecretStr | None = Field(
        default=None, description="Azure client secret (else workload identity, else the managed identity)"
    )
    kms_vault_token: SecretStr | None = Field(default=None, description="A Vault token allowed to use the Transit key")
    kms_vault_token_file: str = Field(default="", description="A file holding the Vault token (Vault Agent)")
    kms_vault_namespace: str = Field(default="", description="Vault Enterprise namespace")
    kms_vault_k8s_role: str = Field(
        default="", description="Log in to Vault with the pod's service account, as this role"
    )
    kms_vault_k8s_mount: str = Field(default="kubernetes", description="Where Vault's Kubernetes auth is mounted")
    notifications_enabled: bool = Field(default=True, description="Run the notification dispatcher")
    report_schedules_enabled: bool = Field(default=True, description="Run the scheduled-report loop")
    report_poll_seconds: float = Field(default=60.0, gt=0, description="How often due report schedules are checked")
    notify_poll_seconds: float = Field(default=2.0, gt=0, description="How often pending notifications are checked")
    notify_max_attempts: int = Field(
        default=8, ge=1, le=20, description="Delivery attempts before a notification is marked failed (~7 h)"
    )
    notify_timeout_seconds: float = Field(default=10.0, gt=0, le=60, description="Timeout for one delivery attempt")
    ticket_sync_minutes: int = Field(
        default=10, ge=0, le=1440,
        description="How often Jira and ServiceNow channels with status sync on are asked which tickets closed (0 = off)",
    )  # fmt: skip
    smtp_host: str | None = Field(default=None, description="SMTP server for email notifications (unset = no email)")
    smtp_port: int = Field(default=587, ge=1, le=65535, description="SMTP port (587 STARTTLS, 465 TLS)")
    smtp_security: Literal["starttls", "tls", "none"] = Field(
        default="starttls", description="'starttls' (587), 'tls' (465) or 'none' (trusted local relay only)"
    )
    smtp_username: str | None = Field(default=None, description="SMTP user (unset = no authentication)")
    smtp_password: SecretStr | None = Field(default=None, description="SMTP password")
    smtp_from: str = Field(default="argus@localhost", description="Sender address of notification emails")
    integration_allowed_hosts: list[str] = Field(
        default_factory=list,
        description=(
            "Exact host names of self-hosted integrations (Splunk, Jira Data Center, ServiceNow, webhooks) that may"
            ' be on a private network, e.g. ["splunk.corp.internal"]. Link-local and metadata addresses stay blocked.'
        ),
    )

    @field_validator("integration_allowed_hosts")
    @classmethod
    def _exact_hosts(cls, hosts: list[str]) -> list[str]:
        cleaned = []
        for host in hosts:
            h = host.strip().lower().rstrip(".")
            if not h or any(c in h for c in "*/:@ ") or h.startswith("."):
                raise ValueError(f"integration_allowed_hosts takes exact host names, not patterns or URLs: {host!r}")
            cleaned.append(h)
        return sorted(set(cleaned))

    @field_validator("*", mode="before")
    @classmethod
    def _empty_secret_is_none(cls, value: Any, info: ValidationInfo) -> Any:
        """An empty optional secret is no secret. Deployment templates write ``KEY=${KEY:-}``, and an empty
        metrics token must not mean "the token is the empty string" (``Authorization: Bearer `` would pass)."""
        if value == "" and info.field_name in _OPTIONAL_SECRETS:
            return None
        return value

    @field_validator("encryption_key")
    @classmethod
    def _long_enough(cls, value: SecretStr | None) -> SecretStr | None:
        if value is not None and len(value.get_secret_value()) < 32:
            raise ValueError("ARGUS_ENCRYPTION_KEY must be at least 32 characters")
        return value

    # --- Observability ---------------------------------------------------------------------
    log_format: Literal["text", "json"] = Field(
        default="text", description="'json' for one JSON object per line (log platforms); 'text' for humans"
    )
    log_level: str = Field(default="INFO", description="Level for Argus's own loggers")
    metrics_enabled: bool = Field(default=True, description="Expose Prometheus metrics at /metrics")
    metrics_token: SecretStr | None = Field(
        default=None,
        description="If set, /metrics requires 'Authorization: Bearer <token>' (otherwise restrict it by network)",
    )
    # --- Tracing (1.205.0) --------------------------------------------------------------------
    tracing_enabled: bool = Field(
        default=False,
        description="Send traces (OpenTelemetry, OTLP over HTTP) to a collector. Needs the otel extra, which the "
        "container image has. Spans carry route templates, ids, module names and timings: never what is "
        "investigated",
    )
    tracing_endpoint: str | None = Field(
        default=None,
        description="The collector's OTLP/HTTP address, e.g. http://otel-collector:4318 (/v1/traces is added). "
        "Empty: the standard OTEL_EXPORTER_OTLP_ENDPOINT, else http://localhost:4318",
    )
    tracing_sample_ratio: float = Field(
        default=0.1, ge=0.0, le=1.0, description="Share of traces recorded (0.1: one in ten)"
    )
    tracing_service_name: str = Field(default="argus", max_length=100, description="service.name in the traces")
    # --- Evidence in object storage (1.206.0) ---------------------------------------------
    evidence_store: Literal["database", "s3"] = Field(
        default="database",
        description="Where evidence files are kept: 'database' (with the rest), or 's3' (an S3-compatible bucket)",
    )
    s3_endpoint: str | None = Field(
        default=None,
        description="The object store's address, e.g. https://s3.eu-west-2.amazonaws.com or http://minio:9000",
    )
    s3_bucket: str | None = Field(default=None, max_length=63, description="The bucket evidence files go in")
    s3_region: str = Field(default="us-east-1", max_length=40, description="The bucket's region (signing)")
    s3_access_key_id: str | None = Field(default=None, description="Access key id allowed to use the bucket")
    s3_secret_access_key: SecretStr | None = Field(default=None, description="Its secret access key")
    s3_path_style: bool = Field(
        default=True, description="Bucket in the path (MinIO, most self-hosted stores); false: as a sub-domain"
    )
    s3_prefix: str = Field(default="", max_length=200, description="Keep Argus's objects under this prefix")
    # --- Knowledge graph (1.208.0, Argus 2.0) ----------------------------------------------
    knowledge_graph: bool = Field(
        default=True,
        description="Add every finished scan to its workspace's knowledge graph (on by default from 2.0.0)",
    )
    # --- Clustering (several replicas sharing one PostgreSQL database) ---------------------
    instance_id: str = Field(
        default_factory=lambda: os.environ.get("HOSTNAME") or socket.gethostname(),
        description="Name of this replica (Kubernetes: the pod name). Recorded as the owner of the scans it runs.",
    )
    role: Literal["all", "api", "worker", "scheduler"] = Field(
        default="all",
        description="What this process does: all (the website, the API, background checks and queued jobs), "
        "api (no queued jobs: separate workers run them), worker (queued jobs only; started with argus --worker) "
        "or scheduler (the scheduled background checks only; started with argus --scheduler). Of the processes "
        "that may run the scheduled checks (all, api, scheduler), one at a time is elected to run them",
    )
    scheduled_checks: bool = Field(
        default=True,
        description="Stand for election to run the scheduled checks (monitors, scheduled reports, alerts...). "
        "Turn off on the web servers when separate argus --scheduler processes run them (1.203.0)",
    )
    scans_on_workers: bool = Field(
        default=True,
        description="Run scans as queued jobs on workers (1.202.0): a scan whose worker stops carries on with "
        "another worker from where it got to",
    )
    worker_concurrency: int = Field(default=4, ge=1, le=64, description="Queued jobs one worker process runs at once")
    auto_migrate: bool = Field(
        default=True,
        description="Apply database migrations at startup. Kubernetes runs them once in a Job instead (false).",
    )
    scan_stale_seconds: float = Field(
        default=120.0,
        ge=10,
        description="A running scan whose owner sent no heartbeat for this long is treated as crashed",
    )
    ws_ticket_ttl_seconds: int = Field(default=30, ge=5, description="Lifetime of one-time WebSocket tickets")


@lru_cache
def get_settings() -> Settings:
    return Settings()


def _optional_secret_fields() -> frozenset[str]:
    import types
    import typing

    names = set()
    for name, field in Settings.model_fields.items():
        ann = field.annotation
        args = (
            typing.get_args(ann) if isinstance(ann, types.UnionType) or typing.get_origin(ann) is typing.Union else ()
        )
        if SecretStr in args and type(None) in args:
            names.add(name)
    return frozenset(names)


_OPTIONAL_SECRETS = _optional_secret_fields()
