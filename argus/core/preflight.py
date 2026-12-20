"""Production preflight: refuse to start a production server with an unsafe configuration.

A misconfiguration that is merely inconvenient in development is a breach in production: authentication
switched off, a load balancer told to trust everyone's ``X-Forwarded-For``, replicas that cannot read
each other's encrypted secrets, sign-in cookies sent over plain HTTP. With ``ARGUS_ENVIRONMENT=production``
the server checks its configuration on start and **refuses to start** on any *error*, naming what to fix.
*Warnings* are logged and do not stop it.

Run the same checks without starting anything: ``argus --preflight`` (exit code 1 on errors).
"""

from __future__ import annotations

import ipaddress
import logging
import os
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Literal
from urllib.parse import urlsplit

from argus.core.settings import Settings

logger = logging.getLogger("argus.preflight")

Level = Literal["error", "warning"]


@dataclass(frozen=True)
class Finding:
    level: Level
    code: str
    message: str
    fix: str


class PreflightFailed(RuntimeError):
    def __init__(self, findings: list[Finding]):
        self.findings = findings
        errors = [f for f in findings if f.level == "error"]
        super().__init__("; ".join(f"{f.code}: {f.message}" for f in errors))


def _local_host(host: str | None) -> bool:
    if not host:
        return False
    if host == "localhost" or host.endswith(".localhost"):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def check(settings: Settings, env: Mapping[str, str] | None = None) -> list[Finding]:
    """Every problem found in ``settings`` for a production deployment, errors first."""
    env = os.environ if env is None else env
    found: list[Finding] = []

    def error(code: str, message: str, fix: str) -> None:
        found.append(Finding("error", code, message, fix))

    def warning(code: str, message: str, fix: str) -> None:
        found.append(Finding("warning", code, message, fix))

    clustered = settings.database_url.startswith("postgresql")

    if not settings.auth_enabled:
        error("auth_disabled", "authentication is switched off: every caller is an administrator",
              "remove ARGUS_AUTH_ENABLED=false")  # fmt: skip

    trusted = {p.strip() for p in env.get("FORWARDED_ALLOW_IPS", "").split(",")}
    if "*" in trusted:
        error("trust_all_proxies", 'FORWARDED_ALLOW_IPS="*" lets any client forge its IP address (past network '
              "allow-lists, rate limits and sign-in lockouts)",
              "set FORWARDED_ALLOW_IPS to your load balancer's address or subnet")  # fmt: skip

    if settings.encryption_key is None and not settings.encryption_key_file:
        if clustered:
            error("no_encryption_key", "no shared encryption key: integration secrets cannot be stored, and "
                  "replicas could not read each other's", "set ARGUS_ENCRYPTION_KEY (the same on every replica)")  # fmt: skip
        else:
            warning("no_encryption_key", "no encryption key: Slack, Teams, webhook and other integration secrets "
                    "cannot be stored", "set ARGUS_ENCRYPTION_KEY or ARGUS_ENCRYPTION_KEY_FILE")  # fmt: skip
    elif settings.encryption_key is None and clustered:
        error("encryption_key_file_in_cluster", "a key file is per machine: replicas would each make their own "
              "and fail to read each other's secrets", "set ARGUS_ENCRYPTION_KEY (the same on every replica)")  # fmt: skip

    if settings.public_url:
        url = urlsplit(settings.public_url)
        if url.scheme != "https" and not _local_host(url.hostname):
            error("public_url_not_https", f"ARGUS_PUBLIC_URL is {url.scheme}://: sign-in cookies and API keys "
                  "would cross the network unencrypted", "serve Argus over HTTPS and set ARGUS_PUBLIC_URL=https://...")  # fmt: skip
    else:
        warning("no_public_url", "ARGUS_PUBLIC_URL is not set: links in emails and single sign-on need it, and "
                "cookies are marked Secure only when the request arrived over HTTPS",
                "set ARGUS_PUBLIC_URL=https://argus.example.com")  # fmt: skip

    if settings.field_encryption:  # 1.243.0: customer-managed keys
        if settings.kms_provider != "local" and not settings.kms_key:
            error("kms_key_missing", f"ARGUS_KMS_PROVIDER={settings.kms_provider} has no key to wrap field keys with",
                  "set ARGUS_KMS_KEY (a key ARN, a projects/.../cryptoKeys/... name, a key URL or <mount>/<key>)")  # fmt: skip
        if settings.kms_provider == "vault" and not settings.kms_endpoint:
            error(
                "kms_vault_address", "Vault Transit needs Vault's address", "set ARGUS_KMS_ENDPOINT=https://vault:8200"
            )
        address = settings.kms_key if settings.kms_provider == "azure" else settings.kms_endpoint
        if address and urlsplit(address).scheme == "http" and not _local_host(urlsplit(address).hostname):
            error("kms_not_https", "the key service is reached over plain http: field keys would cross the network "
                  "unencrypted", "use the key service's https:// address")  # fmt: skip
        if settings.kms_provider == "local":
            warning("kms_local", "field keys are wrapped with a key derived from ARGUS_ENCRYPTION_KEY, which lives "
                    "with Argus's other settings", "use your own key service: ARGUS_KMS_PROVIDER=aws, gcp, azure or vault")  # fmt: skip

    if settings.saml_metadata_url or settings.saml_metadata_xml:  # 1.244.0: SAML single sign-on
        from argus.security.saml import SamlError, parse_metadata

        if settings.saml_metadata_url and settings.saml_metadata_xml:
            error("saml_two_metadata", "both ARGUS_SAML_METADATA_URL and ARGUS_SAML_METADATA_XML are set",
                  "keep one: the URL (re-read hourly, so certificate rollovers just work) or the XML")  # fmt: skip
        meta_url = urlsplit(settings.saml_metadata_url or "")
        if settings.saml_metadata_url and meta_url.scheme != "https" and not _local_host(meta_url.hostname):
            error("saml_metadata_not_https", "the SAML metadata (which names the certificates Argus trusts) is read "
                  "over plain http, so anyone on the path could swap them", "use the provider's https:// metadata URL")  # fmt: skip
        if settings.saml_metadata_xml:
            try:
                parse_metadata(settings.saml_metadata_xml.encode())
            except SamlError as exc:
                error("saml_metadata_invalid", f"ARGUS_SAML_METADATA_XML can't be used: {exc}",
                      "paste the identity provider's metadata XML as it downloads")  # fmt: skip
        if not settings.public_url:
            error("saml_no_public_url", "SAML needs a fixed address for its ACS URL and entity id (otherwise they "
                  "follow the request's Host header)", "set ARGUS_PUBLIC_URL=https://argus.example.com")  # fmt: skip

    if settings.plugins_in_process:
        in_process = sorted(set(settings.plugins_in_process) & set(settings.plugins))
        if in_process:
            warning("plugins_in_process", f"plugins {', '.join(in_process)} run inside the server process, with its keys "
                    "and database", "leave ARGUS_PLUGINS_IN_PROCESS empty unless you wrote or audited the plugin")  # fmt: skip
    if settings.plugins:
        from argus.sdk.sandbox import network_isolation_available

        if not network_isolation_available():
            report = error if settings.plugin_network_isolation == "require" else warning
            report("plugin_network", "this host gives plugins no network namespace: their own sockets aren't blocked "
                   "(requests through Argus still keep to their manifests)",
                   "allow unprivileged user namespaces (in a container: a seccomp profile that permits unshare)")  # fmt: skip

    if any(o.strip() == "*" for o in settings.cors_origins):
        error("cors_wildcard", "ARGUS_CORS_ORIGINS contains *: any website could call the API from a visitor's browser",
              "list the exact origins of your own front-ends")  # fmt: skip

    if settings.allow_private_targets:
        warning("private_targets", "scans may reach private and internal networks (ARGUS_ALLOW_PRIVATE_TARGETS)",
                "leave it off unless this server is for authorised internal tests")  # fmt: skip

    if not clustered:
        warning("sqlite", "SQLite: a single server only, with no failover",
                "use PostgreSQL (ARGUS_DATABASE_URL=postgresql+asyncpg://...) for high availability")  # fmt: skip

    if settings.log_format != "json":
        warning("text_logs", "logs are plain text", "set ARGUS_LOG_FORMAT=json for your log platform")
    if settings.metrics_enabled and settings.metrics_token is None:
        warning("metrics_without_token", "/metrics has no token (it answers only loopback, private networks and "
                "signed-in admins)", "set ARGUS_METRICS_TOKEN and give it to Prometheus")  # fmt: skip
    if not settings.smtp_host:
        warning("no_email", "no SMTP server: no password resets, invitations or email alerts",
                "set ARGUS_SMTP_HOST (and credentials)")  # fmt: skip

    found.sort(key=lambda f: f.level != "error")
    return found


def enforce(settings: Settings, env: Mapping[str, str] | None = None) -> list[Finding]:
    """Log every finding; in production raise :class:`PreflightFailed` if any is an error."""
    findings = check(settings, env)
    production = settings.environment == "production"
    for f in findings:
        if not production and f.level == "warning":
            continue  # a development machine need not hear about SMTP and JSON logs on every start
        level = logging.ERROR if f.level == "error" and production else logging.WARNING
        logger.log(level, "Preflight %s: %s - fix: %s", f.code, f.message, f.fix)
    if production and any(f.level == "error" for f in findings):
        raise PreflightFailed(findings)
    return findings
