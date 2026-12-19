"""Key services that hold the key-encryption key (1.243.0): AWS KMS, Google Cloud KMS, Azure Key Vault and
HashiCorp Vault's Transit engine, or a local key derived from ``ARGUS_ENCRYPTION_KEY``.

Argus only ever asks a service to **wrap** a field key (encrypt it with the KEK, which never leaves the
service) and to **unwrap** it again. It talks to each service's REST API itself with ``aiohttp``, as it does
for object storage, rather than depend on four SDKs.

**What a wrapped key is bound to.** The payload sent for wrapping is ``argus-field-key/1|<key id>|<key>``, and
the id is checked after unwrapping, so a wrapped key copied onto another key's row is refused. AWS and Google
also bind it as encryption context / associated data.

**What leaves Argus.** Field keys go to the key service only inside that service's TLS connection, which is
what the service is for. Credentials are the service's own (IAM roles, workload identity, managed identities,
Vault tokens). Errors name the service, the operation, the HTTP status and the service's error code, never a
key, a token or the service's message (which can quote a request).
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import logging
import os
import ssl
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlencode, urlsplit

import aiohttp
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from defusedxml import ElementTree as SafeET

from argus.observability import tracing
from argus.storage.objects import sign

logger = logging.getLogger("argus.kms")

PROVIDERS = ("local", "aws", "gcp", "azure", "vault")
MAGIC = b"argus-field-key/1|"
RETRIES = 3
BACKOFF = 0.5
EARLY = 300.0  # renew a credential this long before it expires

# Where workload credentials come from (overridable in tests).
AWS_STS = "https://sts.{region}.amazonaws.com/"
AWS_ECS = "http://169.254.170.2"
AWS_IMDS = "http://169.254.169.254"
GCP_METADATA = "http://metadata.google.internal"
AZURE_IMDS = "http://169.254.169.254"
AZURE_AUTHORITY = "https://login.microsoftonline.com"
KUBE_TOKEN = "/var/run/secrets/kubernetes.io/serviceaccount/token"  # noqa: S105 - a path


class KeyServiceError(RuntimeError):
    """The key service couldn't be reached, refused, or answered with something that isn't the key."""


async def _read(path: str) -> str:
    """A credential file's contents (token files are re-read: they are rotated in place)."""
    return (await asyncio.to_thread(Path(path).read_text, encoding="utf-8")).strip()


def payload(key: bytes, kid: str) -> bytes:
    return MAGIC + kid.encode() + b"|" + key


def check(data: bytes, kid: str) -> bytes:
    prefix = MAGIC + kid.encode() + b"|"
    if not data.startswith(prefix) or len(data) != len(prefix) + 32:
        raise KeyServiceError("The key service returned a key for another key id: the stored key was moved")
    return data[len(prefix) :]


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _unb64url(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _error_code(body: bytes) -> str:
    """The service's error code, never its message."""
    try:
        data = json.loads(body)
    except ValueError:
        return ""
    if not isinstance(data, dict):
        return ""
    error = data.get("error")
    for code in (data.get("__type"), error.get("status") if isinstance(error, dict) else None,
                 error.get("code") if isinstance(error, dict) else None,
                 error if isinstance(error, str) else None):  # fmt: skip
        if isinstance(code, str) and code:
            return code.rsplit("#", 1)[-1][:60]
    errors = data.get("errors")
    if isinstance(errors, list) and errors and isinstance(errors[0], str):
        return errors[0][:60].split(":")[0]  # Vault: "permission denied", "1 error occurred"...
    return ""


class Http:
    """One aiohttp session with retries, timeouts and tracing, shared by a provider and its credentials."""

    def __init__(self, service: str, *, ca_file: str = "", timeout: float = 15.0):
        self.service = service
        self._timeout = aiohttp.ClientTimeout(total=timeout, connect=5)
        self._ssl: ssl.SSLContext | None = ssl.create_default_context(cafile=ca_file) if ca_file else None
        self._session: aiohttp.ClientSession | None = None

    def _client(self) -> aiohttp.ClientSession:
        if self._session is None or self._session.closed:
            self._session = aiohttp.ClientSession(timeout=self._timeout)
        return self._session

    async def close(self) -> None:
        if self._session is not None and not self._session.closed:
            await self._session.close()
        self._session = None

    async def call(self, op: str, method: str, url: str, *, headers: dict[str, str] | None = None,
                   body: bytes | None = None, ok: tuple[int, ...] = (200,), retry: bool = True) -> bytes:  # fmt: skip
        """The response body. ``headers`` may be a callable's result per attempt: pass fresh signatures by
        calling again (see :meth:`AwsKms._call`)."""
        with tracing.span(f"kms {op}", kind=tracing.SpanKind.CLIENT, child_only=True,
                          attributes={"argus.kms.service": self.service, "argus.kms.operation": op}) as span:  # fmt: skip
            last: Exception | None = None
            for attempt in range(RETRIES if retry else 1):
                try:
                    async with self._client().request(method, url, headers=headers, data=body,
                                                      ssl=self._ssl if self._ssl else True) as r:  # fmt: skip
                        data = await r.read()
                        span.set_attribute("http.response.status_code", r.status)
                        if r.status in ok:
                            return data
                        code = _error_code(data)
                        if r.status < 500 and r.status != 429:
                            raise KeyServiceError(f"{self.service} refused {op}: HTTP {r.status} {code}".rstrip())
                        last = KeyServiceError(f"{self.service} failed {op}: HTTP {r.status} {code}".rstrip())
                except (TimeoutError, aiohttp.ClientError, OSError) as exc:
                    last = KeyServiceError(f"{self.service} didn't answer {op} ({type(exc).__name__})")
                if attempt < RETRIES - 1 and retry:
                    await asyncio.sleep(BACKOFF * 3**attempt)
            raise last or KeyServiceError(f"{self.service} failed {op}")

    async def json(self, op: str, method: str, url: str, *, headers: dict[str, str] | None = None,
                   body: Any = None, form: dict[str, str] | None = None, retry: bool = True) -> dict[str, Any]:  # fmt: skip
        headers = dict(headers or {})
        data: bytes | None = None
        if form is not None:
            headers["content-type"] = "application/x-www-form-urlencoded"
            data = urlencode(form).encode()
        elif body is not None:
            headers.setdefault("content-type", "application/json")
            data = json.dumps(body).encode()
        raw = await self.call(op, method, url, headers=headers, body=data, retry=retry)
        try:
            out = json.loads(raw)
        except ValueError as exc:
            raise KeyServiceError(f"{self.service} answered {op} with something that isn't JSON") from exc
        if not isinstance(out, dict):
            raise KeyServiceError(f"{self.service} answered {op} unexpectedly")
        return out


@dataclass
class _Cached:
    value: Any = None
    expires: float = 0.0

    def fresh(self) -> bool:
        return self.value is not None and time.time() < self.expires - EARLY


class Provider:
    """A key service holding one key-encryption key (``ref``: its ARN, resource name, URL or Transit name)."""

    name = ""

    def __init__(self, ref: str):
        self.ref = ref

    async def wrap(self, key: bytes, kid: str) -> str:
        raise NotImplementedError

    async def unwrap(self, wrapped: str, kid: str) -> bytes:
        raise NotImplementedError

    async def close(self) -> None:
        return None

    def describe(self) -> str:
        return f"{self.name} key {self.ref}"


# ---------------------------------------------------------------------------- local
class LocalKey(Provider):
    """A KEK derived from ``ARGUS_ENCRYPTION_KEY``: field encryption without a key service (the key then lives
    with Argus's other secrets, not in a separate service)."""

    name = "local"

    def __init__(self, box: Any):
        if not getattr(box, "available", False):
            raise KeyServiceError("Field encryption with the local key needs ARGUS_ENCRYPTION_KEY")
        super().__init__(str(box.key_id))
        self.box = box

    async def wrap(self, key: bytes, kid: str) -> str:
        return _b64(self.box.seal_bytes(payload(key, kid), f"argus-field-key:{kid}"))

    async def unwrap(self, wrapped: str, kid: str) -> bytes:
        try:
            data = self.box.open_bytes(base64.b64decode(wrapped), f"argus-field-key:{kid}")
        except Exception as exc:
            raise KeyServiceError("The local key couldn't unwrap a field key (ARGUS_ENCRYPTION_KEY changed and the "
                                  "old one isn't in ARGUS_ENCRYPTION_PREVIOUS_KEYS?)") from exc  # fmt: skip
        return check(bytes(data), kid)

    def describe(self) -> str:
        return f"local key {self.ref} (from ARGUS_ENCRYPTION_KEY)"


# ---------------------------------------------------------------------------- AWS KMS
@dataclass
class AwsCreds:
    access_key: str
    secret_key: str
    token: str = ""


class AwsCredentials:
    """Settings, then the standard environment variables, then a web identity (EKS), then the container
    (ECS) or instance (EC2, IMDSv2) role."""

    def __init__(self, http: Http, *, region: str, access_key: str = "", secret_key: str = ""):
        self.http, self.region = http, region
        self._static = AwsCreds(access_key, secret_key) if access_key and secret_key else None
        self._cached = _Cached()

    async def get(self) -> AwsCreds:
        if self._static:
            return self._static
        env = os.environ
        if env.get("AWS_ACCESS_KEY_ID") and env.get("AWS_SECRET_ACCESS_KEY"):
            return AwsCreds(env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"], env.get("AWS_SESSION_TOKEN", ""))
        if self._cached.fresh():
            return self._cached.value
        if env.get("AWS_WEB_IDENTITY_TOKEN_FILE") and env.get("AWS_ROLE_ARN"):
            creds, expires = await self._web_identity(env["AWS_WEB_IDENTITY_TOKEN_FILE"], env["AWS_ROLE_ARN"])
        elif env.get("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI") or env.get("AWS_CONTAINER_CREDENTIALS_FULL_URI"):
            creds, expires = await self._container()
        else:
            creds, expires = await self._instance()
        self._cached = _Cached(creds, expires)
        return creds

    async def _web_identity(self, token_file: str, role: str) -> tuple[AwsCreds, float]:
        token = await _read(token_file)
        query = urlencode({"Action": "AssumeRoleWithWebIdentity", "Version": "2011-06-15", "RoleArn": role,
                           "RoleSessionName": "argus-field-keys", "WebIdentityToken": token})  # fmt: skip
        raw = await self.http.call(
            "assume-role", "GET", AWS_STS.format(region=self.region or "us-east-1") + "?" + query
        )
        root = SafeET.fromstring(raw)
        found = {el.tag.rsplit("}", 1)[-1]: (el.text or "") for el in root.iter()}
        if not found.get("AccessKeyId"):
            raise KeyServiceError("AWS STS answered without credentials")
        return (AwsCreds(found["AccessKeyId"], found.get("SecretAccessKey", ""), found.get("SessionToken", "")),
                _expiry(found.get("Expiration")))  # fmt: skip

    async def _container(self) -> tuple[AwsCreds, float]:
        env = os.environ
        url = env.get("AWS_CONTAINER_CREDENTIALS_FULL_URI") or AWS_ECS + env.get(
            "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI", ""
        )
        headers = {}
        if env.get("AWS_CONTAINER_AUTHORIZATION_TOKEN"):
            headers["Authorization"] = env["AWS_CONTAINER_AUTHORIZATION_TOKEN"]
        data = await self.http.json("container-credentials", "GET", url, headers=headers)
        return AwsCreds(data["AccessKeyId"], data["SecretAccessKey"], data.get("Token", "")), _expiry(
            data.get("Expiration")
        )

    async def _instance(self) -> tuple[AwsCreds, float]:
        token = (await self.http.call("imds-token", "PUT", f"{AWS_IMDS}/latest/api/token",
                                      headers={"X-aws-ec2-metadata-token-ttl-seconds": "21600"}, retry=False)).decode()  # fmt: skip
        headers = {"X-aws-ec2-metadata-token": token}
        base = f"{AWS_IMDS}/latest/meta-data/iam/security-credentials/"
        role = (await self.http.call("imds-role", "GET", base, headers=headers)).decode().split()[0]
        data = await self.http.json("imds-credentials", "GET", base + quote(role), headers=headers)
        return AwsCreds(data["AccessKeyId"], data["SecretAccessKey"], data.get("Token", "")), _expiry(
            data.get("Expiration")
        )


def _expiry(stamp: str | None) -> float:
    if not stamp:
        return time.time() + 900
    try:
        return datetime.fromisoformat(stamp.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return time.time() + 900


class AwsKms(Provider):
    name = "aws"

    def __init__(self, ref: str, *, region: str, endpoint: str, creds: AwsCredentials, http: Http):
        super().__init__(ref)
        self.region = region or _arn_region(ref)
        if not self.region:
            raise KeyServiceError("AWS KMS needs a region: ARGUS_KMS_AWS_REGION, or a key ARN")
        self.endpoint = (endpoint or f"https://kms.{self.region}.amazonaws.com").rstrip("/")
        parts = urlsplit(self.endpoint)
        self.host = parts.netloc
        if parts.port in ({"http": 80, "https": 443}.get(parts.scheme),):
            self.host = self.host.rsplit(":", 1)[0]
        self.path = parts.path or "/"
        self.url = f"{parts.scheme}://{parts.netloc}{self.path}"
        self.creds, self.http = creds, http

    async def _call(self, target: str, body: dict[str, Any]) -> dict[str, Any]:
        data = json.dumps(body).encode()
        creds = await self.creds.get()
        headers = {"content-type": "application/x-amz-json-1.1", "x-amz-target": f"TrentService.{target}"}
        if creds.token:
            headers["x-amz-security-token"] = creds.token
        signed = sign("POST", self.host, self.path, {}, headers, hashlib.sha256(data).hexdigest(),
                      access_key=creds.access_key, secret_key=creds.secret_key, region=self.region,
                      now=datetime.now(UTC), service="kms")  # fmt: skip
        raw = await self.http.call(target.lower(), "POST", self.url, headers=signed, body=data)
        out = json.loads(raw)
        if not isinstance(out, dict):
            raise KeyServiceError("AWS KMS answered unexpectedly")
        return out

    async def wrap(self, key: bytes, kid: str) -> str:
        out = await self._call("Encrypt", {"KeyId": self.ref, "Plaintext": _b64(payload(key, kid)),
                                           "EncryptionContext": {"argus-key": kid}})  # fmt: skip
        return str(out["CiphertextBlob"])

    async def unwrap(self, wrapped: str, kid: str) -> bytes:
        out = await self._call("Decrypt", {"KeyId": self.ref, "CiphertextBlob": wrapped,
                                           "EncryptionContext": {"argus-key": kid}})  # fmt: skip
        return check(base64.b64decode(out["Plaintext"]), kid)

    async def close(self) -> None:
        await self.http.close()


def _arn_region(ref: str) -> str:
    parts = ref.split(":")
    return parts[3] if len(parts) > 4 and parts[0] == "arn" else ""


# ---------------------------------------------------------------------------- Google Cloud KMS
class GcpToken:
    """A service account key file (``ARGUS_KMS_GCP_CREDENTIALS_FILE`` or ``GOOGLE_APPLICATION_CREDENTIALS``), or
    the metadata server (GKE workload identity, Compute Engine, Cloud Run)."""

    SCOPE = "https://www.googleapis.com/auth/cloudkms"

    def __init__(self, http: Http, credentials_file: str = ""):
        self.http = http
        self.file = credentials_file or os.environ.get("GOOGLE_APPLICATION_CREDENTIALS", "")
        self._cached = _Cached()

    async def get(self) -> str:
        if self._cached.fresh():
            return str(self._cached.value)
        if self.file:
            account = json.loads(await _read(self.file))
            if account.get("type") != "service_account":
                raise KeyServiceError("The Google credentials file must be a service account key")
            now = int(time.time())
            uri = account.get("token_uri") or "https://oauth2.googleapis.com/token"
            claims = {"iss": account["client_email"], "scope": self.SCOPE, "aud": uri, "iat": now, "exp": now + 3600}
            data = await self.http.json("token", "POST", uri, form={
                "grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
                "assertion": rs256_jwt(claims, account["private_key"])})  # fmt: skip
        else:
            data = await self.http.json("token", "GET", f"{GCP_METADATA}/computeMetadata/v1/instance/service-accounts/"
                                        "default/token", headers={"Metadata-Flavor": "Google"})  # fmt: skip
        token = str(data.get("access_token") or "")
        if not token:
            raise KeyServiceError("Google answered without an access token")
        self._cached = _Cached(token, time.time() + float(data.get("expires_in") or 3600))
        return token


def rs256_jwt(claims: dict[str, Any], private_key_pem: str) -> str:
    key: Any = serialization.load_pem_private_key(private_key_pem.encode(), password=None)
    head = _b64url(json.dumps({"alg": "RS256", "typ": "JWT"}, separators=(",", ":")).encode())
    body = _b64url(json.dumps(claims, separators=(",", ":")).encode())
    signature = key.sign(f"{head}.{body}".encode(), padding.PKCS1v15(), hashes.SHA256())
    return f"{head}.{body}.{_b64url(signature)}"


class GcpKms(Provider):
    name = "gcp"

    def __init__(self, ref: str, *, endpoint: str, token: GcpToken, http: Http):
        super().__init__(ref.strip("/"))
        if not self.ref.startswith("projects/") or "/cryptoKeys/" not in self.ref:
            raise KeyServiceError("A Google Cloud KMS key is projects/<p>/locations/<l>/keyRings/<r>/cryptoKeys/<k>")
        self.endpoint = (endpoint or "https://cloudkms.googleapis.com").rstrip("/")
        self.token, self.http = token, http

    async def _call(self, op: str, body: dict[str, Any]) -> dict[str, Any]:
        headers = {"Authorization": f"Bearer {await self.token.get()}"}
        return await self.http.json(op, "POST", f"{self.endpoint}/v1/{self.ref}:{op}", headers=headers, body=body)

    async def wrap(self, key: bytes, kid: str) -> str:
        out = await self._call("encrypt", {"plaintext": _b64(payload(key, kid)),
                                           "additionalAuthenticatedData": _b64(f"argus-key|{kid}".encode())})  # fmt: skip
        return str(out["ciphertext"])

    async def unwrap(self, wrapped: str, kid: str) -> bytes:
        out = await self._call("decrypt", {"ciphertext": wrapped,
                                           "additionalAuthenticatedData": _b64(f"argus-key|{kid}".encode())})  # fmt: skip
        return check(base64.b64decode(out["plaintext"]), kid)

    async def close(self) -> None:
        await self.http.close()


# ---------------------------------------------------------------------------- Azure Key Vault
class AzureToken:
    """A client secret (tenant, client id and secret), then workload identity (AKS), then a managed identity."""

    SCOPE = "https://vault.azure.net/.default"

    def __init__(self, http: Http, *, tenant: str = "", client_id: str = "", secret: str = ""):
        self.http, self.tenant, self.client_id, self.secret = http, tenant, client_id, secret
        self._cached = _Cached()

    async def get(self) -> str:
        if self._cached.fresh():
            return str(self._cached.value)
        env = os.environ
        tenant = self.tenant or env.get("AZURE_TENANT_ID", "")
        client = self.client_id or env.get("AZURE_CLIENT_ID", "")
        authority = env.get("AZURE_AUTHORITY_HOST", AZURE_AUTHORITY).rstrip("/")
        if tenant and client and self.secret:
            data = await self.http.json("token", "POST", f"{authority}/{quote(tenant)}/oauth2/v2.0/token", form={
                "grant_type": "client_credentials", "client_id": client, "client_secret": self.secret,
                "scope": self.SCOPE})  # fmt: skip
        elif tenant and client and env.get("AZURE_FEDERATED_TOKEN_FILE"):
            assertion = await _read(env["AZURE_FEDERATED_TOKEN_FILE"])
            data = await self.http.json("token", "POST", f"{authority}/{quote(tenant)}/oauth2/v2.0/token", form={
                "grant_type": "client_credentials", "client_id": client, "scope": self.SCOPE,
                "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
                "client_assertion": assertion})  # fmt: skip
        else:
            query = {"api-version": "2018-02-01", "resource": "https://vault.azure.net"}
            if client:
                query["client_id"] = client  # a user-assigned identity
            data = await self.http.json("token", "GET", f"{AZURE_IMDS}/metadata/identity/oauth2/token?{urlencode(query)}",
                                        headers={"Metadata": "true"})  # fmt: skip
        token = str(data.get("access_token") or "")
        if not token:
            raise KeyServiceError("Azure answered without an access token")
        self._cached = _Cached(token, time.time() + float(data.get("expires_in") or 3600))
        return token


class AzureKeyVault(Provider):
    name = "azure"
    API = "7.4"
    ALG = "RSA-OAEP-256"

    def __init__(self, ref: str, *, token: AzureToken, http: Http):
        super().__init__(ref.rstrip("/"))
        parts = urlsplit(self.ref)
        if parts.scheme not in ("https", "http") or "/keys/" not in parts.path:
            raise KeyServiceError("An Azure Key Vault key is its URL: https://<vault>.vault.azure.net/keys/<name>")
        self.scheme, self.host = parts.scheme, parts.netloc.lower()
        self.token, self.http = token, http

    def _same_vault(self, url: str) -> str:
        """A key version's URL, only if it is in this key's vault: a stored URL never sends the token elsewhere."""
        parts = urlsplit(url)
        if parts.scheme != self.scheme or parts.netloc.lower() != self.host or "/keys/" not in parts.path:
            raise KeyServiceError("A stored Azure key points outside the configured vault: refused")
        return url.rstrip("/")

    async def _call(self, op: str, url: str, value: bytes) -> dict[str, Any]:
        headers = {"Authorization": f"Bearer {await self.token.get()}"}
        return await self.http.json(op, "POST", f"{url}/{op}?api-version={self.API}", headers=headers,
                                    body={"alg": self.ALG, "value": _b64url(value)})  # fmt: skip

    async def wrap(self, key: bytes, kid: str) -> str:
        out = await self._call("wrapkey", self.ref, payload(key, kid))
        version = self._same_vault(str(out.get("kid") or self.ref))
        return json.dumps({"kid": version, "value": out["value"]}, separators=(",", ":"))

    async def unwrap(self, wrapped: str, kid: str) -> bytes:
        try:
            stored = json.loads(wrapped)
            url, value = self._same_vault(str(stored["kid"])), str(stored["value"])
        except (ValueError, KeyError, TypeError) as exc:
            raise KeyServiceError("A stored Azure key isn't in the expected form") from exc
        out = await self._call("unwrapkey", url, _unb64url(value))
        return check(_unb64url(str(out["value"])), kid)

    async def close(self) -> None:
        await self.http.close()


# ---------------------------------------------------------------------------- Vault Transit
class VaultToken:
    """``ARGUS_KMS_VAULT_TOKEN``, a token file (Vault Agent), or a Kubernetes login with the pod's service
    account."""

    def __init__(self, http: Http, addr: str, *, token: str = "", token_file: str = "", k8s_role: str = "",
                 k8s_mount: str = "kubernetes", namespace: str = ""):  # fmt: skip
        self.http, self.addr = http, addr
        self.token, self.file, self.role, self.mount, self.namespace = token, token_file, k8s_role, k8s_mount, namespace
        self._cached = _Cached()

    def headers(self, token: str) -> dict[str, str]:
        out = {"X-Vault-Token": token}
        if self.namespace:
            out["X-Vault-Namespace"] = self.namespace
        return out

    async def get(self) -> str:
        if self.token:
            return self.token
        if self.file:
            return await _read(self.file)
        if not self.role:
            raise KeyServiceError("Vault needs ARGUS_KMS_VAULT_TOKEN, ARGUS_KMS_VAULT_TOKEN_FILE or "
                                  "ARGUS_KMS_VAULT_K8S_ROLE")  # fmt: skip
        if self._cached.fresh():
            return str(self._cached.value)
        jwt = await _read(KUBE_TOKEN)
        headers = {"X-Vault-Namespace": self.namespace} if self.namespace else {}
        data = await self.http.json("login", "POST", f"{self.addr}/v1/auth/{self.mount.strip('/')}/login",
                                    headers=headers, body={"role": self.role, "jwt": jwt})  # fmt: skip
        auth = data.get("auth") or {}
        token = str(auth.get("client_token") or "")
        if not token:
            raise KeyServiceError("Vault answered the Kubernetes login without a token")
        self._cached = _Cached(token, time.time() + float(auth.get("lease_duration") or 3600))
        return token


class VaultTransit(Provider):
    """``ref`` is ``<mount>/<key name>`` (``transit/argus``)."""

    name = "vault"

    def __init__(self, ref: str, *, addr: str, token: VaultToken, http: Http):
        mount, _, key = ref.strip("/").rpartition("/")
        super().__init__(f"{mount or 'transit'}/{key}")
        if not key or not addr:
            raise KeyServiceError("Vault Transit needs ARGUS_KMS_ENDPOINT (Vault's address) and ARGUS_KMS_KEY "
                                  "(<mount>/<key name>)")  # fmt: skip
        self.mount, self.key = mount or "transit", key
        self.addr, self.token, self.http = addr.rstrip("/"), token, http

    async def _call(self, op: str, body: dict[str, Any]) -> dict[str, Any]:
        headers = self.token.headers(await self.token.get())
        out = await self.http.json(op, "POST", f"{self.addr}/v1/{self.mount}/{op}/{quote(self.key)}",
                                   headers=headers, body=body)  # fmt: skip
        data = out.get("data")
        if not isinstance(data, dict):
            raise KeyServiceError(f"Vault answered {op} without data")
        return data

    async def wrap(self, key: bytes, kid: str) -> str:
        return str((await self._call("encrypt", {"plaintext": _b64(payload(key, kid))}))["ciphertext"])

    async def unwrap(self, wrapped: str, kid: str) -> bytes:
        return check(base64.b64decode((await self._call("decrypt", {"ciphertext": wrapped}))["plaintext"]), kid)

    async def close(self) -> None:
        await self.http.close()


# ---------------------------------------------------------------------------- from settings
def _secret(value: Any) -> str:
    return value.get_secret_value() if value is not None else ""


def build(settings: Any, box: Any, name: str, ref: str) -> Provider:
    """The provider ``name`` for key ``ref``, with the credentials in ``settings``. Used both for the configured
    key and for keys stored under an earlier one (so moving between keys or services unwraps the old ones)."""
    ca, endpoint = settings.kms_ca_file, settings.kms_endpoint
    if name == "local":
        return LocalKey(box)
    if name == "aws":
        http = Http("AWS KMS", ca_file=ca)
        region = settings.kms_aws_region or _arn_region(ref)
        creds = AwsCredentials(http, region=region, access_key=_secret(settings.kms_aws_access_key_id),
                               secret_key=_secret(settings.kms_aws_secret_access_key))  # fmt: skip
        return AwsKms(ref, region=region, endpoint=endpoint, creds=creds, http=http)
    if name == "gcp":
        http = Http("Google Cloud KMS", ca_file=ca)
        return GcpKms(ref, endpoint=endpoint, token=GcpToken(http, settings.kms_gcp_credentials_file), http=http)
    if name == "azure":
        http = Http("Azure Key Vault", ca_file=ca)
        azure = AzureToken(http, tenant=settings.kms_azure_tenant_id, client_id=settings.kms_azure_client_id,
                           secret=_secret(settings.kms_azure_client_secret))  # fmt: skip
        return AzureKeyVault(ref, token=azure, http=http)
    if name == "vault":
        http = Http("Vault", ca_file=ca)
        token = VaultToken(http, endpoint.rstrip("/"), token=_secret(settings.kms_vault_token),
                           token_file=settings.kms_vault_token_file, k8s_role=settings.kms_vault_k8s_role,
                           k8s_mount=settings.kms_vault_k8s_mount, namespace=settings.kms_vault_namespace)  # fmt: skip
        return VaultTransit(ref, addr=endpoint, token=token, http=http)
    raise KeyServiceError(f"Unknown key service {name!r}: one of {', '.join(PROVIDERS)}")


def configured(settings: Any, box: Any) -> Provider:
    """The key service and key that new field keys are wrapped with."""
    name = settings.kms_provider
    if name != "local" and not settings.kms_key:
        raise KeyServiceError(f"ARGUS_KMS_PROVIDER={name} needs ARGUS_KMS_KEY (the key to wrap field keys with)")
    return build(settings, box, name, settings.kms_key if name != "local" else "")
