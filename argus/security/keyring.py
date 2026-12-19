"""Field encryption with customer-managed keys (1.243.0): the keys in memory and the stored formats.

**The keys, from the top**

* A **key-encryption key** (KEK) in the customer's own key service: AWS KMS, Google Cloud KMS, Azure Key
  Vault or HashiCorp Vault's Transit engine (or, without one, a key derived from ``ARGUS_ENCRYPTION_KEY``).
  It never leaves that service: Argus asks the service to wrap and unwrap keys for it
  (:mod:`argus.security.kms`).
* **Field keys**: random 256-bit keys that encrypt the sensitive columns (the same columns as the case vault:
  case titles and notes, scan targets and findings, evidence, audit details...). They are stored only
  wrapped by the KEK, in the ``data_keys`` table. One is *active* (new values are written with it); earlier
  ones are kept so older values, and backups, can still be read.
* **Case keys**: one random key per case, wrapped by the active field key, that seals that case's evidence
  files. Deleting the case deletes its key, so any copy of its files left behind (object-store versions,
  replicas, a backup of the bucket) can no longer be opened.

Each value says which key sealed it, so keys can be changed while Argus runs: values are read with whichever
key they name and rewritten with the active one, a batch at a time (:mod:`argus.storage.key_store`).

**Formats**

* text: ``ak1:<key id>:`` then base64url(nonce + AES-256-GCM ciphertext)
* bytes: ``AK1\\0`` + key id (8 bytes) + nonce + ciphertext
* a case's evidence file: ``ACF1`` + case key id (16 bytes) + nonce + ciphertext

The associated data binds each value to its column and key id, so a value copied into another column, or
relabelled with another key's id, fails to open instead of being read as something else.
"""

from __future__ import annotations

import base64
import os
import secrets
from collections import OrderedDict
from dataclasses import dataclass, field

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

TEXT_PREFIX = "ak1:"
BYTES_PREFIX = b"AK1\x00"
FILE_PREFIX = b"ACF1"
KID_LEN = 8  # field key ids: 8 hex characters
CASE_KID_LEN = 16  # case key ids: 16 hex characters
CASE_CACHE = 256  # unwrapped case keys kept in memory


class KeysUnavailable(RuntimeError):
    """A value needs a key that isn't in memory: the key service hasn't answered yet, or the key was destroyed."""


class FieldKeyError(ValueError):
    """A value could not be opened with the key it names: damaged, moved to another column, or not Argus's."""


@dataclass
class _Ring:
    keys: dict[str, bytes] = field(default_factory=dict)  # field key id -> key, every one unwrapped
    expected: set[str] = field(default_factory=set)  # every field key id stored in the database
    active: str | None = None  # the key new values are written with; None: values are written as they are
    required: bool = False  # field encryption is on here: nothing is written until the active key is in memory
    problem: str = ""  # why keys are missing, for the status page (never key material)
    case_keys: OrderedDict[str, bytes] = field(default_factory=OrderedDict)


RING = _Ring()


def reset() -> None:
    """Forget every key (tests, and a process stopping)."""
    RING.keys.clear()
    RING.expected.clear()
    RING.case_keys.clear()
    RING.active, RING.required, RING.problem = None, False, ""


def present() -> bool:
    """Whether any value may be encrypted with a field key (so stored values can't be searched in SQL)."""
    return bool(RING.expected)


def missing() -> set[str]:
    """Field keys stored in the database that aren't in memory."""
    return RING.expected - RING.keys.keys()


def waiting() -> bool:
    """Whether Argus must wait for its keys: some aren't in memory, or encryption is on and none is active yet."""
    return bool(missing()) or (RING.required and (RING.active is None or RING.active not in RING.keys))


def new_kid() -> str:
    return secrets.token_hex(KID_LEN // 2)


def new_case_kid() -> str:
    return secrets.token_hex(CASE_KID_LEN // 2)


def new_key() -> bytes:
    return os.urandom(32)


def _aad(label: str, kid: str) -> bytes:
    return f"{label}|{kid}".encode()


def _key(kid: str) -> bytes:
    key = RING.keys.get(kid)
    if key is None:
        raise KeysUnavailable(f"Field key {kid} isn't available: Argus is waiting for its key service")
    return key


def writing_key() -> str | None:
    """The id of the key new values are written with, or None to write them as they are."""
    if RING.active is None:
        if RING.required:
            raise KeysUnavailable("Field encryption is on and its key isn't available yet: nothing can be saved")
        return None
    _key(RING.active)
    return RING.active


# ---------------------------------------------------------------------------- column values
def encrypt_text(value: str, label: str, kid: str) -> str:
    nonce = os.urandom(12)
    sealed = AESGCM(_key(kid)).encrypt(nonce, value.encode(), _aad(label, kid))
    return f"{TEXT_PREFIX}{kid}:{base64.urlsafe_b64encode(nonce + sealed).decode()}"


def decrypt_text(value: str, label: str) -> str:
    kid, _, body = value[len(TEXT_PREFIX) :].partition(":")
    blob = base64.urlsafe_b64decode(body)
    try:
        return AESGCM(_key(kid)).decrypt(blob[:12], blob[12:], _aad(label, kid)).decode()
    except InvalidTag as exc:
        raise FieldKeyError(f"An encrypted value in {label} could not be opened (damaged, or moved)") from exc


def encrypt_bytes(value: bytes, label: str, kid: str) -> bytes:
    nonce = os.urandom(12)
    return BYTES_PREFIX + kid.encode() + nonce + AESGCM(_key(kid)).encrypt(nonce, value, _aad(label, kid))


def decrypt_bytes(value: bytes, label: str) -> bytes:
    start = len(BYTES_PREFIX)
    kid = value[start : start + KID_LEN].decode("ascii", "replace")
    body = value[start + KID_LEN :]
    try:
        return AESGCM(_key(kid)).decrypt(body[:12], body[12:], _aad(label, kid))
    except InvalidTag as exc:
        raise FieldKeyError(f"An encrypted value in {label} could not be opened (damaged, or moved)") from exc


def key_of(raw: object) -> str | None:
    """The field key id a stored value was sealed with; None for a value stored as it is (or by the vault)."""
    if isinstance(raw, str) and raw.startswith(TEXT_PREFIX):
        return raw[len(TEXT_PREFIX) : len(TEXT_PREFIX) + KID_LEN]
    if isinstance(raw, (bytes, bytearray, memoryview)):
        data = bytes(raw[: len(BYTES_PREFIX) + KID_LEN])
        if data.startswith(BYTES_PREFIX):
            return data[len(BYTES_PREFIX) :].decode("ascii", "replace")
    return None


# ---------------------------------------------------------------------------- case keys
def wrap_case_key(key: bytes, case_kid: str, case_id: str, kid: str) -> str:
    """A case key wrapped by field key ``kid``, bound to its id and its case."""
    nonce = os.urandom(12)
    sealed = AESGCM(_key(kid)).encrypt(nonce, key, f"argus-case-key|{case_kid}|{case_id}".encode())
    return base64.b64encode(nonce + sealed).decode()


def unwrap_case_key(wrapped: str, case_kid: str, case_id: str, kid: str) -> bytes:
    blob = base64.b64decode(wrapped)
    try:
        return AESGCM(_key(kid)).decrypt(blob[:12], blob[12:], f"argus-case-key|{case_kid}|{case_id}".encode())
    except InvalidTag as exc:
        raise FieldKeyError("A case key could not be opened (damaged, or another case's)") from exc


def remember_case_key(case_kid: str, key: bytes) -> None:
    RING.case_keys[case_kid] = key
    RING.case_keys.move_to_end(case_kid)
    while len(RING.case_keys) > CASE_CACHE:
        RING.case_keys.popitem(last=False)


def seal_file(data: bytes, case_kid: str, key: bytes) -> bytes:
    nonce = os.urandom(12)
    aad = b"argus-case-file|" + case_kid.encode()
    return FILE_PREFIX + case_kid.encode() + nonce + AESGCM(key).encrypt(nonce, data, aad)


def file_kid(blob: bytes) -> str | None:
    """The case key id an evidence file was sealed with; None for a file stored as it is."""
    head = bytes(blob[: len(FILE_PREFIX) + CASE_KID_LEN])
    if not head.startswith(FILE_PREFIX) or len(head) < len(FILE_PREFIX) + CASE_KID_LEN:
        return None
    return head[len(FILE_PREFIX) :].decode("ascii", "replace")


def open_file(blob: bytes, key: bytes) -> bytes:
    case_kid = file_kid(blob) or ""
    body = bytes(blob[len(FILE_PREFIX) + CASE_KID_LEN :])
    try:
        return AESGCM(key).decrypt(body[:12], body[12:], b"argus-case-file|" + case_kid.encode())
    except InvalidTag as exc:
        raise FieldKeyError("An evidence file could not be opened with its case's key") from exc
