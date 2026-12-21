"""Database engine, ORM tables and session management.

Design: each row keeps a few *indexed* columns that we query on (status,
target, entity type/value) plus the full Pydantic model as a JSON document.
The JSON copy means adding a field to a model never needs a schema change,
while the indexed columns keep listing and cross-investigation search fast.
Works unchanged on SQLite (default) and PostgreSQL.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import datetime
from pathlib import Path
from typing import Any, ClassVar

from sqlalchemy import (
    JSON,
    BigInteger,
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    LargeBinary,
    String,
    Text,
    event,
    false,
    text,
    true,
)
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

from argus.security.vault import EncryptedBytes, EncryptedJSON, EncryptedLongText, EncryptedText

SCHEMA_VERSION = 1


class Base(DeclarativeBase):
    type_annotation_map: ClassVar[dict[Any, Any]] = {dict[str, Any]: JSON}


class InvestigationRow(Base):
    __tablename__ = "investigations"
    workspace_id: Mapped[str] = mapped_column(String(32), index=True, server_default="ws_default")

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    # (1.243.0: no index: encrypted values can't be looked up, and the searches use lower()/contains())
    target: Mapped[str] = mapped_column(EncryptedText(512, label="investigations.target"))
    target_type: Mapped[str] = mapped_column(String(32))
    status: Mapped[str] = mapped_column(String(16), index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    node_count: Mapped[int] = mapped_column(Integer, default=0)
    edge_count: Mapped[int] = mapped_column(Integer, default=0)
    data: Mapped[dict[str, Any]] = mapped_column(EncryptedJSON(label="investigations.data"))
    # Cluster coordination (several API replicas share one database):
    owner: Mapped[str | None] = mapped_column(String(128), nullable=True)  # instance running the scan
    heartbeat_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    cancel_requested: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false())
    # 1.202.0: ids of the entities every module has finished with, so a scan moved to another worker after a
    # crash carries on from there instead of starting again (ids are hashes: nothing about the target)
    done_entities: Mapped[list[str] | None] = mapped_column(JSON, nullable=True)


class EntityRow(Base):
    __tablename__ = "entities"

    investigation_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("investigations.id", ondelete="CASCADE"), primary_key=True
    )
    entity_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    type: Mapped[str] = mapped_column(String(32))
    value: Mapped[str] = mapped_column(EncryptedText(2048, label="entities.value"))
    label: Mapped[str] = mapped_column(EncryptedText(2048, label="entities.label"))
    data: Mapped[dict[str, Any]] = mapped_column(EncryptedJSON(label="entities.data"))

    __table_args__ = (
        Index("ix_entities_type", "type"),  # 1.243.0: not on the (possibly encrypted) value
        Index("ix_entities_entity_id", "entity_id"),
    )


class RelationRow(Base):
    __tablename__ = "relations"

    investigation_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("investigations.id", ondelete="CASCADE"), primary_key=True
    )
    relation_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    source_id: Mapped[str] = mapped_column(String(64))
    target_id: Mapped[str] = mapped_column(String(64))
    type: Mapped[str] = mapped_column(String(32))
    data: Mapped[dict[str, Any]] = mapped_column(EncryptedJSON(label="relations.data"))


class ApiKeyRow(Base):
    """API credentials. Only a SHA-256 hash of each key is stored, never the key itself."""

    __tablename__ = "api_keys"
    # None = a platform-wide key (administers every workspace); otherwise bound to one workspace.
    workspace_id: Mapped[str | None] = mapped_column(String(32), nullable=True, index=True)

    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    name: Mapped[str] = mapped_column(String(128))
    prefix: Mapped[str] = mapped_column(String(16))
    key_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    role: Mapped[str] = mapped_column(String(16))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    created_by: Mapped[str | None] = mapped_column(String(128), nullable=True)
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # Phase 89: an expiry, the networks the key may be used from, and rotation.
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    allowed_networks: Mapped[list[str] | None] = mapped_column(JSON, nullable=True)
    replaced_by: Mapped[str | None] = mapped_column(String(32), nullable=True)
    expiry_warned_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # 1.252.0: when it last called a v1 route that v2 replaces (hourly resolution), for the 2.0 upgrade check.
    v1_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class WsTicketRow(Base):
    """Single-use WebSocket tickets, shared by every replica (only a SHA-256 hash is stored)."""

    __tablename__ = "ws_tickets"
    workspace_id: Mapped[str | None] = mapped_column(String(32), nullable=True)

    ticket_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    key_id: Mapped[str] = mapped_column(String(64))
    name: Mapped[str] = mapped_column(String(128))
    role: Mapped[str] = mapped_column(String(16))
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)


class WorkspaceRow(Base):
    """A team's private space: its investigations, monitors, alerts, keys and audit trail."""

    __tablename__ = "workspaces"

    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    name: Mapped[str] = mapped_column(String(128))
    slug: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    created_by: Mapped[str | None] = mapped_column(String(128), nullable=True)
    # closing (1.140.0): its customer asked to close it; everything in it is deleted after ``delete_after``
    closing_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    closing_by: Mapped[str | None] = mapped_column(String(320), nullable=True)
    delete_after: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True, index=True)


class WorkspaceBillingRow(Base):
    """Who a workspace belongs to as a customer: personal or business (name and address), and its billing
    account (plan, status, Stripe customer, credits: a ``subscriber_accounts`` row, shared with Stripe's webhook).
    Workspaces without one (the owner's, ones an administrator made) are not charged for."""

    __tablename__ = "workspace_billing"

    workspace_id: Mapped[str] = mapped_column(String(32), ForeignKey("workspaces.id", ondelete="CASCADE"),
                                              primary_key=True)  # fmt: skip
    owner_user_id: Mapped[str | None] = mapped_column(String(32), nullable=True, index=True)  # who pays
    account_id: Mapped[str | None] = mapped_column(
        String(32), ForeignKey("subscriber_accounts.id", ondelete="SET NULL"), nullable=True, index=True
    )
    account_type: Mapped[str] = mapped_column(String(16), default="personal")  # personal | business
    business_name: Mapped[str | None] = mapped_column(String(200), nullable=True)
    address: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    tax_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class WorkspaceMemberRow(Base):
    """A user's role inside one workspace."""

    __tablename__ = "workspace_members"

    workspace_id: Mapped[str] = mapped_column(
        String(32), ForeignKey("workspaces.id", ondelete="CASCADE"), primary_key=True
    )
    user_id: Mapped[str] = mapped_column(String(32), ForeignKey("users.id", ondelete="CASCADE"), primary_key=True)
    role: Mapped[str] = mapped_column(String(16))
    added_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    added_by: Mapped[str | None] = mapped_column(String(128), nullable=True)


class SubscriberAccountRow(Base):
    """A billing account: a signed-up workspace's plan, status, Stripe customer and credits."""

    __tablename__ = "subscriber_accounts"

    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    email: Mapped[str] = mapped_column(String(320), unique=True)  # stored lower-case
    name: Mapped[str] = mapped_column(String(255), default="")
    password_hash: Mapped[str] = mapped_column(String(255))
    plan: Mapped[str] = mapped_column(String(32))
    status: Mapped[str] = mapped_column(String(16))  # trialing | active | past_due | cancelled | suspended
    valid_until: Mapped[datetime] = mapped_column(DateTime(timezone=True))  # end of the paid or trial period
    max_devices: Mapped[int | None] = mapped_column(Integer, nullable=True)  # None: the plan's default
    failed_logins: Mapped[int] = mapped_column(Integer, default=0)
    locked_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    billing_reference: Mapped[str] = mapped_column(String(255), default="")  # e.g. a payment provider's customer id
    allowance_month: Mapped[str] = mapped_column(String(7), default="", server_default="")  # "2026-11"
    allowance_remaining: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    purchased_credits: Mapped[int] = mapped_column(Integer, default=0, server_default="0")  # never expire
    reminder_emails: Mapped[bool] = mapped_column(Boolean, default=True, server_default=true())  # trial reminders
    team_id: Mapped[str | None] = mapped_column(String(32), nullable=True, index=True)  # the team owner's account
    seats: Mapped[int] = mapped_column(Integer, default=1, server_default="1")  # a team owner: seats paid for
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    terms_version: Mapped[str] = mapped_column(String(32), default="", server_default="")  # accepted version
    terms_accepted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    deleted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)  # details erased


class SubscriberDeviceRow(Base):
    """A computer signed in to an Argus account (each holds its own licence)."""

    __tablename__ = "subscriber_devices"
    __table_args__ = (Index("ux_subscriber_devices", "account_id", "device_id", unique=True),)

    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    account_id: Mapped[str] = mapped_column(String(32), ForeignKey("subscriber_accounts.id", ondelete="CASCADE"))
    device_id: Mapped[str] = mapped_column(String(64))
    name: Mapped[str] = mapped_column(String(128), default="")
    revoked: Mapped[bool] = mapped_column(Boolean, default=False)
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class CreditLedgerRow(Base):
    """Every change to an account's Argus credits: allowance, purchase, use, refund, adjustment."""

    __tablename__ = "credit_ledger"
    __table_args__ = (Index("ix_credit_ledger_account", "account_id", "created_at"),)

    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    account_id: Mapped[str] = mapped_column(String(32), ForeignKey("subscriber_accounts.id", ondelete="CASCADE"))
    kind: Mapped[str] = mapped_column(String(16))  # allowance | purchase | usage | refund | adjustment
    delta: Mapped[int] = mapped_column(Integer)
    balance_after: Mapped[int] = mapped_column(Integer)
    detail: Mapped[str] = mapped_column(String(255), default="")  # e.g. "companies_house/officers"
    used_by: Mapped[str] = mapped_column(String(32), default="", server_default="")  # a team member's account
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class PaidLookupRow(Base):
    """One lookup in a source that charges per lookup (People Data Labs), for the workspace's monthly limit.
    Reserved before the request and settled after it: kept when the source charged for it, deleted when it did
    not. Kept after a workspace is deleted, for the server's accounts."""

    __tablename__ = "paid_lookups"
    __table_args__ = (Index("ix_paid_lookups_workspace", "workspace_id", "provider", "created_at"),)

    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    workspace_id: Mapped[str] = mapped_column(String(32))
    provider: Mapped[str] = mapped_column(String(32))
    status: Mapped[str] = mapped_column(String(16), default="reserved")  # reserved | charged
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class AiUsageRow(Base):
    """One AI analyst request: which workspace, task and model, the tokens, what it cost at list prices, and
    the credits charged for it. Kept after a workspace is deleted, for the server's accounts."""

    __tablename__ = "ai_usage"
    __table_args__ = (Index("ix_ai_usage_created", "created_at"), Index("ix_ai_usage_workspace", "workspace_id"))

    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    workspace_id: Mapped[str] = mapped_column(String(32))
    task: Mapped[str] = mapped_column(String(16))
    model: Mapped[str] = mapped_column(String(100), default="")
    via: Mapped[str] = mapped_column(String(16), default="")  # own_key | connect
    input_tokens: Mapped[int] = mapped_column(Integer, default=0)
    output_tokens: Mapped[int] = mapped_column(Integer, default=0)
    cost_usd: Mapped[float | None] = mapped_column(Float, nullable=True)
    credits: Mapped[int] = mapped_column(Integer, default=0)  # charged to the workspace's plan; 0 when not charged
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class TeamInviteRow(Base):
    """An invitation to join a team (only its hash is kept); single use, a week to accept."""

    __tablename__ = "team_invites"
    __table_args__ = (Index("ix_team_invites_team", "team_id", "created_at"),)

    token_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    team_id: Mapped[str] = mapped_column(String(32), ForeignKey("subscriber_accounts.id", ondelete="CASCADE"))
    email: Mapped[str] = mapped_column(String(320))
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    accepted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    cancelled: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class AccountEmailRow(Base):
    """An email to a desktop account holder (until 1.139.0; the table is kept, nothing writes it now)."""

    __tablename__ = "account_emails"
    __table_args__ = (Index("ix_account_emails_due", "status", "next_attempt_at"),
                      Index("ix_account_emails_account", "account_id", "created_at"))  # fmt: skip

    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    account_id: Mapped[str] = mapped_column(String(32), ForeignKey("subscriber_accounts.id", ondelete="CASCADE"))
    kind: Mapped[str] = mapped_column(String(32))
    dedupe_key: Mapped[str] = mapped_column(String(255), unique=True)  # each email at most once
    recipient: Mapped[str] = mapped_column(String(320))
    subject: Mapped[str] = mapped_column(String(255))
    body_text: Mapped[str] = mapped_column(Text, default="")  # cleared once sent (or given up on)
    body_html: Mapped[str] = mapped_column(Text, default="")
    status: Mapped[str] = mapped_column(String(16))  # pending | sent | failed
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    next_attempt_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    last_error: Mapped[str] = mapped_column(String(255), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    sent_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class PasswordResetRow(Base):
    """A password reset link (only its hash is kept); single use, short-lived."""

    __tablename__ = "password_resets"

    token_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    account_id: Mapped[str] = mapped_column(String(32), ForeignKey("subscriber_accounts.id", ondelete="CASCADE"))
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class BillingPaymentRow(Base):
    """A payment Argus may have to undo: credits it bought, and any refund or dispute of it."""

    __tablename__ = "billing_payments"
    __table_args__ = (Index("ix_billing_payments_account", "account_id", "created_at"),)

    id: Mapped[str] = mapped_column(String(255), primary_key=True)  # the provider's payment id (pi_..., ch_...)
    account_id: Mapped[str] = mapped_column(String(32), ForeignKey("subscriber_accounts.id", ondelete="CASCADE"))
    kind: Mapped[str] = mapped_column(String(16))  # credits | subscription
    credits: Mapped[int] = mapped_column(Integer, default=0)  # credits this payment bought
    amount: Mapped[int] = mapped_column(Integer, default=0)  # in the currency's smallest unit
    currency: Mapped[str] = mapped_column(String(8), default="")
    refunded: Mapped[int] = mapped_column(Integer, default=0)  # amount refunded so far
    refund_credits_taken: Mapped[int] = mapped_column(Integer, default=0)
    dispute_id: Mapped[str] = mapped_column(String(255), default="")
    dispute_status: Mapped[str] = mapped_column(String(32), default="")  # open | won | lost
    dispute_credits_taken: Mapped[int] = mapped_column(Integer, default=0)
    status_before_hold: Mapped[str] = mapped_column(String(16), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class BillingEventRow(Base):
    """A payment provider event already applied (each is applied once, however often it is re-sent)."""

    __tablename__ = "billing_events"

    id: Mapped[str] = mapped_column(String(255), primary_key=True)  # the provider's event id
    type: Mapped[str] = mapped_column(String(64))
    account_id: Mapped[str] = mapped_column(String(32), default="")
    received_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class OwnerRow(Base):
    """The one owner of this Argus server (the owner console). There is never more than one row."""

    __tablename__ = "owner"

    id: Mapped[str] = mapped_column(String(16), primary_key=True)  # always "owner"
    email: Mapped[str] = mapped_column(String(320))
    password_hash: Mapped[str] = mapped_column(String(255))
    totp_sealed: Mapped[str] = mapped_column(Text)  # the authenticator secret, encrypted
    totp_last_counter: Mapped[int] = mapped_column(Integer, default=-1)  # no code is accepted twice
    recovery_hashes: Mapped[list[str]] = mapped_column(JSON, default=list)  # one-time codes, hashed
    failed: Mapped[int] = mapped_column(Integer, default=0)
    locked_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class OwnerSessionRow(Base):
    """A signed-in owner console session (only its hash is kept)."""

    __tablename__ = "owner_sessions"

    token_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    stage: Mapped[str] = mapped_column(String(16))  # "code": password accepted, waiting for the code; "full"
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    confirmed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)  # last code
    ip: Mapped[str] = mapped_column(String(64), default="")
    user_agent: Mapped[str] = mapped_column(String(255), default="")


class AppStateRow(Base):
    """Small facts about this installation (its device id, the personal edition's licence...)."""

    __tablename__ = "app_state"

    key: Mapped[str] = mapped_column(String(64), primary_key=True)
    value: Mapped[dict[str, Any]] = mapped_column(JSON)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class UserRow(Base):
    """A person who signs in through the organisation's identity provider (OIDC)."""

    __tablename__ = "users"
    __table_args__ = (Index("ux_users_issuer_subject", "issuer", "subject", unique=True),)

    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    issuer: Mapped[str] = mapped_column(String(512))
    subject: Mapped[str] = mapped_column(String(255))  # the provider's stable user id ("sub")
    email: Mapped[str | None] = mapped_column(String(320), nullable=True, index=True)
    name: Mapped[str | None] = mapped_column(String(255), nullable=True)
    role: Mapped[str] = mapped_column(String(16))
    disabled: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false())
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # Argus's own accounts (issuer "local"): a password. Accounts from Google or an identity provider have none.
    password_hash: Mapped[str | None] = mapped_column(String(255), nullable=True)
    email_verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    first_name: Mapped[str | None] = mapped_column(String(80), nullable=True)
    last_name: Mapped[str | None] = mapped_column(String(80), nullable=True)
    preferred_name: Mapped[str | None] = mapped_column(String(80), nullable=True)  # what Argus calls them
    details_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)  # "Your details" done
    # Every account signs in with an authenticator app as well (whatever the first factor).
    totp_sealed: Mapped[str | None] = mapped_column(Text, nullable=True)  # the secret, encrypted
    totp_last_counter: Mapped[int] = mapped_column(Integer, default=-1, server_default="-1")  # never twice
    recovery_hashes: Mapped[list[str] | None] = mapped_column(JSON, nullable=True)  # one-time codes, hashed
    mfa_enrolled_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    failed_logins: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    locked_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # Phase 94: provisioned by the identity provider over SCIM (issuer "scim" until the first sign-in links it).
    scim_managed: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false())
    external_id: Mapped[str | None] = mapped_column(String(255), nullable=True)
    user_name: Mapped[str | None] = mapped_column(String(320), nullable=True, index=True)


class ScimGroupRow(Base):
    """A group pushed by the identity provider, with its members (user ids)."""

    __tablename__ = "scim_groups"

    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    display_name: Mapped[str] = mapped_column(String(255), index=True)
    external_id: Mapped[str | None] = mapped_column(String(255), nullable=True)
    members: Mapped[list[str]] = mapped_column(JSON, default=list)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class ScimGroupRoleRow(Base):
    """Members of the identity provider's group ``group_name`` get ``role`` in ``workspace_id``."""

    __tablename__ = "scim_group_roles"

    group_name: Mapped[str] = mapped_column(String(255), primary_key=True)  # lower-cased display name
    workspace_id: Mapped[str] = mapped_column(
        String(32), ForeignKey("workspaces.id", ondelete="CASCADE"), primary_key=True
    )
    role: Mapped[str] = mapped_column(String(16))
    updated_by: Mapped[str] = mapped_column(String(128))
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class SessionRow(Base):
    """A signed-in browser. Only a SHA-256 hash of the cookie value is stored."""

    __tablename__ = "sessions"

    token_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    user_id: Mapped[str] = mapped_column(String(32), ForeignKey("users.id", ondelete="CASCADE"), index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    user_agent: Mapped[str | None] = mapped_column(String(256), nullable=True)
    # "full": signed in. Before that a browser can only finish signing in: "verify" (the emailed code),
    # "enrol" (set up the authenticator app), "mfa" (enter a code from it).
    stage: Mapped[str] = mapped_column(String(16), default="full", server_default="full")
    mfa_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)  # last code given
    pending_sealed: Mapped[str | None] = mapped_column(Text, nullable=True)  # an authenticator being set up


class OidcLoginRow(Base):
    """An OIDC login in progress (state, nonce, PKCE verifier) - single use, minutes long, cluster-wide."""

    __tablename__ = "oidc_logins"

    state_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    nonce: Mapped[str] = mapped_column(String(128))
    code_verifier: Mapped[str] = mapped_column(String(128))
    return_to: Mapped[str] = mapped_column(String(512))
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    # None: the organisation's single sign-on. "google" / "microsoft": an Argus account's sign-in button.
    provider: Mapped[str | None] = mapped_column(String(16), nullable=True)


class UserIdentityRow(Base):
    """A Google or Microsoft sign-in linked to an Argus account: the provider's stable id for the person."""

    __tablename__ = "user_identities"
    __table_args__ = (Index("ux_user_identities_provider_subject", "provider", "subject", unique=True),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    user_id: Mapped[str] = mapped_column(String(32), ForeignKey("users.id", ondelete="CASCADE"), index=True)
    provider: Mapped[str] = mapped_column(String(16))
    subject: Mapped[str] = mapped_column(String(255))
    email: Mapped[str | None] = mapped_column(String(320), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class AuditEventRow(Base):
    """Append-only, hash-chained security audit trail."""

    __tablename__ = "audit_events"
    __table_args__ = (Index("ix_audit_events_resource", "workspace_id", "resource"),)  # a case's activity
    workspace_id: Mapped[str | None] = mapped_column(String(32), nullable=True, index=True)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    ts: Mapped[str] = mapped_column(String(40), index=True)  # ISO-8601 UTC string: part of the hash
    actor_id: Mapped[str] = mapped_column(String(64), index=True)
    actor_name: Mapped[str] = mapped_column(String(128))
    action: Mapped[str] = mapped_column(String(64), index=True)
    resource: Mapped[str | None] = mapped_column(String(256), nullable=True)
    outcome: Mapped[str] = mapped_column(String(16))
    ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    details: Mapped[dict[str, Any]] = mapped_column(EncryptedJSON(label="audit_events.details"))
    prev_hash: Mapped[str] = mapped_column(String(64))
    hash: Mapped[str] = mapped_column(String(64))


class IdempotencyKeyRow(Base):
    """An Idempotency-Key's first request and its answer, for 24 hours (1.249.0). ``id`` is a hash of the credential
    and the key; ``status`` is empty while the first request runs. The answer is encrypted like case data."""

    __tablename__ = "idempotency_keys"
    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    fingerprint: Mapped[str] = mapped_column(String(64))
    status: Mapped[int | None] = mapped_column(Integer, nullable=True)
    headers: Mapped[list[Any]] = mapped_column(JSON)
    body: Mapped[bytes | None] = mapped_column(EncryptedBytes(label="idempotency_keys.body"), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)


class AuditAnchorRow(Base):
    """A trusted (RFC 3161) timestamp on the audit chain's head (1.248.0): the authority's signed token for the
    hash of entry ``event_id``. Not encrypted: it holds only that hash and the authority's certificates."""

    __tablename__ = "audit_anchors"
    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    event_id: Mapped[int] = mapped_column(Integer, index=True)
    hash: Mapped[str] = mapped_column(String(64))
    token: Mapped[bytes] = mapped_column(LargeBinary)
    authority: Mapped[str] = mapped_column(String(255))
    stamped_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class MonitorRow(Base):
    """A target re-scanned on a schedule; material changes between scans raise alerts."""

    __tablename__ = "monitors"
    workspace_id: Mapped[str] = mapped_column(String(32), index=True, server_default="ws_default")

    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    target: Mapped[str] = mapped_column(EncryptedText(512, label="monitors.target"))
    target_type: Mapped[str] = mapped_column(String(32))
    max_depth: Mapped[int] = mapped_column(Integer, default=2)
    passive_only: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false())
    interval_hours: Mapped[int] = mapped_column(Integer)
    purpose: Mapped[str] = mapped_column(EncryptedText(500, label="monitors.purpose"))
    created_by: Mapped[str] = mapped_column(String(128))
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    next_run_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    last_run_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_investigation_id: Mapped[str | None] = mapped_column(String(64), nullable=True)


class AlertRow(Base):
    """Material attack-surface drift detected by a monitor."""

    __tablename__ = "alerts"
    workspace_id: Mapped[str] = mapped_column(String(32), index=True, server_default="ws_default")

    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    monitor_id: Mapped[str | None] = mapped_column(String(32), index=True, nullable=True)
    investigation_id: Mapped[str] = mapped_column(String(64))
    previous_investigation_id: Mapped[str] = mapped_column(String(64))
    target: Mapped[str] = mapped_column(EncryptedText(512, label="alerts.target"))
    severity: Mapped[str] = mapped_column(String(16))
    headline: Mapped[str] = mapped_column(EncryptedText(1024, label="alerts.headline"))
    summary: Mapped[dict[str, Any]] = mapped_column(EncryptedJSON(label="alerts.summary"))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    acknowledged_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    acknowledged_by: Mapped[str | None] = mapped_column(String(128), nullable=True)
    # Workflow: open -> investigating -> resolved | false_positive; who owns it; what was said and done.
    status: Mapped[str] = mapped_column(String(16), default="open", server_default="open", index=True)
    assignee: Mapped[str | None] = mapped_column(String(128), nullable=True, index=True)
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    resolved_by: Mapped[str | None] = mapped_column(String(128), nullable=True)
    activity: Mapped[list[dict[str, Any]] | None] = mapped_column(EncryptedJSON(label="alerts.activity"), nullable=True)


class NotificationChannelRow(Base):
    """Where a workspace's alerts are sent: Slack, Microsoft Teams, email or a signed webhook."""

    __tablename__ = "notification_channels"

    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    workspace_id: Mapped[str] = mapped_column(String(32), ForeignKey("workspaces.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(128))
    type: Mapped[str] = mapped_column(String(16))
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    min_severity: Mapped[str] = mapped_column(String(16))
    # Non-secret settings and display hints (destination host, recipients).
    config: Mapped[dict[str, Any]] = mapped_column(JSON)
    # URL and signing secrets, AES-256-GCM encrypted and bound to this row (argus/security/crypto.py).
    sealed: Mapped[str | None] = mapped_column(String(4096), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    created_by: Mapped[str | None] = mapped_column(String(128), nullable=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    last_success_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_failure_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_error: Mapped[str | None] = mapped_column(String(512), nullable=True)
    consecutive_failures: Mapped[int] = mapped_column(Integer, default=0)


class NotificationDeliveryRow(Base):
    """Transactional outbox: one event for one channel, retried until delivered or given up."""

    __tablename__ = "notification_deliveries"
    __table_args__ = (Index("ix_notification_deliveries_due", "status", "next_attempt_at"),)

    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    workspace_id: Mapped[str] = mapped_column(String(32), index=True)
    channel_id: Mapped[str] = mapped_column(
        String(32), ForeignKey("notification_channels.id", ondelete="CASCADE"), index=True
    )
    event_type: Mapped[str] = mapped_column(String(64))
    event_id: Mapped[str] = mapped_column(String(64))
    payload: Mapped[dict[str, Any]] = mapped_column(EncryptedJSON(label="notification_deliveries.payload"))
    status: Mapped[str] = mapped_column(String(16))  # pending | sending | delivered | failed | cancelled
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    next_attempt_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    lease_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    claimed_by: Mapped[str | None] = mapped_column(String(255), nullable=True)
    last_status_code: Mapped[int | None] = mapped_column(Integer, nullable=True)
    last_error: Mapped[str | None] = mapped_column(String(512), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    delivered_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # What the receiver created, e.g. a Jira issue key or ServiceNow incident number.
    reference: Mapped[str | None] = mapped_column(String(128), nullable=True)


class ReportBrandingRow(Base):
    """How a workspace's client reports look: organisation name, accent colour, logo."""

    __tablename__ = "report_branding"

    workspace_id: Mapped[str] = mapped_column(
        String(32), ForeignKey("workspaces.id", ondelete="CASCADE"), primary_key=True
    )
    organisation: Mapped[str] = mapped_column(String(128))
    accent: Mapped[str] = mapped_column(String(7))
    footer_note: Mapped[str] = mapped_column(String(200), default="")
    logo_png: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)  # re-encoded, metadata stripped
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    updated_by: Mapped[str | None] = mapped_column(String(128), nullable=True)


class ReportRow(Base):
    """Every report issued, with the SHA-256 of the exact file, so a copy can be verified later."""

    __tablename__ = "reports"

    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    workspace_id: Mapped[str] = mapped_column(String(32), index=True)
    investigation_id: Mapped[str] = mapped_column(String(64), index=True)
    target: Mapped[str] = mapped_column(EncryptedText(512, label="reports.target"))
    sha256: Mapped[str] = mapped_column(String(64), unique=True)
    size: Mapped[int] = mapped_column(Integer)
    tlp: Mapped[str] = mapped_column(String(16))
    prepared_for: Mapped[str | None] = mapped_column(String(200), nullable=True)
    issued_by_org: Mapped[str] = mapped_column(String(128))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    created_by: Mapped[str] = mapped_column(String(128))


class ReportScheduleRow(Base):
    """A report generated and sent automatically, e.g. every Monday at 08:00 Europe/London."""

    __tablename__ = "report_schedules"

    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    workspace_id: Mapped[str] = mapped_column(String(32), ForeignKey("workspaces.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(128))
    target: Mapped[str] = mapped_column(EncryptedText(512, label="report_schedules.target"))
    frequency: Mapped[str] = mapped_column(String(16))
    weekday: Mapped[int | None] = mapped_column(Integer, nullable=True)
    day_of_month: Mapped[int | None] = mapped_column(Integer, nullable=True)
    hour: Mapped[int] = mapped_column(Integer)
    minute: Mapped[int] = mapped_column(Integer)
    timezone: Mapped[str] = mapped_column(String(64))
    options: Mapped[dict[str, Any]] = mapped_column(JSON)
    channel_ids: Mapped[list[str]] = mapped_column(JSON)
    skip_unchanged: Mapped[bool] = mapped_column(Boolean, default=True)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    next_run_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    last_run_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_status: Mapped[str | None] = mapped_column(String(32), nullable=True)
    last_message: Mapped[str | None] = mapped_column(String(512), nullable=True)
    last_report_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    last_investigation_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    created_by: Mapped[str] = mapped_column(String(128))


class ReportFileRow(Base):
    """The PDF of a scheduled report, kept for a limited time so email retries can attach it."""

    __tablename__ = "report_files"

    report_id: Mapped[str] = mapped_column(String(32), ForeignKey("reports.id", ondelete="CASCADE"), primary_key=True)
    workspace_id: Mapped[str] = mapped_column(String(32), index=True)
    filename: Mapped[str] = mapped_column(String(255))
    pdf: Mapped[bytes] = mapped_column(EncryptedBytes(label="report_files.pdf"))
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)


class RatingRow(Base):
    """A computed security rating for one completed investigation (cached; recomputed if the methodology changes)."""

    __tablename__ = "ratings"

    investigation_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    workspace_id: Mapped[str] = mapped_column(String(32), index=True)
    target: Mapped[str] = mapped_column(String(512), index=True)  # lower-cased
    methodology: Mapped[str] = mapped_column(String(32))
    score: Mapped[float] = mapped_column(Float)
    grade: Mapped[str] = mapped_column(String(2))
    confidence: Mapped[float] = mapped_column(Float)
    data: Mapped[dict[str, Any]] = mapped_column(JSON)
    assessed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)


class SupplierRow(Base):
    """A third party in the workspace's supplier register, assessed passively on a schedule."""

    __tablename__ = "suppliers"
    __table_args__ = (Index("ux_suppliers_workspace_domain", "workspace_id", "domain", unique=True),)

    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    workspace_id: Mapped[str] = mapped_column(String(32), ForeignKey("workspaces.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(200))
    domain: Mapped[str] = mapped_column(String(253))
    tier: Mapped[str] = mapped_column(String(16))
    data_access: Mapped[str] = mapped_column(String(16))
    owner: Mapped[str] = mapped_column(String(200), default="")
    notes: Mapped[str] = mapped_column(String(500), default="")
    min_grade_override: Mapped[str | None] = mapped_column(String(1), nullable=True)
    monitor_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    last_grade: Mapped[str | None] = mapped_column(String(1), nullable=True)
    last_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    last_investigation_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    last_assessed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    created_by: Mapped[str] = mapped_column(String(128))
    basis: Mapped[str] = mapped_column(String(300))  # why assessing this third party is legitimate


class ExposureWatchRow(Base):
    """A domain (or a workspace's whole supplier register) checked for breach and dark-web exposure."""

    __tablename__ = "exposure_watches"
    __table_args__ = (Index("ux_exposure_watches_scope", "workspace_id", "scope", "domain", unique=True),)

    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    workspace_id: Mapped[str] = mapped_column(String(32), ForeignKey("workspaces.id", ondelete="CASCADE"), index=True)
    scope: Mapped[str] = mapped_column(String(16))  # "domain" | "suppliers"
    domain: Mapped[str] = mapped_column(String(253), default="")  # empty for the supplier sweep
    organisation: Mapped[str] = mapped_column(String(200), default="")
    basis: Mapped[str] = mapped_column(String(300))
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    demo: Mapped[bool] = mapped_column(Boolean, default=False)
    interval_hours: Mapped[int] = mapped_column(Integer, default=24)
    next_check_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    last_checked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    checks: Mapped[int] = mapped_column(Integer, default=0)  # completed checks; the first is the baseline
    last_status: Mapped[str | None] = mapped_column(String(16), nullable=True)  # ok | partial | error
    last_message: Mapped[str | None] = mapped_column(String(512), nullable=True)
    sources: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)  # what each source said last time
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    created_by: Mapped[str] = mapped_column(String(128))


class ExposureFindingRow(Base):
    """One piece of exposure (a breached account, an infostealer infection, a leak-site post...)."""

    __tablename__ = "exposure_findings"
    __table_args__ = (
        Index("ux_exposure_findings_key", "workspace_id", "key_hash", unique=True),
        Index("ix_exposure_findings_status", "workspace_id", "status"),
    )

    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    workspace_id: Mapped[str] = mapped_column(String(32), ForeignKey("workspaces.id", ondelete="CASCADE"))
    watch_id: Mapped[str] = mapped_column(String(32), ForeignKey("exposure_watches.id", ondelete="CASCADE"), index=True)
    key_hash: Mapped[str] = mapped_column(String(64))  # SHA-256 of the finding's stable key
    subject: Mapped[str] = mapped_column(String(253))  # the domain concerned
    subject_name: Mapped[str] = mapped_column(String(200), default="")
    supplier_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    kind: Mapped[str] = mapped_column(String(32))
    severity: Mapped[str] = mapped_column(String(16))
    title: Mapped[str] = mapped_column(String(512))
    account: Mapped[str | None] = mapped_column(String(320), nullable=True)  # personal data: masked in the API
    occurred_at: Mapped[str | None] = mapped_column(String(32), nullable=True)
    details: Mapped[dict[str, Any]] = mapped_column(JSON)
    status: Mapped[str] = mapped_column(String(16), default="open")  # open | resolved | accepted
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    resolved_by: Mapped[str | None] = mapped_column(String(128), nullable=True)
    note: Mapped[str] = mapped_column(String(500), default="")


class RemediationTaskRow(Base):
    """A piece of remediation work: from an attack path, an exposure finding, a supplier, or a person."""

    __tablename__ = "remediation_tasks"
    __table_args__ = (
        Index("ux_remediation_source", "workspace_id", "source_type", "source_key", unique=True),
        Index("ix_remediation_status", "workspace_id", "status"),
    )

    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    workspace_id: Mapped[str] = mapped_column(String(32), ForeignKey("workspaces.id", ondelete="CASCADE"))
    source_type: Mapped[str] = mapped_column(String(16))  # attack_path | exposure | supplier | manual
    source_key: Mapped[str | None] = mapped_column(String(300), nullable=True)  # one task per source finding
    target: Mapped[str] = mapped_column(String(253), default="")
    title: Mapped[str] = mapped_column(String(300))
    description: Mapped[str] = mapped_column(String(4000), default="")
    severity: Mapped[str] = mapped_column(String(16))
    status: Mapped[str] = mapped_column(String(16))  # open | in_progress | fixed | verified | accepted
    assignee: Mapped[str | None] = mapped_column(String(128), nullable=True)
    due_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    accepted_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    external_ref: Mapped[str | None] = mapped_column(String(128), nullable=True)  # e.g. a Jira key
    details: Mapped[dict[str, Any]] = mapped_column(JSON)
    reopen_count: Mapped[int] = mapped_column(Integer, default=0)
    verified_by: Mapped[str | None] = mapped_column(String(128), nullable=True)  # a scan id or a person
    overdue_alerted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    created_by: Mapped[str] = mapped_column(String(128))
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    closed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class RemediationEventRow(Base):
    """A task's timeline: created, assigned, status changes, comments, scan verifications."""

    __tablename__ = "remediation_events"

    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    task_id: Mapped[str] = mapped_column(String(32), ForeignKey("remediation_tasks.id", ondelete="CASCADE"), index=True)
    at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    by: Mapped[str] = mapped_column(String(128))
    kind: Mapped[str] = mapped_column(String(16))  # created | status | assigned | due | comment | verified | reopened
    text: Mapped[str] = mapped_column(String(2000), default="")
    details: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)


class RemediationPolicyRow(Base):
    """A workspace's remediation deadlines and automation."""

    __tablename__ = "remediation_policies"

    workspace_id: Mapped[str] = mapped_column(
        String(32), ForeignKey("workspaces.id", ondelete="CASCADE"), primary_key=True
    )
    sla_days: Mapped[dict[str, Any]] = mapped_column(JSON)
    auto_create: Mapped[str] = mapped_column(String(16), default="off")
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    updated_by: Mapped[str] = mapped_column(String(128))


class CaseRow(Base):
    """An investigation as a body of work: its purpose, notes, people, links, timeline and evidence."""

    __tablename__ = "cases"

    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    workspace_id: Mapped[str] = mapped_column(String(32), ForeignKey("workspaces.id", ondelete="CASCADE"), index=True)
    title: Mapped[str] = mapped_column(EncryptedText(200, label="cases.title"))
    purpose: Mapped[str] = mapped_column(EncryptedText(500, label="cases.purpose"))
    summary: Mapped[str] = mapped_column(EncryptedLongText(label="cases.summary"), default="")
    status: Mapped[str] = mapped_column(String(16), default="open")  # open | closed | archived
    restricted: Mapped[bool] = mapped_column(Boolean, default=False)  # only the owner and members can open it
    members: Mapped[list[str]] = mapped_column(JSON)
    tags: Mapped[list[str]] = mapped_column(JSON)
    egress: Mapped[str] = mapped_column(String(32), default="", server_default="")  # route name; "" is direct
    opsec_mode: Mapped[str] = mapped_column(String(16), default="standard", server_default="standard")  # | anonymous
    created_by: Mapped[str] = mapped_column(String(128))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    # Phase 91: a case under legal hold is never deleted, by hand or by retention.
    legal_hold: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false())
    legal_hold_note: Mapped[str | None] = mapped_column(
        EncryptedText(500, label="cases.legal_hold_note"), nullable=True
    )
    legal_hold_by: Mapped[str | None] = mapped_column(String(128), nullable=True)
    # Phase 114: the legal authorisation the work rests on (warrant, court order, ticket, DPIA reference).
    authorization: Mapped[str | None] = mapped_column(EncryptedText(300, label="cases.authorization"), nullable=True)
    # 1.241.0: the lawful basis for the processing (a code from ``argus.security.case_access.LAWFUL_BASES``)
    lawful_basis: Mapped[str | None] = mapped_column(String(32), nullable=True)


class CasePolicyRow(Base):
    """How a workspace guards its cases (1.241.0): whether a case needs a lawful basis (never, before a
    person is researched in it, or always), and whether administrators may open a restricted case by
    break-glass, for how many hours at most. No row: the rules before 1.241.0 (no basis needed, no
    break-glass)."""

    __tablename__ = "case_policies"

    workspace_id: Mapped[str] = mapped_column(String(32), ForeignKey("workspaces.id", ondelete="CASCADE"),
                                              primary_key=True)  # fmt: skip
    require_basis: Mapped[str] = mapped_column(String(16), default="off")  # off | people | all
    break_glass: Mapped[bool] = mapped_column(Boolean, default=False)
    break_glass_hours: Mapped[int] = mapped_column(Integer, default=4)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    updated_by: Mapped[str | None] = mapped_column(String(128), nullable=True)


class CaseAccessGrantRow(Base):
    """An administrator's break-glass access to a restricted case they are not a member of (1.241.0): read
    only, for a few hours, with the reason they gave. Kept after it ends, as the case's record of who opened
    it this way."""

    __tablename__ = "case_access_grants"
    __table_args__ = (Index("ix_case_access_grants_who", "workspace_id", "who", "expires_at"),
                      Index("ix_case_access_grants_case", "case_id", "granted_at"))  # fmt: skip

    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    workspace_id: Mapped[str] = mapped_column(String(32))
    case_id: Mapped[str] = mapped_column(String(32), ForeignKey("cases.id", ondelete="CASCADE"))
    who: Mapped[str] = mapped_column(String(128))
    reason: Mapped[str] = mapped_column(EncryptedText(500, label="case_access_grants.reason"))
    granted_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    ended_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    ended_by: Mapped[str | None] = mapped_column(String(128), nullable=True)


class DataRequestRow(Base):
    """A personal-data request (1.242.0): someone asking for a copy of what the workspace holds about them, or
    for it to be erased. Their identifiers are kept encrypted, so the request can be searched again; what was
    found is not kept here (it is in the workspace already), only how many and what was done."""

    __tablename__ = "data_requests"
    __table_args__ = (Index("ix_data_requests_due", "workspace_id", "status", "due_at"),)

    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    workspace_id: Mapped[str] = mapped_column(String(32), ForeignKey("workspaces.id", ondelete="CASCADE"))
    kind: Mapped[str] = mapped_column(String(16))  # access | erasure
    label: Mapped[str] = mapped_column(EncryptedText(300, label="data_requests.label"))
    identifiers: Mapped[dict[str, Any]] = mapped_column(EncryptedJSON(label="data_requests.identifiers"))
    status: Mapped[str] = mapped_column(String(16), default="open")  # open | answered | erased | refused | closed
    received_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    due_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    note: Mapped[str] = mapped_column(EncryptedText(2000, label="data_requests.note"), default="")
    outcome: Mapped[dict[str, Any]] = mapped_column(EncryptedJSON(label="data_requests.outcome"))
    created_by: Mapped[str] = mapped_column(String(128))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    closed_by: Mapped[str | None] = mapped_column(String(128), nullable=True)
    closed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class DataKeyRow(Base):
    """A wrapped encryption key (1.243.0): a field key wrapped by the key service's key, or a case's key
    wrapped by a field key. Never the key itself. A case key goes when its case does."""

    __tablename__ = "data_keys"

    id: Mapped[str] = mapped_column(String(16), primary_key=True)
    purpose: Mapped[str] = mapped_column(String(8))  # field | case
    case_id: Mapped[str | None] = mapped_column(
        String(32), ForeignKey("cases.id", ondelete="CASCADE"), nullable=True, unique=True
    )
    state: Mapped[str] = mapped_column(String(16))  # pending | active | retiring | retired (field keys); case
    provider: Mapped[str] = mapped_column(String(16))  # local | aws | gcp | azure | vault | field (case keys)
    kek: Mapped[str] = mapped_column(String(512))  # the wrapping key: its ARN/name/URL, or a field key's id
    wrapped: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    not_before: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)  # pending: from
    retired_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    __table_args__ = (Index("ix_data_keys_purpose_state", "purpose", "state"),)


class AccountWatchRow(Base):
    """An online account a case keeps an eye on: its profile is re-read and changes are recorded."""

    __tablename__ = "account_watches"
    __table_args__ = (Index("ux_account_watches_case", "case_id", "platform", "handle", unique=True),)

    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    workspace_id: Mapped[str] = mapped_column(String(32), ForeignKey("workspaces.id", ondelete="CASCADE"), index=True)
    case_id: Mapped[str] = mapped_column(String(32), ForeignKey("cases.id", ondelete="CASCADE"))
    platform: Mapped[str] = mapped_column(String(80))
    handle: Mapped[str] = mapped_column(String(128))
    profile_url: Mapped[str] = mapped_column(EncryptedText(512, label="account_watches.profile_url"))
    interval_hours: Mapped[int] = mapped_column(Integer, default=24)
    capture_on_change: Mapped[bool] = mapped_column(Boolean, default=True)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    status: Mapped[str] = mapped_column(String(16), default="pending")  # pending | active | gone | error
    message: Mapped[str] = mapped_column(EncryptedText(512, label="account_watches.message"), default="")
    snapshot: Mapped[dict[str, Any] | None] = mapped_column(
        EncryptedJSON(label="account_watches.snapshot"), nullable=True
    )  # the profile as last seen
    missing_count: Mapped[int] = mapped_column(Integer, default=0)  # consecutive "not there" observations
    changes_count: Mapped[int] = mapped_column(Integer, default=0)
    next_check_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    last_checked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_changed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_by: Mapped[str] = mapped_column(String(128))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class AccountSnapshotRow(Base):
    """A watched account's profile when first seen and each time it changed."""

    __tablename__ = "account_snapshots"
    __table_args__ = (Index("ix_account_snapshots_watch", "watch_id", "taken_at"),)

    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    watch_id: Mapped[str] = mapped_column(String(32), ForeignKey("account_watches.id", ondelete="CASCADE"))
    taken_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    exists: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    facts: Mapped[dict[str, Any]] = mapped_column(EncryptedJSON(label="account_snapshots.facts"))
    changes: Mapped[list[dict[str, Any]]] = mapped_column(EncryptedJSON(label="account_snapshots.changes"))
    capture_id: Mapped[str | None] = mapped_column(String(32), nullable=True)  # evidence taken at the time


class CasePlanRow(Base):
    """A plan the AI analyst proposed for a case (1.230.0): the next searches, each with why, what it costs and
    sends, and whether it searches a person; and what became of each step (run, dismissed)."""

    __tablename__ = "case_plans"
    __table_args__ = (Index("ix_case_plans_case", "case_id", "created_at"),)

    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    workspace_id: Mapped[str] = mapped_column(String(32))
    case_id: Mapped[str] = mapped_column(String(32), ForeignKey("cases.id", ondelete="CASCADE"))
    goal: Mapped[str] = mapped_column(EncryptedText(2000, label="case_plans.goal"))
    data: Mapped[dict[str, Any]] = mapped_column(EncryptedJSON(label="case_plans.data"))  # summary, steps, cautions
    created_by: Mapped[str] = mapped_column(String(128))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class AiBatchRow(Base):
    """Many documents of a case read at once as one Message Batch (1.232.0): names and dates found in each, or each
    translated. Anthropic answers within 24 hours; the scheduler collects and checks the answers."""

    __tablename__ = "ai_batches"
    __table_args__ = (Index("ix_ai_batches_case", "case_id", "created_at"), Index("ix_ai_batches_status", "status"))

    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    workspace_id: Mapped[str] = mapped_column(String(32))
    case_id: Mapped[str] = mapped_column(String(32), ForeignKey("cases.id", ondelete="CASCADE"))
    kind: Mapped[str] = mapped_column(String(16))  # extract | translate
    target: Mapped[str] = mapped_column(String(40), default="")  # the language translated into
    status: Mapped[str] = mapped_column(String(16))  # submitted | collecting | ended | cancelled | failed
    batch_ref: Mapped[str] = mapped_column(String(128))  # Anthropic's id for the batch
    model: Mapped[str] = mapped_column(String(100), default="")
    documents: Mapped[list[dict[str, Any]]] = mapped_column(EncryptedJSON(label="ai_batches.documents"))
    results: Mapped[list[dict[str, Any]] | None] = mapped_column(
        EncryptedJSON(label="ai_batches.results"), nullable=True
    )
    counts: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    charge: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)  # credits taken, to refund failures
    error: Mapped[str] = mapped_column(String(500), default="")
    created_by: Mapped[str] = mapped_column(String(128))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    checked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    ended_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class CaseCommentRow(Base):
    """A comment in a case (1.235.0), on the case itself, one of its items or a piece of its evidence. A reply has a
    parent. Deleting a comment keeps its place in the thread and blanks its text."""

    __tablename__ = "case_comments"
    __table_args__ = (Index("ix_case_comments_case", "case_id", "created_at"),)

    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    workspace_id: Mapped[str] = mapped_column(String(32))
    case_id: Mapped[str] = mapped_column(String(32), ForeignKey("cases.id", ondelete="CASCADE"))
    target_type: Mapped[str] = mapped_column(String(16))  # case | item | capture
    target_id: Mapped[str] = mapped_column(String(64))
    parent_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    body: Mapped[str] = mapped_column(EncryptedLongText(label="case_comments.body"))
    mentions: Mapped[list[str]] = mapped_column(JSON, default=list)  # who was @mentioned (their sign-in names)
    created_by: Mapped[str] = mapped_column(String(128))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    changed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))  # any change: the thread's version
    edited_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    deleted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    resolved_by: Mapped[str | None] = mapped_column(String(128), nullable=True)


class UserNotificationRow(Base):
    """Something for one person to look at (1.235.0): they were @mentioned, or someone replied to them."""

    __tablename__ = "user_notifications"
    __table_args__ = (Index("ix_user_notifications_inbox", "workspace_id", "recipient", "created_at"),)

    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    workspace_id: Mapped[str] = mapped_column(String(32))
    recipient: Mapped[str] = mapped_column(String(128))  # their sign-in name, as a case's created_by
    kind: Mapped[str] = mapped_column(String(16))  # mention | reply | assigned (1.236.0)
    case_id: Mapped[str] = mapped_column(String(32), ForeignKey("cases.id", ondelete="CASCADE"))
    comment_id: Mapped[str] = mapped_column(String(32))  # the comment, or the board card (assigned)
    actor: Mapped[str] = mapped_column(String(128))
    excerpt: Mapped[str] = mapped_column(EncryptedText(300, label="user_notifications.excerpt"))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    read_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class CasePresenceRow(Base):
    """Who has a case open, and on which tab (1.235.0): refreshed every few seconds while they do."""

    __tablename__ = "case_presence"

    case_id: Mapped[str] = mapped_column(String(32), ForeignKey("cases.id", ondelete="CASCADE"), primary_key=True)
    who: Mapped[str] = mapped_column(String(128), primary_key=True)
    workspace_id: Mapped[str] = mapped_column(String(32))
    tab: Mapped[str] = mapped_column(String(16), default="")
    seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class CaseTaskRow(Base):
    """A card on a case's board (1.236.0): a lead to follow or a task to do, who has it, and by when."""

    __tablename__ = "case_tasks"
    __table_args__ = (Index("ix_case_tasks_case", "case_id", "status", "position"),)

    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    workspace_id: Mapped[str] = mapped_column(String(32))
    case_id: Mapped[str] = mapped_column(String(32), ForeignKey("cases.id", ondelete="CASCADE"))
    kind: Mapped[str] = mapped_column(String(8))  # lead | task
    title: Mapped[str] = mapped_column(EncryptedText(300, label="case_tasks.title"))
    body: Mapped[str] = mapped_column(EncryptedLongText(label="case_tasks.body"))
    status: Mapped[str] = mapped_column(String(12))  # todo | doing | done | dropped
    assignee: Mapped[str | None] = mapped_column(String(128), nullable=True)  # a sign-in name
    due_on: Mapped[str | None] = mapped_column(String(10), nullable=True)  # YYYY-MM-DD
    target_type: Mapped[str | None] = mapped_column(String(16), nullable=True)  # item | capture: what it is about
    target_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    position: Mapped[float] = mapped_column(Float)  # order within its column
    created_by: Mapped[str] = mapped_column(String(128))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    done_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class CaseQuestionRow(Base):
    """A question weighed by analysis of competing hypotheses (1.237.0): its possible answers, the evidence, and
    how each piece of evidence bears on each answer (``data``). ``version`` goes up with every save, so two people
    editing at once can't overwrite each other unseen."""

    __tablename__ = "case_questions"
    __table_args__ = (Index("ix_case_questions_case", "case_id", "created_at"),)

    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    workspace_id: Mapped[str] = mapped_column(String(32))
    case_id: Mapped[str] = mapped_column(String(32), ForeignKey("cases.id", ondelete="CASCADE"))
    question: Mapped[str] = mapped_column(EncryptedText(500, label="case_questions.question"))
    data: Mapped[dict[str, Any]] = mapped_column(EncryptedJSON(label="case_questions.data"))
    status: Mapped[str] = mapped_column(String(12))  # open | concluded
    conclusion: Mapped[str] = mapped_column(EncryptedLongText(label="case_questions.conclusion"))
    version: Mapped[int] = mapped_column(Integer)
    created_by: Mapped[str] = mapped_column(String(128))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    updated_by: Mapped[str] = mapped_column(String(128))
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class CaseReportDraftRow(Base):
    """A report being written from a case in the report studio (1.238.0): its blocks (headings, the analyst's
    text and findings from the case) and the words to redact when it is shared. Saved with a version, like a
    question, so two people's edits never silently overwrite each other."""

    __tablename__ = "case_report_drafts"
    __table_args__ = (Index("ix_case_report_drafts_case", "case_id", "updated_at"),)

    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    workspace_id: Mapped[str] = mapped_column(String(32))
    case_id: Mapped[str] = mapped_column(String(32), ForeignKey("cases.id", ondelete="CASCADE"))
    title: Mapped[str] = mapped_column(EncryptedText(300, label="case_report_drafts.title"))
    template: Mapped[str] = mapped_column(String(32))
    blocks: Mapped[list[Any]] = mapped_column(EncryptedJSON(label="case_report_drafts.blocks"))
    redactions: Mapped[list[Any]] = mapped_column(EncryptedJSON(label="case_report_drafts.redactions"))
    version: Mapped[int] = mapped_column(Integer)
    created_by: Mapped[str] = mapped_column(String(128))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    updated_by: Mapped[str] = mapped_column(String(128))
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class PlaybookRunRow(Base):
    """One run of a playbook in a case: its steps as they ran, and what stood out."""

    __tablename__ = "playbook_runs"
    __table_args__ = (Index("ix_playbook_runs_case", "case_id", "created_at"),)

    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    workspace_id: Mapped[str] = mapped_column(String(32))
    case_id: Mapped[str] = mapped_column(String(32), ForeignKey("cases.id", ondelete="CASCADE"))
    playbook: Mapped[str] = mapped_column(String(64))
    seed: Mapped[str] = mapped_column(EncryptedText(500, label="playbook_runs.seed"))
    seed_type: Mapped[str] = mapped_column(String(32))
    status: Mapped[str] = mapped_column(String(16))  # running | completed | failed | cancelled | interrupted
    data: Mapped[dict[str, Any]] = mapped_column(
        EncryptedJSON(label="playbook_runs.data")
    )  # steps, highlights, options
    created_by: Mapped[str] = mapped_column(String(128))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class SubjectRow(Base):
    """A person being researched in a case: what is known about them, and the candidates found from it."""

    __tablename__ = "subjects"
    __table_args__ = (
        Index("ix_subjects_case", "case_id", "created_at"),
        Index("ix_subjects_watch", "watch", "next_watch_at"),
    )

    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    workspace_id: Mapped[str] = mapped_column(String(32))
    case_id: Mapped[str] = mapped_column(String(32), ForeignKey("cases.id", ondelete="CASCADE"))
    name: Mapped[str] = mapped_column(EncryptedText(300, label="subjects.name"))
    data: Mapped[dict[str, Any]] = mapped_column(
        EncryptedJSON(label="subjects.data")
    )  # known, candidates, searched, run
    status: Mapped[str] = mapped_column(String(16))  # idle | running
    watch: Mapped[bool] = mapped_column(Boolean, default=False)
    next_watch_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_by: Mapped[str] = mapped_column(String(128))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class SavedQueryRow(Base):
    """A named Argus Query Language query, optionally checked after every scan (alerting on new matches)."""

    __tablename__ = "saved_queries"
    __table_args__ = (Index("ix_saved_queries_workspace", "workspace_id", "created_at"),)

    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    workspace_id: Mapped[str] = mapped_column(String(32), ForeignKey("workspaces.id", ondelete="CASCADE"))
    data: Mapped[dict[str, Any]] = mapped_column(EncryptedJSON(label="saved_queries.data"))  # name, query, description
    alert: Mapped[bool] = mapped_column(Boolean, default=False)
    severity: Mapped[str] = mapped_column(String(16), default="medium")
    created_by: Mapped[str] = mapped_column(String(128))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    last_checked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_alert_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    alerts_raised: Mapped[int] = mapped_column(Integer, default=0)


class EntityAnnotationRow(Base):
    """The team's tags and note on an entity. Entity ids are derived from type and value, so one
    annotation applies to that entity in every investigation of the workspace, past and future."""

    __tablename__ = "entity_annotations"
    __table_args__ = (Index("ux_entity_annotations", "workspace_id", "entity_id", unique=True),)

    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    workspace_id: Mapped[str] = mapped_column(String(32), ForeignKey("workspaces.id", ondelete="CASCADE"))
    entity_id: Mapped[str] = mapped_column(String(64))
    entity_type: Mapped[str] = mapped_column(String(32))
    data: Mapped[dict[str, Any]] = mapped_column(EncryptedJSON(label="entity_annotations.data"))  # value, tags, note
    updated_by: Mapped[str] = mapped_column(String(128))
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class IntelMatchRow(Base):
    """An entity of a scan that a threat-intelligence platform (MISP, OpenCTI) already knows (1.247.0): what the
    platform said about it, and when Argus reported its sighting back. One row per scan, connection and entity;
    it goes with the scan, the connection, or the entity (personal-data erasure)."""

    __tablename__ = "intel_matches"
    __table_args__ = (Index("ux_intel_matches", "investigation_id", "channel_id", "entity_id", unique=True),)

    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    workspace_id: Mapped[str] = mapped_column(String(32), ForeignKey("workspaces.id", ondelete="CASCADE"), index=True)
    investigation_id: Mapped[str] = mapped_column(String(64), ForeignKey("investigations.id", ondelete="CASCADE"))
    channel_id: Mapped[str] = mapped_column(String(32), ForeignKey("notification_channels.id", ondelete="CASCADE"))
    entity_id: Mapped[str] = mapped_column(String(64))
    data: Mapped[dict[str, Any]] = mapped_column(EncryptedJSON(label="intel_matches.data"))  # value, type, hits
    found_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    checked_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    sighted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class AuditStreamRow(Base):
    """Forwarding of the audit log to a SIEM destination, with a checkpoint (Phase 92)."""

    __tablename__ = "audit_streams"

    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    workspace_id: Mapped[str] = mapped_column(String(32), index=True)  # the destination's workspace
    platform: Mapped[bool] = mapped_column(Boolean, default=False)  # every entry, not just the workspace's
    channel_id: Mapped[str] = mapped_column(String(32))
    last_id: Mapped[int] = mapped_column(BigInteger, default=0)  # the newest entry delivered
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    sent: Mapped[int] = mapped_column(BigInteger, default=0)
    last_sent_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_error: Mapped[str | None] = mapped_column(String(500), nullable=True)
    failing_since: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_by: Mapped[str] = mapped_column(String(128))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class WorkspaceQuotaRow(Base):
    """A workspace's own limits (Phase 100); None in a column means the server's default."""

    __tablename__ = "workspace_quotas"

    workspace_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    scans_per_day: Mapped[int | None] = mapped_column(Integer, nullable=True)
    evidence_mb: Mapped[int | None] = mapped_column(Integer, nullable=True)
    watches: Mapped[int | None] = mapped_column(Integer, nullable=True)
    api_keys: Mapped[int | None] = mapped_column(Integer, nullable=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    updated_by: Mapped[str] = mapped_column(String(128))


class AccessPolicyRow(Base):
    """The networks a workspace may be used from, by any session or key (Phase 93). Empty: anywhere."""

    __tablename__ = "access_policies"

    workspace_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    allowed_networks: Mapped[list[str]] = mapped_column(JSON, default=list)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    updated_by: Mapped[str] = mapped_column(String(128))


class RetentionPolicyRow(Base):
    """How long a workspace keeps old investigations, resolved alerts and closed cases (Phase 91). 0 = forever."""

    __tablename__ = "retention_policies"

    workspace_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    investigations_days: Mapped[int] = mapped_column(Integer, default=0)
    alerts_days: Mapped[int] = mapped_column(Integer, default=0)
    cases_days: Mapped[int] = mapped_column(Integer, default=0)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    updated_by: Mapped[str] = mapped_column(String(128))
    last_run_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_result: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)


class ApprovalPolicyRow(Base):
    """Which sensitive actions need a second administrator's approval in a workspace (Phase 90)."""

    __tablename__ = "approval_policies"

    workspace_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    actions: Mapped[list[str]] = mapped_column(JSON, default=list)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    updated_by: Mapped[str] = mapped_column(String(128))


class ApprovalRow(Base):
    """One request to perform a protected action, and its decision. Used once, then spent."""

    __tablename__ = "approvals"
    __table_args__ = (Index("ix_approvals_ws_status", "workspace_id", "status"),)

    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    workspace_id: Mapped[str] = mapped_column(String(32))
    action: Mapped[str] = mapped_column(String(64))
    resource: Mapped[str] = mapped_column(String(128))
    summary: Mapped[str] = mapped_column(String(500))
    reason: Mapped[str] = mapped_column(String(500))
    requested_by: Mapped[str] = mapped_column(String(128))  # name
    requested_key: Mapped[str] = mapped_column(String(64))  # key id or user:<id>
    requested_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    status: Mapped[str] = mapped_column(String(16))  # pending, approved, rejected, used, expired
    decided_by: Mapped[str | None] = mapped_column(String(128), nullable=True)
    decided_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    decision_note: Mapped[str | None] = mapped_column(String(500), nullable=True)
    used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class RateLimitCounterRow(Base):
    """Attempts per limiter, key (hashed) and fixed window, shared by every replica (Phase 86)."""

    __tablename__ = "rate_limit_counters"

    name: Mapped[str] = mapped_column(String(64), primary_key=True)
    key: Mapped[str] = mapped_column(String(32), primary_key=True)
    window_start: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    count: Mapped[int] = mapped_column(Integer, default=0)


class DataVersionRow(Base):
    """A counter per workspace, raised by every write that changes what campaigns and TAXII serve
    (lookalikes, brand and fingerprint watches, annotations). Results computed from that data are
    cached under it, and it is the base of their ETags; it lives in the database so every replica
    sees the same value."""

    __tablename__ = "data_versions"

    workspace_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    version: Mapped[int] = mapped_column(BigInteger, default=0)


class BrandWatchRow(Base):
    """A brand whose lookalike domains are looked for in Certificate Transparency on a schedule."""

    __tablename__ = "brand_watches"
    __table_args__ = (Index("ux_brand_watches", "workspace_id", "domain", unique=True),)

    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    workspace_id: Mapped[str] = mapped_column(String(32), ForeignKey("workspaces.id", ondelete="CASCADE"))
    domain: Mapped[str] = mapped_column(String(253))  # the brand's own registrable domain, e.g. acme.com
    data: Mapped[dict[str, Any]] = mapped_column(EncryptedJSON(label="brand_watches.data"))  # allow, known, cursor
    interval_hours: Mapped[int] = mapped_column(Integer)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    next_run_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    last_run_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_status: Mapped[str | None] = mapped_column(String(16), nullable=True)
    alerts_raised: Mapped[int] = mapped_column(Integer, default=0)
    created_by: Mapped[str] = mapped_column(String(128))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class BrandLookalikeRow(Base):
    """One lookalike domain a brand watch found: what it is, its triage, and its takedown, if any."""

    __tablename__ = "brand_lookalikes"
    __table_args__ = (
        Index("ux_brand_lookalikes", "watch_id", "name", unique=True),
        Index("ix_brand_lookalikes_recent", "watch_id", "first_seen_at"),
        Index("ix_brand_lookalikes_checked", "watch_id", "checked_at"),
    )

    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    watch_id: Mapped[str] = mapped_column(String(32), ForeignKey("brand_watches.id", ondelete="CASCADE"))
    workspace_id: Mapped[str] = mapped_column(String(32), index=True)
    name: Mapped[str] = mapped_column(String(253))  # the registrable domain (punycode for IDN)
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    checked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)  # last triage
    severity: Mapped[str] = mapped_column(String(16))
    verdict: Mapped[str] = mapped_column(String(16), default="")
    technique: Mapped[str] = mapped_column(String(16), default="")  # how the name imitates the brand
    display: Mapped[str] = mapped_column(String(253), default="")  # as a person sees it (Unicode for IDN)
    detail: Mapped[str] = mapped_column(String(160), default="")  # e.g. "brand + 'login'"
    takedown_status: Mapped[str | None] = mapped_column(String(16), nullable=True, index=True)
    # The attacker's infrastructure (addresses, name servers, mail hosts, favicon hash, page title), in the clear so
    # campaigns can group thousands of lookalikes without decrypting every triage. It describes servers, not people.
    infra: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    finding: Mapped[dict[str, Any]] = mapped_column(EncryptedJSON(label="brand_lookalikes.finding"))
    triage: Mapped[dict[str, Any] | None] = mapped_column(EncryptedJSON(label="brand_lookalikes.triage"), nullable=True)
    takedown: Mapped[dict[str, Any] | None] = mapped_column(
        EncryptedJSON(label="brand_lookalikes.takedown"), nullable=True
    )


class FingerprintWatchRow(Base):
    """A fingerprint whose internet-wide search is re-run on a schedule; new servers raise an alert."""

    __tablename__ = "fingerprint_watches"
    __table_args__ = (Index("ux_fingerprint_watches", "workspace_id", "engine", "entity_id", unique=True),)

    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    workspace_id: Mapped[str] = mapped_column(String(32), ForeignKey("workspaces.id", ondelete="CASCADE"))
    engine: Mapped[str] = mapped_column(String(16))  # shodan | censys
    entity_id: Mapped[str] = mapped_column(String(64))
    investigation_id: Mapped[str] = mapped_column(String(64))  # where it was watched from (alert links)
    data: Mapped[dict[str, Any]] = mapped_column(EncryptedJSON(label="fingerprint_watches.data"))  # label, query, known
    interval_hours: Mapped[int] = mapped_column(Integer)
    severity: Mapped[str] = mapped_column(String(16))
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    next_run_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    last_run_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_status: Mapped[str | None] = mapped_column(String(16), nullable=True)
    last_total: Mapped[int | None] = mapped_column(Integer, nullable=True)
    alerts_raised: Mapped[int] = mapped_column(Integer, default=0)
    created_by: Mapped[str] = mapped_column(String(128))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class CaseItemRow(Base):
    """Something in a case: a note, a person or other entity, a link between two, a scan, an event."""

    __tablename__ = "case_items"
    __table_args__ = (Index("ix_case_items_case_kind", "case_id", "kind"),)

    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    case_id: Mapped[str] = mapped_column(String(32), ForeignKey("cases.id", ondelete="CASCADE"))
    kind: Mapped[str] = mapped_column(String(16))  # note | entity | link | scan | event
    title: Mapped[str] = mapped_column(EncryptedText(300, label="case_items.title"))
    body: Mapped[str] = mapped_column(EncryptedLongText(label="case_items.body"), default="")
    data: Mapped[dict[str, Any]] = mapped_column(EncryptedJSON(label="case_items.data"))
    occurred_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_by: Mapped[str] = mapped_column(String(128))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class EvidenceCaptureRow(Base):
    """A preserved web page or uploaded file, with its manifest, digest and optional trusted timestamp."""

    __tablename__ = "evidence_captures"

    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    case_id: Mapped[str] = mapped_column(String(32), ForeignKey("cases.id", ondelete="CASCADE"), index=True)
    workspace_id: Mapped[str] = mapped_column(String(32))
    kind: Mapped[str] = mapped_column(String(16))  # web | upload
    url: Mapped[str | None] = mapped_column(EncryptedText(2048, label="evidence_captures.url"), nullable=True)
    title: Mapped[str] = mapped_column(EncryptedText(300, label="evidence_captures.title"), default="")
    note: Mapped[str] = mapped_column(EncryptedText(1000, label="evidence_captures.note"), default="")
    digest: Mapped[str] = mapped_column(String(64), index=True)  # SHA-256 of the canonical manifest
    manifest: Mapped[dict[str, Any]] = mapped_column(EncryptedJSON(label="evidence_captures.manifest"))
    timestamp_token: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)  # RFC 3161 reply
    warnings: Mapped[list[str]] = mapped_column(EncryptedJSON(label="evidence_captures.warnings"))
    captured_by: Mapped[str] = mapped_column(String(128))
    captured_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class EvidenceFileRow(Base):
    __tablename__ = "evidence_files"

    capture_id: Mapped[str] = mapped_column(
        String(32), ForeignKey("evidence_captures.id", ondelete="CASCADE"), primary_key=True
    )
    name: Mapped[str] = mapped_column(String(200), primary_key=True)
    media_type: Mapped[str] = mapped_column(String(128))
    sha256: Mapped[str] = mapped_column(String(64))
    size: Mapped[int] = mapped_column(Integer)
    # The file itself, or (1.206.0) None when it is in object storage, sealed, under ``object_key``.
    data: Mapped[bytes | None] = mapped_column(EncryptedBytes(label="evidence_files.data"), nullable=True)
    object_key: Mapped[str | None] = mapped_column(String(200), nullable=True, unique=True, index=True)


class EvidenceCustodyRow(Base):
    """Chain of custody: who did what with a piece of evidence, each entry chained to the last by hash."""

    __tablename__ = "evidence_custody"

    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    capture_id: Mapped[str] = mapped_column(
        String(32), ForeignKey("evidence_captures.id", ondelete="CASCADE"), index=True
    )
    seq: Mapped[int] = mapped_column(Integer)
    at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    by: Mapped[str] = mapped_column(String(128))
    action: Mapped[str] = mapped_column(String(32))  # captured | viewed | downloaded | exported | verified
    detail: Mapped[str] = mapped_column(EncryptedText(500, label="evidence_custody.detail"), default="")
    prev_hash: Mapped[str] = mapped_column(String(64))
    hash: Mapped[str] = mapped_column(String(64))


class JobRow(Base):
    """One piece of background work in the durable queue (1.201.0). A worker claims it with a lease and renews
    the lease while it runs: work whose worker stops renewing is put back for another worker, so nothing is
    lost when a process dies. ``idempotency_key`` keeps a job asked for twice from being queued twice."""

    __tablename__ = "jobs"
    __table_args__ = (
        Index("ix_jobs_ready", "status", "run_after", "priority"),
        Index("ix_jobs_workspace", "workspace_id", "status"),
        Index("ix_jobs_finished", "finished_at"),
    )

    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    kind: Mapped[str] = mapped_column(String(64))
    workspace_id: Mapped[str] = mapped_column(String(32), default="", server_default="")
    payload: Mapped[dict[str, Any]] = mapped_column(EncryptedJSON(label="jobs.payload"))
    result: Mapped[dict[str, Any] | None] = mapped_column(EncryptedJSON(label="jobs.result"), nullable=True)
    status: Mapped[str] = mapped_column(String(16), default="queued")  # queued|running|done|failed|dead|cancelled
    priority: Mapped[int] = mapped_column(Integer, default=100)  # lower runs first
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    max_attempts: Mapped[int] = mapped_column(Integer, default=5)
    run_after: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    lease_owner: Mapped[str | None] = mapped_column(String(128), nullable=True)
    lease_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    cancel_requested: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false())
    idempotency_key: Mapped[str | None] = mapped_column(String(128), unique=True, nullable=True)
    requested_by: Mapped[str] = mapped_column(String(128), default="", server_default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_error: Mapped[str] = mapped_column(String(1000), default="", server_default="")
    trace_parent: Mapped[str | None] = mapped_column(String(64), nullable=True)  # 1.205.0: the trace it continues


class JobWorkerRow(Base):
    """A process taking work from the queue, and when it was last seen, for the owner console."""

    __tablename__ = "job_workers"

    id: Mapped[str] = mapped_column(String(160), primary_key=True)
    host: Mapped[str] = mapped_column(String(128))
    role: Mapped[str] = mapped_column(String(16))
    kinds: Mapped[list[str]] = mapped_column(JSON)
    concurrency: Mapped[int] = mapped_column(Integer, default=1)
    running: Mapped[int] = mapped_column(Integer, default=0)
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class LeaseRow(Base):
    """A lease one process holds at a time (1.203.0): ``scheduler`` is held by the process running the scheduled
    background checks. It is renewed every few seconds; a lease not renewed in time can be taken by another."""

    __tablename__ = "leases"

    name: Mapped[str] = mapped_column(String(64), primary_key=True)
    holder: Mapped[str] = mapped_column(String(160))
    until: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    acquired_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    info: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)


class CaseScanRow(Base):
    """Which scans are in which cases (1.210.0), as plain ids: a case's scan items keep the scan's id inside their
    encrypted details, where a query across the workspace can't reach it. Kept in step with the items (an item
    removed takes its row with it); used to hide the scans of restricted cases from people who can't open them."""

    __tablename__ = "case_scans"

    item_id: Mapped[str] = mapped_column(String(32), ForeignKey("case_items.id", ondelete="CASCADE"), primary_key=True)
    case_id: Mapped[str] = mapped_column(String(32), ForeignKey("cases.id", ondelete="CASCADE"), index=True)
    workspace_id: Mapped[str] = mapped_column(String(32), ForeignKey("workspaces.id", ondelete="CASCADE"), index=True)
    investigation_id: Mapped[str] = mapped_column(String(32), index=True)


class KnowledgeKeyRow(Base):
    """A workspace's lookup key for its knowledge graph (1.208.0): random, sealed with the encryption key.

    Values are found by a keyed hash (HMAC-SHA256) of their normalised form, so a database copy alone can't be
    searched for a known email or phone number by hashing guesses. Each workspace has its own key: the same
    value gives unrelated hashes in two workspaces. Rotating ``ARGUS_ENCRYPTION_KEY`` re-seals the key, not the
    hashes."""

    __tablename__ = "kg_keys"

    workspace_id: Mapped[str] = mapped_column(
        String(32), ForeignKey("workspaces.id", ondelete="CASCADE"), primary_key=True
    )
    sealed: Mapped[str] = mapped_column(EncryptedText(600, label="kg_keys.sealed"))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class KnowledgeEntityRow(Base):
    """One thing in a workspace's knowledge graph (1.208.0): an email, a domain, a phone number... found in any of
    its scans. Identifiers are one row across the workspace; names (people, organisations, places) one per scan,
    because two people with one name are not one person."""

    __tablename__ = "kg_entities"
    __table_args__ = (Index("ux_kg_entities_key", "workspace_id", "type", "lookup", "scope", unique=True),)

    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    workspace_id: Mapped[str] = mapped_column(String(32), ForeignKey("workspaces.id", ondelete="CASCADE"), index=True)
    type: Mapped[str] = mapped_column(String(32))
    lookup: Mapped[str] = mapped_column(String(64))  # HMAC of the normalised value with the workspace's key
    scope: Mapped[str] = mapped_column(String(64), default="", server_default="")  # "" or the scan, for names
    value: Mapped[str] = mapped_column(EncryptedText(2048, label="kg_entities.value"))  # normalised
    label: Mapped[str] = mapped_column(EncryptedText(2048, label="kg_entities.label"))  # as first found
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    # 1.211.0: an analyst decided this is the same as another entity; it's read as part of that one. Undone by
    # clearing it. An entity that goes (its scans deleted) leaves the ones merged into it on their own again.
    merged_into: Mapped[str | None] = mapped_column(
        String(32), ForeignKey("kg_entities.id", ondelete="SET NULL"), nullable=True, index=True
    )


class KnowledgeMergeRow(Base):
    """An analyst's decision about two entities (1.211.0): that they are the same (``merge``), which can be undone,
    or that they aren't (``distinct``), so they are no longer suggested. Kept after an undo, as the record."""

    __tablename__ = "kg_merges"

    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    workspace_id: Mapped[str] = mapped_column(String(32), ForeignKey("workspaces.id", ondelete="CASCADE"), index=True)
    kind: Mapped[str] = mapped_column(String(12))  # merge | distinct
    entity_id: Mapped[str] = mapped_column(String(32), index=True)  # merged in / one of the two
    into_id: Mapped[str] = mapped_column(String(32), index=True)  # kept / the other
    moved: Mapped[list[dict[str, Any]]] = mapped_column(JSON)  # [{id, was}]: what the merge changed, for its undo
    evidence: Mapped[list[str]] = mapped_column(JSON)  # what the suggestion rested on, when there was one
    reason: Mapped[str] = mapped_column(EncryptedText(500, label="kg_merges.reason"), default="")
    created_by: Mapped[str] = mapped_column(String(128))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    undone_by: Mapped[str | None] = mapped_column(String(128), nullable=True)
    undone_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class KnowledgeReviewRow(Base):
    """Sources that disagree about an entity (1.211.0): different dates for the same link, or different values for
    a fact there is only one of (a date of birth, a company number). For an analyst to resolve or dismiss."""

    __tablename__ = "kg_reviews"

    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    workspace_id: Mapped[str] = mapped_column(String(32), ForeignKey("workspaces.id", ondelete="CASCADE"), index=True)
    entity_id: Mapped[str] = mapped_column(String(32), ForeignKey("kg_entities.id", ondelete="CASCADE"), index=True)
    kind: Mapped[str] = mapped_column(String(16))  # dates | fact
    fingerprint: Mapped[str] = mapped_column(String(64), unique=True)
    detail: Mapped[dict[str, Any]] = mapped_column(EncryptedJSON(label="kg_reviews.detail"))
    claim_ids: Mapped[list[str]] = mapped_column(JSON)  # shown only to someone who can see every one of them
    status: Mapped[str] = mapped_column(String(12), default="open", index=True)  # open | resolved | dismissed
    note: Mapped[str] = mapped_column(EncryptedText(500, label="kg_reviews.note"), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    resolved_by: Mapped[str | None] = mapped_column(String(128), nullable=True)


class KnowledgeClaimRow(Base):
    """What a source said (1.208.0): that it found an entity (``seen``), or that two are linked (``link``), with
    where and when it came from, when it was true, and how far the source can be relied on."""

    __tablename__ = "kg_claims"
    # 1.213.0: the change feed reads a workspace's claims in the order they were learned
    __table_args__ = (Index("ix_kg_claims_feed", "workspace_id", "created_at", "id"),)

    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    workspace_id: Mapped[str] = mapped_column(String(32), ForeignKey("workspaces.id", ondelete="CASCADE"), index=True)
    subject_id: Mapped[str] = mapped_column(String(32), ForeignKey("kg_entities.id", ondelete="CASCADE"), index=True)
    kind: Mapped[str] = mapped_column(String(8))  # seen | link
    predicate: Mapped[str] = mapped_column(String(64))  # "seen", or the link's type (RESOLVES_TO, OFFICER_OF...)
    object_id: Mapped[str | None] = mapped_column(
        String(32), ForeignKey("kg_entities.id", ondelete="CASCADE"), nullable=True, index=True
    )
    investigation_id: Mapped[str | None] = mapped_column(
        String(64), ForeignKey("investigations.id", ondelete="CASCADE"), nullable=True, index=True
    )
    source_module: Mapped[str] = mapped_column(String(64))
    retrieved_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    valid_from: Mapped[str | None] = mapped_column(String(10), nullable=True)  # 2004, 2004-05 or 2004-05-01
    valid_to: Mapped[str | None] = mapped_column(String(10), nullable=True)
    reliability: Mapped[str] = mapped_column(String(1), default="", server_default="")  # A-F
    credibility: Mapped[str] = mapped_column(String(1), default="", server_default="")  # 1-6
    confidence: Mapped[float] = mapped_column(Float, default=1.0)
    data: Mapped[dict[str, Any]] = mapped_column(EncryptedJSON(label="kg_claims.data"))
    fingerprint: Mapped[str] = mapped_column(String(64), unique=True)  # one claim per scan, source and fact
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class CtLogRow(Base):
    """A Certificate Transparency log Argus reads, and how far it has read it (1.214.0). One per deployment."""

    __tablename__ = "ct_logs"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)  # the log's id (base64 of its key's hash)
    name: Mapped[str] = mapped_column(String(200))
    operator: Mapped[str] = mapped_column(String(100))
    kind: Mapped[str] = mapped_column(String(8))  # rfc6962 or tiled
    url: Mapped[str] = mapped_column(String(500))
    state: Mapped[str] = mapped_column(String(16))  # as the log list says: usable, qualified, readonly...
    interval_end: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    followed: Mapped[bool] = mapped_column(Boolean, default=True)  # still in the list of logs to read
    position: Mapped[int] = mapped_column(BigInteger, default=0)  # the next entry to read
    tree_size: Mapped[int] = mapped_column(BigInteger, default=0)  # as of the last look
    # Every entry the log had published by this time has been read (null: not yet caught up once).
    reached_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # Entries before this time were not read: the log was first seen with entries already in it (null: all read).
    covers_from: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    errors: Mapped[int] = mapped_column(Integer, default=0)  # consecutive failures
    last_error: Mapped[str] = mapped_column(String(300), default="")
    wait_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)  # after a 429
    entries_read: Mapped[int] = mapped_column(BigInteger, default=0)
    added_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class CtWatchRow(Base):
    """Since when the CT follower has matched a brand watch's lookalikes (1.214.0)."""

    __tablename__ = "ct_watches"

    watch_id: Mapped[str] = mapped_column(String(32), ForeignKey("brand_watches.id", ondelete="CASCADE"),
                                          primary_key=True)  # fmt: skip
    since: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class CtHitRow(Base):
    """A certificate the CT follower read that names a lookalike of a watched brand (1.214.0)."""

    __tablename__ = "ct_hits"
    __table_args__ = (
        Index("ux_ct_hits", "watch_id", "name", "cert_key", unique=True),
        Index("ix_ct_hits_watch", "watch_id", "id"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)  # read in this order
    watch_id: Mapped[str] = mapped_column(String(32), ForeignKey("brand_watches.id", ondelete="CASCADE"))
    workspace_id: Mapped[str] = mapped_column(String(32), index=True)
    name: Mapped[str] = mapped_column(String(253))  # the host name on the certificate
    cert_key: Mapped[str] = mapped_column(String(64))  # issuer and serial, hashed: a precertificate and its
    issuer: Mapped[str] = mapped_column(String(300))  # certificate are one
    not_before: Mapped[str] = mapped_column(String(40))
    log_id: Mapped[str] = mapped_column(String(64))
    entry: Mapped[int] = mapped_column(BigInteger)
    logged_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)


class DnsHistoryRow(Base):
    """A DNS answer Argus saw for a workspace, with when it was first and last seen (1.215.0).

    Names and values are looked up by keyed hash (the workspace's knowledge-graph key) and kept encrypted."""

    __tablename__ = "dns_history"
    __table_args__ = (
        Index("ux_dns_history", "workspace_id", "investigation_id", "name_key", "rtype", "value_key", unique=True),
        Index("ix_dns_history_name", "workspace_id", "name_key"),
        Index("ix_dns_history_value", "workspace_id", "value_key"),
        Index("ix_dns_history_zone", "workspace_id", "zone_key"),
    )

    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    workspace_id: Mapped[str] = mapped_column(String(32), ForeignKey("workspaces.id", ondelete="CASCADE"))
    investigation_id: Mapped[str] = mapped_column(String(64), index=True)  # "" when seen outside a scan
    name_key: Mapped[str] = mapped_column(String(64))
    value_key: Mapped[str] = mapped_column(String(64))
    zone_key: Mapped[str] = mapped_column(String(64))
    rtype: Mapped[str] = mapped_column(String(8))
    data: Mapped[dict[str, Any]] = mapped_column(EncryptedJSON(label="dns_history.data"))  # {name, value}
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    seen: Mapped[int] = mapped_column(Integer, default=1)
    ttl: Mapped[int] = mapped_column(Integer, default=0)
    source: Mapped[str] = mapped_column(String(64))


class IndexPageRow(Base):
    """A captured page in the Argus Index (1.216.0): its visible text, kept for snippets and phrase checks."""

    __tablename__ = "index_pages"
    __table_args__ = (Index("ix_index_pages_url", "workspace_id", "url_key", "captured_at"),)

    capture_id: Mapped[str] = mapped_column(
        String(32), ForeignKey("evidence_captures.id", ondelete="CASCADE"), primary_key=True
    )
    workspace_id: Mapped[str] = mapped_column(String(32), index=True)
    case_id: Mapped[str] = mapped_column(String(32), index=True)
    url_key: Mapped[str] = mapped_column(String(64))  # the page's address, keyed hash ("" for an upload)
    text_key: Mapped[str] = mapped_column(String(64))  # its text, keyed hash: unchanged between captures?
    text: Mapped[str] = mapped_column(EncryptedLongText(label="index_pages.text"), default="")
    words: Mapped[int] = mapped_column(Integer, default=0)
    status: Mapped[str] = mapped_column(String(16))  # indexed | no_text | unreadable
    captured_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    indexed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class IndexTermRow(Base):
    """A word on an indexed page, by keyed hash, with how often it appears there (1.216.0)."""

    __tablename__ = "index_terms"
    __table_args__ = (Index("ix_index_terms_term", "workspace_id", "term_key"),)

    capture_id: Mapped[str] = mapped_column(
        String(32), ForeignKey("index_pages.capture_id", ondelete="CASCADE"), primary_key=True
    )
    term_key: Mapped[str] = mapped_column(String(32), primary_key=True)
    workspace_id: Mapped[str] = mapped_column(String(32))
    count: Mapped[int] = mapped_column(Integer)


class RegisterRecordRow(Base):
    """One record in Argus's local copy of an open register (1.218.0): a company, a person with significant
    control, an LEI or a parent link. Public data, shared by every workspace; nothing a customer typed is here."""

    __tablename__ = "register_records"
    __table_args__ = (
        Index("ix_register_records_name", "register", "name_key"),
        Index("ix_register_records_link", "register", "link_id"),
        Index("ix_register_records_import", "register", "import_id"),
    )

    register: Mapped[str] = mapped_column(String(32), primary_key=True)
    record_id: Mapped[str] = mapped_column(String(100), primary_key=True)  # company number, LEI, CIK...
    name: Mapped[str] = mapped_column(String(500), default="")
    name_key: Mapped[str] = mapped_column(String(200), default="")  # folded, legal forms dropped
    link_id: Mapped[str] = mapped_column(String(100), default="")  # the company a PSC hangs off; a link's child
    data: Mapped[dict[str, Any]] = mapped_column(JSON)
    digest: Mapped[str] = mapped_column(String(32))
    import_id: Mapped[int] = mapped_column(Integer)  # the last import whose file had it
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    changed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    removed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class RegisterChangeRow(Base):
    """What changed in a register between two imports: a record added, changed or removed (1.218.0)."""

    __tablename__ = "register_changes"
    __table_args__ = (
        Index("ix_register_changes_record", "register", "record_id", "at"),
        Index("ix_register_changes_at", "at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    register: Mapped[str] = mapped_column(String(32))
    record_id: Mapped[str] = mapped_column(String(100))
    link_id: Mapped[str] = mapped_column(String(100), default="")
    kind: Mapped[str] = mapped_column(String(16))  # added, changed, removed, restored
    fields: Mapped[dict[str, Any]] = mapped_column(JSON)  # {field: [before, after]}
    import_id: Mapped[int] = mapped_column(Integer)
    at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class RegisterImportRow(Base):
    """One import of a register's bulk file (1.218.0): when, which file, how many records and changes."""

    __tablename__ = "register_imports"
    __table_args__ = (Index("ix_register_imports_register", "register", "started_at"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    register: Mapped[str] = mapped_column(String(32))
    version: Mapped[str] = mapped_column(String(200), default="")  # the publisher's file date or name
    source: Mapped[str] = mapped_column(String(500), default="")
    status: Mapped[str] = mapped_column(String(16))  # requested, running, ok, unchanged, failed, interrupted
    records: Mapped[int] = mapped_column(Integer, default=0)
    added: Mapped[int] = mapped_column(Integer, default=0)
    changed: Mapped[int] = mapped_column(Integer, default=0)
    removed: Mapped[int] = mapped_column(Integer, default=0)
    error: Mapped[str] = mapped_column(String(500), default="")
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class SearchCostRow(Base):
    """What one finished scan cost (1.221.0): requests to outside sources, paid lookups, and lookups answered by
    local copies. Numbers only: nothing about what was searched."""

    __tablename__ = "search_costs"
    __table_args__ = (Index("ix_search_costs_ws_finished", "workspace_id", "finished_at"),)

    investigation_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    workspace_id: Mapped[str] = mapped_column(String(32), server_default="ws_default")
    target_type: Mapped[str] = mapped_column(String(32), default="")
    status: Mapped[str] = mapped_column(String(16), default="")
    finished_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    duration_seconds: Mapped[float] = mapped_column(Float, default=0.0)
    requests: Mapped[int] = mapped_column(Integer, default=0)  # outbound requests, retries included
    retries: Mapped[int] = mapped_column(Integer, default=0)
    throttled: Mapped[int] = mapped_column(Integer, default=0)
    paid: Mapped[int] = mapped_column(Integer, default=0)
    local: Mapped[int] = mapped_column(Integer, default=0)
    api: Mapped[int] = mapped_column(Integer, default=0)
    detail: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)  # {"local": {...}, "api": {...}, "paid": {...}}


class WorkspaceAiRow(Base):
    """Whether a workspace uses the AI analyst at all, and how much it may spend on it each month (1.229.0)."""

    __tablename__ = "workspace_ai"

    workspace_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    enabled: Mapped[bool] = mapped_column(Boolean)
    monthly_budget_usd: Mapped[float | None] = mapped_column(Float, nullable=True)  # None: no limit
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    updated_by: Mapped[str | None] = mapped_column(String(128), nullable=True)


class ScoringCalibrationRow(Base):
    """A workspace's calibration of scoring v2 (1.226.0): multipliers on the default weights and a shift of the
    prior, fitted from its own decisions. Numbers only."""

    __tablename__ = "scoring_calibrations"

    workspace_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    status: Mapped[str] = mapped_column(String(16), default="defaults")  # fitted | defaults
    weights: Mapped[dict[str, float]] = mapped_column(JSON, default=dict)
    shift: Mapped[float] = mapped_column(Float, default=0.0)
    decisions: Mapped[int] = mapped_column(Integer, default=0)
    fitted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    detail: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)  # kinds seen, cross-validation, before/after


class Database:
    """Owns the async engine and session factory for one database URL."""

    def __init__(self, url: str, echo: bool = False):
        self.url = make_url(url)
        kwargs: dict[str, Any] = {"echo": echo, "pool_pre_ping": True}
        if self.url.get_backend_name() == "sqlite":
            database = self.url.database
            if database and database != ":memory:":
                Path(database).expanduser().parent.mkdir(parents=True, exist_ok=True)
        self.engine: AsyncEngine = create_async_engine(self.url, **kwargs)
        if self.url.get_backend_name() == "sqlite":
            event.listen(self.engine.sync_engine, "connect", _sqlite_pragmas)
        from argus.observability import tracing

        if tracing.enabled():  # 1.205.0: a span per statement run inside a sampled trace
            tracing.instrument_database(self.engine.sync_engine, self.url.get_backend_name())
        self.sessionmaker = async_sessionmaker(self.engine, expire_on_commit=False)
        self._signals: Any = None

    @property
    def signals(self) -> Any:
        """Pushed signals between the servers sharing this database (1.204.0; see ``argus.storage.signals``)."""
        if self._signals is None:
            from argus.storage.signals import Signals

            self._signals = Signals(self)
        return self._signals

    @property
    def dialect(self) -> str:
        return self.engine.dialect.name

    async def create_all(self) -> None:
        async with self.engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)

    def session(self) -> AsyncSession:
        return self.sessionmaker()

    @asynccontextmanager
    async def cluster_lock(self, key: int) -> AsyncIterator[None]:
        """Run a check-then-act step on one replica at a time (PostgreSQL advisory lock).

        A no-op on SQLite, which is a single-node backend.
        """
        if self.dialect != "postgresql":
            yield
            return
        async with self.engine.connect() as conn:
            await conn.execute(text("SELECT pg_advisory_lock(:k)"), {"k": key})
            try:
                yield
            finally:
                await conn.execute(text("SELECT pg_advisory_unlock(:k)"), {"k": key})

    async def dispose(self) -> None:
        if self._signals is not None:
            await self._signals.stop()  # its listening connection holds one of the pool's
        await self.engine.dispose()


def _sqlite_pragmas(dbapi_conn, _record) -> None:
    cur = dbapi_conn.cursor()
    cur.execute("PRAGMA foreign_keys=ON")  # enforce ON DELETE CASCADE
    cur.execute("PRAGMA secure_delete=ON")  # deleted and overwritten data is zeroed, not left in free pages
    cur.execute("PRAGMA journal_mode=WAL")  # readers don't block the writer
    cur.execute("PRAGMA synchronous=NORMAL")  # safe with WAL, much faster
    cur.close()
