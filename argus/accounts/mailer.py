"""The email this server sends itself: sign-in links and codes, and alerts to the owner.

It goes through the SMTP server configured for Argus notifications (``ARGUS_SMTP_*``), from
``ARGUS_ACCOUNT_EMAIL_FROM`` when that is set. Stripe sends customers their receipts and payment emails.
"""

from __future__ import annotations

from argus.core.settings import Settings
from argus.notify.transport import Transport


class Mailer:
    def __init__(self, settings: Settings, transport: Transport | None = None):
        self.settings = settings
        self.transport = transport or Transport(settings)
