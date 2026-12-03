"""The email this server sends itself: sign-in links and codes, invitations, customers' welcome and trial
emails, and alerts to the owner.

It goes through the SMTP server configured for Argus notifications (``ARGUS_SMTP_*``), from
``ARGUS_ACCOUNT_EMAIL_FROM`` when that is set. Stripe sends customers their receipts and payment emails.
"""

from __future__ import annotations

import logging
from email.message import EmailMessage
from email.utils import formatdate, make_msgid
from urllib.parse import urlsplit

from argus.core.settings import Settings
from argus.notify.transport import Transport

logger = logging.getLogger("argus.accounts.mailer")


class Mailer:
    def __init__(self, settings: Settings, transport: Transport | None = None):
        self.settings = settings
        self.transport = transport or Transport(settings)

    async def send(self, to: str, subject: str, lines: list[str]) -> bool:
        """A plain-text email of ``lines`` (paragraphs). False when it wasn't sent (no mail server, or it failed)."""
        settings = self.settings
        if not settings.smtp_host:
            return False
        msg = EmailMessage()
        msg["From"] = settings.account_email_from or settings.smtp_from
        msg["To"], msg["Subject"], msg["Date"] = to, subject, formatdate(localtime=False)
        msg["Message-ID"] = make_msgid(
            domain=urlsplit(settings.public_url or "http://argus.local").hostname or "argus.local"
        )
        msg["Auto-Submitted"] = "auto-generated"
        if settings.support_email:  # replies reach a person
            msg["Reply-To"] = settings.support_email
        msg.set_content("\n\n".join(lines))
        try:
            result = await self.transport.send_email(msg)
        except Exception:
            logger.exception("Account email to a user failed")
            return False
        if not result.ok:
            logger.warning("Account email not sent: %s", result.error)
        return bool(result.ok)
