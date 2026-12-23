"""Public email providers: domains anyone can have an address at.

An address at a company's domain says something about the company; an address at gmail.com says nothing about
gmail.com, and nothing at gmail.com says anything about the person. So a provider's domain is never searched as
if it were theirs: its PGP keys, repositories and hosts belong to other people.
"""

from __future__ import annotations

PUBLIC_MAIL_DOMAINS = frozenset({
    # Google, Microsoft, Yahoo, Apple
    "gmail.com", "googlemail.com",
    "outlook.com", "hotmail.com", "live.com", "msn.com", "passport.com", "outlook.fr", "outlook.de", "outlook.es",
    "outlook.it", "hotmail.co.uk", "hotmail.fr", "hotmail.de", "hotmail.es", "hotmail.it", "live.co.uk", "live.fr",
    "live.nl", "live.ca", "live.com.au",
    "yahoo.com", "ymail.com", "rocketmail.com", "yahoo.co.uk", "yahoo.fr", "yahoo.de", "yahoo.es", "yahoo.it",
    "yahoo.ca", "yahoo.co.in", "yahoo.in", "yahoo.co.jp", "yahoo.com.au", "yahoo.com.br", "yahoo.co.id",
    "icloud.com", "me.com", "mac.com",
    # Privacy-minded and independent providers
    "proton.me", "protonmail.com", "protonmail.ch", "pm.me", "tutanota.com", "tutanota.de", "tuta.io", "tuta.com",
    "tutamail.com", "keemail.me", "fastmail.com", "fastmail.fm", "hushmail.com", "mailfence.com", "posteo.de",
    "posteo.net", "mailbox.org", "disroot.org", "riseup.net", "startmail.com", "hey.com", "duck.com", "zoho.com",
    "zohomail.com", "zohomail.eu",
    # Portals and internet providers
    "aol.com", "aol.co.uk", "gmx.com", "gmx.de", "gmx.net", "gmx.at", "gmx.ch", "mail.com", "email.com", "web.de",
    "t-online.de", "freenet.de", "orange.fr", "wanadoo.fr", "free.fr", "laposte.net", "sfr.fr", "libero.it",
    "virgilio.it", "tiscali.it", "btinternet.com", "sky.com", "talktalk.net", "virginmedia.com", "ntlworld.com",
    "blueyonder.co.uk", "comcast.net", "verizon.net", "att.net", "sbcglobal.net", "bellsouth.net", "cox.net",
    "charter.net", "shaw.ca", "rogers.com", "bigpond.com", "optusnet.com.au", "uol.com.br", "bol.com.br",
    "terra.com.br", "seznam.cz", "wp.pl", "o2.pl", "onet.pl", "interia.pl", "abv.bg", "ukr.net",
    "yandex.ru", "yandex.com", "ya.ru", "mail.ru", "bk.ru", "list.ru", "inbox.ru", "rambler.ru",
    "qq.com", "foxmail.com", "163.com", "126.com", "yeah.net", "sina.com", "sina.cn", "sohu.com", "aliyun.com",
    "naver.com", "daum.net", "hanmail.net", "rediffmail.com",
    # Forwarding addresses that hide the real one
    "users.noreply.github.com", "privaterelay.appleid.com", "mozmail.com", "simplelogin.com", "anonaddy.com",
})  # fmt: skip


def is_public_mail(domain: str) -> bool:
    """Whether anyone can have an address at this domain."""
    return domain.strip().lower().rstrip(".") in PUBLIC_MAIL_DOMAINS
