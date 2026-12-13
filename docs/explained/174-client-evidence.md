# Evidence from the client

In fraud, harassment and extortion cases the client usually holds the best evidence there is: emails the
person sent, the chat in which they asked for money, the photos and documents they sent. Until 1.179.0
Argus could only keep these as case evidence. Now it also reads them.

**Client evidence** on a person in the People tab takes one file at a time. The file is kept in the case's
evidence (hashed, timestamped, never deleted), with where it comes from, so every detail taken from it can
be traced back to it. What it says about the person becomes **suggestions to tick**, marked "Client
evidence", each with where in the file it was found. Everything else is listed under **Also in it**.

## An email they sent

Save the message as `.eml` (Gmail: the message's menu, *Download message*; Outlook: *Save as*), or paste the
full source ("Show original") into a file.

| Read | Becomes |
|---|---|
| From, Reply-To, Return-Path, Sender, X-Sender | Email address suggestions. A Reply-To that differs from From is common in scams: it is often the real address |
| The display name | A name suggestion |
| X-Originating-IP and similar | IP address: the sender's own, added by some webmail providers |
| The earliest Received header with a public address | IP address: the sender, or their provider's server. Private addresses (192.168…) are ignored |
| DKIM signature, Message-ID | The domain that signed it and the system that created it |
| Authentication-Results | SPF, DKIM and DMARC results. A From address that isn't the signing domain, or a failed check, is flagged as possibly forged |
| X-Mailer, User-Agent | The program it was written in |
| Date | The sender's UTC offset |
| The text | Email addresses, phone numbers (in international form), links, @handles, wallet addresses (checksums verified), IBANs (checked), Cash App tags |

The To and Cc addresses are the client's and are never suggested.

## A chat with them

| App | How to export | Upload |
|---|---|---|
| WhatsApp | Open the chat, More, *Export chat* (with or without media) | The `.txt`, or the `.zip` |
| Telegram | Telegram Desktop, the chat's menu, *Export chat history*, format **JSON** | `result.json` |
| Instagram, Messenger | The client's own *Download your information* (JSON) | The conversation's `message_1.json` |

Argus lists the participants and asks which one is the person. **Only their messages are read**, and only for
identifiers:

* their number, when WhatsApp shows a number instead of a saved name (`wa.me` links count too);
* Telegram's **permanent user number**, which stays the same when they change their name or username;
* email addresses, phone numbers, links, @handles, wallet addresses and payment details (IBAN, PayPal.me,
  Cash App, Revolut, Monzo) they sent;
* **when they write**: their messages counted by hour, with the busiest hours and the longest quiet window
  (usually sleep). WhatsApp times are in the client's phone time; Meta's are UTC.

The client's own messages are never read for details. Media placeholders and system messages are skipped.

## A file they sent

| File | Read |
|---|---|
| Photo (JPEG, PNG, TIFF, WebP, HEIC) | Camera or phone, software, when it was taken (with the time zone where recorded), **GPS position**, the artist or author name |
| PDF | Author, software, company, creation date |
| Word, Excel, PowerPoint, OpenDocument | Author, last editor, company, software, created and modified dates |

Most apps remove a photo's hidden data when it is sent. A photo sent as a file or by email often keeps it.
When there is none, Argus says so: the photo may still be someone else's, so run an image search on it from
the case. No face recognition is used.

## Safeguards

* **Where it comes from** must be given (at least 10 characters). It is kept with the evidence and in the audit
  log (`subject.client_evidence`).
* Up to 50 MB per file (or the evidence upload limit, if lower), 20 files per 5 minutes per user. The same
  file can't be added twice.
* **Stop using it** removes the record and its suggestions not yet accepted. The file stays in the case's
  evidence. Details already accepted stay known, and can be forgotten under What Argus learned.
