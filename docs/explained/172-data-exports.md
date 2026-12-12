# Importing a person's own data export

Every major platform lets people download what it holds about them: Google Takeout, and the "download your
information" archives of Facebook, Instagram, LinkedIn, X, TikTok and Snapchat. When the person being
researched is the client (someone checking their own exposure, or a victim helping their case), that archive
is the most complete record there is of their accounts. It lists every email address and phone number on the
account (recovery ones too), earlier names and usernames, the jobs and schools given, and the apps connected
to it. Most of this is never public.

From 1.177.0, **Data export** on a person in the People tab reads that archive.

## What is read

Only what the account says about **its owner**:

| Platform | Files read |
|---|---|
| Google | `Profile.json`, the Google Account subscriber information (addresses and phone numbers for sign-in and recovery), YouTube `channel.csv` |
| Facebook | `profile_information.json` (names and earlier names, addresses and earlier addresses, phones, username, websites, town, other screen names, work, education), `apps_and_websites.json`, `account_activity.json` |
| Instagram | `personal_information.json` |
| LinkedIn | `Profile.csv` (including the maiden name), `Email Addresses.csv`, `PhoneNumbers.csv`, `Positions.csv`, `Education.csv` |
| X | `account.js`, `profile.js`, `screen-name-change.js`, `phone-number.js`, `connected-application.js` |
| TikTok | `user_data.json` (profile) |
| Snapchat | `account.json`, `account_history.json` |

**Never read:** contacts, friends, followers, connections and messages. These are other people's details, and
nothing in them is about the owner. Every other file in the archive is counted as unread and left alone.

Meta writes accented text in its exports as if it were Latin-1 ("JosÃ©"). Argus repairs this, so names
match what is found elsewhere.

## What happens with it

* **Details become suggestions.** Each name, address, phone, username, account, website, town, employer and
  school appears under **Suggested details**, marked "Their data export", with the file it came from. Tick
  what is theirs: it is added to the known details and searched, like any other suggestion. Details already
  known, or dismissed before, aren't suggested again. A current job becomes a past employer when an employer
  is already known.
* **Listed, not suggested:** the apps and sites connected to the account (with the year), places the account
  was used from (Facebook's login cities), and dated jobs and studies. These are leads to follow by hand.
* **Recorded:** the file name, size, SHA-256 and the files read, who imported it, and whose export it is.
  The archive itself is not kept.

## Safeguards

* **Whose export it is** must be given: the person's own (they gave it to you for this case), or one whose
  owner consented. In that case, say how they consented (at least 10 characters). Both are recorded in the
  audit log (`subject.export_import`).
* At most 100 MB (download the export without photos and videos), 20 MB per file read, 60 files read, 200
  details. At most 6 imports per 5 minutes per user. The same archive can't be imported twice.
* **Remove it** takes away the record and the suggestions not yet accepted. Details already accepted stay
  known, and can be forgotten under What Argus learned.

## Why not probe sign-up and password-reset pages?

Some tools check which sites an email address is registered on by starting a sign-up or password reset.
Argus doesn't. It sends traffic the person never asked for, can alert them or lock their account, and breaks
most sites' terms. Their own export says which apps the account is connected to, without touching any of
them.
