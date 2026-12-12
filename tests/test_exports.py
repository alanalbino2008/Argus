"""1.177.0: the person's own data export (Takeout, Facebook, Instagram, LinkedIn, X, TikTok, Snapchat) as suggestions."""

from __future__ import annotations

import io
import json
import zipfile

import pytest

from argus.intel import exports as E
from tests.test_subjects import create, sj  # noqa: F401  (fixture)


def zipped(files: dict[str, str | bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for name, data in files.items():
            z.writestr(name, data)
    return buf.getvalue()


def mojibake(text: str) -> str:
    return text.encode("utf-8").decode("latin-1")


FACEBOOK = {
    "your_facebook_activity/x/profile_information/profile_information.json": json.dumps({"profile_v2": {
        "name": {"full_name": mojibake("José Example")},
        "previous_names": [{"name": "Jose Sample"}],
        "emails": {"emails": ["jose@example.org"], "previous_emails": ["old.jose@example.net"]},
        "phone_numbers": [{"phone_number": "+44 7700 900123"}],
        "username": "jose.example", "profile_uri": "https://www.facebook.com/jose.example",
        "websites": [{"address": "https://jose.example.dev"}],
        "current_city": {"name": "Leeds"}, "hometown": {"name": "Porto"},
        "screen_names": {"screen_names": [{"service_name": "Skype", "names": [{"name": "jose_sk"}]}]},
        "work_experiences": [{"employer": "Acme Logistics", "title": "Driver", "start_timestamp": 1420070400},
                             {"employer": "Old Co", "start_timestamp": 1262304000, "end_timestamp": 1388534400}],
        "education_experiences": [{"name": "University of Leeds"}],
    }}),
    "apps_and_websites_off_of_facebook/apps_and_websites.json": json.dumps(
        {"installed_apps_v2": [{"name": "Spotify", "added_timestamp": 1500000000}]}),
    "security_and_login_information/account_activity.json": json.dumps(
        {"account_activity_v2": [{"city": "Leeds", "country": "GB"}, {"city": "Leeds", "country": "GB"}]}),
    # Never read: other people.
    "connections/friends/your_friends.json": json.dumps({"friends_v2": [{"name": "Friend Person"}]}),
    "your_facebook_activity/messages/inbox/a/message_1.json": json.dumps({"messages": [{"content": "friend@example.com"}]}),
}  # fmt: skip


def test_facebook_export_reads_the_owner_only_and_fixes_text():
    r = E.read(zipped(FACEBOOK), "facebook-jose.zip")
    assert r["platforms"] == ["Facebook"]
    got = {(f["field"], f["value"]) for f in r["found"]}
    assert {("names", "José Example"), ("names", "Jose Sample"), ("emails", "jose@example.org"),
            ("emails", "old.jose@example.net"), ("phones", "+44 7700 900123"), ("usernames", "jose.example"),
            ("usernames", "jose_sk"), ("city", "Leeds"), ("employer", "Acme Logistics"),
            ("past_employers", "Old Co"), ("schools", "University of Leeds"),
            ("websites", "https://jose.example.dev")} <= got  # fmt: skip
    assert not any("friend" in f["value"].casefold() for f in r["found"])
    assert not any("friends" in n or "messages" in n for n in r["files_read"])
    assert r["files_unread"] == len(FACEBOOK) - len(r["files_read"])
    assert r["apps"][0]["name"] == "Spotify" and r["apps"][0]["since"] == "2017"
    assert {"place": "Leeds, GB", "count": 2} in r["places"] and {"place": "Porto", "count": 1} in r["places"]
    assert {p["org"]: (p["from"], p["to"]) for p in r["positions"]} == {
        "Acme Logistics": ("2015", ""),
        "Old Co": ("2010", "2014"),
    }


def test_each_platform_is_recognised():
    cases = {
        "Google": {"Takeout/Profile/Profile.json": json.dumps({"displayName": "Sam Sample", "emails": [{"value": "sam@example.org"}]}),
                   "Takeout/Google Account/x.SubscriberInfo.html": "<p>Recovery SMS: +1 202 555 0143</p><p>sam.recovery@example.net</p>",
                   "Takeout/YouTube and YouTube Music/channels/channel.csv": "Channel ID,Channel title\nUC123,Sam Plays\n"},
        "Instagram": {"personal_information/personal_information/personal_information.json": json.dumps(
            {"profile_user": [{"string_map_data": {"Name": {"value": "Sam Sample"}, "Username": {"value": "samsample"},
                                                   "Email": {"value": "sam@example.org"}}}]})},
        "LinkedIn": {"Profile.csv": "First Name,Last Name,Maiden Name,Geo Location,Websites,Twitter Handles\nSam,Sample,Oldname,\"Leeds, United Kingdom\",[PERSONAL:https://sam.example.dev],[samtweets]\n",
                     "Email Addresses.csv": "Email Address,Confirmed\nsam@example.org,Yes\n",
                     "Positions.csv": "Company Name,Title,Started On,Finished On,Location\nAcme,Clerk,Jan 2019,,Leeds\n",
                     "Education.csv": "School Name,Start Date\nUniversity of York,2012\n"},
        "X": {"data/account.js": 'window.YTD.account.part0 = [{"account": {"email": "sam@example.org", "username": "samsample", "accountDisplayName": "Sam S"}}]',
              "data/profile.js": 'window.YTD.profile.part0 = [{"profile": {"description": {"website": "https://t.co/abc", "location": "Leeds"}}}]',
              "data/screen-name-change.js": 'window.YTD.x.part0 = [{"screenNameChange": {"screenNameChange": {"changedFrom": "sam_old"}}}]',
              "data/connected-application.js": 'window.YTD.x.part0 = [{"connectedApplication": {"name": "Buffer", "approvedAt": "2020-01-01"}}]'},
        "TikTok": {"user_data_tiktok.json": json.dumps({"Profile": {"Profile Information": {"ProfileMap": {"userName": "samtok", "displayName": "Sam"}}}})},
        "Snapchat": {"json/account.json": json.dumps({"Basic Information": {"Username": "samsnap", "Name": "Sam Sample"}}),
                     "json/account_history.json": json.dumps({"Email Change": [{"Email Address": "sam.snap@example.org"}]})},
    }  # fmt: skip
    for platform, files in cases.items():
        r = E.read(zipped(files))
        assert r["platforms"] == [platform], platform
        assert r["found"], platform
    x = {(f["field"], f["value"]) for f in E.read(zipped(cases["X"]))["found"]}
    assert ("usernames", "sam_old") in x and ("profiles", "https://x.com/samsample") in x
    assert not any(f == "websites" for f, _ in x)  # t.co is X's shortener, not theirs
    google = {(f["field"], f["value"]) for f in E.read(zipped(cases["Google"]))["found"]}
    assert {("phones", "+1 202 555 0143"), ("emails", "sam.recovery@example.net"),
            ("profiles", "https://www.youtube.com/channel/UC123")} <= google  # fmt: skip
    li = {(f["field"], f["value"]) for f in E.read(zipped(cases["LinkedIn"]))["found"]}
    assert {("names", "Sam Oldname"), ("city", "Leeds"), ("usernames", "samtweets"), ("employer", "Acme"),
            ("schools", "University of York"), ("websites", "https://sam.example.dev")} <= li  # fmt: skip


@pytest.mark.parametrize("data", [b"not a zip", zipped({"random/notes.txt": "hello"})])
def test_files_that_are_not_exports_are_refused(data):
    with pytest.raises(E.ExportError):
        E.read(data)


def test_import_in_a_case_suggests_then_accepts(sj):  # noqa: F811
    c, _scans, case_id = sj
    sid = create(c, case_id).json()["id"]
    base = f"/api/cases/{case_id}/subjects/{sid}/exports"
    data = zipped(FACEBOOK)
    upload = {"file": ("facebook.zip", data, "application/zip")}
    assert c.post(base, files=upload, data={"whose": "someone"}).status_code == 422
    assert c.post(base, files=upload, data={"whose": "consent", "consent": "ok"}).status_code == 422
    assert c.post(base, files={"file": ("x.zip", b"nope", "application/zip")}, data={"whose": "own"}).status_code == 422

    r = c.post(base, files=upload, data={"whose": "consent", "consent": "Signed consent form, March"})
    assert r.status_code == 201, r.text
    body = r.json()
    export = body["export"]
    assert export["platforms"] == ["Facebook"] and export["whose"] == "consent" and export["files_read"] >= 3
    pending = [x for x in body["subject"]["suggestions"] if x["status"] == "pending" and x["via"] == "export"]
    values = {(x["field"], x["value"]) for x in pending}
    # Leeds and Acme Logistics are known already (from KNOWN); a current job becomes a past one only if another is known.
    assert ("city", "Leeds") not in values and ("employer", "Acme Logistics") not in values
    assert ("emails", "old.jose@example.net") in values and ("past_employers", "Old Co") in values
    assert all(x["export"] == export["id"] and x["candidate"] is None for x in pending)
    assert body["suggested"] == len(pending)
    assert body["subject"]["exports"][0]["id"] == export["id"] and "files" not in body["subject"]["exports"][0]

    assert c.post(base, files=upload, data={"whose": "own"}).status_code == 409

    take = [x["id"] for x in pending if x["field"] == "emails"]
    accepted = c.post(
        f"/api/cases/{case_id}/subjects/{sid}/suggestions/accept", json={"ids": take, "search": False}
    ).json()
    assert "old.jose@example.net" in accepted["known"]["emails"]
    assert any(e["via"] == "export" and e["value"] == "old.jose@example.net" for e in accepted["learned"])

    gone = c.delete(f"{base}/{export['id']}")
    assert gone.status_code == 200
    left = gone.json()
    assert left["exports"] == [] and not any(x.get("export") == export["id"] for x in left["suggestions"])
    assert "old.jose@example.net" in left["known"]["emails"]  # accepted details stay
    assert c.delete(f"{base}/{export['id']}").status_code == 404

    audit = c.get("/api/audit?limit=50").json()
    rows = audit.get("items", audit) if isinstance(audit, dict) else audit
    assert any(a.get("action") == "subject.export_import" for a in rows)
