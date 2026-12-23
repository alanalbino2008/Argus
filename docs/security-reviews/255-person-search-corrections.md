# Security review: person search corrections (2.1.1)

Scope: `argus/core/mail_providers.py`; `pgp_keyserver`, `email_recon` and `reverse_image`; `drop_unfounded` and
`drop_generated_picture` in `argus/intel/subjects.py`; generated pictures in `argus/intel/avatars.py`;
`argus/api/review_alerts.py` and its use in the subject and review routes. Tests: `tests/test_deep_recon.py`,
`tests/test_deep_person.py`, `tests/test_review.py`.

## Assets

- **Uninvolved people's personal data**: addresses that have nothing to do with the case.
- **The integrity of findings**: what the case says is the person's.
- **The second-review rule**: nobody approves their own finding.

## Actors

- **Analysts**, alone or in a team, and **viewers**.
- **Third parties** whose keys and pictures are public.
- An **attacker** who publishes a PGP key or a picture to mislead a search.

## Threats and mitigations

| STRIDE | Threat | Mitigation | Test |
|---|---|---|---|
| Information disclosure | Strangers' addresses are collected into a case, and looked up in breach data | Mail providers' domains are out of scope; an address search uses only keys listing that address; the stored ones nobody decided on are removed with their breach records | `test_other_peoples_keys_at_the_same_mail_provider_are_not_the_persons`, `test_what_earlier_versions_suggested_by_mistake_is_taken_out` |
| Tampering | The clean-up removes an analyst's decision | Only open findings are removed; confirmed and rejected ones are untouched | `test_what_earlier_versions_suggested_by_mistake_is_taken_out` |
| Spoofing | A key naming the address and someone else's is published to link two people | Unchanged: the finding is a suggestion an analyst decides on, and an email address marked theirs needs a second review | `test_what_makes_a_finding_consequential` |
| Spoofing | Generated pictures link strangers | GitHub's patterns are recognised by their grid and colours, and neither searched nor compared | `test_a_generated_picture_is_never_matched_to_other_peoples` |
| Elevation of privilege | Without an alert, a lone analyst's finding passes as reviewed | The state stays *pending*, reports still don't rely on it, and reviewing one's own finding is still refused | `test_a_lone_analyst_gets_no_alert_they_can_never_clear` |
| Repudiation | Alerts vanish without a trace | They are resolved, not deleted, by "Argus" with the reason in their activity | `test_a_lone_analyst_gets_no_alert_they_can_never_clear` |
| Information disclosure | A review alert reaches someone who can't open the case | Whether anybody could review counts only members who can open it; alerts keep their existing access rules | `test_a_review_alert_goes_to_others_and_closes_when_answered` |
| Denial of service | A hostile picture exhausts memory | The existing limits apply (2 MB, 16 megapixels), decoding runs in a thread, and only GitHub's avatar host is asked | `test_a_generated_picture_is_never_matched_to_other_peoples` |

## Residual risk

- **CVE-2026-137940 in Pillow 13.0.0** (medium; no fixed version yet). Dividing by -1 in `ImageMath` can crash the
  process on a crafted TIFF. Argus never uses `ImageMath`, nor does any package it installs, so the flaw can't be
  reached. The CI audit accepts this one advisory until a fixed Pillow is out;
  `test_the_accepted_pillow_advisory_stays_unreachable` fails if Argus starts using it.
- **The provider list is finite.** At an unlisted provider, an address search still uses only the address's own key,
  and addresses known only from a key at the same domain are not suggested; the domain itself may still be looked at.
- **Members first.** Where people have accounts, API keys are not counted as reviewers, so a colleague who only ever
  uses a key gets no alert. The case's **Second reviews** list still shows what is awaited.
- **Older second addresses.** Findings from before 2.1.1 don't record whether the key was the person's own, so a
  genuine second address nobody had decided on is removed too; *Search everything again* finds it.
