# Security review: the 2.0 upgrade check (1.252.0)

Scope: `argus --check-upgrade` and `GET /api/owner/console/upgrade-check` (`argus/storage/upgrade_check.py`), the
owner console's "Upgrading to Argus 2.0" card (`argus/web/js/admin.js`), and recording when an API key last called
a v1 route that v2 replaces (`api_keys.v1_used_at`, migration 0079, `ApiKeyRepository.check`). Tests:
`tests/test_upgrade_check.py`.

## Assets

- **API keys**: their secrets, and which integrations use them.
- **The installation's configuration**: which features are on, roles, the schema revision.
- **Availability** of the API while usage is recorded.

## Actors

- The **owner** (or an operator with shell access) preparing an upgrade.
- **Workspace administrators**, who see their own keys.
- An **attacker** probing the API, with or without a key.

## Threats and mitigations

| STRIDE | Threat | Mitigation | Test |
|---|---|---|---|
| Information disclosure | The report lists API keys and could leak them | It names keys by name and prefix only, never the key or its hash; the report is for the owner (owner console, behind its own sign-in and second factor) or a shell on the server | `test_keys_still_calling_replaced_v1_routes_are_listed`, `test_the_owner_console_card` |
| Information disclosure | The report reveals the installation's settings to someone who shouldn't see them | The console route requires the owner session; without it the console answers as if it didn't exist (`404`) | `test_the_owner_console_card` |
| Information disclosure | Workspace administrators learn another workspace's keys from the new `v1_used_at` field | It is added to the existing key listing, which is already limited to the caller's workspace | `test_keys_still_calling_replaced_v1_routes_are_listed` |
| Denial of service | Recording v1 use adds a database write per request | It is written in the same statement as the existing last-used time, and at most once an hour per key | `test_recorded_at_most_once_an_hour` |
| Tampering | Recording happens for unauthenticated or invalid keys, letting anyone mark keys | It is recorded only after the key is found valid, unexpired and allowed from the caller's network | `test_keys_still_calling_replaced_v1_routes_are_listed` |
| Tampering | The check changes the installation (runs migrations, starts a backfill) | It only reads: counts, the schema revision, the worker registry, key usage; it never writes | `test_the_database_must_be_current` |
| Repudiation | An operator upgrades without knowing what changes | Every default that changes is named, with this installation's numbers and how to keep the old behaviour; the guide (`docs/UPGRADING-2.0.md`) lists the steps and how to go back | `test_previews_that_2_0_turns_on_are_named_with_how_to_keep_them_off` |
| Denial of service (process) | Upgrading an API-only deployment leaves scans waiting with no worker | The check flags an API-only server with no worker seen in the last day as an action | `test_api_only_servers_need_workers_before_scans_move_to_them` |
| Tampering (process) | Upgrading from a schema that isn't current | The check flags pending migrations as an action and the guide says to upgrade one major version at a time | `test_the_database_must_be_current` |

## Residual risk

- **Helm values.** Helm passes every value to Argus, so the check can't tell a value an operator chose from a chart
  default. It says so, and the guide tells Helm users to set the values they want kept.
- **Usage only from keys.** Browser sessions aren't counted: the browser app doesn't call replaced routes. The
  official clients authenticate with keys, so their `investigations()` and `cases()` helpers (which called v1 until 2.1.0)
  are counted like any other caller. Scripts using a person's session cookie wouldn't be listed.
- **Thirty days.** A key used quarterly may not show. The deprecation headers themselves tell such callers, a year
  before the routes go.
