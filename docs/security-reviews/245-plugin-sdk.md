# Security review: the plugin SDK and plugin sandbox (1.245.0)

Scope: third-party collectors (plugins) loaded from the `argus.modules` entry point group, their manifests, the
egress guard on their requests, the process sandbox they run in, their daily health probes, the testing helpers and
the `--new-plugin` scaffold. Code: `argus/sdk/manifest.py`, `argus/sdk/egress.py`, `argus/sdk/sandbox.py`,
`argus/sdk/testing.py`, `argus/sdk/scaffold.py`, `argus/modules/plugins.py` (loading and validation), the
`guard_for` calls in `argus/core/engine.py`, `argus/intel/source_health.py` and `argus/intel/source_recordings.py`,
preflight checks in `argus/core/preflight.py`. Tests: `tests/test_plugin_sdk.py` (fixture plugins in
`tests/sdk_plugins.py`), `tests/test_plugins.py`.

## Assets

- **The server's secrets**: every provider API key, the encryption key, database credentials, session signing.
- **Case data**: the database and evidence store.
- **The network position of the server**: internal services, cloud metadata endpoints, private address space.
- **The scan pipeline's integrity and availability**: what a scan finds, and that it finishes.
- **Personal data** a plugin collects, which the operator must be able to account for.

## Actors

- A **malicious or compromised plugin author**, including a supply-chain compromise of a plugin's dependency.
- A **buggy plugin**: crashes, hangs, floods results, follows redirects anywhere.
- A **remote site a plugin talks to**, which may answer with redirects to internal hosts or with oversized bodies.
- An **operator** who installs a plugin without reading it.

## Threats and mitigations

| STRIDE | Threat | Mitigation | Test |
|---|---|---|---|
| Information disclosure | Plugin reads the server's API keys or encryption key from its environment | The plugin runs in a child process started with a minimal environment (PATH, HOME, TMPDIR, LANG only); it receives only the settings it declares in `requires_settings`, over stdin | `test_the_sandbox_gets_no_keys_only_declared_settings` |
| Information disclosure | Plugin reads the server's environment through `/proc/<parent>/environ`, or attaches a debugger | In a user namespace the kernel refuses this; for hosts without one, the server makes itself non-dumpable (`PR_SET_DUMPABLE 0`) whenever a sandboxed plugin loads, which also blocks ptrace by the same user and turns off core dumps | `test_the_server_hides_its_environment_from_plugins` (verified by hand as an unprivileged user: readable before, refused after) |
| Information disclosure / Spoofing | Plugin exfiltrates data, or reaches internal services and cloud metadata, by opening its own sockets | Where the host allows, the child unshares into an empty network namespace before importing the plugin (unprivileged user + network namespace, or a bare network namespace as root); its own sockets reach nothing. `ARGUS_PLUGIN_NETWORK_ISOLATION=require` refuses to run without it; preflight warns (or, with `require`, errors) where it's unavailable | `test_the_plugins_own_sockets_reach_nothing_where_the_host_allows`, `test_require_refuses_to_run_without_a_namespace`, `test_preflight_names_plugins_trusted_in_process` |
| Information disclosure | Plugin sends data to a host its author didn't declare, through Argus's own client | Every request passes `GuardedHttp`: the URL's host must be in the manifest's `hosts` (exact, `*.` subdomains, or `<target>` for the scanned entity's host and subdomains); refusals raise `PluginEgressRefused` and are recorded as the run's errors | `test_declared_hosts_pass_and_others_are_refused`, `test_host_rules`, `test_the_sandbox_asks_argus_for_every_request_and_syncs_what_it_added` |
| Information disclosure / Spoofing | A declared host redirects the request to an internal or undeclared host | The guard always sends `allow_redirects=False` and follows redirects itself, checking every hop; at most 5 hops; a 303 (or a 301/302 after POST) becomes a GET without its body. The shared client's private-address guard and egress routes still apply to each hop | `test_a_redirect_cannot_leave_the_declared_hosts`, `test_redirects_within_the_declared_hosts_are_followed`, `test_redirect_loops_end` |
| Spoofing | A manifest declaring the whole internet (`*`, `*.com`), an IP address, or `localhost` | Manifest validation: lower-case host names with a dot, no IPs, no wildcard broader than a registrable-looking domain; the loader refuses the plugin | `test_bad_manifests_are_refused` |
| Tampering | Plugin passes options to the shared client that bypass its protections (`proxy`, `ssl=False`, custom connectors) | Only `params`, `headers`, `json`, a body and `allow_redirects=False` cross from the child; everything else is dropped | `test_the_sandbox_asks_argus_for_every_request_and_syncs_what_it_added` |
| Tampering | Plugin answers with crafted messages to corrupt the scan | Each yielded item is validated as an `Entity` or `Relation` model; the input entity's metadata is replaced only with a JSON object; at most 10,000 items and 24 MiB per message; a malformed or over-long message fails the run, and unknown ones are ignored | `test_the_sandbox_asks_argus_for_every_request_and_syncs_what_it_added`, `test_a_crash_in_the_plugin_is_its_runs_failure` |
| Tampering | A plugin shadows a built-in collector or declares fake ATT&CK techniques | Unchanged loader rules: unique well-formed names, no built-in shadowing, known technique ids | `test_check_says_why_argus_would_refuse`, `tests/test_plugins.py` |
| Tampering | A plugin built for a different plugin interface misbehaves | `sdk` must be a supported SDK version, or the plugin is refused with that reason | `test_bad_manifests_are_refused` |
| Repudiation | Which plugins ran, with what rights | Plugins loaded at start-up are audited (unchanged); Settings → Plugins shows each plugin's version, licence, hosts, whether it collects personal data and whether it runs sandboxed or in process; refused requests appear in the run's errors | `test_allowlisted_plugin_loads_and_runs` |
| Denial of service | Plugin hangs, loops or is cancelled by the scan's time limit | The scan's per-module time limit cancels the run; the parent kills the child process and removes its working folder in every case (finished, failed or cancelled) | `test_a_cancelled_run_kills_the_plugins_process` |
| Denial of service | Plugin exhausts memory, CPU, file descriptors, or writes core files | rlimits in the child: 2 GiB address space, 900 s CPU, 256 open files, no core dumps | covered by design; `test_a_crash_in_the_plugin_is_its_runs_failure` covers the child dying |
| Denial of service | Oversized answers from a remote site, through the plugin | Bodies passed to the child are capped at 16 MiB; the shared client's own limits apply | covered by design |
| Denial of service | A stray `print` in the plugin corrupts the channel | The channel is a duplicate of the original stdout; the plugin's stdout is redirected to stderr, whose tail is kept for error messages | `test_the_sandbox_gets_no_keys_only_declared_settings` |
| Elevation of privilege | Operator trusts a plugin in process without realising what that means | `ARGUS_PLUGINS_IN_PROCESS` is opt-in per plugin; preflight warns for each one that is loaded; Settings marks it **in process**; even then its requests keep to its manifest | `test_preflight_names_plugins_trusted_in_process` |
| Elevation of privilege | A plugin's health check (which runs on a schedule, unattended) escapes its manifest | Health checks use the same `guard_for` wrapper as scans | `test_a_plugins_health_check_keeps_to_its_manifest`, `test_plugins_with_a_probe_join_the_daily_checks` |
| Information disclosure | Keys leak into recordings a plugin author commits | Recordings keep the request without secret query parameters (unchanged from 1.196.0) and never store request headers | `test_record_then_replay_offline` |

## Residual risk

- **The filesystem is not isolated.** A sandboxed plugin can read files the Argus user can read: an SQLite database,
  a local evidence folder, a `.env` file. Production deployments use PostgreSQL and object storage, whose
  credentials the plugin does not receive; keep secrets out of readable files. A Landlock or mount-namespace
  filesystem policy is future work.
- **Signals.** A plugin runs as the same user as Argus and can signal its processes (for example, kill the server).
  That is a denial of service, not a disclosure; a PID namespace is future work. Restart policies (Kubernetes,
  systemd, Compose) bring the server back.
- **Without a network namespace** (`prefer` on a host that has none) a plugin's own sockets are not blocked. Only
  requests made through Argus are checked. The preflight check says so; `require` closes the gap by refusing to run.
- **A plugin is still code you run.** The sandbox limits the damage a plugin can do; it doesn't make a malicious
  plugin's findings trustworthy. Allowlist only plugins whose source you can see and whose author you trust; the
  `personal_data` flag is the author's claim, not a check.
- **The manifest's hosts are trusted as declared.** A plugin declaring `*.example.com` may contact any subdomain
  the owner of `example.com` sets up. Review the hosts before allowlisting.
- **`<target>` lets active collectors contact the scanned entity's host**, which is what scope rules for active
  scans already govern (passive-only engagements skip active collectors, unchanged).
