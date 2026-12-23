# How Argus works — design notes

One note per feature or hardening pass, in the order they were built: what it does, why it was
designed that way, and how it was tested. Newest last.

| # | Note |
|---|---|
| 1 | [01 — The Engine & Reliability Layer (Plain-English Guide)](01-engine-and-reliability.md) |
| 2 | [02 — Persistence, History & Live Replay (Plain-English Guide)](02-persistence-and-history.md) |
| 3 | [03 — Securing the Platform Itself (Plain-English Guide)](03-platform-security.md) |
| 4 | [04 — Engineering Quality & Delivery (Plain-English Guide)](04-engineering-quality.md) |
| 5 | [05 — Intelligence Features (Plain-English Guide)](05-intelligence-features.md) |
| 6 | [06 — The Attack Path Engine (Argus's Signature Capability)](06-attack-path-engine.md) |
| 7 | [07 — Continuous Monitoring & Drift Detection (Plain-English Guide)](07-continuous-monitoring.md) |
| 8 | [08 — Interface Design (Plain-English Guide)](08-interface-design.md) |
| 9 | [09 — People & Software Intelligence (Plain-English Guide)](09-people-and-software-intelligence.md) |
| 10 | [10 — Deep Recon (Plain-English Guide)](10-deep-recon.md) |
| 11 | [11 — Kubernetes & PostgreSQL (Plain-English Guide)](11-kubernetes-and-postgresql.md) |
| 12 | [12 — Observability (Plain-English Guide)](12-observability.md) |
| 13 | [13 — Single Sign-On (Plain-English Guide)](13-single-sign-on.md) |
| 14 | [14 — Team Workspaces (Plain-English Guide)](14-team-workspaces.md) |
| 15 | [15 — Outbound Alerts (Plain-English Guide)](15-outbound-alerts.md) |
| 16 | [16 — Client Reports (Plain-English Guide)](16-client-reports.md) |
| 17 | [17 — Scheduled Reports (Plain-English Guide)](17-scheduled-reports.md) |
| 18 | [18 — Guided First Scan (Plain-English Guide)](18-guided-first-scan.md) |
| 19 | [19 — Brand Impersonation: Lookalike Domains (Plain-English Guide)](19-brand-impersonation.md) |
| 20 | [20 — Infrastructure Pivoting (Plain-English Guide)](20-infrastructure-pivoting.md) |
| 21 | [21 — Security Rating (Plain-English Guide and Methodology)](21-security-rating.md) |
| 22 | [22 — Supplier Risk (Plain-English Guide)](22-supplier-risk.md) |
| 23 | [23 — API & Integrations (Plain-English Guide)](23-api-and-integrations.md) |
| 24 | [24 — Breach & Dark-Web Exposure (Plain-English Guide)](24-breach-and-dark-web-exposure.md) |
| 25 | [25 — Remediation Workflow (Plain-English Guide)](25-remediation-workflow.md) |
| 26 | [26 — Executive Dashboard & Board Report (Plain-English Guide)](26-executive-dashboard.md) |
| 27 | [27 — Compliance Mapping (Plain-English Guide)](27-compliance-mapping.md) |
| 28 | [28 — Cases & Evidence Capture (Plain-English Guide)](28-cases-and-evidence.md) |
| 29 | [29 — Investigator Safety (Plain-English Guide)](29-investigator-safety.md) |
| 30 | [30 — People & Account Investigation (Plain-English Guide)](30-people-and-accounts.md) |
| 31 | [31 — Images & Documents (Plain-English Guide)](31-images-and-documents.md) |
| 32 | [32 — Timeline & Map (Plain-English Guide)](32-timeline-and-map.md) |
| 33 | [33 — Argus Accounts & Argus Personal (Plain-English Guide)](33-accounts-and-argus-personal.md) |
| 34 | [34 — Crypto Investigations (Plain-English Guide)](34-crypto-investigations.md) |
| 35 | [35 — Companies, Sanctions & Leaks, and Argus Credits (Plain-English Guide)](35-companies-sanctions-and-credits.md) |
| 36 | [36 — The AI Analyst (Plain-English Guide)](36-the-ai-analyst.md) |
| 37 | [37 — Playbooks (Plain-English Guide)](37-playbooks.md) |
| 38 | [38 — Website Crawling (Plain-English Guide)](38-website-crawling.md) |
| 39 | [39 — Phone Footprint (Plain-English Guide)](39-phone-footprint.md) |
| 40 | [40 — Network Ranges (Plain-English Guide)](40-network-ranges.md) |
| 41 | [41 — The Case Vault (Plain-English Guide)](41-case-vault.md) |
| 42 | [42 — Bigger Username Search, and Same-Person Checks (Plain-English Guide)](42-username-search.md) |
| 43 | [43 — Relationship Mapping and the Link Chart (Plain-English Guide)](43-relationship-mapping.md) |
| 44 | [44 — Person Profiles, Filled From Scans (Plain-English Guide)](44-person-profiles.md) |
| 45 | [45 — Relationships Over Time, and Exports (Plain-English Guide)](45-time-and-exports.md) |
| 46 | [46 — Payments (Plain-English Guide)](46-payments.md) |
| 47 | [47 — The Business Dashboard (Plain-English Guide)](47-business-dashboard.md) |
| 48 | [48 — Account Emails and Password Resets (Plain-English Guide)](48-account-emails.md) |
| 49 | [49 — Refunds and Disputes (Plain-English Guide)](49-refunds-and-disputes.md) |
| 50 | [50 — Team Plans (Plain-English Guide)](50-team-plans.md) |
| 51 | [51 — The Four Plans (Plain-English Guide)](51-plans.md) |
| 52 | [52 — The Owner Console (Plain-English Guide)](52-owner-console.md) |
| 53 | [53 — More Company Registers, Insolvency Notices and Court Records (Plain-English Guide)](53-registers-and-courts.md) |
| 54 | [54 — Page History and Reverse Image Search (Plain-English Guide)](54-page-history-and-images.md) |
| 55 | [55 — The Argus Desktop App (Plain-English Guide)](55-desktop-app.md) |
| 56 | [56 — Backups and Alerts (Plain-English Guide)](56-backups-and-alerts.md) |
| 57 | [57 — Legal Documents and Privacy (Plain-English Guide)](57-legal-and-privacy.md) |
| 58 | [58 — Speed and a smoother live graph](58-speed-and-smooth-graph.md) |
| 59 | [59 — The Argus Query Language and link analysis](59-query-language-and-link-analysis.md) |
| 60 | [60 — Favicon pivoting](60-favicon-pivoting.md) |
| 61 | [61 — Saved queries, hunts and query alerts](61-saved-queries-hunts-and-alerts.md) |
| 62 | [62 — Server fingerprints: JARM, HASSH and certificates](62-server-fingerprints.md) |
| 63 | [63 — Shodan pivots on demand](63-shodan-pivots.md) |
| 64 | [64 — A graph cache, and graph loading off the event loop](64-graph-cache.md) |
| 65 | [65 — Very large graphs stay fast](65-large-graphs.md) |
| 66 | [66 — The facts inside a case's scans, on its timeline](66-facts-on-the-case-timeline.md) |
| 67 | [67 — Censys searches from Argus, on the Censys Platform](67-censys-searches.md) |
| 68 | [68 — The team's tags and notes on entities](68-tags-and-notes.md) |
| 69 | [69 — Fingerprint watches](69-fingerprint-watches.md) |
| 70 | [70 — The case report, in one file](70-case-report.md) |
| 71 | [71 — Brand watch on Certificate Transparency](71-brand-watch.md) |
| 72 | [72 — Signed case reports](72-signed-case-reports.md) |
| 73 | [73 — A TAXII 2.1 threat-intelligence feed](73-taxii-feed.md) |
| 74 | [74 — Lookalike triage](74-lookalike-triage.md) |
| 75 | [75 — Takedown requests](75-takedown-requests.md) |
| 76 | [76 — Campaigns](76-campaigns.md) |
| 79 | [79 — The brand-protection report](79-brand-protection-report.md) |
| 81 | [81 — Alert workflow](81-alert-workflow.md) |
| 83 | [83 — Limits on the recent features](83-limits-on-recent-features.md) |
| 84 | [84. Watching the watchers](84-watching-the-watchers.md) |
| 85 | [85. Caching campaigns and TAXII collections](85-caching-campaigns-and-taxii.md) |
| 86 | [86. Rate limits that hold across replicas](86-rate-limits-across-replicas.md) |
| 87 | [87. Watch health: telling the team that owns the watch](87-watch-health.md) |
| 88 | [88. The Python client: cheap polling, TAXII and watch health](88-python-client-polling.md) |
| 89 | [89. API keys: expiry, allowed networks and rotation](89-api-key-policy.md) |
| 90 | [90. Two-person approval for sensitive actions](90-two-person-approval.md) |
| 91 | [91. Retention policies and legal hold](91-retention-and-legal-hold.md) |
| 92 | [92. Audit log export and streaming to a SIEM](92-audit-export-and-siem-streaming.md) |
| 93 | [93. Browser session controls and workspace network policy](93-session-controls.md) |
| 94 | [94. SCIM provisioning from the identity provider](94-scim-provisioning.md) |
| 95 | [95. Safe upgrades](95-safe-upgrades.md) |
| 96 | [96. Integrity check](96-integrity-check.md) |
| 97 | [97. Backup restore drills](97-backup-restore-drills.md) |
| 98 | [98. Supply-chain security](98-supply-chain-security.md) |
| 99 | [99. No third-party requests from the browser](99-no-third-party-requests.md) |
| 100 | [100. Per-workspace quotas](100-workspace-quotas.md) |
| 101 | [101. Known details: start from what you already know about a person](101-known-details.md) |
| 102 | [102. The People tab and the weekly watch](102-people-tab-and-watch.md) |
| 103 | [103. Researching a person from the Python client](103-people-in-the-python-client.md) |
| 104 | [104. People in the case report](104-people-in-the-case-report.md) |
| 105 | [105. From a name to the identifiers they probably use](105-guessing-identifiers.md) |
| 106 | [106. Public records, developer sites and web searches for people](106-records-and-web-search.md) |
| 107 | [107. What profiles used to say, and when people are awake](107-hidden-history.md) |
| 108 | [108. The big social networks](108-big-social-networks.md) |
| 109 | [109. Public profiles behind sign-in walls](109-profiles-behind-sign-in-walls.md) |
| 111 | [111. Learning from confirmed accounts](111-learning-from-confirmed-accounts.md) |
| 112 | [112. Deeper sources about a person](112-deeper-person-sources.md) |
| 113 | [113. A person's timeline, the people around them, and an AI dossier](113-timeline-associates-dossier.md) |
| 114 | [114. Preserving what is confirmed, and recording on what authority](114-capture-and-audit.md) |
| 115 | [115. A person's graph, and accounts that seem to share an owner](115-person-graph-and-groups.md) |
| 116 | [116. One timeline, activity patterns, and people on the map](116-one-timeline-and-the-map.md) |
| 117 | [117. Importing call records, statements, contact lists and phone extractions](117-data-imports.md) |
| 118 | [118. Closing the gaps](118-closing-the-gaps.md) |
| 119 | [119. Breach intelligence, without storing passwords](119-breach-intelligence.md) |
| 120 | [120. Hardening the untrusted-file readers](120-input-hardening.md) |
| 121 | [One box: start an investigation from a single detail](121-one-box-investigate.md) |
| 122 | [Watch a term on the dark web — selector watches](122-dark-web-selector-watches.md) |
| 123 | [Infostealer intelligence — the sites a person's logins unlock](123-infostealer-intelligence.md) |
| 124 | [Ransomware intelligence hub](124-ransomware-intel-hub.md) |
| 125 | [Correctness review: a whole-repository bug sweep](125-correctness-review.md) |
| 126 | [UI/UX pass: navigation, orientation and accessibility](126-ui-ux-pass.md) |
| 127 | [Command palette, WCAG 2.1 AA, and a navigable Settings page](127-command-palette-accessibility-settings.md) |
| 128 | [Security audit: what was tested, what was fixed](128-security-audit.md) |
| 129 | [Production readiness](129-production-readiness.md) |
| 130 | [Fewer buttons, a hidden owner console, and the demo that leaves](130-simpler-and-hidden.md) |
| 131 | [Argus accounts: password, Google or Microsoft, and an authenticator app](131-accounts-and-sign-in.md) |
| 132 | [Plans and billing: Argus as a service](132-plans-and-billing.md) |
| 133 | [A public home page, every setting in the owner console, and simpler Settings](133-home-page-and-console-settings.md) |
| 135 | [Learning from confirmed sources: jobs, schools, Claude reading an account, and what was learned](135-learning-from-confirmed-sources.md) |
| 136 | [The AI model, and what AI costs: Opus 5.5 pinned, credits, AI usage](136-ai-model-and-billing.md) |
| 137 | [A simpler left rail: six everyday pages, Settings and More](137-simpler-navigation.md) |
| 138 | [One edition: Argus is a server (the desktop app and Argus Personal are removed)](138-one-edition.md) |
| 139 | [Billing is hosted billing: the desktop account service is gone](139-hosted-billing-only.md) |
| 140 | [Customers take their data away, and close their workspace](140-export-and-close.md) |
| 141 | [VAT and sales tax with Stripe Tax](141-stripe-tax.md) |
| 142 | [Welcome and trial emails](142-customer-emails.md) |
| 143 | [The status page](143-status-page.md) |
| 144 | [Scheduled work follows the plan](144-scheduled-work-and-plans.md) |
| 145 | [Learning from the person's own accounts](145-learning-from-your-own-accounts.md) |
| 146 | [Navigation and layout](146-navigation-and-layout.md) |
| 147 | [Search dorks for a person](147-search-dorks.md) |
| 148 | [Every search engine at once](148-search-engines.md) |
| 149 | [More ways to find a person](149-more-ways-to-find-a-person.md) |
| 150 | [Searching what confirmed items show, automatically](150-automatic-pivoting.md) |
| 151 | [Domains they registered, phone numbers every way, professional registers](151-more-about-a-person.md) |
| 152 | [When accounts are active, and the same picture on two sites](152-activity-hours-and-pictures.md) |
| 153 | [Director on a date, and withdrawing older confirmations](153-director-on-a-date.md) |
| 154 | [Reading a document](154-reading-documents.md) |
| 155 | [Citation tracing](155-citation-tracing.md) |
| 156 | [Time-window search, and dates as DD/MM/YYYY](156-time-window-search.md) |
| 157 | [Challenging a finding](157-challenging-a-finding.md) |
| 158 | [A person's name in other scripts and spellings](158-name-variants.md) |
| 159 | [Checking coverage: what was searched, and the gap it leaves](159-coverage.md) |
| 160 | [Same person or a namesake? Competing identity hypotheses](160-competing-hypotheses.md) |
| 161 | [The next check, ranked by what it could resolve](161-next-checks.md) |
| 162 | [A second analyst's review, before a finding is relied on](162-second-review.md) |
| 163 | [Ready to rely on? One check before a report or closing a case](163-readiness.md) |
| 164 | [Re-checking findings: are they still what was confirmed?](164-recheck.md) |
| 165 | [Grading findings: how reliable the source, how credible the finding](165-grading.md) |
| 166 | [Leads from a profile: search for the work, not the name](166-leads.md) |
| 167 | [Is it worth it? Comparing leads from profiles with the person search](167-compare-leads.md) |
| 168 | [A profile Argus can't read: upload the copy you saved](168-saved-profile.md) |
| 169 | [Leads from research records: OpenAlex and public funders](169-research-records.md) |
| 170 | [Challenging a finding with the dates leads found](170-challenge-lead-dates.md) |
| 171 | [Re-checking what kept leads rest on](171-recheck-leads.md) |
| 172 | [Importing a person's own data export](172-data-exports.md) |
| 173 | [What has been searched, and what is missing](173-search-coverage.md) |
| 174 | [Evidence from the client](174-client-evidence.md) |
| 175 | [Wallet addresses in the person search](175-person-wallets.md) |
| 176 | [Accounts that prove they belong together](176-ownership-proofs.md) |
| 177 | [More public registers in the person search](177-more-registers.md) |
| 178 | [Likely usernames](178-likely-usernames.md) |
| 179 | [Political donations](179-political-donations.md) |
| 180 | [Patents and trademarks](180-patents-trademarks.md) |
| 181 | [Official accounts listed on Wikidata](181-wikidata-accounts.md) |
| 182 | [Code hosts beyond GitHub](182-code-hosts.md) |
| 183 | [Aircraft registered to a person](183-aircraft-registers.md) |
| 184 | [Apps a person publishes](184-app-publishers.md) |
| 185 | [Podcasts and Flickr profiles](185-podcasts-flickr.md) |
| 186 | [Commercial people data, with a recorded lawful basis](186-people-data.md) |
| 187 | [Hardening the new sources](187-source-hardening.md) |
| 188 | [Source health: noticing a source that stops working](188-source-health.md) |
| 189 | [Records that back each other up](189-record-corroboration.md) |
| 190 | [A monthly limit on People Data Labs lookups](190-people-data-limit.md) |
| 191 | [Recorded answers for sources](191-source-recordings.md) |
| 192 | [Tests that stall fail fast](192-test-time-limits.md) |
| 193 | [Monthly limits for every paid source](193-paid-source-limits.md) |
| 194 | [Failing sources are paused in scans](194-source-pausing.md) |
| 195 | [Older records count for less](195-record-age.md) |
| 196 | [Durable background jobs and worker processes](196-job-queue.md) |
| 197 | [Scans on workers, resumed after a crash](197-scans-on-workers.md) |
| 198 | [One process runs the scheduled checks](198-elected-scheduler.md) |
| 199 | [Servers tell each other at once](199-pushed-signals.md) |
| 200 | [Following one request through every server](200-tracing.md) |
| 201 | [Evidence files in object storage](201-evidence-object-storage.md) |
| 202 | [Python 3.12, the first of API v2, and benchmarks](202-python-312-api-v2-benchmarks.md) |
| 203 | [The workspace knowledge graph](203-knowledge-graph.md) |
| 204 | [Adding earlier scans to the knowledge graph, and checking it](204-knowledge-graph-backfill.md) |
| 205 | [Across cases in the knowledge graph, with need-to-know](205-knowledge-graph-across-cases.md) |
| 206 | [Matching in the knowledge graph: the same person, decided by an analyst](206-knowledge-graph-matching.md) |
| 207 | [Queries across all scans: as of a time, by source grade](207-knowledge-graph-queries.md) |
| 208 | [What's new: the knowledge graph's change feed](208-knowledge-graph-changes.md) |
| 209 | [Reading the Certificate Transparency logs ourselves](209-ct-follower.md) |
| 210 | [Our own DNS history](210-dns-history.md) |
| 211 | [The Argus Index: search every page you captured](211-argus-index.md) |
| 212 | [Four more sanctions lists: the EU, Canada, Switzerland and Australia](212-more-sanctions-lists.md) |
| 213 | [Local copies of open registers](213-register-copies.md) |
| 214 | [Places, the same in any language](214-gazetteer.md) |
| 215 | [International names: nicknames, particles and common names](215-international-names.md) |
| 216 | [Cost per search](216-cost-per-search.md) |
| 217 | [Subdomains when crt.sh is down](217-subdomains-without-crtsh.md) |
| 218 | [Scoring v2: each kind of evidence weighed by how strongly it points to one person](218-scoring-v2.md) |
| 219 | [Name rarity: how many people share a name](219-name-rarity.md) |
| 220 | [Scoring quality: precision of likely, calibration and the release gate](220-scoring-quality.md) |
| 221 | [Calibration: scores adjusted to each workspace's own decisions](221-scoring-calibration.md) |
| 222 | [Grounded writing: AI text leaves Argus only when every sentence cites the case](222-grounded-writing.md) |
| 223 | [Verifying AI drafts against their sources, and caching the case material](223-verifying-drafts.md) |
| 224 | [AI controls per workspace: opt-in, a monthly budget and approvals](224-ai-controls.md) |
| 225 | [The AI planner: next steps proposed by the AI, checked by Argus, run by an investigator](225-ai-planner.md) |
| 226 | [Translating evidence: paragraph by paragraph, every number checked](226-translation.md) |
| 227 | [Reading every document at once: Message Batches at half price](227-message-batches.md) |
| 228 | [The typed interface and the case Table](228-typed-interface-and-case-table.md) |
| 229 | [Linked case views: one selection and one filter](229-linked-case-views.md) |
| 230 | [Working together on a case: who's here, comments, @mentions and the activity feed](230-working-together-on-a-case.md) |
| 231 | [The case board: leads and tasks as cards](231-the-case-board.md) |
| 232 | [Competing hypotheses: weighing the possible answers to a question](232-competing-hypotheses.md) |
| 233 | [The report studio: writing a report from a case](233-the-report-studio.md) |
| 234 | [Languages and right to left](234-languages-and-right-to-left.md) |
| 235 | [Review: what is waiting for you, on a phone](235-review-on-a-phone.md) |
| 236 | [Need-to-know access: a lawful basis, break-glass and legal hold](236-need-to-know-access.md) |
| 237 | [Personal-data requests, records of processing and impact assessments](237-personal-data-requests.md) |
| 238 | [Customer-managed keys: field encryption with your own key service](238-customer-managed-keys.md) |
| 239 | [SAML single sign-on](239-saml-single-sign-on.md) |
| 240 | [The plugin SDK: manifests, sandbox, recorded tests and a scaffold](240-plugin-sdk.md) |
| 241 | [Elastic, and tickets that stay in step with alerts](241-elastic-and-two-way-tickets.md) |
| 242 | [MISP and OpenCTI: asking your threat-intelligence platform, and telling it](242-misp-and-opencti.md) |
| 243 | [Audit timestamps: proof the audit log wasn't rewritten, and signed release files](243-audit-timestamps-and-signed-releases.md) |
| 244 | [The API contract: retries that happen once, edits that don't collide, and a promise kept](244-api-contract.md) |
| 245 | [The TypeScript client: Argus from JavaScript, with mistakes caught before they run](245-typescript-client.md) |
| 246 | [argus-remote: Argus from a terminal, and a Python client that checks your calls](246-remote-cli.md) |
| 247 | [Getting ready for Argus 2.0: a check that knows your installation](247-upgrade-check.md) |
| 248 | [Argus 2.0: what was a preview is now how Argus works](248-argus-2.md) |
| 249 | [The clients read API v2](249-clients-on-v2.md) |
| 250 | [Only what is theirs, and only what you can act on](250-only-whats-theirs.md) |
