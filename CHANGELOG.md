# Changelog

Versions below describe the source revision, not a production release or independent certification.

## 0.24.0-pre.1 — Vigil XDR: first public research preview

- Rename product, UI, services, installers, package names, source paths and project links to Vigil XDR.
- Apache-2.0 license, copyright notice and preserved third-party launcher license in the source and installer packages.
- Fresh installation guards for older deployments, legacy telemetry/header/archive compatibility, documented migration limits. Existing agent rollouts remain opt-in; no production signing or certification.

## 0.23.0 — Scoped case triage

- Zone-scoped, server-filtered queue over all retained cases; stable ordering and 50-row pages instead of filtering an already globally truncated list.
- Case ID and current-scope device search, status/review filters, priority and oldest/recent sort, quick filters and retained active/priority/pending/lab counts.
- Historical cases neither display nor match labels from a device's new zone. Read-only triage does not authorize actions or change risk, rules, reviews or retention.
- Responsive seven-language controls, regression checks for scope, pagination, stale review, literal search and browser interaction. Refreshed versioned installer sources and packaged assets.

## 0.22.0 — Evidence quality, scoped reviews and release preflight

- Searchable built-in detection rule catalog, normalized conditions and retained per-zone finding/case-review counts.
- Six bounded same-case temporal relationship patterns with distinct source-event evidence, explicit structured AI gateway decisions, and deterministic explanations that do not alter risk or response authority.
- Permission-checked human case verdicts with optimistic revision checks, audit entries and outdated-review indication after new findings; no automatic rule suppression.
- Read-only agent readiness based on contact, diagnostic freshness, PQ transport, version, reported service state, digest and available measurements.
- Exact-source/version/commit check on unsigned Linux candidates before CI signing. Separate protected release keys still require explicit customer approval.
- Condensed README retaining the full installation, NPM passthrough, enrollment and update steps; expanded regression tests.

## 0.21.0 — Fleet monitoring and opt-in inventory

- Scoped 30-minute/24-hour/7-day/30-day resource graphs, per-device filter, bounded hourly rollups and visible missing data.
- Personal patch, agent-version and logical zone hierarchy widgets; responsive controls and seven-language labels.
- Dual opt-in desktop software reports through authenticated PQ leases, read-only local allowlist, six-hour collection and exact zone permissions. Existing manual collectors remain supported.
- Exact-zone mail thresholds with aggregate open and critical server cases, prior recipient approval and no automated device action.
- No historical backfill, network discovery, complete vulnerability catalog, automatic patching or production signing.

## 0.20.0 — Personal dashboard and multi-platform software preview

- Modern, grouped navigation and a responsive, personally configurable dashboard; module visibility and order persist per authenticated account.
- Actual 30-minute endpoint resource history with data coverage and gaps, device status, scoped retained server incident metrics and 10-second refresh.
- Explicit allowlist inventory for Windows, macOS receipts, Ubuntu and Debian, exact reviewed product/version advisory matches and local APT upgrade candidates.
- Optional per-zone local-mail-relay notification task; only aggregate counts, root-approved recipients, not enabled by default.
- Printable scoped security reports and seven-language labels; expanded native package, asset, account-scope and browser regression checks.
- No automatic patching, universal CVE coverage, verified end-to-end mail delivery or production release signing.

## 0.19.0 — Security center and scheduled intelligence preview

- Latest observed Debian source package inventory, bounded and scoped per source; separate current candidate counts and stale status.
- Opt-in per-zone fixed CISA KEV refresh and local 24-hour report jobs, persisted schedules and history, password step-up and dashboard notices.
- Loopback-only TCP syslog receiver that aggregates header metadata and forwards through an ingest-only PQ collector profile.
- Responsive security center, seven-language labels, candidate search and report export. Expanded authorization, scheduler, real dpkg, socket and browser regression coverage.
- No automatic patching, external notification delivery, full platform inventory or production signing. Public-feed connectivity needs customer-side validation.

## 0.18.0 — Scoped security integrations and offline intelligence preview

- Separate ingest-only collector capability on strict PQ listener, hashed zone-bound tokens, expiry/rotation/revocation, bounded batches and replay handling.
- Native read-only Defender event IDs and Debian source-package inventory, local Audit and RFC5424 metadata processing, structured AI events, hash comparisons.
- Explicit reviewed zone lists for SHA-256, CISA KEV and Debian fixed versions, no external fetch; potential vulnerabilities and feed timestamps, scoped JSON reports.
- Responsive integrations dashboard and real loopback PQ/authorization tests. Manual collector setup and native production qualification still required.

## 0.17.0 — Explainable local investigation and AI gateway preview

- Zone-scoped per-device risk priorities with retention, time decay, source contribution cap, no-lab/no-current-evidence status and current-zone binding.
- Interactive evidence-source graph and filtering, numerical reviewed behavior model explanations, source-specific recommended checks; no new autonomous actions.
- Strict content-free AI observation contract, server-side allowlist, deny/flag vs. actual allowed transfer distinction; strict PQ only, no direct integration with arbitrary AI services.
- Test coverage for synthetic metadata, authorization, scoring, model context and browser interactions; native deployment and production signing still preview-only.

## 0.16.0 — Opt-in continuous endpoint sensor preview

- Six bounded metadata sensors; locally approved scope plus short authenticated strict-PQ zone policy, restrictive inheritance, stale/replay rejection, no remote paths or executable rules.
- Read-only process, file, public TCP, authentication and local integrity sampling; limited YARA scan of changed files on supported hosts. No raw paths, addresses, user names or log contents in sensor reports; no new automatic responses.
- Password-confirmed zone policy UI, per-agent aggregate statuses and case ingestion, two new heuristic burst rules; real native read-only and browser regression coverage.
- Android opt-in local JobScheduler test (own app heap and time only, no PQ registration or network). Production signing, continuous Android/MDM and native service qualification remain outstanding.

## 0.15.0 — Server detection and investigation

- Strict-PQ telemetry rules evaluated at ingest, fixed retention, per-device/per-zone cases with stable IDs, deduplication, server-receipt timeline, review status, concurrent revision checks and audit.
- Original limited Sigma selections, explicit AI gateway and scanner signals, thresholds for reported unusual rename batches and repeated login failures, targeted MITRE ATT&CK annotations.
- Optional read-only local YARA single-file utility (three original rules including harmless lab marker), bounded directory metadata rename sampler, no new automatic actions or remote execution.
- New responsive Server-Vorfälle page with graph, rule catalog, existing authorized device actions and seven-language core labels. Browser analysis remains separate.
- Dedicated CI for real benign YARA scan and synthetic rule contracts; existing unsigned candidate and gated signing unchanged. No independent detection efficacy or native service qualification.

## 0.14.0 — Reviewed behavior analytics and maintenance windows

- Bounded per-device/per-zone minute-level resource and AI activity metadata, robust frozen median/MAD profiles trained only after a personal, authorized review; structured indicator minutes excluded.
- Explanatory trends, independent source status and deduplicated findings in incident stream; no automatic response from deviation score, no self-asserted live baseline training.
- One-time planned rollouts up to seven days ahead, weekly UTC maintenance restrictions inherited from ancestors, fresh grant and signing-key checks.
- Native Android ARM64 TLS-only probe, pinned OpenSSL 3.5.10, strict hybrid and certificate/hostname checks; separate debug APK workflow and token-free profile. Android enrollment/background monitoring still outstanding.
- Dedicated gated Android compatibility signing workflow and Windows/macOS read-only smoke CI. No native desktop remote update execution or production signing.
- Synthetic numeric benchmark report (not real-world attack detection), expanded authorization, policy and regression tests.

## 0.13.0 — Controlled agent updates (preview)

- Zone-scoped endpoint version inventory and distinct update permission, password-confirmed rollout to up to 20 explicitly chosen devices.
- Independently provisioned ML-DSA-65 signing trust and SHA-256 validation at the controller and Linux endpoint; unsigned/downgrade packages rejected.
- Local manual/automatic opt-in updater, atomic switch, heartbeat-based rollback and recovery journal. Native Linux deployment qualification outstanding.
- GitHub Actions unsigned candidate, optional separately approved signing and prerelease; offline key generation and signing documented.
- Android test APK version 0.13.0, still debug HTTPS compatibility only, no PQ background agent. Windows/macOS update execution outstanding.

## 0.12.0 — Automatic server monitoring and Android CI

- Scheduled, read-only controller diagnostics by default every five minutes; configurable by the personal global administrator.
- Persistent, deduplicated health warnings and recovery tracking, separate certificate/CA expiry checks, dashboard badge and audit trail.
- Skipped or missing checks never close a warning. Manual diagnostics also update alert state.
- Android CI builds a credential-free test APK, checks its debug signature, creates SHA-256 and uploads a private Actions artifact.
- Android compatibility app supports JSON enrollment profiles, custom public CA trust with hostname verification, and Android Keystore credential storage.
- Android remains a foreground HTTPS compatibility client, **not** a PQ agent or production-signed release. Strict server TLS and Android PQ enrollment restrictions remain unchanged.

## 0.11.0 — Connection diagnostics

- Added global-admin-only connection diagnostics: active local and advertised TCP endpoints, DNS, TLS trust and hostname, certificate identity, expiry and fixed health routes.
- Added strict hybrid TLS compatibility and classical-only rejection checks on agent endpoints; ambiguous failures are reported separately.
- Added an in-memory incremental diagnostic report, recent agent-contact counts, request audit and single-flight cooldown.
- Added the responsive diagnosis panel and translated its labels into all seven supported interface languages.
- Added loopback TLS/passthrough integration tests, permission checks, DNS failure and agent-summary tests.
- Redesigned the project README, created a dedicated wordmark, preserved detailed German administration instructions and added a security guide.

## 0.10.0 — Server configuration and localization

- Independent local and external ports for TCP/TLS passthrough.
- Region, country, time zone and display formats; default German (Austria).
- Staged hostname, bind IP and external port changes with password confirmation and local root-owned apply helper.
- Certificate re-issuance under the same CA, with previous DNS names preserved within the configured limit.
- Seven interface languages, including flag selectors; remaining legacy strings use fallback text.

## 0.9.0 — Endpoint visibility and response

- Filterable device overview, incident timeline and correlation graph.
- Agent inventory and scan controls; limited, opt-in scanner-based quarantine.
- Linux, Windows and macOS installer prototypes; Android build project.
- Debian installation and guarded update scripts; self-hosted controller with separate hybrid TLS endpoints.
- Remote wipe request/approval workflow only; no destructive execution.

See [endpoint-kit documentation](endpoint-kit/README.md) for platform limitations and compatibility.
