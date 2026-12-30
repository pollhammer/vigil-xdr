# Changelog

Versions below describe the source revision, not a production release or independent certification.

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
