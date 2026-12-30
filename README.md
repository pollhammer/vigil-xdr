<div align="center">

<picture><img src="logo/logo.svg" width="900" alt="Vigilyn XDR — Extended Detection & Response"></picture>

# Vigilyn XDR <br>v0.21.0

**Self-hosted endpoint visibility, detection & controlled response**<br>
[Manuel Pollhammer](https://www.pollhammer.org)

<p>
  <picture><img src="https://img.shields.io/badge/version-0.21.0-176c65" alt="Version 0.21.0"></picture>
  <picture><img src="https://img.shields.io/badge/server-Debian-A81D33?logo=debian&logoColor=white" alt="Debian server"></picture>
  <picture><img src="https://img.shields.io/badge/TLS-hybrid%20PQ-176c65" alt="Hybrid post-quantum TLS"></picture>
  <picture><img src="https://img.shields.io/badge/hosting-self--hosted-35475b" alt="Self-hosted"></picture>
  <picture><img src="https://img.shields.io/badge/status-research%20preview-b7791f" alt="Research preview"></picture>
</p>

**[Quick start](#quick-start) · [Android test APK](https://github.com/pollhammer/vigilyn-xdr/actions/workflows/android-apk.yml) · [Agent updates](docs/agent-updates.de.md) · [Detection](docs/detection.de.md) · [Sensors](docs/sensors.de.md) · [Security center](docs/security-center.de.md) · [Dashboard & software](docs/dashboard.de.md) · [Deutsch – Installation](docs/installation.de.md) · [Features](#features) · [Changelog](CHANGELOG.md) · [Security](SECURITY.md)**

</div>

---

## What is Vigilyn XDR?

**Vigilyn XDR** is a defensive, self-hosted research platform for monitoring endpoints, investigating suspicious activity and coordinating explicitly authorized response actions. It brings a controller, device inventory, zone-based administration and endpoint telemetry together in a browser dashboard without requiring a hosted XDR subscription.

Vigilyn is designed around local deployment, transparent detection logic and control over the infrastructure. It includes correlation and risk heuristics for suspicious activity, including AI-related indicators; it is **not** a trained or independently benchmarked AI threat detection engine.

> [!IMPORTANT]
> Version 0.21.0 is a **research preview**, not a production-ready antivirus or commercial XDR replacement. Use only in an isolated, authorized test environment. Agent packages, platform integration, detection efficacy, PKI lifecycle and updates still need independent security and deployment validation.

## Features

| Area | Capability |
| :--- | :--- |
| **Detection & investigation** | Server-side persisted rule findings, limited Sigma, MITRE references, optional local YARA/file metadata utilities, reviewed behavior baselines and incident timelines |
| **Endpoint visibility** | Filterable device list, contact status, CPU, RAM, disk, process inventory and scanner availability |
| **Controlled response** | Allowlisted, authenticated commands; limited isolation, diagnostics, antivirus scan and opt-in laboratory quarantine |
| **Zones & access** | Hierarchical sites, scoped user permissions, enrollment tokens, personal accounts and audit logs |
| **Secure transport** | Separate dashboard and agent CAs; agent ML-DSA-65 certificate with TLS 1.3 and hybrid X25519MLKEM768 key exchange |
| **Connection diagnostics** | Read-only checks for DNS, TCP listeners, TLS trust, certificate expiry, proxy routing and recent agent contact |
| **Server monitoring** | Automatic checks every 5 minutes by default, persistent warnings, recovery tracking and global-admin alert badge |
| **Administration** | Dark-first responsive dashboard, regional date and time settings and seven interface languages |
| **Agent updates** | Version inventory, scoped rollouts, independently provisioned ML-DSA-65 package signatures and opt-in Linux rollback; inherited maintenance windows (preview) |
| **Self-hosting** | Debian installation script, systemd controller and guarded update workflow with backups and rollback support |

## New in v0.21.0 — Fleet visibility & longer monitoring

- Live scoped CPU, RAM and disk charts for 30 minutes, 24 hours, 7 days or 30 days, with optional single-device filtering. Retained minute measurements and hourly rollups only; no fabricated data or historical backfill.
- Optional personal dashboard modules for patch candidates, observed agent versions and the logical zone hierarchy. Counts distinguish online, registered and isolated devices; this is not physical network discovery.
- Automatic desktop inventory only when both the exact zone policy and the local allowlist are enabled. Six-hour read-only observations, signed short-lived strict-PQ leases and current-zone binding. No remote package names or installation.
- Per-zone mail thresholds for all indicators, KEV/critical server cases, or critical server cases only, still using the root-approved local relay and recipients.
- Agent inventory is not full vulnerability coverage. APT candidates are cached local data, not verified security patches. Production native integration and signing remain to be independently qualified.

[German 0.21 monitoring and inventory guide](docs/monitoring.de.md).

## v0.20.0 — Personal dashboards & software visibility

- Redesigned responsive workspace: recognizable navigation icons, grouped menus, restrained dark/light surfaces and modular dashboards.
- Personal server-persisted module selection and order for each authenticated account, including read-only zone users. Layout changes have no effect on access rights.
- Live monitoring refreshes every ten seconds using retained strict-PQ minute samples: CPU, memory, disk, coverage and current device status. Missing samples appear as gaps rather than synthetic data. Server risk indicators refer to retained non-laboratory open cases, not a fabricated universal security score.
- Opt-in read-only software collector for Windows machine-level uninstall display names and versions, macOS package receipts, and Debian/Ubuntu explicit binary packages. Local cached APT update candidates are not verified security patches. Existing Debian source-package advisory comparison remains available.
- Zone-local reviewed exact product/version/CVE matches and KEV prioritization. Optional local mail-relay handoff of aggregate security indicators to root-configured recipients; disabled by default, no externally configured SMTP credentials.
- Scoped print/PDF-friendly reports and JSON export, in all seven interface languages. Native endpoint coverage, real mail delivery, live external feed connectivity and production signing require deployment qualification.

[German dashboard, software inventory and mail setup](docs/dashboard.de.md).

## v0.19.0 — Security center & scheduled intelligence

- Scoped inventory of explicitly reported Debian source packages, most recent observed versions, advisory candidates and CISA KEV prioritization. Stale or revoked-source observations are not counted as current candidates. No match is not proof of safety.
- Opt-in per-zone KEV refresh from the fixed public CISA catalog (separate verified public-Web-PKI HTTPS client, no customer data sent, no redirects). Existing manually reviewed hash and Debian advisory lists remain intact on success and all lists remain intact on failure.
- Opt-in 6/24/168-hour zone security reports, persistent run history and dashboard notices for failed jobs and current KEV matches; no automatic device action. Zone-management rights and password reauthentication are required.
- Local RFC5424 TCP receiver in the collector, loopback-only by design; aggregates PRI metadata, never stores raw messages, and forwards via the existing strict-PQ collector profile.
- Responsive, localized security center with package/CVE search, scoped reports, and explicit data limits. At 0.19, no native Windows/macOS software inventory, full CVE database, external notifications or live CISA retrieval validation.

[German security center & syslog guide](docs/security-center.de.md).

## v0.18.0 — Security integrations and offline threat intelligence

- Independent strict-PQ collector profiles with zone-bound, expiring, revocable ingest-only tokens, bounded metadata batches, duplicate handling, no endpoint control privileges.
- Read-only local Defender event-ID collector, Linux audit and RFC5424 header adapters, structured AI gateway ingestion, SHA-256 IOC comparison and Debian source-package version comparison.
- Offline reviewed per-zone SHA-256, CISA KEV and Debian advisory lists; actual dpkg version semantics, explicit potential-vulnerability labeling. At v0.18, no network feed downloads or automatic patching.
- Responsive Integrations dashboard, source registration, token management, offline feed import, retained external findings and scoped 24-hour JSON reports. External findings are separate from automatic endpoint response.
- Native deployment and operational testing remain necessary; syslog forwarding originally required a separately configured receiver.

[German integration and threat intelligence guide](docs/integrations.de.md).

## v0.17.0 — Explainable local investigation and AI gateway telemetry

- Current device risk from retained open strict-PQ findings: 24-hour observation window, 6-hour half-life, capped cross-source bonus, explicit no-current-evidence and offline states. Zone-scoped, no lab findings, no action authorization.
- Interactive source-group graph, evidence filters, original rule/MITRE links and recommended review checks. Fresh reviewed median/MAD anomalies include numerical reference context. No causal inference or external LLM.
- Validated content-free AI gateway metadata contract via existing opt-in agent JSONL ingestion; server derives signals for reported instruction conflicts, tool permissions, DLP, knowledge integrity, quota policy and allowed external transfer. Blocked requests are not treated as actual transfers.
- Expanded synthetic and responsive browser regression coverage. Independent attack efficacy, actual provider integrations and production release signing remain pending.

[German investigation and AI gateway guide](docs/investigation.de.md).

## v0.16.0 — Opt-in endpoint sensors and zone policies

- Bounded background worker in desktop agents, approximately 30-second samples when explicitly approved locally and by the effective zone policy. Short authenticated PQ leases, restriction inheritance, revocation on policy/device-zone changes, replay rejection and explicit unavailable/limited status.
- File metadata and process-count deltas (Linux/Windows/macOS), public-address TCP connection deltas and authentication failure counts (Linux/Windows), agent integrity comparison and optional local Linux/macOS YARA for changed files. No raw file contents, names, endpoints, credentials or log text in new sensor reports.
- New responsive **Sensors & policies** dashboard with effective per-zone policy, password-confirmed administration and per-agent aggregate status. Derived defensive findings feed the persistent case engine; no new automatic response actions.
- Android opt-in local JobScheduler qualification probe, no network/registration/MDM; PQ enrollment and actual continuous Android monitoring remain outstanding.

[German sensor and policy deployment guide](docs/sensors.de.md).

## v0.15.0 — Server detection and investigation

- Server-side detection of newly received strict-PQ agent events; persistent zone-scoped cases, evidence, status, audit history, chronological visualization and links to existing authorized response actions.
- 19 original rule definitions: limited Sigma selection evaluator, reported AI policy/integrity signals, file-change and login thresholds, reviewed behavior deviations and known YARA result identifiers. MITRE ATT&CK mappings are hypotheses, not confirmed attacks.
- Optional local YARA single-file scanner and bounded directory metadata sampler with no file modification and no remote execution; explicitly launched helpers, not always-on agent sensors.
- Dedicated [detection CI](https://github.com/pollhammer/vigilyn-xdr/actions/workflows/detection-ci.yml), actual benign YARA scan, synthetic rule-contract report and responsive browser tests. No real-world detection efficacy claim.
- Signing and automatic deployment remain separately controlled; no production signing keys or new automatic response actions.

[German detection and integration guide](docs/detection.de.md).

## v0.14.0 — Behavior analytics and planned updates

- **Behavior analytics:** controller-side, per-device and per-source robust reference (median/MAD), learned only from an explicitly reviewed quiet period. PQ-authenticated resource measurements and reported AI/LLM activity, minute-level history, explanations and deduplicated deviation findings. No autonomous response based on the score.
- **Maintenance windows:** zone-specific weekly UTC windows, restrictive inheritance, explicitly scheduled test groups and fresh permission/key checks before offering updates. [German setup guide](docs/agent-updates.de.md).
- **Android research:** native ARM64 TLS-only qualification probe based on OpenSSL 3.5.10; the ordinary compatibility APK remains separate. The probe verifies the configured hybrid group and ML-DSA trust/hostname without any enrollment token or HTTP payload. Android PQ enrollment and background service are still outstanding.
- **CI:** [Android PQ probe](https://github.com/pollhammer/vigilyn-xdr/actions/workflows/android-pq-probe.yml), standard Android APK, Windows/macOS read-only platform smoke checks and unsigned Linux candidate with synthetic behavior regression report. A separate Android signed-compatibility-preview workflow is opt-in and requires its own future approved keystore.

[Behavior analytics and synthetic benchmark (German)](docs/behavior.de.md). The benchmark uses constructed holdout numbers, not actual attacks or independent detection tests. Native platform installation, mobile runtime, Windows/macOS native updates and strong tamper resistance remain unqualified.

## v0.13.0 — Controlled Linux agent updates

- Zone-scoped version inventory, dedicated update permission, explicit groups of up to 20 authorized endpoints and rollout history.
- Linux agent update packages use ML-DSA-65 signatures and SHA-256 file hashes, verified against an independently provisioned public key on the server and endpoint. Separate from transport certificates.
- Local opt-in updater: manual confirmation on the device by default, optional locally enabled timer. Atomic version switch, no remote shell, rollback after failed service start/contact. Native endpoint testing still required.
- [GitHub Actions](https://github.com/pollhammer/vigilyn-xdr/actions/workflows/agent-release.yml) builds unsigned preview candidates. Offline signing is documented; optional protected GitHub release signing requires future explicit key provisioning and approval.
- Android CI continues to produce a debug test APK. Windows and macOS report versions but do not yet have native rollout support.

[Setup, key provisioning and rollout instructions (German)](docs/agent-updates.de.md).

## v0.12.0 — Automatic server monitoring & Android APK

- **Server monitoring:** the installed PQ controller runs the same restricted connection checks automatically, even without an administrator session. Default interval: 5 minutes; available intervals 5, 15, 30 and 60 minutes. Manual checks share the same single-flight worker.
- **Certificate monitoring:** independent expiry checks for the two local server certificates and both public CA certificates, even when a listener is unreachable. Warnings below 30 days; expired certificates are errors.
- **Persistent alerts:** grouped by check, repeated observations update the existing alert instead of adding duplicates. Recovery requires a positive recheck; a skipped check does not imply recovery. The global administrator sees active alerts in the dashboard and top navigation. Alerts and history persist in SQLite. No external notifications or automated certificate changes.
- **Android CI:** GitHub Actions builds and verifies a debug-signed test APK, calculates SHA-256 and uploads an artifact in the private repository. The generic APK has no enrollment token, CA key or server configuration.

[Download the Android test APK from a successful GitHub Actions run](https://github.com/pollhammer/vigilyn-xdr/actions/workflows/android-apk.yml). The compatibility app accepts a separate JSON enrollment profile and protects its registered credential using Android Keystore.

> [!WARNING]
> The Android test APK is **not compatible with the mandatory PQ endpoint**, does not implement a background system agent, and is for isolated HTTPS compatibility testing only. No fallback or extra endpoint has been enabled in Vigilyn. CI debug signatures can change between builds; stable production signing and Android PQ transport remain outstanding.

## Connection diagnostics

A global administrator can open **Settings → Connection diagnostics** and run a read-only check of the actual configured controller.

| Check | What it verifies |
| :--- | :--- |
| Local dashboard and agent | TCP reachability, certificate chain and hostname, expected certificate and service response, TLS 1.3 |
| DNS | The server's resolver and up to two addresses used for proxy checks |
| Proxy dashboard and agent | The configured public name/ports from the Vigilyn server network |
| Hybrid TLS | Strict configured hybrid policy; explicit classical-only rejection test on agent endpoints |
| Certificate lifetime | Verified peer certificate expiration; warning below 30 days |
| Device contact | Counts of registered devices, recent contacts and fresh PQ diagnostics at check start |

Results appear incrementally with status, target, measured elapsed time and expiry where available. Checks never accept arbitrary targets and do not change configuration, issue endpoint commands or send credentials. Only the personal global administrator can start and view them; the start is audited.

> [!NOTE]
> Proxy checks run **from the Vigilyn server**, not an independent Internet probe. NAT loopback and split DNS may produce different results. Always verify access from a separate authorized network.

## Architecture

```mermaid
flowchart LR
    B[Authorized browser] --> P[Nginx Proxy Manager / TCP passthrough]
    A[Authorized endpoint agents] --> P
    P -->|Dashboard TLS · 8443| D[Dashboard and API]
    P -->|Hybrid PQ TLS · 8444| E[Agent API]
    D --> S[(Local SQLite)]
    E --> S
    subgraph V[Vigilyn XDR · Debian]
      D
      E
      S
    end
```

The proxy is optional; the dashboard and agent APIs can also be accessed directly inside an authorized test network. Vigilyn owns the certificates. No TLS termination at NPM for these routes. The dashboard uses a separate ECDSA certificate; agents use ML-DSA-65. Both require the correct trust anchor and TLS configuration. Agent identities use credentials, not client certificates.

## Supported endpoints

| Platform | Installer | Current status |
| :--- | :--- | :--- |
| Windows x64 / ARM64 | EXE | Prototype launcher and service; unsigned |
| Ubuntu / Debian | DEB | Prototype systemd agent |
| macOS Intel / Apple Silicon | ZIP + install.command | Prototype launchd agent; not notarized |
| Android | Test APK + JSON profile | CI debug-signed compatibility test; no PQ agent or system service |
 
All desktop agents require a suitable Python runtime linked against OpenSSL **3.5 or newer** for the PQ endpoint. Packages do not bundle that runtime. Platform features vary; see the [endpoint kit documentation](endpoint-kit/README.md).

## Quick start

### 1. Prepare Debian

- Debian with systemd, administrator access and trusted APT repositories.
- Python 3.10+ linked against **OpenSSL 3.5+**, and a compatible OpenSSL command-line tool. A Debian release with an older runtime is not supported by the strict installer; it stops rather than silently weakening TLS.
- An authorized, isolated network, a configured DNS name and a local bind address that exists on the server.
- Read access to this private GitHub repository. Set up a trusted read-only deploy key or credential helper, including for the root update context. Never embed credentials in URLs or scripts.

### 2. Install the controller

Clone the private repository using your configured GitHub access. Review the checked-out revision before running administrative scripts.

```bash
git clone git@github.com:pollhammer/vigilyn-xdr.git
cd vigilyn-xdr
git log -1 --oneline
```

Install it with your actual hostname and server LAN address. The following example uses two independent external TCP ports through Nginx Proxy Manager:

```bash
sudo bash install.sh \
  --host xdr.example.com \
  --bind 192.168.10.20 \
  --public-dashboard-port 9443 \
  --public-agent-port 9444
```

The installer provisions the service account, protected configuration, local CAs and server certificates, starts the controller via systemd and runs a readiness check. It does not configure your router, DNS or firewall. An installation without `--host` prompts for the server name; the default bind address is loopback `127.0.0.1`.

### 3. Configure Nginx Proxy Manager (optional)

In the authorized test network, use two **TCP Streams** and preserve TLS end to end.

| Incoming TCP port (example) | Forward host | Destination port |
| :--- | :--- | :--- |
| 9443 | Vigilyn LAN IP, e.g. 192.168.10.20 | 8443 |
| 9444 | Vigilyn LAN IP, e.g. 192.168.10.20 | 8444 |

Ensure the DNS name resolves to your proxy from the intended client networks. Expose only to authorized networks (prefer VPN / private access); do not change an existing listener on port 443. Do not configure HTTP Proxy Hosts or certificate offload for these two passthrough streams.

### 4. Set up your administrator account

Trust the public dashboard CA on the authorized admin browser using a verified local copy:

```text
/etc/vigilyn-xdr/pki/dashboard-ca.pem
```

Open `https://xdr.example.com:9443` using your chosen hostname and port. The browser must support the configured hybrid TLS group and trust the local private CA. The CA is **not** automatically trusted like a public ACME certificate.

Retrieve the confidential bootstrap token on the server, set up a personal global administrator account and keep the token protected.

```bash
sudo cat /etc/vigilyn-xdr/controller.json
```

Never share this file or copy CA private keys to clients. Use a strong password. Confirm local and proxy connectivity in **Settings → Connection diagnostics**.

### 5. Add endpoints

1. Create a zone or site.
2. Open **Devices → Add device**.
3. Choose platform, zone and device name; download the installer.
4. Install on the authorized endpoint with the required runtime and local administrator approval.
5. Check the device's last contact, TLS status and reported telemetry. Delete used installation packages and revoke unused enrollment tokens.

The controller embeds its configured agent origin and public agent CA into each package; no manual URL input is required. The installer uses a one-time enrollment token and assigns individual credentials.

### 6. Update

```bash
sudo update
```

The guarded update workflow checks the configured trusted Git branch, updates Debian packages, creates protected backups, stages the new controller, verifies startup and cleans the package cache. Orphan packages are only listed by default. Existing endpoints are **not automatically updated**. Keep recovery access and external backups available.

Older 0.9 deployments require a one-time installation of the separately reviewed root network configuration helper; see the [German administration guide](docs/installation.de.md#einstellungen-im-dashboard). Root deployment scripts are not replaced automatically by app updates.

## Project structure

| Path | Description |
| :--- | :--- |
| `dist/` | Responsive dashboard, language resources and installer templates |
| `endpoint-kit/` | Controller, agents, access control, TLS and connection diagnostics |
| `installer-src/` | Platform installer and service source files |
| `deploy/` | systemd configuration, local health check and protected reconfiguration helper |
| `install.sh` / `update.sh` | Debian deployment and maintenance |
| `tests/` | Frontend logic and deployment tests |
| `docs/` | Administration and installation guides |

## Tests

Run the test suite from a reviewed checkout in a disposable test environment with the supported runtime:

```bash
bash -n install.sh update.sh
(cd endpoint-kit && python3 -m unittest discover -v)
node tests/frontend.cjs
bash tests/deployment.sh
```

The monitoring and diagnostic tests cover persistent warnings, recovery, authorization, scheduling, certificate lifetimes and separate local TLS listeners and loopback TCP relays. The loopback relay test checks certificate trust, hybrid policy, proxy port routing and administrator authorization without contacting real external hosts. Full native Debian installation and endpoint OS qualification remain outstanding.

## Limitations & security

- Rules and risk scores are heuristic, not validated probabilities or a guarantee of threat detection.
- The demo dashboard uses simulated data. Only an installed controller receives real endpoint telemetry.
- Remote actions are platform-dependent and limited to the supported, authorized workflows; remote wipe currently records approval requests and does **not** erase devices.
- Agent integrity telemetry is not hardware-backed attestation or guaranteed tamper resistance.
- Desktop installer signing, Android PQ support, stable Android production signing, independent security audit and signed release pipeline remain outstanding.
- The dashboard uses a local private CA; post-quantum agent TLS does not establish that the entire platform is quantum-safe.
- No open-source license has been assigned by the author. Bundled third-party components retain their applicable licenses.

See [Security](SECURITY.md) and the [detailed German installation & administration guide](docs/installation.de.md) before deployment.

---

**by Manuel Pollhammer | 2026**<br>
[www.pollhammer.org](https://www.pollhammer.org) · [Repository](https://github.com/pollhammer/vigilyn-xdr) · [Changelog](CHANGELOG.md)
