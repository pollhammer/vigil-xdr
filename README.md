<div align="center">

<img src="logo/logo.svg" width="720" alt="Vigil XDR — Extended Detection & Response">

# Vigil XDR

**Self-hosted endpoint visibility, detection and controlled response**

[![Version](https://img.shields.io/badge/version-0.24.0--pre.1-176c65)](CHANGELOG.md)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)
![Debian](https://img.shields.io/badge/server-Debian-A81D33?logo=debian&logoColor=white)
![Hybrid TLS](https://img.shields.io/badge/agent-hybrid%20PQ%20TLS-176c65)
![Preview](https://img.shields.io/badge/status-research%20preview-b7791f)

[Installation](#quick-start) · [Documentation (DE)](docs/installation.de.md) · [Changelog](CHANGELOG.md) · [Releases](https://github.com/pollhammer/vigil-xdr/releases) · [Builds](https://github.com/pollhammer/vigil-xdr/actions) · [Security](SECURITY.md)

</div>

Vigil XDR brings endpoint telemetry, security investigations, hierarchical zones and explicitly authorized response workflows into a locally hosted dashboard. It combines transparent rules, reviewed behavior baselines and evidence-based prioritization, including AI gateway metadata.

> [!IMPORTANT]
> **Research preview.** Use only in an authorized test environment. Vigil is not a production-ready antivirus or independently validated XDR. The explanations are deterministic, not a generative AI model; independent platform, PKI and detection validation is still required.

## Capabilities

| Area | Capability |
| --- | --- |
| Detection | Server-side rule catalog, Sigma subset, local YARA, reviewed behavioral baselines and bounded evidence correlations |
| Investigation | Case timeline, graphical evidence links, auditable human reviews, source filters and retained rule statistics |
| Endpoint monitoring | Personal responsive dashboards, 30-day CPU/RAM/disk history, agent readiness, observed software and update candidates |
| Controlled response | Authenticated allowlisted actions, limited isolation, diagnostics and approved local scanner workflows |
| Administration | Hierarchical zones, role-based access, one-time enrollment, multilingual dark-first UI and audit trails |
| Secure transport | Separate local CAs; agent TLS 1.3 with hybrid X25519MLKEM768 and ML-DSA-65 server certificates |
| Maintenance | Debian systemd installation, guarded updates and Linux signed-candidate verification with opt-in rollouts |

**0.24.0-pre.1:** first public research preview under the new Vigil XDR name, Apache-2.0 licensing and refreshed installers.

**0.23 highlights:** scoped case triage before pagination, review-priority queue, literal device/case search, bounded sorting and retained-case counters; existing evidence, response permissions and review semantics remain unchanged.

[Detection & quality guide (DE)](docs/quality.de.md) · [Monitoring & inventory (DE)](docs/monitoring.de.md) · [Agent updates (DE)](docs/agent-updates.de.md)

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
- HTTPS access to GitHub for obtaining the reviewed public source. Never embed credentials in URLs or scripts.

### 2. Install the controller

Clone the public repository and review the pinned pre-release revision before running administrative scripts.

```bash
git clone https://github.com/pollhammer/vigil-xdr.git
cd vigil-xdr
git checkout v0.24.0-pre.1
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
| 9443 | Vigil LAN IP, e.g. 192.168.10.20 | 8443 |
| 9444 | Vigil LAN IP, e.g. 192.168.10.20 | 8444 |

Ensure the DNS name resolves to your proxy from the intended client networks. Expose only to authorized networks (prefer VPN / private access); do not change an existing listener on port 443. Do not configure HTTP Proxy Hosts or certificate offload for these two passthrough streams.

### 4. Set up your administrator account

Trust the public dashboard CA on the authorized admin browser using a verified local copy:

```text
/etc/vigil-xdr/pki/dashboard-ca.pem
```

Open `https://xdr.example.com:9443` using your chosen hostname and port. The browser must support the configured hybrid TLS group and trust the local private CA. The CA is **not** automatically trusted like a public ACME certificate.

Retrieve the confidential bootstrap token on the server, set up a personal global administrator account and keep the token protected.

```bash
sudo cat /etc/vigil-xdr/controller.json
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

## Upgrading from a previous installation

The rebrand changes default service names, paths, package identifiers and browser session cookies for fresh installations. An existing Vigilyn controller keeps its installed service account, data, PKI and root update helpers; the app update does not move those directories. Do not run the fresh installer over an existing system. Review the new release and backup database/configuration/PKI before testing the existing update workflow; sign in again after updating. A legacy archive URL and previous telemetry/header identifiers are retained for compatibility.

Existing ManPoll desktop agents and signed updater installations are not automatically migrated. Keep recovery access, release any active isolation through the authorized controller, disable and remove old agents/updaters using the reviewed platform procedure, then enroll the new package. Android has a new application ID; remove the previous app only after reviewing its local configuration. No in-place cross-brand agent migration has been qualified.

## Verification and packages

```bash
bash -n install.sh update.sh
(cd endpoint-kit && python3 -m unittest discover -v)
node tests/frontend.cjs
bash tests/deployment.sh
```

GitHub Actions builds an unsigned Linux candidate and a debug-signed Android compatibility APK, and runs browser, detection and native smoke tests. Production signing is deliberately not enabled. Download test artifacts from [Actions](https://github.com/pollhammer/vigil-xdr/actions), not unverified third-party sources.

## Security & limitations

- Heuristic priorities are not attack probabilities. A missing finding is not evidence that a device is safe.
- Correlations are time-local evidence relationships, not proven causation. Case reviews never automatically suppress a rule or trigger a response.
- Agent readiness is based on reported diagnostics, not hardware-backed attestation. Software inventory is opt-in; cached update candidates are not verified security patches.
- The dashboard uses a private CA; hybrid PQ agent TLS does not establish that the entire platform is quantum-safe.
- Remote wipe is an approval workflow only; actual device erasure requires external MDM. Full native platform certification, independent security audit and stable production signing remain outstanding.
- Vigil XDR source is available under the [Apache License 2.0](LICENSE). See [NOTICE](NOTICE) and the bundled third-party license in [installer-src](installer-src/DISTLIB-LICENSE.txt).

See [Security](SECURITY.md), [German administration guide](docs/installation.de.md) and [Changelog](CHANGELOG.md).

---

<div align="center">

**Manuel Pollhammer** · [pollhammer.org](https://www.pollhammer.org)

</div>
