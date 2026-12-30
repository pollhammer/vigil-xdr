# Security

Vigilyn XDR is a defensive research preview for authorized laboratory environments. It is not currently qualified for production or public Internet deployment. Use a dedicated test network, restrict access to administrators and trusted endpoints, and preserve a separate recovery channel.

## Report security issues

Report vulnerabilities privately to the repository owner, Manuel Pollhammer, through an authorized existing contact channel. Do not post passwords, enrollment tokens, private keys, confidential telemetry, or exploit details in public issues. If your installation is affected, stop exposing the affected service and retain relevant logs for investigation.

Include the software version or commit, operating system, affected component, sanitized reproduction steps and impact assessment. No response-time commitment or independent security certification is implied.

## Deployment safeguards

- Only install reviewed source from a trusted repository and verify the configured update origin. A signed independent release pipeline is not yet available.
- Protect root-owned deployment scripts, the SQLite database, backups, controller credentials and confidential enrollment packages.
- Use individual administrator accounts, least-privilege zone permissions and strong passwords. API recovery credentials are not substitutes for personal administration.
- Keep the dashboard and agent certificate authorities separate. Distribute only the public trust anchors. Store CA signing keys in protected/offline custody and plan rotation.
- Preserve TLS through the proxy. Use authorized VPN or private network access, and do not expose this research controller to the unrestricted Internet.
- The connection diagnostic uses configured active endpoints only, has a single-flight cooldown, and does not send authorization secrets. It is not a port scanner or an independent outside-in availability monitor.
- Run response actions only on explicitly authorized lab devices. The remote-wipe workflow is non-destructive; quarantine and isolation are constrained and platform-specific.

See [installation and administration](docs/installation.de.md) and the [endpoint response kit](endpoint-kit/README.md) for detailed operating limits.
