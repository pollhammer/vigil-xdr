Vigilyn XDR für macOS (Intel / Apple Silicon)
1. ZIP entpacken; nur auf einem autorisierten Mac verwenden.
2. Python 3.10+ systemweit installieren. Für PQ muss Python mit OpenSSL 3.5+ verbunden sein.
3. Terminal im entpackten Ordner: sh install.command. Der Administrator bestätigt die Installation.
4. Der sichtbare launchd-Systemdienst registriert sich am konfigurierten Vigilyn-Server.
5. Status: sudo launchctl print system/com.manpoll.xdr.agent. Deinstallation: sh uninstall.command.
6. Nicht notarisiert; kein signiertes .pkg. macOS-Isolation nicht implementiert.
7. ClamAV optional installieren und lokal scan_path in der geschützten Agent-Konfiguration festlegen. Der Dienst benötigt Leserechte auf den gewählten Bereich.
