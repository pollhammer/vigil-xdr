# Vigilyn XDR · Self-hosted

Vigilyn XDR 0.9 ist ein defensiver XDR-Forschungsprototyp mit Dashboard, zonenbezogenen Rollen und Agent-Verwaltung. Die gehostete Site ist eine Vorschau; dieses Repository enthält den echten Controller zum Selbstbetrieb im autorisierten Testnetz. Die vollständige Funktions- und Sicherheitsdokumentation steht in [endpoint-kit/README.md](endpoint-kit/README.md).

## Debian-Server installieren

Voraussetzungen:

- Debian mit laufendem systemd, Administrationszugriff und vertrauenswürdigen konfigurierten Debian-APT-Quellen.
- Python 3.10+ **mit OpenSSL 3.5+** und OpenSSL-CLI 3.5+. Der Installer installiert die verfügbaren Debian-Pakete und prüft diese Mindestversion. Ist die Laufzeit in deiner Debian-Version nicht verfügbar, bricht er ab; kein automatischer Wechsel auf fremde Paketquellen oder schwächere TLS-Verfahren.
- DNS-Name bzw. feste IPv4-Adresse, die der Server und alle vorgesehenen Testclients erreichen können.
- Zugriff auf GitHub für Updates. Bei privatem Repository einen vom Betreiber eingerichteten, lesenden Deploy-Key oder geeigneten Credential-Helper verwenden. Niemals Token in URLs, Skripte oder Installer schreiben. SSH-Schlüssel und GitHub-Host-Key aus vertrauenswürdiger Quelle prüfen; SSH-Hostprüfung nicht deaktivieren.

Aus einem vertrauenswürdigen GitHub-Checkout des Branches `main` (oder aus dem vollständigen Projektarchiv):

```bash
sudo bash install.sh --host xdr.firma.example --bind 0.0.0.0
```

Der Servername muss ersetzt werden. `--bind` ist standardmäßig 127.0.0.1 (nur lokal); 0.0.0.0 ist eine **bewusste** Bindung an alle IPv4-Schnittstellen. Firewall-Regeln und Netzwerk-Freigaben werden nicht automatisch verändert. Ausschließlich ein isoliertes, autorisiertes Netz verwenden. Kein öffentlich erreichbares Deployment.

Der Installer installiert die fehlenden Abhängigkeiten über APT, erzeugt ein dediziertes Dienstkonto, private Zertifizierungsstellen, Serverzertifikate und einen zufälligen Bootstrap-Token. Die Dashboard-URL ist `https://<servername>:8443`; die Client-Verbindung verwendet Port 8444. Der Dienst startet automatisch beim Boot. Der HTTPS-Starttest prüft beide Endpunkte mit Hostnamen- und Zertifikatsprüfung. Agentenverbindungen nutzen ML-DSA-65 und hybriden X25519MLKEM768-Schlüsselwechsel; das Dashboard nutzt ein separates ECDSA-Zertifikat. Kein stiller klassischer Fallback.

Das öffentliche CA-Zertifikat für vertrauenswürdige Browser ist `/etc/vigilyn-xdr/pki/dashboard-ca.pem`. Nur dieses Zertifikat (nicht den privaten Schlüssel) über einen vertrauenswürdigen Kanal importieren. Der Browser muss die konfigurierte hybride TLS-Gruppe unterstützen. Erst dann das Dashboard öffnen.

Erstanmeldung: `sudo cat /etc/vigilyn-xdr/controller.json` zeigt den vertraulichen Bootstrap-Token. Im Dashboard damit das persönliche globale Admin-Konto mit starkem Kennwort einrichten. Nicht mit Kunden oder Agents teilen. Private CA-Schlüssel nach Ausstellung kontrolliert offline und gesichert aufbewahren. Zertifikatsrotation muss separat erfolgen (Leaf-Zertifikate 365 Tage).

**GitHub-Quelle:** Der Installer übernimmt bei einem Git-Checkout dessen Origin, wenn zulässig. Alternativ ausdrücklich `--repo https://github.com/EIGENTUEMER/vigilyn-xdr.git` bzw. `--repo git@github.com:EIGENTUEMER/vigilyn-xdr.git` angeben. Ohne Repo bleibt das Archiv lokal installierbar, das kombinierte Update bricht jedoch ab, bis ein vertrauenswürdiges Repository zugänglich und in `/etc/vigilyn-xdr/repository` (root:root, 0600, eine URL ohne Token) hinterlegt ist. Vor der ersten Aktualisierung Quelle und Projektinhalt kontrollieren. Private Repositorys benötigen auch aus dem Root-Kontext lesenden Zugriff.

## Updates

```bash
sudo update
```

Der Befehl ist ein Alias als Symlink auf `/usr/local/sbin/vigilyn-update`. Wenn ein gleichnamiger Pfad bereits existiert, wird er nicht überschrieben; dann ausschließlich `sudo vigilyn-update` verwenden. Beide setzen lokale Administratorrechte voraus.

1. Prüft den konfigurierten GitHub-Branch main, verweigert Rücksprünge und nicht fortlaufende Git-Historien ab der ersten Git-basierten Installation.
2. Zeigt das Wartungsfenster an, aktualisiert Debian aus dessen APT-Quellen (kein Release-Wechsel, kein automatisches Entfernen von Paketen beim Upgrade).
3. Legt vor einem App-Wechsel ein geschütztes Backup von Konfiguration und SQLite-Datenbank samt ggf. vorhandenen Journaldateien an.
4. Wechselt atomar auf die geprüfte neue Programmversion, startet den Dienst neu und prüft Dashboard und Agent-TLS.
5. Bei fehlgeschlagenem Start: alte Programmversion und Datenbank-Snapshot wiederherstellen und Start erneut prüfen. Debian-Paketupdates bleiben bestehen. Während des Prüfzeitraums eingegangene Ereignisse können beim Rollback verloren gehen.
6. Bereinigt den APT-Cache. Verwaiste Pakete werden standardmäßig **nur angezeigt**. Datenbank, Auditdaten, Zertifikate, Quarantäneordner und Backups werden nicht automatisch gelöscht. Neustartbedarf wird angezeigt; das System wird niemals eigenständig neu gestartet.

```bash
sudo update --yes                 # Wartungsfenster ausdrücklich bestätigt
sudo update --autoremove          # Pakete erst nach angezeigter Vorschau bestätigen
sudo update --host-only           # Debian und Cache, ohne GitHub-Verbindung
sudo vigilyn-update --help
```

`--yes --autoremove` gestattet auch das Entfernen verwaister Pakete ohne zweite Rückfrage. Paket- bzw. Konfigurationskonflikte können dennoch Eingaben erfordern. APT kann während des Upgrades weitere Dienste neu starten. Halte einen Wartungszugang und geprüfte externe Backups bereit.

Die Release-Quelle ist ein vom Administrator gewähltes GitHub-Repository, nicht ein beliebiger Download. Git/HTTPS bzw. SSH und Fast-Forward-Prüfung sichern Transport und Historie, **keine unabhängige Herausgebersignatur**. Nur vertrauenswürdigen Code aus einem geschützten Branch installieren. Eine für produktive Kunden erforderliche signierte Release-Pipeline, Schlüsselrotation und unabhängige Prüfung sind noch nicht vorhanden. Der Root-Updater, systemd-Unit und Healthcheck werden bewusst nicht durch GitHub-Code automatisch ersetzt; Änderungen an den Deployment-Werkzeugen müssen nach manueller Prüfung separat administriert werden.

## Verwaltung und Dateien

| Pfad | Inhalt |
|---|---|
| /opt/vigilyn-xdr/current | aktiver Release (Symlink auf unveränderliche root-eigene App-Dateien) |
| /opt/vigilyn-xdr/releases | aktuell und vorherige Releases |
| /etc/vigilyn-xdr | Konfiguration, PKI, GitHub-Quelle (geschützt) |
| /var/lib/vigilyn-xdr | persistente SQLite-Datenbank des Controllers |
| /var/backups/vigilyn-xdr | root-exklusive Backups, nicht automatisch löschen |
| /usr/local/sbin/vigilyn-update | root-eigener Update-Befehl |

```bash
sudo systemctl status vigilyn-xdr
sudo journalctl -u vigilyn-xdr -n 100
sudo systemctl restart vigilyn-xdr
```

Bei einer abgebrochenen Erstinstallation vorhandene Konfiguration nicht überschreiben. Dienstjournal prüfen und den Zustand gezielt administrativ reparieren; nicht erneut blind installieren. CA-Schlüssel und Backups benötigen gesonderte Offline-Sicherung und Aufbewahrungsregeln. Bestehende manuelle Controller-Installationen werden nicht automatisch migriert; Datenbank, Config und PKI müssen nach Backup im Wartungsfenster kontrolliert übernommen werden.

## Agenten und Entwicklungsstatus

Windows, Ubuntu/Debian und macOS: Installer-Prototypen; Android: Buildprojekt, kein fertig signiertes APK. Agenten/Server auf denselben kompatiblen Versionsstand bringen. Der Host-Updater aktualisiert **ausschließlich** den Debian-Server und den Controller inklusive bereitgestellter Agent-Paketvorlagen, nicht bereits installierte Agenten auf anderen Geräten. Remote-Wipe-Freigabe dokumentiert Anträge, führt keine Datenlöschung durch. Agent-Quarantäne, Schutzmechanismen, Scan und Isolation haben die in der [Kit-Dokumentation](endpoint-kit/README.md) beschriebenen Laborgrenzen. Keine Zertifizierung oder Garantie vollständiger AI-Angriffserkennung.

## Tests

```bash
bash -n install.sh
bash -n update.sh
bash -n deploy/common.sh
(cd endpoint-kit && python3 -m unittest discover -v)
node tests/frontend.cjs
bash tests/deployment.sh
```

Die native Debian-Installation, APT-Paketupdates, echte Rollback-Unterbrechungen und Endpoint-Systemdienste müssen auf frischen Debian-VMs und den Zielplattformen qualifiziert werden. Keine Produktivfreigabe. Für das Projekt wurde noch keine Open-Source-Lizenz festgelegt; die enthaltenen Drittkomponenten behalten ihre jeweiligen Lizenzbedingungen.
