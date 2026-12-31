# Vigil XDR · Installation & Administration

Vigil XDR 0.12 ist ein defensiver XDR-Forschungsprototyp mit Dashboard, zonenbezogenen Rollen und Agent-Verwaltung. Die gehostete Site ist eine Vorschau; dieses Repository enthält den echten Controller zum Selbstbetrieb im autorisierten Testnetz. Die vollständige Funktions- und Sicherheitsdokumentation steht in [Endpoint-Kit](../endpoint-kit/README.md).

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

Der Installer installiert die fehlenden Abhängigkeiten über APT, erzeugt ein dediziertes Dienstkonto, private Zertifizierungsstellen, Serverzertifikate und einen zufälligen Bootstrap-Token. Die Dashboard-URL ist standardmäßig `https://<servername>:8443`; die Client-Verbindung verwendet standardmäßig Port 8444. Die externen Proxy-Ports können separat vorgegeben werden. Der Dienst startet automatisch beim Boot. Der HTTPS-Starttest prüft beide Endpunkte mit Hostnamen- und Zertifikatsprüfung. Agentenverbindungen nutzen ML-DSA-65 und hybriden X25519MLKEM768-Schlüsselwechsel; das Dashboard nutzt ein separates ECDSA-Zertifikat. Kein stiller klassischer Fallback.

Das öffentliche CA-Zertifikat für vertrauenswürdige Browser ist `/etc/vigil-xdr/pki/dashboard-ca.pem`. Nur dieses Zertifikat (nicht den privaten Schlüssel) über einen vertrauenswürdigen Kanal importieren. Der Browser muss die konfigurierte hybride TLS-Gruppe unterstützen. Erst dann das Dashboard öffnen.

Erstanmeldung: `sudo cat /etc/vigil-xdr/controller.json` zeigt den vertraulichen Bootstrap-Token. Im Dashboard damit das persönliche globale Admin-Konto mit starkem Kennwort einrichten. Nicht mit Kunden oder Agents teilen. Private CA-Schlüssel nach Ausstellung kontrolliert offline und gesichert aufbewahren. Zertifikatsrotation muss separat erfolgen (Leaf-Zertifikate 365 Tage).

**GitHub-Quelle:** Der Installer übernimmt bei einem Git-Checkout dessen Origin, wenn zulässig. Alternativ ausdrücklich `--repo https://github.com/EIGENTUEMER/vigil-xdr.git` bzw. `--repo git@github.com:EIGENTUEMER/vigil-xdr.git` angeben. Ohne Repo bleibt das Archiv lokal installierbar, das kombinierte Update bricht jedoch ab, bis ein vertrauenswürdiges Repository zugänglich und in `/etc/vigil-xdr/repository` (root:root, 0600, eine URL ohne Token) hinterlegt ist. Vor der ersten Aktualisierung Quelle und Projektinhalt kontrollieren. Private Repositorys benötigen auch aus dem Root-Kontext lesenden Zugriff.

## Nginx Proxy Manager mit TCP/TLS-Passthrough

Vigil erzeugt weiterhin seine eigenen lokalen CAs und Zertifikate. NPM darf die TLS-Verbindung **nicht terminieren**. Für ein bestehendes NPM-Setup mit anderen Websites auf 443 zwei separate TCP-Streams verwenden (keinen HTTP Proxy Host für diese beiden Endpunkte):

| NPM eingehender TCP-Port (Beispiel) | Ziel im internen Netz |
| --- | --- |
| 9443 | interne Vigil-IP:8443 (Dashboard) |
| 9444 | interne Vigil-IP:8444 (PQ-Agent) |

Wähle freie externe Ports. Die NPM-Installation bzw. der Container muss diese Ports tatsächlich erreichen/weiterleiten können. DNS für den öffentlichen Vigil-Namen auf den Proxy zeigen lassen. Router/Firewall und NPM nur für autorisierte Zugriffe öffnen; die private Dashboard-CA auf autorisierten Browsern vertrauenswürdig importieren und den Agent-Vertrauensanker über die Installer verteilen. Kein Verschlüsselungs-Offload, kein Proxy-Zertifikat, kein SSL-Certificate-Replacement und keine ungeprüfte HTTP-Weiterleitung. Die im Browser sichtbare CA ist die lokale Vigil-CA, keine automatisch öffentlich vertrauenswürdige ACME/Let's-Encrypt-CA.

Beispiel (die Werte sind Platzhalter; interne IP muss am Debian-Host vorhanden sein):

```bash
sudo bash install.sh --host xdr.firma.example --bind 192.168.10.20 --public-dashboard-port 9443 --public-agent-port 9444
```

Der Server lauscht intern auf 8443/8444; Nutzer öffnen `https://xdr.firma.example:9443`. Neue Agentenpakete enthalten `https://xdr.firma.example:9444` und die Agent-CA, nicht die interne IP. Ein NPM TCP-Stream auf 443 ist nur möglich, wenn dort kein anderer Listener kollidiert; keine bestehende NPM-Portweiterleitung ändern. NPM-Streams routen grundsätzlich nach Port; geteilter Port 443 mit anderen HTTP-Proxy-Hosts erfordert eine separat geprüfte SNI/TCP-Konfiguration und ist kein Standard-HTTP-Proxy-Host.

### Einstellungen im Dashboard

Nur das persönlich angemeldete globale Administratorkonto kann unter **Einstellungen** regionale Vorgaben und Netzwerkparameter ändern. Zonenadministratoren und API-Recovery-Token dürfen das nicht.

- Deutsch (Österreich), Land AT, Zeitzone Europe/Vienna, 24-Stunden-Uhr und kurzes Datumsformat sind die Vorgaben.
- Sprachoptionen mit Flaggen: Deutsch (AT), Englisch (GB), Spanisch (ES), Französisch (FR), Türkisch (TR), Russisch (RU), Serbisch (RS, lateinische Schrift). Land, Zeitzone, Datumstil und 12-/24-Stunden-Format sind unabhängig wählbar. Persönliche Anzeigesprache kann oben auf der Loginseite und nach der Anmeldung geändert werden (Browser-Präferenz). Regionale Organisationsvorgaben sind in SQLite persistent. Navigation, Login, Einstellungen und zahlreiche zentrale UI-Labels sind übersetzt; noch nicht lokalisierte Alttexte/Backend-Meldungen verwenden ihre Originalsprache. Sicherheitslogs und Gerätedaten werden nicht übersetzt.
- Uhrzeit und Datum im Dashboard werden in der ausgewählten Zeitzone formatiert; die Systemuhr und die Betriebssystem-Netzwerkkonfiguration bleiben unberührt. Audit- und TLS-Zeitstempel sowie Ablaufzeiten berechnet der Server unverändert in UTC.
- Servername, Bind-IP und externe TCP-Ports können im Adminbereich nach Kennwortbestätigung **vorgemerkt** werden. Neue Werte sind erst nach lokaler Freigabe wirksam: Die Webanwendung besitzt absichtlich keine CA-Privatschlüssel und keine Root- oder Netzwerkkonfigurationsrechte.

Die UI zeigt den exakt passenden, validierten Befehl für den Debian-Administrator an, z. B.:

```bash
sudo vigil-configure --host xdr.neu.example --bind 192.168.10.20 --public-dashboard-port 9443 --public-agent-port 9444
```

Der lokale Helfer sichert PKI/Bind-Konfiguration, erzeugt bei Hostwechsel neue Leaf-Zertifikate unter **denselben** lokalen CAs, lässt alte Zertifikatsnamen als SAN bestehen (max. acht), startet den Dienst neu und prüft beide lokalen TLS-Endpunkte. Ein Fehler führt zu einem Rückfall auf die vorherige Konfiguration. Bei Offline-Aufbewahrung der CA-Privatschlüssel müssen diese für eine kontrollierte Neuausstellung lokal bereitgestellt werden. `sudo vigil-configure --renew` erneuert die Leaf-Zertifikate, ohne die CA oder DNS-Namen zu ändern. DNS, NPM und Firewall musst du separat konfigurieren; alte DNS-Namen und Ports weiterleiten, bis bestehende Agenten umgestellt wurden. Eine bestehende Agenten-Konfiguration ändert ihre Ziel-URL nicht von selbst.

**Upgrade von 0.9:** `sudo update` aktualisiert den Controller und das Dashboard auf die aktuelle Version. Die root-eigenen Deployment-Helfer sind bewusst von automatischen App-Updates getrennt. Nach Prüfung des aktualisierten Repositorys einmalig den neuen lokalen Netzwerk-Helfer installieren:

```bash
# Im überprüften Git-Checkout von Vigil – nicht aus einem unbekannten Download
sudo install -o root -g root -m 0644 deploy/reconfigure.py /opt/vigil-xdr/deploy/reconfigure.py
sudo install -o root -g root -m 0755 deploy/vigil-configure /usr/local/sbin/vigil-configure
```

Bei einer Neuinstallation übernimmt install.sh diese beiden Schritte. Die bestehende Datenbank, Geräte-IDs und CAs werden unverändert übernommen. Vor Änderungen einen kontrollierten Wartungszugang und Backup sicherstellen.

## Verbindungsdiagnose (ab 0.11)

Unter **Einstellungen → Verbindungsdiagnose** als persönlich angemeldeter globaler Administrator auf **Verbindung prüfen** klicken. Die Prüfung verwendet ausschließlich den aktiven, serverseitig konfigurierten Namen, die Bind-IP sowie die internen und externen Ports. Eingabefelder für fremde Ziele gibt es nicht. Ein vorgemerkter, noch nicht aktivierter Servername wird nicht geprüft.

- **TLS-Richtlinie:** Die beim Start verifizierte, strikte Hybrid-Gruppenrichtlinie X25519MLKEM768.
- **Lokal:** TCP-Verbindung, Zertifikatskette, Hostname, Übereinstimmung mit dem lokal ausgestellten Serverzertifikat, Ablaufdatum, TLS 1.3 und die feste Controller-Health-Route. Agent-Port und Dashboard-Port müssen die erwartete unterschiedliche Antwort liefern.
- **DNS und Proxy:** DNS-Auflösung vom Vigil-Server aus, danach dieselben Prüfungen über die aktiven externen Ports (bis zu zwei aufgelöste Adressen). Fehler bei der Namensauflösung überspringen die Proxy-Prüfungen; zusätzliche DNS-Adressen werden nicht vollständig geprüft.
- **Post-Quantum:** Ein erfolgreicher Handshake mit der strikten Client-Richtlinie bestätigt die Hybrid-Kompatibilität. Auf dem Agent-Port folgt ein Negativtest mit rein klassischem X25519: Nur ein entsprechender TLS-Handshake-Fehler gilt als Ablehnung. Ein Timeout ist nicht eindeutig. Der Test misst die TLS-Policy und keine Zertifizierung der gesamten Sicherheit.
- **Geräte:** Zahl registrierter Geräte, Kontakte innerhalb der letzten 90 Sekunden und frische PQ-Agent-Diagnosen beim Prüfstart. Kein aktiver Zugriff auf Clients.

**Wichtig:** Die Proxy-Prüfung ist eine Sicht aus dem Servernetz. Sie beweist nicht unabhängigen Zugriff aus dem Internet. Split-DNS, fehlendes NAT-Loopback oder andere Routingregeln können zu Abweichungen führen. Für eine echte Gegenprobe von einem weiteren autorisierten Netz die Dashboard-URL und einen autorisierten Agenten testen. In einem Forschungsprototyp keine öffentliche Exponierung; VPN oder abgeschotteten Zugang bevorzugen.

Ergebnisse werden schrittweise angezeigt und bis zur nächsten Prüfung oder zum Controller-Neustart im Arbeitsspeicher gehalten. Die Prüfung ist lesend, ändert keine Netzwerkregeln oder Zertifikate, überträgt keine Credentials und ist auf eine parallele Ausführung mit 30 Sekunden Mindestintervall beschränkt. Start wird im Audit protokolliert. Eine rein lokale HTTP-Demo hat keine Live-Diagnose. Hinweise auf Zertifikatslaufzeit unter 30 Tagen sind Warnungen, keine automatischen Erneuerungen.

## Automatische Serverüberwachung (ab 0.12)

Unter **Einstellungen → Serverüberwachung** werden auf einem installierten PQ-Controller standardmäßig alle 5 Minuten die aktiven lokalen und externen Endpunkte geprüft. Die Prüfung startet auch ohne angemeldeten Administrator. Der globale Administrator kann sie pausieren und das Intervall auf 5, 15, 30 oder 60 Minuten einstellen. Manuelle und automatische Diagnose teilen sich denselben Worker; eine manuelle Prüfung verschiebt die nächste automatische Prüfung.

Die öffentlichen Leaf- und CA-Zertifikate beider Endpunkte werden zusätzlich lokal auf Restlaufzeit geprüft, selbst wenn TLS oder DNS nicht erreichbar sind. Weniger als 30 Tage Restlaufzeit: Warnung; abgelaufen: Fehler. Der Controller erneuert keine Zertifikate ohne lokalen administrativen Vorgang.

Warnungen werden pro Prüfpunkt in SQLite gespeichert, bei Wiederholung aktualisiert und erst bei positiver Gegenprüfung als behoben markiert. Übersprungene Prüfungen sind keine Entwarnung. Der globale Administrator sieht aktive Warnungen in der Kopfzeile und den Einstellungen; Zonenbenutzer sehen keine globalen Gesundheitsdaten. Öffnen/Beheben und Konfigurationsänderungen sind im Audit sichtbar. Es gibt noch keinen externen Benachrichtigungskanal; ist der Controller komplett ausgefallen, kann er sich nicht selbst melden. Externen Uptime-Monitor für diesen Fall separat betreiben.

## Android-Test-APK

[GitHub Actions – Vigil Android test APK](https://github.com/pollhammer/vigil-xdr/actions/workflows/android-apk.yml) baut das Android-Projekt bei Änderungen an der Version oder Android-Quelle und überprüft APK-Signatur und Prüfsumme. Die ZIP-Artefaktdatei enthält das installierbare, debug-signierte Test-APK, SHA256SUMS und Signaturinformationen. Ein erfolgreicher Build muss vor Download vorliegen.

**Keine PQ-Kompatibilität:** Der strikte PQ-Controller verweigert weiterhin Android-Registrierung. Das generische Test-APK nimmt ausschließlich für einen isolierten HTTPS-Kompatibilitäts-Controller ein separates Registrierungsprofil an. Das Profil enthält den vertraulichen Einmal-Code und bei eigener CA nur deren öffentlichen Teil. Kein unsicherer Fallback und keine neue klassische Schnittstelle. Android-Keystore schützt gespeicherte Agent-Zugangsdaten; der Agent sendet nur einen Vordergrund-Heartbeat. Debug-Signatur kann zwischen Builds wechseln, weshalb für stabile Updates ein eigener geschützter Release-Schlüssel erforderlich ist. Noch keine Produktivfreigabe. Details: [Android-Anleitung](../installer-src/android/README.md).

## Updates

```bash
sudo update
```

Der Befehl ist ein Alias als Symlink auf `/usr/local/sbin/vigil-update`. Wenn ein gleichnamiger Pfad bereits existiert, wird er nicht überschrieben; dann ausschließlich `sudo vigil-update` verwenden. Beide setzen lokale Administratorrechte voraus.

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
sudo vigil-update --help
```

`--yes --autoremove` gestattet auch das Entfernen verwaister Pakete ohne zweite Rückfrage. Paket- bzw. Konfigurationskonflikte können dennoch Eingaben erfordern. APT kann während des Upgrades weitere Dienste neu starten. Halte einen Wartungszugang und geprüfte externe Backups bereit.

Die Release-Quelle ist ein vom Administrator gewähltes GitHub-Repository, nicht ein beliebiger Download. Git/HTTPS bzw. SSH und Fast-Forward-Prüfung sichern Transport und Historie, **keine unabhängige Herausgebersignatur**. Nur vertrauenswürdigen Code aus einem geschützten Branch installieren. Eine für produktive Kunden erforderliche signierte Release-Pipeline, Schlüsselrotation und unabhängige Prüfung sind noch nicht vorhanden. Der Root-Updater, systemd-Unit und Healthcheck werden bewusst nicht durch GitHub-Code automatisch ersetzt; Änderungen an den Deployment-Werkzeugen müssen nach manueller Prüfung separat administriert werden.

## Verwaltung und Dateien

| Pfad | Inhalt |
|---|---|
| /opt/vigil-xdr/current | aktiver Release (Symlink auf unveränderliche root-eigene App-Dateien) |
| /opt/vigil-xdr/releases | aktuell und vorherige Releases |
| /etc/vigil-xdr | Konfiguration, PKI, GitHub-Quelle (geschützt) |
| /var/lib/vigil-xdr | persistente SQLite-Datenbank des Controllers |
| /var/backups/vigil-xdr | root-exklusive Backups, nicht automatisch löschen |
| /usr/local/sbin/vigil-update | root-eigener Update-Befehl |

```bash
sudo systemctl status vigil-xdr
sudo journalctl -u vigil-xdr -n 100
sudo systemctl restart vigil-xdr
```

Bei einer abgebrochenen Erstinstallation vorhandene Konfiguration nicht überschreiben. Dienstjournal prüfen und den Zustand gezielt administrativ reparieren; nicht erneut blind installieren. CA-Schlüssel und Backups benötigen gesonderte Offline-Sicherung und Aufbewahrungsregeln. Bestehende manuelle Controller-Installationen werden nicht automatisch migriert; Datenbank, Config und PKI müssen nach Backup im Wartungsfenster kontrolliert übernommen werden.

## Agenten und Entwicklungsstatus

Windows, Ubuntu/Debian und macOS: Installer-Prototypen; Android: debug-signiertes Test-APK über GitHub Actions nach erfolgreichem Build; kein PQ-Agent und keine Produktionssignatur. Agenten/Server auf denselben kompatiblen Versionsstand bringen. Der Host-Updater aktualisiert **ausschließlich** den Debian-Server und den Controller inklusive bereitgestellter Agent-Paketvorlagen, nicht bereits installierte Agenten auf anderen Geräten. Remote-Wipe-Freigabe dokumentiert Anträge, führt keine Datenlöschung durch. Agent-Quarantäne, Schutzmechanismen, Scan und Isolation haben die in der [Kit-Dokumentation](../endpoint-kit/README.md) beschriebenen Laborgrenzen. Keine Zertifizierung oder Garantie vollständiger AI-Angriffserkennung.

## Tests

```bash
bash -n install.sh
bash -n update.sh
bash -n deploy/common.sh
(cd endpoint-kit && python3 -m unittest discover -v)
# Verbindungsgateway, striktes TLS und Berechtigungen: test_connection_diagnostics.py
node tests/frontend.cjs
bash tests/deployment.sh
# test_settings.py prüft Region, API-Berechtigungen, vorgeschlagene Netzänderungen und CA-Kontinuität.
```

Die native Debian-Installation, APT-Paketupdates, echte Rollback-Unterbrechungen und Endpoint-Systemdienste müssen auf frischen Debian-VMs und den Zielplattformen qualifiziert werden. Keine Produktivfreigabe. Der Quellcode steht unter [Apache-2.0](../LICENSE); enthaltene Drittkomponenten behalten ihre Lizenzbedingungen.

## Agent-Updates ab 0.13.0

Der Controller-Updatebefehl aktualisiert nicht automatisch die Endgeräte. Versionsverwaltung, separates Signaturvertrauen, lokale Linux-Freigabe und Testgruppen sind in [Agent-Updates](agent-updates.de.md) beschrieben.

## Neuerungen ab 0.14.0

Nach Controller-Update sind [Verhaltensanalyse](behavior.de.md) und [Wartungsfenster](agent-updates.de.md) verfügbar. Das Android-PQ-Testprofil dient ausschließlich der TLS-Prüfung; es ermöglicht noch keine Android-Registrierung am PQ-Endpunkt.

## Neuerungen ab 0.15.0

[Server-Vorfälle, Regeln und lokale Labortests](detection.de.md) – neue Fälle entstehen aus neu empfangener PQ-Telemetrie; die Hilfswerkzeuge werden bewusst lokal gestartet.

## Neuerungen ab 0.16.0

[Sensoren und zonenbezogene Sicherheitsrichtlinien](sensors.de.md): lokale Freigabe plus wirksame Zonenrichtlinie, begrenzte kontinuierliche Überwachung.

## Neuerungen ab 0.17.0

[Lokale Risikoanalyse, Quellen-Grafik und KI-Gateway-Telemetrie](investigation.de.md).
Server aktualisieren; keine neuen Aktionen oder externen KI-Dienste aktiviert.

## Neuerungen ab 0.18.0

[Externe Sicherheitsintegrationen und lokale Bedrohungslisten](integrations.de.md).
Collector-Profile sind separat von Agenten und ausschließlich für Telemetrie gültig.

## Neuerungen ab 0.19.0

Das Sicherheitscenter, optionale KEV-Aktualisierung, Berichte und den lokalen Syslog-Receiver beschreibt [Sicherheitscenter](security-center.de.md). Bestehende Installationen behalten ihre Zonen und Daten; neue Aufgaben sind deaktiviert.

## Neuerungen ab 0.23.0

Die Vorfall-Triage bietet serverseitig zonenbegrenzte Suche, Status-/Review-Filter, Sortierung, Seiten und Kennzahlen über gespeicherte Fälle. Bestehende Daten und Berechtigungen bleiben unverändert; keine zusätzlichen automatischen Aktionen. Siehe [Vorfall-Triage](quality.de.md#vorfall-triage-023).

## Neuerungen ab 0.22.0

- Regelkatalog, nachvollziehbare zeitliche Bezüge von Befunden und dokumentierte Fallbewertungen.
- Agent-Prüfstatus aus letzter empfangener Diagnostik (keine unabhängige Attestierung).
- Prüfung unsignierter Linux-Agent-Kandidaten gegen konkrete Quellrevision und Version vor Freigabe der Signierung.

Details und Einschränkungen: [Erkennungsqualität und Release-Vorbereitung](quality.de.md).

## Neuerungen ab 0.21.0

Persönliche Dashboard-Module, Live-Monitoring, plattformübergreifende Softwarebeobachtungen und optionale lokale Mail-Weiterleitung sind in [Dashboard und Softwareinventar](dashboard.de.md) dokumentiert. Vorhandene Installationen behalten Zonen, Konten und bisherige Daten. Mail ist deaktiviert, bis sie ausdrücklich eingerichtet und aktiviert wird.

## Namenswechsel von Vigilyn zu Vigil

Neuinstallationen verwenden die neuen Dienstnamen und Pfade. Vorhandene Controller-Verzeichnisse, PKI, Datenbank und Root-Helfer werden nicht automatisch umbenannt. Nicht neu installieren oder Daten überschreiben; vor einem geprüften Update vollständige externe Sicherung und Wiederherstellung testen. Nach Update neu anmelden. Alt-Agenten und signierte Updater nicht automatisch migrieren: autorisiert aktive Isolation aufheben, Alt-Agent kontrolliert entfernen und neues Paket registrieren. Die frühere Android-App-ID wird nicht übernommen. Siehe [README](../README.md#upgrading-from-a-previous-installation).
