# Vigilyn XDR 0.9 – Endpoint Response Kit

**Vigilyn XDR (ehemals ManPoll XDR).** Defensiver Forschungsprototyp für eigene bzw. ausdrücklich autorisierte Laborsysteme; nicht für Produktion qualifiziert. Die gehostete Site ist eine Browser-Demo. Dieses Kit enthält den tatsächlichen selbst gehosteten Kontrollserver, Agenten und Installer-Generator. Keine Admin-Geheimnisse oder private Zertifikatsschlüssel sind im Download enthalten.

## 1. Quantum-Safe-Kontrollserver einrichten

Voraussetzung: Python 3.10+ **mit OpenSSL 3.5+** und der OpenSSL-3.5+-Kommandozeile, ein autorisiertes Testnetz und eine für alle Clients erreichbare DNS-Adresse. Auf dem Kontrollserver im entpackten Kit:

```sh
python3 provision.py --enrollment-only --output config
python3 pq_provision.py --host xdr.firma.example --output pq-config
python3 controller.py --config config/controller.json --pq-dir pq-config --bind 0.0.0.0
```

Ersetze xdr.firma.example durch die reale DNS-Adresse (oder IP). Die lokalen Zertifizierungsstellen erzeugen einen **ML-DSA-65**-Agenten-Zertifikatspfad und eine unabhängige ECDSA-CA für die Browser-Oberfläche. Agentenverbindung: TLS 1.3, hybrid **X25519MLKEM768**, nur lokal erzeugter öffentlicher Vertrauensanker, vollständige Hostnamenprüfung. Der Kontrollserver testet beim Start eine positive TLS-Verbindung und verweigert eine rein klassische Schlüsselaushandlung. Kein stiller Rückfall. Die Browser-Schnittstelle nutzt ebenfalls die konfigurierte hybride Gruppe, aber das separate ECDSA-Zertifikat; der Browser benötigt daher Unterstützung für die Gruppe und muss der lokalen dashboard-ca.pem vertrauen. Agent-CA und Dashboard-CA getrennt halten. Keine private Schlüsseldatei verteilen. CA-Privatschlüssel nach Ausstellung kontrolliert offline und gesichert aufbewahren. Zertifikatsrotation, Widerruf, Hardware-Schlüssel und unabhängige PKI-Prüfung sind noch nicht automatisiert. Agenten werden mit eigenen Credentials authentifiziert, nicht mit Client-Zertifikaten (kein mTLS).

Dashboard: HTTPS-Port 8443, Agenten: HTTPS-Port 8444 auf demselben Server. Beide nur im autorisierten Netzwerk erreichbar machen. Keine Portweiterleitung ins öffentliche Internet. Agenten-URL und öffentliche Agent-CA werden im Installer automatisch eingebettet. Zertifikate laufen nach 365 Tagen ab; rechtzeitig neu ausstellen und Vertrauensanker kontrolliert verteilen.

Bei der ersten Einrichtung im Dashboard den einmaligen Admin-Schlüssel aus config/controller.json verwenden und ein persönliches Administratorkonto mit starkem Kennwort anlegen. Danach mit Namen/Kennwort anmelden. Zonen und Benutzerrechte in der Benutzerverwaltung konfigurieren. Der Admin-Schlüssel ist vertraulich, niemals in Installer übernehmen.

### Lokaler Test

Zum Test auf derselben Maschine die PKI mit `--host localhost` erzeugen und den Server mit `--pq-dir pq-config --dev-http --bind 127.0.0.1` starten. Das **Dashboard** ist dann ausschließlich lokal per HTTP erreichbar; der getrennte Agenten-Endpunkt bleibt PQ-TLS. Dieses Setup darf nicht extern freigegeben werden. Alternativ ist ein vollständig lokaler klassischer Dry Run mit `python3 provision.py` und `python3 controller.py --config config/controller.json --dev-http` möglich. Ohne --pq-dir wird keine PQ-Verschlüsselung behauptet.

## 2. Geräte hinzufügen

Im eigenen Kontrollserver: *Geräte → Gerät hinzufügen*. Betriebssystem, Zone und Gerätename wählen. Es werden nur diese Angaben benötigt. Der Server erstellt basierend auf seiner Konfiguration die Serveradresse, die öffentliche CA und einen plattformgebundenen Einmal-Code (120 Minuten). Nach Registrierung bekommt jedes Gerät seine eigene ID und sein eigenes Credential. Der Token verschwindet aus der laufenden Agent-Konfiguration. Installationsdatei vertraulich behandeln, nach Verwendung löschen, ungenutzten Token widerrufen. Auf der gehosteten Demo sind Downloads **nicht registrierbare Vorlagen** (manpoll.invalid), kein eigener Live-Server.

| Plattform | Paket | Voraussetzung und Installation |
|---|---|---|
| Windows x64/ARM64 | EXE | Unsignierter distlib-Python-Launcher, systemweit installierter Python 3.10+, Administratorbestätigung. Installiert sichtbaren Windows-Dienst ManPollXDR mit eigenem virtuellen Dienstkonto. |
| macOS Intel/Apple Silicon | Installer-ZIP | Systemweit installierter Python 3.10+, ZIP entpacken, im Ordner `sh install.command` mit lokaler Administratorbestätigung. launchd-Dienst com.manpoll.xdr.agent. Kein notarisiertes .pkg. |
| Ubuntu/Debian | DEB | Python 3.10+, systemd. `sudo apt install ./manpoll-agent-ubuntu_0.20.0_all.deb` (bzw. Debian-Paket). Dienst manpoll-agent. |
| Android | Buildprojekt | Kein fertiges APK und kein Systemdienst. Android Studio/SDK/Signierschlüssel erforderlich. Nur Vordergrund-Heartbeat im kompatiblen Modus; bei PQ-Pflicht nicht verfügbar. |

Alle Desktop-Plattformen benötigen für PQ eine Python-Laufzeit mit OpenSSL 3.5+ sowie die mitgelieferte TLS-Richtlinie. Ältere Standard-Python-Versionen vieler Distributionen unterstützen dies nicht; geeignete, vertrauenswürdige Laufzeit aus dem eigenen Softwaremanagement bereitstellen. Die Agenten melden keine erfolgreiche PQ-Verbindung, wenn die Voraussetzung fehlt. Die Installer enthalten keine Python-Laufzeit und sind noch nicht auf allen Zielsystemen nativ getestet. Installationsdateien signieren/notarisieren, bevor sie produktiv verteilt werden.

## 3. Geräteverwaltung und Virenscan

Das Gerätedetail zeigt letzten Kontakt, CPU/RAM/Datenträger-Belegung, begrenzte Prozessliste (Name, PID, CPU, RAM), Scanner-Verfügbarkeit, Verbindungsmodus und selbst gemeldeten Dienst-/Dateiintegritätszustand. Die Daten stammen aus periodischen Agent-Berichten und können verzögert oder unvollständig sein. Keine Prozess-Kommandozeilen oder Dateiinhalte werden erfasst. Der zentrale Soll-/Ist-Vergleich prüft den Hash des mitgelieferten Agent-Codes bei gleicher Versionsnummer; dies ist keine unabhängige Attestierung.

Zonenrecht **Ansehen** erlaubt die Telemetrie der eigenen sichtbaren Zonen. **Maßnahmen** ist zusätzlich erforderlich für Diagnose und Schnellscan. Alle Aktionen erhalten eine signierte, kurzlebige Anweisung, sind im Audit sichtbar und verwenden feste erlaubte Aktionen (keine beliebige Shell oder Remote-Befehlsausführung).

- Windows: Microsoft Defender Quick Scan anfordern, wenn verfügbar. Status „angefordert“ ist nicht gleich „erfolgreich abgeschlossen“; lokaler Defender/Unternehmensrichtlinie obliegt der weitere Scan.
- Linux/macOS: ClamAV muss installiert und im lokal geschützten Agent-Profil ein ausdrücklich autorisierter, lesbarer absoluter scan_path konfiguriert sein. Beschränkter Scan, kein automatisches Löschen. Keine Funde bedeutet nur keine Funde im untersuchten Umfang. Scanner läuft mit den Rechten des Dienstkontos.
- Keine vollständige Malware-Erkennung oder eingebettete AV-Engine, keine beliebige Prozessbeendigung, keine Kernel-Überwachung oder garantierte Erkennung von KI-Angriffen.

## 4. Systemdienste und Schutz

Die Desktop-Installer starten nach ausdrücklich bestätigter Installation automatisch einen sichtbaren Systemdienst. Der reguläre Agent läuft mit beschränkten Rechten. Code und TLS-Richtlinie sind für normale Benutzer nicht schreibbar, Credentials in restriktivem eigenem Zustandsverzeichnis; Dienstmanager startet nach Fehlern neu. Linux nutzt systemd-Sandbox-Härtung; macOS einen separaten launchd-Dienstbenutzer; Windows ein virtuelles Dienstkonto und ACLs. Dies schützt gegen unbeabsichtigte Änderungen und normale Benutzer, **nicht gegen Administrator/root, Kernel-Kompromittierung oder eine manipulierte Vertrauenskette**. Berechtigte lokale Administratoren können kontrolliert stoppen/deinstallieren.

- Linux: `systemctl status manpoll-agent`, `journalctl -u manpoll-agent`; `sudo apt remove manpoll-agent`; purge entfernt auch lokale Konfiguration/State.
- Windows: Dienste-Konsole oder als Administrator `sc.exe query ManPollXDR`; nach kontrolliertem Stop mit `sc.exe stop ManPollXDR` und `sc.exe delete ManPollXDR` den Code-/Datenordner nur nach Backup und bewusstem Registrierungsentzug entfernen.
- macOS: `sudo launchctl print system/com.manpoll.xdr.agent`; für Deinstallation das beiliegende uninstall.command verwenden.

## 5. Isolation, Automatik und Erkennung

Standardmäßig Monitoring/Dry Run; der unprivilegierte Dienst verändert keine Firewall. Windows/Linux haben bereits befristete manuell freigegebene Isolations-/Freigabe-Aktionen im Agent-Code. Echte Isolation ist ein separat zu qualifizierender Labormodus mit privilegierter Ausführung, fester Management-IPv4, getestetem Rückweg und expliziter lokaler enforce-Freigabe. Nicht auf produktiven oder ausschließlich remote erreichbaren Geräten aktivieren; Gefahr der Unterbrechung von Netzwerkdiensten. Die aktuellen Standarddienst-Installer gewähren diese Privilegien nicht. macOS/Android-Isolation ist nicht implementiert. Die Automatik bleibt standardmäßig deaktiviert. Sie erfordert eine ausdrückliche beidseitige Freigabe und zwei frische eindeutige Indikatoren aus lokal bereitgestellten Sicherheitslogs. Kein KI-Score allein führt zur Isolation.

Vorhandene defensive Telemetrie kann über einen lokal autorisierten JSONL-Logpfad (event_file) mit Quellen endpoint, identity, network, cloud, ai an den Controller übergeben werden. Die XDR-Ansicht kann diese Ereignisse in die bestehende Regel-/Anomalieanalyse übernehmen. Kein zertifizierter EDR-Sensor und keine verifizierte KI-Angriffserkennung.

## 6. Upgrade und Tests

Vor dem Upgrade Kontrollserver stoppen und SQLite-Datenbank sowie controller.json sichern. Die vorhandenen Zonen, Benutzer, Berechtigungen und Registrierungen bleiben erhalten. Bei Umstellung eines bereits registrierten Agenten auf PQ: neue Agent-Module und passende lokale TLS-Richtlinie aus dem Kit kontrolliert installieren, bisherigen ID-/Credential-Datensatz behalten, die Agent-Konfiguration mit der neuen origin (Port 8444), der öffentlichen agent-ca.pem und pq_required=true aktualisieren. Laufzeit prüfen; vor Umschaltung Dry Run verifizieren. Bereits registrierte Geräte nicht versehentlich duplizieren. v0.6-Login, Dark Mode, delegierte Rechte und Zonentokens bleiben erhalten.

Test-Umfang: Python-Integrationstests für Authentifizierung, Rechte, Enrollment und Diagnose; lokaler TLS-Handshake mit ML-DSA und hybridem Schlüsselwechsel, Prüftest gegen rein klassische Aushandlung; Frontend-Logik und Paketstruktur. Keine native Zielsystemqualifizierung, keine unabhängige Sicherheitszertifizierung. Für Produktion fehlen insbesondere unabhängige Sicherheitsprüfung, signierte Installer/Secure Update, MFA, skalierbare, hochverfügbare Datenhaltung, Zertifikatsrotation/-sperrung, vollständige EDR-Sensorik und Plattformintegration.


## 7. Remote-Wipe-Freigaben (v0.8)

Die neue Zonenberechtigung **Remote-Wipe** (intern wipe) ist getrennt von normalen Gegenmaßnahmen. Bestehende Benutzerfreigaben erhalten sie nicht automatisch. Der globale Administrator kann sie gezielt vergeben; delegierende Zonenadministratoren benötigen selbst das Recht in derselben Zone. Ein Antrag erfordert persönliche Sitzung, erneute Kennworteingabe, exakte Geräte-ID, Begründung und bestätigte Löschberechtigung. Standardmäßig gibt ein zweites persönliches Konto mit Remote-Wipe **und** Zonenverwaltung in derselben Zone frei. Seit v0.9 kann der Hauptadministrator unter Geräte → Wipe-Richtlinie nach erneuter Kennworteingabe Einzelbestätigung wählen. Neue Anträge werden dann unmittelbar als freigegeben dokumentiert; bestehende Anträge bleiben unverändert. Alte Admin-API-Tokens und Befehle über die Agent-Schnittstelle werden abgewiesen. Anträge sind 30 Minuten gültig, einzeln stornierbar und bei Zonenwechsel ungültig. Server prüft bei Freigabe, ob der Antragsteller noch berechtigt ist. Die Historie ist zonengebunden, das Audit speichert die Antrags-ID.

**Keine tatsächliche Löschung:** Dies ist ein Freigabe- und Dokumentationsprozess für eine spätere autorisierte MDM-Übergabe. Es existiert noch keine Anbindung an einen MDM-Anbieter und keine destruktive Agentenaktion. Selbst ein freigegebener Antrag wird nicht an den Agenten gesendet. Eine native Löschung erfordert eine verifizierte, enrollte Geräteverwaltung, passende Berechtigungen und gesonderte Produkt- und Compliance-Tests. Die gehostete Vorschau simuliert ausschließlich den Prozess.

## 8. Design und Namenswechsel

Beim Update wird der globale Standard einmalig auf Dunkel gesetzt und nicht erzwungen. Persönliche Designpräferenzen bleiben erhalten. Helles Design und Geräteeinstellung sind weiterhin im Benutzermenü verfügbar. Ein später vom Administrator gewählter Organisationsstandard bleibt gespeichert. Produktname und UI heißen Vigilyn XDR; bestehende ManPoll-Dienstnamen, Credential-Präfixe, Datenbankdateien und Paketkennungen werden absichtlich nicht umbenannt, damit vorhandene Agents und Konten kompatibel bleiben. Die vorhandenen Agenten der Version 0.7 bleiben für die bisherigen Funktionen verwendbar. Für neue Inventar-, Scanabbruch- und Quarantänefunktionen ist v0.9 erforderlich.


## 9. Geräteübersicht, Vorfallanalyse, neue Maßnahmen (v0.9)

Die Geräte sind in einer nach Name, Zone, Betriebssystem, Zustand und Scannerfund filterbaren Liste. Einzelgerät öffnen: Übersicht (Kontakt/Auslastung), System und Dienste (begrenztes Inventar), Maßnahmen, Verlauf. Desktop und Mobilansicht nutzen dieselben Berechtigungen. Der Vorfall-Dialog stellt beobachtete Risikoscores und chronologisch korrelierte Ereignisse mit Quellenfilter dar. Im echten Controller wird die ausgewählte, noch vorhandene Ereigniskette alle 10 Sekunden aktualisiert. Die Korrelation belegt keine kausale Angriffskette. Import- und Demodaten sind nicht live.

Neue Aktionen: Systeminventar mit OS/CPU-Kernen/Architektur und bis zu 80 sichtbaren Diensten; Abbruch eines laufenden ClamAV-Prozesses, Diagnose, Scan, Netzwerkisolation und manuelle Quarantäne. Die neuen Aktionen verwenden eine feste Allowlist und signierte kurzlebige Anweisungen. Es gibt keine beliebige Shell, PID- oder Dateipfadeingabe aus dem Dashboard.

### Begrenzte lokale Quarantäne (Linux/macOS, opt-in)

Die Agenten werden unverändert mit deaktivierter Quarantäne-/Auto-Freigabe ausgeliefert. Für ein ausdrücklich autorisiertes Labor kann die lokale Administration einen privaten, dem unprivilegierten ManPoll-Dienstkonto gehörenden Ordner **scan-inbox** direkt im Agent-Zustandsordner einrichten (0700 für den Zustandsordner und scan-inbox). Auf Linux ist der Zustandsordner normalerweise /var/lib/manpoll-agent, auf macOS /Library/Application Support/ManPollXDR. Nur diesen lokalen absoluten Pfad in der geschützten agent.json als scan_path setzen; Scanner ClamAV und aktuelle vertrauenswürdige Signaturen müssen lokal vorhanden sein. **remediation_allowed: true** erlaubt die gezielte, scannerbasierte Quarantäne aus genau diesem privaten Testbereich, nicht aus beliebigen Systemverzeichnissen. Keine symbolischen Links verfolgen. Root-Ausführung und andere Scanbereiche werden für die Quarantäne abgewiesen. Zunächst normalen Scan durchführen. Ein manueller Quarantäneauftrag setzt einen Agent-seitig und serverseitig maximal 15 Minuten alten bestätigten Scan-Fund voraus. Der Collector startet einen erneuten lokalen ClamAV-Scan; der Scanner verschiebt bestätigte Dateien in den privaten Quarantäneordner, nicht in den Server. Rückmeldung nennt neue Dateien, garantiert nicht alle Funde. Dateien werden nicht automatisch gelöscht. Bei Abweichungen lokal prüfen, nicht ungeprüft wiederherstellen.

Für die automatische Prüfung zusätzlich **auto_remediation_allowed: true** lokal setzen, Dienst kontrolliert neu starten und danach im Gerätemenü die automatische Prüfung/Quarantäne aktivieren. Der Controller startet etwa alle 15 Minuten einen Scan, solange Gerät erreichbar, lokale Freigabe und Controller-Freigabe bestehen und keine offene Aktion vorliegt. Nur ein frischer bestätigter Scannerfund kann einen Kontrollscan mit Quarantäne auslösen. Keine Löschung aufgrund importierter Logs, generativer KI oder eines ML-Risikowerts. Zonenwechsel deaktiviert Automatik und setzt offene Freigaben zurück.

Linux kann optional **stop_confirmed_processes: true** verwenden: Nach der bestätigten Verschiebung darf der Agent ausschließlich einen Prozess desselben unprivilegierten Dienstkontos, dessen ausführbare Datei exakt die quarantänisierte Geräte-/Inode-Identität hat, über Linux-PIDFD um sanfte Beendigung bitten. Kein beliebiges PID-Kill, keine privilegierten/systemweiten Stopps, kein garantiert erfolgreiches Beenden. Andere Plattformen verwenden weiterhin ihre eigene Scanner-/EDR-Richtlinie. Windows Defender kann über den Scannerauftrag prüfen und nach lokal eingerichteter Defender-Richtlinie selbst reagieren; Vigilyn behauptet dort keine bestätigte Quarantäne oder gezielte Prozessbeendigung. macOS hat keine native Prozessstop- oder Netzwerkisolationsintegration. Android weiterhin nur Heartbeat-Buildprojekt. Quarantäne und Stopps wurden mit Test-Dummies und Mock-Scanner geprüft; keine echte Schadsoftware ausgeführt. Vor Freigabe auf produktiven Systemen sind Betriebssystem- und Scannerintegration, Stopp-/Wiederherstellungsprozesse und unabhängige Sicherheitsprüfung erforderlich.

### Update

Kontrollserver und Agenten nach Backup aus demselben v0.9-Kit aktualisieren. Bestehende Geräte-ID, Credential und SQLite-Datenbank behalten. Agent-Code und monitor.py gemeinsam ersetzen; bestehende Service-Namen und Pfade bleiben kompatibel. Integrität wird nur zwischen gleicher Agent-/Server-Version verglichen. Eine eigentliche Remote-Wipe-Ausführung benötigt weiterhin die spätere Integration eines autorisierten MDM-Anbieters.


## Controller 0.10 · Region, Proxy und Servereinstellungen

Die Debian-Installationsdokumentation im Projekt-README beschreibt den neuen NPM-TCP/TLS-Passthrough, unabhängige externe Ports, die regionalen Einstellungen und den lokal freigegebenen Wechsel von Hostname, Bind-IP und Zertifikaten unter derselben CA. Die bisherigen Agenten der Version 0.9 bleiben kompatibel; ihre vorhandene Server-URL wird nicht automatisch umgeschrieben.

## Controller 0.11 · Verbindungsdiagnose

Die read-only Diagnose unter **Einstellungen → Verbindungsdiagnose** prüft ausschließlich die aktive Konfiguration: interne TLS-Endpunkte, DNS und bis zu zwei aufgelöste Adressen an den externen Dashboard-/Agent-Ports, Zertifikatskette und -identität, TLS 1.3, strikte Hybrid-Kompatibilität und den klassischen Negativtest am Agent-Port. Der persönlich angemeldete globale Administrator erhält die schrittweisen Ergebnisse und Kontaktzahlen. Der Start wird auditiert, ohne Credentials zu übertragen. Kein aktiver Agent-Befehl, kein frei wählbares Prüfziel, keine Änderung an PKI oder Netzwerk. Die Agenten von v0.9 bleiben unverändert kompatibel.

Eine erfolgreiche Proxy-Prüfung belegt Erreichbarkeit aus dem Servernetz, nicht aus dem Internet. Die vollständige Anleitung und Grenzen stehen in [docs/installation.de.md](../docs/installation.de.md#verbindungsdiagnose-ab-011).

Der Test `test_connection_diagnostics.py` verwendet lokale TLS-Endpunkte und TCP-Passthrough-Relays auf Loopback. Die gehostete Browser-Demo bietet keine Live-Diagnose.

## Controller 0.12 · Serverüberwachung und Android-CI

Der installierte PQ-Controller führt standardmäßig alle fünf Minuten die aktiven, fest konfigurierten Verbindungsprüfungen durch; persönlicher globaler Admin kann pausieren oder 5/15/30/60 Minuten wählen. Zusätzlich werden die vier öffentlichen Leaf-/CA-Zertifikate unabhängig vom Netz auf Ablauf geprüft. Warnungen sind je Prüfpunkt persistent, Wiederholungen werden zusammengefasst, erfolgreiche Gegenprüfung markiert die Meldung als behoben. Fehlende/übersprungene Prüfungen gelten nicht als Entwarnung. Dashboard-Badge und Audit sind globalen Administratoren vorbehalten. Keine Netzwerkänderung oder externe Benachrichtigung. Ein vollständig ausgefallener Server kann sich nicht selbst melden.

Android: [GitHub-Test-APK und Anleitung](../installer-src/android/README.md). Die CI baut ein generisches debug-signiertes APK ohne Enrollment-Code. Ein separates JSON-Profil ermöglicht ausschließlich isolierte klassische HTTPS-Kompatibilitätstests. Der PQ-Controller lehnt Android weiterhin ab. Kein Hintergrunddienst, keine Isolation, keine produktive Signatur.

## Signierte Linux-Agent-Updates (0.13.0)

Die zusätzliche lokale Freigabe, der öffentliche ML-DSA-65-Signaturschlüssel und der separate root-eigene Updater werden aus dem vollständigen, geprüften GitHub-Checkout installiert. Siehe [Agent-Update-Dokumentation](https://github.com/pollhammer/vigilyn-xdr/blob/main/docs/agent-updates.de.md). Keine Produktionsfreigabe.

## Server-Erkennungen (0.15)

Die neue Detection Engine verarbeitet frische PQ-Telemetrie und speichert Fälle serverseitig. Die optionalen Werkzeuge `yara_local.py` und `file_activity_local.py` sind nur explizit lokal gestartete Testhilfen, keine automatisch installierten Sensoren. Details: [Erkennungsleitfaden](../docs/detection.de.md).

## Kontinuierliche Sensoren (0.16)

Standardmäßig deaktivierte Vorschau, lokale `sensor_profile`-Freigabe plus PQ-Zonenrichtlinie. Keine entfernte Pfadwahl, keine lückenlose Überwachung. [Anleitung](../docs/sensors.de.md).

## Sicherheitsintegrationen (0.18)

Separate read-only Collector-Werkzeuge und lokale Feed-Normalisierung: Siehe [Integrationsleitfaden](../docs/integrations.de.md). Kein automatischer Systemdienst.

## Sicherheitscenter (0.19)

Siehe [Sicherheitscenter](../docs/security-center.de.md) für Inventar, Aufgaben, CISA-Aktualisierung und den lokalen Syslog-Receiver.

## Dashboard und Softwareinventar (0.20)

Details zu persönlichen Modulen, lokalen Software-Collectoren, Kandidatenlisten und der optionalen Mail-Weiterleitung: [Dashboard](../docs/dashboard.de.md).
