# Vigilyn 0.20 – Dashboard und Softwareinventar

## Persönliches Dashboard

Unter **Übersicht → Dashboard anpassen** Module aus- oder abwählen, mit den Pfeiltasten in der gewünschten Reihenfolge anordnen und speichern. Die Einstellung ist serverseitig an das persönliche Benutzerkonto gebunden. Sie ist kein Zugriffsrecht. Andere Benutzer und Zonenauswahlen bleiben getrennt; die Ansicht nutzt immer die aktuelle Berechtigung und gewählte Zone. Der Demo-Modus speichert nur seine eigene persönliche Darstellungspräferenz lokal.

Die Live-Grafik aktualisiert sich bei bestehender Anmeldung automatisch alle zehn Sekunden. Sie zeigt die Mittelwerte der tatsächlich vorliegenden strikten PQ-Agentenmessungen für CPU, RAM und Speicherplatz pro Minute über 30 Minuten. Eine Minute ohne valide Messung ist eine Lücke, keine Null. Der angezeigte Stichprobenumfang bezieht sich auf den letzten gemessenen Zeitpunkt; nicht gemeldete Geräte sind nicht Teil des Mittelwerts. Ein Gerät gilt bei einer Servermeldung in den letzten 90 Sekunden als online. Das Sensorsystem und alte Agentenversionen können zu Messlücken führen. Nach Verbindungsausfall werden alte Daten nicht als live angezeigt.

**Sicherheitslage:** offene gespeicherte Serverfälle mit Risiko ab 50 (keine Labortests), Anzahl kritischer Fälle und höchster Fallrisikowert. Risikowerte sind Heuristiken, keine Wahrscheinlichkeiten und kein Beweis der Sicherheit. Browseranalyse-Module sind separat bezeichnet. Die vorhandene Geräte-Risikobewertung unter Server-Vorfälle bleibt bestehen.

## Softwareinventar (zusätzlich zu Debian-Quellpaketen)

Unter **Integrationen** je autorisiertem Gerät oder Relay eine neue Quelle **Softwareinventar** in der passenden Zone registrieren. Die Profil-Datei enthält einen kurzlebigen, nur zum Empfang von Telemetrie gültigen PQ-Token. Sie ist geschützt abzulegen. Nicht mit einem Agenten- oder Admin-Token verwechseln.

Auf dem jeweiligen Gerät mit Python 3.10+ und dem bereitgestellten Collector-Kit einen lokalen, lesenden Batch vorbereiten; ausschließlich die ausdrücklich freigegebenen Produkte werden übertragen:

| Betriebssystem | Identifikator | Beispiel |
|---|---|---|
| Ubuntu / Debian | binärer Paketname (optional Architektur) | `python3 collector.py prepare software --packages openssl dpkg > software.json` |
| Windows | exakter DisplayName im maschinenweiten Uninstall-Register | `python collector.py prepare software --packages "Example Application" > software.json` |
| macOS | exakter pkgutil-Paketbeleg | `python3 collector.py prepare software --packages com.example.pkg > software.json` |

Sendeschritt wie in [Integrationen](integrations.de.md) beschrieben mit der geschützten Profil-Datei und strikter PQ TLS. Windows liest nur DisplayName und DisplayVersion, keine Installationspfade, Benutzerprogramme oder Uninstall-Befehle. macOS-Belege sind keine vollständige Liste aktuell installierter Apps und können nach einer Deinstallation existieren. Ubuntu/Debian liest die installierte Binärpaketversion und gegebenenfalls einen **höheren** Kandidaten aus dem lokalen APT-Cache. Der Collector führt weder apt update noch andere Updates, Installationen oder Netzabfragen aus. APT-Kandidaten sind keine bestätigten Sicherheitsupdates. Windows-/macOS-Updateverfügbarkeit wird nicht ermittelt. Max. 50 explizite Produkte pro Aufruf, 200 Versionen pro Batch, 1.000 Paketgruppen pro Quelle, 300 allgemeine Softwaregruppen je Übersicht. Teilbatches ersetzen nur gemeldete Produkte, fehlende Produkte gelten nicht als deinstalliert. Älter als sieben Tage oder abgelaufene/widerrufene Quelle: veraltet.

### Geprüfte CVE-Zuordnung

Optional kann die bestehende Bedrohungsliste unter Integrationen ein zusätzliches Feld `software` mit bis zu 300 exakt geprüften Plattform-/Produkt-/Versionszuordnungen enthalten. Anhand der Versionszeichenfolge werden **keine** Versionsbereiche geraten. Beispiel mit absichtlich fiktivem Produkt und CVE:

```json
{
  "hashes": [],
  "kev": [],
  "advisories": [],
  "software": [
    {"platform":"Windows","product":"Example Application","version":"1.0","cve":"CVE-2099-12345","fixed":"2.0"}
  ]
}
```

Der Import ersetzt die gesamte Zonenliste (bestehende SHA-256-, KEV- und Debian-Advisories bei Bedarf mit übernehmen). Der optionale KEV-Automatismus lässt die Softwarezuordnungen unverändert. `fixed` darf null sein, wenn keine geprüfte korrigierte Version bekannt ist. Die aktuellen Kandidaten werden anhand der aktuell geprüften Liste bestimmt. Keine Übereinstimmung bedeutet nicht, dass die Software sicher ist. Keine allgemeine CVE-Datenbank oder automatische Betriebssystem-Patchbewertung.

## Optionaler E-Mail-Versand

Standard: deaktiviert. Vigilyn verschickt keine Rohdaten, Benutzerinformationen, Gerätebezeichnungen oder Befehle. Nur Zonen-ID und aggregierte Zahlen (24-Stunden-Befunde, aktuelle Kandidaten, KEV) werden über einen **bereits eingerichteten, vertrauenswürdigen lokalen Mail-Relay** an 127.0.0.1:25 übergeben. Die Verfügbarkeit und externe Zustellung dieses Relay liegen beim Betreiber. Kein eigenständiger Internet-SMTP-Client, keine Passwörter im Dashboard.

Der Debian-Hauptadministrator erstellt die root-eigene Konfigurationsdatei `/etc/vigilyn-xdr/notification.json` (Gruppe des Controller-Diensts `vigilyn`, Modus 0640). Beispiel – Adressen unbedingt durch eigene autorisierte Adressen ersetzen:

```json
{"sender":"vigilyn@example.org","recipients":{"root":["security@example.org"]}}
```

Zusätzliche Zonen mit ihrer tatsächlichen Zonen-ID eintragen. Im Sicherheitscenter erscheint der Konfigurationsstatus; ein berechtigter Zonenverwalter kann dann **E-Mail-Sicherheitshinweise** mit Kennwortbestätigung aktivieren. Wenn keine Hinweise vorliegen, wird keine Nachricht versendet. Eine bereits laufende lokale Übergabe kann nicht zurückgerufen werden. Der Versandstatus bedeutet nur lokale Relay-Annahme, nicht bestätigte externe Zustellung. Zur Einrichtung muss der Betreiber einen eigenen vertrauenswürdigen MTA konfigurieren; Vigilyn installiert ihn nicht automatisch. Die Mail-Konfiguration wird nicht im Git-Repository gespeichert.

## Berichte

Sicherheitscenter → **PDF / Drucken** öffnet die native Druckansicht des Browsers mit Vigilyn-Branding und den ausgewählten berechtigten Zonen. Dort als PDF speichern; das ist kein serverseitig automatisch hinterlegter PDF-Export. JSON-Export bleibt verfügbar. Die Berichtszahlen sind Retentions- und Quellen-beschränkt (keine vollständige Sicherheitsbewertung).

## Grenzen

Forschungsvorschau, keine Produktionsfreigabe. End-to-end Tests der Kunden-Mailzustellung, der externen CISA-Verbindung und vollständige native Windows/macOS/Ubuntu-Inventarisierung im jeweiligen Kundensystem bleiben erforderlich. Kein automatisches Patchen, keine Malware-Rekonstruktion, keine neuen Gerätebefehle und keine Änderung bestehender Signaturrichtlinien.
