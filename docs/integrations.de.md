# Vigilyn 0.18 – Sicherheitsintegrationen (Vorschau)

**Nur für autorisierte, isolierte Testsysteme.** Externe Quellen sind keine
verwalteten Agenten. Sie erhalten keine Remote-Befehle, keine Enrollment- oder
Benutzerrechte. Ihre Befunde stehen in **Integrationen**, getrennt von
Endpunkt-Vorfällen und deren automatischer Reaktion. Befunde sind Hinweise,
keine bestätigten Angriffe. Keine vollständige SIEM-, CVE- oder EDR-Abdeckung.

## 1. Datenquelle anlegen

1. Im Dashboard **Integrationen → Datenquelle hinzufügen** auswählen; Zone,
   Name und Typ festlegen. Persönliches Kennwort bestätigen. Zonenrecht
   `view`, `manage` und `enroll` sind nötig.
2. Collector-Profil herunterladen (nur auf einem installierten strikten
   PQ-Server). Es enthält die öffentliche Agent-CA, die bereits konfigurierte
   externe Serveradresse und einen eigenen 30 Tage gültigen Token.
   Die Profil-Datei **enthält ein Geheimnis**. Nicht ins Repository,
   keine Zwischenablage-/E-Mail-Freigabe an Unberechtigte. Auf Linux
   nur mit Zugriff für den berechtigten Benutzer (Modus 0600) speichern.
   Auf Windows über restriktive ACL schützen.
3. Das Repository bzw. Agent-Kit auf dem autorisierten Collector bereitstellen.
   `collector.py`, `ai_telemetry.py`, `pq_tls.py` und `pq-openssl.cnf`
   müssen im selben Verzeichnis liegen. Der Collector ist ein separat
   gestartetes Werkzeug, kein zusätzlich installierter Systemdienst.
4. Metadaten-Batch lokal erzeugen, prüfen und mit dem Profil senden.
   Python muss gegen OpenSSL 3.5+ gebaut sein. Der PQ-Konfigurationspfad
   muss beim Prozessstart geladen sein. Auf nicht qualifizierten
   Plattformen den Batch geschützt zu einem eigenen PQ-fähigen
   Collector übertragen; keine unsichere TLS-Ausweichverbindung.

Beispiel für einen Debian-Collector im Repository:

```bash
cd endpoint-kit
umask 077
export OPENSSL_CONF="$PWD/pq-openssl.cnf"
python3 collector.py send --profile /geschuetzt/collector.json --batch /geschuetzt/batch.json
```

Der Server akzeptiert ausschließlich den separaten strikten PQ-Agent-Port
(`/api/collector/ingest`); keine Weiterleitungen, kein Proxy-Fallback.
Der Collector prüft die konfigurierte CA und den Hostnamen. Nginx
Proxy Manager bleibt bei TCP/TLS-Passthrough. Der Token ist fest einer
Zone und Quellart zugeordnet und serverseitig nur als SHA-256-Digest
gespeichert. Token erneuern oder widerrufen im Dashboard; alte Tokens
sind danach unbrauchbar. Keine automatische Übernahme in die Remote-
Reaktionslogik. Eine kompromittierte Quelle kann falsche Beobachtungen
melden; PQ authentifiziert den Transport, nicht die Wahrheit einer Meldung.

## 2. Unterstützte Quellen

Alle Sammler geben nur begrenzte Metadaten aus. Keine Passwörter,
Dateipfade, Benutzer- oder Hostnamen aus Logs, Promptinhalte oder
vollständigen Syslog-Nachrichten werden exportiert. Die Profile, Batches
und ursprünglichen Logs müssen trotzdem lokal geschützt werden.
Nicht überlappende Zeitfenster verwenden. Derselbe gespeicherte Batch
kann mit gleicher Batch-ID erneut gesendet werden, ohne erneut gezählt
zu werden, solange die ID noch gespeichert ist.

| Typ | Lokale Eingabe | Auswertung |
|---|---|---|
| Microsoft Defender | Read-only Get-WinEvent, feste Operational-Event-IDs 1116, 1117, 1118, 5001, 5007 | Erkennung, Aktionsfehler, deaktivierter Schutz; Konfigurationsänderung rein informativ |
| Linux Audit | Eigener autorisierter Ausschnitt aus Audit-Log | Anzahl gemeldeter fehlgeschlagener USER_LOGIN-Ereignisse und CONFIG_CHANGE |
| Syslog | Zeilen eines RFC 5424-Logexports aus einem separat konfigurierten Empfänger | Nur Facility/Severity-Header; Stufen 0–2 als Betriebs-/Sicherheitsprüfung, kein Angriffsbeweis |
| KI-Gateway | v0.17-JSONL-Vertrag | Feste Richtliniensignale, erlaubter externer Transfer vs. blockierter Versuch |
| SHA-256 IOC | Autorisierte Hashwerte, eine Hex-Zeile je Wert | Exakter Abgleich mit der lokalen Zonenliste |
| Debian CVE | Read-only dpkg-Quellpaket und Quellversion, explizite Paket-Allowlist | Suite-/Paket-/Versionsabgleich, potenzielle Lücke, KEV-Markierung |

Beispiele für die lokale Vorbereitung (die Dateien werden vom Betreiber
bereitgestellt; keine globale Log-Erfassung oder Netzwerkscans):

```bash
python3 collector.py prepare audit < /geschuetzt/audit-ausschnitt.log > /geschuetzt/batch.json
python3 collector.py prepare syslog < /geschuetzt/rfc5424-ausschnitt.log > /geschuetzt/batch.json
python3 collector.py prepare ai < /geschuetzt/gateway.jsonl > /geschuetzt/batch.json
python3 collector.py prepare hash < /geschuetzt/hashes.txt > /geschuetzt/batch.json
python3 collector.py prepare debian --packages openssl dpkg > /geschuetzt/batch.json
```

Die Befehle sind **Alternativen**, nicht nacheinander auf dieselbe Datei
auszuführen. Bei Windows in einer autorisierten PowerShell-Sitzung:
`python collector.py prepare defender --minutes 5`, Ausgabe als UTF-8-JSON
in eine geschützte Datei speichern. Der Sammler liest keine Defender-
Bedrohungsnamen oder Dateipfade. Native Windows-Logberechtigungen und
produktive Bereitstellung sind vor Ort zu qualifizieren.

Für Firewalls, NAS und Router den vorhandenen Syslog-Empfänger (z. B.
rsyslog) mit dem vom Gerätehersteller unterstützten sicheren Transport
konfigurieren. Pro autorisierter Quelle getrennten Export mit RFC5424-Header
erzeugen. Vigilyn eröffnet selbst **keinen UDP-/TCP-Syslog-Listener** und
validiert keine herstellerspezifischen Nachrichtentexte. Das ist eine
bewusste Abgrenzung dieser Version.

## 3. Lokale Bedrohungslisten

Der persönliche Zonenadmin (view + manage, Kennwortbestätigung) kann eine
Zonenliste ersetzen. Hashwerte (bis 300), KEV-CVE-IDs (bis 5.000) und
Debian-Advisories (bis 300) werden serverseitig schema-validiert. Jede Zone
verwendet exakt ihre eigene Liste, ohne Vererbung. Der Import ersetzt alle
drei Listen. Keine automatische externe Abfrage, keine Ausführung von
Regeln oder Skripten aus Feeds. Administrator muss Herkunft, Aktualität
und Nutzungserlaubnis prüfen.

Beispiel **synthetischer** Feed, keine echte CVE-Aussage:

```json
{
  "hashes": [],
  "kev": ["CVE-2099-12345"],
  "advisories": [
    {"suite":"trixie","package":"lab-pkg","fixed":"1:2.0-1","cve":"CVE-2099-12345"}
  ]
}
```

Offiziellen CISA-KEV-JSON-Katalog separat beschaffen, prüfen und offline
normalisieren. Für Debian von der offiziellen Security-Tracker-Information
geprüfte Zeilen mit exakter Suite, Source Package, Fixed Version und CVE
erstellen; kein aus Produktnamen geratenes Matching.

```bash
python3 feed_local.py --kev /geschuetzt/known_exploited_vulnerabilities.json --hashes /geschuetzt/ioc-hashes.txt --advisories /geschuetzt/advisories.json > /geschuetzt/feed.json
```

Optionen sind unabhängig. Danach `feed.json` in **Bedrohungslisten →
Liste ersetzen** in der passenden Zone importieren. Der KEV-Katalog ergänzt
nur das Prioritätssignal. Die eigentliche Versionserkennung nutzt
`dpkg --compare-versions` mit Debian-Semantik; der Collector liefert
Quellpaket und Quellversion. Nur ausdrücklich gelistete Pakete/Suites
(trixie, bookworm, bullseye, forky), keine Ubuntu-/Windows-/macOS-
Schwachstellenabdeckung. Backports, nicht unterstützte Paketquellen
oder unvollständige Advisories können falsche oder fehlende Treffer
erzeugen. Keine automatische Aktualisierung oder Patch-Aktion.

Referenzen: [Microsoft Defender-Ereignis-IDs](https://learn.microsoft.com/en-us/defender-endpoint/troubleshoot-microsoft-defender-antivirus),
[RFC 5424](https://www.rfc-editor.org/rfc/rfc5424),
[CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog),
[Debian Security Tracker](https://security-tracker.debian.org/tracker/),
[dpkg-query](https://manpages.debian.org/trixie/dpkg/dpkg-query.1.en.html).

## 4. Sicherheitsbericht und Grenzen

- Persönliche Anmeldung, serverseitig gültiges Zonenrecht `view`. Dashboard
  zeigt Quellen, letzte Übertragung, Token-Gültigkeit, importierte Listen,
  maximal 300 gespeicherte Befunde und Bericht der letzten 24 Stunden.
- JSON-Export der ausgewählten berechtigten Zonen (kein externer Versand).
  Nicht vollständige Audit-Historie: 250 Quellobjekte, 10.000 Batches und
  20.000 Befunde global; je Batch bis 200 Metadaten-Zeilen, maximal ein
  neuer Batch pro Quelle/5 Sekunden. Geprüfte Feeds haben ein Zeitfeld im
  Befund; alte Befunde werden nach Listenänderung oder Patch nicht
  rückwirkend korrigiert, ein neuer Abgleich ist nötig.
- Der Collector ist manuell bzw. über vom Betreiber konfigurierte lokale
  Zeitplanung ausführbar; keine automatisch aktivierte Datensammlung.
  Native Defender- und Syslog-Geräteanbindung, Last-/Langzeittests,
  vollständige Schwachstellenfeeds und produktive Signierung sind offen.
- `python -m unittest -v test_integrations test_pq` im endpoint-kit testet
  Quellverträge, Zonenrechte, Rate-Limits, Replay, Tokenrotation/Widerruf,
  SHA-256/KEV, tatsächliche Debian-Versionsreihenfolge und echtes
  Loopback-PQ-TLS. Nur synthetische harmlose Testdaten, kein Angriff.
