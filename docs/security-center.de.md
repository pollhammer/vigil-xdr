# Vigilyn 0.19 – Sicherheitscenter

Forschungsvorschau für berechtigte Testumgebungen. Das Sicherheitscenter ergänzt die Integrationen aus [0.18](integrations.de.md); es erteilt keine Gerätebefehle.

## Software und Schwachstellen

1. Unter **Integrationen** eine Datenquelle des Typs **Debian CVE** in der passenden Zone anlegen und das geschützte Collector-Profil herunterladen.
2. Geprüfte Debian-Advisories für genau die Debian-Suite als JSON importieren (siehe Integrationsanleitung). Nur explizit freigegebene Quellpakete vom Collector melden, zum Beispiel `collector.py prepare debian --packages openssl`.
3. Die vorbereitete Übertragung mit dem bestehenden strikten PQ-Profil senden. Im **Sicherheitscenter** nach Paket oder CVE suchen.

Vigilyn speichert zuletzt gemeldete Versionen je Quelle, Suite und Quellpaket. Mehrere im selben Batch beobachtete Versionen bleiben sichtbar. Eine neue Meldung ersetzt den vorherigen Stand dieses Pakets; Abwesenheit in einem Teilbatch bedeutet nicht Deinstallation. Ein veralteter Stand (7 Tage, abgelaufener/widerrufener Quelltoken oder geänderte Advisory-Liste) wird nicht als aktueller Kandidat gezählt. Nach Änderungen muss das Paket erneut gemeldet werden. Ein KEV-Treffer priorisiert einen vorhandenen Versionshinweis, ersetzt aber keine Debian-Advisory. Keine Übereinstimmung bedeutet nicht, dass die Software sicher ist. Maximal 1.000 Paketgruppen je Quelle; die Ansicht zeigt insgesamt bis zu 300 Paketgruppen und 20 Kandidaten je Paketgruppe, mit vollständigen Anzahlen in den Kennzahlen. Historische Befunde bleiben unter Integrationen sichtbar.

## Automatisierung

- Unter **Sicherheitscenter → Automatisierung → Aufgabe konfigurieren** die Zone, den Aufgabentyp und das Intervall (6/24/168 Stunden) auswählen und mit dem aktuellen Kennwort bestätigen. Die erste Ausführung ist anschließend fällig.
- Beide Aufgaben sind zunächst **inaktiv**. Nur persönliche Benutzer mit Verwaltung in der jeweiligen Zone können sie ändern.
- **CISA KEV aktualisieren** lädt ausschließlich den öffentlich bereitgestellten [CISA-KEV-Katalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) per HTTPS, ohne Proxy-Umgebungsvariablen oder Weiterleitungen, in einem getrennten öffentlichen TLS-Client. Die private Agenten-TLS-Konfiguration bleibt unverändert. Kein Token, Inventar oder Kundenname wird an CISA übertragen. SHA-256- und Debian-Advisory-Listen werden beibehalten; ältere, leere oder ungültige Kataloge werden verworfen. Bei Ausfall bleibt die letzte Liste erhalten. Der direkte HTTPS-Zugriff auf www.cisa.gov:443 muss freigegeben sein; die tatsächliche Kunden-Netzwerkverbindung ist separat zu testen.
- **Sicherheitsbericht erstellen** speichert Zonenkennzahlen des vergangenen 24-Stunden-Fensters und des aktuell bekannten Inventars. Keine E-Mail oder Webhooks. Fehler und aktuelle KEV-Kandidaten erscheinen im Dashboard, Berichte und Verlauf sind als JSON exportierbar.
- Nach Neustart werden fällige Aufgaben weiter berücksichtigt, ohne alle verpassten Intervalle nachzuholen. Maximal 1.000 historische Läufe systemweit; bis zu 100 je Ansicht. Keine automatischen Patches oder Geräteaktionen.

## Syslog-Receiver (optional)

Den Collector auf einem autorisierten, vertrauenswürdigen Relay betreiben und ein eigenes Syslog-Profil der gewünschten Zone nutzen. Die lokale TCP-Schnittstelle ist absichtlich nur auf 127.0.0.1 gebunden. Sie akzeptiert RFC5424-Nachrichten mit Zeilenumbruch (kein UDP, kein Octet Counting) und erfasst ausschließlich Facility, Severity und Anzahl.

```bash
chmod 600 collector-profile.json
OPENSSL_CONF="$PWD/pq-openssl.cnf" python3 collector.py listen \
  --profile collector-profile.json --port 5514
```

Der lokale Dienst/Relay kann so an 127.0.0.1:5514 übergeben. Für entfernte Geräte ist ein separat abgesicherter, authentifizierter TLS-Relay nötig; den Listener nicht öffentlich exponieren. Er ist nicht als vollständiger Logserver gedacht: kurze Verbindungen, begrenzte Eingabe, keine Rohlogs, keine dauerhafte Warteschlange, begrenzte Zähler bei Überlast oder Ausfall. Die Übertragung an Vigilyn verwendet das reguläre strikte PQ-Profil. Der Receiver wird nicht automatisch installiert oder aktiviert.

## Grenzen

Keine vollständige Schwachstellendatenbank, keine automatische CVE-Zuordnung beliebiger Software, keine vollständigen Windows-/macOS-/Android-Inventare, keine E-Mail/SMS/Webhooks, keine Garantie der Erkennungsqualität. CISA Live-Verbindung und Kunden-Relay müssen vor Einsatz separat verifiziert werden.
