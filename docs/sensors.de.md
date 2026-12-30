# Vigilyn 0.16 – Kontinuierliche Endpunktsensoren (Vorschau)

**Nur für autorisierte, isolierte Testgeräte.** Die neuen Sensoren sind
standardmäßig aus. Sie lesen nur ausdrücklich freigegebene lokale Metadaten.
Die vorhandene Agenteninstallation, PQ-TLS, signierte Updateformate und
separaten Freigaben für Antwortaktionen bleiben unverändert.

## 1. Freigabe am Gerät

Ein lokaler Administrator bearbeitet die vorhandene Agent-Konfiguration
(`agent.json`, z. B. unter `/var/lib/manpoll-agent/` bei der DEB-Vorschau).
Sichere lokale Zugriffsrechte beibehalten, keine Tokens kopieren oder veröffentlichen.

Beispiel für einen ausdrücklich freigegebenen Linux-Testordner:

```json
"sensor_profile": {
  "directory": "/srv/vigilyn-test",
  "files": true,
  "processes": true,
  "network": true,
  "auth": true,
  "integrity": true,
  "yara": true
}
```

Diesen Schlüssel in das bestehende JSON-Objekt einfügen, nicht die gesamte
Konfiguration ersetzen. Pfad muss absolut sein, darf kein Dateisystemwurzel-
oder Symlinkpfad sein. Der Ordner muss existieren und dem Dienst die
erforderlichen Leserechte gewähren. YARA muss lokal installiert sein
(z. B. `sudo apt install yara`). Keine erweiterten Rechte allein für diesen
Test vergeben. Ein fehlender Zugriff wird als nicht verfügbar angezeigt.
Den installierten Agent-Dienst danach kontrolliert neu starten. Für eine
vollständige Abschaltung lokale Optionen auf false setzen und neu starten.

## 2. Zentrale Richtlinie

Im Dashboard **Sensoren & Richtlinien** wählen. Die Zone auswählen,
eigene Einschränkung aktivieren, gewünschte Funktionen auswählen und
mit dem persönlichen Kennwort speichern. Ein Benutzer braucht die
Verwaltungsberechtigung einschließlich Unterzonen. Reine Leseberechtigung
sieht nur Geräte und wirksame Richtlinien innerhalb ihrer Zonen.

- Kein explizites Profil auf einem Zweig ⇒ keine Sensoren.
- Alle expliziten Profile auf dem Zonenpfad werden geschnitten. Eine
  Unterzone kann eine übergeordnete Einschränkung nicht aufheben.
- Übernehmen entfernt die eigene Einschränkung; eine eigene leere
  Einschränkung schaltet den Zweig aus.
- Die wirksame Auswahl ist zusätzlich an die lokale Freigabe gebunden.
  Es gibt keine entfernte Pfad-/Befehls-/Regelübermittlung.
- Der Agent erhält nur am strikten PQ-Endpunkt eine agentgebundene
  HMAC-authentifizierte 180-Sekunden-Freigabe. Bei Offlinebetrieb läuft
  die Freigabe automatisch ab; laufende begrenzte Abfragen können noch
  enden, ihr Ergebnis wird verworfen. Ein Zonenwechsel oder eine
  Richtlinienänderung macht alte Berichte ungültig.
- Ein separater Einzelworker erfasst etwa alle 30 Sekunden, abhängig
  von Heartbeat, Betriebssystem und Aufrufdauer. Keine lückenlose
  Echtzeitüberwachung. Fehlende/limitierte Daten werden gekennzeichnet.
- Der Server speichert nur den letzten gültigen aggregierten Sensorbericht
  pro Gerät, plus eine begrenzte Wiederholungs-ID-Liste und bereits
  erzeugte Vorfälle nach der bestehenden Aufbewahrungsregel.

## 3. Unterstützte Quellen

| Sensor | Linux | Windows | macOS |
|---|---|---|---|
| Datei-Metadaten | Ja | Ja | Ja |
| Sichtbare Prozesse | Ja | Ja | Ja |
| Öffentlich adressierte etablierte TCP-Verbindungen | /proc | Get-NetTCPConnection | Noch nicht |
| Anmeldefehler | SSH-Journal | Security Event 4625 | Noch nicht |
| Lokale Agentdatei-Integrität | Ja | Ja | Ja |
| YARA, lokale CLI | Ja, falls installiert | Noch nicht | Ja, falls installiert |

Dateien: höchstens 4096 Einträge, ein nicht-rekursives Verzeichnis. Vergleich
von Inode, Dateiendung, Größe und Änderungszeit; mindestens 40 ungewöhnliche
Umbenennungen im Messintervall erzeugen einen Hinweis (T1486, kein Beweis
einer Verschlüsselung). YARA prüft maximal drei neue/geänderte Dateien je
Messung, höchstens 2 MiB je Datei, ohne Originaländerung. Bei mehr Dateien
oder unlesbaren Dateien zeigt der Sensor begrenzte Abdeckung; es gibt
keine Vollscan-Garantie. Die drei eingebetteten eigenen Regeln enthalten
eine harmlose Testmarkierung und zwei Dual-use-API-/Skriptregeln.
Prozesse: neu beobachtete IDs, keine Befehlszeilen oder Namen im neuen Bericht;
kurzlebige Prozesse und PID-Wiederverwendung sind mögliche Lücken.
Netzwerk: nur neu beobachtete etablierte TCP-Verbindungen zu öffentlich
adressierten Endpunkten, kein Paketinhalt, kein DNS, keine Ziel-IP-Übertragung
und keine Aussage über tatsächlichen Datenabfluss. Linux liest sichtbare
Kernel-Tabellen, Windows die festen NetTCPConnection-Felder; keine Firewalländerung.
Anmeldungen: Linux zählt sichtbare SSH-Fehlermeldungen, Windows Event 4625;
Zeitfenster sind begrenzt, es werden keine Benutzernamen oder Logtexte übertragen.
Integrität: Vergleich der Agentdateien mit lokaler Referenz ab Start sowie
bei passender Version dem Server-Hash. Kein TPM-Nachweis und kein Schutz
gegen einen bereits kompromittierten Administrator oder Kernel.

Neue serverseitige Regeln: 50 neu sichtbare Prozesse bzw. 30 neue öffentliche
etablierte TCP-Verbindungen pro Messung sind heuristische Hinweise. Bestehende
Ransomware-, YARA-, Anmelde- und Manipulationsregeln werden aus den
validierten Aggregaten gespeist. Keine automatische Isolation oder Löschung
auf Basis dieser Sensorhinweise. Die bisherige, separat freizugebende
Automatik bleibt davon unabhängig.

Referenzen: [Windows Event 4625](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4625),
[systemd journalctl](https://www.freedesktop.org/software/systemd/man/latest/journalctl).

## 4. Android

Optionaler, ausdrücklich manuell gestarteter, lokaler **JobScheduler**-Test
mit einem 15-Minuten-Intervall. Android entscheidet, wann der Job wirklich
läuft; keine Garantie eines festen Ausführungszeitpunkts. Er misst nur
den Speicherverbrauch der eigenen App und den lokalen Zeitpunkt, ohne
Netzwerk oder Registrierung. Er startet nicht nach einem Neustart automatisch
und lässt sich in der App beenden. Native PQ-Einschreibung,
Geräteüberwachung und PQ-Hintergrundkommunikation sind weiterhin nicht
implementiert. [Android-API](https://developer.android.com/reference/android/app/job/JobInfo.Builder#setPeriodic(long)).

## 5. Tests und Grenzen

`test_sensors` prüft lokale Freigabe, HMAC, Ablauf, PQ-Bindung,
Zonenhierarchie, Zonenwechsel, Wiederholungen, echte harmlose Dateiänderungen,
aktuelle Prozesssichtbarkeit und echte YARA-Matches in GitHub CI.
Die Browser-CI prüft die Anzeige und ein tatsächliches Speichern der
Richtlinie auf einem lokalen Testcontroller. Desktop-Smoke-Tests
qualifizieren weder die nativen Installer noch Agenten als Systemdienst.
Windows Security Log und tatsächlicher Windows-Netzwerkzugriff hängen
vom Host ab; keine unabhängigen Leistungs-, Angriffserkennungs- oder
Langzeittests. Produktive Schlüssel bleiben außerhalb des Repositories.
