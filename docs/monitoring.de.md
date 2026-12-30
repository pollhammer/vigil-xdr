# Vigilyn XDR 0.21 — Monitoring und automatische Inventur

## Dashboard
Jeder angemeldete Benutzer kann unter **Dashboard anpassen** die Module nach eigenen Wünschen ein- und ausblenden und verschieben. Die bisherigen Layouts bleiben erhalten; Patch-Übersicht, Agent-Versionen und Standorte & Zonen können zusätzlich ausgewählt werden. Die Auswahl ändert keine Berechtigungen.

Das Diagramm zeigt CPU, RAM und Speicherplatz für die letzten 30 Minuten, 24 Stunden, 7 Tage oder 30 Tage. Der Gerätefilter enthält nur Geräte im ausgewählten berechtigten Zonenbereich. Kurze Zeiträume nutzen die bisherigen Minutendaten; ab 0.21 werden zusätzlich Stundenaggregate für die längeren Zeiträume gespeichert, maximal rund 30 Tage. Lücken sind fehlende Messwerte; Mittelwerte sind über die vorhandenen Minutenmessungen gewichtet. Es gibt keine Rückrechnung alter Messwerte. Geräte werden nur in ihrer jeweiligen aktuellen Zone dargestellt. Die Standortansicht ist die verwaltete Zonenhierarchie mit Gerätezahlen, keine automatisch ermittelte Netzwerktopologie.

## Automatische Softwareinventur
Die Inventur setzt **zwei getrennte Freigaben** voraus:
1. Ein Zonenadministrator aktiviert sie im **Sicherheitscenter → Automatische Softwareinventur**, bestätigt mit dem aktuellen Kennwort und wählt die exakte Zone. Unterzonen sind nicht automatisch freigeschaltet.
2. Ein autorisierter lokaler Administrator ergänzt die vorhandene, geschützte Agent-Konfiguration (agent.json) um die explizite Eigenschaft `"software_allowlist"`. Andere bestehende Einstellungen, insbesondere der Token, müssen erhalten bleiben. Anschließend den lokalen Agent-Dienst neu starten.

Beispiel für Debian/Ubuntu (exakt zugelassene Binärpakete):

```json
"software_allowlist": ["openssl", "curl"]
```

Unter Windows sind ausschließlich exakte maschinenweite Uninstall-DisplayNames, unter macOS exakte pkgutil-Receipt-IDs zugelassen. Je Gerät 1–50 eindeutige explizite Produktnamen; die zulässigen Zeichen richten sich nach dem jeweiligen Paketformat. Leere/fehlende Liste bleibt deaktiviert. Android ist nicht unterstützt.

Die Software-Abfrage erfolgt im Hintergrund alle sechs Stunden nach Erhalt einer gültigen, signierten PQ-Zonenfreigabe. Der Server erhält nur die lokal ausgewählten Produktnamen und Versionen, unter Debian/Ubuntu ggf. höhere Versionen aus dem vorhandenen APT-Cache. Es werden weder Paketlisten aktualisiert noch Programme heruntergeladen, installiert oder deinstalliert. Ohne gültige Freigabe werden keine neuen Abfragen gestartet oder Ergebnisse übertragen. Eine bereits laufende lokale Abfrage kann bis zu ihrem begrenzten Timeout auslaufen; nach Widerruf werden ausstehende Resultate verworfen. Der Server speichert nur den letzten akzeptierten Bericht je Agent; bei Deaktivierung der Zonenrichtlinie werden deren Berichte gelöscht. Messungen älter als sieben Tage sind veraltet. Manuelle getrennte Collector-Quellen bleiben verfügbar; dieselbe Software aus mehreren Quellen kann mehrfach gezählt werden.

Die Patch-Übersicht zeigt ausschließlich beobachtete Kandidaten. Ein CVE-Abgleich setzt eine vorher geprüfte, exakte Zonen-Softwareliste voraus; KEV priorisiert vorhandene Treffer. Ein Cache-Update-Kandidat ist kein bestätigtes Sicherheitsupdate. Fehlende Daten oder Treffer sind kein Sicherheitsnachweis.

## E-Mail-Meldeschwellen
Im Sicherheitscenter unter **Automatisierung → Aufgabe konfigurieren → E-Mail-Sicherheitshinweise**: Alle Hinweise, KEV oder kritische Vorfälle, oder nur kritische Vorfälle. Kritisch bedeutet serverseitiger offener Fall mit Risiko ≥ 90/100 (Heuristik, keine CVSS-Schwere oder Eintrittswahrscheinlichkeit). Die Prüfung läuft im konfigurierten 6/24/168-Stunden-Intervall. Eine nicht erfüllte Meldeschwelle ergibt einen erfolgreichen Lauf ohne Versand. Die Meldung enthält ausschließlich Kennzahlen. Empfänger und Relay bleiben lokal durch den Serveradministrator freigegeben; tatsächliche E-Mail-Zustellung muss vor Ort geprüft werden.

## Aktualisieren
Ein bestehendes, unterstütztes Debian-Testsystem wie bisher über `sudo update` aktualisieren (Backup und lokale Prüfung). Aktuelle Agent-Versionen benötigen den bestehenden signierten Rollout bzw. eine manuell geprüfte Neuinstallation. Die Inventur und die neuen Zeitdiagramme sind Preview-Funktionen; es gibt keine garantierte Sicherheitswirkung oder vollständige Erkennung.
