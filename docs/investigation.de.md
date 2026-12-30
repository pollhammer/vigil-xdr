# Vigilyn 0.17 – Lokale Risikoanalyse & KI-Gateway-Telemetrie

**Forschungsvorschau für autorisierte, isolierte Testsysteme.** Kein Nachweis
eines Befalls, kein Ersatz für unabhängige EDR/DLP-Tests. Diese Erweiterung
führt keine Befehle aus und ändert keine automatische Reaktionsrichtlinie.

## 1. Untersuchung und Priorisierung

Unter **Server-Vorfälle** erscheinen alle berechtigten aktuellen Geräte mit
einer Priorität von 0 bis 100 oder **Keine aktuelle Evidenz**. Offline-Status
und die Zeit des letzten Befunds werden separat angezeigt. Fehlende Evidenz
bedeutet nicht, dass das Gerät sicher ist. Berücksichtigt werden ausschließlich
noch gespeicherte, offene bzw. in Prüfung befindliche Fälle aus strikter
PQ-Telemetrie. Geschlossene Fälle bleiben in der Fallliste erhalten. Der
Gerätewert ist der höchste aktuell berechnete Fallwert (nicht die Summe
aller Fälle), nur in seiner aktuellen Zone. Zonenwechsel entkoppeln alte
Fälle vom neuen Gerätewert.

Pro offenem Fall:

- Jede Quelle (Endpunkt, Identität, Netzwerk, Cloud, KI) liefert maximal den
  **höchsten zeitlich gewichteten Einzelbefund** der letzten 24 Stunden.
- Gewichtung eines Befunds: ursprünglicher Regelwert × 2^(-Alter in
  Stunden / 6), gerundet. Das Alter basiert auf Server-Empfangszeit,
  nicht auf einer behaupteten Agent-Uhrzeit.
- Mehrere Quellen können bis zu 12 Punkte beitragen: 8 % der Summe
  der weiteren gewichteten Quellen, gerundet und auf 12 begrenzt.
  Wert = höchster Einzelwert + Quellenbonus, höchstens 100.
- Die Labormarkierung fließt nicht ein. Wiederholungen einer Quelle
  werden nicht addiert. Nach 24 Stunden ohne relevante neue Evidenz
  gibt es keinen aktuellen Wert; ein neuer schwacher Befund setzt
  einen älteren starken Befund nicht auf sein ursprüngliches Gewicht zurück.

Beispiel mit konstruierten frischen Befunden: KI=85, Endpunkt=82
→ 85 + rund(82 × 0,08) = 92. Der Wert ist **keine Wahrscheinlichkeit**,
kein Nachweis unabhängiger Sensoren (beide Quellen könnten vom gleichen
Agent stammen) und kein statistisch kalibrierter Schweregrad.

Die interaktive Quellen-Grafik gruppiert Treffer nach Quelle und zeigt
Regelwert, Trefferanzahl und prüfbare Empfehlungen. Ein Klick filtert den
chronologischen Verlauf. Die Gruppierung ist keine kausale Angriffskette.
MITRE-Links bleiben auf konkrete zugeordnete Einzelregeln beschränkt.
Für die bereits vorhandenen, ausdrücklich überprüften Median/MAD-Modelle
werden neue Abweichungen zusätzlich mit beobachtetem Wert, gelerntem
Referenzwert und robust standardisierter Abweichung im Befund gespeichert.
Alte Fälle werden nicht rückwirkend angereichert. Es gibt keinen externen
KI-Aufruf und keinen autonom handelnden LLM-Assistenten.

## 2. Anschluss eines eigenen KI-Gateways

Ein Betreiber kann den vorhandenen lokal freigegebenen Agent-JSONL-Pfad
(`event_file`) verwenden. Das Gateway muss Entscheidungen selbst
implementieren und protokollieren. Vigilyn kann keine beliebigen KI-Dienste,
Prompts, verschlüsselte Datenströme oder fremde Tool-Aufrufe beobachten.

Konfigurieren Sie auf dem Testgerät durch einen lokalen Administrator den
bereits installierten Agenten mit einem geschützten `event_file`-Pfad.
Der autorisierte Collector schreibt je Zeile ein JSON-Objekt **ausschließlich
mit den folgenden sieben Schlüsseln**. Dienstkonto benötigt Leserecht,
Collector Schreibrecht. Keine allgemein beschreibbaren Dateien, keine
Rohdaten, Tokens, Benutzernamen oder Geheimnisse protokollieren.
Das Beispiel ist eine harmlose, synthetische blockierte Tool-Anfrage:

```json
{"schema":"vigilyn.ai.observation.v1","operation":"tool_call","decision":"deny","policy":"tool_permission","destination":"external","bytes":12345,"count":1}
```

| Schlüssel | Werte |
|---|---|
| operation | request, tool_call, response, retrieval, model_access |
| decision | allow, deny, flag, unknown |
| policy | none, instruction_conflict, tool_permission, data_protection, knowledge_integrity, model_quota |
| destination | internal, external, unknown |
| bytes | Ganzzahl 0 bis 10^12 |
| count | Ganzzahl 1 bis 10.000 |

`deny` und `flag` benötigen eine passende Policy und Operation;
`allow` und `unknown` benötigen `none`. Nur erlaubte externe
Response-/Tool-Transfers mit positiven Bytes werden als gemeldeter
externer Transfer bewertet (bestehende Schwelle 200.000 Byte).
Ein blockierter Transfer wird nicht als erfolgter Datenabfluss gezählt.
Auch bei einem markierten DLP-Vorfall wird kein bestätigter Datenabfluss
unterstellt. Die Telemetrie wird nur über den strikten PQ-Agent-Kanal
angenommen. Der Server validiert das Schema, verwirft unbekannte Felder
und Kombinationen, generiert das normalisierte Ereignis selbst, vergibt
Geräte-/Zonen-ID und Empfangszeit. Die Agent-Logdatei bleibt lokal; ein
Collector darf dennoch niemals Rohinhalte in das Log schreiben, denn der
Agent transportiert Logzeilen zur Validierung. Die gemeldeten Entscheidungen
sind nicht unabhängig verifiziert; ein kompromittierter Agent kann lügen.
Eine direkte Integration konkreter KI-Provider ist noch nicht enthalten.

## 3. Sicherheit, Aktualisierung und Tests

- Persönliche Anmeldung, gültiges Zonenrecht `view`; bestehendes
  `respond` für Fallstatus bzw. manuelle Maßnahmen. Geräte in nicht
  berechtigten Zonen sind weder in Inventar noch Befund-API sichtbar.
- Score, Quellenbonus, Empfehlungen und ML-Abweichungen autorisieren keine
  Befehle. Es werden keine neuen Remote-Aktionen freigeschaltet.
- Server über das vorhandene `sudo update` bzw. `sudo vigilyn-update`
  auf einem isolierten Debian-Testsystem aktualisieren. Die serverseitige
  Auswertung kann bereits mit den vorhandenen strict-PQ-Agenten arbeiten,
  sofern deren `event_file` aktiviert ist; 0.17-Agentpakete separat
  installieren bzw. signieren und freigeben.
- Regression: `cd endpoint-kit && python -m unittest -v test_investigation`.
  Erfasst Schema, blockierte vs. erlaubte Aktionen, robuste Entdoppelung,
  Zeitgewichtung, Zonenberechtigungen, Gerätemove, geschlossene Fälle,
  Referenz-Evidenz und das Ausbleiben neuer Befehle. Zusätzlich prüft
  die Browser-CI echten Loopback-Login, Detail, Quellenauswahl und
  mobile Darstellung anhand synthetischer Daten.
- Echte Angriffs-/False-Positive- und Produktionslastmessungen,
  vollständige KI-Gateway-Integrationen, native Installationsqualifikation,
  Android-PQ-Einschreibung und produktive Signierung bleiben offen.
