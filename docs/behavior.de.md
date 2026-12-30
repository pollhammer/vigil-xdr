# Serverseitige Verhaltensanalyse — Vigilyn 0.14

Die neue Seite **Verhaltensanalyse** zeigt die messbaren Abweichungen pro Gerät und Datenquelle innerhalb der berechtigten Zonen. Sie ist eine Laborvorschau, kein universeller KI-Angriffssensor. Sie verarbeitet keine vollständigen Prompts, Antworten oder personenbezogenen Inhalte im Modell; die ursprünglichen Agent-Ereignisse unterliegen weiterhin dem separaten Ereignisprotokoll.

## Daten und Modell

- Nur registrierte Agenten am strikten Hybrid-PQ-TLS-Endpunkt liefern Messungen für dieses Modell. Klassisches HTTPS, lokale Testverbindungen und die Android-Kompatibilitätsapp trainieren es nicht.
- Endpunkte: CPU, Arbeitsspeicher, Datenträger und Prozessanzahl. Je Minute wird die erste vollständige Messung erfasst.
- KI/LLM: Anzahl gemeldeter KI-Ereignisse, Operationen und Datenvolumen; numerische Aktivität wird in Minuten zusammengefasst. Voraussetzung ist eine tatsächlich angebundene und autorisierte KI-Protokollquelle. Ein Agent sieht nicht automatisch alle KI-Anwendungen oder verschlüsselten Modellinhalte.
- Strukturierte Indikatoren (z. B. prompt_injection, unauthorized_tool, rag_tampering oder dlp_violation) sind Hinweise aus der angebundenen Quelle, keine unabhängigen Beweise. Minuten mit erkannten Indikatoren werden nicht als Referenz verwendet.
- Keine automatische Übernahme von durch Agenten selbst als normal markierten Daten. Das Modell nutzt je Gerät und Quelle robuste Mediane und die Median Absolute Deviation mit Mindeststreuungen; für KI-Aktivität werden logarithmisch skalierte numerische Werte genutzt. Starke positive Abweichungen werden auf einer Skala von 0 bis 100 dargestellt. Die Warngrenze liegt bei 60. Das Modell ist **kein** Sprachmodell, und der Wert ist keine Wahrscheinlichkeit einer Infektion.
- Maximal 240 Minutenmessungen pro Gerät und Quelle; 60 werden im Verlauf angezeigt. Modelle sind eingefroren bis zur erneuten ausdrücklichen Freigabe. Daten und Modell eines verschobenen Geräts werden aus der Verhaltensanalyse gelöscht, damit kein altes Normalprofil in eine andere Zone übernommen wird. Historische Vorfälle bleiben gemäß der normalen Ereignis-Zonenlogik erhalten.

## Normalprofil erstellen

1. Autorisierten Testagenten verbinden und mindestens zwölf vollständige Minuten im nachweislich normalen Betrieb sammeln.
2. In **Verhaltensanalyse** das Gerät wählen, Endpunkt oder KI/LLM auswählen.
3. Referenzzeitraum (30, 60, 120 oder 240 Minuten) wählen. Prüfen, ob der Zeitraum wirklich ruhig war; bekannte Indikatoren werden automatisch ausgeschlossen, unbekannte Anomalien könnten dennoch enthalten sein.
4. Ein Zonen-Administrator mit den Berechtigungen Verwaltung und Gegenmaßnahmen bestätigt den Zeitraum und sein eigenes Kennwort.
5. Das Modell beginnt erst mit neuen vollständigen Minuten nach Training. Es trainiert sich nicht selbst nach und bewertet seine Trainingsdaten nicht nachträglich.
6. Im Verlauf Abweichungswert, beobachtete Merkmale und Referenzwerte prüfen. Warnungen erscheinen dedupliziert auch in der Vorfallanalyse. Ein Warnwert allein führt **nie** zu Isolation, Quarantäne oder Löschung.

## KI-Protokolle im Labor

Ein vorhandener autorisierter Agent kann über seine lokale Konfiguration `event_file` strukturierte Ereignisse aus einem dafür vorgesehenen JSONL-Log aufnehmen. Eine Integration muss die Werte kontrolliert bereitstellen; keine Prompts, Zugangsdaten oder Inhalte von Dritten in den Log schreiben. Beispiel für eine harmlose aggregierte Aktivitätsmeldung:

```json
{"timestamp":"2026-12-30T12:00:00Z","source":"ai","actor":"lab-app","action":"model_requests","bytes":12000,"count":12,"indicators":[]}
```

Der Server ordnet den Agenten und seine Zone selbst zu. Die Quelle und die gemeldeten Zahlen sind weiterhin nur Telemetrie des authentifizierten Endpunkts, keine Attestierung. Für echte KI-Angriffserkennung sind Integrationen in Tool-Gateways, DLP, Identitäts- und Modell-Audit-Systeme sowie geprüfte repräsentative Datensätze erforderlich.

## Reproduzierbare Tests

```bash
python3 scripts/behavior-lab.py
cd endpoint-kit
python3 -m unittest -v test_behavior
```

Der erste Befehl erzeugt einen deterministischen synthetischen Holdout-Test mit je 60 Trainings-, 120 normalen und 40 künstlich abweichenden Beobachtungen. Er enthält legitime Lastspitzen und schwächere, überlappende Abweichungen. Die Kennzahlen messen nur das Verhalten auf diesen konstruierten Zahlen, **nicht** Angriffs- oder Malware-Erkennungsraten einer realen XDR-Plattform.
