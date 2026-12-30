# Vigilyn XDR 0.22 — Erkennungsqualität und Release-Vorbereitung

## Regelkatalog

Unter **Server-Vorfälle → Regelkatalog** lassen sich die mitgelieferten, serverseitig geprüften Regeln nach Name, ID, Bedingung, Quelle und MITRE-Kennzeichen filtern. Die technische Bedingung zeigt die normalisierte Signalabfrage, nicht eine Garantie der Erkennung. Es gibt keine beliebige Regeldatei, Skriptausführung oder automatische Änderung der Schwellwerte.

Die Trefferzahlen berücksichtigen die gespeicherten Befunde innerhalb der ausgewählten, für den Benutzer erlaubten Zonen. Die Fallbewertungen sind jeweils aktuelle **menschliche Bewertungen von Fällen**, die mit der Regel verbunden sind. Ein Fall mit mehreren Regeln kann bei mehreren Regeln gezählt werden. Die Zahlen sind keine gemessene Trefferquote, Sensitivität, Spezifität oder CVSS-Bewertung. Laborfälle bleiben getrennt.

## Vorfallanalyse

Die Detailansicht verbindet im selben Fall gespeicherte, unterschiedliche Ereignisse auf demselben registrierten Agenten und in derselben ursprünglichen Zone. Der zeitliche Abstand wird anhand der Empfangszeit des Servers bestimmt und ist auf höchstens 10 Minuten begrenzt. Je festem Beziehungsmuster wird das zeitlich nächste Belegpaar angezeigt; ein Klick filtert die Zeitleiste auf dessen zwei Belege. Die Anzahl der Ereignispaare dient nur der Orientierung.

Beispiele der **Belegbeziehungen**: KI-Richtlinienhinweis & Endpunktbefund, gemeldeter erlaubter KI-Transfer & Netzwerkhinweis, Prozessaktivität & Netzwerkaktivität, Anmelde- und Cloud-Richtlinienhinweise. Diese zeitlichen Zusammenhänge beweisen weder Angriffsketten noch Prozessabstammung, Exfiltration oder eine Identität. Eine gemeldete blockierte KI-Operation ist nicht mit einem erfolgten Transfer gleichzusetzen. Die strukturierte Gateway-Entscheidung wird separat angezeigt. Unstrukturierte AI-Metadaten belegen keine Gateway-Entscheidung.

Die Erklärung entsteht deterministisch aus vorhandenen Regelbefunden und den bestehenden referenzbasierten statistischen Abweichungen. Sie sendet keine Prompt-Inhalte an ein externes KI-Modell und ergänzt keine hypothetischen Ereignisse. Es gibt keine neue automatische Aktion oder Änderung der Risikoberechnung. Befundspeicherung ist begrenzt; alte Ereignisse können entfallen.

## Fallbewertungen

Berechtigte Benutzer mit Antwort-/Response-Berechtigung in der ursprünglichen Zone können einen echten Vorfall als **Handlungsbedarf**, **Unbedenklich** oder **Unklar** bewerten. Die Bewertung wird im Audit protokolliert. Sie ändert weder den Fallstatus noch die Erkennungslogik, automatische Aktionen oder den Risikowert. Neue gespeicherte Befunde markieren die Bewertung als überholt; ein gleichzeitiger Bearbeitungskonflikt erfordert Neuladen. Wiederholungen, die bereits dedupliziert wurden, zählen nicht als neue Befunde. Erneute menschliche Prüfung ist erforderlich. Labormarkierungen können nicht als echte Fallbewertungen gekennzeichnet werden.

## Agent-Prüfstatus

Im Geräte-Detailbereich **Übersicht** werden letzter Kontakt, Aktualität der Diagnostik, gemeldete PQ-Verbindung, Versionsübereinstimmung, gemeldeter Systemdienst und Prüfsumme, Ressourcenmessungen sowie optionaler Scanner angezeigt. Fehlende und überholte Daten werden separat gekennzeichnet. Die Agent-Zeit ist nur ein Hinweis, die Empfangszeit ist serverseitig; alte Agenten ohne gemeldeten Messzeitpunkt zeigen fehlende Daten.

„Basisdaten gemeldet“ ist kein unabhängiger Manipulationsnachweis und keine Aussage, dass das Gerät frei von Schadsoftware ist. Ältere oder anders gebaute Agenten können eine nicht bestätigte Integrität oder Versionsabweichung melden. Android ist ein Kompatibilitätstest und wird nicht als vollständiger PQ-Systemagent dargestellt. Der Status startet keinen Scan, enthält keine Fernbefehle und verändert keine Dienst- oder Firewall-Einstellungen.

## Freigabe signierter Linux-Agent-Releases

Der GitHub-Push-Workflow baut weiterhin ausschließlich einen **unsignierten Kandidaten**. Die neue Vorprüfung vergleicht den Manifest-Commit, die Version und sämtliche eingebetteten Dateien bytegenau mit dem lokal geprüften Checkout. Sie ist keine Signatur und keine Herkunftsgarantie, solange der Checkout selbst nicht vertrauenswürdig ist.

Im autorisierten Build-Arbeitsverzeichnis, nach Sichtprüfung der konkreten Revision:

```bash
python3 scripts/agent-release.py check-candidate \
  Vigilyn-Linux-Agent-UNSIGNED.json \
  --version "$(cat VERSION)" --commit "$(git rev-parse HEAD)"
```

Der manuell freigegebene GitHub-Signierworkflow wiederholt die Prüfung vor dem Signieren. Die eigentliche Signaturprüfung und getrennte lokale Freigabe der öffentlichen Schlüssel bleiben unverändert erforderlich; private Schlüssel werden weder generiert noch nach GitHub übertragen, solange der Betreiber die Freigabe nicht gezielt eingerichtet hat. Siehe [Agent-Updates](agent-updates.de.md). Android-APK-Signierung ist separat und bleibt ein Test-Build.

## Testumfang

Die automatisierten Tests verwenden synthetische, contentfreie Ereignisse und echte lokale, read-only Diagnose- bzw. kryptografische Prüfungen. Sie testen Zonenberechtigungen, Revisionen, stale Reviews, negative Korrelationen, echte PQ-Transportgrenzen, Release-Dateiübereinstimmung und Browserinteraktionen. Sie ersetzen keine unabhängige repräsentative Wirksamkeits- und Sicherheitsevaluierung.
