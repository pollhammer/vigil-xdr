# Vigilyn 0.15 — Serverseitige Erkennung und Untersuchung

**Forschungs-/Testvorschau.** Keine Produktivfreigabe, kein zertifizierter
EDR-Sensor, keine nachgewiesene Malware-Erkennungsrate. Die bisherigen
Browser-Auswertungen bleiben separat verfügbar.

## Datenfluss und Rechte

Nur neu empfangene Ereignisse über den strikten PQ-Agent-Endpunkt werden
serverseitig ausgewertet. Das Ereignis erhält die beim Empfang gültige
Geräte-/Zonen-ID, nicht die vom Log behauptete Identität. TLS und Agent-Token
belegen die Verbindung bzw. Registrierung, nicht die Wahrheit eines einzelnen
Sensorsignals. Historische Daten werden nicht rückwirkend bewertet.

- 19 fest eingebaute Regeldefinitionen (einschließlich einer Labormarkierung).
- Pro Gerät und Zone werden neue Treffer in einem offenen Fall innerhalb von
  30 Minuten seit dem letzten Treffer gebündelt. Gleiche Evidenz wird in einem
  Fall innerhalb von 120 Sekunden entdoppelt. Laborfälle bleiben getrennt.
- Verlauf nach **Server-Empfangszeit**, gemeldete Uhrzeit optional als Kontext.
  Zeitliche Nähe ist keine bewiesene Angriffskette. Score ist keine Wahrscheinlichkeit.
- Maximal 5.000 Fälle, 20.000 gespeicherte Treffer global und 200 Treffer je Fall;
  die API zeigt bis zu 300 jüngste Fälle in den berechtigten Zonen. Das ist
  keine manipulationssichere Langzeitarchivierung.
- Persönlicher Login erforderlich. Sichtbarkeit: Zonenrecht `view`; Fallstatus
  ändern: `respond`. Statusänderungen werden serverseitig auditiert.
  Bei neuen Treffern oder Statusänderungen muss eine veraltete Bearbeitung neu
  geladen werden. Nach einem Gerätewechsel bleiben alte Fälle in der alten
  Zone; daraus lassen sich keine Maßnahmen auf die neue Zone starten.
- Im neuen Menü **Server-Vorfälle** sind chronologischer Chart, Evidenz, Status,
  MITRE-Links, Regelkatalog und – sofern das Gerät noch in derselben Zone
  liegt und die vorhandene Berechtigung vorliegt – bestehende Maßnahmen sichtbar.
- Die neue Engine erzeugt keine Befehle und erweitert nicht die bestehenden
  separat freizugebenden Automatiken. Ein Treffer ist kein bestätigter Befall.

## Regelarten

- **Sigma-Teilmenge:** drei eigene Regeln auf normalisierten Vigilyn-Logs.
  Exakte, case-insensitive Feldwerte, Liste = ODER, Feldkombination = UND,
  `condition: selection`. Eigene `vigilyn_*`-Logquellen, ausdrücklich kein
  vollwertiger Sigma-Parser/Backend, keine externen YAML-Uploads,
  Wildcards, Modifier oder Korrelationen.
- **YARA:** separate lokal ausführbare, read-only Einzeldatei-Prüfung mit drei
  eigenen Quellregeln. Eine harmlos markierte Laborprobe und zwei heuristische
  API-/Skript-Indikator-Kombinationen; keine Malware-Signaturdatenbank.
- **Ransomware-Hinweise:** gemeldete ungewöhnliche Massenumbenennungen
  (mindestens 40), optionaler lokaler Metadaten-Sampler für ein ausdrücklich
  gewähltes Verzeichnis. Kein systemweiter Echtzeit-Sensor, keine Entschlüsselung.
- **KI:** Auswertung bereits gemeldeter Prompt-, Tool-, DLP-, Wissensbasis-,
  Modellzugriffs- und externer Transferhinweise. Keine automatische Erfassung
  von Promptinhalten, kein Zugriff auf beliebige KI-Dienste oder Garantie von DLP.
- **MITRE ATT&CK:** Hypothesen-Zuordnung, nicht Vollabdeckung:
  [T1110](https://attack.mitre.org/techniques/T1110/),
  [T1685](https://attack.mitre.org/techniques/T1685/),
  [T1486](https://attack.mitre.org/techniques/T1486/),
  [T1055](https://attack.mitre.org/techniques/T1055/).
  AI-spezifische Hinweise werden nicht künstlich einer ATT&CK-Technik zugeordnet.

Referenzen: [Sigma-Regeln](https://sigmahq.io/docs/basics/rules.html),
[YARA CLI](https://yara.readthedocs.io/en/latest/commandline.html).

## Manuelle lokale Labortests

Die optionalen Hilfswerkzeuge sind im Repository und Agent-Kit-Archiv enthalten,
nicht Bestandteil des dauerhaft laufenden Dienstes oder des fünfdateiligen
signierten Linux-Updateformats. Auf einem **autorisierten Testgerät** aus dem
Repository ausführen, nicht als root. Die Hilfswerkzeuge dürfen nicht auf
unbekannte oder nicht freigegebene Verzeichnisse angesetzt werden.

```bash
sudo apt install yara
python3 endpoint-kit/yara_local.py /pfad/zur/freigegebenen/testdatei
python3 endpoint-kit/file_activity_local.py /pfad/zum/testverzeichnis --seconds 10
```

Der YARA-Scan prüft nur eine explizite reguläre Datei bis 16 MiB, kopiert sie
temporär, verwendet nur beiliegende Quellregeln, hat ein Zeitlimit und löscht
oder verändert das Original nicht. Ohne Treffer ist die Ausgabe leer. Der
Sampler erfasst höchstens 4.096 Einträge nicht rekursiv, vergleicht Inode und
Dateiendung und meldet ausschließlich eine aggregierte Anzahl. Er liest keinen
Dateiinhalt. Beide geben JSONL-Ereignisse ohne Dateinamen oder Inhalte aus.
Legitime Massenumbenennungen, Programme mit Dual-use-APIs und bereits bekannte
Dateiendungen können Fehlalarme bzw. übersehene Fälle verursachen.

Für einen Test kann ein lokaler Administrator den vorhandenen `event_file`
des Agents auf eine zugriffsgeschützte eigene JSONL-Datei setzen. Der Dienst
muss diese lesen können. Nur autorisierte normalisierte Collector-Daten
einspielen; keine Schlüssel, Tokens, Nachrichten oder personenbezogenen
Rohdaten. Die vorgelagerte Ereignistabelle speichert bereits übermittelte
Nachrichten; **die neue Fall-Evidenz** übernimmt diese nicht.
Nach der Konfigurationsänderung den dort installierten Dienst kontrolliert
neu starten. Regelmäßige automatische Sammlung ist nicht Bestandteil dieser
Hilfswerkzeuge.

Beispiel für ein vom eigenen KI-Gateway gemeldetes Ereignis:

```json
{"timestamp":"2026-12-30T12:00:00Z","source":"ai","asset":"local","actor":"gateway","action":"tool_denied","message":"Policy alert","indicators":["unauthorized_tool"],"count":1,"bytes":0}
```

Der Controller ersetzt die Geräteidentität und bewertet ausschließlich die
normalisierte Telemetrie. Ein vorgetäuschtes Signal ist keine bewiesene Attacke.

## Tests und Signierung

`python3 scripts/detection-lab.py` führt 26 konstruierte Regel-Vertragsfälle
aus. Der Report ist ein Regressionstest, keine unabhängige Messung von
Erkennungs- oder Falschalarmraten. Die GitHub-Action **Vigilyn detection engine
regression** installiert YARA und scannt harmlose Testdaten tatsächlich.
Sie testet auch Zonen, Fallstatus, Persistenz, Entdoppelung und den lokalen
Datei-Sampler. Die Browser-CI prüft die Server-Fallseite inklusive mobiler
Darstellung.

Die bestehende Linux-Paketsignierung (ML-DSA-65) und separate Android-Signierung
bleiben absichtlich geschützt und opt-in. Keine produktiven privaten Schlüssel
im Repository und keine automatische Freigabe. Android-PQ-Einschreibung,
Hintergrundüberwachung, native Desktop-Updates sowie unabhängige Angriffs- und
Lasttests stehen aus.
