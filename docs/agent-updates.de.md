# Vigilyn – signierte Agent-Updates (Laborvorschau)

Ab Version 0.13.0 gibt es in **Agent-Updates** eine zonenbezogene Versionsübersicht und einen kontrollierten Linux-Rollout. Es wird niemals automatisch ein beliebiges GitHub-Release heruntergeladen oder ein Shell-Befehl des Controllers ausgeführt. Nur ein explizit importiertes, mit dem lokal vertrauten Schlüssel signiertes Datenpaket ist zulässig.

## 1. Separaten Schlüssel selbst erzeugen

Auf einem eigenen, geschützten Administrationssystem mit OpenSSL 3.5+ und Python 3 (aus einem geprüften Checkout):

```bash
python3 scripts/agent-release.py keygen "$HOME/vigilyn-agent-keys"
```

Der ML-DSA-65-Schlüssel ist von der TLS-PKI getrennt. Das Verzeichnis und der private Schlüssel sind nur für den ausführenden Nutzer lesbar; verwahre eine verschlüsselte Offline-Sicherung. **Niemals den privaten Schlüssel ins Repository oder den Agent-Installer legen.** Überprüfe den angezeigten SHA-256-Fingerabdruck über einen unabhängigen Kanal.

Nur die öffentliche Datei auf den Controller kopieren und dort installieren:

```bash
sudo install -o root -g vigilyn -m0640 agent-signing-public.pem /etc/vigilyn-xdr/agent-update-public.pem
```

## 2. Linux-Endpunkte einmalig vorbereiten

Installiere zunächst den geprüften 0.13.0+-Agenten als unprivilegierten Systemdienst aus dem Dashboard. Auf einem bestehenden Laborgerät muss der Agent zunächst lokal auf diese Basisversion gebracht werden; eine frühere Agent-Version kennt das Updateprotokoll noch nicht. Bestehende Registrierung prüfen, ungenutzte Tokens widerrufen und den Dienst neu starten.

Kopiere den **öffentlichen** Schlüssel auf jedes autorisierte Laborgerät, kontrolliere dessen Fingerabdruck und führe aus einem geprüften Checkout aus:

```bash
sudo bash deploy/install-agent-updater.sh /pfad/agent-signing-public.pem
```

Standard: lokale manuelle Freigabe. Nachdem ein zugewiesenes Paket beim Agenten bereitliegt:

```bash
sudo systemctl start vigilyn-agent-update.service
sudo systemctl status vigilyn-agent-update.service
```

Alternativ bei erstmaliger Installation ausdrücklich den Timer freigeben:

```bash
sudo bash deploy/install-agent-updater.sh /pfad/agent-signing-public.pem --automatic
```

Der Timer verarbeitet nur zugewiesene, vor kurzem autorisierte und nochmals lokal verifizierte Updates. Ohne lokale Freigabe werden keine Updates ausgeführt. Die bisherigen Agent-Funktionen und die separate PQ-TLS-Verbindung bleiben unverändert.

## 3. Kandidaten prüfen und signieren

[GitHub Actions – Linux agent candidate](https://github.com/pollhammer/vigilyn-xdr/actions/workflows/agent-release.yml) baut einen **unsignierten** Kandidaten mit Quellcommit und Prüfsumme. Dieser ist nicht installierbar. Prüfe den konkreten Commit, entpacke das Actions-Artefakt und überprüfe dessen Dateien. Vor dem Signieren den Kandidaten mit dem exakt ausgecheckten Quellcommit abgleichen (siehe [Release-Vorprüfung](quality.de.md#freigabe-signierter-linux-agent-releases)). Offline signieren:

```bash
sha256sum -c SHA256SUMS
python3 scripts/agent-release.py sign Vigilyn-Linux-Agent-UNSIGNED.json \
  --key "$HOME/vigilyn-agent-keys/agent-signing.key" \
  --public "$HOME/vigilyn-agent-keys/agent-signing-public.pem" \
  --output Vigilyn-Linux-Agent-SIGNED.json
python3 scripts/agent-release.py verify Vigilyn-Linux-Agent-SIGNED.json \
  --public "$HOME/vigilyn-agent-keys/agent-signing-public.pem"
```

Der globale Administrator importiert das signierte JSON-Paket mit erneutem Kennwort im Dashboard. Eine neue Versionsnummer muss höher als die bisherige sein. Der separate Schlüssel muss auf Controller und Endpunkten unabhängig vorliegen. Schlüsselrotation ist eine lokale, bewusst geplante Änderung; alte, nicht mehr vertraute Pakete können nicht neu verteilt werden.

## 4. Rollout

- Berechtigung **Agent-Updates** nur den verantwortlichen Benutzern in den vorgesehenen Zonen zuweisen.
- Version und bis zu 20 konkrete Testgeräte auswählen, eigenes Kennwort bestätigen.
- Kontrollieren: Gerät erreichbar, lokale Freigabe, keine Isolation oder laufende Gegenmaßnahme, höhere Zielversion.
- Aufträge warten maximal 24 Stunden; Stornierung nur bis zum Download. Ein heruntergeladenes Paket muss weiterhin frisch vom Controller autorisiert sein, bevor es lokal verarbeitet wird.
- Der lokale Updater prüft ML-DSA-65-Signatur, SHA-256, festgelegte Dateinamen und Version erneut. Er legt root-eigene Agent-Dateien ab, schaltet atomar um und startet den unprivilegierten Dienst.
- Bei fehlender gültiger neuer Herzschlagmeldung innerhalb von ca. 80 Sekunden oder Dienstfehler wird die vorherige Version wieder aktiviert. Unterbrochene Updates werden beim nächsten Ausführen anhand des lokalen Journals wiederhergestellt.
- Ergebnis ist eine Agent-Meldung, keine unabhängige Attestierung. Bewusst kein erzwungenes Downgrade, keine automatische globale Verteilung.

## 5. Spätere GitHub-Signierung (optional, ausstehend)

Der manuelle Workflow kann nach gezielter Freigabe eine private GitHub-Prerelease erzeugen. Vor Aktivierung eine geschützte Umgebung `agent-release` mit Branch-Beschränkung auf `main`, Freigaberegeln und separatem Schlüssel konfigurieren. Die dafür vorgesehenen Environment-Einträge sind `VIGILYN_AGENT_SIGNING_KEY_B64` (Secret) und `VIGILYN_AGENT_PUBLIC_KEY_B64` (Variable). Die Signieridentität muss exakt zur lokal bereitgestellten öffentlichen Datei passen. Der normale Push-Build erhält keine Schlüssel. Solange die Freigabe nicht erfolgt ist, ausschließlich offline signieren.

Für Android ist ein **eigener**, langfristig geschützter APK-Signaturschlüssel erforderlich; Linux-ML-DSA-Schlüssel und CA-Schlüssel dafür nicht verwenden. Die Android-Test-APK ist weiterhin debug-signiert, ein Vordergrund-Kompatibilitätsclient ohne PQ-Agentenverbindung. Keine Android-Produktivfreigabe.

## Grenzen

Linux-Updater ist eine Laborvorschau. Die automatisierten Tests prüfen echte PQ-Signaturen, Autorisierung, falsche Pakete, atomaren Wechsel und simulierten Rückfall. Die native Installation und der tatsächliche systemd-Dienstwechsel auf frischen Debian-/Ubuntu-VMs, Stromausfall, Integrität unter lokalem Administratorangriff sowie Windows-/macOS-/Android-Updates müssen separat qualifiziert werden. Keine Produktivfreigabe. Agent-Dateien, die DB und die Konfiguration müssen gesichert werden.

## 0.14: geplante Rollouts und Wartungsfenster

Unter **Agent-Updates → Wartungsfenster** können Zonen-Administratoren mit vererbten Verwaltungs- und Update-Berechtigungen eine wöchentlich wiederkehrende Einschränkung je Zone einstellen. Alle übergeordneten Einschränkungen gelten zusätzlich, können also nicht von einer untergeordneten Zone aufgehoben werden. Ohne eigenes Fenster gilt die übergeordnete Beschränkung; ohne irgendeine Beschränkung ist ein ausdrücklich autorisierter Rollout jederzeit möglich.

Wochentage, Beginn und Dauer sind in **UTC**, nicht in der Anzeigezeitzone. Fenster dauern 30 bis 720 Minuten und enden spätestens um UTC-Mitternacht. So sind Sommerzeitwechsel eindeutig. Im Rollout kann ein einmaliger frühester Start (UTC, höchstens sieben Tage im Voraus) gesetzt werden; der Auftrag gilt ab diesem Zeitpunkt 24 Stunden. Falls keine Überschneidung aller Fenster in dieser Zeit vorhanden ist, wird der Auftrag abgelehnt. Die Verlaufstabelle zeigt Zeitpunkte in der eingestellten Anzeigezeitzone.

Vor dem Angebot werden das aktuelle Fenster, die lokale Freigabe, die Berechtigungen des ursprünglichen Auftraggebers, der aktuelle Signaturschlüssel, der Geräte- und Maßnahmenstatus erneut geprüft. Mindestens drei Minuten Restzeit müssen verfügbar sein. Keine neuen Angebote außerhalb der Fenster. Bereits erteilte, kurzlebige Freigaben können noch bis zu 75 Sekunden nach einer Änderung wirksam sein; bereits gestartete Installationen oder Rückfälle werden nicht mitten im Wechsel abgebrochen. Die Planung ist keine harte Echtzeitgarantie. Automatische globale Verteilung bleibt deaktiviert; jede Gruppe muss ausdrücklich ausgewählt und bestätigt werden.
