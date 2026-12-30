# Vigilyn Android Agent – compatibility test APK

**Research preview only.** GitHub Actions builds an installable debug-signed APK from this source, verifies its APK signature, calculates SHA-256 and uploads the APK as a private repository workflow artifact. It is not a production release and uses no persistent production signing key. Debug signing identities may vary between CI runs, so installing a replacement may require uninstalling the previous lab app and re-enrolling. No credentials or enrollment profiles are included in the CI-built APK.

## Download

Open [GitHub Actions – Vigilyn Android test APK](https://github.com/pollhammer/vigilyn-xdr/actions/workflows/android-apk.yml), select a successful build, and download the **Vigilyn-Android-TEST-APK** artifact. Extract it and verify its SHA-256 and APK signature before installing on an authorized test device. GitHub access is required because the repository is private.

## Compatibility and enrollment

This Android app is **not compatible with Vigilyn's strict PQ endpoint**. The production-style PQ controller continues to reject Android enrollment, and the app rejects a PQ-required profile. Do not weaken TLS or open a second public listener as a workaround.

For an isolated **compatibility-mode HTTPS test controller** only, choose Android, zone and device name in the dashboard and download the confidential JSON enrollment profile. Install the generic test APK, import the JSON profile, verify the displayed origin and CA fingerprint against a trusted administrator-provided value, and tap Register/connect. The app preserves HTTPS hostname verification and uses only the imported public CA when provided; without that profile it uses Android system trust. The token is one-time and must not be shared. Credentials from successful enrollment are protected using the Android Keystore and local app storage. Never include a private CA key in a profile.

The app sends a foreground heartbeat while open. No Android device admin, background system service, antivirus scan, isolation, remote commands or tamper resistance is implemented. Debug builds must not enroll real production devices.

## Local build

JDK 17, Android SDK 35, build-tools 35.0.0 and Gradle 8.9 are required.

```bash
gradle --no-daemon :app:testDebugUnitTest :app:assembleDebug
```

The generated APK is `app/build/outputs/apk/debug/app-debug.apk`. The current Android app version is 0.19.0. A stable release signing key and validated PQ-capable Android transport are future requirements; do not reuse another project's signing key.

## Native PQ-Verbindungsprobe (separates ARM64-Testpaket ab 0.14)

[GitHub Actions – Android ARM64 PQ probe](https://github.com/pollhammer/vigilyn-xdr/actions/workflows/android-pq-probe.yml) baut eine zweite, separat installierbare Labor-APK mit einer statisch eingebundenen OpenSSL-3.5.10-Prüfbibliothek. Der Build ist an eine feste öffentliche Quellprüfsumme gebunden und enthält den OpenSSL-Lizenztext. Die Standard-Test-APK enthält diese native Bibliothek nicht.

Im installierten Vigilyn-Dashboard **Geräte → Gerät hinzufügen → PQ-Testprofil ohne Token erstellen**. Das JSON enthält lediglich öffentlichen Vertrauensanker, PQ-Flag und Serveradresse. In der ARM64-Probe öffnen, den CA-Fingerabdruck unabhängig vergleichen und die Verbindungsprüfung ausdrücklich starten. Sie überprüft TLS 1.3, X25519MLKEM768, ML-DSA-65-CA und -Serverzertifikat einschließlich Hostname/IP. Sie schickt **keinen Enrollment-Code, Agentenschlüssel oder HTTP-Anwendungsdaten**. Keine klassische Rückfallverbindung. Der strikte Controller akzeptiert Android-Enrollment weiterhin nicht.

Der identische native Handshake-Code ist auf einem Linux-Laborhost gegen echte PQ-Testzertifikate geprüft worden. Die Android-Ausführung selbst bedarf eines physischen ARM64-Testgeräts. Hintergrundüberwachung und PQ-Registrierung sind noch nicht implementiert.

### Eigene Android-Signatur (noch nicht aktiviert)

Die Preview-Signatur ist getrennt von der TLS-PKI und dem Linux-Agent-Signaturschlüssel. Auf einem eigenen gesicherten System (nicht im Repository) lässt sich ein dedizierter PKCS12-Keystore erzeugen:

```bash
keytool -genkeypair -keystore vigilyn-android.p12 -storetype PKCS12 -alias vigilyn-android -keyalg RSA -keysize 3072 -validity 10000
keytool -list -v -keystore vigilyn-android.p12 -alias vigilyn-android
```

Für den optionalen manuellen Workflow `android-signed-preview.yml` erst nach ausdrücklicher Freigabe eine geschützte Umgebung `android-preview` für main mit Freigaberegeln einrichten. Erforderlich: Environment-Secrets `VIGILYN_ANDROID_KEYSTORE_B64`, `VIGILYN_ANDROID_STORE_PASSWORD`, `VIGILYN_ANDROID_KEY_PASSWORD` und die öffentliche Variable `VIGILYN_ANDROID_CERT_SHA256` mit dem unabhängig überprüften Zertifikatsfingerabdruck. Der Workflow ist standardmäßig nicht aktiv und signiert nur eine Kompatibilitätsvorschau, keine PQ-Registrierungs-App, keine produktive Freigabe. Keystore niemals privat hochladen oder mit anderen Schlüsseln wiederverwenden.

## 0.16: lokaler Hintergrundtest

Der optionale JobScheduler-Test erfasst ausschließlich App-Heap und Zeitpunkt lokal. Der Nutzer plant und beendet ihn aktiv. Android entscheidet den tatsächlichen Ausführungszeitpunkt; kein Netzwerk, kein PQ-Enrollment und keine Hintergrund-Geräteüberwachung. Kein automatischer Start nach Neustart.
