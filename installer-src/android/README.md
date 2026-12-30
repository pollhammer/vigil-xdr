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

The generated APK is `app/build/outputs/apk/debug/app-debug.apk`. The current Android app version is 0.13.0. A stable release signing key and validated PQ-capable Android transport are future requirements; do not reuse another project's signing key.
