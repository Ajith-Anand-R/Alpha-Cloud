# Alpha Cloud Companion (Android / Kotlin + WorkManager)

Optional lightweight native Android companion app (zero third-party bloat — uses `WorkManager`, `DocumentFile` SAF, and `HttpURLConnection`) to handle the three tasks a web PWA fundamentally cannot do reliably on Android 11–16:

1. **Force-Stop & Reboot-Proof Background Photo Backup** (`PhotoSyncWorker` with `NetworkType.UNMETERED` Wi-Fi-only constraint + incremental `MediaStore` cursor + Turbo v2 chunked resumable upload).
2. **Native Battery & Thermal Telemetry** (`DeviceTelemetry` reads `BatteryManager` charge %, voltage, charging state, and temperature in °C without requiring `Termux:API`).
3. **User-Consented WhatsApp Folder SAF Helper** (`ACTION_OPEN_DOCUMENT_TREE` picker so users can explicitly grant access to copy `msgstore.db.crypt15` or exported chats — strictly honors Android Scoped Storage and **does not** promise direct push-restore into WhatsApp).

## Build Instructions
Requires JDK 21 + Android SDK (platforms `android-34`–`36`). Open `android-companion/` in Android Studio or run Gradle wrapper from the directory:
```powershell
cd android-companion
gradle assembleRelease   # or open in Android Studio to generate gradlew
```
Output APK: `app/build/outputs/apk/release/app-release.apk`.

## Security & Scope Notes
- Store your Alpha Cloud server URL (prefer Tailscale `http://100.81.7.38:8090` or HTTPS tunnel) and a dedicated session/app token in `EncryptedSharedPreferences` before distributing beyond personal use.
- **No direct WhatsApp restore:** Alpha Cloud safely backs up encrypted copies and chat exports; official restore still uses Google Drive or manually placing `msgstore.db.crypt15` into `Android/media/com.whatsapp/WhatsApp/Databases/`.
