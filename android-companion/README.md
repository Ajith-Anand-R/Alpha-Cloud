# Alpha Cloud Companion (Android / Kotlin + WorkManager)

The optional native companion uses WorkManager for photo uploads, Android's battery APIs for device status, and the Storage Access Framework for consented folder access.

1. **Photo backup.** Grant photo access to schedule uploads on unmetered networks. The worker advances its MediaStore checkpoint after each confirmed upload and retries from the last confirmed item. Android defers periodic work under its own scheduling rules. After a force-stop, open the app before background work can resume. [Android stopped-state behavior](https://developer.android.com/about/versions/15/behavior-changes-all#stopped-state)
2. **Battery status.** The setup screen displays the device's reported battery level and temperature.
3. **WhatsApp folder access.** The folder picker grants read access to user-selected folders and displays the count of visible entries. Vault uploads use Alpha Cloud's existing web flow.

## Build Instructions
Use JDK 21, Gradle 8.11.1, and the Android 36 SDK. Open `android-companion/` in Android Studio or run the debug build from the directory.
```powershell
cd android-companion
gradle assembleDebug
```
The debug APK is written to `app/build/outputs/apk/debug/app-debug.apk`.

## Security & Scope Notes
- Use an HTTPS server URL for bearer-token uploads. The companion currently stores the token in app-private preferences.
- WhatsApp restore follows the app's official recovery flow.
