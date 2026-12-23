# Disaster Recovery Guide (`RECOVERY_GUIDE.md`)

## 1. What Lives Where

- **Server Code & Config:** `~/cloudhub/` (Termux home) — fully reproducible from this Git repository.
- **SQLite Database & Thumbnails:** `~/cloudhub/data/cloudhub.db` and `~/cloudhub/data/thumbs/`.
- **User Files & Photos:** `/storage/emulated/0/CloudHub`, `/storage/0CCF-6C4F/CloudHub` (microSD), and any attached USB OTG drive.
- **Secrets (never in Git):** `~/cloudhub/secrets/session.key` and `~/cloudhub/secrets/.env`.

---

## 2. Backing Up Server State

Run from Termux or over SSH to create an atomic SQLite hot backup onto the microSD card:

```bash
sqlite3 ~/cloudhub/data/cloudhub.db ".backup '/storage/0CCF-6C4F/CloudHub/Backups/cloudhub_db_backup.sqlite'"
```

---

## 3. Recovering If Redmi A3x Fails or Is Replaced

1. **Recover Data Immediately:**
   - Remove the microSD card (`0CCF-6C4F`) and any USB pendrive — all stored files are plain standard directories (`CloudHub/...`) readable on Windows, Linux, or another Android phone.
2. **Provision Replacement Android Phone (e.g., Old Redmi phone):**
   - Enable **USB Debugging** in Developer Options.
   - Install official APKs from `.apk_cache/` or GitHub (`Termux`, `Termux:Boot`, `Tailscale`):
     ```powershell
     adb install termux.apk
     adb install termux-boot.apk
     adb install tailscale.apk
     ```
   - Whitelist battery & grant All Files Access:
     ```powershell
     adb shell dumpsys deviceidle whitelist +com.termux
     adb shell dumpsys deviceidle whitelist +com.termux.boot
     adb shell dumpsys deviceidle whitelist +com.tailscale.ipn
     adb shell appops set com.termux MANAGE_EXTERNAL_STORAGE allow
     ```
   - Open Termux once, then run from Windows:
     ```powershell
     powershell -ExecutionPolicy Bypass -File scripts\deploy_to_phone.ps1 -Serial <NEW_SERIAL>
     adb -s <NEW_SERIAL> shell "run-as com.termux /data/data/com.termux/files/usr/bin/bash /data/data/com.termux/files/home/cloudhub/scripts/termux_bootstrap.sh"
     ```
3. **Restore Database & Re-Index Storage:**
   - Copy `cloudhub_db_backup.sqlite` back to `~/cloudhub/data/cloudhub.db` (if available), OR simply start CloudHub fresh and click **Storage → Scan & Index Storage** to re-index all files and photos on the microSD/USB drives automatically.
4. **Sign Into Tailscale** on the replacement device and update any bookmarks if the Tailscale IP changed.
