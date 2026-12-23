# Storage Architecture & Capacity Report (`STORAGE_REPORT.md`)

**Generated:** 2026-12-17  
**Primary Server:** Redmi A3x (`EM420H008268`)

---

## 1. Audited & Active Storage Volumes

Measured live via CloudHub `/api/storage/volumes` running inside Termux (`u:r:untrusted_app_27`) on Redmi A3x:

| Volume ID | Label | Physical Path | Underlying FS (Audit) | Status | Total Capacity | Free Space | Single-File Cap |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `internal` | Internal Storage (`f2fs`) | `/storage/emulated/0/CloudHub` | `f2fs` via `/dev/fuse` | **Online & Writable** | `54,172,581,888 B` (~50.45 GiB) | `43,559,538,688 B` (~40.57 GiB) | Unlimited |
| `sdcard0` | microSD Card (`0CCF-6C4F`) | `/storage/0CCF-6C4F/CloudHub` | `vfat` (FAT32) via `/dev/fuse` | **Online & Writable** | `31,448,891,392 B` (~29.29 GiB) | `5,751,865,344 B` (~5.36 GiB) | `4,294,967,295 B` (< 4 GiB) |
| **Combined Active** | **Logical Pool** | — | — | **2 Online Volumes** | **~79.74 GiB** | **~45.93 GiB** | — |

---

## 2. Unattached / Pending Hardware Inventory

The following hardware from the user's inventory is **not currently connected** to either device and remains **unverified**:
- **Two 128 GB microSD cards** (`256 GB` nominal) — currently a `~32 GB` (`29.29 GiB`) card `0CCF-6C4F` is inserted in Redmi A3x, and no SD card is inserted in Samsung Galaxy M01 Core.
- **One 64 GB USB pendrive** — not connected via USB OTG.
- **Simultaneous Charging + USB OTG:** Redmi A3x reports `android.hardware.usb.host`, `/sys/class/typec/port0`, `can_change_power_role=true`, `can_change_data_role=true`. However, connecting a USB pendrive *while simultaneously charging* requires an external powered USB-C PD pass-through hub (unverified physically until connected).
- **Old Redmi phone:** Not connected; can be added later as a secondary SFTP/HTTP storage node or by inserting the second 128 GB microSD card.

> **Important:** Without root or kernel RAID/UnionFS, Android does not support physical block-level storage pooling. CloudHub implements **application-level logical storage aggregation** in SQLite (`backend/storage.py`), presenting a unified `/` virtual directory tree across all mounted volumes.

---

## 3. Verified Storage Behaviors

1. **Android 16 FUSE / SELinux Finding:** Processes launched under `adb shell run-as` (`u:r:runas_app`) were denied `/storage/emulated/0` and `/storage/0CCF-6C4F` by Android 16's FUSE daemon. Launching Termux services from the native Termux app / `Termux:Boot` (`u:r:untrusted_app_27`) with `MANAGE_EXTERNAL_STORAGE` granted full read/write access to both volumes.
2. **Dynamic Auto-Discovery:** `StorageManager.refresh_volumes()` automatically scans `/storage/[A-F0-9]{4}-[A-F0-9]{4}` for newly mounted microSD or USB OTG drives and detects disconnected drives (`online=0`) without deleting database metadata.
3. **Intelligent Placement:** Small/hot files (`< 50 MB`) prioritize `internal` (`f2fs`); large uploads (`>= 50 MB`), `/Backups`, and `/CCTV` select the online volume with the most free space while enforcing `min_free_mb` guardrails and `vfat` `< 4 GiB` file size checks.
4. **Replication & Integrity (Tested Live):** Uploading `rep_test.jpg` to `/Backups` stored the primary copy on `internal` and automatically replicated it to `sdcard0/_replicas/Backups/rep_test.jpg` (`replicated_to: sdcard0`), verified via SHA-256 checksums.
5. **Non-Destructive Guarantee:** No storage devices were formatted, repartitioned, or wiped.
