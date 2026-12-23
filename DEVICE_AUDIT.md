# Device & Environment Audit (`DEVICE_AUDIT.md`)

**Audit Date:** 2026-12-17  
**Auditor:** Automated ADB + Windows Environment Inspection  
**Host Workstation:** Windows (`10.0.26340`), ADB `1.0.41` (`Version 37.0.1-15733141`), Python `3.15.3`, Node.js `v24.20.0`, Java `JDK 21.0.12.101`, Git `2.56.0`, Android SDK (`platforms: android-34, android-35, android-36`; `build-tools: 34.0.0, 35.0.0, 36.0.0`; `ndk`, `cmake`). Go (`go`) is **not installed** on the Windows host.

---

## 1. Connected ADB Devices Summary

| ADB Serial | Status | Manufacturer / Model | Intended Role | Verified? |
| :--- | :--- | :--- | :--- | :--- |
| `EM420H008268` | `device` (Authorized) | Xiaomi / Redmi (`24048RN6CI`, codename `klein`) — **Redmi A3x** | Primary Personal Cloud & Home Server | **Yes (Connected)** |
| `RZ8R10FJKQX` | `device` (Authorized) | Samsung (`SM-M013F`, codename `a01core`) — **Galaxy M01 Core** | Dedicated Home Security Camera (CCTV) | **Yes (Connected)** |
| *(Unattached)* | Not connected | Old Redmi phone | Optional secondary server / storage node | **Unverified — Not connected** |

---

## 2. Primary Server Candidate: Redmi A3x (`EM420H008268`)

### 2.1 System & Hardware Identity
- **Manufacturer / Brand / Model:** `Xiaomi` / `Redmi` / `24048RN6CI` (`klein_in`, `klein`)
- **Android Version / SDK:** Android `16` (API Level `36`)
- **OS Build / UI:** `16 V816.0.5.0.WGSINXM` (HyperOS / MIUI `V140`)
- **Security Patch:** `2026-08-01`
- **Kernel:** `Linux localhost 5.15.194-android13-8-00019-gf4321180a397-ab15212794 #1 SMP PREEMPT aarch64`
- **SoC / Platform:** Spreadtrum / Unisoc `T603` (`ro.board.platform=sp9863a`)
- **CPU Architecture & Cores:** `arm64-v8a` (`arm64-v8a,armeabi-v7a,armeabi`), **8 cores** (`ARM Cortex-A55`, `CPU part: 0xd05`, `CPU implementer: 0x41`), 4 cores observed at `768 MHz` (max `1.20 GHz` on cpu0) and 4 cores at `1.40 GHz`
- **RAM & Swap:**
  - `MemTotal`: `2,872,568 kB` (~`2,805 MiB` / ~`2.74 GiB`)
  - `MemAvailable` at audit time: `1,489,596 kB` (~`1.42 GiB`)
  - `MemFree`: `196,760 kB` (~`192 MiB`), `Cached`: `1,362,464 kB`
  - `Swap` (zRAM): `2,047 MiB` total (`709 MiB` used, `1,338 MiB` free)

### 2.2 Storage, Filesystems & Scoped Storage
- **Internal `/data` Partition:** `/dev/block/dm-58`, filesystem `f2fs` (`inlinecrypt`), **50 GB** total, **8.4 GB** used, **42 GB** available (`17%` used).
- **Emulated Internal Storage (`/storage/emulated/0`):** Mounted via `/dev/fuse` over `/data/media` (`50 GB` total, `42 GB` free). `SDCARD_WRITE_OK` verified as `shell` (`uid=2000`).
- **Attached microSD Card:**
  - Volume: `public:179,24` (`disk:179,24`), UUID `0CCF-6C4F`, symlink `/storage/sdcard0 -> 0CCF-6C4F`
  - Filesystem: `vfat` (FAT32) at `/mnt/media_rw/0CCF-6C4F`, exposed via FUSE at `/storage/0CCF-6C4F`
  - Capacity: **29 GB** total, **24 GB** used, **5.3 GB** available (`82%` used) — **Note:** This is a ~32 GB card currently inserted, *not* one of the two 128 GB microSD cards mentioned in the hardware inventory.
  - Write permission test (`touch /storage/0CCF-6C4F/.adb_test`): `EXT_SD_WRITE_OK` as `shell` (`uid=2000`).
- **Scoped Storage Restrictions (Android 16 / SDK 36):**
  - Regular apps cannot directly write outside app-specific directories without either `MANAGE_EXTERNAL_STORAGE` (All Files Access) or Storage Access Framework (SAF).
  - External `vfat` filesystem has a **4 GiB minus 1 byte single-file size limit** and does not preserve POSIX ownership/symlinks/executable permissions.
  - `/mnt/media_rw/` is `Permission denied` to `shell` (`uid=2000`); access goes through `/storage/0CCF-6C4F` (FUSE, `noexec,nosuid,nodev`).
- **USB OTG Support:**
  - Feature `android.hardware.usb.host`: **Supported**
  - Type-C subsystem (`/sys/class/typec/port0`, `port0-partner`): **Present**, `can_change_power_role=true`, `can_change_data_role=true`
  - Currently attached USB storage: **None** (`host_connected=false`)
  - **Simultaneous Charging + USB OTG:** *Unverified physically* — requires a powered USB-C Power Delivery (PD) hub/splitter; a passive OTG adapter will draw power from the phone battery instead of charging.

### 2.3 Battery, Charging & Thermal State
- **Power Source:** `AC powered: true` (`USB powered: false`), `Max charging current: 2,000,000 µA` (2.0 A), `Max charging voltage: 5.0 V`
- **Battery Health / Level:** `level: 75%`, `health: 2` (Good), `status: 2` (Charging), `voltage: 4108 mV`, `technology: Li-poly`
- **Temperatures (ThermalHAL 2.0):**
  - `battery`: `33.0°C` (`dumpsys battery`: `34.2°C`)
  - `skin-thmzone`: `36.0°C`
  - `cpu-thmzone`: `36.0°C`
  - `gpu-thmzone`: `38.0°C`
  - `pa-thmzone`: `23.0°C`
  - `Thermal Status`: `0` (Normal / No throttling)
  - Note: `/sys/class/thermal/thermal_zone*` sysfs reads return empty strings to unprivileged `shell`; ThermalHAL (`dumpsys thermalservice`) or Android `PowerManager` thermal APIs must be used.

### 2.4 Network & Connectivity
- **Wi-Fi (`wlan0`):** Connected to `JioFiber` (WPA2-PSK, `2412 MHz` 2.4 GHz, `802.11n`, RSSI `-36 dBm`, link speed `72 Mbps` Tx / `57–65 Mbps` Rx)
- **Local IPv4 (`wlan0`):** `192.168.29.30/24` (Gateway `192.168.29.1`, DNS `192.168.29.1`)
- **Global IPv6 (`wlan0`):** `2405:201:e00c:7147:acd8:3dff:fe02:1e67/64` + temporary privacy address `2405:201:e00c:7147:d103:5d96:93c3:bac8/64`
- **Cellular (`seth_lte8`):** `100.69.142.94/8` active interface (`wlan0` is primary default network `100` in `ConnectivityService`, though cellular data route exists).
- **Wi-Fi Sleep Policy:** `2` (Never sleep while plugged in / always keep Wi-Fi on).
- **Stay On While Plugged In:** `15` (AC + USB + Wireless).

### 2.5 Security, Root & Background Execution
- **Root / Bootloader / SELinux:**
  - `uid=2000(shell)`, no `su` binary in `/system/bin`, `/system/xbin`, `/sbin`.
  - `ro.boot.verifiedbootstate=green`, `ro.debuggable=0`, `ro.secure=1`, SELinux **`Enforcing`**.
  - **Not rooted.** (Will not attempt to root or unlock bootloader.)
- **Background Restrictions & Doze:**
  - `dumpsys deviceidle get deep/light`: `ACTIVE`
  - `device_config activity_manager`: `bg_current_drain_auto_restrict_abusive_apps_enabled=false`, `bg_prompt_fgs_on_long_running=false`.
  - `settings get global settings_enable_monitor_phantom_procs`: `null` (default Android 12–16 phantom process limit of 32 applies unless overridden via ADB/system config; long-running sub-processes must be kept lean or monitored).
  - HyperOS (`V140`) includes `com.sprd.powersavemodelauncher` and standard Android App Standby / Battery Optimization — any server app (Termux, Tailscale) MUST be exempted from battery optimization and run as a Foreground Service with Wake Lock.
- **Installed 3rd-Party Apps:** `com.whatsapp`, `com.google.android.safetycore`, `com.ctrl.client` (v1.0.0, `targetSdk=36`, idle), `com.google.android.contactkeys`, `com.google.android.verifier`, `com.google.android.apps.nbu.paisa.user`.
- **Existing Server Apps / Linux Runtime:** None installed (`termux`, `tailscale`, `ssh`, `python3`, `proot` all absent; only `/system/bin/toybox` is present in Android base).

### 2.6 Camera & Hardware Video Codecs
- **Cameras:** 2 normal cameras — Back (`3264x2448`, 8 MP sensor, max video/YUV output `2560x1920` / `1920x1080`) and Front (`2592x1944`, 5 MP).
- **Hardware Codecs:** `c2.unisoc.avc.encoder` (`OMX.sprd.h264.encoder`), `c2.unisoc.hevc.encoder` (`OMX.sprd.h265.encoder`), `c2.unisoc.jpeg.encoder`, plus Unisoc hardware decoders for AVC, HEVC, VP8, VP9, AV1.

### 2.7 Practical Limitations as a 24/7 Home Server
1. **RAM ceiling (~2.74 GiB usable + 2 GiB zRAM):** Sufficient for Python/Node/Go microservices, SQLite, SSH, and file/photo serving, but **unsuitable** for Docker/VMs, heavy Java/Spring Boot microservices in parallel, or multi-stream software video transcoding.
2. **2.4 GHz Wi-Fi (`72 Mbps` PHY link):** Real-world TCP throughput will cap around `25–45 Mbps` (~`3–5.5 MB/s`). Adequate for remote personal cloud, photos, and 1–2 CCTV streams, but slow for massive multi-GB LAN backups.
3. **Unrooted Android 16 Scoped Storage & NoExec FUSE:** Binaries/scripts cannot execute from `/sdcard` or `/storage/0CCF-6C4F` (`noexec` mount); executables must live inside an app's private data directory (`/data/data/com.termux/files/...`).
4. **vfat microSD card (`0CCF-6C4F`):** Only `5.3 GB` free currently, and FAT32 caps individual files at `< 4 GiB`.
5. **Single USB-C port:** Cannot simultaneously charge and mount a USB pendrive without an external USB-C PD pass-through OTG hub.
6. **Li-poly battery continuous charging risk:** Continuous 100% trickle charging + heat accelerates battery swelling. Requires ventilation, charge/thermal monitoring, and ideally smart-plug charge cycling (e.g. 40–80%).

---

## 3. Security Camera Node: Samsung Galaxy M01 Core (`RZ8R10FJKQX`)

### 3.1 System & Hardware Identity
- **Manufacturer / Model:** `samsung` / `SM-M013F` (`a01coredd`, `a01core`)
- **Android Version / SDK:** Android `10` (Go Edition, `ro.config.low_ram=true`), API Level `29`
- **Build / Security Patch:** `QP1A.190711.020.M013FDDU7AWA1` / `2023-01-01`
- **Kernel:** `Linux localhost 4.14.141-20440625 #3 SMP PREEMPT armv7l`
- **SoC / CPU:** MediaTek `MT6739WW`, **4 cores** (`ARMv7` `armeabi-v7a`, `Cortex-A53` `0xd03`), max `1.495 GHz` (currently scaled `1.17 GHz`)
- **RAM & Swap:** `MemTotal`: `911,420 kB` (~`890 MiB`), `MemAvailable`: `323,888 kB` (~`316 MiB`), `Swap` (zRAM): `703 MiB` (`254 MiB` used)

### 3.2 Storage, Battery & Thermal
- **Internal `/data`:** `f2fs`, **12 GB** total, **4.1 GB** used, **7.2 GB** free (`37%` used).
- **microSD Card:** **None inserted** (`sm list-volumes all` shows only `private` and `emulated`).
- **USB Host (`android.hardware.usb.host`):** Feature present, `OTG` power supply node exists, currently `USB powered: true` (`92%`, `voltage: 3890 mV`, `temperature: 32.8°C`, `current_now: -293 mA` while connected to laptop USB).
- **Thermal State (ThermalHAL 1.0):** `CPU_T=50.0°C`, `GPU_T=50.0°C`, `SKIN_T=46.0°C` (`Thermal Status: 0`) under active camera streaming! **Important:** 50°C at idle/low-res streaming on laptop USB means heatsink/airflow placement and Eco/Ultra-Eco resolution caps (`640x480 @ 10–15fps` or `720p`) are critical for 24/7 operation.

### 3.3 Network & Existing Camera Software
- **Wi-Fi (`wlan0`):** Connected to `JioFiber` (`2412 MHz`, RSSI `-39 dBm`, `72 Mbps`), IPv4 `192.168.29.121/24`, IPv6 `2405:201:e00c:7147:e8ce:f3ff:fea3:f607/64`.
- **Camera Hardware:** 2 cameras — Back (`3284x2464`, 8 MP, `max 3200x1920` / `1920x1080` output) and Front (`2608x1960`, 5 MP).
- **Hardware Video Encoder:** `OMX.MTK.VIDEO.ENCODER.AVC` (MediaTek hardware H.264 encoder).
- **Existing Active App (`com.homecam.lite`, v2.0.0, `targetSdk=34`):**
  - Already installed, whitelisted in `deviceidle` (`user,com.homecam.lite,10237`), and actively holding `Camera ID: 0` at `640x480`.
  - Listening TCP ports verified via `/proc/net/tcp6` & `/proc/net/tcp`:
    - `:8080` (HTTP Console, WebRTC signaling `/api/webrtc/offer`, MJPEG `/stream/mjpeg`, Snapshot `/snapshot.jpg`, Control `/api/control`, Events `/api/events`, Recordings `/api/recordings`, Talk `/ws/talk`)
    - `:8554` (RTSP server)
    - `:49191`, `:51261` (ephemeral/WebRTC/media sockets)
  - Verified `/api/status` enforces HTTP `401 Unauthorized` authentication before login.
- **Root / SELinux:** Unrooted (`uid=2000`, SELinux `Enforcing`, `verifiedbootstate=green`).

### 3.4 Practical Limitations of Galaxy M01 Core
1. **890 MiB RAM (Android Go `low_ram`):** Very tight memory budget (~316 MiB free). Running heavy background servers (e.g., Tailscale + Termux + camera app simultaneously) risks Android LMK (Low Memory Killer) killing the camera service. Keeping it focused purely as the **CCTV Node** (`HomeCam Pro`) and proxying/pulling recordings from the Redmi A3x primary server preserves memory stability.
2. **32-bit `armeabi-v7a` + Android 10 (EOL security patch `2023-01-01`):** Should stay strictly on the private LAN / private VPN overlay and never be exposed directly to the public internet.
3. **Thermal sensitivity:** Already runs at `46°C skin / 50°C CPU` during `640x480` streaming; avoid 1080p continuous software encoding.

---

## 4. Network & ISP Audit (JioFiber)

Measured from Windows host (`192.168.29.224`) and both Android devices on `JioFiber`:
- **LAN Subnet:** `192.168.29.0/24` (Router/DNS: `192.168.29.1`)
- **Public IPv4 Observed (`api.ipify.org`):** `49.37.214.164` — JioFiber residential connections operate behind **Carrier-Grade NAT (CGNAT)** on IPv4 (no dedicated port-forwardable public IPv4 guaranteed; WAN router IPv4 vs public IPv4 mismatch is standard on JioFiber).
- **IPv6 Connectivity Observed (`api64.ipify.org` & `wlan0`):** Native global `/64` prefix `2405:201:e00c:7147::/64` assigned to all LAN hosts (`Windows`, `Redmi A3x`, `M01 Core`).
  - *Note:* Whether JioFiber router firewall blocks unsolicited inbound IPv6 connections by default is **unverified** from external cellular/Wi-Fi without an external peer test, and we must **not** rely on raw open ports anyway.
- **Implication:** **Tailscale** (WireGuard encrypted mesh over UDP/IPv6/IPv4 NAT traversal + DERP relay fallback) satisfies worldwide access with zero router port-forwarding and zero public port exposure.

---

## 5. Unverified / Pending Hardware Items

The following items from the user's inventory are **not currently attached or verifiable via ADB** and are marked explicitly as unverified:
1. **Two 128 GB microSD cards** — not inserted into either connected phone (Redmi A3x currently has a 29 GB / 32 GB card `0CCF-6C4F`; M01 Core has no SD card).
2. **One 64 GB USB pendrive** — not attached via USB OTG to either phone.
3. **Old Redmi phone** — not connected to ADB or observed on LAN.
4. **Simultaneous charging + USB OTG storage hardware** — Type-C OTG host capability is verified on Redmi A3x, but physical simultaneous power-in + USB flash drive requires an unverified external USB-C PD hub/splitter.
5. **External network connectivity test (mobile data / external Wi-Fi)** — awaiting Tailscale installation/sign-in and external test from the user's remote device.
