# Setup & Operations Guide (`SETUP_GUIDE.md`)

## 1. Prerequisites Installed on Redmi A3x (`EM420H008268`)

All packages come exclusively from official GitHub releases:
1. **Termux (`v0.118.3` arm64-v8a GitHub release):** Core Linux userland (`python`, `openssh`, `sqlite`, `ffmpeg`, `pillow`).
2. **Termux:Boot (`v0.8.1` GitHub release):** Automatic startup after reboot (`~/.termux/boot/start-cloudhub.sh`).
3. **Tailscale (`1.106.7` official Android APK):** Encrypted WireGuard mesh (`VpnService`) for worldwide access behind JioFiber CGNAT.

---

## 2. One-Time Manual Android Confirmations Required

Because Android 16 (HyperOS) protects system permissions and VPN creation, the following manual confirmations cannot be automated without rooting:

1. **Tailscale Sign-In & VPN Permission (on Redmi A3x):**
   - Open the **Tailscale** app on the Redmi A3x.
   - Sign in with your Google / GitHub / Apple / Tailscale account.
   - Tap **Allow** when Android prompts `"Tailscale wants to set up a VPN connection"`.
   - Confirm the Tailscale toggle is **Active** and note the assigned `100.x.y.z` IP address.
2. **HyperOS Background Autostart (on Redmi A3x):**
   - Open **Settings → Apps → Manage apps → Termux** (and **Termux:Boot** and **Tailscale**):
     - Enable **Autostart** (if shown in HyperOS).
     - Set **Battery saver** to **No restrictions** (already whitelisted via ADB `deviceidle`).
3. **Termux:Boot Activation:**
   - Open the **Termux:Boot** app **once** after installation so Android registers its `BOOT_COMPLETED` receiver.
4. **Initial CloudHub Admin Account:**
   - Open `http://192.168.29.30:8090` (or via Tailscale IP) in a browser.
   - Create your admin username and strong password (minimum 8 characters).
5. **Link Galaxy M01 Core CCTV Camera:**
   - In CloudHub Dashboard → **Security Cameras** → click **Camera Auth** and enter your `homecam` username and password.

---

## 3. Daily Operation & Independent Startup (No Laptop Required)

- Once started, `sshd` (`:8022`), `cloudhub` (`:8090`), and `watchdog.sh` run persistently under Termux's foreground service and `termux-wake-lock`.
- You can unplug the USB cable from your Windows laptop and connect the Redmi A3x to a standard **5V/2A wall charger** in a well-ventilated spot.
- On reboot or power recovery, **Termux:Boot** launches `~/.termux/boot/start-cloudhub.sh`, which acquires the wake lock, starts `sshd`, starts `uvicorn backend.main:app`, and launches the 30-second health watchdog.

---

## 4. Safe Physical Placement & Battery Longevity Guidelines

Continuous 24/7 charging of an internal Li-poly smartphone battery carries thermal and battery-swelling risks:
- **Ventilation:** Place both phones upright or on a perforated metal/wire stand—never flat on cloth, foam, or inside a sealed box.
- **Keep Display Off:** Leave screens turned off during normal server operation (`power` wake lock keeps CPU/Wi-Fi awake without screen heat).
- **Charge Cycling (Recommended):** Use a basic mechanical or smart timer plug to charge 2 hours on / 2 hours off (keeping battery roughly between 40%–80%) rather than 100% trickle charge 24/7, and inspect the back cover monthly for any signs of battery swelling.
- **M01 Core Thermal Cap:** Keep `HomeCam Pro` on `Eco (640x480 @ 10fps)` or `Ultra Eco` to hold CPU temperature near/below 50°C.

---

## 5. Accessing from Other Devices Without Sharing Your Gmail (Tailscale Node Sharing)

You never need to sign your personal Google/Gmail account into someone else's phone or laptop:

1. On the Redmi A3x Tailscale app (or from any browser signed into `https://login.tailscale.com/admin/machines`), find your Redmi A3x node (`100.81.7.38`).
2. Click the **`...` menu → Share... → Generate & copy share link** (or invite their email).
3. On the other device, that person installs **Tailscale** and signs in with **their own** Google/Apple/Microsoft/GitHub account, then opens your Tailscale Share Link and clicks **Accept**.
4. In CloudHub (**Administration → + User**), create a separate `user`-role account for them (so they never use your `Alpha` admin password).
5. They can now open **`http://100.81.7.38:8090`** from anywhere (mobile data or any Wi-Fi) with their own Tailscale account and their own CloudHub login.
