use crate::cache::TtlCache;
use crate::config::AppConfig;
use crate::db::now_ts;
use parking_lot::Mutex;
use regex::Regex;
use serde_json::{json, Value};
use std::fs;
use std::net::UdpSocket;
use std::path::Path;
use std::process::Command;
use std::sync::OnceLock;

static LAST_CPU: OnceLock<Mutex<Option<(u64, u64)>>> = OnceLock::new();
static HAS_TERMUX_API: OnceLock<bool> = OnceLock::new();
static BATTERY_CACHE: OnceLock<TtlCache<String, Value>> = OnceLock::new();
static LOAD_RE: OnceLock<Option<Regex>> = OnceLock::new();
static UPTIME_RE: OnceLock<Option<Regex>> = OnceLock::new();

fn run_cmd_with_timeout(cmd: &str, args: &[&str], timeout_secs: u64) -> Option<Vec<u8>> {
    let mut child = Command::new(cmd)
        .args(args)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .ok()?;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(timeout_secs);
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                if !status.success() {
                    return None;
                }
                use std::io::Read;
                let mut buf = Vec::new();
                if let Some(mut out) = child.stdout.take() {
                    let _ = out.read_to_end(&mut buf);
                }
                return Some(buf);
            }
            Ok(None) => {
                if std::time::Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return None;
                }
                std::thread::sleep(std::time::Duration::from_millis(25));
            }
            Err(_) => return None,
        }
    }
}

fn has_termux_api_app() -> bool {
    *HAS_TERMUX_API.get_or_init(|| {
        run_cmd_with_timeout("pm", &["list", "packages", "com.termux.api"], 2)
            .map(|b| String::from_utf8_lossy(&b).contains("com.termux.api"))
            .unwrap_or(false)
    })
}

fn read_linux_cpu_pct() -> Option<f64> {
    if let Ok(text) = fs::read_to_string("/proc/stat") {
        if let Some(first) = text.lines().next() {
            let vals: Vec<u64> = first
                .split_whitespace()
                .skip(1)
                .take(7)
                .filter_map(|s| s.parse().ok())
                .collect();
            if vals.len() >= 5 {
                let idle = vals[3] + vals[4];
                let total: u64 = vals.iter().sum();
                let mut guard = LAST_CPU.get_or_init(|| Mutex::new(None)).lock();
                let prev = *guard;
                *guard = Some((idle, total));
                if let Some((pi, pt)) = prev {
                    let di = idle.saturating_sub(pi);
                    let dt = total.saturating_sub(pt);
                    if dt > 0 {
                        let pct = 100.0 * (1.0 - (di as f64) / (dt as f64));
                        return Some((pct * 10.0).round() / 10.0);
                    }
                } else {
                    return Some(0.0);
                }
            }
        }
    }

    // Fallback: 1-min load average via `uptime` (Android 8+ SELinux hides /proc/stat)
    if let Some(out) = run_cmd_with_timeout("uptime", &[], 2) {
        let s = String::from_utf8_lossy(&out);
        let re_opt = LOAD_RE.get_or_init(|| Regex::new(r"load average:\s*([0-9.]+)").ok());
        if let Some(c) = re_opt.as_ref().and_then(|r| r.captures(&s)).and_then(|c| c.get(1)) {
            if let Ok(load1) = c.as_str().parse::<f64>() {
                let cores = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1) as f64;
                let pct = (load1 / cores * 100.0).min(100.0);
                return Some((pct * 10.0).round() / 10.0);
            }
        }
    }
    None
}

fn read_linux_mem() -> Value {
    let Ok(text) = fs::read_to_string("/proc/meminfo") else {
        return json!({});
    };
    let mut total_kb = 0u64;
    let mut avail_kb = 0u64;
    let mut free_kb = 0u64;
    for line in text.lines() {
        let Some((k, v)) = line.split_once(':') else { continue };
        let num = v.split_whitespace().next().and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
        match k {
            "MemTotal" => total_kb = num,
            "MemAvailable" => avail_kb = num,
            "MemFree" => free_kb = num,
            _ => {}
        }
    }
    let eff_avail = if avail_kb > 0 { avail_kb } else { free_kb };
    let total_mb = ((total_kb as f64 / 1024.0) * 10.0).round() / 10.0;
    let avail_mb = ((eff_avail as f64 / 1024.0) * 10.0).round() / 10.0;
    let used_mb = ((total_mb - avail_mb).max(0.0) * 10.0).round() / 10.0;
    let used_pct = if total_mb > 0.0 {
        ((used_mb / total_mb * 100.0) * 10.0).round() / 10.0
    } else {
        0.0
    };
    json!({
        "total_mb": total_mb,
        "available_mb": avail_mb,
        "used_mb": used_mb,
        "used_pct": used_pct,
    })
}

fn read_uptime_seconds() -> Option<i64> {
    if let Ok(text) = fs::read_to_string("/proc/uptime") {
        if let Some(first) = text.split_whitespace().next() {
            if let Ok(f) = first.parse::<f64>() {
                return Some(f as i64);
            }
        }
    }
    if let Some(out) = run_cmd_with_timeout("uptime", &[], 2) {
        let s = String::from_utf8_lossy(&out);
        let re_opt = UPTIME_RE.get_or_init(|| Regex::new(r"up\s+(?:(\d+)\s+days?,\s*)?(?:(\d+):(\d+)|(\d+)\s+min)").ok());
        if let Some(cap) = re_opt.as_ref().and_then(|r| r.captures(&s)) {
            let days = cap.get(1).and_then(|m| m.as_str().parse::<i64>().ok()).unwrap_or(0);
            let hrs = cap.get(2).and_then(|m| m.as_str().parse::<i64>().ok()).unwrap_or(0);
            let mins = cap
                .get(3)
                .or_else(|| cap.get(4))
                .and_then(|m| m.as_str().parse::<i64>().ok())
                .unwrap_or(0);
            return Some(days * 86400 + hrs * 3600 + mins * 60);
        }
    }
    None
}

fn read_battery() -> Value {
    let cache = BATTERY_CACHE.get_or_init(|| TtlCache::new(30, 8));
    if let Some(hit) = cache.get(&"bat".to_string()) {
        return hit;
    }
    let val = read_battery_uncached();
    cache.insert("bat".to_string(), val.clone());
    val
}

fn read_battery_uncached() -> Value {
    // 1. Optional Termux:API battery telemetry ONLY when com.termux.api companion APK is installed
    if has_termux_api_app() {
        if let Some(stdout) = run_cmd_with_timeout("termux-battery-status", &[], 2) {
            if let Ok(data) = serde_json::from_slice::<Value>(&stdout) {
                if data.get("percentage").is_some() {
                    return json!({
                        "percentage": data.get("percentage").cloned().unwrap_or(Value::Null),
                        "temperature_c": data.get("temperature").cloned().unwrap_or(Value::Null),
                        "status": data.get("status").cloned().unwrap_or_else(|| json!("unknown")),
                        "plugged": data.get("plugged").cloned().unwrap_or_else(|| json!("unknown")),
                        "health": data.get("health").cloned().unwrap_or(Value::Null),
                        "source": "termux-api",
                    });
                }
            }
        }
    }

    // 2. Direct Linux/Android sysfs fallback
    let ps = Path::new("/sys/class/power_supply");
    if ps.is_dir() {
        if let Ok(entries) = fs::read_dir(ps) {
            for ent in entries.flatten() {
                let cap_f = ent.path().join("capacity");
                if cap_f.is_file() {
                    if let Ok(cap_s) = fs::read_to_string(&cap_f) {
                        if let Ok(pct) = cap_s.trim().parse::<i64>() {
                            let temp_c = fs::read_to_string(ent.path().join("temp"))
                                .ok()
                                .and_then(|s| s.trim().parse::<f64>().ok())
                                .map(|t| (t / 10.0 * 10.0).round() / 10.0);
                            let status = fs::read_to_string(ent.path().join("status"))
                                .unwrap_or_else(|_| "unknown".into())
                                .trim()
                                .to_string();
                            return json!({
                                "percentage": pct,
                                "temperature_c": temp_c,
                                "status": status,
                                "plugged": status,
                                "source": "sysfs",
                            });
                        }
                    }
                }
            }
        }
    }
    json!({
        "percentage": Value::Null,
        "temperature_c": Value::Null,
        "status": "unavailable",
        "plugged": "unavailable",
        "source": "none",
    })
}

#[cfg(unix)]
fn read_unix_ifaddrs() -> Vec<(String, String)> {
    use std::ffi::CStr;
    let mut out = Vec::new();
    let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
    unsafe {
        if libc::getifaddrs(&mut head) != 0 {
            return out;
        }
        let mut cur = head;
        while !cur.is_null() {
            let ifa = &*cur;
            if !ifa.ifa_addr.is_null() && (*ifa.ifa_addr).sa_family as i32 == libc::AF_INET {
                let name = if !ifa.ifa_name.is_null() {
                    CStr::from_ptr(ifa.ifa_name).to_string_lossy().into_owned()
                } else {
                    String::new()
                };
                let sin = &*(ifa.ifa_addr as *const libc::sockaddr_in);
                let ip = std::net::Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
                let addr = ip.to_string();
                if !addr.starts_with("127.") {
                    out.push((name, addr));
                }
            }
            cur = ifa.ifa_next;
        }
        libc::freeifaddrs(head);
    }
    out
}

fn read_network_ips(public_url: Option<&str>) -> Value {
    let mut ips: Vec<String> = Vec::new();
    let mut tailscale_ip: Option<String> = None;
    let mut lan_ip: Option<String> = None;

    #[cfg(unix)]
    {
        for (iface, addr) in read_unix_ifaddrs() {
            ips.push(format!("{iface}: {addr}"));
            if addr.starts_with("100.") && (iface.contains("tun") || iface.contains("tailscale")) {
                tailscale_ip = Some(addr);
            } else if (addr.starts_with("192.168.") || addr.starts_with("10.") || addr.starts_with("172."))
                && lan_ip.is_none()
            {
                lan_ip = Some(addr);
            }
        }
    }

    if ips.is_empty() {
        if let Some(out) = run_cmd_with_timeout("ifconfig", &[], 2) {
            let s = String::from_utf8_lossy(&out);
            let re = Regex::new(r"inet\s+(?:addr:)?([0-9.]+)").ok();
            let mut cur_iface: Option<String> = None;
            for line in s.lines() {
                if !line.is_empty() && !line.starts_with(char::is_whitespace) && line.contains(':') {
                    cur_iface = line.split(':').next().map(|x| x.trim().to_string());
                } else if let Some(iface) = &cur_iface {
                    if let Some(m) = re.as_ref().and_then(|r| r.captures(line)).and_then(|c| c.get(1)) {
                        let addr = m.as_str().to_string();
                        if addr.starts_with("127.") {
                            continue;
                        }
                        ips.push(format!("{iface}: {addr}"));
                        if addr.starts_with("100.") && (iface.contains("tun") || iface.contains("tailscale")) {
                            tailscale_ip = Some(addr);
                        } else if (addr.starts_with("192.168.") || addr.starts_with("10.") || addr.starts_with("172."))
                            && lan_ip.is_none()
                        {
                            lan_ip = Some(addr);
                        }
                    }
                }
            }
        }
    }

    if lan_ip.is_none() {
        if let Ok(sock) = UdpSocket::bind("0.0.0.0:0") {
            if sock.connect("8.8.8.8:80").is_ok() {
                if let Ok(local) = sock.local_addr() {
                    let ip_s = local.ip().to_string();
                    if !ips.iter().any(|x| x.contains(&ip_s)) {
                        ips.push(ip_s.clone());
                    }
                    lan_ip = Some(ip_s);
                }
            }
        }
    }

    json!({
        "interfaces": ips,
        "lan_ip": lan_ip,
        "tailscale_ip": tailscale_ip,
        "public_url": public_url.map(str::trim).filter(|s| !s.is_empty()),
    })
}

fn read_hostname() -> String {
    if let Ok(s) = fs::read_to_string("/proc/sys/kernel/hostname") {
        let h = s.trim();
        if !h.is_empty() {
            return h.to_string();
        }
    }
    std::env::var("HOSTNAME").or_else(|_| std::env::var("COMPUTERNAME")).unwrap_or_else(|_| "alpha-cloud".into())
}

pub fn collect_telemetry(cfg: &AppConfig) -> Value {
    let battery = read_battery();
    let temp_c = battery["temperature_c"].as_f64();
    let mut thermal_state = "normal";
    if let Some(t) = temp_c {
        if t >= cfg.thermal.critical_temp_c {
            thermal_state = "critical";
        } else if t >= cfg.thermal.throttle_temp_c {
            thermal_state = "throttle";
        } else if t >= cfg.thermal.warn_temp_c {
            thermal_state = "warm";
        }
    }

    json!({
        "timestamp": now_ts(),
        "hostname": read_hostname(),
        "platform": format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH),
        "arch": std::env::consts::ARCH,
        "engine": "rust-alpha-cloud",
        "uptime_seconds": read_uptime_seconds(),
        "cpu_pct": read_linux_cpu_pct(),
        "memory": read_linux_mem(),
        "battery": battery,
        "thermal_state": thermal_state,
        "network": read_network_ips(cfg.server.public_url.as_deref()),
    })
}
