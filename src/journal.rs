//! Watching over time: an event journal, watched targets (ping + TCP ports), presence of every LAN device,
//! link counters per minute, a syslog receiver (Wi-Fi access points) and DHCP events from the dnsmasq log.
//! Everything is kept in bounded rings, in memory; only the journal is saved (with the other state files).
//! Lock order: `crate::STATE` before `J`, never the reverse.
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fs;
use std::net::{IpAddr, SocketAddr, TcpStream, UdpSocket};
use std::process::{Command, Stdio};
use std::sync::{LazyLock, Mutex, MutexGuard};
use std::thread;
use std::time::Duration;

use crate::{cfg, current_leases, is_local, lock, now, parse_arp, push_capped};

const MAX_EVENTS: usize = 5000;
const MAX_TARGETS: usize = 32;
const MAX_PORTS: usize = 8;
const PTS_WATCH: usize = 2880; // 24 h at 30 s
const PTS_LINK: usize = 1440; // 24 h at 1 min
const MAX_LINKS: usize = 16;
const MAX_CHANGES: usize = 300;
const MAX_SYSLOG: usize = 2000;
const STRIP: usize = 288; // 24 h in 5 min buckets
// shortcut: fixed thresholds (per interface and minute), to make configurable if they prove noisy
const STORM_PER_MIN: u64 = 60_000; // multicast received, i.e. 1000 packets/s
const DROPS_PER_MIN: u64 = 500;

#[derive(Serialize, Deserialize, Clone)]
pub struct Ev {
    pub ts: f64,
    pub kind: String,    // watch, presence, wifi, mdns, link, dhcp, quota
    pub key: String,     // what it is about: MAC, IP, target or interface name
    pub subject: String, // display name
    pub detail: String,
    pub bad: bool,
}

/// State of a check with hysteresis: down after `n` failures in a row, up at the first success.
#[derive(Default, Clone)]
pub struct Flip {
    pub state: Option<bool>,
    pub since: f64,
    fails: u8,
}

impl Flip {
    /// The new state when it changes from a known one; the first observation sets it silently.
    pub fn update(&mut self, ok: bool, t: f64, n: u8) -> Option<bool> {
        if ok {
            self.fails = 0;
        } else {
            self.fails = self.fails.saturating_add(1);
        }
        let next = if ok { true } else if self.fails >= n { false } else { return None };
        if self.state == Some(next) {
            return None;
        }
        let was = self.state.replace(next);
        self.since = t;
        was.map(|_| next)
    }
}

pub struct Sample {
    pub ms: Option<f32>,
    pub ports: u8, // bit i: port i answered
}

pub struct Target {
    pub name: String,
    pub ip: String,
    pub ports: Vec<u16>,
    pub ping: Flip,
    pub port_state: Vec<Flip>,
    pub hist: VecDeque<Sample>,
    pub hist_end: f64, // time of the last sample
}

impl Target {
    /// A target is up when all its ports answer, or (without ports) when it answers ping.
    fn sample_ok(&self, s: &Sample) -> bool {
        if self.ports.is_empty() { s.ms.is_some() } else { s.ports.count_ones() as usize == self.ports.len() }
    }
    pub fn up(&self) -> Option<bool> {
        if self.ports.is_empty() { self.ping.state } else if self.port_state.iter().any(|f| f.state.is_none()) { None } else { Some(self.port_state.iter().all(|f| f.state == Some(true))) }
    }
}

#[derive(Default)]
pub struct Presence {
    pub flip: Flip,
    pub changes: VecDeque<(f64, bool)>,
    conflict: bool,
}

#[derive(Default)]
pub struct LinkHist {
    prev: Option<[u64; 5]>,
    pub mins: VecDeque<[u32; 5]>, // per minute: carrier changes, drops, missed, errors, multicast
    last_alarm: f64,
}

#[derive(Clone, Serialize)]
pub struct Svc {
    pub stype: String,
    pub name: Option<String>, // friendly name (TXT fn=)
    pub host: Option<String>,
    pub ip: Option<String>,
    pub port: Option<u16>,
    pub first_seen: f64,
    pub last_seen: f64,
}

#[derive(Default)]
pub struct Journal {
    pub events: VecDeque<Ev>,
    pub targets: Vec<Target>,
    pub presence: HashMap<String, Presence>, // MAC -> presence
    pub links: BTreeMap<String, LinkHist>,
    pub syslog: VecDeque<(f64, String, String)>, // (ts, sender, line)
    pub dhcp_ip: HashMap<String, String>,        // MAC -> last acknowledged IP
    pub mdns: HashMap<String, Svc>,              // instance -> service
    pub mdns_hosts: HashMap<String, String>,     // host.local -> IPv4
    pub mdns_types: Vec<String>,                 // types queried
    saved: (usize, f64, usize),                  // signature of the journal last saved
}

pub static J: LazyLock<Mutex<Journal>> = LazyLock::new(Default::default);

pub fn jlock() -> MutexGuard<'static, Journal> {
    J.lock().unwrap_or_else(|e| e.into_inner())
}

impl Journal {
    pub fn push(&mut self, kind: &str, key: &str, subject: &str, detail: String, bad: bool) {
        self.push_at(now(), kind, key, subject, detail, bad);
    }
    pub fn push_at(&mut self, ts: f64, kind: &str, key: &str, subject: &str, detail: String, bad: bool) {
        let ev = Ev { ts, kind: kind.into(), key: key.into(), subject: subject.into(), detail, bad };
        push_capped(&mut self.events, ev, MAX_EVENTS);
    }
}

// --- configuration ---
/// `name=ip:port,port name=ip` (IPv6 as `[addr]:port`) -> targets; malformed entries are ignored.
pub fn parse_watch(s: &str) -> Vec<(String, String, Vec<u16>)> {
    s.split_whitespace().filter_map(|w| {
        let (name, rest) = w.split_once('=')?;
        let (ip, ports) = match rest.strip_prefix('[') {
            Some(r) => { let (a, p) = r.split_once(']')?; (a, p.strip_prefix(':').unwrap_or("")) }
            None => rest.split_once(':').unwrap_or((rest, "")),
        };
        let ip: IpAddr = ip.parse().ok()?;
        let ports: Vec<u16> = ports.split(',').filter(|p| !p.is_empty()).map(|p| p.parse().ok()).collect::<Option<_>>()?;
        (!name.is_empty() && ports.len() <= MAX_PORTS).then(|| (name.to_string(), ip.to_string(), ports))
    }).take(MAX_TARGETS).collect()
}

pub fn init() {
    let mut j = jlock();
    j.targets = parse_watch(&crate::env("VIGIE_WATCH", "")).into_iter().map(|(name, ip, ports)| Target {
        port_state: vec![Flip::default(); ports.len()], name, ip, ports, ping: Flip::default(), hist: VecDeque::new(), hist_end: 0.0,
    }).collect();
    if let Some(ev) = crate::read_json::<VecDeque<Ev>>(&format!("{}/events.json", cfg().state_dir)) {
        j.events = ev;
        while j.events.len() > MAX_EVENTS {
            j.events.pop_front();
        }
        j.saved = signature(&j);
    }
    let e = lock();
    j.dhcp_ip = e.devices.iter().filter_map(|(m, d)| Some((m.to_lowercase(), d.ip.clone()?))).collect();
}

/// What changes when the journal changes: length, then time and text of the last event (a Wi-Fi twin enriches it in place).
fn signature(j: &Journal) -> (usize, f64, usize) {
    j.events.back().map_or((0, 0.0, 0), |e| (j.events.len(), e.ts, e.detail.len()))
}

/// Saves the journal if it changed since the last save (called every 5 min: at most 5 min lost on a restart or power cut).
pub fn save() {
    let data = {
        let mut j = jlock();
        let sig = signature(&j);
        if sig == j.saved {
            return;
        }
        j.saved = sig;
        serde_json::to_vec(&j.events)
    };
    if let Ok(data) = data {
        let path = format!("{}/events.json", cfg().state_dir);
        let tmp = format!("{path}.tmp");
        if let Err(err) = fs::write(&tmp, data).and_then(|_| fs::rename(&tmp, &path)) {
            eprintln!("vigie: cannot save events.json: {err}");
        }
    }
}

// --- the 30 s loop: watched targets, presence; every minute: link counters ---
fn check(ip: &str, ports: &[u16]) -> Sample {
    let ms = crate::ping(ip, None).map(|m| m as f32);
    let mut bits = 0u8;
    for (i, &p) in ports.iter().enumerate() {
        let ok = ip.parse::<IpAddr>().is_ok_and(|a| TcpStream::connect_timeout(&SocketAddr::new(a, p), Duration::from_secs(2)).is_ok());
        if ok {
            bits |= 1 << i;
        }
    }
    Sample { ms, ports: bits }
}

pub fn monitor() {
    let probe = UdpSocket::bind("0.0.0.0:0").ok();
    let mut step = 0u64;
    loop {
        let t0 = now();
        watch_round();
        presence_round(probe.as_ref());
        if step % 2 == 0 {
            links_round();
        }
        step += 1;
        thread::sleep(Duration::from_secs_f64((30.0 - (now() - t0)).clamp(1.0, 30.0)));
    }
}

fn watch_round() {
    let list: Vec<(String, Vec<u16>)> = jlock().targets.iter().map(|c| (c.ip.clone(), c.ports.clone())).collect();
    let samples: Vec<Sample> = thread::scope(|s| {
        let h: Vec<_> = list.iter().map(|(ip, ports)| s.spawn(move || check(ip, ports))).collect();
        h.into_iter().map(|h| h.join().unwrap_or(Sample { ms: None, ports: 0 })).collect()
    });
    let t = now();
    let mut j = jlock();
    let mut evs = vec![];
    for (c, s) in j.targets.iter_mut().zip(samples) {
        if let Some(up) = c.ping.update(s.ms.is_some(), t, 2) {
            evs.push((c.ip.clone(), c.name.clone(), format!("ping {}", if up { "answers again" } else { "no longer answers" }), !up && c.ports.is_empty()));
        }
        for (i, f) in c.port_state.iter_mut().enumerate() {
            if let Some(up) = f.update(s.ports & (1 << i) != 0, t, 2) {
                evs.push((c.ip.clone(), c.name.clone(), format!("port {} {}", c.ports[i], if up { "open again" } else { "no longer answers" }), !up));
            }
        }
        push_capped(&mut c.hist, s, PTS_WATCH);
        c.hist_end = t;
    }
    for (key, name, detail, bad) in evs {
        j.push("watch", &key, &name, detail, bad);
    }
}

/// `ip -4 neigh` -> IP -> (MAC, state).
pub fn parse_neigh4(text: &str) -> HashMap<String, (Option<String>, String)> {
    text.lines().filter_map(|l| {
        let t: Vec<&str> = l.split_whitespace().collect();
        let ip = t.first()?.parse::<std::net::Ipv4Addr>().ok()?.to_string();
        let mac = t.iter().position(|&w| w == "lladdr").and_then(|i| t.get(i + 1)).map(|m| m.to_lowercase());
        Some((ip, (mac, t.last()?.to_string())))
    }).collect()
}

/// Every LAN device: is its MAC answering ARP at its address? A one-byte UDP datagram (port 9, discard) every round
/// makes the kernel check the neighbour; its state is read at the next round. No process per device.
fn presence_round(probe: Option<&UdpSocket>) {
    let out = Command::new("ip").args(["-4", "neigh", "show"]).stderr(Stdio::null()).output().map(|o| String::from_utf8_lossy(&o.stdout).into_owned()).unwrap_or_default();
    let neigh = parse_neigh4(&out);
    let leases: Vec<(String, String)> = current_leases().into_iter().filter(|l| is_local(&l.1)).collect();
    let arp = parse_arp(&fs::read_to_string("/proc/net/arp").unwrap_or_default());
    let (names, own): (HashMap<String, String>, Vec<String>) = {
        let e = lock();
        (e.devices.iter().filter_map(|(m, d)| Some((m.to_lowercase(), d.name.clone()?))).collect(), e.addresses.iter().map(|a| a.3.clone()).collect())
    };
    // (mac, ip, from a lease): leases, then the addresses seen in ARP without a lease (static IPs)
    let mut targets: Vec<(String, String, bool)> = leases.iter().map(|(m, ip)| (m.clone(), ip.clone(), true)).collect();
    for (ip, mac, _) in arp.iter().filter(|a| is_local(&a.0) && !own.contains(&a.0)) {
        if !targets.iter().any(|x| x.0 == *mac || x.1 == *ip) {
            targets.push((mac.clone(), ip.clone(), false));
        }
    }
    let t = now();
    let mut j = jlock();
    let mut evs = vec![];
    for (mac, ip, leased) in &targets {
        let (seen_mac, state) = neigh.get(ip).cloned().unwrap_or((None, "NONE".into()));
        let alive = matches!(state.as_str(), "REACHABLE" | "STALE" | "DELAY" | "PROBE" | "PERMANENT");
        let p = j.presence.entry(mac.clone()).or_default();
        let other = alive && *leased && seen_mac.as_deref().is_some_and(|m| m != mac);
        let name = names.get(mac).cloned().unwrap_or_else(|| ip.clone());
        if other && !p.conflict {
            evs.push((mac.clone(), name.clone(), "dhcp", format!("{ip} is answered by another MAC ({})", seen_mac.clone().unwrap_or_default()), true));
        }
        p.conflict = other;
        let before = p.flip.state;
        let ok = alive && seen_mac.as_deref().is_none_or(|m| m == mac);
        if let Some(up) = p.flip.update(ok, t, 3) {
            evs.push((mac.clone(), name, "presence", format!("{ip} {}", if up { "back on the network" } else { "left the network" }), false));
        }
        if p.flip.state != before {
            push_capped(&mut p.changes, (t, p.flip.state == Some(true)), MAX_CHANGES);
        }
    }
    for (key, name, kind, detail, bad) in evs {
        j.push(kind, &key, &name, detail, bad);
    }
    drop(j);
    if let Some(s) = probe {
        for (_, ip, _) in &targets {
            if let Ok(a) = ip.parse::<IpAddr>() {
                let _ = s.send_to(&[0], SocketAddr::new(a, 9));
            }
        }
    }
}

fn link_counters(name: &str) -> Option<[u64; 5]> {
    let r = |f: &str| crate::read_u64(&format!("/sys/class/net/{name}/{f}"));
    let s = |f: &str| r(&format!("statistics/{f}")).unwrap_or(0);
    Some([r("carrier_changes")?, s("rx_dropped") + s("tx_dropped"), s("rx_missed_errors"), s("rx_errors") + s("tx_errors"), s("multicast")])
}

fn links_round() {
    let names: Vec<String> = fs::read_dir("/sys/class/net").into_iter().flatten().flatten()
        .map(|i| i.file_name().to_string_lossy().into_owned()).filter(|n| n != "lo").collect();
    let t = now();
    let mut j = jlock();
    let mut evs = vec![];
    for name in names {
        let Some(cur) = link_counters(&name) else { continue };
        if !j.links.contains_key(&name) && j.links.len() >= MAX_LINKS {
            continue;
        }
        let l = j.links.entry(name.clone()).or_default();
        if let Some(prev) = l.prev {
            let d: [u64; 5] = std::array::from_fn(|i| cur[i].saturating_sub(prev[i]));
            push_capped(&mut l.mins, d.map(|v| v.min(u32::MAX as u64) as u32), PTS_LINK);
            if d[0] > 0 {
                let st = fs::read_to_string(format!("/sys/class/net/{name}/operstate")).unwrap_or_default();
                let speed = fs::read_to_string(format!("/sys/class/net/{name}/speed")).ok().and_then(|s| s.trim().parse::<i64>().ok()).filter(|&s| s > 0);
                let st = st.trim();
                evs.push((name.clone(), format!("link changed {} time(s), now {st}{}", d[0], speed.map(|s| format!(" at {s} Mb/s")).unwrap_or_default()), st != "up"));
            }
            if (d[4] > STORM_PER_MIN || d[1] + d[2] > DROPS_PER_MIN) && t - l.last_alarm > 600.0 {
                l.last_alarm = t;
                evs.push((name.clone(), format!("in 1 min: {} multicast packets, {} dropped, {} missed", d[4], d[1], d[2]), true));
            }
        }
        l.prev = Some(cur);
    }
    for (name, detail, bad) in evs {
        j.push("link", &name, &name, detail, bad);
    }
}

/// Sums over 24 h for an interface: (carrier changes, drops, missed, errors).
pub fn link_sums(j: &Journal, name: &str) -> Option<[u64; 4]> {
    let l = j.links.get(name)?;
    Some(l.mins.iter().fold([0u64; 4], |mut a, m| { for i in 0..4 { a[i] += m[i] as u64; } a }))
}

// --- 24 h strips (5 min buckets), oldest first ---
/// From state changes: 1 = up the whole bucket, 0 = down at some point, null = unknown.
pub fn strip_changes(changes: &VecDeque<(f64, bool)>, t: f64) -> Vec<Option<u8>> {
    (0..STRIP).map(|b| {
        let (t0, t1) = (t - ((STRIP - b) * 300) as f64, t - ((STRIP - b - 1) * 300) as f64);
        let at_start = changes.iter().rev().find(|c| c.0 <= t0).map(|c| c.1);
        let inside: Vec<bool> = changes.iter().filter(|c| c.0 > t0 && c.0 < t1).map(|c| c.1).collect();
        if at_start.is_none() && inside.is_empty() { return None; }
        let down = at_start == Some(false) || inside.contains(&false);
        Some(u8::from(!down))
    }).collect()
}

/// From samples every 30 s (the last at `end`): 1 = all fine in the bucket, 0 = at least one failure, null = no sample.
fn strip_samples(c: &Target, t: f64) -> Vec<Option<u8>> {
    let mut v = vec![None; STRIP];
    for (i, s) in c.hist.iter().rev().enumerate() {
        let age = t - (c.hist_end - 30.0 * i as f64);
        if age < 0.0 || age >= (STRIP * 300) as f64 {
            continue;
        }
        let b = STRIP - 1 - (age / 300.0) as usize;
        let ok = u8::from(c.sample_ok(s));
        v[b] = Some(v[b].map_or(ok, |x: u8| x.min(ok)));
    }
    v
}

pub fn watch_json(j: &Journal, detail: Option<&str>) -> Value {
    let t = now();
    json!(j.targets.iter().filter(|c| detail.is_none_or(|n| n == c.name)).map(|c| {
        let ok = c.hist.iter().filter(|s| c.sample_ok(s)).count();
        let mut v = json!({
            "name": c.name, "ip": c.ip, "up": c.up(),
            "ping": {"up": c.ping.state, "ms": c.hist.back().and_then(|s| s.ms), "since": c.ping.since},
            "ports": c.ports.iter().zip(&c.port_state).map(|(p, f)| json!({"port": p, "up": f.state, "since": f.since})).collect::<Vec<_>>(),
            "availability_24h": if c.hist.is_empty() { Value::Null } else { json!(ok as f64 / c.hist.len() as f64) },
            "strip": strip_samples(c, t),
        });
        if detail.is_some() {
            // last hour, every 30 s: latency (null = no answer) and ports answering
            v["last_hour"] = json!(c.hist.iter().rev().take(120).rev().map(|s| json!([s.ms, s.ports])).collect::<Vec<_>>());
        }
        v
    }).collect::<Vec<_>>())
}

pub fn presence_json(j: &Journal, mac: &str) -> Value {
    let Some(p) = j.presence.get(&mac.to_lowercase()) else { return Value::Null };
    let t = now();
    json!({
        "online": p.flip.state, "since": p.flip.since,
        "changes_24h": p.changes.iter().filter(|c| t - c.0 < 86400.0).count(),
        "strip": strip_changes(&p.changes, t),
    })
}

/// Events, newest first, filtered.
pub fn events_json(j: &Journal, since: f64, kind: Option<&str>, q: Option<&str>, bad_only: bool, limit: usize) -> Value {
    let q = q.map(str::to_lowercase);
    json!(j.events.iter().rev()
        .take_while(|e| e.ts >= since)
        .filter(|e| kind.is_none_or(|k| k == e.kind) && (!bad_only || e.bad))
        .filter(|e| q.as_ref().is_none_or(|q| [&e.key, &e.subject, &e.detail].iter().any(|s| s.to_lowercase().contains(q.as_str()))))
        .take(limit).collect::<Vec<_>>())
}

pub fn links_json(j: &Journal, iface: Option<&str>) -> Value {
    json!(j.links.iter().filter(|(n, _)| iface.is_none_or(|i| i == n.as_str())).map(|(n, l)| {
        let s = link_sums(j, n).unwrap_or_default();
        let last: Vec<_> = l.mins.iter().rev().take(60).rev().collect();
        (n.clone(), json!({
            "carrier_changes_24h": s[0], "drops_24h": s[1], "missed_24h": s[2], "errors_24h": s[3],
            "multicast_24h": l.mins.iter().map(|m| m[4] as u64).sum::<u64>(),
            // last hour, per minute: [carrier changes, drops, missed, errors, multicast]
            "last_hour": last,
        }))
    }).collect::<BTreeMap<_, _>>())
}

// --- syslog (UDP, RFC 3164 or 5424 lines): kept as is, Wi-Fi association events become journal events ---
/// Wi-Fi event in a log line: (action, MAC, detail). Broadcom/Asuswrt (`wlceventd: ... eth6: Disassoc AA:BB:..., status: 0, reason: ... (8), rssi:-71`)
/// and hostapd (`wlan0: STA aa:bb:... IEEE 802.11: disassociated`).
pub fn parse_wifi(line: &str) -> Option<(String, String, String)> {
    let is_mac = |s: &str| s.len() == 17 && s.bytes().enumerate().all(|(i, c)| if i % 3 == 2 { c == b':' } else { c.is_ascii_hexdigit() });
    let words: Vec<&str> = line.split_whitespace().collect();
    for (i, w) in words.iter().enumerate() {
        let Some(next) = words.get(i + 1).map(|n| n.trim_end_matches(',')) else { break };
        let lw = w.to_lowercase();
        let action = ["disassoc", "reassoc", "assoc", "deauth"].into_iter().find(|a| lw.starts_with(a));
        if let (Some(a), true) = (action, is_mac(next)) {
            let iface = i.checked_sub(1).map(|k| words[k].trim_end_matches(':')).filter(|s| !s.contains('(')).unwrap_or("");
            let reason = line.find("reason: ").map(|k| line[k + 8..].split(", rssi").next().unwrap_or("").trim().to_string());
            let rssi = line.find("rssi:").map(|k| line[k + 5..].split(|c: char| c != '-' && !c.is_ascii_digit()).next().unwrap_or("").to_string()).filter(|r| !r.is_empty() && r != "0");
            let detail = [Some(iface.to_string()).filter(|s| !s.is_empty()), reason, rssi.map(|r| format!("rssi {r} dBm"))].into_iter().flatten().collect::<Vec<_>>().join(", ");
            return Some((a.to_string(), next.to_lowercase(), detail));
        }
        if *w == "STA" && is_mac(next) {
            let rest = words[i + 2..].join(" ").to_lowercase();
            let a = ["disassociated", "deauthenticated", "associated"].into_iter().find(|a| rest.contains(a))?;
            let a = match a { "disassociated" => "disassoc", "deauthenticated" => "deauth", _ => "assoc" };
            return Some((a.to_string(), next.to_lowercase(), words.get(i.wrapping_sub(1)).map(|s| s.trim_end_matches(':').to_string()).unwrap_or_default()));
        }
    }
    None
}

/// Strips the `<PRI>` prefix.
fn strip_pri(l: &str) -> &str {
    l.strip_prefix('<').and_then(|r| r.split_once('>')).filter(|(p, _)| crate::digits(p)).map_or(l, |(_, r)| r)
}

pub fn syslog() {
    let addr = crate::env("VIGIE_SYSLOG", "");
    if addr.is_empty() {
        return;
    }
    let from: Vec<String> = crate::env("VIGIE_SYSLOG_FROM", "").split_whitespace().map(String::from).collect();
    let s = match UdpSocket::bind(&addr) {
        Ok(s) => s,
        Err(e) => return eprintln!("vigie: syslog on {addr}: {e}"),
    };
    let mut buf = [0u8; 2048];
    loop {
        let Ok((n, src)) = s.recv_from(&mut buf) else { continue };
        let ip = src.ip().to_string();
        if !(if from.is_empty() { is_local(&ip) } else { from.contains(&ip) }) {
            continue;
        }
        let text = String::from_utf8_lossy(&buf[..n]);
        let line: String = strip_pri(text.trim_end()).chars().take(400).collect();
        let wifi = parse_wifi(&line);
        let names = wifi.as_ref().map(|(_, mac, _)| {
            let e = lock();
            let n = |m: &str| e.devices.iter().find(|(k, _)| k.to_lowercase() == m).and_then(|(_, d)| d.name.clone().or(d.ip.clone()));
            (n(mac).unwrap_or_else(|| mac.clone()), e.devices.values().find(|d| d.ip.as_deref() == Some(ip.as_str())).and_then(|d| d.name.clone()).or_else(|| cfg().names.get(&ip).cloned()).unwrap_or_else(|| ip.clone()))
        });
        let mut j = jlock();
        if let (Some((a, mac, detail)), Some((who, ap))) = (wifi, names) {
            let text = format!("{a} via {ap}{}", if detail.is_empty() { String::new() } else { format!(" ({detail})") });
            wifi_event(&mut j, &mac, &who, &text, a == "disassoc" || a == "deauth", now());
        }
        push_capped(&mut j.syslog, (now(), ip, line), MAX_SYSLOG);
    }
}

/// Asuswrt logs each (dis)association several times (wlceventd and hostapd): the same device, action and access point
/// within 5 s make one event, with the most detailed text (reason, signal).
fn wifi_event(j: &mut Journal, mac: &str, who: &str, text: &str, bad: bool, t: f64) {
    let head = |s: &str| s.split(" (").next().unwrap_or("").to_string();
    let twin = j.events.iter_mut().rev().take_while(|e| t - e.ts < 5.0).find(|e| e.kind == "wifi" && e.key == mac && head(&e.detail) == head(text));
    match twin {
        Some(e) => {
            if text.len() > e.detail.len() {
                e.detail = text.into();
            }
        }
        None => j.push_at(t, "wifi", mac, who, text.into(), bad),
    }
}

pub fn syslog_json(j: &Journal, q: Option<&str>, since: f64, limit: usize) -> Value {
    let q = q.map(str::to_lowercase);
    json!(j.syslog.iter().rev().take_while(|l| l.0 >= since)
        .filter(|l| q.as_ref().is_none_or(|q| l.2.to_lowercase().contains(q.as_str()) || l.1.contains(q.as_str())))
        .take(limit).map(|(ts, from, l)| json!({"ts": ts, "from": from, "line": l})).collect::<Vec<_>>())
}

// --- DHCP events (lines of the dnsmasq log) ---
/// `dnsmasq-dhcp[1]: [serial] DHCPACK(eth0) 192.0.2.5 aa:bb:... name` -> (operation, the words after it).
pub fn parse_dhcp(l: &str) -> Option<(&str, Vec<&str>)> {
    let rest = &l[l.find("dnsmasq-dhcp")?..];
    let rest = &rest[rest.find("]: ")? + 3..];
    let mut w = rest.split_whitespace().skip_while(|w| crate::digits(w));
    let op = w.next()?.strip_prefix("DHCP")?;
    let op = op.split('(').next()?;
    Some((op, w.collect()))
}

/// Called with the main state locked (lock order).
pub fn on_dhcp(e: &crate::State, op: &str, args: &[&str]) {
    let name = |mac: &str| e.devices.iter().find(|(k, _)| k.to_lowercase() == mac).and_then(|(_, d)| d.name.clone());
    let mut j = jlock();
    match (op, args) {
        ("ACK", [ip, mac, ..]) if ip.parse::<IpAddr>().is_ok() => {
            let mac = mac.to_lowercase();
            if let Some(old) = j.dhcp_ip.insert(mac.clone(), ip.to_string()).filter(|o| o != ip) {
                let n = name(&mac).unwrap_or_else(|| mac.clone());
                j.push("dhcp", &mac, &n, format!("address changed {old} -> {ip}"), false);
            }
        }
        ("DECLINE", [ip, mac, ..]) => {
            let mac = mac.to_lowercase();
            let n = name(&mac).unwrap_or_else(|| mac.clone());
            j.push("dhcp", &mac, &n, format!("declined {ip}: address already in use on the network"), true);
        }
        ("NAK", [ip, mac, rest @ ..]) => {
            let mac = mac.to_lowercase();
            let n = name(&mac).unwrap_or_else(|| mac.clone());
            j.push("dhcp", &mac, &n, format!("refused {ip} ({})", rest.join(" ")), false);
        }
        ("DISCOVER", [mac, rest @ ..]) if rest.join(" ").contains("no address available") => {
            let mac = mac.to_lowercase();
            let n = name(&mac).unwrap_or_else(|| mac.clone());
            j.push("dhcp", &mac, &n, "no address available in the range".into(), true);
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flip() {
        let mut f = Flip::default();
        assert_eq!(f.update(true, 1.0, 2), None, "first observation is silent");
        assert_eq!(f.update(false, 2.0, 2), None, "one failure is not enough");
        assert_eq!(f.update(false, 3.0, 2), Some(false));
        assert_eq!((f.state, f.since), (Some(false), 3.0));
        assert_eq!(f.update(false, 4.0, 2), None);
        assert_eq!(f.update(true, 5.0, 2), Some(true));
        let mut g = Flip::default();
        assert_eq!((g.update(false, 1.0, 2), g.update(false, 2.0, 2), g.state), (None, None, Some(false)), "down at start: silent");
    }

    #[test]
    fn watch_config() {
        let w = parse_watch("salon=192.0.2.84:8009 nas=192.0.2.10:443,2049 gw=192.0.2.1 v6=[2001:db8::1]:22 bad=x:1 nope=192.0.2.9:99999");
        assert_eq!(w, vec![
            ("salon".into(), "192.0.2.84".into(), vec![8009]),
            ("nas".into(), "192.0.2.10".into(), vec![443, 2049]),
            ("gw".into(), "192.0.2.1".into(), vec![]),
            ("v6".into(), "2001:db8::1".into(), vec![22]),
        ]);
    }

    #[test]
    fn neighbours() {
        let n = parse_neigh4("192.0.2.84 dev lan lladdr 20:DF:B9:18:0E:5F REACHABLE\n192.0.2.67 dev lan FAILED\n192.0.2.9 dev lan lladdr aa:bb:cc:dd:ee:ff STALE\n");
        assert_eq!(n["192.0.2.84"], (Some("20:df:b9:18:0e:5f".into()), "REACHABLE".into()));
        assert_eq!(n["192.0.2.67"], (None, "FAILED".into()));
        assert_eq!(n.len(), 3);
    }

    #[test]
    fn wifi() {
        let l = "Nov 28 17:00:01 wlceventd: wlceventd_proc_event(505): eth6: Disassoc 20:DF:B9:18:0E:5F, status: 0, reason: Disassociated because sending station is leaving (or has left) BSS (8), rssi:-71";
        let (a, mac, d) = parse_wifi(l).expect("asus");
        assert_eq!((a.as_str(), mac.as_str()), ("disassoc", "20:df:b9:18:0e:5f"));
        assert_eq!(d, "eth6, Disassociated because sending station is leaving (or has left) BSS (8), rssi -71 dBm");
        let l = "wlceventd: wlceventd_proc_event(556): eth7: Assoc 20:DF:B9:18:0E:5F, status: Successful (0), rssi:0";
        assert_eq!(parse_wifi(l).map(|w| (w.0, w.2)), Some(("assoc".into(), "eth7".into())));
        let l = "hostapd: wlan0: STA 20:df:b9:18:0e:5f IEEE 802.11: deauthenticated due to local deauth request";
        assert_eq!(parse_wifi(l).map(|w| (w.0, w.1)), Some(("deauth".into(), "20:df:b9:18:0e:5f".into())));
        assert!(parse_wifi("kernel: Assoc nothing here").is_none());
        assert!(parse_wifi("dnsmasq: something else").is_none());
        assert_eq!(strip_pri("<30>Nov 28 x"), "Nov 28 x");
        assert_eq!(strip_pri("<x>y"), "<x>y");
        let mut j = Journal::default();
        let m = "ba:09:53:82:a3:5a";
        wifi_event(&mut j, m, "phone", "disassoc via ap (wl2.1)", true, 100.0);
        wifi_event(&mut j, m, "phone", "disassoc via ap (wl2.1, Disassociated because ... (8))", true, 101.0);
        wifi_event(&mut j, m, "phone", "disassoc via ap (wl2.1)", true, 102.0);
        wifi_event(&mut j, m, "phone", "assoc via ap (wl2.1, rssi -71 dBm)", false, 103.0);
        wifi_event(&mut j, m, "phone", "disassoc via ap (wl2.1)", true, 110.0);
        assert_eq!(j.events.len(), 3);
        let sig = signature(&j);
        wifi_event(&mut j, m, "phone", "disassoc via ap (wl2.1, reason (8), rssi -60 dBm)", true, 111.0);
        assert_ne!(signature(&j), sig, "a twin enriching the last event counts as a change");
        assert_eq!(j.events[0].detail, "disassoc via ap (wl2.1, Disassociated because ... (8))");
    }

    #[test]
    fn dhcp_lines() {
        let l = "Nov 28 17:00:00 dnsmasq-dhcp[812]: 1234 DHCPACK(enp2s0) 192.168.1.84 20:df:b9:18:0e:5f google-home-max-84";
        assert_eq!(parse_dhcp(l), Some(("ACK", vec!["192.168.1.84", "20:df:b9:18:0e:5f", "google-home-max-84"])));
        let l = "Nov 28 17:00:00 dnsmasq-dhcp[812]: DHCPDISCOVER(iot) aa:bb:cc:dd:ee:ff no address available";
        assert_eq!(parse_dhcp(l).map(|d| d.0), Some("DISCOVER"));
        assert!(parse_dhcp("Nov 28 dnsmasq[1]: 12 192.168.1.5/5432 query[A] example.org from 192.168.1.5").is_none());
    }

    #[test]
    fn strips() {
        let t = 1_000_000.0;
        let mut c = VecDeque::new();
        assert!(strip_changes(&c, t).iter().all(Option::is_none));
        c.push_back((t - 3600.0, true));
        c.push_back((t - 1000.0, false));
        c.push_back((t - 400.0, true));
        let s = strip_changes(&c, t);
        assert_eq!(s.len(), STRIP);
        assert_eq!(s[STRIP - 13], None, "before the first change");
        assert_eq!(s[STRIP - 12], Some(1));
        assert_eq!(s[STRIP - 2], Some(0), "down inside");
        assert_eq!(s[STRIP - 1], Some(1));
        let mut tg = Target { name: "x".into(), ip: "192.0.2.1".into(), ports: vec![1], ping: Flip::default(), port_state: vec![Flip::default()], hist: VecDeque::new(), hist_end: t };
        for i in 0..20 {
            tg.hist.push_back(Sample { ms: Some(1.0), ports: u8::from(i != 15) });
        }
        let s = strip_samples(&tg, t);
        assert_eq!((s[STRIP - 1], s[STRIP - 2], s[STRIP - 3]), (Some(0), Some(1), None));
    }
}
