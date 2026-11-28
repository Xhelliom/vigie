//! mDNS: which services the devices announce (Cast, AirPlay, printers, Home Assistant...), when they appear and disappear.
//! Passive listening on 224.0.0.251:5353 (joined on every LAN interface), plus an active query every minute on each LAN
//! interface, sent from a socket bound to that interface's address (otherwise the multicast would leave by the default
//! route, i.e. the WAN). Coming from a port other than 5353, the query gets unicast answers ("legacy unicast") on that socket.
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::thread;
use std::time::Duration;

use crate::journal::{jlock, Journal, Svc};
use crate::now;

const GROUP: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 251);
const ENUM: &str = "_services._dns-sd._udp.local";
// Queried from the start, in case a device does not answer the enumeration of services
const SEED: [&str; 6] = ["_googlecast._tcp.local", "_airplay._tcp.local", "_raop._tcp.local", "_spotify-connect._tcp.local", "_ipp._tcp.local", "_home-assistant._tcp.local"];
const MAX_TYPES: usize = 40;
const MAX_SVC: usize = 512;
const MAX_HOSTS: usize = 512;
const GONE_AFTER: f64 = 200.0; // no answer to 3 queries in a row
const FORGET_AFTER: f64 = 7200.0; // services of types not queried, seen only passively

#[derive(Debug, PartialEq)]
pub enum Data {
    Ptr(String),
    Srv(u16, String),
    Txt(Vec<String>),
    A(Ipv4Addr),
    Other,
}

#[derive(Debug, PartialEq)]
pub struct Rr {
    pub name: String,
    pub ttl: u32,
    pub data: Data,
}

/// Name at `i` (compression pointers followed, at most 32 jumps) -> (name, position after it in the stream).
fn read_name(p: &[u8], mut i: usize) -> Option<(String, usize)> {
    let (mut labels, mut end, mut jumps) = (Vec::new(), None, 0);
    loop {
        let len = *p.get(i)? as usize;
        if len == 0 {
            let name = labels.join(".");
            return (name.len() <= 255).then(|| (name, end.unwrap_or(i + 1)));
        }
        if len & 0xc0 == 0xc0 {
            let target = (len & 0x3f) << 8 | *p.get(i + 1)? as usize;
            end.get_or_insert(i + 2);
            jumps += 1;
            if jumps > 32 {
                return None;
            }
            i = target;
            continue;
        }
        if len > 63 {
            return None;
        }
        labels.push(String::from_utf8_lossy(p.get(i + 1..i + 1 + len)?).into_owned());
        i += 1 + len;
    }
}

fn u16_at(p: &[u8], i: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*p.get(i)?, *p.get(i + 1)?]))
}

/// Records of an mDNS response (questions skipped); `None` for a query or a malformed packet.
pub fn parse(p: &[u8]) -> Option<Vec<Rr>> {
    if p.len() < 12 || p[2] & 0x80 == 0 {
        return None;
    }
    let count = |k| u16_at(p, k).map(usize::from);
    let (qd, n) = (count(4)?, count(6)? + count(8)? + count(10)?);
    let mut i = 12;
    for _ in 0..qd {
        i = read_name(p, i)?.1 + 4;
    }
    let mut out = vec![];
    for _ in 0..n.min(200) {
        let (name, j) = read_name(p, i)?;
        let rtype = u16_at(p, j)?;
        let ttl = u32::from_be_bytes(p.get(j + 4..j + 8)?.try_into().ok()?);
        let len = u16_at(p, j + 8)? as usize;
        let (start, stop) = (j + 10, j + 10 + len);
        let rd = p.get(start..stop)?;
        let data = match rtype {
            12 => Data::Ptr(read_name(p, start)?.0),
            33 if len >= 7 => Data::Srv(u16_at(p, start + 4)?, read_name(p, start + 6)?.0),
            16 => {
                let (mut v, mut k) = (vec![], 0);
                while k < rd.len() {
                    let l = rd[k] as usize;
                    v.push(String::from_utf8_lossy(rd.get(k + 1..k + 1 + l).unwrap_or_default()).into_owned());
                    k += 1 + l;
                }
                Data::Txt(v)
            }
            1 if len == 4 => Data::A(Ipv4Addr::new(rd[0], rd[1], rd[2], rd[3])),
            _ => Data::Other,
        };
        out.push(Rr { name, ttl, data });
        i = stop;
    }
    Some(out)
}

/// A query for PTR records of `names`.
pub fn query(names: &[&str]) -> Vec<u8> {
    let mut p = vec![0, 0, 0, 0, 0, names.len() as u8, 0, 0, 0, 0, 0, 0];
    for n in names {
        for l in n.split('.') {
            p.push(l.len() as u8);
            p.extend_from_slice(l.as_bytes());
        }
        p.extend_from_slice(&[0, 0, 12, 0, 1]);
    }
    p
}

fn lc(s: &str) -> String {
    s.trim_end_matches('.').to_lowercase()
}

/// Service type of an instance name (`Name._googlecast._tcp.local` -> `_googlecast._tcp.local`).
fn type_of(instance: &str) -> Option<String> {
    let l: Vec<&str> = instance.split('.').collect();
    let k = l.iter().position(|x| *x == "_tcp" || *x == "_udp")?;
    (k >= 1).then(|| l[k - 1..].join(".").to_lowercase())
}

fn label(j: &Journal, inst: &str) -> String {
    j.mdns.get(inst).and_then(|s| s.name.clone()).unwrap_or_else(|| inst.split("._").next().unwrap_or(inst).to_string())
}

/// Applies the records of a response coming from `src`.
pub fn apply(j: &mut Journal, rrs: &[Rr], src: Ipv4Addr, t: f64) {
    for r in rrs {
        if let Data::A(ip) = r.data {
            if j.mdns_hosts.len() < MAX_HOSTS || j.mdns_hosts.contains_key(&lc(&r.name)) {
                j.mdns_hosts.insert(lc(&r.name), ip.to_string());
            }
        }
    }
    let mut evs = vec![];
    for r in rrs {
        let name = lc(&r.name);
        match &r.data {
            Data::Ptr(target) if name == ENUM => {
                let ty = lc(target);
                if (ty.ends_with("._tcp.local") || ty.ends_with("._udp.local")) && !j.mdns_types.contains(&ty) && j.mdns_types.len() < MAX_TYPES {
                    j.mdns_types.push(ty);
                }
            }
            Data::Ptr(target) if name.ends_with("._tcp.local") || name.ends_with("._udp.local") => {
                let inst = lc(target);
                if r.ttl == 0 {
                    if j.mdns.contains_key(&inst) {
                        evs.push((inst.clone(), label(j, &inst), format!("{name} withdrawn (goodbye)"), true));
                        j.mdns.remove(&inst);
                    }
                } else if let Some(s) = j.mdns.get_mut(&inst) {
                    s.last_seen = t;
                } else if j.mdns.len() < MAX_SVC {
                    j.mdns.insert(inst.clone(), Svc { stype: name.clone(), name: None, host: None, ip: Some(src.to_string()), port: None, first_seen: t, last_seen: t });
                    evs.push((inst.clone(), String::new(), format!("{name} appeared ({src})"), false));
                }
            }
            Data::Srv(port, host) => {
                let Some(s) = j.mdns.get_mut(&name) else { continue };
                if r.ttl == 0 {
                    continue;
                }
                if s.port.is_some_and(|p| p != *port) {
                    evs.push((name.clone(), String::new(), format!("port {} -> {port}", s.port.unwrap_or(0)), false));
                }
                s.port = Some(*port);
                s.host = Some(lc(host));
                s.last_seen = t;
            }
            Data::Txt(kv) => {
                let Some(s) = j.mdns.get_mut(&name) else { continue };
                if let Some(f) = kv.iter().find_map(|x| x.strip_prefix("fn=")) {
                    s.name = Some(f.chars().take(80).collect());
                }
            }
            _ => {}
        }
    }
    // a Cast group moves from one speaker to another: its host (hence its IP) changes
    for (inst, s) in j.mdns.iter_mut() {
        if let Some(ip) = s.host.as_ref().and_then(|h| j.mdns_hosts.get(h)) {
            if let Some(old) = s.ip.as_ref().filter(|o| *o != ip && t - s.first_seen > 1.0) {
                evs.push((inst.clone(), String::new(), format!("moved {old} -> {ip}"), false));
            }
            s.ip = Some(ip.clone());
        }
    }
    for (inst, subject, detail, bad) in evs {
        // the name (TXT fn=) often comes in the same packet as the PTR: read it after applying everything
        let subject = if subject.is_empty() { label(j, &inst) } else { subject };
        j.push("mdns", &inst, &subject, detail, bad);
    }
}

/// Services of the queried types that no longer answer -> removed, with an event; others are forgotten silently.
pub fn expire(j: &mut Journal, t: f64) {
    let gone: Vec<String> = j.mdns.iter()
        .filter(|(i, s)| t - s.last_seen > if type_of(i).is_some_and(|ty| j.mdns_types.contains(&ty)) { GONE_AFTER } else { FORGET_AFTER })
        .map(|(i, _)| i.clone()).collect();
    for i in gone {
        let s = j.mdns.remove(&i).expect("listed");
        if t - s.last_seen < FORGET_AFTER {
            let who = s.name.clone().unwrap_or_else(|| i.split("._").next().unwrap_or(&i).to_string());
            j.push("mdns", &i, &who, format!("{} no longer answers ({})", s.stype, s.ip.unwrap_or_default()), true);
        }
    }
}

fn receive(s: UdpSocket) {
    let mut buf = [0u8; 9000];
    loop {
        let Ok((n, src)) = s.recv_from(&mut buf) else { continue };
        let SocketAddr::V4(src) = src else { continue };
        if !crate::is_local(&src.ip().to_string()) {
            continue;
        }
        if let Some(rrs) = parse(&buf[..n]) {
            apply(&mut jlock(), &rrs, *src.ip(), now());
        }
    }
}

/// LAN IPv4 addresses of the router (not the WAN), read once at start.
/// shortcut: an interface added later is not joined, restart vigie (a deployment does).
fn lan_addresses() -> Vec<Ipv4Addr> {
    crate::interface_addresses().into_iter().filter(|a| a.0 != crate::cfg().wan && crate::is_local(&a.3)).filter_map(|a| a.3.parse().ok()).collect()
}

pub fn run() {
    if crate::env("VIGIE_MDNS", "1") != "1" {
        return;
    }
    jlock().mdns_types = SEED.iter().map(|s| s.to_string()).collect();
    let addrs = lan_addresses();
    match UdpSocket::bind("0.0.0.0:5353") {
        Ok(s) => {
            for a in &addrs {
                if let Err(e) = s.join_multicast_v4(&GROUP, a) {
                    eprintln!("vigie: mDNS join on {a}: {e}");
                }
            }
            thread::spawn(move || receive(s));
        }
        Err(e) => eprintln!("vigie: mDNS listening on 5353: {e} (active queries only)"),
    }
    let senders: Vec<UdpSocket> = addrs.iter().filter_map(|a| UdpSocket::bind(SocketAddrV4::new(*a, 0)).ok()).collect();
    for s in &senders {
        if let Ok(r) = s.try_clone() {
            thread::spawn(move || receive(r));
        }
    }
    loop {
        let types = jlock().mdns_types.clone();
        // one question per packet: a unicast ("legacy") answer must fit in 512 bytes, responders drop what does not
        for name in std::iter::once(ENUM).chain(types.iter().map(String::as_str)) {
            let q = query(&[name]);
            for s in &senders {
                let _ = s.send_to(&q, SocketAddrV4::new(GROUP, 5353));
            }
            thread::sleep(Duration::from_millis(50));
        }
        thread::sleep(Duration::from_secs(60));
        expire(&mut jlock(), now());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name(p: &mut Vec<u8>, n: &str) {
        for l in n.split('.') {
            p.push(l.len() as u8);
            p.extend_from_slice(l.as_bytes());
        }
        p.push(0);
    }

    fn rr(p: &mut Vec<u8>, n: &str, ty: u16, ttl: u32, data: &[u8]) {
        name(p, n);
        p.extend_from_slice(&ty.to_be_bytes());
        p.extend_from_slice(&[0x80, 1]);
        p.extend_from_slice(&ttl.to_be_bytes());
        p.extend_from_slice(&(data.len() as u16).to_be_bytes());
        p.extend_from_slice(data);
    }

    fn response(ttl: u32) -> Vec<u8> {
        let mut p = vec![0, 0, 0x84, 0, 0, 0, 0, 4, 0, 0, 0, 0];
        let inst = "Google-Cast-Group-96c1._googlecast._tcp.local";
        let mut d = vec![];
        name(&mut d, inst);
        rr(&mut p, "_googlecast._tcp.local", 12, ttl, &d);
        let mut srv = vec![0, 0, 0, 0, 0x7d, 0x68]; // port 32104
        name(&mut srv, "max-salon.local");
        rr(&mut p, inst, 33, 120, &srv);
        let mut txt = vec![];
        for kv in ["id=96c1", "fn=Toute la maison"] {
            txt.push(kv.len() as u8);
            txt.extend_from_slice(kv.as_bytes());
        }
        rr(&mut p, inst, 16, 4500, &txt);
        rr(&mut p, "max-salon.local", 1, 120, &[192, 0, 2, 84]);
        p
    }

    #[test]
    fn packets() {
        let rrs = parse(&response(4500)).expect("response");
        assert_eq!(rrs.len(), 4);
        assert_eq!(rrs[0].data, Data::Ptr("Google-Cast-Group-96c1._googlecast._tcp.local".into()));
        assert_eq!(rrs[1].data, Data::Srv(32104, "max-salon.local".into()));
        assert_eq!(rrs[3].data, Data::A(Ipv4Addr::new(192, 0, 2, 84)));
        assert!(parse(&query(&["_googlecast._tcp.local"])).is_none(), "a query is not a response");
        assert!(parse(&[0, 0, 0x84, 0, 0, 0, 0, 9, 0, 0, 0, 0, 5]).is_none(), "truncated");
        // compression pointer back to offset 12, and a pointer loop
        let mut p = vec![0, 0, 0x84, 0, 0, 0, 0, 1, 0, 0, 0, 0];
        name(&mut p, "a.local");
        p.truncate(p.len() - 1);
        p.extend_from_slice(&[0, 0, 12, 0, 1, 0, 0, 0, 10, 0, 2, 0xc0, 12]);
        assert!(parse(&p).is_some());
        assert!(read_name(&[0xc0, 0], 0).is_none(), "loop");
        assert_eq!(type_of("x._googlecast._tcp.local").as_deref(), Some("_googlecast._tcp.local"));
        assert_eq!(query(&["_x._tcp.local"]).len(), 12 + 15 + 4);
    }

    #[test]
    fn lifecycle() {
        let mut j = Journal::default();
        j.mdns_types = vec!["_googlecast._tcp.local".into()];
        let src = Ipv4Addr::new(192, 0, 2, 84);
        apply(&mut j, &parse(&response(4500)).unwrap(), src, 100.0);
        let s = &j.mdns["google-cast-group-96c1._googlecast._tcp.local"];
        assert_eq!((s.port, s.name.as_deref(), s.ip.as_deref()), (Some(32104), Some("Toute la maison"), Some("192.0.2.84")));
        assert_eq!((j.events.len(), j.events[0].subject.as_str()), (1, "Toute la maison"));
        apply(&mut j, &parse(&response(4500)).unwrap(), src, 150.0);
        assert_eq!(j.events.len(), 1, "seen again: no event");
        let mut moved = vec![0, 0, 0x84, 0, 0, 0, 0, 1, 0, 0, 0, 0];
        rr(&mut moved, "max-salon.local", 1, 120, &[192, 0, 2, 81]);
        apply(&mut j, &parse(&moved).unwrap(), src, 160.0);
        assert!(j.events.back().is_some_and(|e| e.detail == "moved 192.0.2.84 -> 192.0.2.81"));
        let mut back = vec![0, 0, 0x84, 0, 0, 0, 0, 1, 0, 0, 0, 0];
        rr(&mut back, "max-salon.local", 1, 120, &[192, 0, 2, 84]);
        apply(&mut j, &parse(&back).unwrap(), src, 170.0);
        j.events.clear();
        expire(&mut j, 300.0);
        assert!(j.mdns.contains_key("google-cast-group-96c1._googlecast._tcp.local"), "150 s of silence is fine");
        expire(&mut j, 400.0);
        assert!(j.mdns.is_empty());
        assert!(j.events.back().is_some_and(|e| e.bad && e.detail.contains("no longer answers")));
        apply(&mut j, &parse(&response(4500)).unwrap(), src, 500.0);
        apply(&mut j, &parse(&response(0)).unwrap(), src, 510.0);
        assert!(j.mdns.is_empty() && j.events.back().is_some_and(|e| e.detail.contains("goodbye")));
    }
}
