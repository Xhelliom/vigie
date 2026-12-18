//! MCP server (Model Context Protocol), "Streamable HTTP" transport without sessions: `POST /mcp`, one JSON-RPC message,
//! one JSON answer. Read-only tools over what vigie already keeps in memory.
use serde_json::{json, Value};

use crate::journal::{events_json, jlock, links_json, presence_json, syslog_json, watch_json};
use crate::now;

const VERSIONS: [&str; 3] = ["2025-06-18", "2025-03-26", "2024-11-05"];

const PRIVATE: &str = "Name the private domains too. Only when the user explicitly asks to see what a device visited.";

fn tools() -> Value {
    let s = |props: Value| json!({"type": "object", "properties": props, "additionalProperties": false});
    json!([
        {"name": "overview", "description": "Router and network at a glance: system, links, uplink in use and backup uplinks (ping, traffic per day and per device, data plan: used, limit, seconds left at the current pace, blocked devices), CAKE shapers, latency, services, devices online, watched targets that are down, recent problems.",
         "inputSchema": s(json!({}))},
        {"name": "events", "description": "Network event journal, newest first: watched targets going down/up (watch), devices leaving/returning (presence), Wi-Fi (dis)associations from the access points' syslog (wifi), mDNS services appearing/disappearing (mdns), link changes and drop/multicast spikes (link), DHCP address changes and conflicts (dhcp), data plan of a backup uplink or share of a device at 80 % or used up (quota).",
         "inputSchema": s(json!({
            "since_minutes": {"type": "number", "description": "How far back (default 1440 = 24 h)."},
            "kind": {"type": "string", "enum": ["watch", "presence", "wifi", "mdns", "link", "dhcp", "quota"]},
            "query": {"type": "string", "description": "Substring of the device/target name, MAC, IP or detail."},
            "problems_only": {"type": "boolean"},
            "limit": {"type": "integer", "description": "Default 100, at most 500."}}))},
        {"name": "devices", "description": "LAN devices (DHCP leases and static IPs): name, IP, MAC, network, online, last seen, presence changes over 24 h.",
         "inputSchema": s(json!({"query": {"type": "string", "description": "Substring of name, IP or MAC."}}))},
        {"name": "device", "description": "One device: DNS activity over 24 h, blocked domains, presence over 24 h and its recent events. Privacy mode: the domains that are neither expected nor shared infrastructure are only counted (`private`).",
         "inputSchema": json!({"type": "object", "properties": {"query": {"type": "string", "description": "IP, MAC or name."}, "reveal_private": {"type": "boolean", "description": PRIVATE}}, "required": ["query"], "additionalProperties": false})},
        {"name": "watch", "description": "Watched targets (ping + TCP ports every 30 s): state, latency, availability over 24 h. With a name: also the last hour sample by sample.",
         "inputSchema": s(json!({"name": {"type": "string"}}))},
        {"name": "mdns_services", "description": "Services announced over mDNS on the LAN (Cast, AirPlay, printers, Home Assistant...): type, friendly name, IP, port, first/last seen.",
         "inputSchema": s(json!({"query": {"type": "string"}}))},
        {"name": "link_stats", "description": "Per network interface: carrier changes, drops, missed packets, errors and multicast over 24 h, and the last hour per minute.",
         "inputSchema": s(json!({"interface": {"type": "string"}}))},
        {"name": "syslog", "description": "Lines received over syslog (e.g. from the Wi-Fi access points), newest first.",
         "inputSchema": s(json!({"query": {"type": "string"}, "since_minutes": {"type": "number"}, "limit": {"type": "integer"}}))},
        {"name": "domain", "description": "A DNS domain over 24 h: who asks for it, its subdomains, queries per hour. Privacy mode: refused for a domain that is neither expected, shared infrastructure nor blocked.",
         "inputSchema": json!({"type": "object", "properties": {"domain": {"type": "string"}, "reveal_private": {"type": "boolean", "description": PRIVATE}}, "required": ["domain"], "additionalProperties": false})},
    ])
}

fn since(a: &Value) -> f64 {
    now() - a["since_minutes"].as_f64().unwrap_or(1440.0).max(0.0) * 60.0
}

fn limit(a: &Value, def: u64) -> usize {
    a["limit"].as_u64().unwrap_or(def).clamp(1, 500) as usize
}

fn matches(v: &Value, q: &str) -> bool {
    ["name", "ip", "mac"].iter().any(|k| v[k].as_str().is_some_and(|s| s.to_lowercase().contains(q)))
}

/// Devices of /api/status (leases + static IPs), with their presence.
fn device_list() -> Vec<Value> {
    let st = crate::status(false);
    let j = jlock();
    let mut v: Vec<Value> = st["devices"].as_array().cloned().unwrap_or_default();
    v.extend(st["static_ips"].as_array().cloned().unwrap_or_default().into_iter().map(|mut x| { x["online"] = json!(true); x["static"] = json!(true); x }));
    for d in &mut v {
        if let Some(m) = d["mac"].as_str() {
            let p = presence_json(&j, m);
            if !p.is_null() {
                d["presence_changes_24h"] = p["changes_24h"].clone();
            }
        }
        for k in ["queries", "blocked", "rate", "is_new", "lease"] {
            d.as_object_mut().map(|o| o.remove(k));
        }
    }
    v
}

fn call(name: &str, a: &Value) -> Result<Value, String> {
    let q = a["query"].as_str().map(|s| s.trim().to_lowercase()).filter(|s| !s.is_empty());
    Ok(match name {
        "overview" => {
            let st = crate::status(false);
            let devs = device_list();
            let j = jlock();
            let down: Vec<Value> = watch_json(&j, None).as_array().into_iter().flatten()
                .filter(|w| w["up"] == json!(false)).map(|w| json!({"name": w["name"], "ip": w["ip"], "ping": w["ping"], "ports": w["ports"]})).collect();
            json!({
                "now": st["now"], "system": st["system"], "wan": st["wan"], "wan_totals": st["wan_totals"], "interfaces": st["interfaces"],
                "health": st["health"], "ipv6": st["ipv6"], "uplink": st["uplink"], "uplinks": st["uplinks"], "shapers": st["shapers"],
                "devices": {"total": devs.len(), "online": devs.iter().filter(|d| d["online"] == json!(true)).count()},
                "watched_down": down,
                "mdns_services": j.mdns.len(),
                "recent_problems": events_json(&j, now() - 86400.0, None, None, true, 20),
                "dns_24h": {"queries": st["dns"]["queries_24h"], "blocked": st["dns"]["blocked_24h"], "threats": st["dns"]["threats"]},
            })
        }
        "events" => events_json(&jlock(), since(a), a["kind"].as_str(), q.as_deref(), a["problems_only"].as_bool().unwrap_or(false), limit(a, 100)),
        "devices" => json!(device_list().into_iter().filter(|d| q.as_ref().is_none_or(|q| matches(d, q))).collect::<Vec<_>>()),
        "device" => {
            let q = q.ok_or("query is required")?;
            let devs = device_list();
            let d = devs.iter().find(|d| ["ip", "mac"].iter().any(|k| d[k].as_str().is_some_and(|s| s.to_lowercase() == q)))
                .or_else(|| devs.iter().find(|d| matches(d, &q))).ok_or_else(|| format!("no device matches {q:?}"))?;
            let ip = d["ip"].as_str().unwrap_or_default().to_string();
            let mac = d["mac"].as_str().unwrap_or_default().to_lowercase();
            let mut card = crate::device_card(&ip, a["reveal_private"] == json!(true));
            let j = jlock();
            card["device"] = d.clone();
            card["presence"] = presence_json(&j, &mac);
            card["events"] = json!(j.events.iter().rev().filter(|e| e.key == mac || e.key == ip).take(50).collect::<Vec<_>>());
            card
        }
        "watch" => watch_json(&jlock(), a["name"].as_str()),
        "mdns_services" => {
            let j = jlock();
            let mut v: Vec<Value> = j.mdns.iter().map(|(i, s)| { let mut x = json!(s); x["instance"] = json!(i); x })
                .filter(|x| q.as_ref().is_none_or(|q| x.to_string().to_lowercase().contains(q.as_str()))).collect();
            v.sort_by(|a, b| a["stype"].as_str().cmp(&b["stype"].as_str()).then(a["instance"].as_str().cmp(&b["instance"].as_str())));
            json!({"types_queried": j.mdns_types, "services": v})
        }
        "link_stats" => links_json(&jlock(), a["interface"].as_str()),
        "syslog" => syslog_json(&jlock(), q.as_deref(), since(a), limit(a, 100)),
        "domain" => crate::domain_card(a["domain"].as_str().unwrap_or_default(), a["reveal_private"] == json!(true))?,
        _ => return Err(format!("unknown tool {name}")),
    })
}

fn reply(id: &Value, result: Value) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "result": result})
}

fn error(id: &Value, code: i64, message: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message}})
}

/// One JSON-RPC message -> its answer, or `None` for a notification (HTTP 202).
pub fn handle(body: &[u8]) -> Option<Value> {
    let Ok(m) = serde_json::from_slice::<Value>(body) else { return Some(error(&Value::Null, -32700, "parse error")) };
    if !m.is_object() {
        return Some(error(&Value::Null, -32600, "one JSON-RPC message per request (no batches)"));
    }
    let id = m.get("id").cloned()?;
    let p = &m["params"];
    Some(match m["method"].as_str().unwrap_or("") {
        "initialize" => {
            let asked = p["protocolVersion"].as_str().unwrap_or("");
            reply(&id, json!({
                "protocolVersion": if VERSIONS.contains(&asked) { asked } else { VERSIONS[0] },
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "vigie", "version": env!("CARGO_PKG_VERSION")},
                "instructions": "Read-only view of a home router and its LAN. Start with `overview`, then `events` to see what happened and when (times are Unix seconds). Cross-check a failing device with `device`, `watch` and `mdns_services`.",
            }))
        }
        "ping" => reply(&id, json!({})),
        "tools/list" => reply(&id, json!({"tools": tools()})),
        "tools/call" => {
            let a = if p["arguments"].is_object() { p["arguments"].clone() } else { json!({}) };
            match call(p["name"].as_str().unwrap_or(""), &a) {
                Ok(v) => reply(&id, json!({"content": [{"type": "text", "text": v.to_string()}], "isError": false})),
                Err(e) => reply(&id, json!({"content": [{"type": "text", "text": e}], "isError": true})),
            }
        }
        _ => error(&id, -32601, "method not found"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protocol() {
        let r = handle(br#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{}}}"#).unwrap();
        assert_eq!(r["result"]["protocolVersion"], "2025-03-26");
        let r = handle(br#"{"jsonrpc":"2.0","id":"a","method":"initialize","params":{"protocolVersion":"2099-01-01"}}"#).unwrap();
        assert_eq!((r["id"].as_str(), r["result"]["protocolVersion"].as_str()), (Some("a"), Some(VERSIONS[0])));
        assert!(handle(br#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#).is_none());
        let r = handle(br#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#).unwrap();
        assert!(r["result"]["tools"].as_array().is_some_and(|t| t.len() == 9 && t.iter().all(|x| x["inputSchema"]["type"] == "object")));
        let r = handle(br#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"events","arguments":{"kind":"wifi"}}}"#).unwrap();
        assert_eq!(r["result"]["isError"], false);
        assert!(r["result"]["content"][0]["text"].as_str().is_some_and(|t| t.starts_with('[')));
        let r = handle(br#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"nope"}}"#).unwrap();
        assert_eq!(r["result"]["isError"], true);
        let r = handle(br#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"domain","arguments":{"domain":"a b"}}}"#).unwrap();
        assert_eq!(r["result"]["isError"], true);
        assert_eq!(handle(b"not json").unwrap()["error"]["code"], -32700);
        assert_eq!(handle(b"[]").unwrap()["error"]["code"], -32600);
        assert_eq!(handle(br#"{"jsonrpc":"2.0","id":6,"method":"x"}"#).unwrap()["error"]["code"], -32601);
    }
}
