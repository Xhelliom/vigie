# Vigie

A small status page for a NixOS router (tested on a PC Engines APU2): WAN throughput, networks and DHCP ranges, online devices and static addresses, latency and services,
tracked connections, recent DNS queries and blocked domains/IPs. A Rust daemon (a single binary, HTML page embedded,
a few MB of memory) serves a single HTML page (light/dark, refreshed every 5 s, English or French) on
`http://<router>:8080`; the raw data is on `/api/status`.

Vigie does no authentication: restrict access to the port with the router's firewall.

## Sources read

- `/sys/class/net`: interface state and counters
- `vnstat --json`: WAN throughput history
- `/proc/net/nf_conntrack`: tracked connections
- dnsmasq log `/run/dnsmasq/requetes.log` (`log-queries=extra`; truncated by vigie beyond 4 MB). Under systemd confinement vigie only keeps write access while that directory is not recreated: set `RuntimeDirectoryPreserve=yes` on dnsmasq, and cap the file size on the router side too, so that nothing depends on vigie running
- DHCP leases `/var/lib/dnsmasq/dnsmasq.leases`
- blocklists `<lists>/{threats.hosts,ads.hosts,ip.txt}` (dnsmasq must load `threats.hosts` and `ads.hosts` as hosts files: the file name in the log is what classifies a block)
- `/proc/net/arp`: devices present right now, and static addresses (present without a DHCP lease)
- `ip -j addr`, `/sys/class/net/*/{operstate,speed}`: networks, link state and speed; `ip -6 neigh`, `ip -6 route`: IPv6 neighbours and delegated prefix
- `ping` (every 30 s): latency of the WAN gateway and of the `probes` targets; `systemctl is-active`: service state
- watched targets (`watch`, every 30 s): ping and a TCP connection to each port, 24 h kept
- presence of every LAN device (every 30 s): a one-byte UDP datagram to port 9 makes the kernel check the neighbour, `ip -4 neigh` gives the answer (no process per device)
- `/sys/class/net/*/carrier_changes` and drop/missed/multicast counters, per minute over 24 h
- mDNS (UDP 5353, `mdns`): services announced on the LAN, and a query per LAN interface every minute
- syslog over UDP (`syslog`): lines from e.g. Wi-Fi access points; (dis)associations (Asuswrt `wlceventd`, hostapd) become events
- DHCP lines of the same dnsmasq log: address changes, `DHCPDECLINE` (address conflict), full ranges

Every change (target down/up, device leaving/returning, Wi-Fi disassociation, mDNS service gone or moved to another host,
link change, drop or multicast spike, DHCP conflict) goes to a journal of events (5000 kept, saved every 5 min when it changed).

## Usage (NixOS)

```nix
# flake.nix
inputs.vigie = { url = "github:Xhelliom/vigie"; inputs.nixpkgs.follows = "nixpkgs"; };
# …
modules = [ vigie.nixosModules.default ];
```

```nix
services.vigie = {
  enable = true;
  wan = "enp1s0";
  # listen = "0.0.0.0:8080";
  # lists = "/var/lib/listes";
  # networks = [ "10.0.0.0/8" "172.16.0.0/12" "192.168.0.0/16" "fe80::/10" "fc00::/7" ];  # default: RFC 1918 + link-local/ULA
  # probes = [ "1.1.1.1" ];  # Internet latency targets
  # services = [ "dnsmasq" "unbound" "nftables" ];  # systemd units shown
  # Expected traffic, kept apart from the domain ranking (default: common NTP domains)
  # knownDomains = [ "pool.ntp.org" "cache.nixos.org" "home.example" ];
  # privacy = true;  # default: the domains that say what someone visits are counted, not named
  # publicDomains = [ "example-cdn.example" ];  # may be named, on top of knownDomains and the built-in infrastructure list
  # uplinks = [ "wwan0" "usb0" ];  # backup uplinks besides wan: active one, pings, traffic per day and per device
  # quotas = "/run/uplink-quotas";  # their data plans, written there by another tool
  # Names per IP, in addition to those derived from dnsmasq (dhcp-host "mac,ip,name", host-record "name,ip")
  # names = { "192.0.2.10" = "nas"; };
  # dhcp = [ "lan,192.168.1.100,192.168.1.199" ];  # default: derived from services.dnsmasq.settings.dhcp-range
  # Checked every 30 s: ping + TCP ports
  # watch = { nas = "192.0.2.10:443,2049"; speaker = "192.0.2.84:8009"; };
  # mdns = true;  # needs UDP sport/dport 5353 accepted on the LAN interfaces
  # syslog = "192.0.2.1:514";  syslogFrom = [ "192.0.2.45" ];  # e.g. Wi-Fi access points
};
```

| Option | Default | Role |
|---|---|---|
| `wan` | (required) | WAN interface |
| `listen` | `0.0.0.0:8080` | HTTP listen address:port |
| `lists` | `/var/lib/listes` | blocklist directory (`threats.hosts`, `ads.hosts`, `ip.txt`) |
| `networks` | RFC 1918 + `fe80::/10` `fc00::/7` | blocks considered local (IPv4 or IPv6) |
| `dhcp` | from `services.dnsmasq.settings.dhcp-range` | DHCP ranges shown, `name,start,end` |
| `probes` | `[ "1.1.1.1" ]` | ping targets for Internet latency |
| `services` | `[ "dnsmasq" "unbound" "nftables" ]` | systemd units shown |
| `knownDomains` | common NTP domains | expected-traffic suffixes |
| `privacy` | `true` | privacy mode (see below) |
| `publicDomains` | `[ ]` | suffixes that may be named in privacy mode, besides `knownDomains` and the built-in list |
| `uplinks` | `[ ]` | backup uplink interfaces besides `wan` (see below) |
| `quotas` | `""` (off) | directory of the data plans of the backup uplinks (see below) |
| `names` | `{ }` | fallback names per IP |
| `watch` | `{ }` | targets `name = "ip[:port,port]"` checked every 30 s (at most 32, 8 ports each) |
| `mdns` | `true` | follow mDNS services (UDP 5353) |
| `syslog` | `""` (off) | `address:port` of the syslog receiver (UDP) |
| `syslogFrom` | `[ ]` | IPs allowed to send syslog (default: the local `networks`) |

The page is a grid (key figures, WAN traffic from 5 min to 30 days, alerts, a sortable and filterable device table,
DNS in three panels). Domains are grouped by main domain, expected traffic is folded away, and clicking a device or a domain
opens its card (side panel from 1100 px). The UI language is English unless the browser prefers French; an EN/FR button in the header
switches it (the choice is saved in the browser). Shortcuts: `/` search, `Esc` closes the card.
Preferences (period, sort, filters) are kept in the browser; a hidden tab makes no requests.

The router must also enable `services.vnstat` and dnsmasq with `log-queries=extra`. The service runs as
root (to read conntrack) but confined (`ProtectSystem=strict`, `MemoryMax=96M`).

## API

Everything is read-only, unauthenticated, and nothing spawns a process per request (vnstat is queried once a minute, `ip addr` every 30 s).

| Endpoint | Content |
|---|---|
| `GET /api/status` | full status (see below) |
| `GET /api/history?p=1h\|24h\|30d` | `{"end","step","unit","rx":[…],"tx":[…]}`: WAN throughput, oldest first, `end` = time of the last point. `1h`: 5 s step, in B/s, with `latencies` (`[{"name","target","ms":[…]}]`, 30 s step, `null` = no answer); `24h`: per-minute averages, in B/s; `30d`: vnstat daily totals, in bytes. Invalid `p`: 400 |
| `GET /api/domain?d=…` | card of a domain and its subdomains over 24 h: `{"domain","queries_24h","first_seen","clients":[{ip,name,n}…20],"subs":[[d,n]…20],"per_hour":[24]}`. `d`: 1 to 253 characters `[a-z0-9._-]`, otherwise 400 |
| `GET /api/events?since=&kind=&q=&bad=1&limit=` | journal, newest first: `[{"ts","kind","key","subject","detail","bad"}]`; `kind` among `watch presence wifi mdns link dhcp quota` |
| `GET /api/watch` | watched targets: state, ping, ports, `availability_24h`, `strip` (288 buckets of 5 min: 1 fine, 0 a failure, null unknown) |
| `GET /api/mdns` | mDNS services: `instance`, `stype`, `name` (TXT `fn`), `host`, `ip`, `port`, `first_seen`, `last_seen` |
| `GET /api/links` | per interface: carrier changes, drops, missed, errors, multicast over 24 h, and the last hour per minute |
| `GET /api/syslog?q=&since=&limit=` | syslog lines received, newest first |
| `POST /mcp` | MCP server (see below) |
| `GET /api/device?ip=…` | card of a device: `{"ip","name","queries_24h","per_hour","groups","expected","ads","threats","blocked":[{domain,list,n}],"presence":{online,since,changes_24h,strip},"events":[…]}` (`per_hour`: 24 hourly buckets, the last = the hour just elapsed) |

`/api/status` top-level keys: `now`, `system` (`uptime`, `load`, `memory{total,available}`, `temperature`, `blocklists{threats,ads,ip}`), `interfaces` (per interface: `rx`, `tx`, `state`, `speed`, `errors`, `drops`), `wan`,
`uplink`, `uplinks[]`, `shapers[]`, `privacy{enabled,revealed}`, `wan_totals{day,month}`, `devices[]`, `networks[]` (IPv6 LAN prefixes have `"family":6`), `ipv6{prefix,wan[]}`, `static_ips[]`, `health{latencies,services,lists_updated}`, `top_talkers[]`, `dns`, `no_dns[]`.

Notes:

- `dns.technical` `{"n","domains":[[d,n]…5]}`: reverse DNS, `.local`, `_services`, `wpad`, short names; counted in `queries_24h` but left out of the rankings and of the new-domain lists
- `dns.per_hour` `{"queries":[24],"blocked":[24]}` (index 0 = the oldest), `dns.blocked_24h` `{"ads","threats"}`
- `dns.new_groups`: up to 12 `{"domain","n","last"}`, the new domains of the last 24 h grouped by main domain
- `devices[]` and `static_ips[]`: `rate` (B/s), `queries` and `blocked` over 24 h, `network`
- the `127.0.0.0/8` client or an address of the router is named `router`; a device is only "new" from one hour after vigie's first start, for 7 days

## Privacy mode

On by default: vigie is there to watch the network, not the people on it. A domain is named only when it is expected traffic
(`knownDomains`), shared infrastructure (a built-in list of CDNs, clouds, OS services and ad networks, extended by `publicDomains`),
technical, or blocked by a list. Every other domain is counted but not named: `dns.private` and the `private` key of a device card
give `{"n": queries, "domains": distinct}`, `dns.new_private` counts the new ones, `no_dns[].to` is `null`, and the card of such a
domain answers 403.

The page has a button to name them for the time it stays open (not remembered). The API takes `reveal=1` on `/api/status`,
`/api/device` and `/api/domain`; the MCP tools `device` and `domain` take `reveal_private`. `privacy = false` names everything, always.
This is discretion, not access control: whoever reaches the port can ask for `reveal=1`.

## Backup uplinks

With `uplinks` set, `/api/status` also carries `uplink` (the interface of the default route with the lowest metric) and `uplinks[]`:
`name`, `backup`, `active`, `ping{ms,avg_1h,loss_1h}` (a ping through that interface every 30 s, also in `health.latencies` and in
`/api/history?p=1h` under the interface name), and for a backup uplink `today{rx,tx}`, `days_30{rx,tx}` and `devices[]`
(`ip`, `name`, `bytes` over 30 days). The WAN tiles and chart follow the uplink in use, and each change goes to the journal (kind `link`).

- Days are UTC days, and the 30 days are rolling: this is not the billing period of a data plan.
- Totals come from the interface counters. Per-device figures are sampled from live connections every 5 s while the backup uplink is
  the way out: the last seconds of a flow are missed, so they add up to a little less than the total.

### Data plans

Vigie does not count a billing period nor block anybody, but it can show what a tool of yours (a firewall script...) does. With `quotas`
set to a directory, it reads `<interface>.json` there every 30 s:

```json
{"used": 749000000, "limit": 900000000, "blocked": false,
 "devices": {"192.0.2.38": {"used": 401000000, "limit": 400000000, "blocked": true}}}
```

Bytes; `blocked` and `devices` are optional. Write it atomically (`mv`) and at least every 10 min, changed or not: an older file is
ignored. The uplink then has `quota{used,limit,blocked,level,seconds_left,devices[]}` in `/api/status`: `level` is 0, 1 (80 % used) or 2
(used up or blocked), `seconds_left` follows the pace of the last hour the uplink was in use (`null` until 10 min of it are known).
Level changes go to the journal (kind `quota`).

`shapers[]` lists the CAKE qdiscs found by `tc` (any interface, no option needed): `dev`, `rate` (B/s), `bytes`, `drops`, `backlog`,
`delay_ms` and `peak_ms` (worst tin).

Memory added: WAN series of 720 points (5 s) + 1440 points (minute) + 120 latency points per probe (8 probes max), `seen_domains` capped at 20,000 entries.

## Environment variables

| Variable | Default | Role |
|---|---|---|
| `VIGIE_WAN` | `enp1s0` | WAN interface |
| `VIGIE_LISTEN` | `0.0.0.0:8080` | listen address:port |
| `VIGIE_LISTS` | `/var/lib/listes` | blocklist directory (`threats.hosts`, `ads.hosts`, `ip.txt`) |
| `VIGIE_DNS_LOG` | `/run/dnsmasq/requetes.log` | dnsmasq query log |
| `VIGIE_LEASES` | `/var/lib/dnsmasq/dnsmasq.leases` | DHCP leases |
| `VIGIE_PAGE` | embedded page | HTML file served instead of the embedded page |
| `VIGIE_NETWORKS` | `10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 fe80::/10 fc00::/7` | local blocks, IPv4 or IPv6 (IP membership); the IPv4 "Networks" cards are the subnets of the non-WAN interfaces within these blocks |
| `VIGIE_DHCP` | none (the module derives them from `services.dnsmasq.settings.dhcp-range`) | DHCP ranges `name,start,end`, space-separated |
| `VIGIE_PROBES` | `1.1.1.1` | ping targets for Internet latency |
| `VIGIE_SERVICES` | `dnsmasq unbound nftables` | monitored systemd units |
| `VIGIE_KNOWN_DOMAINS` | common NTP domains (`pool.ntp.org`, `time.google.com`…) | expected-traffic suffixes, space-separated |
| `VIGIE_PRIVACY` | `1` | `0` turns the privacy mode off |
| `VIGIE_PUBLIC_DOMAINS` | none | suffixes that may be named in privacy mode, space-separated |
| `VIGIE_UPLINKS` | none | backup uplink interfaces, space-separated |
| `VIGIE_QUOTAS` | none (off) | directory of the data plans, `<uplink>.json` |
| `VIGIE_NAMES` | none (the module derives them from dnsmasq) | fallback names `ip=name`, space-separated |
| `STATE_DIRECTORY` | `/var/lib/vigie` | state directory (provided by systemd) |

## State files

Vigie keeps `domains.json` and `devices.json` in the state directory (saved hourly), and `usage.json` (backup uplinks, every 5 min). Older versions wrote `domaines.json` and `appareils.json`:
if the new file does not exist yet, the old one is read (and the old field names `premier`, `nom`, `vu` are still understood), so history survives the upgrade.

## License

MIT.

## IPv6

- Conntrack and DNS (AAAA, IPv6 clients) are read like IPv4. An IPv6 address is attributed to the device with the same MAC: kernel neighbour table (`ip -6 neigh`, once per 5 s cycle) gives MAC, then the DHCP lease (else the ARP entry) gives the device's IPv4. Rates, queries and blocks of both families are summed on that device.
- Limits: a SLAAC/privacy address the router has never exchanged a packet with has no neighbour entry, so it appears under its own address (until it does); a device with no IPv4 lease or ARP entry (IPv6-only, or a MAC that differs between interfaces) also stays under its IPv6 addresses. Mappings are cached (8192 entries max) so rotated privacy addresses keep their device while their connections live.
- Link-local (`fe80::/10`) and multicast traffic is not counted. The IPv6 prefixes of the non-WAN interfaces are local automatically (the delegated prefix may change) and shown as "Networks" cards.
- The WAN header shows the delegated prefix when it is visible as an `unreachable` route (a global /48 to /63; dhcpcd/odhcp6c may not install one), else the WAN's global address.

## MCP

Vigie is also an MCP server (Model Context Protocol, "Streamable HTTP" transport, no session): `POST /mcp` on the same port.
Read-only tools: `overview`, `events`, `devices`, `device`, `watch`, `mdns_services`, `link_stats`, `syslog`, `domain`.

```sh
claude mcp add --transport http vigie http://<router>:8080/mcp
```

Like the page, it has no authentication: keep the port reachable from the LAN only. Requests carrying an `Origin` header
(i.e. coming from a web page) are refused, so that a site opened in a LAN browser cannot query it.
