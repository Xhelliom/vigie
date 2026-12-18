# NixOS module: systemd service for vigie (router status page).
self: { config, lib, pkgs, ... }:
let
  cfg = config.services.vigie;
  # "set:lan,192.168.1.100,192.168.1.199,12h" -> "lan,192.168.1.100,192.168.1.199"
  dnsmasqRange = r:
    let
      p = lib.splitString "," r;
      tag = lib.findFirst (lib.hasPrefix "set:") "set:" p;
      ips = lib.filter (x: builtins.match "[0-9]+\\.[0-9]+\\.[0-9]+\\.[0-9]+" x != null) p;
    in
    "${lib.removePrefix "set:" tag},${builtins.elemAt ips 0},${builtins.elemAt ips 1}";
  # dhcp-host "mac,ip,name[,lease]" or host-record "name,ip[,ttl]" -> { "ip" = "name"; } (nothing without a name or IP)
  isIp = x: builtins.match "[0-9]+\\.[0-9]+\\.[0-9]+\\.[0-9]+" x != null;
  notAName = x: x == "" || isIp x
    || builtins.match "([0-9]+[smhdw]?|infinite|ignore|(set|tag|id):.*|([0-9a-fA-F*]{1,2}[:-]){5}[0-9a-fA-F*]{1,2}|\\[.*)" x != null;
  dnsmasqName = h:
    let
      p = lib.splitString "," h;
      ips = lib.filter isIp p;
      names = lib.filter (x: !notAName x) p;
    in
    lib.optionalAttrs (ips != [ ] && names != [ ]) { ${lib.head ips} = lib.head names; };
  dnsmasqSettings = config.services.dnsmasq.settings;
  autoNames = lib.foldl' (acc: h: acc // dnsmasqName h) { }
    (lib.toList (dnsmasqSettings.dhcp-host or [ ]) ++ lib.toList (dnsmasqSettings.host-record or [ ]));
in
{
  options.services.vigie = {
    enable = lib.mkEnableOption "vigie (router status page)";
    wan = lib.mkOption { type = lib.types.str; description = "WAN interface (throughput, link state)."; };
    listen = lib.mkOption { type = lib.types.str; default = "0.0.0.0:8080"; description = "HTTP listen address:port."; };
    lists = lib.mkOption { type = lib.types.str; default = "/var/lib/listes"; description = "Directory of the blocklists (threats.hosts, ads.hosts, ip.txt)."; };
    networks = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ "10.0.0.0/8" "172.16.0.0/12" "192.168.0.0/16" "fe80::/10" "fc00::/7" ];
      description = ''
        Blocks considered local (IPv4 or IPv6 CIDRs). The page shows the IPv4 subnets of the interfaces (except WAN) found in them.
        The IPv6 prefixes of the non-WAN interfaces (e.g. a delegated /64) are always local and shown, whatever is listed here.
      '';
    };
    dhcp = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = map dnsmasqRange (lib.toList (config.services.dnsmasq.settings.dhcp-range or [ ]));
      defaultText = lib.literalExpression "ranges derived from services.dnsmasq.settings.dhcp-range";
      description = "DHCP ranges shown, as name,start,end.";
    };
    probes = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ "1.1.1.1" ];
      description = "Targets pinged every 30 s to measure Internet latency (the WAN gateway always is).";
    };
    services = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ "dnsmasq" "unbound" "nftables" ];
      description = "systemd units whose state is shown.";
    };
    knownDomains = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ "pool.ntp.org" "time.cloudflare.com" "time.google.com" "time.apple.com" "time.windows.com" "time.nist.gov" "ntp.ubuntu.com" ];
      example = [ "pool.ntp.org" "cache.nixos.org" "github.com" "home.example" ];
      description = "Suffixes of expected traffic (subdomains included), kept apart from the domain ranking.";
    };
    publicDomains = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
      example = [ "example-cdn.example" ];
      description = ''
        Privacy mode: suffixes that may be named (subdomains included), in addition to `knownDomains`, the blocked domains and
        the built-in list of shared infrastructure (CDNs, clouds, OS services, ads).
      '';
    };
    privacy = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = ''
        Privacy mode: the page, the API and the MCP tools only count the domains that say what someone visits, without naming them.
        A button on the page (or `reveal=1`, `reveal_private`) names them on request. `false`: always named.
      '';
    };
    uplinks = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
      example = [ "wwan0" "usb0" ];
      description = ''
        Backup uplink interfaces (second line, 4G router, tethered phone), besides `wan`. Vigie then shows which one carries the
        default route, journals each change, pings through each of them, and keeps their traffic per day and per device for 31 days.
      '';
    };
    quotas = lib.mkOption {
      type = lib.types.str;
      default = "";
      example = "/run/uplink-quotas";
      description = ''
        Directory where another tool writes the data plan of each backup uplink, as `<interface>.json` (format in the README), at
        least every 10 min. Vigie shows what is left, for how long, and the devices at their limit; it never blocks anything. Empty: off.
      '';
    };
    watch = lib.mkOption {
      type = lib.types.attrsOf lib.types.str;
      default = { };
      example = { nas = "192.0.2.10:443,2049"; speaker = "192.0.2.84:8009"; gateway = "192.0.2.1"; };
      description = ''
        Targets checked every 30 s, as name = "ip[:port,port...]" (IPv6 as "[addr]:port"; names without spaces):
        ping, and a TCP connection to each port (at most 8). A target with ports is up when all of them answer,
        without ports when it answers ping. Kept 24 h; changes go to the journal.
      '';
    };
    mdns = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = ''
        Follow the services announced over mDNS on the LAN interfaces (listens on UDP 5353, and queries each LAN once a minute).
        The firewall must accept UDP from source or destination port 5353 on those interfaces.
      '';
    };
    syslog = lib.mkOption {
      type = lib.types.str;
      default = "";
      example = "192.0.2.1:514";
      description = ''
        Address:port where vigie receives syslog over UDP (empty: off), e.g. from Wi-Fi access points: their association and
        disassociation lines become journal events. Open the port in the firewall to the senders only.
      '';
    };
    syslogFrom = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
      description = "IPs allowed to send syslog (default: any address within `networks`).";
    };
    names = lib.mkOption {
      type = lib.types.attrsOf lib.types.str;
      default = { };
      example = { "192.0.2.10" = "nas"; };
      description = ''
        Names shown per IP (no spaces), in addition to those derived from services.dnsmasq.settings.dhcp-host
        ("mac,ip,name") and host-record ("name,ip"). Used when the DHCP lease gives no name.
      '';
    };
  };

  config = lib.mkIf cfg.enable {
    systemd.services.vigie = {
      description = "Vigie: router and network status";
      wantedBy = [ "multi-user.target" ];
      after = [ "network.target" "dnsmasq.service" ];
      path = with pkgs; [ vnstat nftables iproute2 iputils systemd ];
      environment = {
        VIGIE_WAN = cfg.wan;
        VIGIE_LISTEN = cfg.listen;
        VIGIE_LISTS = cfg.lists;
        VIGIE_NETWORKS = lib.concatStringsSep " " cfg.networks;
        VIGIE_DHCP = lib.concatStringsSep " " cfg.dhcp;
        VIGIE_PROBES = lib.concatStringsSep " " cfg.probes;
        VIGIE_SERVICES = lib.concatStringsSep " " cfg.services;
        VIGIE_KNOWN_DOMAINS = lib.concatStringsSep " " cfg.knownDomains;
        VIGIE_PUBLIC_DOMAINS = lib.concatStringsSep " " cfg.publicDomains;
        VIGIE_PRIVACY = if cfg.privacy then "1" else "0";
        VIGIE_UPLINKS = lib.concatStringsSep " " cfg.uplinks;
        VIGIE_QUOTAS = cfg.quotas;
        VIGIE_NAMES = lib.concatStringsSep " " (lib.mapAttrsToList (ip: name: "${ip}=${name}") (autoNames // cfg.names));
        VIGIE_WATCH = lib.concatStringsSep " " (lib.mapAttrsToList (name: target: "${name}=${target}") cfg.watch);
        VIGIE_MDNS = if cfg.mdns then "1" else "0";
        VIGIE_SYSLOG = cfg.syslog;
        VIGIE_SYSLOG_FROM = lib.concatStringsSep " " cfg.syslogFrom;
      };
      serviceConfig = {
        ExecStart = "${self.packages.${pkgs.system}.default}/bin/vigie";
        StateDirectory = "vigie";
        Restart = "always";
        # Reads /proc/net/nf_conntrack and truncates dnsmasq's DNS log: root, but confined
        ProtectSystem = "strict";
        ReadWritePaths = [ "-/run/dnsmasq" ];
        ProtectHome = true;
        PrivateTmp = true;
        NoNewPrivileges = true;
        MemoryMax = "96M";
      };
    };
  };
}
