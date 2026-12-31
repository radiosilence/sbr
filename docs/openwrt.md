# OpenWrt

sbr installs from its own package feeds, one for each CPU (arm64, 32-bit ARMv7 and x86_64). [sbr.blit.cc/openwrt](https://sbr.blit.cc/openwrt/) says which feed a router needs and gives the commands that add it and install sbr. This document covers what the package does and how to configure it.

There are no builds for MIPS routers. MIPS has been a tier 3 Rust target since Rust 1.72, and its 32-bit cores have no 64-bit atomics, which sbr uses throughout.

## The package and its feeds

The feeds are served at `https://sbr.blit.cc/openwrt/`. Each release publishes them to GitHub Pages, and sbr.blit.cc proxies them from there, so a router contacts only sbr.blit.cc. Their indexes are signed, with the keys in this repository's `openwrt/keys/`, and hold only the latest release, so `opkg update && opkg upgrade sbr` or `apk update && apk upgrade sbr` moves to it. The package depends on `kmod-tun` and installs `/usr/bin/sbr` and the procd service `/etc/init.d/sbr`, enabled. An upgrade leaves the service enabled or disabled as it was, and restarts sbr only if it was running. Each release also carries the packages as `sbr-openwrt-<cpu>.ipk` and `.apk`, for a router that cannot reach the feed (apk wants `--allow-untrusted` for one unless the feed's key is installed), and the bare binary as `sbr-linux-<cpu>.tar.gz`.

## Running it

The configuration goes in `/etc/sbr/config.json`; `sbr check -c /etc/sbr/config.json` validates it, and the service starts once it exists:

```sh
/etc/init.d/sbr start
logread -e sbr
```

To validate a profile before installing it, use `sbr check https://example.org/profile.json` or pipe it to `sbr check -`. Both `check` and `run` accept the same sources with `-c`. The service still reads the local file.

procd starts sbr again five seconds after it exits, however often it does, and `/etc/init.d/sbr reload` restarts it only when the configuration has changed. Relative paths in the configuration, such as `cache_file`, resolve against `/etc/sbr`, which is on flash. With `store_fakeip`, sbr rewrites the cache file as new names are looked up; on a router with raw flash rather than eMMC, put `cache_file` under `/tmp`, which is RAM, at the cost of forgetting selections and fake addresses at reboot.

## A proxy for devices that choose it

A `mixed` inbound on the router's LAN address serves HTTP and SOCKS5 to devices configured to use it, and needs nothing else from the router:

```json
"inbounds": [
  { "type": "mixed", "tag": "mixed-in", "listen": "192.168.8.1", "listen_port": 2080 }
]
```

192.168.8.1 is GL.iNet's default LAN address; stock OpenWrt's is 192.168.1.1. OpenWrt's firewall accepts connections from the LAN to the router by default, and listening on the LAN address alone keeps the port off the WAN.

## SSH on a small router

Every stream through an `ssh` outbound takes memory on the router: 142 KiB, of which 128 KiB is the relay's two buffers, and up to 170 KiB of resident memory once the allocator has reused it. The usual limit of 1024 streams for each outbound would be about 170 MiB. A router with 128 or 256 MiB of RAM has roughly 50 to 110 MiB to spare, and the kernel kills sbr when that runs out, which drops every connection. On a router with less than 384 MiB the service therefore sets `SBR_SSH_CHANNELS=256`, about 43 MiB.

A web page opens about 10 connections at the median and 28 at the 90th percentile ([HTTP Archive](https://httparchive.org/reports/state-of-the-web#tcp), December 2026), so 256 streams is about 25 ordinary pages, less whatever idle connections the devices keep. At the limit, connections already open carry on. A new one waits up to 5 seconds for another to end and then fails, so a page stalls, or loads in part, until it is reloaded, and sbr logs `ssh: too many open channels`. A router that reaches the limit with memory to spare can have a higher number in `/etc/init.d/sbr`; an upgrade of the package restores the file.

The limit covers streams that browse and download. Data on its way up is held in a buffer that all streams of the outbound share, up to the SSH server's window for each stream (2 MiB with OpenSSH), so many large uploads at once can still exhaust a small router.

## The whole LAN through a TUN

This mode has not yet been tested on a router.

With a `tun` inbound and `auto_route`, sbr creates the TUN device, routes `0.0.0.0/1` and `128.0.0.0/1` through it in the main routing table, and binds its own outbound sockets to the interface that held the default route when it started. Traffic the router forwards for LAN devices follows the main table, so it enters the TUN, and so does the router's own traffic, dnsmasq's upstream queries included.

```json
"inbounds": [
  {
    "type": "tun",
    "tag": "tun-in",
    "interface_name": "sbr0",
    "address": ["172.19.0.1/30"],
    "auto_route": true
  }
]
```

With only an IPv4 address, IPv6 is not routed into the TUN and leaves through the WAN unproxied. Add an IPv6 address, such as `fdfe:dcba:9876::1/126`, to route it too, or turn IPv6 off on the LAN.

The firewall rejects forwarding to an interface outside its zones, so the TUN needs a zone of its own and a forwarding from the LAN into it. Its input is accepted because the default `system` stack hands TCP to a listener on the TUN's address, so connections reach the router from the TUN. The same commands work on fw3 (OpenWrt 21.02, on which GL.iNet's firmware is built) and fw4:

```sh
uci set firewall.sbr=zone
uci set firewall.sbr.name=sbr
uci add_list firewall.sbr.device=sbr0
uci set firewall.sbr.input=ACCEPT
uci set firewall.sbr.output=ACCEPT
uci set firewall.sbr.forward=REJECT
uci set firewall.lan_sbr=forwarding
uci set firewall.lan_sbr.src=lan
uci set firewall.lan_sbr.dest=sbr
uci commit firewall
/etc/init.d/firewall restart
```

LAN devices ask dnsmasq, whose upstream queries go through the TUN and sbr's route rules like any other traffic. That makes dnsmasq the wrong resolver for sbr itself: without a `dns` section sbr uses the system resolver, which on OpenWrt is dnsmasq, so resolving a proxy server's name sends a query back through the TUN that waits on the same proxy, and a `local` server does the same. Give sbr a server it dials itself, which with `auto_route` leaves by the WAN, or give the outbounds' servers as IP addresses:

```json
"dns": {
  "servers": [{ "type": "tls", "tag": "dot", "server": "1.1.1.1" }]
}
```

A rule `{ "port": 53, "action": "hijack-dns" }` then makes sbr answer the LAN's queries from that `dns` section rather than proxying dnsmasq's, which `fakeip` and DNS rules need.

To check it after starting sbr: `logread -e sbr` shows `auto_route: outbound sockets bound to the default interface` with the WAN's interface, `ip route` lists both halves through `sbr0`, and an address-echo site opened from a LAN device shows the proxy server's address.

### Known gaps

- **sbr stopping leaves the LAN unproxied.** The routes go with the TUN device, and `strict_route` is not enforced on Linux, so traffic falls back to the WAN. To block it instead, delete the `lan` → `wan` forwarding (`uci show firewall | grep forwarding` lists them); the router's own traffic, sbr's included, does not pass through it.
- **sbr stays on the WAN it started with.** When the active WAN changes, from cellular to Ethernet or to a repeater link, sbr keeps its sockets on the old interface until it restarts. A hotplug script, `/etc/hotplug.d/iface/99-sbr`, restarts it, if it is running, when a WAN interface comes up. Add the router's other WAN interfaces, such as its cellular one, to the list; `ubus list 'network.interface.*'` names them.

  ```sh
  case "$INTERFACE" in
  	wan | wwan) ;;
  	*) exit 0 ;;
  esac
  [ "$ACTION" = ifup ] && pidof sbr > /dev/null && /etc/init.d/sbr restart
  ```

- **Policy routing.** GL.iNet's VPN client and multi-WAN add `ip rule`s ahead of the main table, which can take LAN traffic before sbr's routes see it. Turn GL.iNet's VPN client off while using sbr, and check `ip rule` for rules ahead of `main` that match the LAN. If the main table has no default route at all, sbr logs `auto_route: no default route found` and its own traffic loops into the TUN.
