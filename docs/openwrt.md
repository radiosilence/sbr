# OpenWrt

Each release carries statically linked Linux binaries. They depend on no C library on the system, so they run on any OpenWrt release; pick the one matching `uname -m`:

| `uname -m` | file | routers |
|---|---|---|
| `aarch64` | `sbr-linux-arm64-musl.tar.gz` | MediaTek Filogic boards such as GL.iNet's Puli AX, Spitz AX and Flint 2; Raspberry Pi 4 and 5 |
| `armv7l` | `sbr-linux-armv7-musl.tar.gz` | 32-bit ARM with hardware floating point, such as Qualcomm IPQ40xx and Marvell Armada boards |
| `x86_64` | `sbr-linux-x86_64-musl.tar.gz` | x86 machines |

There are no builds for MIPS routers. MIPS has been a tier 3 Rust target since Rust 1.72, and its 32-bit cores have no 64-bit atomics, which sbr uses throughout.

The binary is about 20 MB. On a router with little flash, check the free space with `df -h /overlay` first.

## Installing

```sh
wget -O /tmp/sbr.tar.gz https://github.com/radiosilence/sbr/releases/latest/download/sbr-linux-arm64-musl.tar.gz
tar xzf /tmp/sbr.tar.gz -C /usr/bin && rm /tmp/sbr.tar.gz
sbr version
mkdir -p /etc/sbr
```

The configuration goes in `/etc/sbr/config.json`; `sbr check -c /etc/sbr/config.json` validates it. Relative paths in it, such as `cache_file`, resolve against `/etc/sbr`, which is on flash. With `store_fakeip`, sbr rewrites the cache file as new names are looked up; on a router with raw flash rather than eMMC, put `cache_file` under `/tmp`, which is RAM, at the cost of forgetting selections and fake addresses at reboot.

The service is a procd script, `/etc/init.d/sbr`:

```sh
#!/bin/sh /etc/rc.common

USE_PROCD=1
START=99

start_service() {
	procd_open_instance
	procd_set_param command /usr/bin/sbr run -c /etc/sbr/config.json -D /etc/sbr --disable-color
	procd_set_param file /etc/sbr/config.json
	procd_set_param respawn
	procd_set_param stdout 1
	procd_set_param stderr 1
	procd_close_instance
}
```

```sh
chmod +x /etc/init.d/sbr
/etc/init.d/sbr enable
/etc/init.d/sbr start
logread -e sbr
```

procd starts sbr again if it exits, and `/etc/init.d/sbr reload` restarts it only when the configuration has changed.

## A proxy for devices that choose it

A `mixed` inbound on the router's LAN address serves HTTP and SOCKS5 to devices configured to use it, and needs nothing else from the router:

```json
"inbounds": [
  { "type": "mixed", "tag": "mixed-in", "listen": "192.168.8.1", "listen_port": 2080 }
]
```

192.168.8.1 is GL.iNet's default LAN address; stock OpenWrt's is 192.168.1.1. OpenWrt's firewall accepts connections from the LAN to the router by default, and listening on the LAN address alone keeps the port off the WAN.

## The whole LAN through a TUN

This mode has not yet been tested on a router.

With a `tun` inbound and `auto_route`, sbr creates the TUN device, routes `0.0.0.0/1` and `128.0.0.0/1` through it in the main routing table, and binds its own outbound sockets to the interface that held the default route when it started. Traffic the router forwards for LAN devices follows the main table, so it enters the TUN, and so does the router's own traffic, dnsmasq's upstream queries included.

The TUN device needs `kmod-tun` (`opkg install kmod-tun`, or `apk add kmod-tun` on releases that use apk). GL.iNet's firmware already has it for its OpenVPN client.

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
