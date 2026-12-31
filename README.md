<img alt="" src="site/public/apple-touch-icon.png" width="96">

# sbr

A [sing-box](https://github.com/SagerNet/sing-box)-compatible proxy core in Rust, built to be embedded in iOS and macOS apps.

```
sbr run -c config.json        # same flags, same config as sing-box
sbr check -c config.json
sbr check https://example.org/profile.json
sbr check - < config.json
```

Both commands accept a path, an HTTP(S) URL or `-` for standard input with `-c`. The positional argument to `check` overrides `-c`. A URL is fetched directly once, before the proxy starts. Use HTTPS and a trusted source. A subscription URL can appear in shell history and process listings, so pipe the profile to stdin to keep credentials out of arguments.

## Why Rust core + thin Swift shell (and not pure Swift)

- **The iOS Network Extension memory ceiling is the main problem.** Packet tunnel extensions are jetsam-killed at roughly 50 MB. Go's GC'd heap plus goroutine stacks is the reason sing-box on iOS needs constant tuning. A Rust core has no GC, deterministic buffers, and costs about 32 KB per relayed connection by default in the extension (`sbr-apple`).
- **Ecosystem.** Tokio, rustls/aws-lc (hardware AES-GCM on Apple silicon), quinn (QUIC for hysteria2/tuic) and smoltcp all exist and are fast. In Swift, every protocol would be written from scratch on top of Network.framework, and the code would only run on Apple platforms.
- **One core, everywhere.** The same crate runs as a Linux server, a macOS CLI, and inside a `NEPacketTunnelProvider` behind a C ABI. Swift stays responsible for what only Swift can do: NetworkExtension, UI and Keychain.

Which censors and surveillance programmes sbr is designed against, and what it still lacks, is in [`docs/threat-model.md`](docs/threat-model.md).

## Layout

| crate | what |
|---|---|
| `sbr-config` | sing-box JSON model. Strict like sing-box: unknown fields are errors, reported with the exact JSON path. Anything sing-box accepts that sbr hasn't implemented is **rejected**, never silently ignored, unless it can't change where traffic goes. Those cases are reported as warnings. |
| `sbr-core` | Session metadata, the router (sing-box match semantics, see below), Happy Eyeballs dialer, relay. No protocol code. |
| `sbr-dns` | The `dns` section: DNS servers and transports, DNS rules, cache, FakeIP. |
| `sbr-engine` | Inbounds, outbounds, runtime (`Instance`). |
| `sbr` | CLI, flag-compatible with `sing-box run/check/version`. |
| `sbr-reality` | TLS 1.3 client with browser ClientHellos: REALITY, and the default handshake for every other TCP TLS client. |
| `sbr-apple` | C ABI (`include/sbr.h`) + `staticlib` for an xcframework: TUN fd adoption, log callback, reload, remote profile refresh through the tunnel, memory stats, network-change hook. |
| `apple/` | `SbrKit` Swift package (`Sbr`, messages, Keychain), `build-xcframework.sh` (iOS, macOS, Catalyst, tvOS), the app; the tunnel provider is Rust (`crates/sbr-tunnel-ext`). See [`apple/README.md`](apple/README.md). CI builds the app for iOS, tvOS and macOS. |

## Routing semantics

These match sing-box's `rule_abstract.go`. A default rule's fields fall into four OR-groups: source address, source port, destination address (domain\* + `ip_cidr`/`ip_is_private`), and destination port. Within a group, any hit counts. Every populated group must hit, and the remaining fields (`inbound`, `network`, `auth_user`, `ip_version`) are AND-ed on top. A `rule_set` whose body is one plain rule **merges** its groups into the outer rule's groups. `rule_set_ip_cidr_match_source` moves the set's CIDRs into the source group. `domain_suffix` follows sing-box: `"a.com"` matches `a.com` and its subdomains, `".a.com"` matches subdomains only. Tests for all of this are in `crates/sbr-core/src/router/tests.rs`.

Lookups are built for large rule-sets: hash sets per label for domains, Aho-Corasick for keywords, `RegexSet` for regexes, and merged sorted ranges with binary search for CIDRs.

## Compatibility today

| | supported | not yet (rejected with a path) |
|---|---|---|
| inbounds | `mixed`, `socks` (5), `http`, `shadowsocks` (one key, TCP + UDP), users/auth | **`tun`**, socks4, UDP associate, TLS on http, shadowsocks `users` and `destinations`, everything else |
| outbounds | `direct`, `block`, `socks` (4/4a/5, UDP associate, UoT), `http` (CONNECT, over TLS too), `trojan`, `vless` (+ `xtls-rprx-vision`, REALITY), `vmess` (AEAD), `shadowsocks` (AEAD + 2022, TCP + UDP, UoT v1/v2), `shadowtls` (v1/v2/v3), `anytls`, `ssh` (see "SSH and sing-mux"), `hysteria2` (salamander, port hopping, Brutal), `tuic` (v5, all UDP relay modes, 0-RTT), `multiplex` (sing-mux smux/yamux/h2mux, padding, Brutal exchange) on vless/vmess/trojan/shadowsocks, the `xhttp` transport (sbr extension, below), `resume` on shadowsocks, socks and http (sbr extension, below), `selector`, `urltest`\*, `detour` chains, `interrupt_exist_connections` | VMess legacy (`alter_id` > 0, `aes-128-cfb`), `packet_encoding: packetaddr`, `quic` v2ray transport, HTTP/2-3 proxies, hysteria2 gecko obfs / realm, naive, tor, SIP003 plugins, … |
| endpoints | `wireguard` (userspace: boringtun, sbr's TCP and smoltcp for UDP, as an outbound) | `system: true`, flows opened by the peer, tailscale |
| route | all default-rule fields above, `clash_mode`, logical and/or, invert, actions `route` / `reject` (default, drop) / `sniff`\*\*, inline / local / remote rule-sets, source and binary (`.srs` v1–5) | `protocol`/sniffing, `process_*`, `wifi_*`, `hijack-dns`, `resolve`, `route-options`, rule-set `http_client` |
| dns | servers `local`, `hosts`, `udp` (TC→TCP), `tcp` (pipelined), `tls`, `https` (HTTP/2, POST/GET), `fakeip`, legacy `address` URLs incl. `rcode://`; `detour`/`domain_resolver` on servers, outbounds and `route.default_domain_resolver`; rules with all route matchers plus `query_type`, `outbound`, `ip_accept_any` and legacy address filtering; actions `route`, `route-options`, `reject`, `predefined`; cache (TTL, `cache_capacity`, `disable_expire`, `optimistic`, coalescing), `strategy`, `client_subnet`, `reverse_mapping` | servers `quic`, `h3`, `dhcp`, `mdns`, `tailscale`, `resolved`; `evaluate`/`respond`/response matching (1.14); reality/ECH on DNS TLS |
| experimental | `cache_file`, `clash_api.default_mode` (`clash_api.external_controller`, `v2ray_api` and `debug` ignored with a warning; the rest of `clash_api` dropped) | |

\* `urltest` probes like sing-box (`interval`, `tolerance`, `idle_timeout`, nested groups), with one deliberate difference (below) and one addition: it notices members that complete a handshake but stop carrying data, and drops them ([failover](#failover-that-sees-post-handshake-blocking)).
\*\* `sniff` is a no-op. The current inbounds already carry the requested domain.

## SSH and sing-mux

Both differ from sing-box where its behaviour would cost the iOS extension memory or wakeups, or give the client away.

**SSH.** One SSH connection per outbound carries a `direct-tcpip` channel per stream. The client announces an OpenSSH 9.9 banner (`client_version` overrides it) and proposes OpenSSH 9.9's algorithms in its order, limited to what russh implements, so the banner and the key exchange agree. It rekeys on volume only and sends no keepalives, so an idle connection costs nothing; instead a channel open that gets no answer within 5 s replaces the connection, and a connection with no channels for 60 s, or a network change, closes. Keys are ed25519 or ECDSA: RSA would need the `rsa` crate, whose private-key operations are not constant-time (RUSTSEC-2023-0071). A pinned `host_key` (an `authorized_keys` line) also limits host-key negotiation to its algorithm; without one, any server key is accepted and `sbr check` warns. The key is tried before the password, since a password sent to an impostor is lost and a signature is not. A refusal by the server is returned for 30 s without redialing, so a wrong credential does not trip fail2ban. A channel's receive window is 2 MiB, OpenSSH's default, and is returned as the app reads, so an app that stops reading holds up its own stream. The streams of an outbound together hold at most 4 MiB unread on iOS (16 MiB elsewhere), as one sing-mux session does. Once stalled apps have used that up, their connection stops with every stream on it, and new streams go to another connection; the last quarter of the limit is kept for streams that hold nothing, so that one works. Channels are capped per outbound too (128 on iOS, 1024 elsewhere).

**sing-mux.** The session runs through the protocol outbound to `sp.mux.sing-box.arpa:444`, byte-compatible with sing-mux including padding and UDP (always the full-cone packet-address form); `network` applies to the streams, and the session always runs over TCP. Sessions are chosen as sing-mux chooses them, so with neither `max_connections` nor `max_streams` set, every concurrent stream gets a session of its own and sessions are only reused once idle: that saves handshakes but still opens one connection per concurrent stream, which does nothing against limits on parallel handshakes to one server. Set `max_connections` (for example `"multiplex": {"enabled": true, "max_connections": 4, "min_streams": 4}`) to share sessions. Unlike sing-mux, a session with no streams for 30 s (25 s for h2mux, under the server's own 30 s) closes, which costs a handshake after idle and saves a wakeup every 30 s (yamux servers ping idle sessions) and a dead session behind NAT. Each session holds at most 4 MiB unread on iOS (16 MiB elsewhere). yamux and h2mux enforce that with flow control and at most 16 streams per session on iOS (64 elsewhere); when every session is full another opens, even past `max_connections`. smux has no flow control, so it stops reading the session at the limit: an app that stops reading stalls every stream on that session, new ones included, as with xtaci/smux, and neither sing-mux nor sbr puts a deadline on a stream's response. With `brutal`, the speed exchange runs, but the client's own TCP Brutal congestion control is not set: it is a Linux kernel module and the wrapped outbound does not expose its socket. h2mux awaits the server's response lazily, as sing-mux does, without sing-mux's 5 s cancel.

## Failover that sees post-handshake blocking

Censors now let connections start and then kill them: Russia's TSPU freezes a flow after about 25 packets (16–20 KB downstream), and Iran drops one after its first six to ten. A TCP handshake succeeds under both and a `HEAD` through the proxy under the first, so sing-box's `urltest` keeps choosing a path that Russia has frozen until someone switches by hand. sbr adds two checks to every `urltest` member, with no new config fields (a profile stays valid for sing-box):

- **A data probe** after each successful delay probe: it pulls 64 KiB through the member on one connection, well past the freeze threshold. With `url` set it is one `GET` of that URL with `Range: bytes=0-65535`, so point `url` at a file of at least 64 KiB for the probe to be conclusive (a `204` route still works for delay, but its data probe proves nothing). With more than one server, host the file on none of them: when the server holding it goes down, the probe fails through the others too, and the group stays on the member it had. Its host sees the probes arrive from every server's address; neither probe sends a `User-Agent`, so it is not told that they are sbr's. Without `url`, it asks the member's own server, through the member, for its own address: a REALITY or trojan server hands that to its fallback site, and sbr pipelines `GET /` (TLS, no certificate check) until 64 KiB of responses arrive. Hysteria2 and TUIC members use the server's TCP 443. If your REALITY `dest` is someone else's site, set `url`, or the probe reaches that site from your server. Data that stops for 5 s mid-transfer, or a reset, demotes the member at once; anything else (a server with no fallback, too small a site, silence before the first response byte) is inconclusive and changes nothing. A path cut after a handful of packets, as in Iran, is therefore left to a delay probe with a `url` and to the next check.
- **Passive detection** in the relay. A connection reset or closed before the remote sent anything, a request with no reply at all for 8 s, and a failed connect each count against the member; failures from three different destinations within 60 s demote it (one dead website cannot). Closes before any data and failed connects are weaker evidence: some servers close on purpose, a starved relay ends flows the same way, and through a proxy a failed connect is often the destination's fault (a dead host, an address the exit cannot reach). A burst made only of them triggers the group's delay probe and a data probe through the member, and demotes it only if one fails; a passing probe clears the burst. Closes are not counted at all while another connection on the member is receiving data and has moved 64 KiB, or within 60 s of one finishing. Silence for 8 s in the middle of a TLS record, or while the client waits for a reply, looks like a freeze but also like a long poll, so it only triggers a data probe (at most one per 30 s; after a false alarm, none for 5 min). A connection that moves 64 KiB proves the path and clears its record.
- **The entry behind a failing exit.** A connection through an outbound with a `detour` counts against that outbound (the exit) alone, and an exit whose entry is frozen fails in the same way as one that is down. So when the exit is demoted, when a probe of it does not pass (one with nothing to fetch included), or when it fails while it was probed too lately to be probed again or is demoted and still in use, sbr also checks the `urltest` member it dials through, and any other member its open sessions were dialled through: the group's delay probe, then a data probe. A failure the exit's own probe has covered asks for nothing, since that probe went through the entry: one that arrives while the probe runs, or a stall within 5 min of a stall's probe passing, so long polling over a healthy path costs the entry no probes. The entry is judged by that check as by any other probe. The exit is judged as if it had no `detour`, whatever the check finds, so one that can be probed fails its probe through a frozen entry and is demoted with it for its usual back-off, and a session that is never idle long enough to be closed can stay on the old entry after the group has left it ([#208](https://github.com/radiosilence/sbr/issues/208)). Checks of one entry are at least 30 s apart, doubling to 5 min while they do not demote it, which starts over when the network changes: an exit that is down costs its healthy entry at most 15 checks (960 KiB) in the first hour and 12 in each hour after. One request is kept while an entry waits, so a single stalled connection is not missed, and none runs while the device sleeps. An entry that cannot be reached at all is asked again after the wait and demoted only if that fails too with no delay probe having reached it in between, since a device that loses its signal reaches nothing; this was chosen over requiring that another member answer because it needs no further probe and holds for a group of one. An entry whose data probe has nothing to fetch, having no `url` and a server with no site of its own, is checked by its delay probe alone, so set a `url`.

A TCP connect that fails through the selected member is made once more through the member the group would pick without it, and if that works the group switches there and the failure counts against the first member's health, so a member blocked between checks costs the connection one attempt instead of failing it. A destination that is down fails through both, and the group stays put. UDP sessions are not retried.

A demoted member is skipped by every `urltest` group for 120 s (TSPU blocks for 120 s after parallel handshakes and 420 s after a listed QUIC name), doubling on each relapse up to 30 min, and comes back only after a probe passes once that time is up. The group switches as soon as a member is demoted, not at its next interval. Connections on the demoted member that have received nothing are closed, so apps retry on the new path at once instead of after their own timeouts. A connection that has received data and then stalled is closed only if it is still stalled 30 s later: a WAN stall on poor Wi-Fi looks the same from the client as a censor's freeze, but it ends within that time and the transfer resumes, while a freeze does not. Connections still moving data are left alone, because the freeze is per flow and those flows are getting through.

An outbound whose `detour` leads to the group may hold a session through the demoted member: a multiplexed or HTTP/2 connection, an AnyTLS or SSH session, a WireGuard device. A switch does not move it, so it is closed by the same rule: at once if it never received anything, otherwise once it has waited for a reply through 30 s in which nothing moved either way, counted from the demotion at the earliest. The rule holds until the member is readmitted, because the outbound goes on using a session that was idle at the demotion. A session that is still sending is left alone, and so is every session while the outbound would dial the same member again. The outbound then dials through the member now selected, and what its connections and probes see of the closing is not counted against it. A WireGuard device ends as a whole; QUIC sessions end by their own idle timeout.

`interrupt_exist_connections: true` still closes everything through the group on any switch. Streams through an outbound with `resume` whose `detour` names the group, directly or through other groups, move to the new member instead of failing ([resumable streams](#resumable-streams-sbr-extension)). A network change (`sbr_network_changed`) forgets all of this and re-probes, and the check that follows picks as if no member were selected: sing-box keeps the current member unless another beats it by more than `tolerance`, which would leave a group on the member the old network forced it onto. Member order is the preference on each new network, so list members that survive a handover (hysteria2, TUIC) first. The state is in `sbr_groups` (see `sbr.h`), which the app shows.

Probing is shaped so it does not identify the client. sing-box probes every member at once on a fixed period; for a profile with six REALITY members on one server that is six TLS handshakes to one address within milliseconds, each with a different SNI, repeated exactly every `interval`. No browser does that, and Russia's 2026 rules reportedly count more than three parallel handshakes to one endpoint. sbr probes members that share a server host one after another, 200–1200 ms apart, and different hosts in parallel; adopts the first member that answers when the group has not picked one yet, instead of waiting for the slowest; and varies each period by up to 20% either way. A member probed within half the interval (by another group, say) is not probed again.

Costs: passive detection is a timestamp per relayed chunk and a timer per connection that runs only while data is moving or a reply is owed, so idle connections cost no wakeups. Data probes run only when the group probes (its interval, while in use) or when traffic looks wrong. On iOS and tvOS, where each probe keeps the radio up for seconds, a scheduled data probe skips a member if a connection opened through it within the last hour moved 64 KiB, or a data probe in that time passed (a member carrying traffic proves itself all the time). What an outbound receives over TCP through its `detour` proves the member that carried it; when a group switches, the proofs of the outbounds that dial through it end. Nothing from before a network change, a sleep of two minutes or more, or the member's last demotion or failed delay probe counts, and a latency test started by hand probes every member. Scheduled probing stops while the device sleeps, connections idle for 30 s are closed when it goes to sleep so nothing is kept alive through it, and waking re-probes nothing (time asleep does not count as idle). Probes that failing traffic asks for always run.

## QUIC ClientHello scrambling

The GFW, Russia's TSPU and the Geedge gateways used in Pakistan, Myanmar and Kazakhstan decrypt QUIC v1 Initial packets, whose keys anyone can derive from the connection ID, and block on the TLS SNI. In tests published in 2026 neither the GFW nor the Geedge gateways reassembled CRYPTO data across datagrams; the TSPU has not been tested for it (`docs/threat-model.md`). `hysteria2` without Salamander and `tuic` therefore scramble the ClientHello by default, as quic-go 0.52+ (and so sing-box, Xray and Hysteria) do: the SNI is cut in half and its two halves travel in different Initial packets. rustls' default key shares make the ClientHello longer than one packet, which is what lets the halves land in separate datagrams; a ClientHello that fits in one packet only gets its CRYPTO frames reordered.

quinn builds Initials itself, so the rewrite is a socket wrapper under quinn (`outbound/quic/initial.rs`) that decrypts the Initials carrying the ClientHello, moves bytes between their CRYPTO frames and re-encrypts them, keeping packet numbers and sizes. quinn is unpatched. `"disable_client_hello_scrambling": true` on the outbound (an sbr extension, named after quic-go's `QUIC_GO_DISABLE_CLIENTHELLO_SCRAMBLING`) turns it off. With Salamander it never runs, because Salamander already hides the whole packet.

The Initial does not resemble Chrome's: 1200-byte datagrams (Chrome sends 1250), a 20-byte destination and 8-byte source connection ID (Chrome: 8 and 0), rustls' ClientHello and quinn's transport parameters, and no Chrome-style interleaving of PING and PADDING frames between CRYPTO frames. It is fingerprintable as a non-browser QUIC stack, where Hysteria since 2.11.0 and sing-box since 1.14.0 imitate Chrome's handshake by default for hysteria2.


sbr only contacts endpoints your config names. Where sing-box has a built-in third-party default, sbr differs:

- **`urltest` without `url`**: sing-box probes `https://www.gstatic.com/generate_204`. sbr instead measures the TCP handshake to each member's *own server* (through that member's dialer and `detour`); `hysteria2` and `tuic` report their QUIC connection's RTT estimate instead, and a `wireguard` endpoint the round trip of its last handshake (one is made if none completed in the last two minutes). This ranks servers by network distance but doesn't prove the proxy protocol works end to end; set `url` for that, to any URL answering `HEAD`: your own server will do if it is the only one, and with several, a host that is none of them. Members without a server (`direct`, `block`) aren't measured in that mode.

Remote rule-sets are explicit config, so they are fetched (over HTTPS with the Mozilla root store, through `download_detour` or `route.final`) and cached: in `experimental.cache_file` when enabled, else in `rule-set-cache/` under the working/base directory. A cached copy is used when offline. To own your rule-sets, compile and host them yourself:

```
sbr rule-set compile geosite-mine.json            # -> geosite-mine.srs (same format sing-box writes)
scp geosite-mine.srs me@my.host:/var/www/rules/   # any static web server will do
```

```json
{ "type": "remote", "tag": "mine", "url": "https://my.host/rules/geosite-mine.srs", "update_interval": "1d" }
```

Refreshes send `If-None-Match`, so a server that sets `ETag` (nginx and caddy do for static files) answers with a cheap `304`. `sbr rule-set decompile|match|format` mirror the sing-box subcommands.

## Clash mode, connections and the cache file

sbr serves no Clash API: nothing listens for control requests, so nothing on the network or in a browser can read connections or switch the proxy. Of `experimental.clash_api`, only `default_mode` is read. It fixes, for the run, the mode that `clash_mode` rules match (`Rule` unless set), so a sing-box profile routes as sing-box does when left in that mode. Without the section the mode is `Rule`, as in sing-box's apps; sing-box's command line then matches no `clash_mode` rule. A profile that sets `external_controller` gets a warning that nothing will listen there; the other fields are dropped.

Connection tracking costs one small allocation per connection and a non-atomic counter update per relayed chunk (each counter has a single writer), so it is always on. The app lists connections from it and closes them through it; closing one aborts its relay.

`cache_file` is a `redb` database (not file-compatible with sing-box's bbolt `cache.db`): selector choices and remote rule-sets persist across restarts, namespaced by `cache_id`.

## Benchmark

`cargo run --release -p sbr-engine --example throughput -- 4 5 /path/to/sing-box`

This feeds **the same config file** to both cores. Setup: 4 streams of loopback upload on a 4-vCPU Linux VM, with client, proxy, sink and the test SS server all sharing those cores. Three runs:

| path | sbr | sing-box (HEAD, 2026-10-24) |
|---|---|---|
| socks → direct | 30–33 Gbit/s | 34–37 Gbit/s |
| socks → shadowsocks-2022 → server | 16.7–17.4 Gbit/s | 15.7–16.2 Gbit/s |

WireGuard (`cargo run --release -p sbr-engine --example wg_throughput -- /path/to/sing-box-with_wireguard [streams] [seconds] [runs]`): sbr and sing-box as clients of the same sing-box peer, same 4-vCPU box, loopback. These numbers predate the connected socket and egress thread; Apple silicon numbers are in `BENCHMARKS.md`:

| streams | sbr up / down | sing-box up / down |
|---|---|---|
| 1 | 1.9 / 1.8–2.0 Gbit/s | 2.0–2.1 / 2.3 Gbit/s |
| 4 | 2.7 / 4.1 Gbit/s | 2.3 / 1.7 Gbit/s |

`cargo run --release -p sbr-engine --example quic_throughput -- /path/to/sing-box 4 5` runs both cores as hysteria2 **clients** (same config file, separate processes) against one sing-box hysteria2 server; CPU is from `/proc/<pid>/stat`. Three runs:

| hysteria2 client, 4 streams upload | throughput | client CPU per GB |
|---|---|---|
| sbr (quinn, BBR) | 1.10–2.02 Gbit/s | 3.8–4.3 s |
| sing-box (quic-go, BBR) | 0.98–1.23 Gbit/s | 4.6–5.2 s |

`cargo run --release -p sbr-engine --example proxy_bench -- /path/to/sing-box 4 5` runs both cores as **clients** (same config, socks inbound) against one sing-box server, upload and download. Three runs, Gbit/s, same 4-vCPU box shared with other builds, so the spread is wide:

| client path | sbr up | sing-box up | sbr down | sing-box down |
|---|---|---|---|---|
| vless + tls | 7.2–14.0 | 6.9–12.8 | 7.4–12.2 | 6.4–12.8 |
| trojan + tls | 7.0–8.6 | 6.7–12.4 | 6.7–7.9 | 6.2–12.4 |
| vmess aes-128-gcm | 6.9–7.4 | 6.4–11.2 | 6.1–11.9 | 6.4–11.8 |

No clear winner at this noise level. rustls reads ciphertext 4 KiB at a time and shrinks its buffer whenever it empties, so sbr puts a 20 KiB read-ahead under it (one socket read per record).

sing-box wins plain TCP relay **on Linux** because its `bufio` uses `splice(2)` zero-copy. Darwin has no splice, so on Apple targets that path is copy-vs-copy. sbr wins on encrypted relay. This is a single synthetic loopback test, so treat it as a smoke signal, not a verdict.

## TUN: two TCP stacks

`stack: system` (and `mixed`, and an unset `stack`) lets the kernel run the TUN's TCP through a NAT onto a local listener. `stack: gvisor` runs sbr's own userspace TCP (`crates/sbr-tun/src/tcp`), which needs no socket on the TUN side and so no kernel routing or interface scoping to get replies back into the tunnel. sing-box's `mixed` means system TCP with gVisor UDP; sbr's UDP path is the same under every value, so `mixed` runs system TCP. Embedders can override the config with `Settings::tun_stack` (an sbr extension); the Apple framework sets it to userspace on iOS and tvOS. Picking a group member by hand through the Apple framework closes the connections running through that group, so the change applies to live traffic at once. [ARCHITECTURE.md](ARCHITECTURE.md#tun-tcp-stacks) explains the design and why it is not smoltcp.

Where the userspace stack behaves differently, on purpose:
- A segment for a connection it does not know, such as one an app opened before the tunnel restarted, gets a reset, so the app reconnects at once. The system stack drops it and the app waits out its own timeouts.
- With the default `defer_handshake`, the app's connect completes only once the outbound has connected, and a failed connect or a `reject` rule resets it, so apps fall back immediately instead of watching an established connection die. A config that sniffs before routing still completes the handshake first, because sniffing needs the app's first bytes. A `reject` with `drop` answers nothing at all, like a black hole.
- Buffers live in the process (the kernel's do not count against an iOS extension). They are elastic, so idle connections hold none, capped per connection (128 KiB each way on iOS, 1 MiB elsewhere) and, on iOS, at 8 MiB for all connections together.

## TUN: fragments

A UDP tunnel nested inside sbr's (OpenVPN or AWS Client VPN over UDP) sends datagrams of about 1500 bytes, so at a smaller TUN MTU, such as 1280, the kernel fragments them. sing-box's kernel `system` stack drops these, which is why such profiles use `stack: mixed`. sbr reassembles them under both TCP stacks: it reassembles IPv4 and IPv6 fragments (`crates/sbr-tun/src/frag.rs`) and fragments its own replies that exceed the MTU, acting as the sending host; that applies to IPv6 too, since sbr is the source of those packets.

The reassembly table holds at most 128 datagrams and 2 MiB, and a datagram not completed within 5 s is discarded. The timeout is checked when fragments arrive rather than by a timer, so an idle table costs no wakeups. Any overlap abandons the datagram (RFC 5722, applied to IPv4 as well); exact duplicates are ignored. TCP fragments, which the kernel does not normally produce at the TUN MTU, are reassembled, translated, and fragmented again under sbr's own IP ID, because every translated flow shares one address pair and the apps' IDs could collide in the kernel's reassembly. IPv6 Hop-by-Hop, Routing (with no segments left) and Destination Options headers are skipped to reach TCP or UDP.

## TUN: MTU and `udp_mtu`

The TUN MTU sets two unrelated things. One is the TCP segment size between an app's kernel and sbr. sbr ends that TCP on the device, so the size never reaches the network, and larger is cheaper: in `tun_bench`, MTU 9000 against 1280 gave about 1.9× the throughput at 38–45% less CPU per byte on the userspace stack ([BENCHMARKS.md](BENCHMARKS.md#tun-system-stack-vs-userspace-tcp)). The other is the largest datagram an app can send, which sbr relays one for one. An app's own QUIC finds its path MTU through the proxy, where the far side's 1500-byte path accepts its probes, so behind a large TUN MTU it settles on datagrams that hysteria2 has to split in two on the device's own path, and losing either half loses the datagram.

`udp_mtu` on the `tun` inbound (an sbr extension) separates the two: UDP behaves as on a link of that MTU while TCP keeps the TUN's.

```json
{"type": "tun", "address": ["172.19.0.1/30"], "mtu": 9000, "udp_mtu": 1280}
```

A UDP packet larger than `udp_mtu` is dropped if it may not be fragmented (IPv4 with DF set, or any IPv6 packet), which path MTU discovery reads as too big (RFC 8899), and relayed whole otherwise, so a nested UDP tunnel that the kernel fragments at a small MTU keeps working. sbr sends no ICMP for the drop, because the host would then lower its path MTU to that address for TCP as well. An app that sends large DF datagrams without probing loses them, where at the smaller MTU its kernel would refuse them with `EMSGSIZE`. Datagrams reassembled from fragments pass at any size. The value must be at least 1280, the IPv6 minimum, below which QUIC's first packets would be dropped; unset, there is no cap. The status line counts the drops as `tun_udp_too_big`: apps probing account for a few, and a steady count is an app that never adapts.

Because IPv6 cannot be fragmented on the way, a large `mtu` with `udp_mtu` drops every IPv6 datagram over the cap, and a UDP tunnel nested inside that talks to an IPv6 peer, such as Tailscale, loses each full-size one. The Apple apps therefore ask which to have, with an "ipv6" setting, off by default:

- **Off**: the `tun` inbound loses its IPv6 addresses. IPv6 is still routed into the tunnel and refused there, so apps fall back to IPv4 and nothing leaks, at the profile's full MTU. Sites only on IPv6 do not load.
- **On**: a `tun` inbound with `udp_mtu` runs at that MTU, so the system fragments large datagrams and the cap drops none. TCP then runs at the smaller MTU too: about half the throughput at more CPU per byte (BENCHMARKS.md). A profile without `udp_mtu` is unchanged.

## Roaming between Wi-Fi and cellular

When the default path moves to another network, the extension calls `sbr_network_migrate` (after re-pinning sockets with `sbr_set_default_interface`). Each live hysteria2 and TUIC connection moves to a fresh UDP socket on the new path, with the same Salamander and port-hopping wrappers, and QUIC connection migration (the server validates the new address) keeps every stream and UDP session on it running: a download or call through either continues across the handover. A WireGuard outbound rebinds its socket and the peer follows it, as WireGuard roams on its own. A connection whose server sends nothing to the new socket within 10 s is closed, so the next request dials again over the new path. Everything else is reset as `sbr_network_changed` does: UDP sessions on other outbounds are dropped, and TCP-based outbounds (REALITY, trojan, …) cannot migrate, so their connections fail and apps reconnect, except for streams through an outbound with `resume`, which reconnect to their sbr exit over the new path and continue ([resumable streams](#resumable-streams-sbr-extension)). A QUIC outbound through a `detour` is not migrated, but an outbound detoured through a hysteria2 or TUIC one rides its streams and survives with them, unless it pools connections of its own (SSH, multiplex), which close on a network change as they always do. `crates/sbr-engine/tests/upstream_servers.rs::hysteria2_apernet_migration` and `tuic_singbox_migration` check this against apernet hysteria and sing-box with the old path blackholed.

Without `idle_timeout`, hysteria2 and tuic connections offer QUIC an idle timeout of 60 s instead of sing-box's 30 s, so a connection in use survives a WAN stall of up to a minute; pooled connections with no streams are still closed after 30 s. QUIC uses the lower of the two peers' values, so the server has to allow 60 s as well (apernet hysteria: `quic.maxIdleTimeout`; sing-box: `idle_timeout`) for this to take effect.

## Resumable streams (sbr extension)

A TCP stream through a proxy normally dies with the connection that carries it: a phone moving from Wi-Fi to cellular, an entry server restarting or a censor freezing one flow resets every stream on it, and apps start again from the beginning. QUIC outbounds survive a change of path by migrating, but not a change of server, and TCP-based ones survive neither. `resume` adds a session layer between the client and its exit, so that a stream outlives the connection carrying it:

```json
{"type": "shadowsocks", "tag": "exit", "server": "10.0.0.2", "server_port": 8388,
 "method": "2022-blake3-aes-128-gcm", "password": "…", "detour": "entry",
 "resume": {"enabled": true}}
```

The exit must be sbr, with a `shadowsocks` inbound (or `socks`, `mixed` or `http`) and nothing more to configure:

```json
{"type": "shadowsocks", "tag": "ss-in", "listen": "::", "listen_port": 8388,
 "method": "2022-blake3-aes-128-gcm", "password": "…"}
```

Each stream through the outbound becomes a session. The client opens it by sending a random 128-bit ID, the destination and the first data together, through the outbound's own protocol, to the reserved address `resume.sbr.arpa:1`, which sbr's proxy inbounds answer themselves; opening a stream therefore costs no extra round trip. The server connects to the destination as it would for any connection from that inbound and user; as with Shadowsocks, the app's connect completes before the destination answers, so a destination that refuses shows as a reset. Both ends number the bytes they send and keep each until the other acknowledges it; when the carrying connection fails, the client opens another over whatever path and entry work now, and each end resends what the other is missing, so neither the app nor the destination sees the break. A sing-box binary rejects `resume`, and a server that is not sbr fails every stream through the outbound at once, since it cannot resolve the reserved name: a Shadowsocks server closes the connection, which sbr reports with a warning in the log, and a SOCKS or HTTP one refuses the CONNECT. Profiles that use it are therefore sbr-only. UDP is not carried by sessions.

A session survives anything between the client and the exit, which holds the destination connection. A network change, a long sleep, or the `detour` group selecting another member moves the affected sessions to new connections at once, a session the server has not yet answered included. Only a group named as `detour`, directly or through other groups, is followed: a group behind that outbound's own `detour` is not. A dead path is noticed when data or a FIN goes unacknowledged while nothing at all arrives for 8 s, when a reconnection is unanswered for 8 s, or, while the app waits for a reply and nothing has arrived for 4 s, when a ping goes unanswered for 5 s; each counts against the detour's member for failover. A session does not survive a change of exit, 50 s without any connection (the client stops trying there; the server keeps the session for 60 s), or, on iOS and tvOS, sleep, which closes idle connections as before. A stream the app abandons while its session has no connection keeps reconnecting within those 50 s, to reset the session on the server rather than leave it holding the destination.

Costs. An idle session sends nothing and arms no timer. A session parked on a long poll is pinged once and not again until data moves, so a path that dies under it is noticed at the next network change or when the app next sends. Moving sessions after a network change costs one handshake per open stream, idle ones included; that is what lets the server deliver what the destination sent while there was no path. On the wire a session adds 3 bytes per 16 KiB of data and a 17-byte acknowledgement per 100 ms of arriving data, more often during bulk transfers. Each end keeps what it sent until it is acknowledged, at most 512 KiB per stream on iOS and 4 MiB elsewhere. Each also grants the other a receive window, reserved against a cap all sessions share (8 MiB on iOS, 256 MiB elsewhere) until its data arrives, so the window is sized to the stream: it starts at 64 KiB and doubles whenever the sender reports itself held back by it while the app keeps up, to at most 1 MiB on iOS and 4 MiB elsewhere, and a second after the sender goes quiet it is cut back to 64 KiB with one acknowledgement and a ping. An idle session therefore reserves 64 KiB each way, and a bulk transfer starting on it reaches full speed again within a round trip. A receiver keeps reading its connection whatever its app does, so acknowledgements never queue behind unread data and a slow app never looks like a dead path.

The session ID and every frame travel inside the outbound's encryption; the protocol has none of its own, so over plain `socks` or `http` the ID is as visible as the data. A session can be resumed only through the inbound and by the user that created it, and an ID that ended is refused for two minutes afterwards.

`crates/sbr-engine/tests/resume.rs` covers byte-exact transfers through cut, frozen and moved connections, over Shadowsocks and SOCKS, a server that lost the session, a server that is not sbr, a stream abandoned while its session had no connection, and finished sessions releasing everything; `resume/session.rs` tests both directions through repeated cuts, a reader stalled past the stall timeout, a client granting less than the initial window, windows growing and being cut back when idle, and acknowledgements delayed behind the other end's data.

## TUN on Apple: failing fast and staying out of its own tunnel

A Network Extension's own sockets are scoped to the physical interface and never enter its tunnel. The system stack terminates TCP in a kernel listener on the TUN address, so on Apple platforms that listener is bound to the utun with `IP_BOUND_IF`; otherwise its SYN-ACKs leave by Wi-Fi or cellular and no TCP connection through the tunnel completes, while UDP, written straight to the utun descriptor, keeps working. With `includeAllNetworks` (strict mode on macOS, from `strict_route` or the app's toggle) the system does not reliably exempt the extension's sockets, so the extension also pins sbr's outbound sockets to the current physical interface, as `auto_route` does on desktops. With `auto_route` and an IPv4-only `tun`, IPv6 is still routed into the tunnel on an address the engine refuses, so it fails over to IPv4 instead of leaving by the physical interface. apple/README.md, "Leak protection", covers what strict mode changes, its costs and the device test matrix.

Clients should fall back quickly rather than wait out timeouts:

- A UDP flow that is rejected by a rule or whose outbound cannot connect is answered with ICMP or ICMPv6 port unreachable from the remote address, as a router would. A QUIC client then falls back to TCP at once. sing-box's gVisor stack behaves the same way; its kernel stack does not.
- VLESS with the Vision flow refuses QUIC on UDP/443. QUIC inside Vision's TLS-over-TCP is slow and conspicuous, while the browser's TCP fallback is carried by Vision's splice. Xray's client refuses all UDP/443; sbr checks the first datagram of each UDP session from an inbound and refuses only a QUIC Initial, so a VPN client on UDP/443 (AWS Client VPN's default) is carried. An outbound with a Vision outbound as its `detour` (hysteria2, tuic, wireguard) is not checked: carrying its UDP over Vision is what that configuration asks for.
- A DNS `strategy` of `ipv4_only` or `ipv6_only` also removes the excluded family's `ipv4hint`/`ipv6hint` from HTTPS and SVCB answers. Safari and Network.framework connect to those hints directly, so filtering only AAAA still handed out IPv6 addresses.

When the extension stops without being asked, the app shows the system's reason. Panics and fatal signals are appended to a file in the extension's container, and a heartbeat records time and memory use (every few seconds while traffic moves, once a minute when idle, not while the device sleeps); the next start reports either the breadcrumbs or the last heartbeat (a memory kill leaves no other trace) in the logs tab. The diagnose checks run from the app, through the tunnel like any other app's traffic. On every platform they resolve a name and make an HTTPS request, and while connected they look for leaks: the exit address and country (Cloudflare's trace) and whether an IPv6-only request escapes when the tun has no IPv6. The TCP, HTTP/3 and bulk-download checks, and the check that the system resolver is the tun's DNS address, run only on tvOS (the logs tab, `apple/App/App/Diagnose.swift`), because they need URLSession's metrics or libresolv; the iOS and macOS app (`crates/sbr-gui/src/diagnose.rs`, on the settings page) leaves them out. WebRTC is not tested, since a browser's WebRTC follows the same routes as everything else.

## TLS and V2Ray transports

The outbound `tls` object (`crates/sbr-engine/src/tls`): `server_name`, `disable_sni`, `insecure`, `alpn`, `min_version`/`max_version` (1.2 and 1.3 only), `certificate`/`certificate_path` (replaces the web PKI roots, like sing-box), `certificate_sha256` and `certificate_public_key_sha256` pins (on hysteria2 and TUIC too: every TLS client in sbr checks certificates through one implementation, `crates/sbr-reality/src/verify.rs`), client certificates, `handshake_timeout`, `fragment`/`record_fragment` (below), and `ech` (below). `reality` goes through `sbr-reality` with its browser fingerprints. With `reality`, `disable_sni`, `ech` and a `max_version` below 1.3 are refused (sing-box refuses the first two as well; REALITY cannot work with any of them), while `insecure`, `certificate`, pins and client certificates are ignored with a warning, as sing-box ignores them. A client the REALITY server does not accept has been relayed to the cover site, so before failing it requests `/` from `server_name` like the imitated browser (HTTP/2, or HTTP/1.1 if that was negotiated) and reads the response for up to three seconds, as sing-box and Xray do; a client that closes straight after the handshake would stand out.

`ech` takes `config` or `config_path` (sing-box's `ECH CONFIGS` PEM). Without either, sbr looks up the HTTPS record of `query_server_name`, else of the TLS server name, and uses its `ech` parameter, as sing-box does. The query goes through sbr's DNS router, so it follows the profile's DNS servers and rules and never reaches the local network's resolver in cleartext; without a `dns` section there is no router to ask, and the outbound fails rather than fall back to the system resolver. The record is kept for its TTL. When a server rejects the offer and sends `retry_configs` (after a key rotation, say), sbr retries once on a fresh connection with them and keeps them until the record would have expired, so a stale static config recovers without a profile update. Go's crypto/tls sends `retry_configs` only for keys marked to (a sing-box server never does); CDNs and OpenSSL do.

With a browser fingerprint (the default), ECH keeps the browser's ClientHello. The hello on the wire is exactly the one the profile sends with GREASE ECH, with the config's `public_name` as SNI and a real ECH extension in place of the GREASE one, so its JA4 is the profile's own (`crates/sbr-reality/src/ech.rs`, RFC 9849). The real hello travels encrypted inside it, with HPKE from rustls' aws-lc-rs provider, padded as the imitated browser pads it: Chrome to a multiple of 32 bytes after padding the name to the config's `maximum_name_length`, as RFC 9849 recommends, and Firefox to one byte short of a multiple of 32, as NSS does. Extensions shared with the outer hello are compressed into `ech_outer_extensions`. The config and cipher suite are chosen as the imitated browser chooses them: the first config in the server's list with the X25519 KEM (the only one Chrome and Firefox accept), and within it the first suite in the server's order that the browser implements. For Chrome that is HKDF-SHA256 with AES-128-GCM, AES-256-GCM or ChaCha20-Poly1305; Firefox also takes HKDF-SHA384 and HKDF-SHA512, which sbr's HPKE lacks with X25519, so a config whose first Firefox suite is one of those is skipped. A list with no such config fails the connection rather than offering a suite the browser would not. The list is fetched before the TCP connection is opened, as a browser resolves the HTTPS record alongside the address. A HelloRetryRequest is answered with a second outer hello sealed under the same HPKE context. The real server name is never sent in the clear: a server that does not accept the offer is authenticated against `public_name` instead, the connection is ended with an `ech_required` alert, and its `retry_configs` get the one retry described above. `safari` and `ios` are refused with `ech`, because Apple's stack sends no ECH extension at all and one would give its hello a shape no Apple client has; `random` picks between `chrome` and `firefox` when `ech` is on. ECH through the browser handshake needs a domain `server_name` with SNI enabled, since otherwise there is no name to hide; without `utls`, such a profile keeps rustls' ECH as before, and `utls.enabled: false` always uses it. ECH is refused with REALITY and on QUIC outbounds.

**Every TCP TLS client sends a browser's ClientHello by default**, `utls` or not: trojan, vless, vmess, http over TLS, the v2ray transports, ShadowTLS's camouflage handshake, AnyTLS and DoH. rustls' own ClientHello is rare on the wire and so cheap to block; sing-box without `utls` sends Go's, which is no better. The handshake is `sbr-reality`'s TLS 1.3 client, with rustls' certificate verifiers (web PKI roots, `certificate`, pins, `insecure`), HelloRetryRequest, certificate compression (brotli, zlib, zstd), ALPS and an empty Certificate for optional client auth. `utls.fingerprint` picks the browser:

| `fingerprint` | ClientHello | JA4 |
|---|---|---|
| `chrome` (default; `chrome_pq`, `chrome_psk*` too) | Chrome 155, captured from the browser | `t13d1517h2_8daaf6152771_cb7bf5808d99` |
| `safari`, `ios` | Apple Network.framework, captured from macOS 27 URLSession (equal to uTLS `HelloSafari_26_3`) | `t13d2013h2_a09f3c656075_7f0f34a4126d` |
| `firefox` | Firefox 148 (uTLS `HelloFirefox_148`, as Xray-core sends) | `t13d1715h2_5b57614c22b0_a54fffd0eb61` |
| `random` | one of the three, chosen at start | |

`edge`, `360`, `qq`, `android`, `randomized` and `chrome_padding_psk_shuffle` are refused rather than mapped to another browser. sing-box 1.14.9 still sends Chrome 133 (`t13d1516h2_8daaf6152771_d8a2da3f94cd`) for `chrome`, which current Chrome no longer matches; Xray has sent Chrome 155 since 26.11.9. `ios` deliberately departs from uTLS's iOS 14 profile: it is six years stale and lacks the ML-KEM share that current REALITY servers require.

What the browser handshake does not do, and why it falls back to rustls when the options ask for it: TLS 1.2 (`max_version: "1.2"`; it is offered, as Chrome does, but a server that picks it fails with an error naming the fix) and client certificates. With `utls.enabled: true` those combinations are errors, and `utls.enabled: false` selects rustls explicitly. Sessions are never resumed, so every connection is a full handshake with no PSK; a returning browser would often resume, but tickets would also link connections to each other. DoT keeps rustls unless `utls` is enabled: port 853 identifies it regardless, and no browser speaks it.

QUIC (hysteria2, tuic) still sends quinn's rustls ClientHello. quinn's crypto layer is pluggable (`quinn_proto::crypto::Session`), so `sbr-reality`'s handshake could drive it, but a Chrome-like Initial also needs Chrome's transport parameters, their order and GREASE, and its packet layout, which quinn encodes itself. Salamander hides hysteria2's Initial entirely; TUIC has no such cover.

### ClientHello fragmentation

SNI filters in China and most commercial DPI read the server name from the first TCP segment, or the first TLS record, of a connection and reset it if the name is listed. The GFW parses one record at a time and does not reassemble records, so a ClientHello split across records passes it; TCP segmentation helps only when no segment carries the whole name ([Niere et al., CCS 2023](https://doi.org/10.1145/3576915.3624372)), and failed there on its own in a later test ([CircumVolve, CCS 2026](https://gfw.report/publications/ccs26/en/)). A split can also be what gets a connection dropped: in November 2026 Iran dropped split ClientHellos on every ISP tested, and several Russian operators dropped the second TCP segment of a ClientHello (`docs/threat-model.md`). The `tls` keys are sing-box's (1.12+):

- `record_fragment: true` splits the ClientHello into several TLS records. sbr cuts the host name strictly inside every label but the last (`www.example.com` → `w|ww.exa|mple.com`), so neither a record nor a segment carries a whole label of the registered name; sing-box cuts only the first label, anywhere in it. Free: no extra round trips.
- `fragment: true` also sends the ClientHello as two TCP segments, cut at the first of those points. On Linux it waits for the first segment's ACK (`TCP_INFO`); elsewhere it sleeps `fragment_fallback_delay` (default 500 ms) once per handshake.
- `route-options` rules with `tls_fragment` / `tls_record_fragment` / `tls_fragment_fallback_delay` do the same to the first write of a routed connection, which is how a `direct` route can carry an app's own TLS past an SNI filter.

**Automatic mode (sbr extension).** With neither key set, a TLS, REALITY or v2ray-transport outbound starts unfragmented and steps up when a handshake is reset or closed before the server sent a single byte, or the server sends nothing for 6 s after the ClientHello while a higher level remains, which is what SNI filtering looks like from the client (filters that drop a blocked flow rather than reset it, as Egypt's often do, show only the silence; a server that stalls that long looks the same and is fragmented too): first to `record_fragment`, then to both. The failed handshake is retried on a fresh connection at once, so the app sees one slower connection rather than an error. The level is per outbound and lasts until the network changes (`sbr_network_changed`). A server that answers anything at all, even an alert, never triggers it, and a level is never raised past both. `"disable_auto_fragment": true` in `tls` turns it off (sing-box rejects the key); with `fragment` or `record_fragment` configured it is off already. ShadowTLS, AnyTLS and DNS-over-TLS/HTTPS clients do not have it.

**Varied splits (sbr extension).** A censor that sees the same split on every connection can learn it: China's education network has been reported to block one combination of record and segment splitting ([net4people #550](https://github.com/net4people/bbs/issues/550)). `fragment_split` in `tls`, or `tls_fragment_split` in a `route-options` rule, replaces `fragment` / `record_fragment` (setting both is an error, and sing-box rejects the key) with Xray-like controls, drawn afresh for every connection from the system CSPRNG:

```json
"tls": {"enabled": true, "fragment_split": {"mode": "both", "pieces": "3-6", "delay": "10-30"}}
```

- `mode`: `"record"` (TLS records, one write), `"segment"` (TCP segments of the one record) or `"both"` (each record its own segment; the default).
- `pieces`: how many pieces, 2 to 64; or `length`: bytes of the handshake message per piece, 1 to 16384. Not both. With neither, the cuts are `record_fragment`'s, one inside every label but the last. One cut always falls strictly inside the host name, wherever the others land.
- `delay`: milliseconds between segments, 0 to 10000. Unset, each segment waits for its ACK on Linux and `fragment_fallback_delay` elsewhere, as `fragment` does; every gap pays that wait, so many segments make a slow handshake.

Ranges take Xray's form: `3`, `"3"` or `"3-6"`. It disables the automatic mode for that outbound like the sing-box keys do. AnyTLS honours `fragment`, `record_fragment` and `fragment_split` too; ShadowTLS refuses them, since its server reads the ClientHello from one record.

Tested against a model filter (`crates/sbr-engine/tests/common/sni_censor.rs`) that resets a connection whose first segment reveals the name, either in the first record only or in all records joined (`tests/fragment.rs`), and against Xray-core REALITY behind that filter (`upstream_servers.rs`, `xray_reality_fragmented_client_hello`). `tests/fragment.rs` also records the ClientHello as it arrives, one read per segment, and checks the segment and record boundaries `fragment_split` produced against a rustls server.

Transports: `ws` (incl. early data in the path or a header), `httpupgrade`, `grpc` (the "gun" framing over one pooled HTTP/2 connection per outbound, h2c without TLS), `http` (HTTP/2 over TLS, HTTP/1.1 without) and `xhttp` (below). gRPC/HTTP `idle_timeout`/`ping_timeout` are parsed but no health pings are sent (no idle timers).

### XHTTP (sbr extension)

sing-box has no XHTTP, but the Xray servers sbr targets do, and XHTTP is the Xray-native way to multiplex and to run through a CDN (see `docs/threat-model.md`). sbr adds it as a v2ray `transport` with `"type": "xhttp"` (or `"splithttp"`), usable by `vless`, `trojan` and `vmess`. A sing-box binary rejects such a config. The object takes Xray's `xhttpSettings` field names, defaults and validation unchanged, so settings can be copied from an Xray server or share link:

```json
"transport": {
  "type": "xhttp",
  "path": "/xh",
  "mode": "auto",
  "host": "cdn.example.com",
  "headers": {"User-Agent": "firefox"},
  "xPaddingBytes": "100-1000",
  "scMaxEachPostBytes": "500000-1000000",
  "scMinPostsIntervalMs": 30,
  "xmux": {"maxConnections": "2-4", "hMaxRequestTimes": "600-900", "hMaxReusableSecs": "1800-3000"},
  "downloadSettings": {"server": "203.0.113.7", "server_port": 443, "tls": {"enabled": true}, "transport": {"type": "xhttp", "path": "/xh"}}
}
```

- `mode`: `stream-one` (one request each way in a single exchange), `stream-up` (a `GET` download and a streaming `POST` upload joined by a session ID), `packet-up` (the same `GET`, with the upload cut into numbered `POST`s that survive buffering proxies and CDNs). `auto` is `packet-up`, or over REALITY `stream-one` (`stream-up` with `downloadSettings`), as in Xray.
- HTTP version, as Xray decides it: REALITY is HTTP/2; TLS is HTTP/2 unless `alpn` is exactly `["http/1.1"]` (HTTP/1.1, one connection per stream, `Connection: close`, chunked uploads) or `["h3"]` (HTTP/3 over quinn); no TLS is HTTP/1.1.
- Also accepted: `xPaddingObfsMode`, `xPaddingKey`, `xPaddingHeader`, `xPaddingPlacement`, `xPaddingMethod` (`repeat-x`, `tokenish`), `uplinkHTTPMethod`, `sessionIDPlacement`/`sessionIDKey`/`sessionIDTable`/`sessionIDLength`, `seqPlacement`/`seqKey`, `uplinkDataPlacement`/`uplinkDataKey`/`uplinkChunkSize` (packet-up data in headers or cookies), `noGRPCHeader`, `xmux.maxConcurrency`/`cMaxReuseTimes`/`hKeepAlivePeriod`, and `extra` (everything but `host`, `path` and `mode`, as share links carry it). The server-side fields `noSSEHeader`, `scMaxBufferedPosts`, `scStreamUpServerSecs` and `serverMaxHeaderBytes` are accepted and have no effect on a client, as in Xray.
- Requests carry Xray's browser defaults: a Chrome identity (`User-Agent`, client hints, `Sec-Fetch-*`, `Priority`) unless `headers.User-Agent` is `firefox`, `safari`, `edge`, `curl`, `golang` or a literal string, and padding in `Referer: <url>?x_padding=XXX` unless `xPaddingObfsMode` moves it.

Deviations from Xray:

- `downloadSettings` is sing-box-shaped (`server`, `server_port`, `tls`, and a `transport` that must be `xhttp`) rather than an Xray `streamSettings` object, and the same applies inside `extra`.
- HTTP/2 keep-alive pings are sent only when `xmux.hKeepAlivePeriod` is positive. Xray pings every 45 s by default, which wakes the radio on idle connections. Idle pooled connections are retired after 300 s when the next request picks a connection, not by a timer. HTTP/3 connections keep quinn's 10 s keep-alive while open and close 30 s after their last request.
- No `Accept-Encoding: gzip` is sent (Go adds it and decompresses transparently), and Xray's browser dialer does not exist. The ClientHello is the configured browser's over TLS and REALITY, and quinn's over HTTP/3.
- The HTTP/2 connection is Chrome's rather than Go's, whichever browser `headers.User-Agent` names, because the CDN in front of a fronted server, anything terminating TLS, and a passive observer reading the first TLS records' sizes can all see it: SETTINGS, the connection WINDOW_UPDATE and pseudo-header order give Chrome's Akamai fingerprint `1:65536;2:0;4:6291456;6:262144|15663105|0|m,a,s,p`; the preface, SETTINGS and WINDOW_UPDATE go out in one write ahead of the first HEADERS; uploads are framed as Chrome's (a `fetch()` POST and a streaming upload captured from Chrome 158): DATA payloads of at most 16375 bytes (`kMaxSpdyFrameChunkSize`), and every frame in TLS records of its own (apart from the padding below), so a full DATA frame is one 16 KiB record with its header; each HEADERS frame carries a dependency on stream 0 with weight 220, Chrome's for a `fetch()` at `Priority: u=1`; and request headers follow Chrome's order for a `fetch()` (HTTP/3 requests too). Values and order come from Chromium's `net/spdy` and a capture of Chrome 158. Differences that remain: Chrome's dependency is exclusive and each new stream depends on the newest open one, where sbr's streams are non-exclusive siblings under stream 0, because a CDN that honours the priority tree would otherwise give the newest stream all of a slow link and stall older XMUX sessions; Chrome also sends `origin` on uploads and `accept-encoding`; and on iOS, tvOS and visionOS the windows stay at 2 MiB per stream and 4 MiB per connection and the header limit at 64 KiB (`4:2097152`, `6:65536` and `4128769`) rather than Chrome's 6 MiB, 15 MiB and 256 KiB, to bound what a server can make the extension hold. Those values travel inside TLS, so only the CDN and the server see them, and the frames' sizes do not change. The `grpc` and `http` transports keep their own settings: their requests carry grpc-go's and the configured headers, which a Chrome connection would contradict. The QUIC framing under HTTP/3 is quinn's.
- Over HTTP/2, the first eight DATA frames of each upload (in packet-up, of the session's first eight POSTs), which carry the first records of the proxied connection (its TLS handshake, when it has one), share their TLS record with a frame of one of the types set aside for greasing HTTP/2 (`0x0b + 0x1f * N`, from draft-bishop-httpbis-grease, which Chromium also uses), none of which is assigned. A receiver must discard a frame of a type it does not know (RFC 9113, section 5.5), and flow control does not count it; the interop tests confirm that an unmodified Xray accepts it in every mode, and a CDN in front of Xray is bound by the same rule. The lengths are Vision's: for a frame under 900 bytes the DATA and padding payloads come to 900 to 1399 bytes, and a longer frame grows by 9 to 264 bytes, so the outer records no longer give away the sizes of the inner ClientHello and Finished, which TLS-in-TLS classifiers rely on. Only the upload direction is padded: Xray pads nothing it sends, so the server's certificate flight still shows in the sizes of the records coming back, and Xray refuses Vision over XHTTP. Only the CDN and the server see the frames, inside TLS. Under write backpressure the TLS stream may take the padding without the frame after it, and that frame then has a record of its own.
- As in Xray, a client with `uplinkDataPlacement: cookie` defaults its key to `x_data` while a server with `auto` reads `X-Data`; set `uplinkDataKey` on one side.

Interop is tested against Xray-core 26.10.21 (`crates/sbr-engine/tests/xhttp.rs`, binary from `$SBR_XRAY` or `PATH`): every mode plus `auto` over HTTP/2 with TLS, HTTP/1.1 with TLS, HTTP/2 over REALITY, cleartext HTTP/1.1 and HTTP/3, each with a 1 MiB byte-exact round trip, four parallel 64 KiB streams sharing XMUX slots, and XUDP; non-default session, sequence and padding placements with tokenish padding; packet-up data in headers and in cookies; `extra`; `downloadSettings` (HTTP/1.1 upload, HTTP/2 download); plain VLESS UDP; and a wrong path failing promptly.

`cargo run --release -p sbr-engine --example xhttp_bench -- <xray> [streams] [seconds] [rounds]` compares each mode over REALITY with VLESS + REALITY + Vision on the same Xray server; results are in `BENCHMARKS.md`.

Interop is tested against real sing-box servers (`crates/sbr-engine/tests/singbox.rs`): every protocol over every transport with and without TLS, 1 MiB round trips plus UDP, Vision with TLS 1.3 inside (direct mode), REALITY with and without Vision, and each TLS option. The trojan + `httpupgrade` pair is excluded: sing-box's httpupgrade server flushes `101` before hijacking, so Go's HTTP server can swallow the first byte of the tunnel and its trojan server rejects the short read. That is a server-side race any client hits.

The servers the jaritanet gateway actually runs are tested too (`crates/sbr-engine/tests/upstream_servers.rs`, binaries from `$SBR_XRAY` / `$SBR_HYSTERIA` or `PATH`): Xray-core VLESS + REALITY + Vision with a loopback `dest` behind `xver: 1`, several `serverNames` and a guest blackhole, and apernet hysteria2 on several ports with salamander and `userpass`. They cover 1 MiB round trips, Vision's direct copy, XUDP and plain VLESS UDP, fragmented hy2 datagrams, wrong credentials failing promptly, unauthenticated probes reaching `dest` while sbr clients are connected, and the whole `buildProfile` shape (urltest, both selectors, a Shadowsocks exit detoured through `entry-select`). Server behaviour those tests pin down:

- XTLS/REALITY servers (Xray 26.10) refuse a ClientHello without an X25519MLKEM768 share ahead of X25519. Every sbr profile offers it, `ios` included (Apple's current stack). Xray's and sing-box's own `ios` (uTLS `HelloIOS_14`) has no ML-KEM and is refused by such servers: it reaches `dest` like a probe.
- Xray 26 `freedom` blackholes private, loopback and CGNAT destinations (`100.64.0.0/10` included) for vless inbounds unless `finalRules` allow them, so a profile that sends DNS to `127.0.0.1` or tailnet traffic over a REALITY leaf is refused by the server; over hy2 the same traffic works.
- apernet hysteria2 serialises each downlink UDP message, header included, into a 4096-byte buffer, so a reply payload of more than about 4080 bytes is never delivered.
- With a rustls `dest` that compresses its certificate chain (RFC 8879, which every browser profile offers), sing-box 1.14 and Xray 26.10 REALITY servers never complete the handshake. The tests' handshake targets send uncompressed chains.

Vision skips sing-box's 5 ms sleep before the first raw write; rustls is fed one TLS record per wakeup until the server's switch to direct, so no inner bytes ever reach the outer TLS.

## Known upstream issue worked around

`shadowsocks` 1.25 `ProxyClientStream` assumes the first write (address header + payload) fits in one AEAD chunk. A larger first write is reported as fully written while only part of it is sent: a `debug_assert!` in debug builds, silent data loss in release builds. `FirstWriteCap` in `outbound/shadowsocks.rs` caps the first write. This should be reported upstream.

## Installing the command line

```sh
brew install radiosilence/tap/sbr
```

installs the `sbr` binary on macOS (Apple silicon) and Linux (x86_64 and arm64). Each [release](https://github.com/radiosilence/sbr/releases/latest) also carries the binaries as tarballs, a 32-bit ARMv7 one among them. The Linux binaries are linked statically against musl, so they run on any distribution, glibc-based or not. OpenWrt routers install sbr from its signed package feeds, as [sbr.blit.cc/openwrt](https://sbr.blit.cc/openwrt/) describes; [docs/openwrt.md](docs/openwrt.md) covers configuring it there. To build from source instead: `cargo build --release -p sbr`.

## Installing the Mac app

```sh
brew install --cask radiosilence/tap/sbr
```

or download `sbr-<version>.dmg` from the [latest release](https://github.com/radiosilence/sbr/releases/latest) and drag sbr to Applications. Either way, approve the network extension under System Settings › General › Login Items & Extensions on first connect. macOS 26 or later. The cask moves to a release once its disk image is notarised, which can lag the release by Apple's queue.

The app downloads new versions from GitHub, checks them and installs them when it quits; Settings › Updates turns that off. "Get builds from main" there follows each change to main once its checks pass, ahead of the releases. Turned off again, it offers to go back to the latest release, and otherwise the build stays until a release passes it. The app is sandboxed and cannot replace itself, so a helper inside it does, outside the sandbox: see [docs/threat-model.md](docs/threat-model.md).

The Mac app also has an app filter, separate from the tunnel: it counts each app's traffic by the day and month, and its app firewall lets only the apps you tick reach the network, for a Mac on a metered connection such as a phone's hotspot. Tools follow the app they run in, so allowing a terminal allows what runs in it. See apple/App/README.md, "App filter". Its App Intents and the `sbrctl` helper inside the app drive the filter, the tunnel and the logs from Shortcuts and scripts, and a rule can be set to lapse after a given time (apple/App/README.md, "Automation on the Mac").

## CI

A pull request runs `cargo fmt`, clippy and the tests on Linux alone. Every push to `main` also runs them on macOS, with the interop tests running against sing-box, Xray and hysteria, audits the dependencies, and builds the xcframework and the Apple app. Each push to `main` uploads an iOS build to TestFlight's internal testers at once, without waiting for the checks; a release's iOS and tvOS builds go to the public group only once every check has passed. See [`apple/README.md`](apple/README.md#ci).

## Releases

A change records itself as a fragment under `changelog.d/unreleased/` (see [`changelog.d/README.md`](changelog.d/README.md)), not in `CHANGELOG.md`, so open pull requests never conflict over it. The `Release` workflow (from the Actions tab, or `gh workflow run release.yml -f bump=minor`), or `mise run release patch|minor|major|X.Y.Z` at a terminal, opens the release pull request: it bumps the workspace version and the Apple apps' `MARKETING_VERSION` together, and turns the fragments into that version's changelog section.

Merging it is what releases: CI sees the push change the version to one with no GitHub release yet, builds and signs the Developer ID macOS disk image and builds the command-line binaries while the checks run, and once all have passed publishes the release with them, creating the `vX.Y.Z` tag, then points the Homebrew formula at the binaries. Nothing else creates tags. Notarisation comes after the release is out, so Apple's queue holds nothing up: the `Notarise` job notarises the image, staples the app inside it and remakes the image around it (macOS will not activate the system extension of an app with no ticket of its own once Gatekeeper has passed it, as with one put back from the Bin), notarises and staples that image, replaces the release's copy, and then points the Homebrew cask at it. TestFlight likewise runs on its own and nothing waits on it. A failed release is retried by re-running the failed jobs (a re-run of a failed notarisation takes up the submission already made), or by running CI/CD by hand on `main`, which releases the workspace version if it is not out yet. It needs the `RELEASE_TOKEN` secret, a token with `contents: write` on this repository and on [radiosilence/homebrew-tap](https://github.com/radiosilence/homebrew-tap), the tap holding the cask and the formula, because GitHub does not let the workflow token create a tag on a commit that changes a workflow.

## Website

`site/` is [sbr.blit.cc](https://sbr.blit.cc), including the app's privacy policy: plain HTML and one stylesheet, with the font served from the site itself, so a visit makes no third-party request. The benchmark charts are inline SVG rendered from `site/src/benchmarks.json` by `site/src/charts.py` (`mise run charts` in `site/`); update that file when `BENCHMARKS.md` changes, since CI fails when the committed page differs from what the data renders. `mise run preview` serves it on port 3000. Every push to `main` publishes `ghcr.io/radiosilence/sbr-site:sha-<commit>` (`.github/workflows/site.yml`), which jaritanet deploys.

## Roadmap (in order of what unblocks the iOS app)

1. **TUN inbound.** Takes the utun fd from `NEPacketTunnelProvider` (`packetFlow`'s socket). Two stacks, like sing-box:
   - `system`: rewrite TCP SYNs to a local listener and let the kernel run TCP.
   - `gvisor`: sbr's userspace TCP, independent of kernel routing on the TUN side. Always used on iOS and tvOS, where the system stops a packet-tunnel extension running the kernel-listener path under sustained load.
   UDP NAT table, then FakeIP.
2. **DNS.** Done except QUIC-based servers (`quic`, `h3`).
3. ~~**TLS layer** → trojan, vless, vmess, http over TLS, reality~~ (done; `multiplex` next).
4. ~~**QUIC** (quinn) → hysteria2, tuic.~~ Done; see `outbound/quic/`.
5. **wireguard** (boringtun or gotatun).
6. ~~Binary `.srs` rule-sets and remote rule-sets~~ (done).
7. ~~`urltest` probing~~ (done).
8. Linux `splice(2)` fast path for raw TCP↔TCP.

What "drop-in compatible" means here: sing-box is about 174k lines of Go before counting its `sing-*` libraries, so sbr is not trying to clone everything. The target is the protocol and config subset that real iOS/macOS client configs use. Everything outside that subset fails loudly at `check`, never at 2 a.m.

## Licence

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option. Use it for anything; keep the copyright notice.
