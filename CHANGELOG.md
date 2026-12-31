# Changelog

## 0.17.4

### Security

- **zbus 6.10.0.** Fixes RUSTSEC-2026-0740 in the other version of zbus in the lockfile, as 5.19.2 does for zbus 5. No build of sbr includes either.
- **zvariant 5.15.2.** Fixes RUSTSEC-2026-0741.
- **zbus 5.19.2.** Fixes RUSTSEC-2026-0740.

### Changed

- **SSH on small OpenWrt routers is limited to 256 streams.** The usual limit of 1024 could use more memory than a router with 128 or 256 MiB has free, and the kernel would kill sbr. The service now sets 256 on routers with less than 384 MiB. Over the limit a new connection waits up to 5 seconds for another to end, then fails; idle connections count. The UCI option `sbr.main.ssh_channels` sets another number.

### Internal

- **The OpenWrt install check no longer depends on one server.** It takes the 21.02.7 feeds from `downloads.openwrt.org` or, if that does not answer, from `archive.openwrt.org`; with only the archive, an outage there failed main and held back releases.
- **Cargo dependencies updated.** `mimalloc`, `thiserror`, `uuid`.

## 0.17.3

### Changed

- **The log shows sooner why a new tunnel carries nothing.** The first status line comes 15 seconds after the start rather than five minutes, the start logs what each outbound group routes through, and a choice made by hand is logged as an automatic switch already was.

### Fixed

- **The Mac's log view keeps its earlier lines when the extension restarts with the app filter on.** The filter logged a line before the session log was read back, and the log is read back only while the view is empty.
- **The macOS tunnel reads the interface of its own session.** The extension's process outlives a disconnect, and sbr took the first tunnel interface it found open there. One left from an earlier session gave a tunnel that was up and carried nothing until the extension restarted. sbr now takes the interface that opened as the session started, and logs a warning naming both when an older one is still open.
- **Server-first connections no longer hang over VMess, Vision and the HTTP transport.** When an app waits for the server to speak first (SSH, SMTP), the request goes out on the first read, and if the transport could not take it at once it was never sent. It is now retried until it goes out, as it already was for VLESS and Trojan. Vision and the HTTP transport also send the request when the app closes its side before sending anything.
- **A switch ends the proofs of outbounds that dial through the group.** On iOS and tvOS an outbound that had carried data could go an hour without a data probe although its `detour` group had since moved it to a path that had carried nothing.
- **A session held through a demoted `urltest` member is closed.** An outbound with a `detour` kept using the member its multiplexed connection or WireGuard device was dialled through after the group had moved off it. Such a session now ends once the group has moved, if it never received anything or then waits for a reply through 30 s of silence, and is dialled again through the new member.
- **A frozen entry under a `detour` is found from its exit's traffic.** When an outbound that dials through a `urltest` fails, sbr now also probes the member it was reached through, and demotes that member if its probe fails. The member used to stay selected until a scheduled probe found it, up to an hour later on iOS and tvOS. The outbound is still judged by its own traffic and probes, so one that can be probed is demoted along with a frozen entry for its usual back-off ([#208](https://github.com/radiosilence/sbr/issues/208)).

### Internal

- **An issue is open while `main` is failing.** `main-red.yml` opens it when CI/CD fails there and closes it when it passes.
- **zbus 6.9.0.** The advisory against earlier versions (RUSTSEC-2026-0724) failed the audit. No build of sbr includes the crate, and zbus 5, which has no fixed release, is acknowledged in `.cargo/audit.toml`.
- **A late TestFlight upload from `main` builds its own frameworks.** A build from main uploaded its macOS-only frameworks under the name a release uses for the full set, so an iOS upload that started after it, or was rerun, took them and failed. Only a release uploads them now.
- **Cargo dependencies updated.** `base64`.
- **Cargo dependencies updated.** `blake2`.
- **Cargo dependencies updated.** `brotli`.
- **Cargo dependencies updated.** `brotli-decompressor`.
- **Cargo dependencies updated.** `h3`, `h3-quinn`, `libc`, `tokio`.
- **Cargo dependencies updated.** `russh`.
- **Cargo dependencies updated.** `md-5`.
- **Cargo dependencies updated.** `redb`.
- **SHAKE128 comes from the `shake` crate.** `sha3` 0.12 moved it there. VMess is the only user.

## 0.17.2

### Changed

- **The app's pages scroll under a header.** It is clear while a page is at its top, and blurs what passes under it as the page scrolls. On the desktop a page used to be cut off below an empty strip.

### Internal

- **Dependencies are updated.** Every crate moves to its newest compatible release that is at least three days old.
- **Pull requests skip the security audit.** Pull requests run formatting, lint and tests; the security audit runs on `main`.
- **The notarising job's comment gives the right reason for its runner.** `xcode-27` is one of GitHub's standard runners, not a larger one billed by the minute; the job stays on `macos-latest` because it compiles nothing.
- **Clippy passes on Rust 1.101.** CI follows stable Rust, whose new release reports a closure that only wraps `sbr_start_options_default`.

## 0.17.1

### Fixed

- **Server-first connections no longer hang on a busy transport.** When an app waits for the server to speak first (SSH, SMTP), sbr sends the VLESS, Trojan or multiplex request on the first read, but if the transport could not take it at once, as XHTTP over HTTP/2 sometimes cannot, the request was never sent. It is now retried until it goes out.

## 0.17.0

### Added

- **Check a profile without saving it.** Both `sbr check` and `sbr run -c` accept HTTP(S) URLs and `-` for standard input. A positional argument to `check` overrides `-c`.

### Changed

- **Threat model as of December 2026.** `docs/threat-model.md` now covers Iran, Central Asia, Turkey, Pakistan, Myanmar, the EU, North America and Australia, separates what censors deploy from what only research has shown, and re-ranks the open gaps. Address bans lead: failover does not yet know which members share an address. `docs/china.md` has the 2026 blocking waves.
- **What the data probe does not catch.** The docs now say that it measures the download only and draws no conclusion from a path that goes silent before the first response byte, as under the six to ten packets Iran allows a flow. A `urltest` with a `url` notices that one in its delay probe.
- **The delay probe sends no `User-Agent`.** It named sbr and its version to the host of the `urltest` `url`, which sees a probe arrive from every server's address. The data probe already sent none.
- **Where to host the `urltest` file.** The README and the threat model now advise a host that is none of the servers being probed: with the file on one of several servers, that server going down fails every member's probe and the group has nothing to move to.
- **The Mac app updates itself.** New versions are downloaded, checked and installed when sbr quits, which Settings › Updates turns off. "Get builds from main" there follows each change to main, and turned off again offers to go back to the latest release. A helper inside the app, outside its sandbox, does the replacing. This replaces the `sbr@main` cask.

### Fixed

- **The Mac app links again.** It lists SystemConfiguration, which the updater reads the system proxy settings through, and a failed archive now prints which symbols the linker could not find.
- **Phones skip the data probe for servers that proved themselves.** On iOS and tvOS each scheduled check pulled 64 KiB through every member of a `urltest`, where it should have skipped those that a connection opened within the hour had moved that much through. Nothing from before a network change or a demotion counts, and a latency test started by hand probes every member.
- **No blank strip at the top of the iPhone app.** Every page sat under an empty toolbar, which left a gap below the clock and cut pages off as they scrolled. Pages now start there and scroll under the status bar, which blurs what passes behind it.

### Internal

- **The C ABI test links SystemConfiguration.** It failed to link on macOS, since the HTTP client reads the system's proxies through that framework.

## 0.16.0

### Added

- **Builds from main for the Mac.** Each change to main, once its checks pass and its disk image is notarised, is published as a rolling prerelease that `brew install --cask radiosilence/tap/sbr@main` installs; the app says when a newer version is out under Settings › Updates and sbr › Check for Updates….

### Changed

- **Pages and sheets stretch at their ends.** In the app, one pulled past its first or last line by a finger or a trackpad stretches and springs back, where it stopped dead.

### Fixed

- **Pictures and motion in the app hold steady.** A picture still on screen no longer risks being replaced by another when it is let go, and animations no longer step back as the display speeds up.

### Internal

- **The Apple builds run on `xcode-27`.** The checks' `Apple` job, the macOS release, the macOS CLI, TestFlight and the Mac test build move to the larger macOS runner kōan and dither use, since GitHub's standard `macos-latest` runners kept leaving them unstarted. Notarising stays on `macos-latest`: it mostly waits on Apple's queue, which a runner billed by the minute would charge for.
- **Pull requests run the checks on Linux and build nothing.** The Apple job, the musl command line and the OpenWrt packages run on main alone, so a pull request no longer holds one of the few macOS runners ahead of main's TestFlight builds. The Mac test build runs only by hand, against a branch.

## 0.15.0

### Changed

- **An "ipv6" setting, off by default.** Off, the tunnel is IPv4 at the profile's full MTU and IPv6 is refused inside it, so apps fall back to IPv4 and nothing leaks; sites only on IPv6 do not load. On, IPv6 goes through the tunnel, and a profile with `udp_mtu` runs at that MTU, since an IPv6 datagram over the cap is otherwise dropped, which loses every full-size datagram of a VPN nested inside that talks to an IPv6 peer. IPv6 stops working through the tunnel until it is turned on.

## 0.14.0

### Changed

- **OpenWrt feeds at sbr.blit.cc.** The feeds and their install steps are at https://sbr.blit.cc/openwrt/, which serves the files from GitHub Pages without passing on the router's address, so a router contacts only sbr.blit.cc. A router set up with the github.io address keeps working; changing its feed line to sbr.blit.cc moves it off GitHub.

### Removed

- **Clash API.** sbr no longer serves `experimental.clash_api`, the HTTP API that Clash dashboards such as yacd, metacubexd and zashboard use, nor the dashboard files it served and downloaded: it was a control surface on the network that neither app uses. A profile with the section still loads. Its `default_mode` still decides which `clash_mode` rules match, now fixed for the run; `external_controller` draws a warning that nothing listens there, and the other fields are dropped. The mode is no longer saved in the cache file.

### Fixed

- **Releases reach the open beta on both platforms.** A release whose iOS and tvOS uploads were listed by App Store Connect minutes apart handed only the first to the open beta group, so external testers did not get the other; the hand-off now waits for both.
- **TestFlight builds say what changed.** Every upload's What to Test is the changelog since the latest release, or the release's own entries for a release build, where it was the last commit's title and was set only on releases.

### Internal

- **Release workflow.** A `Release` workflow opens the release pull request from GitHub, as `mise run release` does at a terminal, so a release can be started without a checkout.
- **App Store setup through the API.** `push.py` sets the age rating questionnaire, the content rights declaration, a free price and territory availability (all but China mainland) from `listing.toml`, which App Store Connect requires before a first submission.

## 0.13.0

### Added

- **OpenWrt packages and feeds.** sbr installs on OpenWrt from signed package feeds, one for each CPU (arm64, 32-bit ARMv7 and x86_64): opkg feeds for OpenWrt 24.10 and earlier, GL.iNet's firmware among them, and apk feeds for 25.12 and later. The package pulls in `kmod-tun` and installs a procd service; each release also carries the packages. docs/openwrt.md covers installing, serving a proxy to the LAN, and routing the whole LAN through a TUN, which has not yet been tested on a router.

### Changed

- **Linux binaries are static.** The Linux command line is linked statically against musl, so it runs on any distribution: the glibc 2.35 minimum is gone, and Alpine and OpenWrt run the same binary. Throughput is unchanged (BENCHMARKS.md, "glibc and musl"). There is a 32-bit ARMv7 build as well, `sbr-linux-armv7.tar.gz`. The TUN device's ioctls take libc's request type, which musl requires.

## 0.12.2

### Security

- **XHTTP pads the start of each upload.** Over HTTP/2, the first eight DATA frames of each upload (in packet-up, the session's first eight POSTs) share their TLS record with a frame of an unassigned HTTP/2 type, which the server or CDN discards, so the outer records no longer give away the sizes of the proxied connection's TLS handshake records. Lengths follow Vision's. Only uploads are padded; the server's replies are not, because Xray does not pad them.

## 0.12.1

### Security

- **XHTTP uploads have Chrome's TLS record sizes.** XHTTP's HTTP/2 connections now cap DATA payloads at Chrome's 16375 bytes and write one frame per TLS record, as Chrome 158 does, so a full upload frame is a single 16 KiB record. Before, `http2` wrote each DATA frame over 1 KiB as a 1041-byte record followed by the rest of the frame, and filled frames up to whatever size the server allowed (1 MiB for Xray). A passive observer could see that pattern in the sizes of the records. The TLS client behind REALITY and the browser fingerprint also accepts vectored writes now, so a frame header and its payload written together share a record whenever they fit in one, on the `grpc`, `http` and h2mux transports too.
- **`p521` 0.14.1.** The SSH outbound's P-521 support moves off `p521` 0.14.0, which could leak private keys used with its prehash signing APIs (RUSTSEC-2026-0662).

## 0.12.0

### Changed

- **XHTTP looks like Chrome at the HTTP/2 layer.** XHTTP's HTTP/2 connections send Chrome's SETTINGS, connection window, first-flight layout, pseudo-header order, HEADERS priority and request header order (Akamai fingerprint `1:65536;2:0;4:6291456;6:262144|15663105|0|m,a,s,p`), which CDNs score and TLS-terminating middleboxes and passive observers can see. On desktop their windows are now Chrome's 6 MiB per stream and 15 MiB per connection; iOS, tvOS and visionOS keep 2 MiB and 4 MiB, and a 64 KiB response header limit. sbr's HTTP/2 clients move from `h2` to its fork `http2`.
- **ECH keeps the browser ClientHello.** With `tls.ech`, the outer hello is the Chrome or Firefox profile's own (its GREASE ECH form, the same JA4) with the config's public name as SNI, instead of rustls' distinguishable one; the real hello travels encrypted inside it, padded as the browser pads it. A profile with `ech` and no `utls` now uses the browser handshake too; `utls.enabled: false` keeps rustls. `safari` and `ios` are refused with `ech`, since Apple's stack sends no ECH extension.

### Internal

- **Releases reach the open beta again.** The release job waits until App Store Connect has made each build available for external testing before adding it to the public TestFlight group. Processing reports VALID first, and adding a build then had failed with 404 since v0.9.0.

## 0.11.0

### Added

- **Resumable streams.** `resume` (sbr extension) on shadowsocks, socks and http outbounds carries each TCP stream as a session with an sbr exit, which keeps the destination connection while the client reconnects over whatever path and entry work now; both ends resend what the other missed, so a network change, an entry server lost or switched, or a frozen flow no longer resets the stream. A `shadowsocks` inbound (one key, TCP and UDP) lets sbr serve as that exit. Profiles that use `resume` work only with sbr servers.

## 0.10.1

### Added

- **`store_fakeip` persists FakeIP mappings in the cache file.** Mappings and each pool's next offset are committed durably in batches a quarter of a second apart, off the DNS path, and loaded at start, so an app holding a fake address from before a restart (an iOS extension killed and relaunched) still reaches its domain. Entries outside a changed range are dropped. `/cache/fakeip/flush` now also resets the live pools, as sing-box's does.

## 0.10.0

### Added

- **Certificate pins on hysteria2, TUIC, uTLS outbounds and DNS servers.** `certificate_sha256` and `certificate_public_key_sha256` were refused there; every TLS client now checks certificates through one implementation, so a fix to it reaches all of them.
- **`udp_mtu` on the `tun` inbound caps apps' UDP below the TUN MTU.** A UDP packet over it is dropped when it may not be fragmented (IPv4 with DF set, or IPv6), as a link of that MTU would refuse it, and relayed whole otherwise, so a profile can take a large MTU for TCP, which sbr ends on the device, while apps' own QUIC stays inside one hysteria2 datagram and a nested OpenVPN keeps working. The status line counts the drops as `tun_udp_too_big`. An sbr extension; unset means no cap.

### Changed

- **QUIC and WireGuard batch their datagrams on macOS and iOS.** hysteria2, TUIC, XHTTP over HTTP/3 and WireGuard (as a client of one server) send what they have queued in one `sendmsg_x` and read several datagrams in one `recvmsg_x`, where each datagram was a system call of its own. Each read asks for between 4 and 32, by how many the last one found, since the kernel sets up every slot it is given. On a macOS runner's loopback, uploads over hysteria2 ran 33–70% faster at about a third less CPU per GB, and over WireGuard 40–110% faster at a third less; downloads were unchanged within the noise. A datagram too big for a receive slot (2 KiB, above any Ethernet path's) is lost, and that socket then reads one at a time. tvOS, which has no `syscall(2)`, still sends and receives one at a time (#155).
- **hysteria2 with Salamander draws its salts 512 at a time.** Each datagram's salt was its own call to the system's random number generator, which asks the kernel for entropy every time: on a macOS profile of an upload that took more CPU than encrypting the packets, and drawing them ahead takes a quarter off an upload's CPU per GB. A salt is sent in the clear, so drawing it early reveals nothing more.

### Fixed

- **hysteria2 with `server_ports` grows its packets past 1200 bytes.** A hopping connection told quinn its socket might fragment, so quinn never ran path MTU discovery and sent every packet at its 1200-byte minimum: about a fifth more packets per byte than a single port, whose packets grow to 1452 bytes on an Ethernet path. Hopping now probes as a single port does.

### Internal

- **The release moves the app's version itself.** The shared release raises `MARKETING_VERSION` with the crates, so the `release:bump` hook that did it is gone.
- **The tunnel extension and config parser are split into modules.** `tunnel.rs` and `sbr-config`'s `lib.rs` had grown to hold several unrelated jobs each; the duplicate HTTP header parser in `sbr-config` is gone.
- **Duplicated helpers removed and sbr-dns split into modules.** The HTTP/2 transports share one request-body writer, the benchmarks and integration tests share their helpers, and the DNS router's construction and per-server query path have files of their own.
- **Benches run on macOS.** `tun_bench` creates utuns there as root and reads CPU from the host's counters, and sbr-tun's `udp_batch` measures `sendmsg_x` and `recvmsg_x` against one call per datagram over loopback. The TUN's `recvmsg_x` read moves into a shared `sbr_tun::mmsg` module beside a `sendmsg_x` for sockets; TUN writes stay one per packet, since `sendmsg_x` on a Network Extension's utun leaks mbufs.

## 0.9.0

### Added

- **TUIC connections migrate across a handover.** As hysteria2's do, live TUIC connections move to a socket on the new path, keeping their streams and UDP sessions.

### Changed

- **urltest prefers member order on a new network.** After a network change, the next check picks as if no member were selected, so a group the old network pushed off its first member returns to it when that member is within `tolerance`. sing-box keeps the current member, which left groups on REALITY after a handover even where hysteria2, which survives the next handover, worked again.
- **VLESS with Vision carries non-QUIC UDP/443.** Only a QUIC Initial to port 443 is refused, so a VPN client on UDP/443, such as AWS Client VPN by default, connects through a Vision outbound.

### Fixed

- **TUIC dropped pooled connections only on idle timeout after a network change.** They are now closed at once, so the next request dials over the new path.

### Internal

- **Tasks are mise file tasks.** `just` is gone: each task is a script under `mise-tasks/`, listed by `mise tasks`, with its arguments in `mise run <task> --help`.
- **Shared release tasks.** `changelog`, `release` and a new `unreleased` (what is waiting to be released; exit 1 when nothing is) come from radiosilence/repo-tools at a pinned commit, in place of copies that had drifted.
- **Shared tasks from repo-tools' main.** `changelog`, `unreleased`, `release`, `fmt`, `audit` and `setup:hooks` come from radiosilence/repo-tools as a whole directory, so new shared tasks arrive without a change here; a task of the same name here still wins.

## 0.8.3

### Internal

- **Cargo dependencies updated.** `cargo update` moves 20 crate(s) to their newest releases: `async-fs`, `async-process`, `async-signal`, `block-buffer`, `borsh`, `borsh-derive`, `crypto-bigint`, `ctutils`, `fontconfig-parser`, `getrandom`, `hyper`, `mac-notification-sys`, `memchr`, `r-efi`, `rcgen`, `serde_json`, `signal-hook-registry`, `simd_cesu8`, `sync_wrapper`.

## 0.8.2

### Added

- **Extension state for automation.** `sbrctl status` and Get sbr Status report the system extension's shipped build, and from the app also the active one and any activation waiting for approval or a restart. The **Update Extension** intent asks macOS for the extension the app ships.

### Fixed

- **An upgrade moves to the new system extension at launch.** macOS keeps running the extension it has until the containing app asks for another, so after replacing the app (as `brew upgrade` does) the old extension stayed until the next connect or settings change. The Developer ID app now compares the build macOS has enabled with the one it ships at launch and activates its own when it is newer, reconnecting a tunnel that was on. It asks nothing when its build is the same or older or no extension has been allowed yet, so it does not prompt at every launch and an older copy of the app does not replace a newer extension.

## 0.8.1

### Fixed

- **The app filter is reachable again after an upgrade without a restart.** macOS keeps an upgraded Mac's old system extension until the next restart, and launchd keeps the extension's XPC service name registered to it, so the new extension could not listen and the apps tab and `sbrctl` failed until a reboot. The service name now carries the build number, and the app and `sbrctl` read it from the extension inside the app, falling back to the old name while an extension from before this change is still the one running. The extension logs at error level when launchd refuses its service and offers it again until it is free, and the reason `sbrctl status` gives tells a missing service, a refused signature and an interrupted answer apart.

## 0.8.0

### Added

- **Automation on the Mac.** The Developer ID app has App Intents for what its menu and apps tab do: the status of the tunnel, the app filter and the app firewall, each app's rule, profiles, outbounds and the logs, returning their answers to Shortcuts and Apple Intelligence. `sbr.app/Contents/Helpers/sbrctl` does the app firewall's part and reads the logs from a script, printing JSON, so an agent can drive it with nobody at the keyboard. A rule can be set for a while (`sbrctl block <key> --for 10m`): the system extension puts the rule from before back on time and remembers the expiry across restarts, so a block cannot outlive the script that set it. The extension now answers its log lines, the filter's notices among them, whether or not the tunnel runs, since the unified log redacts destinations and keeps little on disk.

## 0.7.3

### Added

- **macOS services in groups.** The app firewall lists macOS's background services under groups named for what they do, such as file sharing, iCloud or software updates, with a line on what each service is for. A group is ticked as a whole, and an **allow macOS services** switch lets the light groups through without a rule, while updates, iCloud, the App Store, background downloads, media and analytics stay blocked until ticked. This replaces the short list of services allowed by default.

### Fixed

- **Brief WAN stalls no longer end proxied connections.** On poor Wi-Fi a stall of a few seconds made the passive health check demote `urltest` members and close every stalled connection on them at once, cutting transfers that would have resumed. A demotion now closes at once only the member's connections that never received anything; one that has carried data and stalled is closed only if it is still stalled 30 s later, which a WAN stall outlasts rarely and a censor's freeze always does. Without `idle_timeout`, hysteria2 and tuic offer QUIC a 60 s idle timeout so a connection in use can outlast a stall; it takes effect only where the server allows 60 s as well, and pooled connections without streams still close after 30 s. On Apple platforms a "fragmentation needed" reply to a QUIC path MTU probe (`Message too long`) no longer ends every connection on that socket, and a QUIC migration waits 10 s rather than 4 s for the server on the new path, which is often slow to carry its first packets after a wake or an interface change.

## 0.7.2

### Internal

- **Cargo dependencies updated.** `cargo update` moves 27 crate(s) to their newest releases: `android_system_properties`, `anstream`, `anstyle`, `anstyle-parse`, `anstyle-query`, `anstyle-wincon`, `async-task`, `blake3`, `byteorder`, `cc`, `colorchoice`, `find-msvc-tools`, `futures-lite`, `http`, `image-webp`, `pin-project-lite`, `polling`, `rcgen`, `rustc-hash`, `rustls`, `sha2`, `which`, `windows-link`, `windows-sys`, `zbus`, `zbus_macros`, `zbus_utils`.

## 0.7.1

### Changed

- **App firewall (macOS).** The app filter's blocking switch, which lets only ticked apps reach the network, is now called the app firewall, in the menu bar, the apps tab and the docs. The README and the site's compare page describe the app filter.

## 0.7.0

### Added

- **App filter and app firewall (macOS).** The Developer ID app's system extension also hosts a content filter that counts what each app sends and receives, with or without the VPN, and with the app firewall on lets only the apps ticked in the new apps tab or the menu bar reach the network. Tools follow the app they run in, so allowing a terminal allows what runs in it. Totals are kept per day for the last 62 days with traffic, counting traffic through the tunnel once, for a Mac on a metered connection; **erase everything** deletes them with the filter's rules.

### Fixed

- **App filter (macOS).** A program that runs both from its app bundle and as a bare copy elsewhere, such as a command-line launcher, is listed and ruled once, as the app. With the app firewall on, macOS services that use little data (push notifications, iMessage and FaceTime, calendar and contact sync, Apple Account sign-in, location, the captive portal check, AirDrop, Handoff and iPhone pairing) are allowed until given a rule. The window no longer stutters about once a second: each menu bar refresh read the launch-at-login status from launchd on the main thread.

## 0.6.2

### Fixed

- **iOS: "block traffic outside the tunnel" and "allow the local network" are on by default, and the local network one works.** Out of the box the LAN goes direct, everything else through the tunnel, and the network cannot route traffic around it; a tunnel iOS stops is started again. "Allow the local network" had done nothing on iOS since strict mode stopped using `includeAllNetworks`; it now sets `excludeLocalNetworks` there as on macOS. Turn it off on networks you do not trust.
- **The site and privacy policy match the app.** The privacy policy names the address lookup the Live Activity makes through the tunnel, which it had left out, and the features page describes iOS leak protection as it now is, the Live Activity and the battery behaviour.

## 0.6.1

### Fixed

- **Much less battery on iOS.** The tunnel no longer re-probes every server each time the phone wakes, stops probing while the phone sleeps, closes connections that have gone idle when it goes to sleep so nothing is kept alive through the night, skips data probes for servers that proved themselves within the hour, and its heartbeat no longer wakes the phone every second.

### Internal

- **The owner's pull requests skip the macOS build in CI.** Main builds it on every merge; other contributors' pull requests still run it.

## 0.6.0

### Added

- **A Live Activity while the tunnel is up.** On iOS the lock screen and Dynamic Island show how long sbr has been connected, the profile, the exit outbound, the public address and its country, and the server the device connects to.

### Fixed

- **Updating sbr on iOS no longer cuts the phone off.** Strict mode on iOS used `includeAllNetworks`, which keeps blocking traffic while an update replaces the tunnel extension: the update could not finish, deleting the app did not release it, and only a restart did. On iOS strict mode is now enforced routes and an on-demand restart; macOS keeps `includeAllNetworks`.
- **The Mac app has the standard menus and keys.** About shows the version, ⌘Q quits, ⌘, opens settings, ⌘W closes the window and leaves sbr in the menu bar, the Window menu minimises and zooms, and Edit's Undo, Redo, Cut, Copy, Paste and Select All work in text fields. The menus come from koan-kit's `MenuBar`, which replaces sbr's own.
- **The Live Activity follows exit and entry switches.** It and the tunnel page's header showed the profile's first group, which in a profile listing its entry selector first is the entry, and resolved the entry from the config's default rather than what is selected.

### Tests

- **Two flaky engine tests fixed.** The SSH tests wait for their own sshd (its pid file) rather than whatever answers on the port, and the fragment test no longer counts on each read being one TCP segment.

### Internal

- **Internal TestFlight builds start at once.** Every push to main uploads an iOS build for the internal testers alongside the checks rather than after them; a release's iOS and tvOS builds still wait for every check before going to the public group.
- **No separate Swift type-check in CI.** The `Apple` job builds every app target with Xcode, so the quicker check only took a scarce macOS runner.

## 0.5.1

### Added

- **The command line installs with Homebrew.** `brew install radiosilence/tap/sbr` installs the `sbr` binary on macOS (Apple silicon) and on Linux (x86_64 and arm64, glibc 2.35 or later); each release also carries the binaries as tarballs. The formula sits beside the Mac app's cask, which installs with `--cask`.

### Security

- **WireGuard on a maintained boringtun.** boringtun is replaced by defguard_boringtun, a maintained fork with the same API, and sbr's own X25519 moves to x25519-dalek 3, so only curve25519-dalek 5.1 remains, clear of RUSTSEC-2026-0620.

### Changed

- **The site's accent is red.** sbr's site uses an intense red where it took the koan app's mint.
- **The site describes sbr as it is now.** It links the public TestFlight beta for iPhone, iPad and Apple TV and gives the Homebrew cask for the Mac; covers SSH, sing-mux, ECH from DNS HTTPS records, `fragment_split`, retries on the next `urltest` member, the GPUI app and the menu bar; and drops what the GPUI app no longer has (QR scanning, Shortcuts actions, the bulk-download check). The privacy policy now says profiles are kept in the Keychain, which outlives deleting the app on iOS, and that the app no longer reads the Wi-Fi network's name.
- **mimalloc is the global allocator.** It is faster than musl's allocator under concurrent load and returns freed memory to the system.

### Fixed

- **The Homebrew cask and the release notes require macOS 26.** They said macOS 15, which the app has not supported since the GPUI app in 0.3.0, so Homebrew would install it on a Mac where it cannot run. The cask takes the change at the next release.

### Internal

- **TestFlight builds reach the public beta.** Every upload is added to the "open beta" group and submitted for beta review; uploads had been reaching internal testers only since October.
- **App Store submission.** `apple/store/push.py` pushes the iOS and tvOS listing, attaches the version's newest processed build and, with `--submit`, sends it to App Review; the `store.yml` workflow runs it by hand, and `just app-store-shots` frames screenshots.

## 0.5.0

### Added

- **An application menu on macOS.** While the window is open, the sbr menu offers About sbr, Hide, Hide Others, Show All and Quit, with the standard shortcuts including ⌘Q, and a Window menu offers Minimize. Quitting the app leaves the tunnel as it is.
- **Routes from the menu bar.** On macOS the menu bar menu lists each outbound group of the running profile (entry, exit and so on) with where its traffic goes, its latency and its members, so a route can be chosen or a latency test run without opening the window. Profiles are listed in the menu rather than a submenu, and while the menu is open its status line shows live throughput and connections.

### Changed

- **Quieter logs for Vision's QUIC refusal.** A VLESS Vision outbound refusing UDP/443 is expected, and is now logged at debug rather than as a warning on every QUIC attempt.

### Tests

- **The sing-box interop tests take their binaries from the environment alone.** They defaulted to a scratch path from one machine, which exists nowhere else; without `SBR_SING_BOX` (or `SBR_SINGBOX_BIN` and `SBR_SINGBOX_UTLS_BIN`) they now say they skipped.

### Internal

- **CI audits the dependencies.** A blocking `Security Audit` job runs `cargo audit` over the workspace and fuzz lockfiles on every push to main and on pull requests that change a manifest, a lockfile, `.cargo/` or `.github/`; `url` moves to 2.5.9 and `heapless` to 0.9.4 for the advisories against them, in both, and the unmaintained crates GPUI holds are acknowledged in `.cargo/audit.toml`.
- **The About action builds without warnings.** An `unsafe` block objc2 does not require is removed, which failed the Apple job's lint.

## 0.4.2

### Changed

- **The tunnel keeps its log on disk, and names servers in the unified log.** The log view now carries the lines from before the extension's last restart (an update, the system ending it, a crash), from a session log of up to 4 MB in the extension's private directory, out of backups and removed by Erase. The unified log shows which DNS server and outbound a line is about; destinations, domains and error text stay private.

### Fixed

- **DNS through a QUIC proxy recovers when the proxy's connection drops.** A DNS server reached over UDP through Hysteria2 or TUIC kept its association after the QUIC connection died: every send failed with "connection lost" while the reader waited forever, so the association was never replaced and that server failed every query until the tunnel restarted. A failed send now retires the association, and a dead QUIC connection ends its UDP sessions.

## 0.4.1

### Added

- **A mint wash while connected.** koan-kit's wash, the drifting colour field kōan paints from the playing record, runs under the window in mint while the tunnel is on and fades to the plain ground when it goes off. Reduce Transparency keeps the plain ground.

### Fixed

- **Page titles line up with the page on macOS, and the phone's toolbar actions are text buttons.** The title moved out of the toolbar, where it stood past the window buttons, into kōan's page header on the page's margin.
- **Pages open with kōan's page header on both platforms, on koan-kit's page margin.** The phone's toolbar held the title and a text button eight points from the edge while the page sat at sixteen; the title, the tunnel's state and route, and the page's button now stand in the header, aligned with everything under it.
- **The download and upload rates stack on a narrow screen,** where two long rates side by side ran off its edge.

## 0.4.0

### Changed

- **The app is built from koan-kit's components throughout, at koan's current main.** The tab bar is kōan's, a fixed 49 points with one rule that glides to the chosen tab; settings lay out as a kōan form; a connection's fields are a detail group; the connections filter is kōan's filter field; and the throughput chart, gauges and rate bars are koan-kit's `Chart` and `Meter`, so sbr-gui draws nothing of its own and takes the kit's improvements as its pin moves.

### Internal

- **The Apple build fetches the Metal toolchain when it is missing.** GPUI compiles Metal shaders, and the macOS runner images stopped including the toolchain, which failed the v0.3.2 macOS release job.

## 0.3.2

### Changed

- **A status line every five minutes, readable from the unified log.** Connections open, bytes moved, connects that succeeded and failed, and packets read from the TUN, so a stall can be told apart: apps stopped sending, connects failing, or the engine idle. On Apple platforms the message, tags and counts of each log line are public in the unified log and info lines are kept; destinations, domains and error text stay private.

### Fixed

- **A failed TUN read no longer stops traffic for good.** Any read error other than the interface going away ended the packet loop, leaving the tunnel connected with nothing flowing until it was reconnected. Such errors are now retried with a back-off, and an interrupted read is retried at once.

## 0.3.1

### Changed

- **Selector groups fold, the route's own first.** The group the profile's route ends in leads the tunnel page and a connection's route choices; the others start folded.

### Fixed

- **Pages scroll clear of the tab strip.** The end of a long page, such as the tunnel page's last selector group, sat behind the tab strip and could not be reached.

## 0.3.0

### Added

- **Connections, logs and settings in the GPUI app.** The connections page polls only while it shows, with per-connection rates, closing by connection or domain, and personal rules added from a connection. The logs page keeps the last session's lines on disk. The settings page holds auto-connect, leak protection, the TCP stack, verbose logs, a reduced diagnose (DNS, HTTPS, exit address, IPv6 and WebRTC exposure) and erase, confirmed with koan-kit's question sheet.
- **Profiles in the GPUI app.** sbr-gui reads and writes profiles in the Keychain items the Swift app used, so an existing install keeps its profiles and settings, and installs the VPN configuration (on-demand rules, trusted Wi-Fi, leak protection, personal rules). Configs are checked and remote profiles downloaded by sbr-apple directly, with the tunnel's anonymous HTTP client.

### Changed

- **The iOS and macOS app is rewritten in Rust with GPUI and kōan's koan-kit, and requires iOS 26 and macOS 26.** The tvOS app keeps SwiftUI. The new app draws its throughput graph, gauges and bars on the GPU between polls, so they move at the display's rate while the page itself is drawn only as figures arrive. It reads the Keychain items and VPN configuration the Swift app wrote, so an existing install keeps its profiles. Not carried over: scanning a profile's QR code, sending a profile to an Apple TV, the macOS app's Shortcuts actions, and the diagnose page's QUIC, bulk-download and system-resolver checks.
- **The packet tunnel provider is Rust.** `SbrTunnelProvider` (`crates/sbr-tunnel-ext`) replaces SbrKit's `SbrPacketTunnelProvider` in the iOS, tvOS and macOS app extension and the macOS system extension, calling the core directly instead of through the C ABI, with the same app messages, Keychain items and files. `build-xcframework.sh` also builds `SbrTunnel.xcframework`, which the extensions link; SbrKit no longer has a provider class.

## 0.2.9

### Fixed

- **The macOS app no longer uses a quarter of a core while its window is open.** The traffic and connection rates animated each change with a rolling-digit transition, which SwiftUI renders on the CPU by redrawing the text layer every frame; at one update a second this kept the app at 25–35% CPU. The figures now change in place, and unchanged groups and stats from the poll are no longer republished.

## 0.2.8

### Added

- **Automatic fragmentation also reacts to silence.** A ClientHello with no answer for 6 s now counts as a cut, as a reset does, so filters that drop blocked flows instead of resetting them (Egypt's often do) turn fragmentation on; such a handshake used to wait out the 15 s timeout and fail.
- **`urltest` retries a failed connect on the next member.** When the selected member cannot connect, the connection is made once more through the member the group would pick without it, and the group switches there if that works, instead of failing every connection until the next check.

### Tests

- **SSH tests start their sshd reliably.** The test sshd is restarted on a fresh port when another test takes the one it was given, instead of the test failing with "connection refused".

## 0.2.7

### Changed

- **One Homebrew tap.** Install from `radiosilence/tap`, which holds every radiosilence formula and cask; `brew update` moves installs from the old per-project tap.

## 0.2.6

### Fixed

- **Failed connects no longer block a working proxy.** A burst of failed connects through a member now triggers a probe and blocks the member only if that fails, as a burst of early closes already did; dead destinations had been enough to mark a working proxy "blocked: can't connect".
- **macOS: the network extension activates after a reinstall.** The app now carries its own notarisation ticket, so macOS can verify the system extension of a copy put back from the Bin, where it used to fail with "code signature invalid". When verification still fails, sbr says to reinstall from the disk image.

## 0.2.5

### Fixed

- **tvOS: focus reaches connect from a group.** Moving up from a group's test button lands on connect/disconnect instead of stopping.

## 0.2.4

### Internal

- **TestFlight gets tvOS builds.** Every push to `main` that passes uploads the tvOS app alongside the iOS one; tvOS builds had only been uploaded by hand.

## 0.2.3

### Breaking

- **The SSH outbound no longer supports RSA keys.** RSA client keys, RSA `host_key` pins and RSA `host_key_algorithms` are rejected when the profile loads, and RSA host keys are not negotiated. Support relied on the `rsa` crate, whose private-key operations are not constant-time (RUSTSEC-2023-0071, no fixed release). Use an ed25519 or ECDSA key; a server offering only an RSA host key cannot be reached.

### Internal

- **Faster xcframework builds.** tvOS builds on stable Rust with its prebuilt std instead of nightly `-Zbuild-std`, the unused Intel simulator slices are gone, and every target builds in one cargo invocation so their LTO passes overlap.
- **Builds use the latest stable Rust.** `rust-version` is removed from the manifests, so dependency resolution targets the toolchain in use instead of holding crates back for an old compiler.

## 0.2.2

### Added

- **Homebrew cask.** `brew install --cask radiosilence/sbr/sbr` installs the Mac app; each release moves the cask to its disk image once the image is notarised.
- **Mac app icon and disk image layout.** The Developer ID macOS app has an icon drawn for macOS's unmasked tile, and its disk image opens to a laid-out window with the app beside an Applications link, instead of a bare folder.

### Changed

- **Mac menu bar in title case.** The menu bar menu uses macOS capitalisation ("Open sbr", "Launch at Login") instead of the app's lowercase style, which stays for the window.

### Fixed

- **The Mac app's tunnel activates.** The Developer ID app's system extension now declares `CFBundlePackageType` `SYSX`, without which macOS refused to activate it ("does not appear to belong to any extension categories") and the app could not connect.

### Internal

- **One macOS runner per run.** The macOS tests and the Apple build share one job instead of holding two macOS runners, and a release push skips that job, since its pull request ran it, leaving the release build as its only macOS job while the checks run.

## 0.2.1

### Security

- **Deleting the active profile clears it from the VPN configuration.** The macOS system extension build kept the deleted profile there inline, credentials included, and anything that started the tunnel connected with it.

### Fixed

- **DNS servers detoured through a `direct` outbound get the cleartext warning.** They leave the tunnel exactly as servers without a detour do.
- **SSH connections no longer leak channels or fail after a cancelled connect.** A channel the server confirms after its connect was cancelled is closed; a dial carries on, and keeps its timeout, when the connect that started it is cancelled; a dial overtaken by a network change hands its connects to a fresh one; the idle close no longer closes a connection a new channel has just picked.
- **Leak protection no longer starts the tunnel by itself.** Changing a setting before the first connect could arm the on-demand rule; it now arms only while the tunnel is on. A failed erase of the tunnel's files is reported instead of passing silently.
- **WireGuard TCP connections no longer keep fixed buffers committed.** They run on sbr's userspace TCP, whose buffers hold memory only for bytes in flight or unread. On iOS the WireGuard outbound's TCP buffers are capped at 8 MiB in total, where each connection previously kept up to 512 KiB with no overall limit. Loss inside the tunnel is repaired with SACK-based recovery, which smoltcp lacks.
- **tvOS builds again.** tvOS and watchOS prohibit `sigaltstack`, which the alternate signal stacks from #27 called unconditionally; there they are skipped.

### Tests

- **The direct-detour DNS warning test expects both warnings.** #36 merged before its test change.

### Internal

- **Faster releases.** The macOS release build starts alongside the checks rather than after them, the disk image is notarised once, after the release is published, instead of the app and then the image beforehand, and release pull requests no longer hold two macOS runners for a signing check. A release cancels pending pull request runs and superseded runs on main to free macOS runners.

## 0.2.0

### Added

- **macOS menu bar app.** sbr runs from the menu bar on macOS: connect, switch profiles and launch at login without opening a window. macOS 15 or later is required.
- **Signed macOS releases.** Each release publishes a notarised disk image of the Developer ID build, with its system extension, on GitHub.
- **Config warnings in the app.** `sbr_check_warnings` returns a config's warnings and the app lists the active profile's, including new ones for DNS servers that resolve outside the tunnel: `local`, and plain UDP/TCP without a detour.
- **sing-mux multiplexing.** `multiplex` on vless, vmess, trojan and shadowsocks, over smux, yamux or h2mux, with padding, UDP and the Brutal speed exchange. Set `max_connections` to share sessions between concurrent streams.
- **SSH outbound.** sing-box's `ssh` outbound, with pinned host keys and an OpenSSH 9.9 banner and algorithm order. One connection per outbound carries a channel per stream; an idle connection costs no wakeups.

### Security

- **urltest probes send no User-Agent.** Behind REALITY, the probe's `sbr/<version>` reached the site the server fronts for.
- **Deleting the active profile removes what the tunnel kept.** The tunnel stops and its cache, rule-sets, logs and downloaded copy of the profile are deleted. Erase everything also deletes the tunnel's files when it is off.
- **Remote profile links ask before downloading.** The confirmation names the host, and the download sends no User-Agent, which named the app.
- **Leak protection restarts a stopped tunnel.** With leak protection on, an on-demand rule brings back a tunnel the system stopped, instead of leaving traffic outside it.

### Changed

- **`SbrConfigStore` keeps `config.json` out of backups.** It holds server credentials.

### Fixed

- **Connecting the Developer ID macOS build no longer hangs while its system extension awaits approval.** It reports that approval is needed and links to the settings pane.
- **A failed VPN configuration save no longer leaves the previous profile in place.** The next connect saves it again, and a running tunnel takes the new profile and rules either way.

### Tests

- **A flaky urltest idle test.** It counted probes before one already in flight had landed.

### Internal

- **`just release` and `just changelog`.** The release and changelog commands run through just, as in kōan.
