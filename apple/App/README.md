# sbr app

The sbr client for iOS 26+, macOS 26+ and tvOS 17+. It runs sing-box profiles in
a packet tunnel extension whose provider is Rust (`crates/sbr-tunnel-ext`,
see `apple/README.md`).

On iOS and macOS the app is Rust too: `crates/sbr-gui`, written in GPUI with
kōan's design system, koan-kit, which it takes from the koan repository at
a pinned revision (with the same GPUI revision koan pins, so one GPUI is
built). Xcode still builds the bundle, because it provisions, signs and
archives it with its extensions: the `Sbr` and `SbrMac` targets compile
only `Gui/main.c`, which calls `sbr_gui_main` in `SbrGui.xcframework`. iOS
26 is what GPUI's iOS backend requires; macOS 26 matches it. tvOS keeps the SwiftUI app
(`SbrTV`), since GPUI has no tvOS backend.

`SBR_GUI_DEMO=1 cargo run -p sbr-gui --profile gui-dev --features
runtime-shaders` runs the app on made-up figures at the real poll rates,
without a tunnel; `--example shot -- out.png [page] [--phone]` draws a page
offscreen in dark and light. Talking to a real tunnel needs the signed
bundle.

## Build

```sh
cd apple
./build-xcframework.sh              # the three xcframeworks; SBR_SKIP_TVOS=1 to leave out tvOS
cd App
mise exec -- xcodegen generate      # team: DEVELOPMENT_TEAM in project.yml
open Sbr.xcodeproj
```

| target | platforms | what |
|---|---|---|
| `Sbr` | iOS, macOS | the app: `sbr-gui` |
| `SbrTV` | tvOS | the SwiftUI app |
| `SbrTunnel` | iOS, macOS, tvOS | packet tunnel **app extension**, embedded in `Sbr` and `SbrTV` |
| `SbrMac` | macOS | the same app for Developer ID distribution |
| `SbrTunnelSystemExtension` | macOS | the tunnel as a **system extension**, embedded in `SbrMac` |
| `SbrWidgets` | iOS 18+ | Control Center and Lock Screen toggle, and the tunnel's Live Activity (`cc.blit.sbr.widgets`), embedded in `Sbr` |

The App Store and TestFlight route uses the app extension on every platform.
Developer ID distribution outside the store needs the system extension, which
the user approves once in System Settings › General › Login Items &
Extensions. `apple/macos-release.sh` archives `SbrMac` and packages it as a
disk image (`notarise-dmg` notarises it and staples the app and the image); CI runs it for each
release. Its Release configuration signs manually with the "sbr mac Developer
ID" and "sbr mac tunnel Developer ID" profiles (bundle IDs `cc.blit.sbr.mac`
and `cc.blit.sbr.mac.tunnel`), so archiving it locally needs them installed:
`uv run apple/tools/fetch-profiles.py "sbr mac Developer ID" "sbr mac tunnel
Developer ID"`. Each build gets a new build number, because macOS replaces an
active system extension only when its version changes.

Every bundle ID (`cc.blit.sbr`, `cc.blit.sbr.tunnel`, `cc.blit.sbr.mac`,
`cc.blit.sbr.mac.tunnel`) needs the **Network Extensions** and **App Groups**
capabilities, and `cc.blit.sbr.mac` also **System Extension**, to install its
tunnel. The group is `group.cc.blit.sbr` on iOS and tvOS, and
`<TEAM_ID>.cc.blit.sbr` on macOS. The app and its tunnel share the Keychain
access group `<TEAM_ID>.cc.blit.sbr` (`<TEAM_ID>.cc.blit.sbr.mac` for
`SbrMac`); groups under the team prefix are allowed by every provisioning
profile, so this needs no capability in the developer portal. On iOS the app ID also needs **Access WiFi
Information**, and `cc.blit.sbr.widgets` needs **Network Extensions**, since
the toggle loads and starts the VPN configuration itself. Packet tunnels do not
run in simulators.

The icon is drawn by `apple/tools/make-icon.swift`; re-run it to regenerate
`AppIcon.appiconset/icon-1024.png`. macOS draws app icons unmasked, so
`make-icon.swift --mac App/Assets.xcassets/AppIcon.appiconset` renders the
macOS sizes into the same set: the artwork on the standard rounded tile, with
the icon grid's transparent margin and drop shadow. `make-icon.swift --glyph
App/Assets.xcassets` regenerates the macOS menu bar glyphs from the same arch,
and `--dmg-background` draws the disk image window's background, which
`apple/macos-release.sh package` renders at build time.

## macOS menu bar

On macOS sbr is a menu bar app. It has no Dock icon until its window is open,
and the window opens only when asked (from the menu, by opening the app again,
or when a profile link arrives), or at launch while there is no profile yet. The status item is
the arch, with its light while the tunnel is connected. The menu connects and
disconnects, switches profiles and shows errors from the background. Its commands
use macOS title case, since the menu is system chrome and sits beside other
apps' menus; the status line is the app's own label and stays lowercase.

The app delegate owns the tunnel and profile models, so launching at login
loads them and keeps the VPN configuration pointed at the active profile with
no window. **Launch at Login** registers the app with `SMAppService`. The
Developer ID build offers it only from `/Applications`, since its system
extension cannot be activated from anywhere else.

While the system extension waits for approval, connecting reports it and the
menu links to the settings pane, rather than waiting.

macOS keeps running the system extension it has until the containing app asks
for another, and nothing else may ask, so replacing the app (as `brew upgrade`
does) leaves the old extension running. At launch the app therefore asks macOS
which version it has enabled and, when the one it ships is a newer build
(build numbers are timestamps), activates its own. It asks nothing when its
build is the same or older, or when no extension is enabled yet or one waits
for approval: a first launch prompts no sooner than a connect would, and two
copies of the app cannot keep replacing each other's extension. Replacing the
extension ends a connected tunnel, so for fifteen seconds afterwards the app
connects it again the first time it is seen off, unless on demand has already
brought it back. Approval still needed, or a restart macOS wants first, is
reported as a connect failure is.

In the Developer ID build the menu also switches the [app filter](#app-filter)
and the app firewall, and lists the apps that used the network most today, each ticked
while it is allowed; choosing one allows or blocks it. The list keeps the order
it had when the menu opened, so a line does not change app under the pointer.

## App filter

A per-app firewall and meter for a Mac on a metered
connection. The Developer ID build's system extension hosts it beside the
tunnel, as a content filter (`SbrFilterProvider`,
`com.apple.networkextension.filter-data`) with its own NetworkExtension
configuration (`NEFilterManager`), so it runs whether the tunnel is up or not.
The menu's **App Filter** item and the apps tab switch it; macOS asks once to
allow sbr to filter network content. Only that build has it: iOS allows content
filters only on supervised devices or through the Screen Time (Family Controls)
entitlement, and a packet tunnel cannot tell which app sent a packet.

Each new connection is put down to the app that opened it (the app a daemon
acts for, where there is one) and to the processes above it. An app is known by
its code signature, so its rule survives updates: the outermost bundle for an
app and its helpers, the signing identifier for a signed tool (versioned names
like Claude Code's change with each release), and otherwise the path with its
version directories wildcarded. A tool is listed under the app it runs in, such
as a terminal, or with no app above it under the outermost tool, such as a tmux
server, and follows that one's rule until it has its own. A copy of an app's
executable run from outside its bundle, such as a command-line launcher, is
the same program: once the bundled copy has been seen with the same team and
signing identifier, the bare copy counts as the app, and what was kept under
it moves there.

With the **App Firewall** off every app is allowed and only counted. With it on, only
allowed apps reach the network: the rest have new connections refused and open
ones dropped. Name resolution, the network configuration daemons and sbr itself
are always allowed, so the app firewall cannot cut the Mac off from the network or the
tunnel off from its servers.

A Mac runs dozens of background services that use the network, under names
such as `amsondevicestoraged` that say little about what they do. The filter
lists each one that is the system's own code (by its signing identifier) under
a group named for what it does: notifications and iMessage, accounts and sync,
location, nearby devices, file sharing, Wi-Fi checks, Siri, analytics, the App
Store, software updates, iCloud, background downloads, media, and the rest.
`sbr-filter/src/services.rs` holds the catalogue and a line on each service.
A group is ticked or not as a whole, and a service follows its group unless it
has a rule of its own. A group without a rule follows **allow macOS services**,
which is on by default, except the groups that move the most data (analytics,
the App Store, updates, iCloud, background downloads and media), which stay
blocked until ticked: on a metered connection they are where the data goes,
and none is needed to keep the Mac working. A macOS command-line tool run from
a terminal follows the terminal, not a group.

Totals come from the filter's statistics reports, per app and day, kept in the
extension's container (`filter/firewall.json`, which the tunnel's own erase on
deleting the active profile leaves alone) for the last 62 days with traffic: this
month and the last, enough for a billing period that starts mid-month, and no
more, since the record says which apps were used when. An app's traffic through
sbr's tunnel crosses the network again as the tunnel's own connections, listed
as the `sbr tunnel` app, so the metered totals subtract it from the app and
count it once.

Turning the filter off keeps its rules and totals for when it is turned on
again. Removing its configuration while it runs deletes them, and "erase
everything" does both: the filter forgets its rules and totals and deletes its
record, then its configuration is removed, which deletes anything it saved in
between. A filter that is off when erasing is started for that alone, with an
`erase` key in its configuration's vendor configuration that has it delete its
record before loading it, so the app firewall has nothing to block while it runs. The
key holds the time of the request and is ignored two minutes later, so a
configuration an interrupted erase left behind does not erase again at the next
start.

The app and `sbrctl` (see "Automation on the Mac") read and change the filter
over XPC on the extension's Mach service (`NEMachServiceName`,
`<TEAM_ID>.cc.blit.sbr.tunnel.<build>`). The name changes with each build:
after an upgrade macOS keeps the old extension until the next restart, and
launchd keeps its service name registered to it, so a new extension reusing
the name could not listen until then. The app and `sbrctl` read the name from
the extension embedded in the app
(`Contents/Library/SystemExtensions/cc.blit.sbr.mac.tunnel.systemextension`),
the Info.plist the extension reads it from. Until macOS has activated that
copy, the extension running is an older one, so they then try
`<TEAM_ID>.cc.blit.sbr.tunnel`, the name builds before the change used; an
older extension that already had a name per build is out of reach until the
new one is activated, which a restart completes. A listener launchd refuses
is logged at error level in the `filter` category and offered again, waiting
longer each time up to five minutes, so it comes up once the old extension
lets go of the name. Each side requires the other's code signature:
the extension accepts the team with the app's identifier (`cc.blit.sbr.mac`) or
`sbrctl`'s (`cc.blit.sbr.mac.ctl`), and they accept only the extension's, since
the filter runs as root and its answers name every app's traffic. The extension
starts the service from whichever of the filter and the tunnel starts first, and
answers the log lines whenever it runs. The apps tab ends with what the filter
has seen: connections, reports with byte counts and drops carried out, which
tell a filter macOS is not feeding from a quiet Mac. `log stream --predicate
'subsystem == "cc.blit.sbr.mac.tunnel" AND category == "filter"'` shows its
decisions.

A rule can be set for a while, from `sbrctl` or the **Set App Rule** intent:
the extension remembers the rule it replaced and puts it back when the time is
up, checking once a second and before every decision. The expiry is wall-clock
time saved with the rules, so a block set by a script lapses on time even if
the script crashes, the app quits or the extension restarts; one that lapsed
while the extension was not running is lifted when it starts. Setting the rule
again without a time cancels the expiry.

## Automation on the Mac

Everything the menu and the apps tab do can be done without them, for
Shortcuts, Spotlight, Apple Intelligence and scripts. Two front ends share one
set of commands (`crates/sbr-control`), so they answer alike:

- **App Intents** in the Developer ID app (`MacIntents/`), which call into the
  app through `sbr_gui_control` and return values rather than only succeeding:
  Get sbr Status, Get App Firewall Apps, Set App Rule (with an optional
  duration), Set App Filter, Set App Firewall, Allow macOS Services, Get sbr
  Logs, Connect, Disconnect, Toggle Tunnel, Get Profiles, Select Profile, Get
  Outbounds, Select Outbound and Update Extension, which activates the
  extension the app ships whatever macOS runs. Apps and profiles are entities,
  so Shortcuts offers them by name.
- **`sbrctl`**, a command-line helper inside the app at
  `sbr.app/Contents/Helpers/sbrctl`, signed by sbr's team as
  `cc.blit.sbr.mac.ctl`. It exists because nothing on the command line can run
  an App Intent (`shortcuts run` runs only shortcuts a user made), and a
  script or an agent must work with nobody at the keyboard. It talks to the
  extension directly, so it needs neither the app nor the tunnel running, and
  prints JSON. It covers the app firewall and the logs; connecting, profiles,
  outbounds and turning the app filter itself on or off need the app's
  NetworkExtension configurations and are intents only.

```sh
sbrctl=/Applications/sbr.app/Contents/Helpers/sbrctl
$sbrctl status --app leech            # keys, rules, what decides each app
$sbrctl block 'path:/opt/homebrew/bin/leech' --for 10m
$sbrctl clear 'path:/opt/homebrew/bin/leech'
$sbrctl firewall on                   # refused (exit 3): lists what it would block
$sbrctl firewall on --yes
$sbrctl logs -n 100 --level warn
```

**The app firewall is an allowlist.** With it on, every app without an allow
rule, its own or one it follows from the app it runs under, is blocked. A
block therefore only matters while it is on, and turning it on cuts off every
app not allowed: `sbrctl firewall on` refuses without `--yes` and lists those
apps, and the **Set App Firewall** intent returns them. A block on a tool also
blocks what it starts that has no rule of its own, such as the `ssh` a tool
runs. A rule may name a key the filter has not seen yet; the answer says so
(`known: false`), since a mistyped key matches nothing.

Exit status: 0 done, 1 failed (the JSON error goes to stderr), 3 turning the
app firewall on needs `--yes`. `status` succeeds with `"filter": "off"` or
`"unreachable"` when the extension cannot answer, with why in `reason`
(the services it asked for, a signature the extension refused, or the app
having no filter). That covers an extension that is not running, an
extension from another build that this app cannot reach, and a copy of
`sbrctl` taken out of the app and re-signed, or run from a build signed by
another team.

`status` (and Get sbr Status) reports the system extension under
`systemExtension`: `embedded`, the build number the app ships, and from the
app also `active`, the one macOS has enabled, and `pending` while an
activation waits (`activating`, `approval` or `restart`). Only the app may ask
macOS about its extension, so `sbrctl` gives `embedded` alone; when it differs
from what is running, the Update Extension intent asks for the new one.

Turning the app filter on the first time asks to allow sbr to filter network
content, which needs someone at the Mac.

## Profiles

A profile is a sing-box config. Remote profiles keep their URL and re-download
when the app comes to the front (on macOS, when its window opens) after
`autoUpdateMinutes` (60, as in sing-box).
The app sets no background timers for this. Profiles can be added from:

- a `sing-box://import-remote-profile?url=<encoded>#<name>` link, which is
  sing-box's own format. `sbr://` is accepted the same way, and both schemes
  open the app;
- an `https://` URL pasted into the profiles tab;
- a JSON file.

Every profile is validated with the tunnel's parser (`Sbr.check`) before it is
saved, so an unsupported field is reported with its JSON path at import, not at
connect time. Switching profiles hot-reloads a running tunnel. If the `tun`
inbound's addresses or routes changed, reconnect so the new interface settings
apply.

A profile's config names its servers and carries their credentials, and a
remote profile's URL fetches the same, so both are kept in the Keychain rather
than in files: one item per profile holding the config and URL, and one for
the index of names and refresh times. Items are
`kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly` and not synchronisable, so
they stay out of iCloud backups and iCloud Keychain and cannot be restored onto
another device. The tunnel reads the active profile's item when it starts; the
VPN configuration names the item but holds no credentials. `SbrMac` is the
exception: its system extension runs as root, outside the user's Keychain, so
it still receives the config inline in the VPN configuration. Profiles stored
as files by earlier builds move into the Keychain on first launch and the files
are deleted. On tvOS, a remote profile whose cached file the system had already
purged keeps only its URL and is downloaded again.

## Erase everything

**erase everything** on the tunnel tab, after a confirmation, deletes every
Keychain item in the group (profiles, the index and the tunnel's downloaded
copy), stops and removes the VPN configuration, clears the app's settings,
personal rules, trusted networks and saved logs, and has the tunnel delete
its own files (cache file, rule-set cache, session logs). Those sit in the
extension's container, out of the app's reach, so a disconnected tunnel is
started with `SbrStartOption.erase`, which deletes them and stops without
connecting. On macOS it also removes the login item. The app stays installed,
and so does `SbrMac`'s system extension, until the app is deleted. Keychain
items outlive deleting the app on iOS, so erase before deleting it. What
erasing leaves behind is listed in `docs/threat-model.md` under "Device
seizure".

Deleting the active profile stops the tunnel, disarms on demand, deletes the
tunnel's files and its downloaded copy of the profile, and keeps the VPN
configuration, so activating another profile needs no new system prompt.

## Groups

While connected, the tunnel tab lists every `selector` group with more than one
member; one-member selectors are aliases and stay hidden. Each row shows the
member, what a nested group (such as an `auto` urltest) currently resolves to,
and its last measured latency, with the fastest in the accent colour. **test**
runs a latency test of that group and of any urltest groups inside it, and a
data probe of every member that answers (`SbrRequest.urlTest`, which calls
`sbr_url_test`).

The header shows where traffic currently goes: the leaf of the outermost
selector and its latency.

## Personal rules

Long-pressing a connection offers "always route <domain> via…" with every
member of the profile's selectors, then the selectors themselves. The rule
matches the domain and its subdomains (`domain_suffix`) and survives profile
switches and refreshes: the app keeps the rules and passes them to the tunnel
(`SbrProviderKey.personalRules`), which inserts them into every config it runs,
including profiles it downloads itself, after the last `sniff` or `hijack-dns`
rule so sniffed domains match. A rule naming an outbound a refreshed profile no
longer has is skipped with a warning in the logs tab. When rules change, the
tunnel closes open connections to the affected domains so they reconnect on the
new route. The profiles tab lists the rules for deleting.

## Blocking traffic outside the tunnel

**Block traffic outside the tunnel** is SbrKit's leak protection (see
`apple/README.md`, "Leak protection"). On iOS it is on until the user turns it
off: there it is route enforcement and an on-demand restart, and with **allow
local network** the LAN still works. On macOS it follows the active profile's
`strict_route` until the user changes it, and is off for profiles without it,
because there it is `includeAllNetworks`, which stops AirDrop, CarPlay, AirPlay
and LAN servers and can leave the device offline during an app update. On iOS
and macOS, **allow local network**
under it, on by default on iOS, lets local traffic bypass the tunnel again
(`excludeLocalNetworks`); turning it off keeps the LocalNet protection. tvOS gets only the route
enforcement, so a LAN server stays reachable there only through a
`route_exclude_address` entry in the profile. Changes apply on reconnect.

## Auto-connect

With auto-connect on, the VPN configuration carries on-demand rules: disconnect
on the trusted Wi-Fi networks, connect on every other interface. Disconnecting
by hand, from the app, Shortcuts or Control Center, disarms the rules
(`isOnDemandEnabled`), because the system would otherwise reconnect at once;
connecting by hand arms them again. On a trusted network that means a manual
connect is undone by the disconnect rule, so turn auto-connect off to use the
tunnel there.

On iOS, **add <network>** trusts the joined Wi-Fi. `NEHotspotNetwork` reports
it to an app with the Access WiFi Information entitlement that has installed a
VPN configuration, so no location permission is asked for. macOS gives SSIDs
only to apps with location access, so there networks are typed in.

## Shortcuts and Control Center

App Intents on iOS and tvOS: **Connect**, **Disconnect**, **Toggle Tunnel**
and **Select Outbound** (a selector group and one of its members, offered from
the running tunnel). The Control Center toggle uses the same code (`Shared/`),
which needs only the saved VPN configuration and so also runs in the widget
extension. The Developer ID Mac app has its own, wider set: see "Automation on
the Mac".

## Live Activity

On iOS, while the tunnel is up, the lock screen and the Dynamic Island show
it: on or reconnecting and for how long, the profile, the exit (what the
route's final outbound resolves to through the running groups), the public address traffic leaves with and its
country's flag, and the entry (the server the device dials: the first hop of
the exit's `detour` chain, or a WireGuard endpoint's peer).

sbr-gui works the route out (`crates/sbr-gui/src/live.rs`, from the running
groups and the active profile) and hands it to the Swift class
`SbrLiveActivity` (`LiveActivity/`), since ActivityKit is Swift only; the
widget extension draws it. The public address comes from
`https://www.cloudflare.com/cdn-cgi/trace`, asked by the app through the
tunnel two seconds after the route last changed, once per route.

Only the running app can start or update an activity, and the tunnel
extension cannot, so it shows what the app last saw: a tunnel stopped while
the app is suspended (from Control Center or Settings) leaves it standing
until the app next runs, and a tunnel brought up without the app (on demand)
gets one when the app is next opened. The elapsed time counts on its own. iOS
ends an activity after eight hours; the app starts it again when it next comes
to the front, unless it was swiped away during that connection.

## Connections

The connections tab lists the tunnel's open connections. While it is on
screen the app polls the tunnel once a second
(`SbrRequest.connections`, which calls `sbr_connections`) and derives each
connection's rate from the change since the previous poll. Rows sort by when
bytes last moved, so idle keep-alives sink below live transfers. The snapshot
holds at most the 200 newest connections, which keeps the message small inside
the extension's ~50 MB; the header says when more are open than are listed.

Tap a row for its destination, sniffed domain and protocol, rule and route.
Swipe it, long-press it or use the button in its details to close it
(`SbrRequest.closeConnection`, which calls `sbr_close_connection`). The filter
matches every word against the host, address, route, rule, inbound and network.

## Logs

The tunnel logs to the unified log under its bundle ID, with categories
`tunnel` (the provider) and `core` (sbr):

```sh
log stream --predicate 'subsystem BEGINSWITH "cc.blit.sbr"' --level debug
```

Core messages are `private`, because they contain destinations; a logging
profile that enables private data shows them.

That makes the unified log a poor source for a script: destinations read
`<private>`, info and debug lines are not kept on disk, and the full lines the
logs page shows live in the extension's memory and in a session log in its
container, which on the Mac is the root-owned system extension's. The app
reads those over the tunnel's provider messages, so only while the tunnel is
up. On the Mac the extension also answers them over its XPC service whether or
not the tunnel runs, with the filter's notices among them (`filter: …`): the
**Get sbr Logs** intent and `sbrctl logs` read them, filtered by level and
count, from the last 1000 lines.
