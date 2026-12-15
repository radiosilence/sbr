import Foundation

/// Keys SbrKit reads from `NETunnelProviderProtocol.providerConfiguration`.
public enum SbrProviderKey {
    /// JSON-encoded `SbrStoredProfile`: the config, and the remote URL it is
    /// refreshed from, are read from the Keychain. Preferred, since the
    /// system keeps `providerConfiguration` on disk with the VPN preferences.
    public static let stored = "stored"
    /// Inline sing-box JSON, stored by the system with the VPN preferences.
    /// For a provider that cannot reach the app's Keychain, such as a macOS
    /// system extension, which runs as root.
    public static let config = "config"
    /// The tun inbound's `stack`, overriding the profile: `"gvisor"` for sbr's
    /// userspace TCP, `"system"` for the kernel's; absent leaves the profile's.
    public static let tunStack = "tunStack"
    /// `"on"` carries IPv6 through the tunnel, at the profile's `udp_mtu` when
    /// it sets one; anything else, or none, leaves the tunnel IPv4 and refuses
    /// IPv6 inside it.
    public static let ipv6 = "ipv6"
    /// App Group identifier whose container holds `config.json` (preferred:
    /// no size concerns, and rule-set files can sit next to it).
    public static let appGroup = "appGroup"
    /// JSON-encoded `SbrRemoteProfile`: the URL `config` came from, which the
    /// tunnel refreshes it from on its own.
    public static let remote = "remote"
    /// Replaces the config's `log.level` (for example "debug"), including in
    /// profiles the tunnel downloads itself.
    public static let logLevel = "logLevel"
    /// JSON-encoded `[SbrPersonalRule]`, put into every config the tunnel
    /// runs, including profiles it downloads itself.
    public static let personalRules = "personalRules"
}

/// Keys of the options passed to `startVPNTunnel(options:)`.
public enum SbrStartOption {
    /// Delete the extension's files (`SbrRequest.erase`) and stop without
    /// connecting: how the app erases them while the tunnel is off, since
    /// they sit in the extension's own container.
    public static let erase = "sbrErase"
}

/// The config file shared between the app and its tunnel extension through
/// an App Group container.
public struct SbrConfigStore: Sendable {
    public let appGroup: String
    public var fileName = "config.json"

    public init(appGroup: String) {
        self.appGroup = appGroup
    }

    /// The App Group container; also the base directory for relative paths
    /// in the config (local rule-sets).
    public var directory: URL? {
        FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: appGroup)
    }

    public var configURL: URL? { directory?.appendingPathComponent(fileName) }

    public func load() throws -> String {
        guard let url = configURL else { throw SbrError("App Group \(appGroup) is not available (entitlement missing?)") }
        do {
            return try String(contentsOf: url, encoding: .utf8)
        } catch {
            throw SbrError("no config at \(url.path): \(error.localizedDescription)")
        }
    }

    /// Atomic write. Readable after first unlock, so on-demand / always-on
    /// tunnels can start before the user unlocks again. Kept out of backups:
    /// it holds server credentials.
    public func save(_ config: String) throws {
        guard var url = configURL else { throw SbrError("App Group \(appGroup) is not available (entitlement missing?)") }
        try Data(config.utf8).write(to: url, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        try url.setResourceValues(values)
    }
}
