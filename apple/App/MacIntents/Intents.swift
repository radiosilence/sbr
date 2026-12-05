import AppIntents
import Foundation

// The Mac app's App Intents: what its menu and apps tab do, for Shortcuts,
// Spotlight and Apple Intelligence. Each sends one sbr-control command
// (SbrControl.swift) and returns what it answers, the same answers `sbrctl`
// prints for the commands both offer.

// MARK: Values

/// An app the app filter knows.
struct FilteredAppEntity: AppEntity {
    static let typeDisplayRepresentation: TypeDisplayRepresentation = "App"
    static let defaultQuery = FilteredAppQuery()

    /// The app's key, which `sbrctl` takes too.
    let id: String
    @Property(title: "Name") var name: String
    @Property(title: "Kind") var kind: String
    @Property(title: "Rule") var rule: String?
    @Property(title: "Allowed") var allowed: Bool
    @Property(title: "Decided By") var decidedBy: String?
    @Property(title: "Rule Expires") var expires: Date?
    @Property(title: "Essential") var essential: Bool
    @Property(title: "Bytes Today") var today: Int
    @Property(title: "Bytes This Month") var month: Int
    @Property(title: "Open Connections") var open: Int

    var displayRepresentation: DisplayRepresentation {
        DisplayRepresentation(title: "\(name)", subtitle: "\(id)")
    }

    init(_ app: SbrControl.App) {
        id = app.key
        name = app.name
        kind = app.kind
        rule = app.rule
        allowed = app.allowed
        decidedBy = app.decidedBy
        expires = app.expires.map { Date(timeIntervalSince1970: Double($0) / 1000) }
        essential = app.essential
        today = Int(app.today)
        month = Int(app.month)
        open = app.open
    }
}

struct FilteredAppQuery: EntityStringQuery {
    func entities(for identifiers: [String]) async throws -> [FilteredAppEntity] {
        try await SbrControl.status().apps.filter { identifiers.contains($0.key) }.map(FilteredAppEntity.init)
    }

    func entities(matching string: String) async throws -> [FilteredAppEntity] {
        try await SbrControl.status(matching: string).apps.map(FilteredAppEntity.init)
    }

    func suggestedEntities() async throws -> [FilteredAppEntity] {
        try await SbrControl.status().apps.map(FilteredAppEntity.init)
    }
}

/// The tunnel, the app filter and the app firewall at one moment.
struct SbrStatusEntity: TransientAppEntity {
    static let typeDisplayRepresentation: TypeDisplayRepresentation = "sbr Status"

    @Property(title: "Tunnel") var tunnel: String
    @Property(title: "Profile") var profile: String?
    @Property(title: "App Filter") var filter: String
    @Property(title: "App Firewall On") var firewall: Bool
    @Property(title: "macOS Services Allowed") var services: Bool
    @Property(title: "Note") var note: String
    @Property(title: "Apps Blocked") var blocked: [String]
    @Property(title: "Extension Shipped") var extensionShipped: String?
    @Property(title: "Extension Active") var extensionActive: String?
    @Property(title: "Extension Pending") var extensionPending: String?

    var displayRepresentation: DisplayRepresentation {
        DisplayRepresentation(title: "Tunnel \(tunnel), app filter \(filter)", subtitle: "\(note)")
    }

    init() {}

    init(_ s: SbrControl.Status) {
        tunnel = s.tunnel?.status ?? "unknown"
        profile = s.tunnel?.profile
        filter = s.filter
        firewall = s.firewall ?? false
        services = s.services ?? false
        note = s.note
        blocked = (s.firewall ?? false) ? s.apps.filter { !$0.allowed && !$0.essential }.map(\.key) : []
        extensionShipped = s.systemExtension?.embedded
        extensionActive = s.systemExtension?.active
        extensionPending = s.systemExtension?.pending
    }
}

struct ProfileEntity: AppEntity {
    static let typeDisplayRepresentation: TypeDisplayRepresentation = "Profile"
    static let defaultQuery = ProfileQuery()

    let id: String
    @Property(title: "Name") var name: String
    @Property(title: "Active") var active: Bool
    @Property(title: "Downloaded From a Link") var remote: Bool

    var displayRepresentation: DisplayRepresentation { DisplayRepresentation(title: "\(name)") }

    init(_ p: SbrControl.Profile) {
        id = p.id
        name = p.name
        active = p.active
        remote = p.remote
    }
}

struct ProfileQuery: EntityStringQuery {
    func all() async throws -> [ProfileEntity] {
        let r: SbrControl.Profiles = try await SbrControl.run(["op": "profiles"])
        return r.profiles.map(ProfileEntity.init)
    }

    func entities(for identifiers: [String]) async throws -> [ProfileEntity] {
        try await all().filter { identifiers.contains($0.id) }
    }

    func entities(matching string: String) async throws -> [ProfileEntity] {
        try await all().filter { $0.name.localizedCaseInsensitiveContains(string) }
    }

    func suggestedEntities() async throws -> [ProfileEntity] {
        try await all()
    }
}

struct OutboundGroupEntity: TransientAppEntity {
    static let typeDisplayRepresentation: TypeDisplayRepresentation = "Selector Group"

    @Property(title: "Group") var tag: String
    @Property(title: "Selected") var selected: String
    @Property(title: "Outbounds") var outbounds: [String]

    var displayRepresentation: DisplayRepresentation {
        DisplayRepresentation(title: "\(tag)", subtitle: "\(selected)")
    }

    init() {}

    init(_ g: SbrControl.OutboundGroup) {
        tag = g.tag
        selected = g.selected
        outbounds = g.outbounds
    }
}

enum AppRule: String, AppEnum {
    case allow, block, clear

    static let typeDisplayRepresentation: TypeDisplayRepresentation = "Rule"
    static let caseDisplayRepresentations: [AppRule: DisplayRepresentation] = [
        .allow: "Allow",
        .block: "Block",
        .clear: "Follow the App It Runs Under",
    ]
}

enum LogLevel: String, AppEnum {
    case trace, debug, info, warn, error

    static let typeDisplayRepresentation: TypeDisplayRepresentation = "Log Level"
    static let caseDisplayRepresentations: [LogLevel: DisplayRepresentation] = [
        .trace: "Trace", .debug: "Debug", .info: "Info", .warn: "Warning", .error: "Error",
    ]
}

// MARK: Status, apps and logs

struct GetStatusIntent: AppIntent {
    static let title: LocalizedStringResource = "Get sbr Status"
    static let description = IntentDescription(
        "Whether the tunnel, the app filter and the app firewall are on, and which apps the app firewall blocks."
    )

    func perform() async throws -> some IntentResult & ReturnsValue<SbrStatusEntity> {
        .result(value: SbrStatusEntity(try await SbrControl.status()))
    }
}

struct GetFilteredAppsIntent: AppIntent {
    static let title: LocalizedStringResource = "Get App Firewall Apps"
    static let description = IntentDescription(
        "The apps the app filter has seen this month, with their rules, what decides them and their traffic."
    )

    @Parameter(title: "Name or Key Contains")
    var matching: String?

    func perform() async throws -> some IntentResult & ReturnsValue<[FilteredAppEntity]> {
        .result(value: try await SbrControl.status(matching: matching).apps.map(FilteredAppEntity.init))
    }
}

struct GetLogsIntent: AppIntent {
    static let title: LocalizedStringResource = "Get sbr Logs"
    static let description = IntentDescription(
        "The system extension's recent log lines, oldest first: the tunnel's, the core's and the app filter's."
    )

    @Parameter(title: "Lines", default: 100, inclusiveRange: (1, 1000))
    var count: Int

    @Parameter(title: "Lowest Level")
    var level: LogLevel?

    func perform() async throws -> some IntentResult & ReturnsValue<[String]> {
        var command: [String: Any] = ["op": "logs", "count": count]
        if let level { command["level"] = level.rawValue }
        let logs: SbrControl.Logs = try await SbrControl.run(command)
        return .result(value: logs.lines.map { "\($0.time) \($0.level) \($0.message)" })
    }
}

// MARK: The app filter and the app firewall

struct SetAppRuleIntent: AppIntent {
    static let title: LocalizedStringResource = "Set App Rule"
    static let description = IntentDescription(
        """
        Allow or block an app while the app firewall is on, or clear its own rule so it follows the app \
        it runs under. With a duration, the system extension puts the rule from before back when it ends.
        """
    )

    @Parameter(title: "App")
    var app: FilteredAppEntity

    @Parameter(title: "Rule")
    var rule: AppRule

    @Parameter(title: "For")
    var duration: Measurement<UnitDuration>?

    /// The longest a rule may be set for, in seconds: a year.
    static let longest: Double = 366 * 86400

    static var parameterSummary: some ParameterSummary {
        Summary("\(\.$rule) \(\.$app) for \(\.$duration)")
    }

    func perform() async throws -> some IntentResult & ReturnsValue<FilteredAppEntity> {
        var command: [String: Any] = ["op": "setRule", "app": app.id, "rule": rule.rawValue]
        if let duration {
            let secs = duration.converted(to: .seconds).value.rounded()
            guard secs.isFinite, secs >= 1, secs <= Self.longest else {
                throw SbrControl.Failure(message: "the duration must be between a second and a year")
            }
            command["forSecs"] = Int(secs)
        }
        let change: SbrControl.RuleChange = try await SbrControl.run(command)
        return .result(value: FilteredAppEntity(change.app))
    }
}

struct SetAppFilterIntent: AppIntent {
    static let title: LocalizedStringResource = "Set App Filter"
    static let description = IntentDescription(
        "Turn sbr's app filter on or off. Turning it on the first time asks to allow sbr to filter network content."
    )

    @Parameter(title: "On")
    var on: Bool

    func perform() async throws -> some IntentResult & ReturnsValue<Bool> {
        let change: SbrControl.FilterChange = try await SbrControl.run(["op": "setFilter", "on": on])
        return .result(value: change.on)
    }
}

struct SetAppFirewallIntent: AppIntent {
    static let title: LocalizedStringResource = "Set App Firewall"
    static let description = IntentDescription(
        """
        Turn the app firewall on or off. While it is on, every app without an allow rule, its own or one \
        it follows, is blocked. Returns the apps it blocks.
        """
    )

    @Parameter(title: "On")
    var on: Bool

    func perform() async throws -> some IntentResult & ReturnsValue<[FilteredAppEntity]> {
        let change: SbrControl.FirewallChange = try await SbrControl.run([
            "op": "setFirewall", "on": on, "confirm": true,
        ])
        return .result(value: change.blocks.map(FilteredAppEntity.init))
    }
}

struct SetMacOSServicesIntent: AppIntent {
    static let title: LocalizedStringResource = "Allow macOS Services"
    static let description = IntentDescription(
        "Whether the app firewall lets macOS's own services through without a rule, those that move a lot of data aside."
    )

    @Parameter(title: "Allowed")
    var on: Bool

    func perform() async throws -> some IntentResult & ReturnsValue<Bool> {
        let status: SbrControl.Status = try await SbrControl.run(["op": "setServices", "on": on])
        return .result(value: status.services ?? on)
    }
}

// MARK: The tunnel, profiles and outbounds

private func setTunnel(_ on: Bool) async throws -> String {
    let tunnel: SbrControl.Tunnel = try await SbrControl.run(["op": "setTunnel", "on": on])
    return tunnel.status
}

struct ConnectIntent: AppIntent {
    static let title: LocalizedStringResource = "Connect"
    static let description = IntentDescription("Start the sbr tunnel with the active profile.")

    func perform() async throws -> some IntentResult & ReturnsValue<String> {
        .result(value: try await setTunnel(true))
    }
}

struct DisconnectIntent: AppIntent {
    static let title: LocalizedStringResource = "Disconnect"
    static let description = IntentDescription("Stop the sbr tunnel.")

    func perform() async throws -> some IntentResult & ReturnsValue<String> {
        .result(value: try await setTunnel(false))
    }
}

struct UpdateExtensionIntent: AppIntent {
    static let title: LocalizedStringResource = "Update Extension"
    static let description = IntentDescription(
        "Ask macOS to run the network extension this copy of sbr ships, replacing an older one. A connected tunnel reconnects once it is replaced. Returns the extension's state: the version shipped, the one active, and whether approval or a restart is still needed."
    )

    func perform() async throws -> some IntentResult & ReturnsValue<String> {
        let e: SbrControl.SystemExtension = try await SbrControl.run(["op": "updateExtension"])
        var parts = ["shipped \(e.embedded ?? "unknown")", "active \(e.active ?? "none")"]
        if let pending = e.pending { parts.append("pending \(pending)") }
        if let error = e.error { parts.append(error) }
        return .result(value: parts.joined(separator: ", "))
    }
}

struct ToggleTunnelIntent: AppIntent {
    static let title: LocalizedStringResource = "Toggle Tunnel"
    static let description = IntentDescription("Connect sbr if it is off, otherwise disconnect it.")

    func perform() async throws -> some IntentResult & ReturnsValue<String> {
        let tunnel: SbrControl.Tunnel = try await SbrControl.run(["op": "tunnel"])
        let status = tunnel.status
        let on = ["on", "connecting", "reconnecting"].contains(status)
        return .result(value: try await setTunnel(!on))
    }
}

struct GetProfilesIntent: AppIntent {
    static let title: LocalizedStringResource = "Get Profiles"
    static let description = IntentDescription("sbr's profiles, and which one the tunnel runs.")

    func perform() async throws -> some IntentResult & ReturnsValue<[ProfileEntity]> {
        .result(value: try await ProfileQuery().all())
    }
}

struct SelectProfileIntent: AppIntent {
    static let title: LocalizedStringResource = "Select Profile"
    static let description = IntentDescription("Make a profile the one the tunnel runs.")

    @Parameter(title: "Profile")
    var profile: ProfileEntity

    func perform() async throws -> some IntentResult & ReturnsValue<ProfileEntity> {
        let r: SbrControl.Profiles = try await SbrControl.run(["op": "selectProfile", "profile": profile.id])
        guard let active = r.profiles.first(where: \.active) else {
            throw SbrControl.Failure(message: "no profile is active")
        }
        return .result(value: ProfileEntity(active))
    }
}

private func selectors() async throws -> [SbrControl.OutboundGroup] {
    let r: SbrControl.Outbounds = try await SbrControl.run(["op": "outbounds"])
    return r.groups
}

struct GetOutboundsIntent: AppIntent {
    static let title: LocalizedStringResource = "Get Outbounds"
    static let description = IntentDescription(
        "The running tunnel's selector groups, what each routes through and what it can. The tunnel must be connected."
    )

    func perform() async throws -> some IntentResult & ReturnsValue<[OutboundGroupEntity]> {
        .result(value: try await selectors().map(OutboundGroupEntity.init))
    }
}

struct SelectOutboundIntent: AppIntent {
    static let title: LocalizedStringResource = "Select Outbound"
    static let description = IntentDescription(
        "Choose the outbound a selector group routes through. The tunnel must be connected."
    )

    @Parameter(title: "Group", optionsProvider: GroupOptions())
    var group: String

    @Parameter(title: "Outbound", optionsProvider: MemberOptions())
    var member: String

    static var parameterSummary: some ParameterSummary {
        Summary("Select \(\.$member) in \(\.$group)")
    }

    func perform() async throws -> some IntentResult & ReturnsValue<OutboundGroupEntity> {
        let r: SbrControl.Outbounds = try await SbrControl.run([
            "op": "selectOutbound", "group": group, "outbound": member,
        ])
        guard let g = r.groups.first(where: { $0.tag == group }) else {
            throw SbrControl.Failure(message: "no selector group named \(group)")
        }
        return .result(value: OutboundGroupEntity(g))
    }
}

struct GroupOptions: DynamicOptionsProvider {
    func results() async throws -> [String] {
        try await selectors().map(\.tag)
    }
}

struct MemberOptions: DynamicOptionsProvider {
    @IntentParameterDependency<SelectOutboundIntent>(\.$group) var intent

    func results() async throws -> [String] {
        let groups = try await selectors()
        if let group = intent?.group {
            return groups.first { $0.tag == group }?.outbounds ?? []
        }
        return Array(Set(groups.flatMap(\.outbounds))).sorted()
    }
}

// MARK: Shortcuts

struct SbrShortcuts: AppShortcutsProvider {
    static var appShortcuts: [AppShortcut] {
        AppShortcut(
            intent: ConnectIntent(),
            phrases: ["Connect \(.applicationName)", "Turn on \(.applicationName)"],
            shortTitle: "Connect",
            systemImageName: "lock.shield.fill"
        )
        AppShortcut(
            intent: DisconnectIntent(),
            phrases: ["Disconnect \(.applicationName)", "Turn off \(.applicationName)"],
            shortTitle: "Disconnect",
            systemImageName: "lock.shield"
        )
        AppShortcut(
            intent: GetStatusIntent(),
            phrases: ["Get \(.applicationName) status", "Is \(.applicationName) on"],
            shortTitle: "Status",
            systemImageName: "info.circle"
        )
        AppShortcut(
            intent: SelectProfileIntent(),
            phrases: ["Select a profile in \(.applicationName)"],
            shortTitle: "Select Profile",
            systemImageName: "list.bullet"
        )
        AppShortcut(
            intent: SelectOutboundIntent(),
            phrases: ["Select an outbound in \(.applicationName)"],
            shortTitle: "Select Outbound",
            systemImageName: "point.3.connected.trianglepath.dotted"
        )
        AppShortcut(
            intent: SetAppRuleIntent(),
            phrases: ["Set an app rule in \(.applicationName)", "Block an app with \(.applicationName)"],
            shortTitle: "Set App Rule",
            systemImageName: "hand.raised"
        )
        AppShortcut(
            intent: GetFilteredAppsIntent(),
            phrases: ["Get \(.applicationName) apps"],
            shortTitle: "Apps",
            systemImageName: "app.badge"
        )
        AppShortcut(
            intent: GetLogsIntent(),
            phrases: ["Get \(.applicationName) logs"],
            shortTitle: "Logs",
            systemImageName: "doc.text"
        )
    }
}
