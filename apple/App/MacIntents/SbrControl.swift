import Foundation

/// The Mac app's App Intents run sbr-control's commands through sbr-gui
/// (`sbr_gui_control`), the same commands `sbrctl` runs, and decode the same
/// answers. The types below mirror `crates/sbr-control/src/lib.rs`.
enum SbrControl {
    struct Failure: LocalizedError {
        let message: String
        var errorDescription: String? { message }
    }

    private final class Waiter {
        let continuation: CheckedContinuation<String, Never>
        init(_ continuation: CheckedContinuation<String, Never>) { self.continuation = continuation }
    }

    private struct Reply<T: Decodable>: Decodable {
        let ok: T?
        let error: String?
    }

    /// Runs `command` (its `op` and arguments) and decodes the outcome.
    static func run<T: Decodable>(_ command: [String: Any], as _: T.Type = T.self) async throws -> T {
        let request = try JSONSerialization.data(withJSONObject: command)
        let text = String(decoding: request, as: UTF8.self)
        let answer = await withCheckedContinuation { (c: CheckedContinuation<String, Never>) in
            let waiter = Unmanaged.passRetained(Waiter(c)).toOpaque()
            text.withCString { request in
                sbr_gui_control(request, waiter) { context, reply in
                    guard let context else { return }
                    let waiter = Unmanaged<Waiter>.fromOpaque(context).takeRetainedValue()
                    waiter.continuation.resume(returning: reply.map { String(cString: $0) } ?? "{}")
                }
            }
        }
        let reply = try JSONDecoder().decode(Reply<T>.self, from: Data(answer.utf8))
        if let ok = reply.ok { return ok }
        throw Failure(message: reply.error ?? "sbr gave no answer")
    }

    struct App: Decodable {
        let key: String
        let name: String
        let kind: String
        let path: String?
        let parent: String?
        /// `allow` or `block`; none follows `decidedBy`.
        let rule: String?
        let allowed: Bool
        let decidedBy: String?
        /// Unix milliseconds.
        let expires: Int64?
        let essential: Bool
        let group: Bool
        let today: Int64
        let month: Int64
        let open: Int
        let blocked: Int
        let lastSeen: Int64
    }

    struct Tunnel: Decodable {
        let status: String
        let profile: String?
    }

    /// The system extension's build numbers: the one the app ships, the one
    /// macOS has enabled, and an activation not finished (`activating`,
    /// `approval` or `restart`).
    struct SystemExtension: Decodable {
        let embedded: String?
        let active: String?
        let pending: String?
        let error: String?
    }

    struct Status: Decodable {
        /// `on`, `off` or `unreachable`.
        let filter: String
        let reason: String?
        let firewall: Bool?
        let services: Bool?
        let note: String
        let tunnel: Tunnel?
        let systemExtension: SystemExtension?
        let apps: [App]
    }

    struct RuleChange: Decodable {
        let app: App
        let firewall: Bool
        let known: Bool
        let note: String?
    }

    struct FirewallChange: Decodable {
        let on: Bool
        let changed: Bool
        let confirmNeeded: Bool
        let blocks: [App]
        let note: String
    }

    struct LogLine: Decodable {
        let time: String
        let level: String
        let message: String
    }

    struct Logs: Decodable {
        let lines: [LogLine]
    }

    struct FilterChange: Decodable {
        let on: Bool
    }

    struct Profile: Decodable {
        let id: String
        let name: String
        let active: Bool
        let remote: Bool
    }

    struct Profiles: Decodable {
        let profiles: [Profile]
    }

    struct OutboundGroup: Decodable {
        let tag: String
        let selected: String
        let outbounds: [String]
    }

    struct Outbounds: Decodable {
        let groups: [OutboundGroup]
    }

    static func status(matching: String? = nil) async throws -> Status {
        var command: [String: Any] = ["op": "status"]
        if let matching { command["matching"] = matching }
        return try await run(command)
    }
}
