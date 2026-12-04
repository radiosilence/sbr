import ActivityKit
import Foundation
import UIKit

/// Starts, updates and ends the tunnel's Live Activity for the app, which is
/// Rust (`crates/sbr-gui/src/live_activity.rs`): it finds this class by name
/// and sends `show:` with a JSON report as the tunnel's route changes, and
/// `end` when the tunnel goes down.
///
/// The public address is looked up here, through the tunnel, each time the
/// route changes: the app's own traffic goes where the tunnel sends it.
///
/// iOS lets an app start an activity only from the foreground, and ends one
/// after eight hours; an activity that could not start, or has ended while the
/// tunnel stayed up, is started again when the app next comes to the front.
@objc(SbrLiveActivity)
final class SbrLiveActivity: NSObject {
    @objc(show:) static func show(_ json: String) {
        guard let report = try? JSONDecoder.unix.decode(Report.self, from: Data(json.utf8)) else { return }
        Task { @MainActor in Controller.shared.show(report) }
    }

    @objc(end) static func end() {
        Task { @MainActor in Controller.shared.end() }
    }
}

/// What the app reports: the activity's state less the public address.
private struct Report: Decodable, Equatable {
    var state: String
    var profile: String
    var exit: String
    var entry: String?
    var entryTag: String?
    /// Unix seconds.
    var since: Date?
}

private extension JSONDecoder {
    static let unix: JSONDecoder = {
        let d = JSONDecoder()
        d.dateDecodingStrategy = .secondsSince1970
        return d
    }()
}

@MainActor
private final class Controller {
    static let shared = Controller()

    private var activityId: String?
    private var content: TunnelActivity.ContentState?
    /// The route the address was looked up for, and the lookup under way.
    private var looked: Lookup?
    private var lookup: Task<Void, Never>?
    private var active: NSObjectProtocol?
    private var states: Task<Void, Never>?
    /// The connection whose activity the person swiped away: not shown again
    /// until the tunnel next comes up.
    private var dismissed: Date??

    private struct Lookup: Equatable {
        var exit: String
        var entry: String?
        var since: Date?
    }

    private init() {
        // One left by an earlier run: take it up, and end any others.
        let left = Activity<TunnelActivity>.activities
        activityId = left.first?.id
        if let first = left.first { follow(first) }
        for extra in left.dropFirst() {
            let id = extra.id
            Task.detached { await Self.running(id)?.end(nil, dismissalPolicy: .immediate) }
        }
        active = NotificationCenter.default.addObserver(
            forName: UIApplication.didBecomeActiveNotification, object: nil, queue: .main
        ) { _ in
            Task { @MainActor in Controller.shared.resume() }
        }
    }

    func show(_ report: Report) {
        let route = Lookup(exit: report.exit, entry: report.entry, since: report.since)
        var next = TunnelActivity.ContentState(
            state: report.state,
            profile: report.profile,
            exit: report.exit,
            entry: report.entry,
            entryTag: report.entryTag,
            since: report.since
        )
        if let dismissed, dismissed != report.since { self.dismissed = nil }
        if route == looked {
            next.ip = content?.ip
            next.country = content?.country
        } else {
            look(route)
        }
        apply(next)
    }

    func end() {
        lookup?.cancel()
        lookup = nil
        states?.cancel()
        states = nil
        looked = nil
        content = nil
        activityId = nil
        dismissed = nil
        // Every one standing now, so one left by an earlier run goes too;
        // taken here, so one a quick reconnect starts meanwhile stays.
        Self.endAll()
    }

    /// Back in front: start the activity again if it could not start, or iOS
    /// ended it while the tunnel stayed up.
    private func resume() {
        guard let content else { return }
        if let activityId, Self.running(activityId) != nil { return }
        activityId = nil
        apply(content)
    }

    private func apply(_ next: TunnelActivity.ContentState) {
        let changed = next != content
        content = next
        if let activityId, Self.running(activityId) != nil {
            guard changed else { return }
            let id = activityId
            Task.detached {
                await Self.running(id)?.update(ActivityContent(state: next, staleDate: nil))
            }
            return
        }
        guard dismissed == nil, ActivityAuthorizationInfo().areActivitiesEnabled else { return }
        // An ended one iOS still shows would stand beside the new one.
        Self.endAll()
        do {
            let started = try Activity.request(
                attributes: TunnelActivity(),
                content: ActivityContent(state: next, staleDate: nil),
                pushType: nil
            )
            activityId = started.id
            follow(started)
        } catch {
            // In the background, most likely: `resume` tries again.
            activityId = nil
        }
    }

    /// Notes a swipe-away, so `resume` leaves it gone for this connection.
    private func follow(_ activity: Activity<TunnelActivity>) {
        states?.cancel()
        let id = activity.id
        states = Task { [activity] in
            // Dismissed straight from showing is a swipe; after iOS ended it
            // (eight hours on), it is only leaving the lock screen.
            var ended = false
            for await state in activity.activityStateUpdates {
                switch state {
                case .ended: ended = true
                case .dismissed:
                    guard activityId == id else { return }
                    if !ended { dismissed = .some(content?.since) }
                    activityId = nil
                    return
                default: break
                }
            }
        }
    }

    /// The public address for this route, looked up through the tunnel once
    /// the route has held for a moment, so a switch that is still settling
    /// is not asked about.
    private func look(_ route: Lookup) {
        lookup?.cancel()
        looked = route
        lookup = Task {
            try? await Task.sleep(for: .seconds(2))
            guard !Task.isCancelled else { return }
            let found = await Self.publicAddress()
            guard !Task.isCancelled, looked == route, var next = content else { return }
            next.ip = found?.ip
            next.country = found?.country
            apply(next)
        }
    }

    /// Cloudflare's trace answers with the address a request came from and
    /// its country. It goes where the profile routes it, which for almost
    /// every profile is the proxy.
    private nonisolated static func publicAddress() async -> (ip: String, country: String?)? {
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = 10
        config.timeoutIntervalForResource = 15
        config.waitsForConnectivity = false
        config.httpCookieStorage = nil
        config.urlCache = nil
        let session = URLSession(configuration: config)
        defer { session.finishTasksAndInvalidate() }
        guard let url = URL(string: "https://www.cloudflare.com/cdn-cgi/trace"),
              let (data, response) = try? await session.data(from: url),
              (response as? HTTPURLResponse)?.statusCode == 200,
              let text = String(data: data, encoding: .utf8)
        else { return nil }
        var fields: [Substring: Substring] = [:]
        for line in text.split(separator: "\n") {
            let parts = line.split(separator: "=", maxSplits: 1)
            if parts.count == 2 { fields[parts[0]] = parts[1] }
        }
        guard let ip = fields["ip"] else { return nil }
        let loc = fields["loc"].map(String.init).flatMap { $0 == "XX" || $0 == "T1" ? nil : $0 }
        return (String(ip), loc)
    }

    /// Ends the activities standing now. The ids are taken here, before the
    /// tasks run.
    private static func endAll() {
        let ids = Activity<TunnelActivity>.activities.map(\.id)
        for id in ids {
            Task.detached {
                await Activity<TunnelActivity>.activities.first { $0.id == id }?
                    .end(nil, dismissalPolicy: .immediate)
            }
        }
    }

    /// The activity with this id. An `Activity` is not `Sendable`, so tasks
    /// carry its id and look it up.
    private nonisolated static func running(_ id: String) -> Activity<TunnelActivity>? {
        Activity<TunnelActivity>.activities.first {
            $0.id == id && ($0.activityState == .active || $0.activityState == .stale)
        }
    }
}
