import ActivityKit
import SwiftUI
import WidgetKit

/// The tunnel's Live Activity, as the lock screen and the Dynamic Island draw
/// it: whether it is up and for how long, where traffic leaves and the address
/// it leaves with, and the server the device connects to.
struct TunnelActivityWidget: Widget {
    var body: some WidgetConfiguration {
        ActivityConfiguration(for: TunnelActivity.self) { context in
            LockScreen(state: context.state)
                .padding(16)
                .activityBackgroundTint(Color.black.opacity(0.55))
                .activitySystemActionForegroundColor(.mint)
        } dynamicIsland: { context in
            let state = context.state
            return DynamicIsland {
                DynamicIslandExpandedRegion(.leading) {
                    Shield(state: state)
                        .font(.title2)
                        .padding(.leading, 4)
                }
                DynamicIslandExpandedRegion(.center) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text(state.exit)
                            .font(.headline)
                            .lineLimit(1)
                        Text(state.profile)
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                }
                DynamicIslandExpandedRegion(.trailing) {
                    Elapsed(since: state.since)
                        .font(.caption.monospacedDigit())
                        .foregroundStyle(Accent.mint)
                        .frame(maxWidth: 72, alignment: .trailing)
                }
                DynamicIslandExpandedRegion(.bottom) {
                    Details(state: state)
                        .padding(.top, 4)
                }
            } compactLeading: {
                Shield(state: state)
            } compactTrailing: {
                if let flag = state.flag {
                    Text(flag)
                } else {
                    Elapsed(since: state.since)
                        .font(.caption2.monospacedDigit())
                        .frame(maxWidth: 44)
                }
            } minimal: {
                Shield(state: state)
            }
            .keylineTint(Accent.mint)
        }
    }
}

private enum Accent {
    static let mint = Color(red: 0x7D / 255, green: 0xD3 / 255, blue: 0xA7 / 255)
}

private struct LockScreen: View {
    let state: TunnelActivity.ContentState

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 8) {
                Shield(state: state)
                Text(state.reconnecting ? "sbr · reconnecting" : "sbr · on")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(state.reconnecting ? .orange : Accent.mint)
                Text(state.profile)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                Spacer(minLength: 8)
                Elapsed(since: state.since)
                    .font(.caption.monospacedDigit())
                    .foregroundStyle(.secondary)
                    .frame(maxWidth: 80, alignment: .trailing)
            }
            Details(state: state)
        }
        .foregroundStyle(.white)
    }
}

/// Exit, address and entry, one to a line.
private struct Details: View {
    let state: TunnelActivity.ContentState

    var body: some View {
        Grid(alignment: .leading, horizontalSpacing: 12, verticalSpacing: 4) {
            GridRow {
                Caption("exit")
                HStack(spacing: 6) {
                    if let flag = state.flag { Text(flag) }
                    Text(state.exit).lineLimit(1)
                }
            }
            GridRow {
                Caption("ip")
                Text(state.ip ?? "…")
                    .monospaced()
                    .foregroundStyle(state.ip == nil ? .secondary : .primary)
                    .lineLimit(1)
                    .minimumScaleFactor(0.7)
            }
            if let entry = state.entry {
                GridRow {
                    Caption("entry")
                    Text(state.entryTag.map { "\($0) · \(entry)" } ?? entry)
                        .monospaced()
                        .lineLimit(1)
                        .truncationMode(.middle)
                }
            }
        }
        .font(.subheadline)
        .frame(maxWidth: .infinity, alignment: .leading)
    }
}

private struct Caption: View {
    let text: String
    init(_ text: String) { self.text = text }

    var body: some View {
        Text(text)
            .font(.caption)
            .foregroundStyle(.secondary)
            .gridColumnAlignment(.leading)
    }
}

private struct Shield: View {
    let state: TunnelActivity.ContentState

    var body: some View {
        Image(systemName: state.reconnecting ? "lock.shield" : "lock.shield.fill")
            .foregroundStyle(state.reconnecting ? .orange : Accent.mint)
    }
}

/// Time connected, counting up on its own: no update needed for it to move.
private struct Elapsed: View {
    let since: Date?

    var body: some View {
        if let since {
            Text(since, style: .timer)
                .multilineTextAlignment(.trailing)
        }
    }
}
