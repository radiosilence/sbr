import SwiftUI

/// The tunnel's recent log lines, newest first. They come from the
/// extension's memory and are shown here only.
struct LogsView: View {
    @EnvironmentObject private var tunnel: TunnelModel

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 0) {
                Text("logs").font(.sbr(.display)).foregroundStyle(Color.sbrStrong)
                    .padding(.top, Theme.Space.xl)
                    .padding(.bottom, Theme.Space.m)
                HStack(spacing: Theme.Space.l) {
                    Toggle(isOn: $tunnel.verbose) {
                        Text("verbose").font(.sbr(.control))
                    }
                    .tint(.sbrAccent)
                    #if !os(tvOS)
                    ShareLink(item: tunnel.logs.joined(separator: "\n")) {
                        Text("share").font(.sbr(.control))
                    }
                    .disabled(tunnel.logs.isEmpty)
                    #endif
                }
                .padding(.bottom, Theme.Space.m)
                Toggle(isOn: $tunnel.userspaceTCP) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("userspace tcp").font(.sbr(.control))
                        Text("sbr's own tcp stack. off uses the kernel's, which ios stops under heavy load. reconnects.")
                            .font(.sbr(.fine)).foregroundStyle(Color.sbrMuted)
                    }
                }
                .tint(.sbrAccent)
                .padding(.bottom, Theme.Space.m)
                Toggle(isOn: $tunnel.ipv6) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("ipv6").font(.sbr(.control))
                        Text("off, apps use ipv4 and ipv6 is blocked inside the tunnel, so nothing leaks; ipv6-only sites won't load. on, ipv6 works, but a profile that caps udp then runs the whole tunnel at the smaller packet size ipv6 needs: up to half the speed, and more battery per gb. reconnects.")
                            .font(.sbr(.fine)).foregroundStyle(Color.sbrMuted)
                    }
                }
                .tint(.sbrAccent)
                .padding(.bottom, Theme.Space.m)
                DiagnoseSection()
                if !tunnel.isConnected, !tunnel.logs.isEmpty {
                    Text("from the last session.").font(.sbr(.fine)).foregroundStyle(Color.sbrMuted)
                        .padding(.bottom, Theme.Space.s)
                }
                if tunnel.logs.isEmpty {
                    Text(tunnel.isConnected ? "nothing yet." : "connect to see the tunnel's logs.")
                        .font(.sbr(.meta)).foregroundStyle(Color.sbrMuted)
                }
                ForEach(Array(tunnel.logs.reversed().enumerated()), id: \.offset) { _, line in
                    Text(line)
                        .font(.sbr(.fine))
                        .foregroundStyle(line.contains("ERROR") || line.contains(" error ") ? Color.sbrBad : line.contains("WARN") || line.contains(" warn ") ? Color.sbrInk : Color.sbrMuted)
                        .sbrSelectable()
                        .padding(.vertical, 3)
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
            }
            .padding(.horizontal, Theme.Space.xl)
            .padding(.bottom, Theme.Space.xxl)
        }
        .task { await tunnel.pollLogs() }
    }
}
