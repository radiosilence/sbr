import ActivityKit
import Foundation

/// The tunnel's Live Activity: on the lock screen and in the Dynamic Island
/// while it is up. The app starts, updates and ends it (`SbrLiveActivity`);
/// the widget extension draws it (`TunnelActivityWidget`).
///
/// Compiled into both the app and the widget extension.
struct TunnelActivity: ActivityAttributes {
    struct ContentState: Codable, Hashable {
        /// `on`, or `reconnecting` while the tunnel reasserts.
        var state: String
        var profile: String
        /// The outbound traffic leaves by.
        var exit: String
        /// The server the device connects to, by host; none for a direct exit.
        var entry: String?
        /// The outbound dialled first, when a detour chain makes it another.
        var entryTag: String?
        /// When the tunnel came up.
        var since: Date?
        /// The public address traffic leaves with, as the internet sees it,
        /// and its country (ISO 3166 alpha-2); none until looked up.
        var ip: String?
        var country: String?

        var reconnecting: Bool { state == "reconnecting" }

        /// The country as a flag, from its regional indicator symbols.
        var flag: String? {
            guard let country, country.count == 2, country.allSatisfy(\.isASCII) else { return nil }
            let scalars = country.uppercased().unicodeScalars.compactMap {
                Unicode.Scalar(0x1F1E6 + $0.value - 0x41)
            }
            return scalars.count == 2 ? String(String.UnicodeScalarView(scalars)) : nil
        }
    }
}
