//! What macOS's own services are for, grouped by what they do, so the app
//! firewall can offer a group in one row rather than dozens of daemons
//! nobody has heard of.
//!
//! A group is allowed or not as a whole, and a member follows its group
//! unless it has a rule of its own. Without a rule, a group is allowed when
//! the app firewall lets macOS services through, unless it is `heavy`: the
//! groups that download updates, sync iCloud or fetch from the App Store
//! are where a Mac's data goes, so they stay blocked until ticked.
//! Services not listed here belong to `OTHER`.
//!
//! Services are matched by signing identifier, and only when the kernel
//! says the code is the system's own.

pub struct Group {
    /// The key its rule is kept under.
    pub key: &'static str,
    pub name: &'static str,
    pub about: &'static str,
    pub heavy: bool,
}

pub struct Service {
    pub identifier: &'static str,
    pub group: &'static Group,
    pub about: &'static str,
}

pub const MESSAGES: Group = Group {
    key: "macos/messages",
    name: "Notifications, iMessage and FaceTime",
    about: "push notifications for every app, and Apple's messages and calls",
    heavy: false,
};
pub const ACCOUNTS: Group = Group {
    key: "macos/accounts",
    name: "Apple Account, calendars and contacts",
    about: "sign-in, keychain, calendar, contact and reminder sync, Find My",
    heavy: false,
};
pub const LOCATION: Group = Group {
    key: "macos/location",
    name: "Location, maps and weather",
    about: "where the Mac is, from nearby Wi-Fi networks, and the maps and weather that use it",
    heavy: false,
};
pub const NEARBY: Group = Group {
    key: "macos/nearby",
    name: "AirDrop, Handoff, AirPlay and iPhone",
    about: "talking to Apple devices nearby, mostly over the local network",
    heavy: false,
};
pub const FILE_SHARING: Group = Group {
    key: "macos/file-sharing",
    name: "File sharing and network drives",
    about: "SMB and NFS shares, browsing the network for them, and signing in to them",
    heavy: false,
};
pub const NETWORK: Group = Group {
    key: "macos/network",
    name: "Wi-Fi and network checks",
    about: "joining networks, hotel and café sign-in pages, and network quality checks",
    heavy: false,
};
pub const SIRI: Group = Group {
    key: "macos/siri",
    name: "Siri, Spotlight and suggestions",
    about: "Siri, web results in Spotlight, and suggestions in Safari and elsewhere",
    heavy: false,
};
pub const ANALYTICS: Group = Group {
    key: "macos/analytics",
    name: "Analytics and diagnostics",
    about: "usage and crash reports sent to Apple; nothing on the Mac needs them",
    heavy: true,
};
pub const APP_STORE: Group = Group {
    key: "macos/app-store",
    name: "App Store",
    about: "App Store downloads, app updates, purchases and subscriptions",
    heavy: true,
};
pub const UPDATES: Group = Group {
    key: "macos/updates",
    name: "Software updates and downloads",
    about: "macOS updates, accessory firmware, and the voices, fonts, models and other assets macOS fetches \
            as it needs them",
    heavy: true,
};
pub const ICLOUD: Group = Group {
    key: "macos/icloud",
    name: "iCloud Drive and Photos",
    about: "syncing files, photos and app data with iCloud",
    heavy: true,
};
pub const DOWNLOADS: Group = Group {
    key: "macos/downloads",
    name: "Background downloads",
    about: "downloads apps hand to macOS to finish in the background, such as podcasts and app content",
    heavy: true,
};
pub const MEDIA: Group = Group {
    key: "macos/media",
    name: "Music, TV and News",
    about: "the library, artwork and streams of Apple's media apps, and News and Stocks",
    heavy: true,
};
pub const OTHER: Group = Group {
    key: "macos/other",
    name: "Other macOS services",
    about: "the rest of macOS's own background services",
    heavy: false,
};

pub const GROUPS: &[&Group] = &[
    &MESSAGES,
    &ACCOUNTS,
    &LOCATION,
    &NEARBY,
    &FILE_SHARING,
    &NETWORK,
    &SIRI,
    &ANALYTICS,
    &APP_STORE,
    &UPDATES,
    &ICLOUD,
    &DOWNLOADS,
    &MEDIA,
    &OTHER,
];

const fn s(identifier: &'static str, group: &'static Group, about: &'static str) -> Service {
    Service {
        identifier,
        group,
        about,
    }
}

pub const SERVICES: &[Service] = &[
    s(
        "com.apple.apsd",
        &MESSAGES,
        "push notifications, for every app that uses them",
    ),
    s(
        "com.apple.identityservicesd",
        &MESSAGES,
        "the accounts behind iMessage and FaceTime",
    ),
    s("com.apple.imagent", &MESSAGES, "iMessage"),
    s(
        "com.apple.imtransferservices.IMTransferAgent",
        &MESSAGES,
        "iMessage attachments",
    ),
    s("com.apple.avconferenced", &MESSAGES, "FaceTime calls"),
    s(
        "com.apple.TelephonyUtilities",
        &MESSAGES,
        "calls, FaceTime and iPhone calls on the Mac",
    ),
    s("com.apple.akd", &ACCOUNTS, "Apple Account sign-in"),
    s("com.apple.accountsd", &ACCOUNTS, "the accounts in Internet Accounts"),
    s(
        "com.apple.dataaccess.dataaccessd",
        &ACCOUNTS,
        "calendar and contact sync with Exchange and CalDAV",
    ),
    s("com.apple.CalendarAgent", &ACCOUNTS, "calendar sync"),
    s("com.apple.contactsd", &ACCOUNTS, "contacts"),
    s("com.apple.AddressBookSourceSync", &ACCOUNTS, "contact sync"),
    s("com.apple.remindd", &ACCOUNTS, "reminder sync"),
    s("com.apple.secd", &ACCOUNTS, "iCloud Keychain"),
    s(
        "com.apple.security.cloudkeychainproxy3",
        &ACCOUNTS,
        "iCloud Keychain sync",
    ),
    s("com.apple.keychainsharingmessagingd", &ACCOUNTS, "shared passwords"),
    s("com.apple.familycircled", &ACCOUNTS, "Family Sharing"),
    s("com.apple.ScreenTimeAgent", &ACCOUNTS, "Screen Time sync"),
    s("com.apple.homed", &ACCOUNTS, "Home and HomeKit accessories"),
    s("com.apple.passd", &ACCOUNTS, "Wallet and Apple Pay"),
    s("com.apple.icloud.findmydeviced", &ACCOUNTS, "Find My for this Mac"),
    s(
        "com.apple.icloud.searchpartyd",
        &ACCOUNTS,
        "Find My for AirTags and other devices",
    ),
    s(
        "com.apple.locationd",
        &LOCATION,
        "where the Mac is, from the Wi-Fi networks around it",
    ),
    s("com.apple.geod", &LOCATION, "map tiles, places and directions"),
    s("com.apple.weatherd", &LOCATION, "weather"),
    s(
        "com.apple.sharingd",
        &NEARBY,
        "AirDrop, Handoff and the shared clipboard",
    ),
    s("com.apple.rapportd", &NEARBY, "finding Apple devices nearby"),
    s(
        "com.apple.CoreDevice.remotepairingd",
        &NEARBY,
        "pairing with an iPhone or iPad",
    ),
    s(
        "com.apple.wifip2pd",
        &NEARBY,
        "Wi-Fi between devices, for AirDrop and Sidecar",
    ),
    s("com.apple.AirPlayXPCHelper", &NEARBY, "AirPlay"),
    s(
        "com.apple.netbiosd",
        &FILE_SHARING,
        "Windows network names, for finding SMB shares",
    ),
    s("com.apple.smbd", &FILE_SHARING, "sharing this Mac's files over SMB"),
    s("com.apple.nfsd", &FILE_SHARING, "sharing this Mac's files over NFS"),
    s("com.apple.NetAuthAgent", &FILE_SHARING, "signing in to network shares"),
    s("com.apple.NetAuthSysAgent", &FILE_SHARING, "mounting network shares"),
    s("com.apple.captiveagent", &NETWORK, "hotel and café Wi-Fi sign-in pages"),
    s("com.apple.airport.airportd", &NETWORK, "Wi-Fi"),
    s("com.apple.wifivelocityd", &NETWORK, "Wi-Fi diagnostics"),
    s(
        "com.apple.symptomsd",
        &NETWORK,
        "network quality and per-app usage records",
    ),
    s("com.apple.networkserviceproxy", &NETWORK, "iCloud Private Relay"),
    s("com.apple.dhcp6d", &NETWORK, "IPv6 addresses"),
    s("com.apple.assistantd", &SIRI, "Siri"),
    s(
        "com.apple.parsecd",
        &SIRI,
        "web results in Spotlight, Safari and Look Up",
    ),
    s("com.apple.suggestd", &SIRI, "suggestions from mail and messages"),
    s("com.apple.siriknowledged", &SIRI, "what Siri knows about you"),
    s("com.apple.siriactionsd", &SIRI, "Shortcuts and Siri actions"),
    s("com.apple.knowledge-agent", &SIRI, "on-device activity records"),
    s("com.apple.intelligenceplatformd", &SIRI, "Apple Intelligence"),
    s("com.apple.biomesyncd", &SIRI, "activity sync between devices"),
    s("com.apple.tipsd", &SIRI, "Tips"),
    s("com.apple.analyticsd", &ANALYTICS, "usage analytics sent to Apple"),
    s(
        "com.apple.SubmitDiagInfo",
        &ANALYTICS,
        "diagnostic reports sent to Apple",
    ),
    s("com.apple.osanalyticshelper", &ANALYTICS, "crash and hang reports"),
    s("com.apple.dprivacyd", &ANALYTICS, "anonymised usage statistics"),
    s(
        "com.apple.amsaccountsd",
        &APP_STORE,
        "App Store and Apple Media accounts",
    ),
    s("com.apple.amsengagementd", &APP_STORE, "App Store offers and messages"),
    s("com.apple.amsondevicestoraged", &APP_STORE, "App Store personalisation"),
    s("com.apple.appstored", &APP_STORE, "App Store downloads and app updates"),
    s("com.apple.storedownloadd", &APP_STORE, "App Store downloads"),
    s("com.apple.storeaccountd", &APP_STORE, "App Store account"),
    s("com.apple.storeassetd", &APP_STORE, "App Store assets"),
    s("com.apple.commerce", &APP_STORE, "purchases"),
    s("com.apple.AppStore", &APP_STORE, "the App Store app"),
    s("com.apple.softwareupdated", &UPDATES, "macOS updates"),
    s("com.apple.mobile.softwareupdated", &UPDATES, "macOS updates"),
    s(
        "com.apple.SoftwareUpdateNotificationManager",
        &UPDATES,
        "update notices",
    ),
    s(
        "com.apple.mobileassetd",
        &UPDATES,
        "voices, fonts, dictionaries, models and other downloaded assets",
    ),
    s(
        "com.apple.triald",
        &UPDATES,
        "feature trials and the models and settings they download",
    ),
    s(
        "com.apple.accessoryupdaterd",
        &UPDATES,
        "firmware for AirPods, keyboards and other accessories",
    ),
    s(
        "com.apple.AssetCacheLocatorService",
        &UPDATES,
        "finding a content cache on the local network",
    ),
    s("com.apple.cloudd", &ICLOUD, "iCloud data for apps"),
    s("com.apple.bird", &ICLOUD, "iCloud Drive"),
    s(
        "com.apple.fileproviderd",
        &ICLOUD,
        "iCloud Drive and other cloud folders",
    ),
    s("com.apple.cloudphotod", &ICLOUD, "iCloud Photos"),
    s("com.apple.photolibraryd", &ICLOUD, "the Photos library"),
    s("com.apple.photoanalysisd", &ICLOUD, "Photos analysis and Memories"),
    s("com.apple.mediaanalysisd", &ICLOUD, "photo and video analysis"),
    s(
        "com.apple.replicatord",
        &ICLOUD,
        "widget and app data sync between devices",
    ),
    s(
        "com.apple.nsurlsessiond",
        &DOWNLOADS,
        "downloads apps leave to macOS to finish",
    ),
    s("com.apple.itunescloudd", &MEDIA, "the Music and TV libraries"),
    s("com.apple.AMPLibraryAgent", &MEDIA, "the Music and TV libraries"),
    s("com.apple.newsd", &MEDIA, "News"),
];

pub fn service(identifier: &str) -> Option<&'static Service> {
    SERVICES.iter().find(|s| s.identifier == identifier)
}

pub fn group(key: &str) -> Option<&'static Group> {
    GROUPS.iter().copied().find(|g| g.key == key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_service_is_listed_once_and_its_group_is_known() {
        let mut ids: Vec<&str> = SERVICES.iter().map(|s| s.identifier).collect();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), SERVICES.len());
        for s in SERVICES {
            assert!(group(s.group.key).is_some(), "{}", s.identifier);
        }
    }
}
