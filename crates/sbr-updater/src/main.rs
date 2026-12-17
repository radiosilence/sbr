//! The XPC service inside the Mac app that updates it. The app is sandboxed
//! and cannot write over its own bundle, so this runs outside the sandbox:
//! it fetches a release, checks that sbr's team signed it as sbr, and puts it
//! in place once the app has quit.

fn main() {
    #[cfg(target_os = "macos")]
    koan_update::helper::run(koan_update::helper::Helper {
        product: sbr_updater::PRODUCT,
        app_id: sbr_updater::APP_ID,
        team: sbr_updater::TEAM,
    })
}
