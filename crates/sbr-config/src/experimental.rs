//! `experimental`: the Clash mode and the cache file.

use std::time::Duration;

use crate::obj::{Diag, Obj};
use crate::{Error, Result};

#[derive(Debug, Clone, Default)]
pub struct Experimental {
    /// `clash_api.default_mode`: the mode that `clash_mode` items of route
    /// and DNS rules match, fixed for the run (`Rule` when unset).
    pub clash_mode: Option<String>,
    /// Present only when `enabled`.
    pub cache_file: Option<CacheFileOptions>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CacheFileOptions {
    /// sing-box default `cache.db`, relative to the working directory.
    pub path: Option<String>,
    pub cache_id: Option<String>,
    pub store_fakeip: bool,
    pub store_dns: bool,
    /// Deprecated upstream in favour of `store_dns`, still honoured there.
    pub store_rdrc: bool,
    pub rdrc_timeout: Option<Duration>,
}

pub(crate) fn parse(mut o: Obj, diag: &mut Diag) -> Result<Experimental> {
    let clash_mode = match o.raw("clash_api") {
        Some(v) => parse_clash_api(Obj::new(v, "experimental.clash_api")?, diag)?,
        None => None,
    };
    let cache_file = match o.raw("cache_file") {
        Some(v) => parse_cache_file(Obj::new(v, "experimental.cache_file")?, diag)?,
        None => None,
    };
    // Neither can change where traffic goes.
    o.tolerate(diag, &["v2ray_api", "debug"]);
    o.finish()?;
    Ok(Experimental { clash_mode, cache_file })
}

/// sbr serves no Clash API. Its `default_mode` is kept, because it decides
/// which `clash_mode` rules match: a profile routes as it would under
/// sing-box left in that mode. `external_controller` is the one field that
/// would start a server, so only it warns; the rest configure that server
/// and are dropped, since most published profiles carry them.
fn parse_clash_api(mut o: Obj, diag: &mut Diag) -> Result<Option<String>> {
    let mode = o.string("default_mode")?;
    o.tolerate(diag, &["external_controller"]);
    for k in [
        "external_ui",
        "external_ui_download_url",
        "external_ui_download_detour",
        "secret",
        "access_control_allow_origin",
        "access_control_allow_private_network",
    ] {
        o.raw(k);
    }
    // sing-box refuses these since 1.8 rather than ignoring them.
    for k in ["cache_file", "cache_id", "store_mode", "store_selected", "store_fakeip"] {
        if o.has(k) {
            return Err(Error::at(
                &o.sub(k),
                "deprecated in sing-box 1.8.0; use experimental.cache_file instead",
            ));
        }
    }
    o.finish()?;
    Ok(mode)
}

fn parse_cache_file(mut o: Obj, diag: &mut Diag) -> Result<Option<CacheFileOptions>> {
    let enabled = o.bool("enabled")?;
    let c = CacheFileOptions {
        path: o.string("path")?,
        cache_id: o.string("cache_id")?,
        store_fakeip: o.bool("store_fakeip")?,
        store_dns: o.bool("store_dns")?,
        store_rdrc: o.bool("store_rdrc")?,
        rdrc_timeout: o.duration("rdrc_timeout")?,
    };
    // Write batching knobs; sbr writes through.
    o.tolerate(diag, &["buffer_size", "flush_interval"]);
    o.finish()?;
    Ok(enabled.then_some(c))
}

#[cfg(test)]
mod tests {
    use crate::Options;

    #[test]
    fn keeps_the_clash_mode_and_parses_the_cache_file() {
        let o = Options::parse(
            r#"{"experimental":{
                "clash_api":{"external_controller":"127.0.0.1:9090","secret":"s","default_mode":"Global",
                             "access_control_allow_origin":"http://x","access_control_allow_private_network":true},
                "cache_file":{"enabled":true,"path":"c.db","cache_id":"id","store_fakeip":true,"store_rdrc":true,"rdrc_timeout":"1h"}}}"#,
        )
        .unwrap();
        assert_eq!(o.experimental.clash_mode.as_deref(), Some("Global"));
        assert!(
            o.warnings
                .contains(&"experimental.clash_api.external_controller: ignored by sbr".to_owned()),
            "{:?}",
            o.warnings
        );
        assert_eq!(
            o.warnings.iter().filter(|w| w.contains("clash_api")).count(),
            1,
            "the server's other settings are dropped quietly: {:?}",
            o.warnings
        );
        let f = o.experimental.cache_file.unwrap();
        assert_eq!(f.path.as_deref(), Some("c.db"));
        assert!(f.store_rdrc && f.store_fakeip);
        assert_eq!(f.rdrc_timeout, Some(std::time::Duration::from_secs(3600)));
    }

    #[test]
    fn rejects_legacy_and_bad_fields() {
        let e = Options::parse(r#"{"experimental":{"clash_api":{"store_selected":true}}}"#).unwrap_err();
        assert!(
            e.to_string().starts_with("experimental.clash_api.store_selected:"),
            "{e}"
        );
        let e = Options::parse(r#"{"experimental":{"cache_file":{"enabled":true,"what":1}}}"#).unwrap_err();
        assert!(e.to_string().starts_with("experimental.cache_file.what:"), "{e}");
        let o = Options::parse(r#"{"experimental":{"cache_file":{"enabled":false}}}"#).unwrap();
        assert!(o.experimental.cache_file.is_none());
    }
}
