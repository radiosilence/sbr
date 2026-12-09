//! Resumable-stream sessions (`resume`), fed whatever a hostile peer sends:
//! the server's HELLO parsing and frames, or the client's frames.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    rt.block_on(sbr_engine::resume::fuzz_session(data));
});
