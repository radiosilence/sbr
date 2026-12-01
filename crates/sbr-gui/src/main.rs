fn main() {
    #[cfg(target_vendor = "apple")]
    sbr_gui::run();
}

/// musl's allocator, which the static Linux builds otherwise use, is slow and
/// serialises threads that allocate at once; glibc's keeps freed memory in
/// per-thread arenas. mimalloc is fast under concurrent load and returns
/// freed memory to the system.
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;
