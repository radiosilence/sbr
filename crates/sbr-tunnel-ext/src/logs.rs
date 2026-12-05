//! The unified log, the last log lines kept in memory for the app, and the
//! session log on disk.

use std::collections::VecDeque;
use std::ffi::{CString, c_char, c_void};
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::sync::{Mutex, OnceLock};
use std::time::SystemTime;

use objc2_foundation::NSBundle;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Trace,
    Debug,
    Info,
    Warn,
    Error,
}

impl Level {
    fn tag(self) -> &'static str {
        match self {
            Level::Trace => "trace",
            Level::Debug => "debug",
            Level::Info => "info",
            Level::Warn => "warn",
            Level::Error => "error",
        }
    }

    fn of_core(level: i32) -> Self {
        match level {
            0 => Level::Trace,
            1 => Level::Debug,
            3 => Level::Warn,
            4 => Level::Error,
            _ => Level::Info,
        }
    }
}

// os_log_type_t.
const OS_LOG_TYPE_DEFAULT: u8 = 0x00;
const OS_LOG_TYPE_INFO: u8 = 0x01;
const OS_LOG_TYPE_DEBUG: u8 = 0x02;
const OS_LOG_TYPE_ERROR: u8 = 0x10;

unsafe extern "C" {
    fn os_log_create(subsystem: *const c_char, category: *const c_char) -> *mut c_void;
    fn sbr_tunnel_os_log(log: *mut c_void, kind: u8, public_part: *const c_char, private_part: *const c_char);
}

/// An `os_log_t` for one category of the extension's subsystem (its bundle
/// identifier, as Swift's `Logger` used).
pub struct Logger {
    log: *mut c_void,
    /// Whether its public messages at the default level and above are also
    /// kept with the recent lines, tagged with the category, so they can be
    /// read back over XPC rather than only from the unified log.
    kept: Option<&'static str>,
}

// SAFETY: os_log handles are immutable and usable from any thread.
unsafe impl Send for Logger {}
unsafe impl Sync for Logger {}

impl Logger {
    fn new(category: &'static str, kept: bool) -> Self {
        let subsystem = NSBundle::mainBundle()
            .bundleIdentifier()
            .map_or_else(|| "sbr".to_owned(), |s| s.to_string());
        let subsystem = CString::new(subsystem).unwrap_or_default();
        let name = CString::new(category).unwrap_or_default();
        // SAFETY: valid C strings; the handle is never released, as Swift's
        // static loggers are not.
        let log = unsafe { os_log_create(subsystem.as_ptr(), name.as_ptr()) };
        Logger {
            log,
            kept: kept.then_some(category),
        }
    }

    /// Log `public_part` as is and `private_part` redacted (unless a profile
    /// or a debugger allows it), as one message.
    pub fn log(&self, level: Level, public_part: &str, private_part: &str) {
        let kind = match level {
            Level::Trace | Level::Debug => OS_LOG_TYPE_DEBUG,
            Level::Info => OS_LOG_TYPE_INFO,
            // Swift's `Logger.warning` and `.error` are both the error type.
            Level::Warn | Level::Error => OS_LOG_TYPE_ERROR,
        };
        if level >= Level::Warn {
            self.keep(level, public_part);
        }
        self.raw(kind, public_part, private_part);
    }

    fn raw(&self, kind: u8, public_part: &str, private_part: &str) {
        let c = |s: &str| CString::new(s.replace('\0', " ")).unwrap_or_default();
        let (p, q) = (c(public_part), c(private_part));
        // SAFETY: a handle from os_log_create and two C strings.
        unsafe { sbr_tunnel_os_log(self.log, kind, p.as_ptr(), q.as_ptr()) };
    }

    pub fn info(&self, s: &str) {
        self.log(Level::Info, s, "");
    }

    pub fn debug(&self, s: &str) {
        self.log(Level::Debug, s, "");
    }

    /// At the default level, which the unified log keeps on disk.
    pub fn notice(&self, s: &str) {
        self.keep(Level::Info, s);
        self.raw(OS_LOG_TYPE_DEFAULT, s, "");
    }

    fn keep(&self, level: Level, s: &str) {
        if let Some(category) = self.kept {
            append(level, &format!("{category}: {s}"));
        }
    }
}

/// The provider's own messages.
pub fn tunnel() -> &'static Logger {
    static L: OnceLock<Logger> = OnceLock::new();
    L.get_or_init(|| Logger::new("tunnel", false))
}

/// The content filter's messages.
#[cfg(target_os = "macos")]
pub fn filter() -> &'static Logger {
    static L: OnceLock<Logger> = OnceLock::new();
    L.get_or_init(|| Logger::new("filter", true))
}

/// The core's messages, forwarded from `sbr-apple`'s log callback.
fn core() -> &'static Logger {
    static L: OnceLock<Logger> = OnceLock::new();
    L.get_or_init(|| Logger::new("core", false))
}

/// Send the core's logs to the recent lines and to the unified log, where
/// destinations, domains and error text are private and the rest public.
pub fn forward_core_logs() {
    sbr_apple::api::set_split_log_callback(Some(Box::new(|level, public, private| {
        let level = Level::of_core(level);
        append(level, &format!("{public}{private}"));
        // Info is the default type so the unified log keeps it: the periodic
        // status line and network changes are what a stall is read from.
        let kind = match level {
            Level::Trace | Level::Debug => OS_LOG_TYPE_DEBUG,
            Level::Info | Level::Warn => OS_LOG_TYPE_DEFAULT,
            Level::Error => OS_LOG_TYPE_ERROR,
        };
        core().raw(kind, public, private);
    })));
}

const CAPACITY: usize = 1000;

static RECENT: Mutex<VecDeque<String>> = Mutex::new(VecDeque::new());
/// Lines appended so far, so a saved tail is written again only when it
/// changed.
static APPENDED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// The session log in the private directory, and its previous half.
pub const FILE: &str = "tunnel.log";
const FILE_PREVIOUS: &str = "tunnel.log.1";

/// Where the session log rolls over: the log on disk stays under twice this.
const FILE_LIMIT: u64 = 2 * 1024 * 1024;

struct Sink {
    file: File,
    len: u64,
}

static SINK: Mutex<Option<Sink>> = Mutex::new(None);

/// Keep a line for the app's log view and append it to the session log.
pub fn append(level: Level, message: &str) {
    let line = format!("{} {} {}", clock(SystemTime::now()), level.tag(), message);
    write_line(&line);
    let mut lines = RECENT.lock().unwrap_or_else(|e| e.into_inner());
    lines.push_back(line);
    while lines.len() > CAPACITY {
        lines.pop_front();
    }
    APPENDED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
}

/// Changes whenever a line is appended.
pub fn generation() -> u64 {
    APPENDED.load(std::sync::atomic::Ordering::Relaxed)
}

/// The last `n` lines, oldest first.
pub fn tail(n: usize) -> Vec<String> {
    let lines = RECENT.lock().unwrap_or_else(|e| e.into_inner());
    lines.iter().skip(lines.len().saturating_sub(n)).cloned().collect()
}

/// Open the session log in `dir`, and bring its last lines back into the
/// recent ones, so the log view and a copy of it span a restart of the
/// extension: by update, by the system or by a crash. The log names
/// destinations and domains like the recent lines; it stays in the
/// extension's private directory, out of backups, and Erase removes it.
pub fn open_file(dir: &Path) {
    let path = dir.join(FILE);
    let earlier = [dir.join(FILE_PREVIOUS), path.clone()]
        .iter()
        .filter_map(|p| File::open(p).ok())
        .flat_map(|f| BufReader::new(f).lines().map_while(Result::ok))
        .collect::<Vec<_>>();
    {
        let mut lines = RECENT.lock().unwrap_or_else(|e| e.into_inner());
        if lines.is_empty() {
            lines.extend(earlier[earlier.len().saturating_sub(CAPACITY)..].iter().cloned());
        }
    }
    let Ok(file) = OpenOptions::new().create(true).append(true).open(&path) else {
        return;
    };
    let len = file.metadata().map_or(0, |m| m.len());
    *SINK.lock().unwrap_or_else(|e| e.into_inner()) = Some(Sink { file, len });
}

/// Open the session log in `dir` unless it is open already: the filter's
/// start, which may come before or without the tunnel's.
pub fn keep_file(dir: &Path) {
    if SINK.lock().unwrap_or_else(|e| e.into_inner()).is_none() {
        open_file(dir);
    }
}

/// Stop writing the session log, before its directory is erased.
pub fn close_file() {
    *SINK.lock().unwrap_or_else(|e| e.into_inner()) = None;
}

fn write_line(line: &str) {
    let mut sink = SINK.lock().unwrap_or_else(|e| e.into_inner());
    let Some(s) = sink.as_mut() else { return };
    if s.file.write_all(format!("{line}\n").as_bytes()).is_err() {
        return;
    }
    s.len += line.len() as u64 + 1;
    if s.len >= FILE_LIMIT
        && let Some(dir) = crate::store::private_dir()
    {
        let _ = std::fs::rename(dir.join(FILE), dir.join(FILE_PREVIOUS));
        match OpenOptions::new().create(true).append(true).open(dir.join(FILE)) {
            Ok(file) => *s = Sink { file, len: 0 },
            Err(_) => *sink = None,
        }
    }
}

pub fn snapshot() -> Vec<String> {
    RECENT
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .iter()
        .cloned()
        .collect()
}

/// Local time as `MM-dd HH:mm:ss`: the session log spans days.
fn clock(t: SystemTime) -> String {
    let secs = t.duration_since(SystemTime::UNIX_EPOCH).map_or(0, |d| d.as_secs()) as libc::time_t;
    // SAFETY: localtime_r writes only into `tm`.
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    if unsafe { libc::localtime_r(&secs, &mut tm) }.is_null() {
        return "--:--:--".into();
    }
    format!(
        "{:02}-{:02} {:02}:{:02}:{:02}",
        tm.tm_mon + 1,
        tm.tm_mday,
        tm.tm_hour,
        tm.tm_min,
        tm.tm_sec
    )
}

/// UTC as ISO 8601 (`2026-11-06T15:02:17Z`), as `ISO8601DateFormatter` writes.
pub fn iso8601(t: SystemTime) -> String {
    let secs = t.duration_since(SystemTime::UNIX_EPOCH).map_or(0, |d| d.as_secs()) as i64;
    let (days, rem) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, UNIX_EPOCH};

    #[test]
    fn iso8601_matches_the_formatter() {
        assert_eq!(iso8601(UNIX_EPOCH), "1970-01-01T00:00:00Z");
        assert_eq!(
            iso8601(UNIX_EPOCH + Duration::from_secs(1_793_977_337)),
            "2026-11-06T15:02:17Z"
        );
        assert_eq!(
            iso8601(UNIX_EPOCH + Duration::from_secs(951_782_400)),
            "2000-02-29T00:00:00Z"
        );
    }

    #[test]
    fn recent_lines_are_capped() {
        for i in 0..CAPACITY + 5 {
            append(Level::Info, &i.to_string());
        }
        let lines = snapshot();
        assert_eq!(lines.len(), CAPACITY);
        assert!(lines.last().unwrap().ends_with(&format!("info {}", CAPACITY + 4)));
    }
}
