//! What the kernel says about a process (macOS): its executable, its code
//! signature and its parent. Lookups by audit token are immune to pid reuse;
//! the parent chain is walked by pid.

use std::ffi::{CStr, c_char, c_int, c_void};

use crate::identity::{Facts, Signing};

/// `audit_token_t`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct AuditToken {
    val: [u32; 8],
}

impl AuditToken {
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != size_of::<AuditToken>() {
            return None;
        }
        let mut val = [0u32; 8];
        for (v, chunk) in val.iter_mut().zip(bytes.as_chunks::<4>().0) {
            *v = u32::from_ne_bytes(*chunk);
        }
        Some(AuditToken { val })
    }

    /// `audit_token_to_pid`.
    pub fn pid(&self) -> i32 {
        self.val[5] as i32
    }

    /// `audit_token_to_pidversion`: tells apart processes that reused a pid.
    pub fn pidversion(&self) -> u32 {
        self.val[7]
    }
}

unsafe extern "C" {
    fn proc_pidpath_audittoken(token: *mut AuditToken, buffer: *mut c_void, size: u32) -> c_int;
    fn csops_audittoken(
        pid: libc::pid_t,
        ops: u32,
        useraddr: *mut c_void,
        usersize: usize,
        token: *mut AuditToken,
    ) -> c_int;
    fn csops(pid: libc::pid_t, ops: u32, useraddr: *mut c_void, usersize: usize) -> c_int;
}

const CS_OPS_STATUS: u32 = 0;
const CS_OPS_IDENTITY: u32 = 11;
const CS_OPS_TEAMID: u32 = 14;
const CS_PLATFORM_BINARY: u32 = 0x0400_0000;

fn errno() -> i32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

/// One process, as found.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Process {
    pub pid: i32,
    pub ppid: i32,
    pub path: Option<String>,
    /// The kernel's short name, for a process whose path cannot be read.
    pub name: String,
    pub signing: Signing,
    /// Seconds since the epoch: with the pid, which process this was.
    pub started: u64,
    /// Lookups that failed, as `what: errno`, for diagnosis.
    pub errors: Vec<String>,
}

/// The process an audit token names.
pub fn by_token(token: &AuditToken) -> Process {
    let mut t = *token;
    let mut errors = Vec::new();
    let mut buf = vec![0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
    // SAFETY: a valid token and a buffer of the size given.
    let n = unsafe { proc_pidpath_audittoken(&mut t, buf.as_mut_ptr().cast(), buf.len() as u32) };
    let path = if n > 0 {
        Some(String::from_utf8_lossy(&buf[..n as usize]).into_owned())
    } else {
        errors.push(format!("path: {}", errno()));
        None
    };
    let pid = token.pid();
    let signing = signing(
        |ops, buf, len| {
            // SAFETY: as csops_audittoken documents; the buffer is `len` long.
            unsafe { csops_audittoken(pid, ops, buf, len, &mut t) }
        },
        &mut errors,
    );
    let mut p = by_pid_info(pid, &mut errors);
    p.path = path;
    p.signing = signing;
    p.errors = errors;
    p
}

/// The process `pid` is now: for walking up from a token's process to its
/// ancestors, which have no token of their own here.
pub fn by_pid(pid: i32) -> Process {
    let mut errors = Vec::new();
    let mut buf = vec![0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
    // SAFETY: a buffer of the size given.
    let n = unsafe { libc::proc_pidpath(pid, buf.as_mut_ptr().cast(), buf.len() as u32) };
    let path = if n > 0 {
        Some(String::from_utf8_lossy(&buf[..n as usize]).into_owned())
    } else {
        errors.push(format!("path: {}", errno()));
        None
    };
    let signing = signing(
        |ops, buf, len| {
            // SAFETY: as csops documents; the buffer is `len` long.
            unsafe { csops(pid, ops, buf, len) }
        },
        &mut errors,
    );
    let mut p = by_pid_info(pid, &mut errors);
    p.path = path;
    p.signing = signing;
    p.errors = errors;
    p
}

fn by_pid_info(pid: i32, errors: &mut Vec<String>) -> Process {
    // SAFETY: proc_bsdinfo is plain data.
    let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
    let size = size_of::<libc::proc_bsdinfo>() as c_int;
    // SAFETY: the buffer is a proc_bsdinfo, of the size given.
    let n = unsafe { libc::proc_pidinfo(pid, libc::PROC_PIDTBSDINFO, 0, (&raw mut info).cast(), size) };
    if n != size {
        errors.push(format!("bsdinfo: {}", errno()));
        return Process {
            pid,
            ..Process::default()
        };
    }
    let name = c_string(&info.pbi_name);
    let name = if name.is_empty() {
        c_string(&info.pbi_comm)
    } else {
        name
    };
    Process {
        pid,
        ppid: info.pbi_ppid as i32,
        name,
        started: info.pbi_start_tvsec,
        ..Process::default()
    }
}

fn c_string(chars: &[c_char]) -> String {
    let bytes: Vec<u8> = chars.iter().take_while(|&&c| c != 0).map(|&c| c as u8).collect();
    String::from_utf8_lossy(&bytes).into_owned()
}

fn signing(mut ops: impl FnMut(u32, *mut c_void, usize) -> c_int, errors: &mut Vec<String>) -> Signing {
    let mut status = 0u32;
    let platform = if ops(CS_OPS_STATUS, (&raw mut status).cast(), size_of::<u32>()) == 0 {
        status & CS_PLATFORM_BINARY != 0
    } else {
        errors.push(format!("cs status: {}", errno()));
        false
    };
    // Each answer is an 8-byte blob header, then the string with its NUL.
    let mut string = |op: u32, what: &str| {
        let mut buf = [0u8; 512];
        if ops(op, buf.as_mut_ptr().cast(), buf.len()) != 0 {
            let e = errno();
            // ENOENT: unsigned, or signed without a team.
            if e != libc::ENOENT {
                errors.push(format!("{what}: {e}"));
            }
            return None;
        }
        CStr::from_bytes_until_nul(&buf[8..])
            .ok()
            .map(|s| s.to_string_lossy().into_owned())
            .filter(|s| !s.is_empty())
    };
    let identifier = string(CS_OPS_IDENTITY, "cs identity");
    let team = string(CS_OPS_TEAMID, "cs team");
    Signing {
        identifier,
        team,
        platform,
    }
}

/// `pid`'s parent and start time (seconds since the epoch), which with the
/// pid tell one process from a later one given the same pid.
pub fn parent(pid: i32) -> Option<(i32, u64)> {
    let mut errors = Vec::new();
    let p = by_pid_info(pid, &mut errors);
    errors.is_empty().then_some((p.ppid, p.started))
}

/// `pid`'s ancestors, nearest first, up to but not including launchd.
pub fn ancestors(pid: i32, ppid: i32) -> Vec<Process> {
    let mut chain = Vec::new();
    let mut next = ppid;
    let mut seen = vec![pid];
    while next > 1 && !seen.contains(&next) && chain.len() < 32 {
        seen.push(next);
        let p = by_pid(next);
        next = p.ppid;
        chain.push(p);
    }
    chain
}

impl Process {
    /// What `identity::identify` needs.
    pub fn facts(&self) -> Facts {
        Facts {
            pid: self.pid,
            path: self.path.clone(),
            name: self.name.clone(),
            signing: self.signing.clone(),
        }
    }
}

/// This process's own code signature.
pub fn own_signing() -> Signing {
    by_pid(std::process::id() as i32).signing
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_itself_and_its_parents() {
        let me = by_pid(std::process::id() as i32);
        assert!(me.path.is_some(), "{:?}", me.errors);
        assert!(me.ppid > 0);
        let parents = ancestors(me.pid, me.ppid);
        assert!(!parents.is_empty());
        assert!(parents.iter().all(|p| p.pid > 1));
    }

    #[test]
    fn tokens_are_32_bytes() {
        assert!(AuditToken::from_bytes(&[0; 31]).is_none());
        let mut bytes = [0u8; 32];
        bytes[20..24].copy_from_slice(&1234u32.to_ne_bytes());
        bytes[28..32].copy_from_slice(&7u32.to_ne_bytes());
        let t = AuditToken::from_bytes(&bytes).unwrap();
        assert_eq!((t.pid(), t.pidversion()), (1234, 7));
    }
}
