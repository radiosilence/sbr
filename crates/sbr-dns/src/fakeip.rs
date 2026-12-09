//! FakeIP allocator: hands out addresses from the configured ranges and
//! remembers which domain each stands for, both ways. In memory; the
//! engine persists it through [`FakeIp::observe`] and [`FakeIp::restore`]
//! when the cache file's `store_fakeip` is on.
//!
//! Allocation follows sing-box: the first address handed out is
//! `network + 2`, addresses are used in order, and after the last one
//! below the broadcast address it wraps to `network + 2` again, evicting
//! whatever domain held the reused address. Unlike sing-box, a range is
//! used only up to `MAX_ENTRIES` addresses before wrapping: every allocation
//! holds its domain in memory, and a local app resolving unique names would
//! otherwise grow the table without bound (a /18 IPv6 range never wraps).

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, OnceLock, RwLock};

use ipnet::{Ipv4Net, Ipv6Net};

/// Addresses used per family before wrapping. Bounds the table to a few MB
/// even with 253-byte names, which matters under the iOS extension's limit.
const MAX_ENTRIES: u128 = if cfg!(any(target_os = "ios", target_os = "tvos")) {
    16 << 10
} else {
    64 << 10
};

pub struct FakeIp {
    v4: Option<Range>,
    v6: Option<Range>,
    state: RwLock<State>,
    observer: OnceLock<Box<Observer>>,
}

/// Called under the pool's lock, so events arrive in the order they
/// happened; it must not block.
type Observer = dyn Fn(Event<'_>) + Send + Sync;

pub enum Event<'a> {
    /// A new `addr -> domain` mapping, and the family's offset to resume from.
    Allocated { addr: IpAddr, domain: &'a str, next: u128 },
    /// Every mapping was dropped and the offsets reset.
    Reset,
}

#[derive(Clone, Copy)]
struct Range {
    /// network+2 .. broadcast-1, as integers.
    first: u128,
    last: u128,
    net: ipnet::IpNet,
}

#[derive(Default)]
struct State {
    by_addr: HashMap<IpAddr, Arc<str>>,
    by_domain4: HashMap<Arc<str>, Ipv4Addr>,
    by_domain6: HashMap<Arc<str>, Ipv6Addr>,
    /// Last handed out, as an offset from `first`.
    next4: u128,
    next6: u128,
}

impl State {
    /// Map `addr` to `domain`, unmapping whatever either held before (a
    /// wrapped-around address, or a domain restored twice), so the two maps
    /// stay inverse.
    fn insert(&mut self, addr: IpAddr, domain: Arc<str>) {
        if let Some(old) = self.by_addr.insert(addr, domain.clone()) {
            if addr.is_ipv6() {
                self.by_domain6.remove(&old);
            } else {
                self.by_domain4.remove(&old);
            }
        }
        let prev = match addr {
            IpAddr::V4(a) => self.by_domain4.insert(domain, a).map(IpAddr::V4),
            IpAddr::V6(a) => self.by_domain6.insert(domain, a).map(IpAddr::V6),
        };
        if let Some(prev) = prev.filter(|p| *p != addr) {
            self.by_addr.remove(&prev);
        }
    }
}

impl Range {
    fn v4(n: Ipv4Net) -> Self {
        let net = u32::from(n.network()) as u128;
        let bcast = u32::from(n.broadcast()) as u128;
        Self {
            first: net + 2,
            last: bcast - 1,
            net: n.into(),
        }
    }
    fn v6(n: Ipv6Net) -> Self {
        let net = u128::from(n.network());
        let bcast = u128::from(n.broadcast());
        Self {
            first: net + 2,
            last: bcast - 1,
            net: n.into(),
        }
    }
    fn size(&self) -> u128 {
        (self.last - self.first + 1).min(MAX_ENTRIES)
    }
}

impl FakeIp {
    pub fn new(v4: Option<Ipv4Net>, v6: Option<Ipv6Net>) -> Self {
        Self {
            v4: v4.map(Range::v4),
            v6: v6.map(Range::v6),
            state: RwLock::new(State::default()),
            observer: OnceLock::new(),
        }
    }

    /// The configured range for one family.
    pub fn range(&self, v6: bool) -> Option<ipnet::IpNet> {
        if v6 { self.v6 } else { self.v4 }.map(|r| r.net)
    }

    /// Watch allocations and resets, to persist them. Set once; later
    /// calls are ignored.
    pub fn observe(&self, f: impl Fn(Event<'_>) + Send + Sync + 'static) {
        let _ = self.observer.set(Box::new(f));
    }

    /// Drop every mapping and start the ranges again (`/cache/fakeip/flush`).
    pub fn reset(&self) {
        let mut s = self.state.write().unwrap();
        *s = State::default();
        if let Some(f) = self.observer.get() {
            f(Event::Reset);
        }
    }

    /// Load saved mappings and each family's next offset. Entries outside
    /// the ranges, or beyond the addresses this platform uses, are skipped,
    /// so a changed range starts afresh.
    pub fn restore(&self, entries: impl IntoIterator<Item = (IpAddr, Arc<str>)>, next4: u128, next6: u128) {
        let mut s = self.state.write().unwrap();
        for (addr, domain) in entries {
            let addr = addr.to_canonical();
            let range = match addr {
                IpAddr::V4(_) => self.v4,
                IpAddr::V6(_) => self.v6,
            };
            let n = match addr {
                IpAddr::V4(a) => u32::from(a) as u128,
                IpAddr::V6(a) => u128::from(a),
            };
            if !range.is_some_and(|r| n >= r.first && n - r.first < r.size()) {
                continue;
            }
            s.insert(addr, domain);
        }
        s.next4 = next4;
        s.next6 = next6;
    }

    pub fn has_v4(&self) -> bool {
        self.v4.is_some()
    }

    pub fn has_v6(&self) -> bool {
        self.v6.is_some()
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        self.v4.is_some_and(|r| r.net.contains(&ip)) || self.v6.is_some_and(|r| r.net.contains(&ip))
    }

    /// The domain behind a fake address.
    pub fn lookup(&self, ip: IpAddr) -> Option<Arc<str>> {
        self.state.read().unwrap().by_addr.get(&ip.to_canonical()).cloned()
    }

    /// The fake address for `domain` (lowercase, no trailing dot), allocating
    /// one if needed. `None` when the family has no range.
    pub fn allocate(&self, domain: &str, v6: bool) -> Option<IpAddr> {
        let range = if v6 { self.v6? } else { self.v4? };
        {
            let s = self.state.read().unwrap();
            let hit = if v6 {
                s.by_domain6.get(domain).map(|a| IpAddr::V6(*a))
            } else {
                s.by_domain4.get(domain).map(|a| IpAddr::V4(*a))
            };
            if hit.is_some() {
                return hit;
            }
        }
        let mut s = self.state.write().unwrap();
        // Raced with another allocation of the same domain?
        if let Some(a) = if v6 {
            s.by_domain6.get(domain).map(|a| IpAddr::V6(*a))
        } else {
            s.by_domain4.get(domain).map(|a| IpAddr::V4(*a))
        } {
            return Some(a);
        }
        let next = if v6 { &mut s.next6 } else { &mut s.next4 };
        let offset = *next % range.size();
        *next = offset + 1;
        let n = range.first + offset;
        let addr = if v6 {
            IpAddr::V6(Ipv6Addr::from(n))
        } else {
            IpAddr::V4(Ipv4Addr::from(n as u32))
        };
        let domain: Arc<str> = domain.into();
        s.insert(addr, domain.clone());
        if let Some(f) = self.observer.get() {
            let next = if v6 { s.next6 } else { s.next4 };
            f(Event::Allocated {
                addr,
                domain: &domain,
                next,
            });
        }
        Some(addr)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allocation_is_stable_and_bidirectional() {
        let f = FakeIp::new(
            Some("198.18.0.0/15".parse().unwrap()),
            Some("fc00::/18".parse().unwrap()),
        );
        let a = f.allocate("a.test", false).unwrap();
        assert_eq!(a, "198.18.0.2".parse::<IpAddr>().unwrap(), "first address is network+2");
        assert_eq!(f.allocate("a.test", false), Some(a), "same domain, same address");
        let b = f.allocate("b.test", false).unwrap();
        assert_eq!(b, "198.18.0.3".parse::<IpAddr>().unwrap());
        assert_eq!(f.lookup(a).as_deref(), Some("a.test"));
        let a6 = f.allocate("a.test", true).unwrap();
        assert_eq!(a6, "fc00::2".parse::<IpAddr>().unwrap());
        assert_eq!(f.lookup(a6).as_deref(), Some("a.test"));
        assert!(f.contains("198.19.255.255".parse().unwrap()));
        assert!(!f.contains("198.20.0.1".parse().unwrap()));
        assert!(f.contains("::ffff:198.18.0.9".parse().unwrap()), "v4-mapped counts");
        assert_eq!(f.lookup("198.18.0.99".parse().unwrap()), None);
    }

    #[test]
    fn wraparound_evicts_oldest() {
        // /29: network .0, broadcast .7, usable .2 ..= .6 (5 addresses).
        let f = FakeIp::new(Some("10.0.0.0/29".parse().unwrap()), None);
        let addrs: Vec<IpAddr> = (0..5).map(|i| f.allocate(&format!("d{i}"), false).unwrap()).collect();
        assert_eq!(addrs.first(), Some(&"10.0.0.2".parse().unwrap()));
        assert_eq!(addrs.last(), Some(&"10.0.0.6".parse().unwrap()));
        let wrapped = f.allocate("d5", false).unwrap();
        assert_eq!(wrapped, "10.0.0.2".parse::<IpAddr>().unwrap(), "wraps to network+2");
        assert_eq!(f.lookup(wrapped).as_deref(), Some("d5"));
        // d0 lost its address and gets a fresh one (evicting d1).
        assert_eq!(f.allocate("d0", false), Some("10.0.0.3".parse().unwrap()));
        assert_eq!(f.lookup("10.0.0.3".parse().unwrap()).as_deref(), Some("d0"));
        assert_eq!(f.allocate("d2", false), Some("10.0.0.4".parse().unwrap()), "untouched");
        assert_eq!(f.allocate("x", true), None, "no IPv6 range");
    }

    #[test]
    fn restore_resumes_where_saved() {
        let saved = Arc::new(RwLock::new(Vec::new()));
        let f = FakeIp::new(
            Some("10.0.0.0/29".parse().unwrap()),
            Some("fc00::/120".parse().unwrap()),
        );
        let log = saved.clone();
        f.observe(move |e| {
            if let Event::Allocated { addr, domain, next } = e {
                log.write().unwrap().push((addr, Arc::<str>::from(domain), next));
            }
        });
        f.allocate("a", false);
        f.allocate("b", false);
        f.allocate("c", true);
        let saved = saved.read().unwrap().clone();
        assert_eq!(saved.len(), 3);
        assert_eq!(saved[1].2, 2, "next offset after two v4 allocations");

        let g = FakeIp::new(
            Some("10.0.0.0/29".parse().unwrap()),
            Some("fc00::/120".parse().unwrap()),
        );
        let entries = saved
            .iter()
            .map(|(a, d, _)| (*a, d.clone()))
            .chain([("10.9.9.9".parse().unwrap(), "outside".into())]);
        g.restore(entries, saved[1].2, saved[2].2);
        assert_eq!(g.lookup("10.0.0.2".parse().unwrap()).as_deref(), Some("a"));
        assert_eq!(g.lookup("fc00::2".parse().unwrap()).as_deref(), Some("c"));
        assert_eq!(
            g.allocate("b", false),
            Some("10.0.0.3".parse().unwrap()),
            "kept its address"
        );
        assert_eq!(
            g.allocate("d", false),
            Some("10.0.0.4".parse().unwrap()),
            "resumes after b"
        );
        assert_eq!(g.lookup("10.9.9.9".parse().unwrap()), None);

        g.reset();
        assert_eq!(g.lookup("10.0.0.2".parse().unwrap()), None, "reset drops mappings");
        assert_eq!(
            g.allocate("e", false),
            Some("10.0.0.2".parse().unwrap()),
            "and the offset"
        );
    }

    #[test]
    fn restore_keeps_one_address_per_domain() {
        let f = FakeIp::new(Some("10.0.0.0/29".parse().unwrap()), None);
        f.restore(
            [
                ("10.0.0.2".parse().unwrap(), "d".into()),
                ("10.0.0.3".parse().unwrap(), "d".into()),
            ],
            2,
            0,
        );
        assert_eq!(f.allocate("d", false), Some("10.0.0.3".parse().unwrap()));
        assert_eq!(
            f.lookup("10.0.0.2".parse().unwrap()),
            None,
            "the older address is unmapped"
        );
    }
}
