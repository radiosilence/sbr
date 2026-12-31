//! What the server has sent to an outbound's streams and they have not read.
//!
//! russh returns a channel's receive window as its stream is read, so a
//! stalled stream stops only itself, but it keeps up to two windows by then:
//! the data in its queue and the data it was reading. russh has no limit
//! over all channels, and none of its windows can be changed or held back
//! for one channel. `Unread` counts these bytes over every connection of an
//! outbound. A connection whose next packet does not fit is not read until a
//! stream has read some of what it holds, or is dropped.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use russh::ChannelId;
use tokio::sync::Notify;

/// What one sing-mux session may hold (`mux/frames.rs`, `mux/h2mux.rs`).
pub const LIMIT: usize = if crate::MOBILE { 4 } else { 16 } * 1024 * 1024;

/// The connection's number and its channel.
pub type Key = (u64, ChannelId);

pub struct Unread {
    /// The part of the limit that only a stream holding nothing may take.
    /// Without it, streams that stalled would take all of the limit, and the
    /// connection that replaces theirs could not receive anything.
    reserve: usize,
    state: Mutex<State>,
    /// A stream read something or was dropped.
    freed: Notify,
}

struct State {
    free: usize,
    channels: HashMap<Key, Held>,
}

#[derive(Default)]
struct Held {
    /// Received less read. Below zero while the stream has read a packet
    /// that `received` has yet to count: russh queues it first.
    bytes: i64,
    /// What the channel has taken from `State::free`.
    charged: usize,
    confirmed: bool,
    dropped: bool,
}

impl State {
    /// Take what `key` holds beyond its charge from the free bytes. False
    /// when it does not fit.
    fn charge(&mut self, key: Key, reserve: usize) -> bool {
        let Some(held) = self.channels.get_mut(&key) else {
            return true;
        };
        let due = usize::try_from(held.bytes).unwrap_or(0).saturating_sub(held.charged);
        let keep = if held.charged == 0 { 0 } else { reserve };
        if due > 0 && self.free < due + keep {
            return false;
        }
        self.free -= due;
        held.charged += due;
        true
    }
}

impl Unread {
    pub fn new(limit: usize) -> Self {
        Self {
            reserve: limit / 4,
            state: Mutex::new(State {
                free: limit,
                channels: HashMap::new(),
            }),
            freed: Notify::new(),
        }
    }

    /// The session's report of a new channel, before any data on it. The
    /// stream may have been built by then, and even dropped.
    pub fn confirmed(&self, key: Key) {
        let mut st = self.state.lock().unwrap();
        let held = st.channels.entry(key).or_default();
        held.confirmed = true;
        if held.dropped {
            st.channels.remove(&key);
        }
    }

    /// Count `len` bytes that russh has queued for `key`, waiting until they
    /// fit. The session reads nothing meanwhile. Data for a stream that was
    /// dropped is not kept, so it is not counted.
    pub async fn received(&self, key: Key, len: usize) {
        if let Some(held) = self.state.lock().unwrap().channels.get_mut(&key) {
            held.bytes += len as i64;
        }
        loop {
            // Before the check: it is woken by anything freed from here on.
            let freed = self.freed.notified();
            if self.state.lock().unwrap().charge(key, self.reserve) {
                return;
            }
            freed.await;
        }
    }

    pub fn claim(self: &Arc<Self>, key: Key) -> Claim {
        self.state.lock().unwrap().channels.entry(key).or_default();
        Claim {
            unread: self.clone(),
            key,
        }
    }

    #[cfg(test)]
    pub fn free(&self) -> usize {
        self.state.lock().unwrap().free
    }
}

/// A stream's share of `Unread`, given back when it is dropped.
pub struct Claim {
    unread: Arc<Unread>,
    key: Key,
}

impl Claim {
    /// The stream has let go of `len` bytes.
    pub fn read(&self, len: usize) {
        let mut st = self.unread.state.lock().unwrap();
        let st = &mut *st;
        if let Some(held) = st.channels.get_mut(&self.key) {
            held.bytes -= len as i64;
            let left = usize::try_from(held.bytes).unwrap_or(0).min(held.charged);
            st.free += held.charged - left;
            held.charged = left;
        }
        self.unread.freed.notify_waiters();
    }
}

impl Drop for Claim {
    fn drop(&mut self) {
        let mut st = self.unread.state.lock().unwrap();
        let st = &mut *st;
        if let Some(held) = st.channels.get_mut(&self.key) {
            st.free += std::mem::take(&mut held.charged);
            held.dropped = true;
            if held.confirmed {
                st.channels.remove(&self.key);
            }
        }
        self.unread.freed.notify_waiters();
    }
}
