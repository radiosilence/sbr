//! XPC between the app and the content filter, on the system extension's
//! Mach service (`NEMachServiceName`, which NetworkExtension registers and
//! whose name sits under the app group, so the sandboxed app may look it
//! up). One request, one reply, each a JSON body as the dictionary's `body`.
//!
//! Each side checks the other's code signature: the extension runs as root
//! and changes what the Mac may reach, so it answers only sbr's app and
//! `sbrctl`, signed by the same team; they talk only to sbr's extension.

use std::ffi::{CString, c_char, c_int, c_void};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use block2::{Block, RcBlock};

type Object = *mut c_void;
type Handler = dyn Fn(&[u8]) -> Vec<u8> + Send + Sync;

const LISTENER: u64 = 1 << 0;
const BODY: &std::ffi::CStr = c"body";

unsafe extern "C" {
    fn xpc_connection_create_mach_service(name: *const c_char, targetq: *mut c_void, flags: u64) -> Object;
    fn xpc_connection_set_event_handler(connection: Object, handler: &Block<dyn Fn(Object)>);
    fn xpc_connection_resume(connection: Object);
    fn xpc_connection_cancel(connection: Object);
    fn xpc_connection_send_message(connection: Object, message: Object);
    fn xpc_connection_send_message_with_reply(
        connection: Object,
        message: Object,
        replyq: *mut c_void,
        handler: &Block<dyn Fn(Object)>,
    );
    fn xpc_connection_set_peer_code_signing_requirement(connection: Object, requirement: *const c_char) -> c_int;
    fn xpc_dictionary_create(keys: *const *const c_char, values: *const Object, count: usize) -> Object;
    fn xpc_dictionary_create_reply(original: Object) -> Object;
    fn xpc_dictionary_get_remote_connection(dictionary: Object) -> Object;
    fn xpc_dictionary_set_data(dictionary: Object, key: *const c_char, bytes: *const c_void, length: usize);
    fn xpc_dictionary_get_data(dictionary: Object, key: *const c_char, length: *mut usize) -> *const c_void;
    fn xpc_get_type(object: Object) -> *const c_void;
    fn xpc_copy_description(object: Object) -> *mut c_char;
    fn xpc_retain(object: Object) -> Object;
    fn xpc_release(object: Object);
    static _xpc_type_connection: u8;
    static _xpc_type_dictionary: u8;
    static _xpc_error_connection_invalid: u8;
    static _xpc_error_connection_interrupted: u8;
    static _xpc_error_peer_code_signing_requirement: u8;
}

fn is_connection(o: Object) -> bool {
    // SAFETY: a valid XPC object, and the address of a type constant.
    unsafe { xpc_get_type(o) == (&raw const _xpc_type_connection).cast() }
}

fn is_dictionary(o: Object) -> bool {
    // SAFETY: as above.
    unsafe { xpc_get_type(o) == (&raw const _xpc_type_dictionary).cast() }
}

/// What XPC says an object is, for logging an error event.
fn describe(o: Object) -> String {
    // SAFETY: a valid XPC object; the copy is ours to free.
    let text = unsafe { xpc_copy_description(o) };
    if text.is_null() {
        return "unknown error".into();
    }
    // SAFETY: a NUL-terminated string from XPC, freed once read.
    let s = unsafe { std::ffi::CStr::from_ptr(text) }.to_string_lossy().into_owned();
    unsafe { libc::free(text.cast()) };
    s
}

fn is_invalid(o: Object) -> bool {
    // SAFETY: comparing with the address of the error constant.
    std::ptr::eq(o.cast_const(), (&raw const _xpc_error_connection_invalid).cast())
}

fn body(message: Object) -> Vec<u8> {
    let mut len = 0usize;
    // SAFETY: a dictionary; the bytes live as long as it does, and are
    // copied before it can go.
    let ptr = unsafe { xpc_dictionary_get_data(message, BODY.as_ptr(), &mut len) };
    if ptr.is_null() {
        return Vec::new();
    }
    // SAFETY: `len` bytes at `ptr`, as XPC answered.
    unsafe { std::slice::from_raw_parts(ptr.cast::<u8>(), len) }.to_vec()
}

fn set_body(message: Object, bytes: &[u8]) {
    // SAFETY: a dictionary, and `bytes`, which XPC copies.
    unsafe { xpc_dictionary_set_data(message, BODY.as_ptr(), bytes.as_ptr().cast(), bytes.len()) };
}

/// A code-signing requirement: signed by Apple's chain for `team`, with
/// one of `identifiers` as its signing identifier.
pub fn requirement(team: &str, identifiers: &[&str]) -> String {
    let ids: Vec<String> = identifiers.iter().map(|i| format!(r#"identifier "{i}""#)).collect();
    format!(
        r#"anchor apple generic and certificate leaf[subject.OU] = "{team}" and ({})"#,
        ids.join(" or ")
    )
}

/// The listening service; it lives as long as the process.
pub struct Listener(#[allow(dead_code)] usize);

/// Answers each request on `service` from a peer meeting `peer_requirement`
/// with `handle(body)`. Peers that do not meet it are cut off. The service
/// is checked in with launchd after this returns; `failed` hears if the
/// listener becomes invalid, as when launchd refuses a name another job
/// still holds. Other errors (termination imminent) do not end it.
pub fn listen(
    service: &str,
    peer_requirement: &str,
    handle: impl Fn(&[u8]) -> Vec<u8> + Send + Sync + 'static,
    failed: impl Fn(String) + Send + Sync + 'static,
) -> Result<Listener, String> {
    let name = CString::new(service).map_err(|e| e.to_string())?;
    let required = CString::new(peer_requirement).map_err(|e| e.to_string())?;
    // SAFETY: a valid name; the default target queue.
    let listener = unsafe { xpc_connection_create_mach_service(name.as_ptr(), std::ptr::null_mut(), LISTENER) };
    if listener.is_null() {
        return Err(format!("cannot listen on {service}"));
    }
    let handle: Arc<Handler> = Arc::new(handle);
    let on_peer = RcBlock::new(move |peer: Object| {
        if is_invalid(peer) {
            failed(describe(peer));
            return;
        }
        if !is_connection(peer) {
            return;
        }
        // SAFETY: a new peer connection, not yet resumed.
        if unsafe { xpc_connection_set_peer_code_signing_requirement(peer, required.as_ptr()) } != 0 {
            unsafe { xpc_connection_cancel(peer) };
            return;
        }
        // Kept until the connection ends.
        // SAFETY: a valid connection.
        let peer = unsafe { xpc_retain(peer) } as usize;
        let handle = handle.clone();
        let on_message = RcBlock::new(move |message: Object| {
            if is_invalid(message) {
                // SAFETY: the reference taken above, released once.
                unsafe { xpc_release(peer as Object) };
                return;
            }
            if !is_dictionary(message) {
                return;
            }
            let answer = handle(&body(message));
            // SAFETY: a message received on this connection.
            let reply = unsafe { xpc_dictionary_create_reply(message) };
            if reply.is_null() {
                return;
            }
            set_body(reply, &answer);
            // SAFETY: the message's connection and a reply made for it.
            unsafe {
                xpc_connection_send_message(xpc_dictionary_get_remote_connection(message), reply);
                xpc_release(reply);
            }
        });
        // SAFETY: XPC copies the handler.
        unsafe {
            xpc_connection_set_event_handler(peer as Object, &on_message);
            xpc_connection_resume(peer as Object);
        }
    });
    // SAFETY: XPC copies the handler; the listener is never released.
    unsafe {
        xpc_connection_set_event_handler(listener, &on_peer);
        xpc_connection_resume(listener);
    }
    Ok(Listener(listener as usize))
}

/// A connection to the service, made on first use and again after the
/// service went away. It may be given several names for the service, tried
/// in turn: the extension's name changes with each build, and the one the
/// app ships may not be the one running yet. The last name that answered is
/// tried first.
pub struct Client {
    inner: Arc<Inner>,
}

struct Inner {
    services: Vec<CString>,
    requirement: CString,
    /// Which of `services` to try first.
    active: AtomicUsize,
    connection: Mutex<Option<(usize, usize, Arc<AtomicBool>)>>,
}

type Done = Box<dyn FnOnce(Result<Vec<u8>, String>) + Send>;

/// Why a request had no reply.
enum Failure {
    /// No such service, or it went away: worth trying the next name.
    Missing,
    /// The extension quit or restarted while answering.
    Interrupted,
    /// The service's code signature is not the one required.
    Signature,
    Other(String),
}

fn failure(reply: Object) -> Failure {
    let is = |error: *const u8| std::ptr::eq(reply.cast_const(), error.cast());
    // Addresses of XPC's error constants, compared, not read.
    if is(&raw const _xpc_error_connection_invalid) {
        Failure::Missing
    } else if is(&raw const _xpc_error_connection_interrupted) {
        Failure::Interrupted
    } else if is(&raw const _xpc_error_peer_code_signing_requirement) {
        Failure::Signature
    } else {
        Failure::Other(describe(reply))
    }
}

impl Client {
    pub fn new(services: &[&str], requirement: &str) -> Result<Client, String> {
        if services.is_empty() {
            return Err("no service to reach".into());
        }
        let services = services
            .iter()
            .map(|s| CString::new(*s).map_err(|e| e.to_string()))
            .collect::<Result<_, _>>()?;
        Ok(Client {
            inner: Arc::new(Inner {
                services,
                requirement: CString::new(requirement).map_err(|e| e.to_string())?,
                active: AtomicUsize::new(0),
                connection: Mutex::new(None),
            }),
        })
    }

    /// Sends `body`; `done` gets the reply's, or why there is none.
    pub fn request(&self, body: &[u8], done: impl FnOnce(Result<Vec<u8>, String>) + Send + 'static) {
        let first = self.inner.active.load(Ordering::SeqCst);
        Inner::send(self.inner.clone(), body.to_vec(), Box::new(done), first, 0);
    }
}

impl Inner {
    fn name(&self, index: usize) -> String {
        self.services[index].to_string_lossy().into_owned()
    }

    /// The connection to `services[index]`, made again if it went away or
    /// another name was in use.
    fn connection(&self, index: usize) -> (usize, Arc<AtomicBool>) {
        let mut slot = self.connection.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((c, at, invalid)) = slot.as_ref() {
            if *at == index && !invalid.load(Ordering::SeqCst) {
                return (*c, invalid.clone());
            }
            // SAFETY: the connection made below, cancelled and released once.
            unsafe {
                xpc_connection_cancel(*c as Object);
                xpc_release(*c as Object);
            }
        }
        // SAFETY: a valid name. No flags, as Apple's SimpleFirewall sample
        // reaches its system extension's service.
        let c = unsafe { xpc_connection_create_mach_service(self.services[index].as_ptr(), std::ptr::null_mut(), 0) };
        // SAFETY: a new connection, not yet resumed.
        unsafe { xpc_connection_set_peer_code_signing_requirement(c, self.requirement.as_ptr()) };
        let invalid = Arc::new(AtomicBool::new(false));
        let flag = invalid.clone();
        let on_event = RcBlock::new(move |event: Object| {
            if is_invalid(event) {
                flag.store(true, Ordering::SeqCst);
            }
        });
        // SAFETY: XPC copies the handler.
        unsafe {
            xpc_connection_set_event_handler(c, &on_event);
            xpc_connection_resume(c);
        }
        *slot = Some((c as usize, index, invalid.clone()));
        (c as usize, invalid)
    }

    /// Sends `body` to `services[index]`, the `tried`th name tried; a name
    /// with no service passes it to the next until each has been tried.
    fn send(this: Arc<Inner>, body: Vec<u8>, done: Done, index: usize, tried: usize) {
        let (c, invalid) = this.connection(index);
        let done = Mutex::new(Some(done));
        let message_body = body.clone();
        let inner = this.clone();
        let on_reply = RcBlock::new(move |reply: Object| {
            let Some(done) = done.lock().unwrap_or_else(|e| e.into_inner()).take() else {
                return;
            };
            if is_dictionary(reply) {
                inner.active.store(index, Ordering::SeqCst);
                return done(Ok(self::body(reply)));
            }
            let service = inner.name(index);
            let error = match failure(reply) {
                Failure::Missing => {
                    invalid.store(true, Ordering::SeqCst);
                    let n = inner.services.len();
                    if tried + 1 < n {
                        let next = (index + 1) % n;
                        return Inner::send(inner.clone(), body.clone(), done, next, tried + 1);
                    }
                    let names: Vec<String> = (0..n).map(|i| inner.name(i)).collect();
                    format!(
                        "no sbr extension answers on {}: the extension is not running, it refused this \
                         program's signature, or the filter in use belongs to another build of sbr, which \
                         this app cannot reach until macOS finishes activating this one or the Mac restarts",
                        names.join(" or ")
                    )
                }
                Failure::Interrupted => {
                    format!("the extension on {service} quit or restarted before it answered; try again")
                }
                Failure::Signature => format!(
                    "the process on {service} is not sbr's extension signed by this app's team, or this app \
                     is signed differently from its extension"
                ),
                Failure::Other(e) => format!("the extension on {service} did not answer: {e}"),
            };
            done(Err(error));
        });
        // SAFETY: an empty dictionary, filled, sent and released; XPC copies
        // the reply handler.
        unsafe {
            let message = xpc_dictionary_create(std::ptr::null(), std::ptr::null(), 0);
            set_body(message, &message_body);
            xpc_connection_send_message_with_reply(c as Object, message, std::ptr::null_mut(), &on_reply);
            xpc_release(message);
        }
    }
}

// SAFETY: XPC connections may be used from any thread; the slot is behind
// a mutex.
unsafe impl Send for Client {}
unsafe impl Sync for Client {}
unsafe impl Send for Inner {}
unsafe impl Sync for Inner {}

#[cfg(test)]
mod tests {
    #[test]
    fn requirements_pin_the_team_and_name_each_identifier() {
        assert_eq!(
            super::requirement("T", &["a", "b"]),
            r#"anchor apple generic and certificate leaf[subject.OU] = "T" and (identifier "a" or identifier "b")"#
        );
    }
}
