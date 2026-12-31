//! How much of the caller's stack the calls of the C ABI use.
//!
//! The calls of each test run in a thread of its own. Just before one, the
//! stack below is written with a pattern; just after it, the lowest byte that changed says
//! how deep the call went, whatever it called: this library, OpenSSL or the
//! system. `docs/evaluating/stack.md` has the table this file prints:
//!
//! ```text
//! cargo test --release -p kmipkit-ffi --test stack -- --nocapture --test-threads=1
//! ```
//!
//! No call may use more than three quarters of what `src/stack.rs` makes
//! ready for it on Windows; CI holds the release build and the debug one to
//! that, on every system.

#![cfg(all(feature = "async", target_pointer_width = "64"))]

#[path = "../../kmipkit/tests/certificates/mod.rs"]
mod certificates;
#[path = "../../kmipkit/tests/fake/mod.rs"]
mod fake;
#[path = "../../kmipkit/tests/servers/mod.rs"]
mod servers;

use std::ffi::{CStr, CString, c_char, c_void};
use std::mem::MaybeUninit;
use std::ptr::{null, null_mut};
use std::sync::mpsc;
use std::sync::{Mutex, MutexGuard};
use std::thread;

use certificates::Certificates;
use kmipkit::protocol::objects::{KeyBlock, ManagedObject};
use kmipkit::protocol::operations::PutRequest;
use kmipkit::spec::{CryptographicAlgorithm, PutFunction};
use kmipkit::{Client, Version, codec, ttlv};
use kmipkit_c::aio::*;
use kmipkit_c::attributes::*;
use kmipkit_c::client::*;
use kmipkit_c::convert::kmip_id;
use kmipkit_c::detect::*;
use kmipkit_c::generated::create::*;
use kmipkit_c::generated::get::*;
use kmipkit_c::generated::locate::*;
use kmipkit_c::generated::put::kmip_put_request;
use kmipkit_c::generated::register::*;
use kmipkit_c::item::*;
use kmipkit_c::logs::*;
use kmipkit_c::memory::*;
use kmipkit_c::operations::*;
use kmipkit_c::serve::*;
use kmipkit_c::shortcuts::kmip_create_request_set_aes_key;
use kmipkit_c::stack::READY;
use kmipkit_c::status::*;
use kmipkit_c::structures::{kmip_item_key_block, kmip_item_symmetric_key};

/// How much stack is painted: no call may reach the end of it.
const PAINTED: usize = 1 << 20;
const PATTERN: u64 = 0x5AFE_57AC_5AFE_57AC;
/// Left alone below the frame that paints: its own calls use it.
const OWN: usize = 4096;

/// Makes the thread have the stack that is painted: a system that gives it
/// page by page gives it here.
#[inline(never)]
fn have() {
    let mut pages = MaybeUninit::<[u8; PAINTED + 65536]>::uninit();
    std::hint::black_box(pages.as_mut_ptr());
}

#[inline(never)]
fn paint(base: usize) {
    for at in ((base - PAINTED)..(base - OWN)).step_by(8) {
        // SAFETY: the thread has this stack (`have`) and nothing is in it.
        unsafe { (at as *mut u64).write_volatile(PATTERN) };
    }
}

/// How many bytes below `base` something wrote.
#[inline(never)]
fn depth(base: usize) -> usize {
    ((base - PAINTED)..(base - OWN))
        .step_by(8)
        // SAFETY: as in `paint`.
        .find(|at| unsafe { (*at as *const u64).read_volatile() } != PATTERN)
        .map_or(OWN, |at| base - at)
}

/// Somewhere in the frame of the caller of this, to measure from.
macro_rules! here {
    () => {{
        let mark = 0u64;
        (std::hint::black_box(&raw const mark) as usize) & !15
    }};
}

/// The measures of a test, printed as rows of a table.
#[derive(Default)]
struct Measures(Vec<(String, usize)>);

impl Measures {
    #[inline(never)]
    fn add<T>(&mut self, name: &str, call: impl FnOnce() -> T) -> T {
        let base = here!();
        have();
        paint(base);
        let result = call();
        self.0.push((name.to_string(), depth(base)));
        result
    }
}

/// The most a call may use: what is left is for the code of the program
/// that calls, and for a system or an OpenSSL that takes more than these.
const LIMIT: usize = READY / 4 * 3;

/// Runs `work` in a thread with stack enough to paint, prints what it
/// measured and holds it to the limit.
fn measured(work: impl FnOnce(&mut Measures) + Send + 'static) {
    let measures = thread::Builder::new()
        .stack_size(PAINTED * 4)
        .spawn(move || {
            let mut measures = Measures::default();
            work(&mut measures);
            measures.0
        })
        .unwrap()
        .join()
        .unwrap();
    for (name, used) in &measures {
        println!("| {name} | {:.1} |", *used as f64 / 1024.0);
    }
    for (name, used) in measures {
        assert!(
            used <= LIMIT,
            "{name} uses {used} bytes of stack, more than {LIMIT}"
        );
    }
}

/// The logs are one setting of the process: the tests that use the network
/// run one at a time.
fn alone() -> MutexGuard<'static, ()> {
    static ONE: Mutex<()> = Mutex::new(());
    ONE.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// A structure of the header as its `_INIT` macro leaves it.
fn init<T>() -> T {
    // SAFETY: the structures of the header are integers, booleans and
    // pointers, valid when zero, and the first field is the size.
    unsafe {
        let mut structure = MaybeUninit::<T>::zeroed();
        structure.as_mut_ptr().cast::<usize>().write(size_of::<T>());
        structure.assume_init()
    }
}

#[track_caller]
fn ok(status: kmip_status, error: *mut kmip_error) {
    if status != KMIP_STATUS_OK {
        // SAFETY: null or an error the library gave.
        let message = unsafe { kmip_error_message(error) };
        assert!(!message.is_null(), "status {status:?}");
        // SAFETY: text of the error.
        panic!("{:?}", unsafe { CStr::from_ptr(message) });
    }
}

fn bytes(bytes: &[u8]) -> kmip_bytes {
    kmip_bytes {
        data: bytes.as_ptr(),
        len: bytes.len(),
    }
}

/// What a connection is made with, alive while its options are used.
struct Ground {
    host: CString,
    name: CString,
    ca: Vec<u8>,
    certificate: Vec<u8>,
    key: Vec<u8>,
}

impl Ground {
    fn new(certificates: &Certificates) -> Ground {
        Ground {
            host: CString::new("127.0.0.1").unwrap(),
            name: CString::new("localhost").unwrap(),
            ca: certificates.authority.certificate_pem(),
            certificate: certificates.client_pem(),
            key: certificates.client.key_pem(),
        }
    }

    fn options(&self, port: u16) -> kmip_options {
        let mut options: kmip_options = init();
        options.host = self.host.as_ptr();
        options.server_name = self.name.as_ptr();
        options.port = port;
        options.ca_pem = bytes(&self.ca);
        options.certificate_pem = bytes(&self.certificate);
        options.key_pem = bytes(&self.key);
        options
    }
}

// SAFETY, for every call of the library in this file: the pointers are what
// the header asks for and live for the call; what it gives is freed once.

fn connect(options: &kmip_options) -> *mut kmip_client {
    let (mut client, mut error) = (null_mut(), null_mut());
    let status = unsafe { kmip_connect(options, &mut client, &mut error) };
    ok(status, error);
    client
}

/// `kmip_send` and the release of its answer.
fn send<Rq, Rs>(client: *mut kmip_client, operation: u32, request: &Rq, read: impl FnOnce(&Rs)) {
    let mut response: Rs = init();
    let mut error = null_mut();
    unsafe {
        let status = kmip_send(
            client,
            operation,
            (&raw const *request).cast(),
            (&raw mut response).cast(),
            &mut error,
        );
        ok(status, error);
        read(&response);
        kmip_response_free((&raw mut response).cast());
    }
}

const CREATE: u32 = 0x01;
const REGISTER: u32 = 0x03;
const LOCATE: u32 = 0x08;
const GET: u32 = 0x0A;

fn create(client: *mut kmip_client) -> CString {
    let mut id = None;
    unsafe {
        let attributes = kmip_attributes_new();
        let mut request: kmip_create_request = init();
        let mut error = null_mut();
        let status = kmip_create_request_set_aes_key(&mut request, attributes, 256, 1, &mut error);
        ok(status, error);
        send(
            client,
            CREATE,
            &request,
            |response: &kmip_create_response| {
                id = Some(CStr::from_ptr(response.unique_identifier.text).to_owned());
            },
        );
        kmip_attributes_free(attributes);
    }
    id.unwrap()
}

fn get_request(id: &CStr) -> kmip_get_request {
    let mut request: kmip_get_request = init();
    request.unique_identifier = kmip_id {
        text: id.as_ptr(),
        kind: 0,
        number: 0,
    };
    request
}

fn get(client: *mut kmip_client, id: &CStr) {
    send(client, GET, &get_request(id), |_: &kmip_get_response| ());
}

fn locate(client: *mut kmip_client) -> usize {
    let request: kmip_locate_request = init();
    let mut found = 0;
    send(
        client,
        LOCATE,
        &request,
        |response: &kmip_locate_response| {
            found = response.unique_identifiers.count;
        },
    );
    found
}

/// The calls of a client against a server with `certificates`.
fn ordinary(measures: &mut Measures, certificates: &Certificates, kind: &str) {
    let ground = Ground::new(certificates);
    let server = servers::serve(certificates, 0);
    let (https, _) = servers::serve_https(certificates, servers::Reply::KeepAlive);
    let options = ground.options(server.port);
    let client = measures.add(&format!("Connect, {kind}"), || connect(&options));
    let id = measures.add("Create", || create(client));
    measures.add("Get", || get(client, &id));
    for _ in 0..300 {
        create(client);
    }
    let found = measures.add("Locate, 301 found", || locate(client));
    assert_eq!(found, 301);
    measures.add("Close", || unsafe { kmip_client_free(client) });
    let mut over = ground.options(https);
    over.https = true;
    over.encoding = KMIP_ENCODING_JSON;
    let client = measures.add(&format!("Connect over HTTPS, JSON, {kind}"), || {
        connect(&over)
    });
    measures.add("Create over HTTPS, JSON", || create(client));
    unsafe { kmip_client_free(client) };
}

#[test]
fn ordinary_calls() {
    let _alone = alone();
    measured(|measures| {
        ordinary(measures, &Certificates::new(), "EC keys");
        let rsa = Certificates::rsa_chain();
        ordinary(measures, &rsa, "RSA keys and a chain of 3");
    });
}

#[test]
fn calls_that_fail() {
    let _alone = alone();
    measured(|measures| {
        let certificates = Certificates::new();
        let ground = Ground::new(&certificates);
        let refused = |options: &kmip_options| unsafe {
            let (mut client, mut error) = (null_mut(), null_mut());
            let status = kmip_connect(options, &mut client, &mut error);
            assert_ne!(status, KMIP_STATUS_OK);
            kmip_error_free(error);
        };
        measures.add("Connect, nobody listens", || refused(&ground.options(1)));
        let mut unknown = ground.options(5696);
        let name = CString::new("no-such-host.invalid").unwrap();
        unknown.host = name.as_ptr();
        measures.add("Connect, no such host", || refused(&unknown));
        let server = servers::serve(&Certificates::new(), 0);
        let other = ground.options(server.port);
        measures.add("Connect, a certificate not trusted", || refused(&other));
    });
}

#[test]
fn pool_profiles_and_logs() {
    unsafe extern "C" fn event(_: *mut c_void, _: *const kmip_event) {}
    unsafe extern "C" fn line(_: *mut c_void, _: u32, _: *const c_char, _: *const c_char) {}

    let _alone = alone();
    measured(|measures| unsafe {
        let certificates = Certificates::rsa_chain();
        let ground = Ground::new(&certificates);
        let server = servers::serve(&certificates, 0);
        let options = ground.options(server.port);
        let mut error = null_mut();
        let mut pool = null_mut();
        let status = measures.add("Pool", || kmip_pool_new(&options, 2, &mut pool, &mut error));
        ok(status, error);
        let mut client = null_mut();
        let status = measures.add("Client of the pool", || {
            kmip_pool_acquire(pool, &mut client, &mut error)
        });
        ok(status, error);
        let id = create(client);
        let mut detected = null_mut();
        let status = measures.add("Detect the profile", || {
            kmip_profile_detect(client, &mut detected, &mut error)
        });
        ok(status, error);
        kmip_detected_free(detected);

        let key = [7u8; 32];
        let block = kmip_item_key_block(0x01, key.as_ptr(), key.len(), 0x03, 256);
        let object = kmip_item_symmetric_key(block);
        let attributes = kmip_attributes_new();
        let mut request: kmip_register_request = init();
        request.object_type = 0x02;
        request.object = object;
        request.attributes = attributes;
        measures.add("Register", || {
            send(client, REGISTER, &request, |_: &kmip_register_response| ());
        });
        kmip_attributes_free(attributes);
        kmip_item_free(object);
        kmip_client_free(client);
        kmip_pool_free(pool);

        let text = include_str!("../../kmipkit/tests/profile-files/example-kms.yaml");
        let text = CString::new(text).unwrap();
        let mut profile = null();
        let status = measures.add("Load a profile", || {
            kmip_profile_load_text(text.as_ptr(), null(), &mut profile, &mut error)
        });
        ok(status, error);

        ok(
            kmip_log_set(KMIP_LOG_TRACE, Some(line), null_mut()),
            null_mut(),
        );
        let mut told = options;
        told.trace = Some(event);
        let client = measures.add("Connect, trace and logs at trace", || connect(&told));
        measures.add("Get, trace and logs at trace", || get(client, &id));
        measures.add("Locate, trace and logs at trace", || locate(client));
        kmip_client_free(client);
        ok(kmip_log_set(KMIP_LOG_OFF, None, null_mut()), null_mut());
    });
}

/// What the completion functions are given: whether to paint the stack
/// below or to read it, and where to say what they did.
struct OnThePool {
    paint: bool,
    base: usize,
    done: mpsc::Sender<usize>,
}

unsafe extern "C" fn answered(
    user: *mut c_void,
    status: kmip_status,
    response: *const c_void,
    _: *const kmip_error,
) {
    unsafe {
        assert_eq!(status, KMIP_STATUS_OK);
        assert!(!response.is_null());
        let pool = user.cast::<OnThePool>();
        if (*pool).paint {
            let base = here!();
            have();
            paint(base);
            (*pool).paint = false;
            (*pool).base = base;
        }
        (*pool).done.send(depth((*pool).base)).unwrap();
    }
}

#[test]
fn without_waiting() {
    let _alone = alone();
    measured(|measures| unsafe {
        let certificates = Certificates::rsa_chain();
        let ground = Ground::new(&certificates);
        let server = servers::serve(&certificates, 0);
        let options = ground.options(server.port);
        let client = connect(&options);
        let id = create(client);
        kmip_client_free(client);
        let (mut pool, mut error) = (null_mut(), null_mut());
        let status = measures.add("Async pool", || {
            kmip_async_pool_new(&options, 2, null(), &mut pool, &mut error)
        });
        ok(status, error);
        let (done, answers) = mpsc::channel();
        let mut state = OnThePool {
            paint: true,
            base: 0,
            done,
        };
        let user = (&raw mut state).cast();
        let request = get_request(&id);
        let mut send = || {
            kmip_async_send(
                pool,
                GET,
                (&raw const request).cast(),
                Some(answered),
                user,
                &mut error,
            )
        };
        ok(send(), null_mut());
        answers.recv().unwrap();
        // Two at once: the second connects.
        let status = measures.add("Send without waiting", &mut send);
        ok(status, null_mut());
        ok(send(), null_mut());
        let below = answers.recv().unwrap().max(answers.recv().unwrap());
        measures
            .0
            .push(("Connect and Get on the thread of the pool".into(), below));
        kmip_async_pool_free(pool);
    });
}

#[test]
fn listener() {
    unsafe extern "C" fn put(
        _: *mut c_void,
        _: *const kmip_put_request,
        _: *mut kmip_refusal,
    ) -> u32 {
        0
    }

    let _alone = alone();
    measured(|measures| unsafe {
        let certificates = Certificates::rsa_chain();
        let between = certificates.intermediate.as_ref().unwrap();
        let address = CString::new("127.0.0.1:0").unwrap();
        let mut certificate = certificates.server.certificate_pem();
        certificate.extend(between.certificate_pem());
        let key = certificates.server.key_pem();
        let ca = certificates.authority.certificate_pem();
        let mut options: kmip_listener_options = init();
        options.address = address.as_ptr();
        options.certificate_pem = bytes(&certificate);
        options.key_pem = bytes(&key);
        options.ca_pem = bytes(&ca);
        let (mut listener, mut error) = (null_mut(), null_mut());
        let status = measures.add("Listener", || {
            kmip_listener_bind(&options, &mut listener, &mut error)
        });
        ok(status, error);
        let port = kmip_listener_port(listener);
        let config = certificates.config();
        let server = thread::spawn(move || {
            let mut server = Client::builder("localhost")
                .port(port)
                .tls(config)
                .version(Version::V2_1)
                .connect()
                .unwrap();
            let key = KeyBlock::raw(vec![7; 32], CryptographicAlgorithm::Aes, 256);
            server
                .send(&PutRequest {
                    unique_identifier: "key-1".into(),
                    put_function: PutFunction::New.into(),
                    replaced_unique_identifier: None,
                    object: ManagedObject::SymmetricKey(key),
                    attributes: None,
                })
                .unwrap();
        });
        let mut connection = null_mut();
        let status = measures.add("Accept a server, RSA keys and a chain of 3", || {
            kmip_listener_accept(listener, &mut connection, &mut error)
        });
        ok(status, error);
        let mut handler: kmip_handler = init();
        handler.on_put = Some(put);
        let mut how = 0;
        let status = measures.add("Serve its requests", || {
            kmip_connection_serve(connection, &handler, &mut how, &mut error)
        });
        ok(status, error);
        server.join().unwrap();
        kmip_connection_free(connection);
        kmip_listener_free(listener);
    });
}

const ENCODINGS: [(u32, &str); 3] = [
    (KMIP_ENCODING_JSON, "JSON"),
    (KMIP_ENCODING_XML, "XML"),
    (KMIP_ENCODING_TTLV, "TTLV"),
];

fn written(encoding: u32, tree: &ttlv::Ttlv) -> Vec<u8> {
    match encoding {
        KMIP_ENCODING_JSON => codec::json::encode(tree).unwrap().into_bytes(),
        KMIP_ENCODING_XML => codec::xml::encode(tree).unwrap().into_bytes(),
        _ => ttlv::encode(tree).unwrap(),
    }
}

#[test]
fn nested_items() {
    measured(|measures| {
        for levels in [8, 16, 32, 64] {
            let tree = fake::nested(levels);
            let mut error = null_mut();
            for (encoding, name) in ENCODINGS {
                let text = written(encoding, &tree);
                let mut item = null_mut();
                unsafe {
                    let status = measures.add(&format!("Read {name}, {levels} levels"), || {
                        kmip_item_decode(
                            encoding,
                            text.as_ptr(),
                            text.len(),
                            null(),
                            &mut item,
                            &mut error,
                        )
                    });
                    ok(status, error);
                    let mut out: kmip_buffer = init();
                    let status = measures.add(&format!("Write {name}, {levels} levels"), || {
                        kmip_item_encode(item, encoding, null(), &mut out, &mut error)
                    });
                    ok(status, error);
                    kmip_buffer_free(&mut out);
                    if encoding == KMIP_ENCODING_TTLV {
                        let copy = measures
                            .add(&format!("Copy, {levels} levels"), || kmip_item_clone(item));
                        let text = measures.add(&format!("Describe, {levels} levels"), || {
                            kmip_item_describe(item, null())
                        });
                        kmip_string_free(text);
                        measures.add(&format!("Free, {levels} levels"), || kmip_item_free(copy));
                    }
                    kmip_item_free(item);
                }
            }
        }
        // As deep as a program can set `max_depth`. The code of a debug
        // build takes more than is made ready for it there.
        if !cfg!(debug_assertions) {
            let mut limits = ttlv::Limits::default();
            limits.max_depth = ttlv::Limits::DEEPEST;
            let item = |value: &str| format!(r#"{{"tag":"0x540001","value":[{value}]}}"#);
            let text = (0..limits.max_depth).fold(String::new(), |inner, _| item(&inner));
            measures.add("Read JSON, 128 levels", || {
                drop(codec::json::decode_with(&text, &limits).unwrap());
            });
        }
    });
}

#[test]
fn deep_answers() {
    let _alone = alone();
    measured(|measures| {
        let certificates = Certificates::new();
        let ground = Ground::new(&certificates);
        for levels in [8, 16, 32, 64] {
            for (encoding, name) in ENCODINGS {
                let mut options = ground.options(servers::serve_deep(&certificates, levels));
                options.https = true;
                options.encoding = encoding;
                let client = connect(&options);
                let id = create(client);
                let row = format!("Get, an answer in {name} of {levels} levels");
                measures.add(&row, || get(client, &id));
                unsafe { kmip_client_free(client) };
            }
        }
    });
}
