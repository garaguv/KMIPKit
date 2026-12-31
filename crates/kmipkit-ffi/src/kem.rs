//! An AES key that two sides have from a KEM (`kmipkit::client::SharedKey`):
//! `kmip_encapsulate_aes_key`, `kmip_decapsulate_aes_key` and the same without blocking.

use std::ffi::c_char;

use kmipkit::client::{CallOptions, SharedKey};
use kmipkit::protocol::Identifier;
use kmipkit::spec::{CryptographicUsageMask, Enumeration as _, Mask as _};

use crate::client::kmip_client;
use crate::convert::{Context, get, kmip_id, put};
use crate::memory::{kmip_bytes, kmip_list, kmip_owner};
use crate::operations::{Structure, check_response, give, kmip_call};
use crate::status::{Failure, guard, kmip_error, kmip_left, kmip_status};

/// An AES key that the other side can make too: what `kmip_encapsulate_aes_key` and
/// `kmip_decapsulate_aes_key` fill, from `KMIP_SHARED_KEY_INIT`. Freed with
/// `kmip_response_free`, as a response. From 2.0.0 on.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct kmip_shared_key {
    /// `sizeof(kmip_shared_key)`: set by `KMIP_SHARED_KEY_INIT`.
    pub size: usize,
    /// What the other fields point to.
    pub owner: *mut kmip_owner,
    /// The AES key, *Active* and in the server. It is not *Extractable*. Its name is
    /// random: give it another with *Modify Attribute*.
    pub key: kmip_id,
    /// What the other side needs to make the same key: it is no secret. Empty for who
    /// received it.
    pub encapsulated: kmip_bytes,
    /// The key of the KEM that was used, by its identifier.
    pub kem_key: kmip_id,
    /// The shared secret, if it could not be destroyed. Whoever may use it can derive this
    /// key again: destroy it. Empty: nothing was left.
    pub left: kmip_list<kmip_left>,
}

// SAFETY: integers, booleans and pointers: all valid when zero.
unsafe impl Structure for kmip_shared_key {
    type Rust = SharedKey;

    fn read(&self, _: Context) -> Result<SharedKey, Failure> {
        Err(Failure::argument(
            "the library makes it, and does not read it",
        ))
    }

    fn write(
        &mut self,
        rust: &SharedKey,
        owner: &mut kmip_owner,
        context: Context,
    ) -> Result<(), Failure> {
        self.key = put::id(&rust.key, owner, context)?;
        self.encapsulated = owner.bytes(&rust.encapsulated);
        self.kem_key = put::id(&rust.kem_key, owner, context)?;
        let mut left = Vec::new();
        for of in &rust.left {
            left.push(kmip_left {
                size: size_of::<kmip_left>(),
                has_object: of.object.is_some(),
                object: put::optional_id(&of.object, owner, context)?,
                name: (of.name.as_ref())
                    .map_or(std::ptr::null::<c_char>(), |name| owner.text(name)),
                object_type: of.object_type.value(),
                sure: of.sure,
                why: owner.text(&of.why),
            });
        }
        self.left = owner.list(left);
        self.size = size_of::<Self>();
        Ok(())
    }
}

/// What the functions are told, but for whom they ask.
pub(crate) struct Told {
    pub(crate) kem_key: Identifier,
    pub(crate) encapsulated: Option<Vec<u8>>,
    pub(crate) bits: i32,
    pub(crate) information: Vec<u8>,
    pub(crate) usage: CryptographicUsageMask,
    pub(crate) options: CallOptions,
}

/// The bytes of a caller: where they are, and how many.
pub(crate) type Given = (*const u8, usize);

/// # Safety
/// `kem_key` is null or an identifier of the caller; the bytes are of the caller, and
/// `call` null or a `kmip_call` that starts with its size.
pub(crate) unsafe fn told(
    (kem_key, field): (*const kmip_id, &'static str),
    encapsulated: Option<Given>,
    bits: i32,
    information: Given,
    usage: u32,
    call: *const kmip_call,
    context: Context,
) -> Result<Told, Failure> {
    let kem_key = get::given_id(kem_key, field)?;
    let copy = |(data, len): Given| {
        // SAFETY: the caller's promises, for each.
        let lent = unsafe { kmip_bytes { data, len }.lent() };
        lent.map(|of| of.unwrap_or_default().to_vec())
    };
    Ok(Told {
        kem_key,
        encapsulated: encapsulated.map(copy).transpose()?,
        bits,
        information: copy(information)?,
        usage: match usage {
            0 => CryptographicUsageMask::ENCRYPT | CryptographicUsageMask::DECRYPT,
            usage => CryptographicUsageMask::from_bits(usage),
        },
        // SAFETY: as above.
        options: unsafe { kmip_call::read(call, context) }?,
    })
}

/// The call of one of the two clients.
macro_rules! asked {
    ($client:expr, $told:expr) => {{
        let told = $told;
        let call = match told.encapsulated {
            None => $client.encapsulate_aes_key(told.kem_key, told.bits, told.information),
            Some(given) => {
                $client.decapsulate_aes_key(told.kem_key, given, told.bits, told.information)
            }
        };
        call.usage(told.usage).options(told.options).send()
    }};
}
#[cfg(feature = "async")]
pub(crate) use asked;

/// Makes a secret for the holder of the private key of `public_key`, an ML-KEM key of the
/// server, and derives from it an AES key of `bits` (128, 192 or 256) that stays in the
/// server: `shared`, from `KMIP_SHARED_KEY_INIT` and freed with `kmip_response_free`. The
/// other side makes the same key from its `encapsulated` with `kmip_decapsulate_aes_key` and
/// the same `information`: bytes that say what the key is for, not empty, and no secret.
/// KMIP 3.0. A convenience of this library over *Encapsulate* and *Derive Key* with HKDF, not
/// an operation of KMIP.
///
/// **Nothing says who the other side is.** Anyone with the public key can do this, and bytes
/// that were changed on the way give another key and no error (FIPS 203): it is seen when the
/// first message does not open. The pair needs the usage *Key Agreement*. **It was only tried
/// on test servers.**
///
/// ```c
/// kmip_shared_key sent = KMIP_SHARED_KEY_INIT;
/// kmip_encapsulate_aes_key(client, &their_public_key, 256, (const uint8_t *)"orders", 6, 0, NULL,
///                          &sent, &error);
/// // Send them sent.encapsulated, and what sent.key encrypts.
/// kmip_response_free(&sent);
/// ```
///
/// `usage` is what the key may be used for (`KMIP_CRYPTOGRAPHIC_USAGE_MASK_*`); 0: *Encrypt*
/// and *Decrypt*. `call` says what each request is sent with, or null; what is of one request
/// alone is refused.
///
/// The secret and the key are made *Sensitive* and not *Extractable*, and if the server does
/// not say so of either it is an error, and both are destroyed. The secret is destroyed at the
/// end. A failure after the first request has `interrupted` in `kmip_error_get_values`, and in
/// `left` what could not be destroyed. If the key is good and the secret could not be destroyed,
/// it is no error: it is in `shared->left`. From 2.0.0 on.
///
/// # Safety
/// `client` is null or a client of the caller; `public_key` null or an identifier;
/// `information` null or `information_len` bytes; `call` and `shared` null or structures of
/// the caller that start with their size; `error` null or a place for an error.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_encapsulate_aes_key(
    client: *mut kmip_client,
    public_key: *const kmip_id,
    bits: i32,
    information: *const u8,
    information_len: usize,
    usage: u32,
    call: *const kmip_call,
    shared: *mut kmip_shared_key,
    error: *mut *mut kmip_error,
) -> kmip_status {
    // SAFETY: the caller's promises, passed on.
    guard(error, || unsafe {
        let told = |context| {
            let info = (information, information_len);
            told(
                (public_key, "public_key"),
                None,
                bits,
                info,
                usage,
                call,
                context,
            )
        };
        make(client, shared, told)
    })
}

/// Makes, with an ML-KEM private key of the server, the AES key of who sent `encapsulated`:
/// `kmip_encapsulate_aes_key` says how, with *Decapsulate*. `bits` and `information` have to
/// be the same. KMIP 3.0. From 2.0.0 on.
///
/// # Safety
/// As `kmip_encapsulate_aes_key`; `encapsulated` is null or `encapsulated_len` bytes.
#[allow(clippy::too_many_arguments)] // Each is said by the program.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_decapsulate_aes_key(
    client: *mut kmip_client,
    private_key: *const kmip_id,
    encapsulated: *const u8,
    encapsulated_len: usize,
    bits: i32,
    information: *const u8,
    information_len: usize,
    usage: u32,
    call: *const kmip_call,
    shared: *mut kmip_shared_key,
    error: *mut *mut kmip_error,
) -> kmip_status {
    // SAFETY: the caller's promises, passed on.
    guard(error, || unsafe {
        let told = |context| {
            let (info, sent) = (
                (information, information_len),
                (encapsulated, encapsulated_len),
            );
            told(
                (private_key, "private_key"),
                Some(sent),
                bits,
                info,
                usage,
                call,
                context,
            )
        };
        make(client, shared, told)
    })
}

/// # Safety
/// `client` and `shared` as in `kmip_encapsulate_aes_key`.
unsafe fn make(
    client: *mut kmip_client,
    shared: *mut kmip_shared_key,
    told: impl FnOnce(Context) -> Result<Told, Failure>,
) -> Result<(), Failure> {
    // SAFETY: the caller's promises, for each.
    unsafe {
        let client = kmip_client::of(client)?;
        check_response(shared.cast())?;
        let version = client.version();
        let context = Context { version };
        let made = asked!(client, told(context)?)?;
        give::<kmip_shared_key>(shared.cast(), &made, context)
    }
}
