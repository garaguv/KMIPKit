//! A token: a KMIP server, and the objects of it that PKCS#11 has a form for.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use std::{fmt, io};

use cryptoki_sys::*;
use kmipkit::client::{ClientBuilder, ErrorKind, Pool, PooledClient, UnreadableAttributes};
use kmipkit::pages::{After, Pages};
use kmipkit::protocol::attributes::{Attribute as Kmip, Link, Name};
use kmipkit::protocol::objects::{KeyMaterial, KeyValue, ManagedObject};
use kmipkit::protocol::{Enumerated, Identifier};
use kmipkit::spec::{
    CryptographicAlgorithm, CryptographicUsageMask, Enumeration, KeyFormatType, LinkType, Mask,
    ObjectType, RecommendedCurve, ResultReason, State, Tag,
};
use kmipkit::transport;
use kmipkit::{Error, Version};
use openssl::asn1::Asn1Object;
use openssl::bn::{BigNum, BigNumContext, BigNumRef};
use openssl::ec::{EcGroup, EcKey, EcPoint, PointConversionForm};
use openssl::error::ErrorStack;
use openssl::nid::Nid;
use openssl::pkey::{PKey, Public};
use openssl::rsa::Rsa;
use openssl::x509::X509;

use crate::config::{self, Server};
use crate::memory::{Attribute, Rv, ulong};
use crate::module::lock;
use crate::operation::Job;

/// The most objects of a class that are listed: a server that always gives
/// others would never end.
const MOST: usize = 1 << 20;
/// The most bytes that their identifiers take, as do those a token remembers by
/// their label, and that the objects it remembers do: a server chooses how long each
/// is. As much as if every one of [`MOST`] had 64 bytes, and 512.
const MOST_LISTED: usize = 64 * MOST;
const MOST_KEPT: usize = 512 * MOST;

/// The classes of the objects of a token.
const CLASSES: [CK_OBJECT_CLASS; 4] = [
    CKO_PRIVATE_KEY,
    CKO_PUBLIC_KEY,
    CKO_CERTIFICATE,
    CKO_SECRET_KEY,
];

/// An object of the KMS, as it was when it was first seen.
pub struct Object {
    /// Its *Unique Identifier*, of the kind the server gives it.
    pub uid: Identifier,
    pub class: CK_OBJECT_CLASS,
    pub kind: Kind,
    /// The *Unique Identifier* of the private key of a pair, for the three
    /// objects of it; for any other, its own: what `CKA_ID` is.
    id: String,
    names: Vec<String>,
    /// `None` if the server does not say: it will say so when the key is used.
    usage: Option<CryptographicUsageMask>,
    active: bool,
    /// Whether it is, or was, *Active*.
    usable: bool,
    always_sensitive: bool,
    never_extractable: bool,
}

/// What is known of a key, or a certificate, without its secret.
pub enum Kind {
    Rsa(PKey<Public>),
    /// With its curve.
    Ec(PKey<Public>, Nid),
    /// With its length in bytes.
    Aes(usize),
    Certificate(X509),
}

/// A server, the connections to it and the objects it showed.
pub struct Token {
    pub name: String,
    pub address: String,
    /// Whether the PIN is the password of the user, and is needed.
    pub needs_pin: bool,
    pool: usize,
    find_timeout: Duration,
    exchange_timeout: Duration,
    access: Mutex<Access>,
    objects: Mutex<Objects>,
    remember_labels: Option<Duration>,
    labels: Mutex<Labels>,
}

/// A class and a label.
type Label = (CK_OBJECT_CLASS, String);

/// The identifiers of what has each label, and when they were asked for.
#[derive(Default)]
struct Labels {
    all: HashMap<Label, (Instant, Vec<Identifier>)>,
    /// What they take ([`Labels::taken`]).
    bytes: usize,
}

impl Labels {
    fn taken(label: &Label, uids: &[Identifier]) -> usize {
        let uids = uids
            .iter()
            .map(|uid| size_of::<Identifier>() + text(uid).len());
        size_of::<(Label, Instant, Vec<Identifier>)>() + label.1.len() + uids.sum::<usize>()
    }

    fn forget(&mut self, label: &Label) {
        if let Some((_, uids)) = self.all.remove(label) {
            self.bytes -= Labels::taken(label, &uids);
        }
    }

    /// Remembers what a label has, in `most` bytes with the others. If it does not
    /// fit, those asked for longer than `limit` ago are forgotten and, if that is not
    /// enough, all of them: the KMS is asked again.
    fn keep(
        &mut self,
        label: Label,
        found: (Instant, Vec<Identifier>),
        limit: Duration,
        most: usize,
    ) {
        self.forget(&label);
        let bytes = Labels::taken(&label, &found.1);
        if self.bytes + bytes > most {
            self.all.retain(|_, (asked, _)| asked.elapsed() < limit);
            let left = self.all.iter();
            self.bytes = left
                .map(|(label, (_, uids))| Labels::taken(label, uids))
                .sum();
        }
        if self.bytes + bytes > most {
            *self = Labels::default();
        }
        if bytes <= most {
            self.bytes += bytes;
            self.all.insert(label, found);
        }
    }
}

struct Access {
    /// What makes the connections, with its credentials; `None` once the module
    /// ends.
    builder: Option<ClientBuilder>,
    user: Option<String>,
    /// The connections, once there is one, or a PIN that is right.
    pool: Option<Pool>,
    logged_in: bool,
}

/// The objects by handle, which is their place here and one more. They keep it
/// until the module ends.
#[derive(Default)]
struct Objects {
    all: Vec<Arc<Object>>,
    /// By the text of its identifier.
    places: HashMap<String, usize>,
    /// What they take ([`Object::bytes`]).
    bytes: usize,
}

impl Objects {
    /// Keeps an object, in the place of the one there was with its identifier, if it
    /// fits in `most` bytes with the others: its handle.
    fn keep(&mut self, object: Arc<Object>, most: usize) -> Rv<CK_OBJECT_HANDLE> {
        let place = self.places.get(text(&object.uid)).copied();
        let before = place.map_or(0, |place| self.all[place].bytes());
        let bytes = self.bytes - before + object.bytes();
        if bytes > most {
            return Err(CKR_DEVICE_ERROR);
        }
        self.bytes = bytes;
        let place = place.unwrap_or(self.all.len());
        match self.all.get_mut(place) {
            Some(old) => *old = object,
            None => {
                self.places.insert(object.uid.to_string(), place);
                self.all.push(object);
            }
        }
        Ok(ulong(place + 1))
    }
}

impl Token {
    pub fn new(server: &Server) -> Token {
        Token {
            name: server.name.clone(),
            address: server.address.clone(),
            needs_pin: server.asks_for.is_some(),
            pool: server.pool,
            find_timeout: server.find_timeout,
            exchange_timeout: server.exchange_timeout,
            access: Mutex::new(Access {
                builder: Some(server.builder.clone()),
                user: server.asks_for.clone(),
                pool: None,
                logged_in: false,
            }),
            objects: Mutex::default(),
            remember_labels: server.remember_labels,
            labels: Mutex::default(),
        }
    }

    /// Closes the connections, erases the credentials and forgets the objects:
    /// a call that is running may have the token itself still (`process.rs`).
    pub fn close(&self) {
        let mut access = lock(&self.access);
        (access.builder, access.pool) = (None, None);
        *lock(&self.objects) = Objects::default();
        *lock(&self.labels) = Labels::default();
    }

    /// Erases what makes the connections, in a child of the process whose token
    /// this was. If the parent had connected or logged in, its pool stays in the
    /// memory of the child, with the key, the password or PIN and the connections:
    /// to drop it would tell the KMS that the parent closes them.
    pub fn forget(&self) {
        if let Ok(mut access) = self.access.try_lock() {
            access.builder = None;
        }
    }

    /// A connection, for this thread until it is dropped.
    pub fn client(&self) -> Rv<PooledClient> {
        let pool = {
            let mut access = lock(&self.access);
            if self.needs_pin && access.pool.is_none() {
                return Err(CKR_USER_NOT_LOGGED_IN);
            }
            if access.pool.is_none() {
                let builder = access.builder.clone();
                let builder = builder.ok_or(CKR_CRYPTOKI_NOT_INITIALIZED)?;
                let pool = builder.pool(self.pool);
                access.pool = Some(pool.map_err(|why| failed("Connect", &self.name, &why))?);
            }
            access.pool.clone().ok_or(CKR_FUNCTION_FAILED)?
        };
        pool.acquire()
            .map_err(|why| failed("Connect", &self.name, &why))
    }

    pub fn logged_in(&self) -> bool {
        lock(&self.access).logged_in
    }

    /// Whether it shows nothing: it needs a PIN, and has none, or no longer.
    pub fn locked(&self) -> bool {
        self.needs_pin && !self.logged_in()
    }

    /// Asks the server whether the PIN is right, and gives the connections made
    /// with it. A server that knows the client by its certificate asks for no
    /// PIN, and any is taken: some programs always give one.
    pub fn check(&self, pin: &str) -> Rv<Option<Pool>> {
        let (builder, user) = {
            let access = lock(&self.access);
            if access.logged_in {
                return Err(CKR_USER_ALREADY_LOGGED_IN);
            }
            let builder = access.builder.clone();
            match (builder, &access.user) {
                (None, _) => return Err(CKR_CRYPTOKI_NOT_INITIALIZED),
                (_, None) => return Ok(None),
                (Some(builder), Some(user)) => (builder, user.clone()),
            }
        };
        // The server says whether it is right, to the least that can be asked.
        let builder = builder.credential_first(config::user(&user, pin));
        let pool = builder.pool(self.pool);
        let pool = pool.map_err(|why| failed("Login", &self.name, &why))?;
        let tried = pool
            .acquire()
            .and_then(|mut client| client.locate().maximum_items(1).send());
        if let Err(why) = tried {
            return Err(match why.kind() {
                ErrorKind::Server if refused_to_know(&why) => {
                    log::warn!("{}: the server does not take the PIN of {user}", self.name);
                    CKR_PIN_INCORRECT
                }
                _ => failed("Login", &self.name, &why),
            });
        }
        Ok(Some(pool))
    }

    /// Logs the user in, with what [`Token::check`] gave.
    pub fn enter(&self, pool: Option<Pool>) -> Rv {
        let mut access = lock(&self.access);
        if access.logged_in {
            return Err(CKR_USER_ALREADY_LOGGED_IN);
        }
        if pool.is_some() {
            access.pool = pool;
        }
        access.logged_in = true;
        Ok(())
    }

    /// Whether somebody was logged in.
    pub fn logout(&self) -> bool {
        let mut access = lock(&self.access);
        if self.needs_pin {
            access.pool = None;
        }
        *lock(&self.labels) = Labels::default();
        std::mem::take(&mut access.logged_in)
    }

    pub fn object(&self, handle: CK_OBJECT_HANDLE) -> Option<Arc<Object>> {
        let place = usize::try_from(handle).ok()?.checked_sub(1)?;
        lock(&self.objects).all.get(place).cloned()
    }

    /// The object as the KMS says it is now, for what is done here without asking it
    /// anything else: a verification. A key that was destroyed, or may no longer
    /// verify, would go on verifying as it was first seen.
    pub fn now(&self, handle: CK_OBJECT_HANDLE) -> Rv<Arc<Object>> {
        let object = self.object(handle).ok_or(CKR_KEY_HANDLE_INVALID)?;
        // Not of a list: each of its requests has its own limit.
        let mut search = Search::new(self, Duration::MAX)?;
        search.one = true;
        let read = search.read(object.class, &object.uid)?;
        read.map(Arc::new).ok_or(CKR_KEY_HANDLE_INVALID)
    }

    fn known(&self, uid: &str) -> Option<(CK_OBJECT_HANDLE, Arc<Object>)> {
        let objects = lock(&self.objects);
        let place = *objects.places.get(uid)?;
        Some((ulong(place + 1), objects.all[place].clone()))
    }

    /// The handles of the objects with every attribute of `template`: all of them,
    /// or an error if that takes longer than `find-timeout`.
    pub fn find(&self, template: &[(CK_ATTRIBUTE_TYPE, Vec<u8>)]) -> Rv<Vec<CK_OBJECT_HANDLE>> {
        let wanted = |kind| {
            let mut all = template.iter();
            all.find(|(one, _)| *one == kind)
                .map(|(_, value)| value.as_slice())
        };
        // Nothing is public here: before the login there is nothing to see.
        if self.locked() {
            return Ok(Vec::new());
        }
        let (label, id) = match (
            wanted(CKA_LABEL).map(std::str::from_utf8).transpose(),
            wanted(CKA_ID).map(std::str::from_utf8).transpose(),
        ) {
            (Ok(label), Ok(id)) if id != Some("") => (label.filter(|label| !label.is_empty()), id),
            _ => return Ok(Vec::new()),
        };
        let mut search = Search::new(self, self.find_timeout)?;
        let mut found = Vec::new();
        for class in CLASSES {
            if wanted(CKA_CLASS).is_some_and(|value| value != class.to_ne_bytes()) {
                continue;
            }
            let all = search.all(class, label, id);
            for (handle, object) in all.map_err(|code| search.ended(code))? {
                let has = |(kind, value): &(_, Vec<u8>)| {
                    matches!((*kind, object.attribute(*kind)), (_, Attribute::Value(is)) if is == *value)
                        // An object may have several names.
                        || (*kind == CKA_LABEL
                            && object.names.iter().any(|name| name.as_bytes() == value))
                };
                if template.iter().all(has) {
                    found.push(handle);
                }
            }
        }
        // What it waited for a connection counts, though it asked nothing over it.
        match search.time() {
            Ok(_) => Ok(found),
            Err(_) => Err(search.ended(CKR_DEVICE_ERROR)),
        }
    }
}

/// A search on a connection.
struct Search<'a> {
    token: &'a Token,
    client: PooledClient,
    /// The private keys, once a certificate without links asked for them.
    privates: Option<Vec<Found>>,
    /// When it began, before it had a connection, and how long it may take.
    began: Instant,
    most: Duration,
    /// Whether it is of one object, whose error is that of the search.
    one: bool,
}

type Found = (CK_OBJECT_HANDLE, Arc<Object>);

impl Search<'_> {
    fn new(token: &Token, most: Duration) -> Rv<Search<'_>> {
        Ok(Search {
            token,
            began: Instant::now(),
            most,
            client: token.client()?,
            privates: None,
            one: false,
        })
    }

    /// How long the next request may take: as long as any other, or what the search
    /// has left. An error once it has nothing.
    fn time(&self) -> Result<Duration, Error> {
        let left = self.most.checked_sub(self.began.elapsed());
        match left.filter(|left| !left.is_zero()) {
            Some(left) => Ok(left.min(self.token.exchange_timeout)),
            None => Err(Error::Transport(transport::Error::Io(
                io::ErrorKind::TimedOut.into(),
            ))),
        }
    }

    /// The error of a search that failed with `code`: that it had no time left, if
    /// so, whichever request found it out.
    fn ended(&self, code: CK_RV) -> CK_RV {
        if self.began.elapsed() < self.most {
            return code;
        }
        log::error!(
            "{}: the search took the {} seconds of its find-timeout, and is given up",
            self.token.name,
            self.most.as_secs()
        );
        CKR_DEVICE_ERROR
    }

    /// The objects of a class that may have that label and that `CKA_ID`.
    fn all(
        &mut self,
        class: CK_OBJECT_CLASS,
        label: Option<&str>,
        id: Option<&str>,
    ) -> Rv<Vec<Found>> {
        // With a label too, it is the server that says which objects have it now: one
        // that is remembered may have lost it.
        if let (None, Some(id), true) = (label, id, class != CKO_CERTIFICATE) {
            let known = self.token.known(id).map(|(_, known)| known.uid.clone());
            // A program gives the text alone, and KMIP 3.0 has two kinds.
            let unsaid = known.is_none() && self.client.version() == Version::V3_0;
            let mut found = self.with_id(class, &known.unwrap_or_else(|| id.into()))?;
            if found.is_none() && unsaid {
                found = self.with_id(class, &Identifier::Reference(id.into()))?;
            }
            return Ok(found.into_iter().collect());
        }
        let mut all = Vec::new();
        for uid in self.with_label(class, label)? {
            all.extend(self.object(class, &uid, label)?);
        }
        Ok(all)
    }

    /// The key of a class whose `CKA_ID` is `id`: its own identifier or, for a public
    /// key, that of its private one.
    fn with_id(&mut self, class: CK_OBJECT_CLASS, id: &Identifier) -> Rv<Option<Found>> {
        let mut half = None;
        if class == CKO_PUBLIC_KEY {
            let read = self.attributes(id);
            half = self.unless_lost(id, read)?.and_then(|read| read.public);
        }
        self.object(class, half.as_ref().unwrap_or(id), None)
    }

    /// What one object of many answers: an answer of the server that is an
    /// error is of that object, and leaves it out. Any other is of all, and so
    /// is every one of a search of one object.
    fn unless_lost<T>(&self, uid: &Identifier, answer: Result<T, Error>) -> Rv<Option<T>> {
        match answer {
            Ok(answer) => Ok(Some(answer)),
            Err(why)
                if !self.one
                    && matches!(why.kind(), ErrorKind::Server | ErrorKind::InvalidResponse) =>
            {
                log::warn!("{uid} is left out: {why}");
                Ok(None)
            }
            Err(why) => Err(failed("Find", &self.token.name, &why)),
        }
    }

    /// [`Search::locate`], or what it gave for that label if it is remembered
    /// still. That no object has it is not: one may be made at any time.
    fn with_label(&mut self, class: CK_OBJECT_CLASS, label: Option<&str>) -> Rv<Vec<Identifier>> {
        let (Some(label), Some(limit)) = (label, self.token.remember_labels) else {
            return self.locate(class, label);
        };
        let key = (class, label.to_string());
        if let Some((asked, uids)) = lock(&self.token.labels).all.get(&key)
            && asked.elapsed() < limit
        {
            return Ok(uids.clone());
        }
        let asked = Instant::now();
        let uids = self.locate(class, Some(label))?;
        let mut labels = lock(&self.token.labels);
        if uids.is_empty() {
            labels.forget(&key);
        } else {
            labels.keep(key, (asked, uids.clone()), limit, MOST_LISTED);
        }
        Ok(uids)
    }

    /// The identifiers of the objects of a class, with a name if it is given,
    /// however many the server gives at a time. With a name, not to know that they are
    /// all is an error: who looks for one takes the one that comes, or that there is
    /// none, and another may have it.
    fn locate(&mut self, class: CK_OBJECT_CLASS, label: Option<&str>) -> Rv<Vec<Identifier>> {
        let kind = match class {
            CKO_PRIVATE_KEY => ObjectType::PrivateKey,
            CKO_PUBLIC_KEY => ObjectType::PublicKey,
            CKO_CERTIFICATE => ObjectType::Certificate,
            _ => ObjectType::SymmetricKey,
        };
        let (uids, part) = every_one(|received| {
            let failed = |why| failed("Locate", &self.token.name, &why);
            let time = self.time().map_err(failed)?;
            let mut call = self
                .client
                .locate()
                .timeout(Some(time))
                .attribute(Kmip::ObjectType(kind.into()));
            if let Some(label) = label {
                call = call.attribute(Kmip::Name(Name::new(label)));
            }
            if received > 0 {
                call = call.offset_items(received);
            }
            let answer = call.send().map_err(failed)?;
            Ok((answer.unique_identifiers, answer.located_items))
        })?;
        match (part, label) {
            (Some(why), Some(label)) => {
                log::error!("{}: the search for {label:?}: {why}", self.token.name);
                return Err(CKR_DEVICE_ERROR);
            }
            (Some(why), None) => log::warn!("{}: a list is not whole: {why}", self.token.name),
            (None, _) => {}
        }
        Ok(uids)
    }

    /// The object `uid`, if it is one of the module's: as it was seen before,
    /// or read now. One that is said to have the name `label` and had not is
    /// read again.
    fn object(
        &mut self,
        class: CK_OBJECT_CLASS,
        uid: &Identifier,
        label: Option<&str>,
    ) -> Rv<Option<Found>> {
        if let Some((handle, object)) = self.token.known(text(uid))
            && label.is_none_or(|label| object.names.iter().any(|name| name == label))
        {
            return Ok((object.class == class).then_some((handle, object)));
        }
        let Some(object) = self.read(class, uid)? else {
            return Ok(None);
        };
        let object = Arc::new(object);
        let kept = lock(&self.token.objects).keep(object.clone(), MOST_KEPT);
        let handle = kept.inspect_err(|_| {
            log::error!(
                "the objects of the KMS take more than {MOST_KEPT} bytes, and are not kept"
            );
        })?;
        Ok(Some((handle, object)))
    }

    fn read(&mut self, class: CK_OBJECT_CLASS, uid: &Identifier) -> Rv<Option<Object>> {
        let read = self.attributes(uid);
        let read = self.unless_lost(uid, read)?;
        let Some(read) = read.filter(|read| read.class == Some(class)) else {
            return Ok(None);
        };
        let mut id = uid.clone();
        let kind = match class {
            CKO_SECRET_KEY => match (read.algorithm, read.length) {
                (Some(CryptographicAlgorithm::Aes), Some(bits @ (128 | 192 | 256))) => {
                    Some(Kind::Aes(bits as usize / 8))
                }
                _ => None,
            },
            // The modulus or the point is asked of every private key, and is in
            // the public one. A link may be wrong: only a public key is asked
            // for whole.
            CKO_PRIVATE_KEY => match &read.public {
                Some(public) => self.read(CKO_PUBLIC_KEY, public)?.map(|public| public.kind),
                None => {
                    log::warn!("{uid} is left out: the server knows no public key of it");
                    None
                }
            },
            CKO_PUBLIC_KEY => {
                id = read.private.clone().unwrap_or(id);
                let key = self.public(uid);
                self.unless_lost(uid, key)?.flatten()
            }
            _ => {
                let time = self.time();
                let got = time.and_then(|time| self.client.get(uid).timeout(Some(time)).send());
                match self.unless_lost(uid, got)?.map(|got| got.object) {
                    Some(ManagedObject::Certificate(certificate)) => {
                        let certificate = X509::from_der(&certificate.certificate_value).ok();
                        if let Some(certificate) = &certificate {
                            id = self.private_of(&read, certificate)?.unwrap_or(id);
                        }
                        certificate.map(Kind::Certificate)
                    }
                    _ => None,
                }
            }
        };
        let usable = read.usable();
        // A public key is shown in any state: programs look there for the point
        // of its private key.
        let shown = usable || !matches!(class, CKO_PRIVATE_KEY | CKO_SECRET_KEY);
        let Some(kind) = kind.filter(|_| shown) else {
            log::debug!("{uid} is left out: not of a kind, or in a state, the module has");
            return Ok(None);
        };
        Ok(Some(Object {
            uid: uid.clone(),
            class,
            kind,
            id: id.to_string(),
            active: usable && read.state.is_none_or(|state| state == State::Active),
            usable,
            names: read.names,
            usage: read.usage,
            always_sensitive: read.always_sensitive,
            never_extractable: read.never_extractable,
        }))
    }

    /// The private key of a certificate: that of its links or, since many
    /// certificates are registered without them, the one with its public key.
    fn private_of(&mut self, read: &Read, certificate: &X509) -> Rv<Option<Identifier>> {
        if read.private.is_some() {
            return Ok(read.private.clone());
        }
        if let Some(public) = &read.public {
            let read = self.attributes(public);
            let read = self.unless_lost(public, read)?;
            if let Some(private) = read.and_then(|read| read.private) {
                return Ok(Some(private));
            }
        }
        let Ok(public) = certificate.public_key() else {
            return Ok(None);
        };
        let privates = match self.privates.take() {
            Some(privates) => privates,
            None => self.all(CKO_PRIVATE_KEY, None, None)?,
        };
        let mut every = privates.iter();
        let private = every.find(|(_, private)| match &private.kind {
            Kind::Rsa(own) | Kind::Ec(own, _) => own.public_eq(&public),
            _ => false,
        });
        let private = private.map(|(_, private)| private.uid.clone());
        self.privates = Some(privates);
        Ok(private)
    }

    /// The public key `uid`, of a kind the module has.
    fn public(&mut self, uid: &Identifier) -> Result<Option<Kind>, Error> {
        if let Some((_, known)) = self.token.known(text(uid)) {
            match &known.kind {
                Kind::Rsa(key) => return Ok(Some(Kind::Rsa(key.clone()))),
                Kind::Ec(key, curve) => return Ok(Some(Kind::Ec(key.clone(), *curve))),
                _ => {}
            }
        }
        // INTEROP 2026-12-22 -- Utimaco ESKM 8.54.9 gives a public key in the
        // format it was registered in and refuses others it cannot make
        // (docs/interop/utimaco-eskm-8.54.9.md, E8). KMIP lets a server refuse
        // a Key Format Type: then it is asked for as the server has it.
        let time = self.time()?;
        let asked = self.client.get(uid).timeout(Some(time));
        let got = match asked.key_format(KeyFormatType::X509).send() {
            Err(Error::Server { .. }) => {
                let time = self.time()?;
                self.client.get(uid).timeout(Some(time)).send()?
            }
            asked => asked?,
        };
        let key = match &got.object {
            ManagedObject::PublicKey(block) => match &block.key_value {
                Some(KeyValue::Plain { key_material, .. }) => public_key(key_material),
                _ => None,
            },
            _ => None,
        };
        Ok(key.and_then(|key| {
            if key.rsa().is_ok() {
                return Some(Kind::Rsa(key));
            }
            let curve = key.ec_key().ok()?.group().curve_name()?;
            [Nid::X9_62_PRIME256V1, Nid::SECP384R1, Nid::SECP521R1]
                .contains(&curve)
                .then_some(Kind::Ec(key, curve))
        }))
    }

    fn attributes(&mut self, uid: &Identifier) -> Result<Read, Error> {
        let version = self.client.version();
        let time = self.time()?;
        let mut call = self.client.get_attributes(uid).timeout(Some(time));
        for tag in [
            Tag::ObjectType,
            Tag::State,
            Tag::Name,
            Tag::CryptographicAlgorithm,
            Tag::CryptographicLength,
            Tag::CryptographicUsageMask,
            Tag::AlwaysSensitive,
            Tag::NeverExtractable,
        ] {
            if tag.is_defined_in(version) {
                call = call.attribute(tag);
            }
        }
        // KMIP 2.x has one attribute for every link, and 3.0 one for each.
        let mut links = vec![Link::tag(LinkType::PrivateKeyLink, version)];
        links.push(Link::tag(LinkType::PublicKeyLink, version));
        links.dedup();
        for tag in links.into_iter().flatten() {
            call = call.attribute(tag);
        }
        // An attribute that is not as it should be is not one of the module's.
        let answer = call
            .unreadable_attributes(UnreadableAttributes::Keep)
            .send()?;
        let unread = |tag| answer.unread_attributes.iter().any(|item| item.tag == tag);
        let mut read = Read {
            state_unread: unread(Tag::State),
            ..Read::default()
        };
        if read.state_unread {
            log::warn!("the State of {uid} cannot be read: it is not used");
        }
        // Nor is a mask that cannot be read one the server does not say: what is
        // done here, a verification, would not ask the server.
        if unread(Tag::CryptographicUsageMask) {
            log::warn!("the Cryptographic Usage Mask of {uid} cannot be read: it is not used");
            read.usage = Some(CryptographicUsageMask::empty());
        }
        for attribute in answer.attributes {
            if let Some(link) = attribute.as_link() {
                let to = linked(link.linked_object, uid);
                match link.link_type.known() {
                    Some(LinkType::PrivateKeyLink) => read.private = to,
                    Some(LinkType::PublicKeyLink) => read.public = to,
                    _ => {}
                }
                continue;
            }
            match attribute {
                Kmip::ObjectType(kind) => {
                    read.class = match kind.known() {
                        Some(ObjectType::PrivateKey) => Some(CKO_PRIVATE_KEY),
                        Some(ObjectType::PublicKey) => Some(CKO_PUBLIC_KEY),
                        Some(ObjectType::Certificate) => Some(CKO_CERTIFICATE),
                        Some(ObjectType::SymmetricKey) => Some(CKO_SECRET_KEY),
                        _ => None,
                    }
                }
                Kmip::State(state) => read.state = Some(state),
                Kmip::Name(name) => read.names.push(name.value),
                Kmip::CryptographicAlgorithm(algorithm) => read.algorithm = algorithm.known(),
                Kmip::CryptographicLength(length) => read.length = Some(length),
                Kmip::CryptographicUsageMask(usage) => read.usage = Some(usage),
                Kmip::AlwaysSensitive(always) => read.always_sensitive = always,
                Kmip::NeverExtractable(never) => read.never_extractable = never,
                _ => {}
            }
        }
        Ok(read)
    }
}

/// The text of an identifier of an object; empty if it is of nothing.
fn text(uid: &Identifier) -> &str {
    match uid {
        Identifier::Id(uid) | Identifier::Reference(uid) => uid,
        _ => "",
    }
}

/// The object that a link of `of` leads to, as a request names it. KMIP 3.0 writes
/// every link as a *Reference*, whichever kind the server takes: that of `of`, which
/// it took. None if it is said by its *Name*, which this does not follow.
fn linked(to: Identifier, of: &Identifier) -> Option<Identifier> {
    match (to, of) {
        (Identifier::Id(to) | Identifier::Reference(to), Identifier::Reference(_)) => {
            Some(Identifier::Reference(to))
        }
        (Identifier::Id(to) | Identifier::Reference(to), _) => Some(Identifier::Id(to)),
        (to, _) => {
            log::warn!("a link of {of} to {to} is not followed: it is not the identifier of it");
            None
        }
    }
}

/// The identifiers of every page and, if they are not known to be all
/// ([`Pages`]), why. `page` is given how many came in the pages before, and gives the
/// next one and, if the server says it, how many there are in all.
fn every_one(
    mut page: impl FnMut(i32) -> Rv<(Vec<Identifier>, Option<i32>)>,
) -> Rv<(Vec<Identifier>, Option<String>)> {
    let (mut pages, mut received) = (Pages::default(), 0);
    loop {
        let (uids, located) = page(received)?;
        let other =
            |uid: &&Identifier| !matches!(uid, Identifier::Id(_) | Identifier::Reference(_));
        if let Some(other) = uids.iter().find(other) {
            log::error!("the KMS lists {other:?}, which is not the identifier of an object");
            return Err(CKR_DEVICE_ERROR);
        }
        let after = pages.add(uids, located);
        if pages.bytes > MOST_LISTED {
            log::error!("the KMS lists identifiers of more than {MOST_LISTED} bytes in all");
            return Err(CKR_DEVICE_ERROR);
        }
        if pages.ids.len() > MOST {
            log::error!("the KMS lists more than {MOST} objects of a class, and does not end");
            return Err(CKR_DEVICE_ERROR);
        }
        match after {
            After::Ask(next) => received = next,
            After::Whole => return Ok((pages.ids, None)),
            After::Part(why) => return Ok((pages.ids, Some(why))),
        }
    }
}

/// The attributes of an object, as the server says them.
#[derive(Default)]
struct Read {
    class: Option<CK_OBJECT_CLASS>,
    state: Option<Enumerated<State>>,
    /// It came, and is not as KMIP says.
    state_unread: bool,
    names: Vec<String>,
    algorithm: Option<CryptographicAlgorithm>,
    length: Option<i32>,
    usage: Option<CryptographicUsageMask>,
    always_sensitive: bool,
    never_extractable: bool,
    /// The other half of the pair.
    private: Option<Identifier>,
    public: Option<Identifier>,
}

impl Read {
    /// Whether KMIP lets the key be used, for all or only for what was made with
    /// it before. Not if its *State* cannot be read: it may be one that lets it
    /// do nothing.
    fn usable(&self) -> bool {
        let states = [State::Active, State::Deactivated, State::Compromised];
        let lets = |state| states.iter().any(|of| state == *of);
        !self.state_unread && self.state.is_none_or(lets)
    }
}

/// A public key from what a server may have given for it.
fn public_key(material: &KeyMaterial) -> Option<PKey<Public>> {
    let rsa = |modulus: &[u8], exponent: &[u8]| -> Result<_, ErrorStack> {
        let (modulus, exponent) = (BigNum::from_slice(modulus)?, BigNum::from_slice(exponent)?);
        PKey::from_rsa(Rsa::from_public_components(modulus, exponent)?)
    };
    let ec = |curve: Nid, point: &[u8]| -> Result<_, ErrorStack> {
        let group = EcGroup::from_curve_name(curve)?;
        let point = EcPoint::from_bytes(&group, point, &mut *BigNumContext::new()?)?;
        PKey::from_ec_key(EcKey::from_public_key(&group, &point)?)
    };
    match material {
        // X.509, which some call PKCS#8, or PKCS#1.
        KeyMaterial::Bytes(der) => PKey::public_key_from_der(der)
            .or_else(|_| Rsa::public_key_from_der_pkcs1(der).and_then(PKey::from_rsa))
            .ok(),
        KeyMaterial::TransparentRsaPublicKey {
            modulus,
            public_exponent,
            ..
        } => rsa(modulus, public_exponent).ok(),
        KeyMaterial::TransparentEcPublicKey {
            recommended_curve,
            q_string,
            ..
        } => {
            let curve = match recommended_curve.known()? {
                RecommendedCurve::P256 => Nid::X9_62_PRIME256V1,
                RecommendedCurve::P384 => Nid::SECP384R1,
                RecommendedCurve::P521 => Nid::SECP521R1,
                _ => return None,
            };
            ec(curve, q_string).ok()
        }
        _ => None,
    }
}

/// The size of an [`Object`] where it is largest. A `CK_ULONG` has half the bytes on
/// Windows: a token holds as many there, and reads them in the time that a search has.
const OWN_SIZE: usize = 120;

impl Object {
    /// The memory it takes, more or less: what the server chooses the length of, and
    /// the rest.
    fn bytes(&self) -> usize {
        let names: usize = self
            .names
            .iter()
            .map(|name| name.len() + size_of::<String>())
            .sum();
        let certificate = match &self.kind {
            Kind::Certificate(certificate) => certificate.to_der().map_or(0, |der| der.len()),
            _ => self.size(),
        };
        // The identifier is also in the places.
        OWN_SIZE + 2 * text(&self.uid).len() + self.id.len() + names + certificate
    }

    /// The length of a signature: that of the modulus, or of `r` and `s`.
    pub fn size(&self) -> usize {
        match &self.kind {
            Kind::Rsa(key) => key.size(),
            Kind::Ec(key, _) => 2 * (key.bits() as usize).div_ceil(8),
            Kind::Aes(length) => *length,
            Kind::Certificate(_) => 0,
        }
    }

    /// Whether the key may be used for that: its *Cryptographic Usage Mask* and
    /// its *State* say so. A key that is no longer *Active* still opens what it
    /// sealed; one that is not yet does nothing.
    pub fn may(&self, job: Job) -> bool {
        let (class, usage) = match job {
            Job::Sign => (CKO_PRIVATE_KEY, CryptographicUsageMask::SIGN),
            Job::Verify => (CKO_PUBLIC_KEY, CryptographicUsageMask::VERIFY),
            Job::Encrypt => (CKO_SECRET_KEY, CryptographicUsageMask::ENCRYPT),
            Job::Decrypt => (CKO_SECRET_KEY, CryptographicUsageMask::DECRYPT),
        };
        self.class == class
            && self.usage.is_none_or(|has| has.contains(usage))
            && self.usable
            && (self.active || matches!(job, Job::Verify | Job::Decrypt))
    }

    /// An attribute of the object. Those of other classes it does not have.
    pub fn attribute(&self, kind: CK_ATTRIBUTE_TYPE) -> Attribute {
        let flag = |is: bool| Attribute::Value(vec![if is { CK_TRUE } else { CK_FALSE }]);
        let number = |is: CK_ULONG| Attribute::Value(is.to_ne_bytes().to_vec());
        let secret = matches!(self.class, CKO_PRIVATE_KEY | CKO_SECRET_KEY);
        match kind {
            CKA_CLASS => return number(self.class),
            CKA_ID => return Attribute::Value(self.id.clone().into_bytes()),
            CKA_LABEL => {
                let name = self.names.first().cloned();
                return Attribute::Value(name.unwrap_or_default().into_bytes());
            }
            CKA_TOKEN => return flag(true),
            CKA_PRIVATE => return flag(secret),
            CKA_MODIFIABLE | CKA_COPYABLE | CKA_DESTROYABLE => return flag(false),
            _ => {}
        }
        if let Kind::Certificate(certificate) = &self.kind {
            let der =
                |der: Result<Vec<u8>, ErrorStack>| der.map_or(Attribute::Unknown, Attribute::Value);
            return match kind {
                CKA_CERTIFICATE_TYPE => number(CKC_X_509),
                CKA_TRUSTED => flag(false),
                CKA_VALUE => der(certificate.to_der()),
                CKA_SUBJECT => der(certificate.subject_name().to_der()),
                CKA_ISSUER => der(certificate.issuer_name().to_der()),
                CKA_SERIAL_NUMBER => {
                    let serial = certificate.serial_number().to_bn();
                    der(serial.and_then(|serial| integer(&serial)))
                }
                _ => Attribute::Unknown,
            };
        }
        match kind {
            CKA_KEY_TYPE => {
                return number(match self.kind {
                    Kind::Rsa(_) => CKK_RSA,
                    Kind::Ec(..) => CKK_EC,
                    _ => CKK_AES,
                });
            }
            CKA_SIGN if self.class != CKO_PUBLIC_KEY => return flag(self.may(Job::Sign)),
            CKA_VERIFY if self.class != CKO_PRIVATE_KEY => return flag(self.may(Job::Verify)),
            CKA_ENCRYPT if self.class != CKO_PRIVATE_KEY => return flag(self.may(Job::Encrypt)),
            CKA_DECRYPT if self.class != CKO_PUBLIC_KEY => return flag(self.may(Job::Decrypt)),
            // What the module does not do with a key.
            CKA_DERIVE => return flag(false),
            CKA_WRAP | CKA_VERIFY_RECOVER if self.class != CKO_PRIVATE_KEY => return flag(false),
            CKA_UNWRAP | CKA_SIGN_RECOVER if self.class != CKO_PUBLIC_KEY => return flag(false),
            _ => {}
        }
        if secret {
            match kind {
                CKA_SENSITIVE => return flag(true),
                CKA_EXTRACTABLE => return flag(false),
                CKA_ALWAYS_SENSITIVE => return flag(self.always_sensitive),
                CKA_NEVER_EXTRACTABLE => return flag(self.never_extractable),
                CKA_ALWAYS_AUTHENTICATE if self.class == CKO_PRIVATE_KEY => return flag(false),
                CKA_VALUE | CKA_PRIVATE_EXPONENT | CKA_PRIME_1 | CKA_PRIME_2 | CKA_EXPONENT_1
                | CKA_EXPONENT_2 | CKA_COEFFICIENT => return Attribute::Sensitive,
                _ => {}
            }
        }
        let public = match &self.kind {
            Kind::Aes(length) if kind == CKA_VALUE_LEN => return number(ulong(*length)),
            Kind::Rsa(key) => rsa_attribute(key, kind),
            // The point also with the private key: PKCS#11 has it in the public
            // one alone, but the provider of OpenSSL reads the public half of a
            // private key from it, and without it .NET takes no EC key for TLS.
            Kind::Ec(key, curve) => ec_attribute(key, *curve, kind),
            _ => Ok(None),
        };
        match public {
            Ok(Some(value)) => Attribute::Value(value),
            _ => Attribute::Unknown,
        }
    }
}

fn rsa_attribute(
    key: &PKey<Public>,
    kind: CK_ATTRIBUTE_TYPE,
) -> Result<Option<Vec<u8>>, ErrorStack> {
    let rsa = key.rsa()?;
    Ok(match kind {
        CKA_MODULUS => Some(rsa.n().to_vec()),
        CKA_PUBLIC_EXPONENT => Some(rsa.e().to_vec()),
        CKA_MODULUS_BITS => Some(ulong(key.bits() as usize).to_ne_bytes().to_vec()),
        CKA_PUBLIC_KEY_INFO => Some(key.public_key_to_der()?),
        _ => None,
    })
}

fn ec_attribute(
    key: &PKey<Public>,
    curve: Nid,
    kind: CK_ATTRIBUTE_TYPE,
) -> Result<Option<Vec<u8>>, ErrorStack> {
    Ok(match kind {
        // The curve by its name, an OBJECT IDENTIFIER.
        CKA_EC_PARAMS => Some(der(
            0x06,
            Asn1Object::from_str(curve.short_name()?)?.as_slice(),
        )),
        // The point in an OCTET STRING.
        CKA_EC_POINT => {
            let ec = key.ec_key()?;
            let form = PointConversionForm::UNCOMPRESSED;
            let mut context = BigNumContext::new()?;
            let point = ec.public_key().to_bytes(ec.group(), form, &mut context)?;
            Some(der(0x04, &point))
        }
        CKA_PUBLIC_KEY_INFO => Some(key.public_key_to_der()?),
        _ => None,
    })
}

/// A value of DER.
fn der(tag: u8, value: &[u8]) -> Vec<u8> {
    let length = value.len().to_be_bytes();
    let length = &length[value.len().leading_zeros() as usize / 8..];
    let mut all = match length {
        [] => vec![tag, 0],
        [short @ 0..0x80] => vec![tag, *short],
        // How many bytes the length has, and the length.
        _ => [&[tag, 0x80 | length.len() as u8], length].concat(),
    };
    all.extend_from_slice(value);
    all
}

/// The INTEGER of DER, in two's complement: old certificates have serial
/// numbers that are negative.
fn integer(number: &BigNumRef) -> Result<Vec<u8>, ErrorStack> {
    let negative = number.is_negative();
    let mut bytes = match negative {
        false => number.to_vec(),
        // The bits of -n are those of n - 1, each the other way.
        true => {
            let mut less = number.to_owned()?;
            less.add_word(1)?;
            less.to_vec()
        }
    };
    // The first bit is the sign.
    if bytes.first().is_none_or(|first| *first >= 0x80) {
        bytes.insert(0, 0);
    }
    if negative {
        bytes.iter_mut().for_each(|byte| *byte = !*byte);
    }
    Ok(der(0x02, &bytes))
}

/// Whether the server says that it does not know who asks.
fn refused_to_know(why: &Error) -> bool {
    matches!(why, Error::Server { reason: Some(reason), .. }
        if *reason == ResultReason::AuthenticationNotSuccessful)
}

/// The number of PKCS#11 for an error of the library or of the server, which
/// goes to the logs: a program is told no more than that number.
pub fn failed(what: &str, whom: impl fmt::Display, why: &Error) -> CK_RV {
    log::error!("{what}, {whom}: {why}");
    match why {
        Error::Server {
            reason: Some(Enumerated::Known(reason)),
            ..
        } => match reason {
            ResultReason::PermissionDenied
            | ResultReason::WrongKeyLifecycleState
            | ResultReason::IncompatibleCryptographicUsageMask => CKR_KEY_FUNCTION_NOT_PERMITTED,
            ResultReason::ItemNotFound
            | ResultReason::ObjectNotFound
            | ResultReason::ObjectDestroyed => CKR_KEY_HANDLE_INVALID,
            ResultReason::CryptographicFailure if what == "Decrypt" => CKR_ENCRYPTED_DATA_INVALID,
            _ => CKR_FUNCTION_FAILED,
        },
        _ => match why.kind() {
            ErrorKind::Connection
            | ErrorKind::Timeout
            | ErrorKind::Tls
            | ErrorKind::Http
            | ErrorKind::PoolTimeout => CKR_DEVICE_ERROR,
            _ => CKR_FUNCTION_FAILED,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_number_is_written_in_der() {
        let written = |number: &str| integer(&BigNum::from_dec_str(number).unwrap()).unwrap();
        for (number, bytes) in [
            ("0", &[2, 1, 0][..]),
            ("127", &[2, 1, 0x7f]),
            ("128", &[2, 2, 0, 0x80]),
            ("-1", &[2, 1, 0xff]),
            ("-128", &[2, 1, 0x80]),
            ("-129", &[2, 2, 0xff, 0x7f]),
            ("-256", &[2, 2, 0xff, 0]),
        ] {
            assert_eq!(written(number), bytes, "{number}");
        }
        let long = BigNum::from_slice(&[0xff; 255]).unwrap();
        let long = integer(&long).unwrap();
        assert_eq!(long[..6], [2, 0x82, 1, 0, 0, 0xff]);
        assert_eq!(long.len(), 4 + 256);
        assert_eq!(der(4, &[1; 200])[..4], [4, 0x81, 200, 1]);
    }

    #[test]
    fn a_list_without_an_end_is_an_error() {
        let endless = every_one(|received| Ok((vec![received.to_string().into()], None)));
        assert_eq!(endless, Err(CKR_DEVICE_ERROR));
        // The same page again is an end, and not that they are all.
        let (some, why) = every_one(|_| Ok((vec!["1".into()], None))).unwrap();
        assert_eq!(some, ["1".into()]);
        assert!(why.is_some());
    }

    #[test]
    fn a_list_is_of_identifiers_of_the_kind_they_came() {
        let id = Identifier::Id("1".into());
        let reference = Identifier::Reference("2".into());
        let list = |ids: &[Identifier]| every_one(|_| Ok((ids.to_vec(), Some(ids.len() as i32))));
        let both = [id.clone(), reference.clone()];
        assert_eq!(list(&both), Ok((both.to_vec(), None)));
        for other in [Identifier::Index(1), Identifier::Name("1".into())] {
            assert_eq!(list(&[id.clone(), other]), Err(CKR_DEVICE_ERROR));
        }
        // A link says no kind: it is that of the object that has it.
        let name = Identifier::Name("2".into());
        assert_eq!(linked(reference.clone(), &id), Some("2".into()));
        assert_eq!(linked(reference.clone(), &reference), Some(reference));
        assert_eq!(linked(name, &id), None);
    }

    #[test]
    fn a_list_of_long_identifiers_has_an_end() {
        let mut pages = 0;
        let long = every_one(|received| {
            pages += 1;
            Ok((
                vec![format!("{received}{}", "0".repeat(1 << 20)).into()],
                None,
            ))
        });
        assert_eq!((long, pages), (Err(CKR_DEVICE_ERROR), 64));
    }

    #[test]
    fn what_a_token_remembers_has_an_end() {
        let object = |uid: &str, name: usize| {
            Arc::new(Object {
                names: vec!["a".repeat(name)],
                ..aes(uid)
            })
        };
        let mut objects = Objects::default();
        let most = 3 * object("1", 1000).bytes();
        assert_eq!(objects.keep(object("1", 1000), most), Ok(1));
        assert_eq!(objects.keep(object("2", 1000), most), Ok(2));
        // Read again, it takes the place it had.
        for name in [2000, 10, 2000, 1000] {
            assert_eq!(objects.keep(object("1", name), most), Ok(1));
        }
        assert_eq!(objects.keep(object("3", 1001), most), Err(CKR_DEVICE_ERROR));
        assert_eq!(objects.keep(object("3", 1000), most), Ok(3));
        assert_eq!((objects.all.len(), objects.bytes), (3, most));
    }

    #[test]
    fn what_is_remembered_of_the_labels_has_an_end() {
        let (hour, now) = (Duration::from_secs(3600), Instant::now());
        let label = |name: &str| (CKO_SECRET_KEY, name.to_string());
        let found = |length: usize| (now, vec![Identifier::from("a".repeat(length))]);
        let most = 3 * Labels::taken(&label("1"), &found(1000).1);
        let mut labels = Labels::default();
        let names = |labels: &Labels| {
            let mut all: Vec<String> = labels.all.keys().map(|label| label.1.clone()).collect();
            all.sort();
            all.concat()
        };
        for name in ["1", "2", "3", "2", "2"] {
            labels.keep(label(name), found(1000), hour, most);
        }
        assert_eq!((&*names(&labels), labels.bytes), ("123", most));
        // Those whose time ended leave first.
        let old = now.checked_sub(hour).unwrap();
        labels.all.get_mut(&label("1")).unwrap().0 = old;
        labels.keep(label("4"), found(1000), hour, most);
        assert_eq!((&*names(&labels), labels.bytes), ("234", most));
        // Then all, and what does not fit alone is not remembered.
        labels.keep(label("5"), found(1000), hour, most);
        assert_eq!((&*names(&labels), labels.bytes), ("5", most / 3));
        labels.keep(label("5"), found(4000), hour, most);
        assert_eq!((labels.all.len(), labels.bytes), (0, 0));
        labels.forget(&label("5"));
    }

    /// The figures of [`config::FIND`] and of docs/pkcs11.md: a search that works is
    /// not cut, however much the token has.
    #[test]
    fn the_largest_token_is_read_in_the_time_a_search_has() {
        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
        let key = EcKey::generate(&group).unwrap();
        let key = EcKey::from_public_key(&group, key.public_key()).unwrap();
        let half = Object {
            kind: Kind::Ec(PKey::from_ec_key(key).unwrap(), Nid::X9_62_PRIME256V1),
            names: vec!["web".into()],
            ..aes("40af5391-1ebe-4443-a243-f559cc30988b")
        };
        assert!(size_of::<Object>() <= OWN_SIZE);
        let pairs = MOST_KEPT / (2 * half.bytes());
        assert_eq!(pairs / 100_000, 8, "some 850,000, as docs/pkcs11.md says");
        // Get Attributes of the private key and, twice, that and Get of the public one.
        let requests = u32::try_from(5 * pairs).unwrap();
        assert!(requests * Duration::from_millis(20) < config::FIND);
    }

    fn aes(uid: &str) -> Object {
        Object {
            uid: uid.into(),
            class: CKO_SECRET_KEY,
            kind: Kind::Aes(32),
            id: uid.into(),
            names: Vec::new(),
            usage: None,
            active: true,
            usable: true,
            always_sensitive: true,
            never_extractable: true,
        }
    }

    #[test]
    fn a_token_that_ends_keeps_no_object() {
        let token = Token::new(&Server {
            name: "one".into(),
            builder: kmipkit::Client::builder("localhost"),
            asks_for: None,
            pool: 1,
            find_timeout: Duration::MAX,
            exchange_timeout: Duration::MAX,
            remember_labels: None,
            address: "localhost:5696".into(),
        });
        lock(&token.objects).all.push(Arc::new(aes("1")));
        assert!(token.object(1).is_some());
        token.close();
        assert!(token.object(1).is_none());
    }
}
