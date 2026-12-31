//! Data encrypted under an old key, encrypted under the one in use
//! (decision 0040). A server may answer that all went well and have
//! encrypted something else, so nothing is given that was not read again;
//! and the plaintext reaches the program's memory only if it says so, in
//! [`Secret`]s that are erased.

use kmipkit::protocol::attributes::{Attribute, CryptographicParameters};
use kmipkit::protocol::operations::{
    Data, DecryptRequest, EncryptRequest, EncryptResponse, GetAttributesResponse,
};
use kmipkit::protocol::{Enumerated, Identifier};
use kmipkit::spec::{
    self, BlockCipherMode, CryptographicAlgorithm, Enumeration, LinkType, Operation, Tag,
};
use kmipkit::{Client, Error, Secret};

use crate::inventory::{Against, of_the_kind};
use crate::migration::links;
use crate::rotation::{
    AnyClient, Failed, as_recipe, ends, find, is_pair, kind_of, linked, now, today, unread,
};
use crate::{Guard, KeyError, Mode, RulesToday};

/// Data encrypted by a server, with all that *Decrypt* needs to read it:
/// what a program keeps.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Encrypted {
    /// The key that encrypted it, as *Encrypt* answered; not its name, which
    /// leads to another key after a rotation or a migration.
    pub unique_identifier: Identifier,
    /// The data, encrypted.
    pub data: Vec<u8>,
    /// *IV/Counter/Nonce*, if there is one.
    pub iv_counter_nonce: Option<Vec<u8>>,
    /// *Authenticated Encryption Tag*, if there is one.
    pub authenticated_encryption_tag: Option<Vec<u8>>,
    /// *Authenticated Encryption Additional Data*, if it was encrypted with
    /// any.
    pub authenticated_encryption_additional_data: Option<Vec<u8>>,
    /// The *Cryptographic Parameters* it was encrypted with; `None`: the
    /// key's own.
    pub cryptographic_parameters: Option<CryptographicParameters>,
}

impl Encrypted {
    /// `data` encrypted by the key `unique_identifier`, with nothing else:
    /// the rest is set by the methods below.
    pub fn new(unique_identifier: impl Into<Identifier>, data: impl Into<Vec<u8>>) -> Encrypted {
        Encrypted {
            unique_identifier: unique_identifier.into(),
            data: data.into(),
            iv_counter_nonce: None,
            authenticated_encryption_tag: None,
            authenticated_encryption_additional_data: None,
            cryptographic_parameters: None,
        }
    }

    /// Sets [`iv_counter_nonce`](Encrypted::iv_counter_nonce).
    pub fn iv(mut self, iv: impl Into<Vec<u8>>) -> Encrypted {
        self.iv_counter_nonce = Some(iv.into());
        self
    }

    /// Sets [`authenticated_encryption_tag`](Encrypted::authenticated_encryption_tag).
    pub fn tag(mut self, tag: impl Into<Vec<u8>>) -> Encrypted {
        self.authenticated_encryption_tag = Some(tag.into());
        self
    }

    /// Sets [`authenticated_encryption_additional_data`](Encrypted::authenticated_encryption_additional_data).
    pub fn additional_data(mut self, data: impl Into<Vec<u8>>) -> Encrypted {
        self.authenticated_encryption_additional_data = Some(data.into());
        self
    }

    /// Sets [`cryptographic_parameters`](Encrypted::cryptographic_parameters).
    pub fn parameters(mut self, parameters: CryptographicParameters) -> Encrypted {
        self.cryptographic_parameters = Some(parameters);
        self
    }

    fn mode(&self) -> Option<BlockCipherMode> {
        mode(self.cryptographic_parameters.as_ref())
    }

    /// The same, with no field that is there and empty: a program, or a
    /// server, may say so that it has none.
    fn without_empty(&self) -> Encrypted {
        let mut data = self.clone();
        for field in [
            &mut data.iv_counter_nonce,
            &mut data.authenticated_encryption_tag,
            &mut data.authenticated_encryption_additional_data,
        ] {
            field.take_if(|bytes| bytes.is_empty());
        }
        data
    }

    /// The fewest bytes its plaintext can have, and so what encrypts it
    /// again: without its tag and its IV, if they are not apart, and without
    /// the padding of a mode that pads.
    fn at_least(&self) -> usize {
        const BLOCK: usize = 16;
        let whole = self.authenticated_encryption_tag.is_some()
            || self.mode() == Some(BlockCipherMode::Ctr);
        let outside = [whole, self.iv_counter_nonce.is_some()];
        let inside = outside.iter().filter(|apart| !**apart).count();
        self.data.len().saturating_sub(inside * BLOCK)
    }

    /// The *Decrypt* that reads it.
    fn decrypt(&self) -> DecryptRequest {
        DecryptRequest::default().with(|made| {
            made.unique_identifier = Some(self.unique_identifier.clone());
            made.cryptographic_parameters = self.cryptographic_parameters.clone();
            made.data = Some(self.data.clone().into());
            made.iv_counter_nonce = self.iv_counter_nonce.clone();
            made.authenticated_encryption_additional_data =
                self.authenticated_encryption_additional_data.clone();
            made.authenticated_encryption_tag = self.authenticated_encryption_tag.clone();
        })
    }
}

fn mode(parameters: Option<&CryptographicParameters>) -> Option<BlockCipherMode> {
    parameters?.block_cipher_mode?.known()
}

/// What *Encrypt* answered, with its IV and its tag. The additional data and
/// the parameters, which an answer does not have, are to be set. Fails if
/// the answer has no data or does not name the key, as that of an *Ephemeral*
/// request or of a part of several.
impl TryFrom<EncryptResponse> for Encrypted {
    type Error = Error;

    fn try_from(answer: EncryptResponse) -> Result<Encrypted, Error> {
        let (Some(id), Some(data)) = (answer.unique_identifier, answer.data) else {
            return Err(Error::UnexpectedResponse(
                "the answer of Encrypt has no data, or does not name the key".to_string(),
            ));
        };
        Ok(Encrypted {
            iv_counter_nonce: answer.iv_counter_nonce,
            authenticated_encryption_tag: answer.authenticated_encryption_tag,
            ..Encrypted::new(id, data.to_vec())
        })
    }
}

/// An old key, and how the data under it was encrypted: what the program
/// knows of it, and not what the data says ([`ReencryptOptions::old_keys`]).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct OldKey {
    /// The key.
    pub unique_identifier: Identifier,
    /// The *Cryptographic Parameters* the data under it has to say, all of them;
    /// `None`: it has to say none, and they are the key's own.
    pub cryptographic_parameters: Option<CryptographicParameters>,
}

impl OldKey {
    /// The key `unique_identifier`, whose data says no parameters.
    pub fn new(unique_identifier: impl Into<Identifier>) -> OldKey {
        OldKey {
            unique_identifier: unique_identifier.into(),
            cryptographic_parameters: None,
        }
    }

    /// Sets [`cryptographic_parameters`](OldKey::cryptographic_parameters).
    pub fn parameters(mut self, parameters: CryptographicParameters) -> OldKey {
        self.cryptographic_parameters = Some(parameters);
        self
    }
}

/// How a [`Guard::reencrypt`] is done.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct ReencryptOptions {
    /// Whether the plaintext comes to this program, to be sent back: the
    /// only way with a server that does not keep it between two requests of
    /// a message, as Cosmian KMS 5.30.0. It is erased afterwards, and never
    /// given nor logged. `false` by default: then such a server is an error,
    /// [`KeyError::PlaintextNeeded`].
    pub through_the_client: bool,
    /// The *Cryptographic Parameters* to encrypt with under the key in use;
    /// `None` (the default): the key's own. Those of the old data are not
    /// taken: they may be of another algorithm. For a mode with an IV, KMIP
    /// asks for *Random IV* here, or among the key's own, for the server to
    /// make it. GCM, CCM, CTR, OFB, CFB or ChaCha20 without the IV in the
    /// answer is an error.
    /// Those a rule refuses for this key are too, if the guard
    /// [enforces](Mode::Enforce), also if they are the key's own.
    pub cryptographic_parameters: Option<CryptographicParameters>,
    /// The old keys whose data is encrypted again, each with the parameters of
    /// its data (from 1.6.0 on): the key and the parameters that `data` says
    /// have to be those of one of them. A key whose data has several is there
    /// once for each. Empty by default: then the key has to be the one in use,
    /// or one it replaced, as the server's links say, and the data has to have
    /// a tag that the server checks. Data in a mode that does not authenticate,
    /// or of a key the server does not link, needs its key here.
    pub old_keys: Vec<OldKey>,
}

impl ReencryptOptions {
    /// Sets [`through_the_client`](ReencryptOptions::through_the_client).
    pub fn through_the_client(mut self, allowed: bool) -> ReencryptOptions {
        self.through_the_client = allowed;
        self
    }

    /// Sets [`cryptographic_parameters`](ReencryptOptions::cryptographic_parameters).
    pub fn parameters(mut self, parameters: CryptographicParameters) -> ReencryptOptions {
        self.cryptographic_parameters = Some(parameters);
        self
    }

    /// Adds one of the [`old_keys`](ReencryptOptions::old_keys).
    pub fn old_key(mut self, key: OldKey) -> ReencryptOptions {
        self.old_keys.push(key);
        self
    }
}

/// How far back the keys that the one in use replaced are followed: one
/// request each.
const MOST_REPLACED: usize = 64;

/// The shortest *Authenticated Encryption Tag* taken for one, in bytes, if the
/// parameters say no length: 96 bits, as NIST SP 800-38D asks for a tag of any
/// use.
const SHORTEST_TAG: usize = 12;

fn not_accepted(why: String) -> KeyError {
    KeyError::Client(Error::Refused(format!("the data is not decrypted: {why}")))
}

/// Fails if `data` is not of a key, with the parameters, that the program
/// accepts: what the data says of itself is not believed. `key` is the one in
/// use, with the attributes `read`.
async fn accepted(
    client: &mut AnyClient<'_>,
    data: &Encrypted,
    options: &ReencryptOptions,
    key: &Identifier,
    read: &GetAttributesResponse,
) -> Result<(), KeyError> {
    let id = &data.unique_identifier;
    let is = |other: &Identifier| other.to_string() == id.to_string();
    let said = data.cryptographic_parameters.as_ref();
    let listed = !options.old_keys.is_empty();
    let mut of_the_key = is(key).then(|| read.clone());
    if listed {
        let mut its = options
            .old_keys
            .iter()
            .filter(|old| is(&old.unique_identifier))
            .peekable();
        if its.peek().is_none() {
            return Err(not_accepted(format!(
                "its key, {id}, is none of the old keys given"
            )));
        }
        if !its.any(|old| old.cryptographic_parameters.as_ref() == said) {
            return Err(not_accepted(format!(
                "its Cryptographic Parameters are not those given for its key, {id}"
            )));
        }
    } else if of_the_key.is_none() {
        of_the_key = Some(replaced(client, id, key, read).await?);
    }
    use BlockCipherMode::{Aead, Ccm, Gcm};
    let with_a_tag =
        |mode: Enumerated<BlockCipherMode>| matches!(mode.known(), Some(Gcm | Ccm | Aead));
    // The parameters win over the key's own, which are read only if needed: for
    // the mode, or for the length of its tag.
    let enough = said.is_some_and(|said| {
        said.block_cipher_mode
            .is_some_and(|mode| !with_a_tag(mode) || said.tag_length.is_some())
    });
    let wanted = [Tag::CryptographicParameters, Tag::CryptographicAlgorithm];
    if of_the_key.is_none() && !enough {
        of_the_key = match client.attributes(id, wanted.map(Into::into)).await {
            Err(why) if why.lost() => return Err(why.into()),
            read => read.ok(),
        };
    }
    let attributes = of_the_key.iter().flat_map(|read| &read.attributes);
    let own = attributes.clone().find_map(|item| match item {
        Attribute::CryptographicParameters(own) => Some(own),
        _ => None,
    });
    let all = [said, own];
    let algorithm = all
        .iter()
        .flatten()
        .find_map(|one| one.cryptographic_algorithm);
    let algorithm = algorithm.or_else(|| {
        attributes.clone().find_map(|item| match item {
            Attribute::CryptographicAlgorithm(found) => Some(*found),
            _ => None,
        })
    });
    let algorithm = algorithm.and_then(|found| found.known());
    let mode = all.iter().flatten().find_map(|one| one.block_cipher_mode);
    let authenticates = match mode {
        Some(mode) => with_a_tag(mode),
        None => algorithm == Some(CryptographicAlgorithm::ChaCha20Poly1305),
    };
    let tag = data.authenticated_encryption_tag.as_ref();
    let tag = tag.map_or(0, Vec::len);
    // As long as they say. Only who gave the key can say that it may be shorter
    // than the shortest, and nobody that there is none.
    let whole = match all.iter().flatten().find_map(|one| one.tag_length) {
        Some(length) if usize::try_from(length) != Ok(tag) => false,
        Some(_) if listed => tag > 0,
        _ => tag >= SHORTEST_TAG,
    };
    let why = match (authenticates, mode) {
        (true, _) if whole => return Ok(()),
        (true, _) if tag != 0 => {
            format!("its Authenticated Encryption Tag has {tag} bytes: it has to be whole")
        }
        (true, _) => "it has no Authenticated Encryption Tag".to_string(),
        // The key was given for data like this.
        _ if listed => return Ok(()),
        // The server says how, and is given a tag to check.
        (false, None) if whole && algorithm != Some(CryptographicAlgorithm::ChaCha20) => {
            return Ok(());
        }
        (false, Some(mode)) => {
            format!("nothing authenticates it, in the mode {mode}")
        }
        (false, None) => "it has no Authenticated Encryption Tag that is checked".to_string(),
    };
    Err(not_accepted(match listed {
        true => why,
        false => format!(
            "{why}; whether it is as {id} encrypted it is not known. If it is, give {id} among the old keys, with its Cryptographic Parameters"
        ),
    }))
}

/// The attributes of the key `id`, if the one in use, `key`, replaced it, or one
/// that it replaced did: as the links say, from the key in use back.
async fn replaced(
    client: &mut AnyClient<'_>,
    id: &Identifier,
    key: &Identifier,
    read: &GetAttributesResponse,
) -> Result<GetAttributesResponse, KeyError> {
    let wanted = [
        Tag::Link,
        Tag::ReplacedObjectLink,
        Tag::CryptographicParameters,
        Tag::CryptographicAlgorithm,
    ];
    let mut at = key.clone();
    let mut back = links(read, LinkType::ReplacedObjectLink);
    for _ in 0..MOST_REPLACED {
        let next = match back.iter().position(|one| *one == id.to_string()) {
            Some(found) => back.swap_remove(found),
            None if back.len() == 1 => back.remove(0),
            None => break,
        };
        let found = next == id.to_string();
        at = linked(next, &at);
        let read = match client.attributes(&at, wanted.map(Into::into)).await {
            Ok(read) => read,
            Err(why) if why.lost() => return Err(why.into()),
            Err(_) => break,
        };
        if found {
            return Ok(read);
        }
        back = links(&read, LinkType::ReplacedObjectLink);
    }
    Err(not_accepted(format!(
        "no link of the server says that {key}, the key in use, replaced its key, {id}. If it is an old one of yours, give it among the old keys, with its Cryptographic Parameters"
    )))
}

/// How the new data is encrypted.
struct Target<'a> {
    key: Identifier,
    parameters: Option<&'a CryptographicParameters>,
    /// The mode of those, or of the key's own.
    mode: Option<BlockCipherMode>,
    /// The algorithms of the key and of the parameters: a ChaCha20 has no
    /// mode.
    algorithms: [Option<CryptographicAlgorithm>; 2],
    additional_data: Option<&'a Vec<u8>>,
}

impl Target<'_> {
    fn encrypt(&self, data: Data) -> EncryptRequest {
        EncryptRequest::default().with(|made| {
            made.unique_identifier = Some(self.key.clone());
            made.cryptographic_parameters = self.parameters.cloned();
            made.data = Some(data);
            made.authenticated_encryption_additional_data = self.additional_data.cloned();
        })
    }

    /// What the server answered to [`encrypt`](Target::encrypt), if it has
    /// what it was asked for.
    fn encrypted(&self, answer: EncryptResponse) -> Result<Encrypted, KeyError> {
        let key = &self.key;
        let wrong = |why: &str| KeyError::WrongData(format!("what {key} encrypted {why}"));
        let data = answer.data.ok_or_else(|| wrong("did not come"))?;
        let mode = self.mode;
        let authenticates = matches!(
            mode,
            Some(BlockCipherMode::Gcm | BlockCipherMode::Ccm | BlockCipherMode::Aead)
        ) || self
            .algorithms
            .contains(&Some(CryptographicAlgorithm::ChaCha20Poly1305));
        let needs_iv = authenticates || self.needs_iv();
        let tag = answer
            .authenticated_encryption_tag
            .filter(|tag| !tag.is_empty());
        if tag.is_none() && (self.additional_data.is_some() || authenticates) {
            return Err(wrong(
                "has no Authenticated Encryption Tag: the mode does not authenticate it, nor its additional data",
            ));
        }
        // One used twice with a key gives the data away, and a server that
        // does not say it may use one of its own for all.
        let iv = answer.iv_counter_nonce.filter(|iv| !iv.is_empty());
        if iv.is_none() && (tag.is_some() || needs_iv) {
            return Err(wrong(
                "came without its IV/Counter/Nonce: ask for Random IV in the Cryptographic Parameters",
            ));
        }
        Ok(Encrypted {
            unique_identifier: key.clone(),
            data: data.to_vec(),
            iv_counter_nonce: iv,
            authenticated_encryption_tag: tag,
            authenticated_encryption_additional_data: self.additional_data.cloned(),
            cryptographic_parameters: self.parameters.cloned(),
        })
    }

    /// Whether the key and the IV make a stream, of all the data or of its
    /// first block: one that does not say that it authenticates.
    fn needs_iv(&self) -> bool {
        use BlockCipherMode::{Cfb, Ctr, Ofb};
        matches!(self.mode, Some(Ctr | Ofb | Cfb))
            || self
                .algorithms
                .contains(&Some(CryptographicAlgorithm::ChaCha20))
    }

    /// Fails if two of `all`, encrypted with one key, have the same IV in a
    /// mode where that gives the data away.
    fn fresh(&self, all: &[&Encrypted]) -> Result<(), KeyError> {
        let key = self.key.to_string();
        let mut seen = Vec::new();
        for data in all {
            let stream = data.authenticated_encryption_tag.is_some() || self.needs_iv();
            if !stream || data.unique_identifier.to_string() != key {
                continue;
            }
            let iv = data.iv_counter_nonce.as_ref();
            if iv.is_some() && seen.contains(&iv) {
                return Err(KeyError::WrongData(format!(
                    "what {key} encrypted has the IV/Counter/Nonce of other data of that key: one used twice gives both away"
                )));
            }
            seen.push(iv);
        }
        Ok(())
    }

    /// Each of `all` encrypted again without its plaintext leaving the
    /// server, in one message.
    async fn inside(
        &self,
        client: &mut AnyClient<'_>,
        all: &[&Encrypted],
    ) -> Result<Result<Vec<Encrypted>, KeyError>, Failed> {
        let encrypt = self.encrypt(Data::OutputOf(spec::Data::Decrypt.into()));
        let pairs: Vec<_> = all
            .iter()
            .map(|data| (data.decrypt(), encrypt.clone()))
            .collect();
        let answers = client.decrypt_then_encrypt(&pairs).await?;
        if answers
            .iter()
            .any(|(decrypted, _)| decrypted.data.is_some())
        {
            return Ok(Err(needed(
                "it gives it although it is asked not to (Ephemeral)",
            )));
        }
        let encrypted = answers
            .into_iter()
            .map(|(_, answer)| self.encrypted(answer));
        Ok(encrypted.collect())
    }

    /// Tries [`inside`](Target::inside) with random data of the library's
    /// own, which can be read to see that it is the same: the program's
    /// cannot. Gives it, and what the new key encrypted of it.
    async fn try_inside(&self, client: &mut AnyClient<'_>) -> Result<Trial, KeyError> {
        let mut random = [0; 32];
        openssl::rand::rand_bytes(&mut random)
            .map_err(|why| Error::Refused(format!("no random bytes: {why}")))?;
        let random: Secret<Vec<u8>> = Secret::from(random);
        let encrypted = client.send(&self.encrypt(random.clone().into())).await?;
        let encrypted = self.encrypted(encrypted)?;
        let trial = Trial { random, encrypted };
        let again = match self.inside(client, &[&trial.encrypted]).await {
            Ok(again) => again?,
            Err(why) if why.lost() => return Err(why.into()),
            Err(why) => return Err(needed(&why.to_string())),
        };
        self.fresh(&[&trial.encrypted, &again[0]])?;
        trial.is_in(client, &again[0]).await?;
        bound(client, &again[0]).await?;
        Ok(trial)
    }
}

/// Random data, and what the new key encrypted of it.
struct Trial {
    random: Secret<Vec<u8>>,
    encrypted: Encrypted,
}

impl Trial {
    /// Fails if `again` is not the random data.
    async fn is_in(&self, client: &mut AnyClient<'_>, again: &Encrypted) -> Result<(), KeyError> {
        match client.send(&again.decrypt()).await {
            Ok(read) if read.data.as_ref() == Some(&self.random) => Ok(()),
            Ok(_) => Err(needed(
                "it said it did, and encrypted something else (it was tried with random data)",
            )),
            Err(why) if why.lost() => Err(why.into()),
            Err(why) => Err(needed(&format!(
                "what it encrypted cannot be decrypted: {why}"
            ))),
        }
    }
}

fn needed(why: &str) -> KeyError {
    KeyError::PlaintextNeeded(format!(
        "the server does not re-encrypt without giving the plaintext to the program, which did not allow it: {why}"
    ))
}

/// Fails if `data`, which opens, opens with other additional data too: the
/// server took it and left it out of the tag.
async fn bound(client: &mut AnyClient<'_>, data: &Encrypted) -> Result<(), KeyError> {
    let Some(additional) = &data.authenticated_encryption_additional_data else {
        return Ok(());
    };
    let mut other = data.clone();
    other.authenticated_encryption_additional_data = Some([&additional[..], b"?"].concat());
    match client.send(&other.decrypt()).await {
        Ok(_) => Err(KeyError::WrongData(format!(
            "what {} encrypted opens with other additional data: the server does not authenticate it",
            data.unique_identifier
        ))),
        Err(why) if why.lost() => Err(why.into()),
        Err(_) => Ok(()),
    }
}

impl Guard {
    /// Encrypts `data`, which an old key encrypted, under the key in use
    /// named `name`, which has to be what the recipe `recipe` says now
    /// ([`migrate`](Guard::migrate) first). `None` if that key encrypted it
    /// already, with the same parameters: there is nothing to do. The *Authenticated
    /// Encryption Additional Data* is kept. Both keys are symmetric ones.
    ///
    /// By default the plaintext does not leave the server: *Decrypt*, with
    /// *Ephemeral*, and *Encrypt* of its output go in one message. A server
    /// may say it did and have encrypted something else, so each call tries
    /// it first with random data and reads that back, and fails with
    /// [`KeyError::PlaintextNeeded`] if it is not the same; then the
    /// program's data is encrypted, with the random data again in the same
    /// message, and the server is asked to open the result. With [`through_the_client`](ReencryptOptions::through_the_client)
    /// the plaintext comes to this program and goes back, the result is
    /// decrypted and compared, and both are erased.
    ///
    /// It gives nothing that was not checked: if it fails, the program keeps
    /// the data it has. If it does not, the program **stores the new data
    /// whole before it lets go of the old**. The old key is needed until the
    /// last of its data is encrypted again; nothing here says when that is.
    ///
    /// A mode that does not authenticate (CBC, CTR) decrypts to something
    /// with the wrong IV or key too, and that is what is encrypted again:
    /// `data` has to be whole.
    ///
    /// **What `data` says of its key and its *Cryptographic Parameters* is not
    /// believed** (from 1.6.0 on), since the new data has a good tag whatever the
    /// old was. The key has to be the one in use or one it replaced, as the
    /// links of the server say, and the data has to have a tag; or both have to
    /// be those of one of the [`old_keys`](ReencryptOptions::old_keys) given.
    /// Otherwise it is refused ([`ErrorKind::Refused`](kmipkit::ErrorKind::Refused)),
    /// and not decrypted.
    pub fn reencrypt(
        &self,
        client: &mut Client,
        recipe: &str,
        name: &str,
        data: &Encrypted,
        options: &ReencryptOptions,
    ) -> Result<Option<Encrypted>, KeyError> {
        let client = &mut AnyClient::of(client);
        let ended = now(self.reencrypted(client, recipe, name, data, options));
        client.ended(ended)
    }

    /// [`reencrypt`](Guard::reencrypt), with the asynchronous client.
    #[cfg(feature = "tokio")]
    pub async fn reencrypt_async(
        &self,
        client: &mut kmipkit::aio::Client,
        recipe: &str,
        name: &str,
        data: &Encrypted,
        options: &ReencryptOptions,
    ) -> Result<Option<Encrypted>, KeyError> {
        let client = &mut AnyClient::of_async(client);
        let ended = self.reencrypted(client, recipe, name, data, options).await;
        client.ended(ended)
    }

    pub(crate) async fn reencrypted(
        &self,
        client: &mut AnyClient<'_>,
        recipe: &str,
        name: &str,
        data: &Encrypted,
        options: &ReencryptOptions,
    ) -> Result<Option<Encrypted>, KeyError> {
        let policies = self.as_it_is();
        let (recipe, _) = policies.recipe(recipe)?;
        let only = "and data is re-encrypted under a symmetric key";
        if is_pair(&recipe, only)? {
            return Err(KeyError::Client(Error::Refused(format!(
                "the recipe {:?} makes a key pair, {only}",
                recipe.name()
            ))));
        }
        let against = Against::new(&policies, client.version());
        let (key, read) = find(client, name, &against.to_compare_and_use()).await?;
        let who = format!("{key}, named {name:?},");
        let kind = kind_of(&recipe);
        as_recipe(&read, &recipe, kind, policies.tag(), client.version(), &who)?;
        let dates = [Tag::ProtectStopDate, Tag::DeactivationDate];
        if let Some(tag) = unread(&read, &dates) {
            let tag = tag.name();
            return Err(KeyError::NotKnown(format!(
                "the {tag} of {who} cannot be read"
            )));
        }
        if let Some((tag, end)) = ends(&read).into_iter().find(|(_, end)| *end <= today()) {
            return Err(KeyError::Expired(format!(
                "{who} protects no more data: its {} is {end} (seconds since 1970)",
                tag.name()
            )));
        }
        let parameters = options.cryptographic_parameters.as_ref();
        let own = read.attributes.iter().find_map(|item| match item {
            Attribute::CryptographicParameters(own) => Some(own),
            _ => None,
        });
        let before = data.cryptographic_parameters.as_ref();
        // Nothing was asked for, and the key says nothing: there is no reason
        // to change what the program chose then.
        let same = parameters == before
            || (parameters.is_none() && own.is_none_or(|own| Some(own) == before));
        if key.to_string() == data.unique_identifier.to_string() && same {
            return Ok(None);
        }
        // The hook sees what an Encrypt writes, which is not the key's type,
        // its name nor its own parameters. As there, what nobody says is not
        // refused. Nor does the recipe say all of the key that a rule may refuse.
        for rules in [
            against.rules(kind, &read, of_the_kind),
            against.rules_to_use(Operation::Encrypt, kind, &read, parameters),
        ] {
            if let RulesToday::Refused {
                policy,
                rule,
                message,
            } = rules
                && policies.mode() == Mode::Enforce
            {
                return Err(KeyError::Client(Error::Refused(format!(
                    "{who} does not encrypt so: policy {policy:?}, rule {rule:?}: {message}"
                ))));
            }
        }
        let data = &data.without_empty();
        accepted(client, data, options, &key, &read).await?;
        let algorithm = read.attributes.iter().find_map(|item| match item {
            Attribute::CryptographicAlgorithm(found) => found.known(),
            _ => None,
        });
        let asked = parameters.and_then(|asked| asked.cryptographic_algorithm);
        let target = Target {
            key,
            parameters,
            mode: mode(parameters).or(mode(own)),
            algorithms: [algorithm, asked.and_then(|asked| asked.known())],
            additional_data: data.authenticated_encryption_additional_data.as_ref(),
        };
        let cannot = |why: Failed| match why.lost() {
            true => KeyError::from(why),
            false => KeyError::WrongData(format!(
                "what {} encrypted cannot be decrypted: {why}",
                target.key
            )),
        };
        if options.through_the_client {
            let plain = client.send(&data.decrypt()).await?.data;
            let plain = plain.ok_or_else(|| {
                let old = &data.unique_identifier;
                KeyError::NotKnown(format!("the server did not give what {old} decrypted"))
            })?;
            let encrypted = client.send(&target.encrypt(plain.clone().into())).await?;
            let encrypted = target.encrypted(encrypted)?;
            target.fresh(&[data, &encrypted])?;
            let read = client.send(&encrypted.decrypt()).await.map_err(cannot)?;
            if read.data.as_ref() != Some(&plain) {
                return Err(KeyError::WrongData(format!(
                    "what {} encrypted decrypts to something else",
                    target.key
                )));
            }
            bound(client, &encrypted).await?;
            return Ok(Some(encrypted));
        }
        let trial = target.try_inside(client).await?;
        // The trial again, in the message of the data: another server may be
        // behind the same address. After it, so that a server that names the
        // first output and not the last is found out too.
        let both = target.inside(client, &[data, &trial.encrypted]).await??;
        let [encrypted, tried] = <[Encrypted; 2]>::try_from(both).expect("one of each of two");
        target.fresh(&[data, &trial.encrypted, &encrypted, &tried])?;
        trial.is_in(client, &tried).await?;
        if encrypted.data.len() < data.at_least() {
            return Err(KeyError::WrongData(format!(
                "what {} encrypted has {} bytes, and the old data has {}: it is not all of it",
                target.key,
                encrypted.data.len(),
                data.data.len()
            )));
        }
        // That it opens, with its IV, tag and additional data: the same way,
        // and what it gives is not kept.
        target
            .inside(client, &[&encrypted])
            .await
            .map_err(cannot)??;
        Ok(Some(encrypted))
    }
}
