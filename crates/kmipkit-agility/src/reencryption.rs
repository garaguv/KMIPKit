//! Data encrypted under an old key, encrypted under the one in use
//! (decision 0040). A server may answer that all went well and have
//! encrypted something else, so nothing is given that was not read again;
//! and the plaintext reaches the program's memory only if it says so, in
//! [`Secret`]s that are erased.

use kmipkit::protocol::Identifier;
use kmipkit::protocol::attributes::{Attribute, CryptographicParameters};
use kmipkit::protocol::operations::{Data, DecryptRequest, EncryptRequest, EncryptResponse};
use kmipkit::spec::{self, BlockCipherMode, CryptographicAlgorithm, Enumeration, Operation, Tag};
use kmipkit::{Client, Error, Secret};

use crate::inventory::Against;
use crate::rotation::{
    AnyClient, Failed, as_recipe, ends, find, is_pair, kind_of, now, today, unread,
};
use crate::{Guard, KeyError, Mode, RulesToday};

/// Data encrypted by a server, with all that *Decrypt* needs to read it:
/// what a program keeps.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Encrypted {
    /// The key that encrypted it, as *Encrypt* answered; not its name, which
    /// leads to another key after a rotation or a migration.
    /// [`Guard::reencrypt`] decrypts with whatever key is here.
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
        DecryptRequest {
            unique_identifier: Some(self.unique_identifier.clone()),
            cryptographic_parameters: self.cryptographic_parameters.clone(),
            data: Some(self.data.clone().into()),
            iv_counter_nonce: self.iv_counter_nonce.clone(),
            authenticated_encryption_additional_data: self
                .authenticated_encryption_additional_data
                .clone(),
            authenticated_encryption_tag: self.authenticated_encryption_tag.clone(),
            ..DecryptRequest::default()
        }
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
        EncryptRequest {
            unique_identifier: Some(self.key.clone()),
            cryptographic_parameters: self.parameters.cloned(),
            data: Some(data),
            authenticated_encryption_additional_data: self.additional_data.cloned(),
            ..EncryptRequest::default()
        }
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
    /// **`data` is taken as it is**: its key and its *Cryptographic
    /// Parameters* are not compared with those of `name`, and the new data has
    /// a good tag whatever the old was. If somebody else may write where the
    /// program keeps its data, the program looks first at whether the
    /// identifier is of a key that `name` had, and gives the parameters it
    /// knows instead of those it kept.
    pub fn reencrypt(
        &self,
        client: &mut Client,
        recipe: &str,
        name: &str,
        data: &Encrypted,
        options: &ReencryptOptions,
    ) -> Result<Option<Encrypted>, KeyError> {
        now(self.reencrypted(&mut AnyClient::Sync(client), recipe, name, data, options))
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
        self.reencrypted(&mut AnyClient::Async(client), recipe, name, data, options)
            .await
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
        // refused.
        if let RulesToday::Refused {
            policy,
            rule,
            message,
        } = against.rules_to_use(Operation::Encrypt, kind, &read, parameters)
            && policies.mode() == Mode::Enforce
        {
            return Err(KeyError::Client(Error::Refused(format!(
                "{who} does not encrypt so: policy {policy:?}, rule {rule:?}: {message}"
            ))));
        }
        let data = &data.without_empty();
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
