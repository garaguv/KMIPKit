//! The certificates of a server (decision 0059), against the fake server of
//! the library's tests, which is a certificate authority here: which expire
//! soon, and a renewal that never loses the old one nor the new one.

mod keys;

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use keys::fake::{Shared, authority};
use keys::{is_refused, names, sent, turns};
use kmipkit::protocol::Identifier;
use kmipkit::protocol::attributes::{Attribute, Link, Name, RevocationReason};
use kmipkit::protocol::objects::{Certificate, ManagedObject};
use kmipkit::protocol::operations::{
    AddAttributeRequest, DeleteAttributeRequest, KeyPurpose, RegisterRequest,
};
use kmipkit::spec::{
    CertificateType, CryptographicAlgorithm, Enumeration, LinkType, ObjectType, Operation,
    RevocationReasonCode, State, Tag,
};
use kmipkit::ttlv::{Ttlv, Value};
use kmipkit::{Client, Version};
use kmipkit_agility::{
    CertificateInventory, InventoryCertificate, InventoryOptions, KeyError, RenewOptions, Renewed,
    RotationProblemKind, certificates, inventory, renew_certificate,
};
use openssl::asn1::Asn1Time;
use openssl::hash::MessageDigest;
use openssl::pkey::{PKey, Private, Public};
use openssl::x509::extension::SubjectAlternativeName;
use openssl::x509::{X509, X509Name};

const DAY: u64 = 86_400;

fn connected(version: Version) -> (Client, Shared) {
    let shared = Shared::new(&[version]);
    let mut server = shared.0.lock().unwrap();
    server.issues = true;
    server.stock_certificates(version);
    drop(server);
    (Client::over(shared.clone(), version), shared)
}

fn within(client: &mut Client, days: u64) -> CertificateInventory {
    let within = Duration::from_secs(days * DAY);
    certificates(client, within, InventoryOptions::default()).unwrap()
}

fn named<'a>(found: &'a CertificateInventory, name: &str) -> &'a InventoryCertificate {
    let mut all = found.certificates.iter();
    all.find(|one| one.names.iter().any(|own| own == name))
        .unwrap_or_else(|| panic!("no {name}: {found:?}"))
}

fn id_of(client: &mut Client, name: &str) -> Identifier {
    named(&within(client, 0), name).unique_identifier.clone()
}

fn kinds(renewed: &Renewed) -> Vec<RotationProblemKind> {
    renewed.problems.iter().map(|it| it.kind).collect()
}

/// The public key of a new pair, with names of its own.
fn new_pair(client: &mut Client) -> Identifier {
    let pair = client
        .create_key_pair(CryptographicAlgorithm::Ec, 256, KeyPurpose::Sign)
        .unwrap()
        .send();
    let public = pair.unwrap().public_key_unique_identifier;
    client.activate(&public).send().unwrap();
    public
}

fn register(client: &mut Client, name: &str, value: Vec<u8>) -> Identifier {
    let request = RegisterRequest {
        object_type: ObjectType::Certificate.into(),
        attributes: vec![Attribute::Name(Name::new(name))],
        object: ManagedObject::Certificate(Certificate {
            certificate_type: CertificateType::X509.into(),
            certificate_value: value,
        }),
        protection_storage_masks: None,
    };
    client.send(&request).unwrap().unique_identifier
}

#[test]
fn it_says_which_expire_and_what_it_could_not_read() {
    for &version in Version::ALL {
        let (mut client, shared) = connected(version);
        let before = shared.0.lock().unwrap().live();
        shared.0.lock().unwrap().received.clear();
        let found = within(&mut client, 30);
        assert!(found.complete);
        assert_eq!(found.certificates.len(), 3, "the keys are not among them");
        assert_eq!(shared.0.lock().unwrap().live(), before);
        let only = [Operation::Locate, Operation::GetAttributes, Operation::Get];
        assert!(sent(&shared).iter().all(|it| only.contains(it)));

        let web = named(&found, "web");
        assert_eq!(web.expiring, Some(true));
        assert_eq!(
            web.subject.as_deref(),
            Some("CN=web.example.com, O=Example")
        );
        assert_eq!(web.issuer.as_deref(), Some("CN=Fake authority"));
        assert_eq!(web.serial_number.as_deref(), Some("1234"));
        assert_eq!(web.state, Some(State::Active));
        assert!(web.public_key.is_some());
        let lasts = web.not_after.unwrap() - web.not_before.unwrap();
        assert!((lasts - 11 * DAY as i64).abs() < 60, "{lasts}");

        let shop = named(&found, "shop");
        assert_eq!(shop.expiring, Some(false));
        assert_eq!(
            shop.alternative_names,
            ["DNS:shop.example.com", "DNS:www.shop.example.com"]
        );

        let broken = named(&found, "broken");
        assert_eq!((broken.expiring, broken.not_after), (None, None));
        let why = broken.error.as_deref().unwrap();
        assert!(why.contains("not an X.509 certificate"), "{why}");

        assert_eq!(named(&within(&mut client, 9), "web").expiring, Some(false));
        assert_eq!(
            named(&within(&mut client, 201), "shop").expiring,
            Some(true)
        );
    }
}

#[test]
fn the_time_is_looked_at_before_each_request_of_a_certificate() {
    let (mut client, shared) = connected(Version::V2_1);
    shared.0.lock().unwrap().received.clear();
    // The attributes of the first take all of it: its value is not asked for.
    shared.0.lock().unwrap().attributes_take = Duration::from_secs(1);
    let options = InventoryOptions::default().time_limit(Duration::from_millis(500));
    let found = certificates(&mut client, Duration::ZERO, options).unwrap();
    let asked = sent(&shared);
    let times = |wanted| asked.iter().filter(|it| **it == wanted).count();
    assert_eq!(
        (times(Operation::GetAttributes), times(Operation::Get)),
        (1, 0)
    );
    let over = "the time limit of 500ms is over";
    assert_eq!(found.certificates.len(), 3);
    assert!(
        found
            .certificates
            .iter()
            .all(|one| one.error.as_deref() == Some(over))
    );
}

#[test]
fn what_is_not_in_use_does_not_expire() {
    let (mut client, _) = connected(Version::V2_1);
    let web = id_of(&mut client, "web");
    let reason = RevocationReason::new(RevocationReasonCode::Superseded);
    client.revoke(&web, reason).send().unwrap();
    let web = named(&within(&mut client, 30), "web").clone();
    assert_eq!(web.expiring, Some(false), "{web:?}");
}

#[test]
fn a_connection_that_is_lost_is_an_unknown_and_not_a_no() {
    let (_, shared) = connected(Version::V2_1);
    let mut client = Client::over(
        Dropping {
            inner: shared,
            after: 4,
            lost: false,
        },
        Version::V2_1,
    );
    let found = within(&mut client, 30);
    assert_eq!(found.certificates.len(), 3);
    let last = &found.certificates[2];
    assert_eq!(last.expiring, None);
    assert!(last.error.is_some(), "{last:?}");
}

/// A connection that fails for ever after so many requests; the first of
/// those that fail gets to the server if only the answer is `lost`.
struct Dropping<T> {
    inner: T,
    after: usize,
    lost: bool,
}

impl<T: kmipkit::transport::Transport> kmipkit::transport::Transport for Dropping<T> {
    fn exchange(&mut self, request: &[u8]) -> Result<Vec<u8>, kmipkit::transport::Error> {
        let Some(left) = self.after.checked_sub(1) else {
            if std::mem::take(&mut self.lost) {
                self.inner.exchange(request)?;
            }
            let gone = std::io::Error::from(std::io::ErrorKind::ConnectionReset);
            return Err(gone.into());
        };
        self.after = left;
        self.inner.exchange(request)
    }
}

/// What a renewal without problems leaves.
fn is_in_place(client: &mut Client, renewed: &Renewed, old: &Identifier, name: &str) {
    assert_eq!(renewed.problems, []);
    let (created, replaced) = (&renewed.created, &renewed.replaced);
    assert_eq!(replaced.unique_identifier, *old);
    assert_eq!(created.names, [name]);
    assert_eq!(created.state, Some(State::Active));
    assert_eq!(created.expiring, Some(false));
    assert_eq!(replaced.names, [] as [&str; 0]);
    assert_eq!(replaced.state, Some(State::Active), "it is still in use");
    assert_eq!(
        replaced.replaced_by,
        Some(created.unique_identifier.clone())
    );
    assert!(created.not_after > replaced.not_after);
    // The old one no longer warns.
    let found = within(client, 30);
    let mut all = found.certificates.iter();
    let its = all.find(|one| one.unique_identifier == *old).unwrap();
    assert_eq!(its.expiring, Some(false));
}

#[test]
fn the_same_key_gets_another_certificate() {
    for (version, refers) in keys::servers() {
        let (mut client, shared) = connected(version);
        keys::set_refers(&shared, refers);
        let old = id_of(&mut client, "web");
        shared.0.lock().unwrap().received.clear();
        let options = RenewOptions::default();
        let renewed = renew_certificate(&mut client, &old, &options).unwrap();
        is_in_place(&mut client, &renewed, &old, "web");
        assert_eq!(renewed.created.public_key, renewed.replaced.public_key);
        // The Deactivation Date moved too: an Offset of 0 was sent.
        let read = |client: &mut Client, id: &Identifier| match keys::read(
            client,
            id,
            Tag::DeactivationDate,
        )[..]
        {
            [Attribute::DeactivationDate(date)] => date,
            ref other => panic!("{other:?}"),
        };
        let new = renewed.created.unique_identifier.clone();
        assert!(read(&mut client, &new) > read(&mut client, &old) + 300 * DAY as i64);

        // Again: it is the same one, not a third.
        let again = renew_certificate(&mut client, &old, &options).unwrap();
        assert_eq!(again.created.unique_identifier, new);
        assert_eq!(again.problems, []);
        let made = sent(&shared)
            .into_iter()
            .filter(|it| *it == Operation::ReCertify);
        assert_eq!(made.count(), 1);
    }
}

#[test]
fn a_new_key_gets_the_certificate_of_the_old_one() {
    for (version, refers) in keys::servers() {
        let (mut client, shared) = connected(version);
        keys::set_refers(&shared, refers);
        let old = id_of(&mut client, "web");
        let public = new_pair(&mut client);
        let options = RenewOptions::default().public_key(public.clone());
        let renewed = renew_certificate(&mut client, &old, &options).unwrap();
        is_in_place(&mut client, &renewed, &old, "web");
        assert_eq!(renewed.created.subject, renewed.replaced.subject);
        assert_eq!(renewed.created.public_key, Some(public));
        // Asked without the key, it is not the renewal that was done.
        let other = renew_certificate(&mut client, &old, &RenewOptions::default());
        let why = other.unwrap_err().to_string();
        assert!(why.contains("already replaced"), "{why}");
    }
}

#[test]
fn a_request_of_another_key_is_a_certify_and_of_the_same_a_re_certify() {
    let (mut client, shared) = connected(Version::V2_1);
    let old = id_of(&mut client, "shop");
    let hosts = ["shop.example.com", "www.shop.example.com"];
    let der = authority::request("shop.example.com", &hosts, &authority::key());
    // PEM too.
    let request = openssl::x509::X509Req::from_der(&der).unwrap();
    let options = RenewOptions::default().certificate_request(request.to_pem().unwrap());
    let renewed = renew_certificate(&mut client, &old, &options).unwrap();
    is_in_place(&mut client, &renewed, &old, "shop");
    assert_eq!(
        renewed.created.alternative_names,
        renewed.replaced.alternative_names
    );
    assert!(sent(&shared).contains(&Operation::Certify));

    let key = authority::key();
    let public = openssl::pkey::PKey::public_key_from_der(&key.public_key_to_der().unwrap());
    let subject = authority::subject("own.example.com");
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
    let soon = (now.unwrap().as_secs() + DAY) as i64;
    let value = authority::certificate(&subject, &[], &public.unwrap(), soon);
    let old = register(&mut client, "own", value);
    client.activate(&old).send().unwrap();
    let options = RenewOptions::default().certificate_request(authority::request(
        "own.example.com",
        &[],
        &key,
    ));
    let renewed = renew_certificate(&mut client, &old, &options).unwrap();
    is_in_place(&mut client, &renewed, &old, "own");
    assert!(sent(&shared).contains(&Operation::ReCertify));
}

#[test]
fn a_certificate_for_something_else_does_not_take_the_name() {
    let (mut client, _) = connected(Version::V2_1);
    let old = id_of(&mut client, "shop");
    let cases = [
        (
            "other.example.com",
            vec!["shop.example.com", "www.shop.example.com"],
        ),
        ("shop.example.com", vec!["shop.example.com"]),
    ];
    for (cn, hosts) in cases {
        let (mut client, _) = connected(Version::V2_1);
        let request = authority::request(cn, &hosts, &authority::key());
        let options = RenewOptions::default().certificate_request(request);
        let renewed = renew_certificate(&mut client, &old, &options).unwrap();
        assert_eq!(kinds(&renewed), [RotationProblemKind::NotAsReplaced]);
        assert_eq!(renewed.replaced.names, ["shop"]);
        assert_eq!(renewed.replaced.replaced_by, None);
    }
    // KMIP cannot ask for the host names: nothing is sent.
    let public = new_pair(&mut client);
    let options = RenewOptions::default().public_key(public);
    let why = renew_certificate(&mut client, &old, &options);
    assert!(is_refused(&why, "Subject Alternative Names"), "{why:?}");
}

#[test]
fn one_that_ends_no_later_is_told() {
    let (mut client, shared) = connected(Version::V2_1);
    let old = id_of(&mut client, "web");
    shared.0.lock().unwrap().issued_days = 5;
    let options = RenewOptions::default();
    let renewed = renew_certificate(&mut client, &old, &options).unwrap();
    assert_eq!(kinds(&renewed), [RotationProblemKind::Dates]);
    // It is in place all the same; one that has ended is not.
    assert_eq!(renewed.created.names, ["web"]);

    let (mut client, shared) = connected(Version::V2_1);
    let old = id_of(&mut client, "web");
    shared.0.lock().unwrap().issued_days = 0;
    let options = RenewOptions::default().public_key(new_pair(&mut client));
    let renewed = renew_certificate(&mut client, &old, &options).unwrap();
    assert_eq!(kinds(&renewed), [RotationProblemKind::Dates]);
    assert_eq!(renewed.replaced.names, ["web"]);
}

#[test]
fn a_server_that_does_not_renew_says_so_and_nothing_changes() {
    let (mut client, shared) = connected(Version::V2_1);
    shared.0.lock().unwrap().issues = false;
    let old = id_of(&mut client, "web");
    let before = shared.0.lock().unwrap().live();
    let why = renew_certificate(&mut client, &old, &RenewOptions::default()).unwrap_err();
    let KeyError::Client(why) = why else {
        panic!("{why:?}")
    };
    let text = why.to_string();
    assert!(text.contains("Re-certify"), "{text}");
    assert_eq!(shared.0.lock().unwrap().live(), before);
    // The warning is there all the same.
    assert_eq!(named(&within(&mut client, 30), "web").expiring, Some(true));
}

#[test]
fn what_cannot_be_renewed_is_refused_before_anything_is_sent() {
    let (mut client, shared) = connected(Version::V2_1);
    let web = id_of(&mut client, "web");
    let broken = id_of(&mut client, "broken");
    let public = new_pair(&mut client);
    let both = RenewOptions::default()
        .public_key(public.clone())
        .certificate_request(authority::request(
            "web.example.com",
            &[],
            &authority::key(),
        ));
    let with_name = RenewOptions::default().attribute(Attribute::Name(Name::new("mine")));
    let not_one = RenewOptions::default().certificate_request("nothing");
    let default = RenewOptions::default();
    let reason = RevocationReason::new(RevocationReasonCode::KeyCompromise);
    shared.0.lock().unwrap().received.clear();
    for (id, options, says) in [
        (&web, &both, "not both"),
        (&web, &with_name, "a Name was given"),
        (&web, &not_one, "PKCS#10"),
        (&broken, &default, "not an X.509"),
        (&public, &default, "is not a certificate"),
    ] {
        let why = renew_certificate(&mut client, id, options).unwrap_err();
        assert!(why.to_string().contains(says), "{why}");
    }
    client.revoke(&web, reason).send().unwrap();
    let why = renew_certificate(&mut client, &web, &default).unwrap_err();
    assert!(why.to_string().contains("Compromised"), "{why}");
    let sent = sent(&shared);
    assert!(!sent.contains(&Operation::ReCertify) && !sent.contains(&Operation::Certify));
}

/// *Re-certify* moves the names and writes the links in the server, before the
/// new certificate can be looked at: one that is not what it had to be, or
/// that has ended, has them, and the problem says so.
#[test]
fn what_re_certify_moved_before_the_comparison_is_told() {
    for (version, ended) in Version::ALL.iter().flat_map(|&v| [(v, false), (v, true)]) {
        let (mut client, shared) = connected(version);
        let (old, options) = if ended {
            shared.0.lock().unwrap().issued_days = 0;
            (id_of(&mut client, "web"), RenewOptions::default())
        } else {
            // Of the same key, without one of the two host names.
            let (key, hosts) = (authority::key(), ["own.example.com", "www.own.example.com"]);
            let old = register(&mut client, "own", x509(&key, &hosts, -1, 1));
            client.activate(&old).send().unwrap();
            let request = authority::request(hosts[0], &hosts[..1], &key);
            (old, RenewOptions::default().certificate_request(request))
        };
        let name = if ended { "web" } else { "own" };
        let renewed = renew_certificate(&mut client, &old, &options).unwrap();
        let kind = if ended {
            RotationProblemKind::Dates
        } else {
            RotationProblemKind::NotAsReplaced
        };
        assert_eq!(kinds(&renewed), [kind]);
        assert!(sent(&shared).contains(&Operation::ReCertify));
        assert_eq!(renewed.created.names, [name]);
        assert_eq!(renewed.replaced.names, [] as [&str; 0]);
        let new = renewed.created.unique_identifier.clone();
        assert_eq!(renewed.replaced.replaced_by, Some(new.clone()));
        let why = &renewed.problems[0].message;
        assert!(why.contains("already has the names"), "{why}");
        put_back(&mut client, &old, &new, name, version);
        let old = named(&within(&mut client, 0), name).clone();
        assert_eq!(old.replaced_by, None);
    }
}

/// What docs/certificates.md says to do with a *Re-certify* that went wrong.
fn put_back(client: &mut Client, old: &Identifier, new: &Identifier, name: &str, version: Version) {
    let link = if version == Version::V3_0 {
        Attribute::ReplacementObjectLink(Identifier::Reference(new.to_string()))
    } else {
        Attribute::Link(Link {
            link_type: LinkType::ReplacementObjectLink.into(),
            linked_object: new.clone(),
        })
    };
    for (from, attribute) in [(new, Attribute::Name(Name::new(name))), (old, link)] {
        let request = DeleteAttributeRequest {
            unique_identifier: Some(from.clone()),
            current_attribute: Some(attribute),
            attribute_reference: None,
        };
        client.send(&request).unwrap();
    }
    add(client, old, Attribute::Name(Name::new(name)));
}

fn add(client: &mut Client, id: &Identifier, attribute: Attribute) {
    let request = AddAttributeRequest {
        unique_identifier: Some(id.clone()),
        new_attribute: attribute,
    };
    client.send(&request).unwrap();
}

fn public_half(key: &PKey<Private>) -> PKey<Public> {
    PKey::public_key_from_der(&key.public_key_to_der().unwrap()).unwrap()
}

/// The public key `id` of the server.
fn public_of(client: &mut Client, id: &Identifier) -> PKey<Public> {
    let object = client.get(id).send().unwrap().object;
    PKey::public_key_from_der(object.key_bytes().unwrap()).unwrap()
}

fn x509(key: &PKey<Private>, hosts: &[&str], from: i64, until: i64) -> Vec<u8> {
    x509_of(&public_half(key), key, hosts, from, until)
}

/// A certificate of `public` for `hosts`, the first of them its *Common Name*,
/// valid from and until so many days from now, signed with `signer`.
fn x509_of(
    public: &PKey<Public>,
    signer: &PKey<Private>,
    hosts: &[&str],
    from: i64,
    until: i64,
) -> Vec<u8> {
    let day = |days: i64| today() + days * DAY as i64;
    x509_between(public, signer, hosts, day(from), day(until))
}

/// The same, valid from and until those seconds since 1970.
fn x509_between(
    public: &PKey<Public>,
    signer: &PKey<Private>,
    hosts: &[&str],
    from: i64,
    until: i64,
) -> Vec<u8> {
    let subject = authority::subject(hosts[0]);
    let made = authority::certificate(&subject, hosts, public, until);
    let made = X509::from_der(&made).unwrap();
    // The authority of the tests begins every one a day ago.
    let mut again = X509::builder().unwrap();
    again.set_version(2).unwrap();
    again.set_serial_number(made.serial_number()).unwrap();
    again.set_subject_name(made.subject_name()).unwrap();
    again.set_issuer_name(made.issuer_name()).unwrap();
    again.set_pubkey(public).unwrap();
    let begin = Asn1Time::from_unix(from).unwrap();
    again.set_not_before(&begin).unwrap();
    again.set_not_after(made.not_after()).unwrap();
    let mut names = SubjectAlternativeName::new();
    for host in hosts {
        names.dns(host);
    }
    let names = names.build(&again.x509v3_context(None, None)).unwrap();
    again.append_extension(names).unwrap();
    again.sign(signer, MessageDigest::sha256()).unwrap();
    again.build().to_der().unwrap()
}

fn revoke(client: &mut Client, id: &Identifier) {
    let reason = RevocationReason::new(RevocationReasonCode::CessationOfOperation);
    client.revoke(id, reason).send().unwrap();
}

/// A certificate is replaced only while what replaces it is in use: otherwise
/// it warns again, and it can be renewed again.
#[test]
fn one_whose_replacement_is_out_of_use_warns_and_is_renewed() {
    for (version, destroyed) in Version::ALL.iter().flat_map(|&v| [(v, false), (v, true)]) {
        let (mut client, shared) = connected(version);
        let old = id_of(&mut client, "web");
        let options = RenewOptions::default();
        let renewed = renew_certificate(&mut client, &old, &options).unwrap();
        let new = renewed.created.unique_identifier;
        let expiring = |client: &mut Client, days| {
            let found = within(client, days);
            let mut all = found.certificates.into_iter();
            all.find(|one| one.unique_identifier == old)
                .unwrap()
                .expiring
        };
        assert_eq!(expiring(&mut client, 30), Some(false));
        revoke(&mut client, &new);
        if destroyed {
            client.destroy(&new).send().unwrap();
        }
        assert_eq!(expiring(&mut client, 30), Some(true));
        assert_eq!(expiring(&mut client, 9), Some(false));

        // It does not go on with that one, nor asks for another by itself.
        let why = renew_certificate(&mut client, &old, &options).unwrap_err();
        let why = why.to_string();
        assert!(why.contains(&new.to_string()), "{why}");
        assert!(why.contains("Replacement Object Link"), "{why}");
        assert_eq!(
            sent(&shared)
                .into_iter()
                .filter(|it| *it == Operation::ReCertify)
                .count(),
            1
        );
        if !destroyed {
            put_back(&mut client, &old, &new, "web", version);
            let renewed = renew_certificate(&mut client, &old, &options).unwrap();
            is_in_place(&mut client, &renewed, &old, "web");
            assert_ne!(renewed.created.unique_identifier, new);
        }
    }
}

/// One replaced twice stays replaced when the one between is revoked.
#[test]
fn the_last_of_a_chain_of_replacements_is_what_counts() {
    let (mut client, _) = connected(Version::V2_1);
    let first = id_of(&mut client, "web");
    let options = RenewOptions::default();
    let second = renew_certificate(&mut client, &first, &options).unwrap();
    let second = second.created.unique_identifier;
    let third = renew_certificate(&mut client, &second, &options).unwrap();
    let third = third.created.unique_identifier;
    let expiring = |client: &mut Client| {
        let found = within(client, 30);
        let mut all = found.certificates.into_iter();
        all.find(|one| one.unique_identifier == first)
            .unwrap()
            .expiring
    };
    revoke(&mut client, &second);
    assert_eq!(expiring(&mut client), Some(false));
    revoke(&mut client, &third);
    assert_eq!(expiring(&mut client), Some(true));
    // Links that go round end too.
    let round = Attribute::Link(Link {
        link_type: LinkType::ReplacementObjectLink.into(),
        linked_object: first.clone(),
    });
    add(&mut client, &third, round);
    assert_eq!(expiring(&mut client), Some(true));
}

/// The public key of a new pair leads to the certificate an earlier call made,
/// but not to one that was revoked since.
#[test]
fn a_revoked_certificate_of_the_new_key_is_not_gone_on_with() {
    let (mut client, shared) = connected(Version::V2_1);
    let old = id_of(&mut client, "web");
    let options = RenewOptions::default().public_key(new_pair(&mut client));
    shared.0.lock().unwrap().issued_days = 0;
    let first = renew_certificate(&mut client, &old, &options).unwrap();
    assert_eq!(kinds(&first), [RotationProblemKind::Dates]);
    let wrong = first.created.unique_identifier;
    // Names are unique in a server, and it has the one the next one needs.
    let taken = DeleteAttributeRequest {
        unique_identifier: Some(wrong.clone()),
        current_attribute: Some(Attribute::Name(Name::new("web-renewing"))),
        attribute_reference: None,
    };
    client.send(&taken).unwrap();
    revoke(&mut client, &wrong);
    shared.0.lock().unwrap().issued_days = 365;
    let second = renew_certificate(&mut client, &old, &options).unwrap();
    is_in_place(&mut client, &second, &old, "web");
    assert_ne!(second.created.unique_identifier, wrong);
}

/// A certificate that is not valid yet, or whose key the server does not say,
/// does not take the names.
#[test]
fn one_not_valid_yet_or_of_an_unknown_key_does_not_take_the_name() {
    use RotationProblemKind::{Dates, NotAsReplaced, NotLinked};
    for (from, linked, its, kind) in [
        (2, true, true, Some(Dates)),
        (-1, false, false, Some(NotAsReplaced)),
        // The key inside it is enough.
        (-1, false, true, Some(NotLinked)),
        (-1, true, true, None),
    ] {
        let (mut client, _) = connected(Version::V2_1);
        let key = authority::key();
        let own = ["own.example.com"];
        let old = register(&mut client, "own", x509(&key, &own, -1, 1));
        client.activate(&old).send().unwrap();
        // As if an earlier call had made it, and stopped.
        let public = new_pair(&mut client);
        let key = match its {
            true => public_of(&mut client, &public),
            false => public_half(&authority::key()),
        };
        let made = x509_of(&key, &authority::key(), &own, from, 300);
        let made = register(&mut client, "own-renewing", made);
        client.activate(&made).send().unwrap();
        if linked {
            let link = |kind: LinkType, to: &Identifier| {
                Attribute::Link(Link {
                    link_type: kind.into(),
                    linked_object: to.clone(),
                })
            };
            add(&mut client, &made, link(LinkType::PublicKeyLink, &public));
            add(&mut client, &public, link(LinkType::CertificateLink, &made));
        }
        let options = RenewOptions::default().public_key(public);
        let renewed = renew_certificate(&mut client, &old, &options).unwrap();
        assert_eq!(renewed.created.unique_identifier, made);
        assert_eq!(kinds(&renewed), Vec::from_iter(kind), "{renewed:?}");
        let moved = matches!(kind, None | Some(NotLinked));
        let has: &[&str] = if moved { &[] } else { &["own"] };
        assert_eq!(renewed.replaced.names, has);
    }
}

/// Cut at each request, and then called again: one new certificate, in its
/// place, and the old one as it was.
#[test]
fn a_renewal_that_stops_is_gone_on_with() {
    let cases = ["same key", "new key", "request"];
    for (case, lost) in cases.map(|case| [(case, false), (case, true)]).concat() {
        for turn in turns() {
            let (mut client, shared) = connected(Version::V2_1);
            let name = if case == "request" { "shop" } else { "web" };
            let old = id_of(&mut client, name);
            let options = match case {
                "same key" => RenewOptions::default(),
                "new key" => RenewOptions::default().public_key(new_pair(&mut client)),
                _ => {
                    let hosts = ["shop.example.com", "www.shop.example.com"];
                    let key = authority::key();
                    let request = authority::request("shop.example.com", &hosts, &key);
                    RenewOptions::default().certificate_request(request)
                }
            };
            let stored = shared.0.lock().unwrap().stored();
            let mut cut = Client::over(
                Dropping {
                    inner: shared.clone(),
                    after: turn,
                    lost,
                },
                Version::V2_1,
            );
            let first = renew_certificate(&mut cut, &old, &options);
            let whole = matches!(&first, Ok(renewed) if renewed.problems.is_empty());

            let renewed = renew_certificate(&mut client, &old, &options);
            let renewed = renewed.unwrap_or_else(|why| panic!("{case} {lost} {turn}: {why}"));
            is_in_place(&mut client, &renewed, &old, name);
            assert_eq!(
                shared.0.lock().unwrap().stored(),
                stored + 1,
                "{case} {lost} {turn}"
            );
            if let Ok(first) = &first {
                let id = &first.created.unique_identifier;
                assert_eq!(*id, renewed.created.unique_identifier);
            }
            if whole {
                assert!(turn > 5, "{turn}");
                break;
            }
        }
    }
}

/// A server that writes one link only, on the key: when the key cannot be
/// read, whose the new certificate is is not known, which is not to say that
/// it is of another key.
#[test]
fn a_key_that_cannot_be_read_is_not_another_key() {
    let one_link = |shared: &Shared| {
        keys::Answers(shared.clone(), |_, _, payload: &mut Vec<Ttlv>| {
            for item in payload {
                if let (true, Value::Structure(all)) =
                    (item.tag == Tag::Attributes, &mut item.value)
                {
                    let kind = Value::Enumeration(Enumeration::value(LinkType::PublicKeyLink));
                    all.retain(|one| !matches!(&one.value, Value::Structure(link) if link[0].value == kind));
                }
            }
        })
    };
    for (turn, lost) in turns().flat_map(|turn| [(turn, false), (turn, true)]) {
        let (mut client, shared) = connected(Version::V2_1);
        let old = id_of(&mut client, "web");
        let options = RenewOptions::default().public_key(new_pair(&mut client));
        let cut = Dropping {
            inner: one_link(&shared),
            after: turn,
            lost,
        };
        let first = renew_certificate(&mut Client::over(cut, Version::V2_1), &old, &options);
        let said = match &first {
            Ok(renewed) => format!("{:?}", renewed.problems),
            Err(why) => why.to_string(),
        };
        assert!(!said.contains("no link says"), "{turn} {lost}: {said}");
        assert!(!said.contains("NotAsReplaced"), "{turn} {lost}: {said}");
        // Called again once the server answers, it ends as if never cut.
        let mut whole = Client::over(one_link(&shared), Version::V2_1);
        let renewed = renew_certificate(&mut whole, &old, &options);
        let renewed = renewed.unwrap_or_else(|why| panic!("{turn} {lost}: {why}"));
        assert_eq!(renewed.problems, [], "{turn} {lost}");
        if matches!(&first, Ok(renewed) if renewed.problems.is_empty()) {
            assert!(turn > 5, "{turn}");
            break;
        }
    }
}

#[test]
fn every_name_moves() {
    let (mut client, _) = connected(Version::V2_1);
    let old = id_of(&mut client, "web");
    add(&mut client, &old, Attribute::Name(Name::new("www")));
    let options = RenewOptions::default().public_key(new_pair(&mut client));
    let renewed = renew_certificate(&mut client, &old, &options).unwrap();
    assert_eq!(renewed.problems, []);
    let mut moved = names(&mut client, &renewed.created.unique_identifier);
    moved.sort();
    assert_eq!(moved, ["web", "www"]);
    assert_eq!(names(&mut client, &old), [] as [&str; 0]);
}

/// A server that leaves the names and the links to the client, and one that
/// deactivates the old certificate.
#[test]
fn what_the_server_does_not_do_is_done_or_told() {
    let (mut client, shared) = connected(Version::V2_1);
    shared.0.lock().unwrap().names_certificates = false;
    let old = id_of(&mut client, "web");
    let options = RenewOptions::default().public_key(new_pair(&mut client));
    let renewed = renew_certificate(&mut client, &old, &options).unwrap();
    is_in_place(&mut client, &renewed, &old, "web");

    let (mut client, shared) = connected(Version::V2_1);
    shared.0.lock().unwrap().deactivates_rekeyed = true;
    let old = id_of(&mut client, "web");
    let renewed = renew_certificate(&mut client, &old, &RenewOptions::default()).unwrap();
    assert_eq!(kinds(&renewed), [RotationProblemKind::ReplacedNotActive]);
    assert_eq!(renewed.replaced.state, Some(State::Deactivated));
}

#[test]
fn with_an_offset_the_new_one_waits() {
    let (mut client, _) = connected(Version::V2_1);
    let old = id_of(&mut client, "web");
    let options = RenewOptions::default().offset(3600);
    let renewed = renew_certificate(&mut client, &old, &options).unwrap();
    assert_eq!(renewed.problems, []);
    assert_eq!(renewed.created.state, Some(State::PreActive));
    assert_eq!(renewed.replaced.state, Some(State::Active));
}

/// One that ended years ago is renewed like any other, and one that was never
/// activated is not activated by its renewal.
#[test]
fn the_state_of_the_old_one_is_kept() {
    for active in [true, false] {
        let (mut client, _) = connected(Version::V2_1);
        let key = authority::key().public_key_to_der().unwrap();
        let key = openssl::pkey::PKey::public_key_from_der(&key).unwrap();
        let subject = authority::subject("idle.example.com");
        let value = authority::certificate(&subject, &[], &key, 1_000_000_000);
        let idle = register(&mut client, "idle", value);
        if active {
            client.activate(&idle).send().unwrap();
        }
        let found = within(&mut client, 0);
        assert_eq!(named(&found, "idle").expiring, Some(true));
        let renewed = renew_certificate(&mut client, &idle, &RenewOptions::default()).unwrap();
        assert_eq!(renewed.problems, []);
        assert_eq!(renewed.created.names, ["idle"]);
        assert_eq!(renewed.created.state, renewed.replaced.state);
        assert_eq!(renewed.created.state == Some(State::Active), active);
    }
}

/// Whether it is replaced is not known if what replaces it could not be read:
/// it is not a no, unless it lasts longer anyway.
#[test]
fn one_whose_replacement_cannot_be_read_is_not_known() {
    let (mut client, shared) = connected(Version::V2_1);
    let old = id_of(&mut client, "web");
    renew_certificate(&mut client, &old, &RenewOptions::default()).unwrap();
    shared.0.lock().unwrap().received.clear();
    within(&mut client, 30);
    let requests = sent(&shared).len();
    for (days, expiring) in [(30, None), (5, Some(false))] {
        // The new certificate is the last one read.
        let dropping = Dropping {
            inner: shared.clone(),
            after: requests - 2,
            lost: false,
        };
        let found = within(&mut Client::over(dropping, Version::V2_1), days);
        let mut all = found.certificates.iter();
        assert!(all.clone().last().unwrap().error.is_some());
        let its = all.find(|one| one.unique_identifier == old).unwrap();
        assert_eq!(its.expiring, expiring);
        let why = its.error.as_deref().unwrap_or_default();
        assert_eq!(why.contains("replaces it"), expiring.is_none(), "{why}");
    }
}

/// A certificate of `key` with the `entries` of its subject and the
/// *Registered IDs* `ids`, that lasts so many days.
fn with_ids(key: &PKey<Private>, entries: &[(&str, &str)], ids: &[&str], days: u32) -> Vec<u8> {
    let mut subject = X509Name::builder().unwrap();
    for (what, text) in entries {
        subject.append_entry_by_text(what, text).unwrap();
    }
    let subject = subject.build();
    let mut made = X509::builder().unwrap();
    made.set_version(2).unwrap();
    made.set_subject_name(&subject).unwrap();
    made.set_issuer_name(&subject).unwrap();
    made.set_pubkey(key).unwrap();
    made.set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    made.set_not_after(&Asn1Time::days_from_now(days).unwrap())
        .unwrap();
    if !ids.is_empty() {
        let mut names = SubjectAlternativeName::new();
        for id in ids {
            names.rid(id);
        }
        let names = names.build(&made.x509v3_context(None, None)).unwrap();
        made.append_extension(names).unwrap();
    }
    made.sign(key, MessageDigest::sha256()).unwrap();
    made.build().to_der().unwrap()
}

/// What the library has no name for, in a subject or among the alternative
/// names, is compared too.
#[test]
fn what_has_no_name_is_compared_too() {
    let (one, other) = (("1.3.6.1.4.1.99999.1", "a"), ("1.3.6.1.4.1.99999.2", "a"));
    let cn = ("CN", "own.example.com");
    for (was, is, same) in [
        ((vec![cn, one], vec![]), (vec![cn, one], vec![]), true),
        ((vec![cn, one], vec![]), (vec![cn, other], vec![]), false),
        ((vec![cn], vec!["1.2.3"]), (vec![cn], vec!["1.2.3"]), true),
        ((vec![cn], vec!["1.2.3"]), (vec![cn], vec!["1.2.4"]), false),
        (
            (vec![cn], vec!["1.2.3", "1.2.4"]),
            (vec![cn], vec!["1.2.4"]),
            false,
        ),
    ] {
        let (mut client, _) = connected(Version::V2_1);
        let old = with_ids(&authority::key(), &was.0, &was.1, 1);
        let old = register(&mut client, "own", old);
        client.activate(&old).send().unwrap();
        // As if an earlier call had made it, and stopped.
        let key = authority::key();
        let made = register(
            &mut client,
            "own-renewing",
            with_ids(&key, &is.0, &is.1, 300),
        );
        client.activate(&made).send().unwrap();
        let request = authority::request("own.example.com", &[], &key);
        let options = RenewOptions::default().certificate_request(request);
        let renewed = renew_certificate(&mut client, &old, &options).unwrap();
        assert_eq!(renewed.created.unique_identifier, made);
        if same {
            is_in_place(&mut client, &renewed, &old, "own");
        } else {
            assert_eq!(kinds(&renewed), [RotationProblemKind::NotAsReplaced]);
            assert_eq!(renewed.replaced.names, ["own"]);
        }
    }
}

/// KMIP gives the names of an object in no order: another one in the second
/// call neither makes a second certificate nor leaves a name behind.
#[test]
fn a_renewal_goes_on_whatever_the_order_of_the_names() {
    for turn in turns() {
        let (mut client, shared) = connected(Version::V2_1);
        let old = id_of(&mut client, "shop");
        add(&mut client, &old, Attribute::Name(Name::new("another")));
        let hosts = ["shop.example.com", "www.shop.example.com"];
        let request = authority::request("shop.example.com", &hosts, &authority::key());
        let options = RenewOptions::default().certificate_request(request);
        let stored = shared.0.lock().unwrap().stored();
        let mut cut = Client::over(
            Dropping {
                inner: shared.clone(),
                after: turn,
                lost: true,
            },
            Version::V2_1,
        );
        let first = renew_certificate(&mut cut, &old, &options);
        let whole = matches!(&first, Ok(renewed) if renewed.problems.is_empty());

        let backwards = keys::Answers(shared.clone(), |_, _, payload: &mut Vec<Ttlv>| {
            for item in payload {
                if let (true, Value::Structure(all)) =
                    (item.tag == Tag::Attributes, &mut item.value)
                {
                    all.reverse();
                }
            }
        });
        let mut backwards = Client::over(backwards, Version::V2_1);
        let renewed = renew_certificate(&mut backwards, &old, &options);
        let renewed = renewed.unwrap_or_else(|why| panic!("{turn}: {why}"));
        assert_eq!(renewed.problems, [], "{turn}");
        assert_eq!(shared.0.lock().unwrap().stored(), stored + 1, "{turn}");
        let mut moved = names(&mut client, &renewed.created.unique_identifier);
        moved.sort();
        assert_eq!(moved, ["another", "shop"], "{turn}");
        assert_eq!(names(&mut client, &old), [] as [&str; 0]);
        if whole {
            break;
        }
    }
}

/// A server that lets two objects have one name, and gave it to the new
/// certificate without taking it from the old one.
#[test]
fn a_name_that_both_have_is_taken_from_the_old_one() {
    let (mut client, shared) = connected(Version::V2_1);
    shared.0.lock().unwrap().repeats_names = true;
    let old = id_of(&mut client, "web");
    let options = RenewOptions::default();
    let first = renew_certificate(&mut client, &old, &options).unwrap();
    add(&mut client, &old, Attribute::Name(Name::new("web")));
    let again = renew_certificate(&mut client, &old, &options).unwrap();
    is_in_place(&mut client, &again, &old, "web");
    assert_eq!(
        again.created.unique_identifier,
        first.created.unique_identifier
    );
}

/// What the server says in a way that cannot be read is not taken for
/// nothing.
#[test]
fn a_name_or_a_date_that_cannot_be_read_is_told() {
    for (tag, says) in [
        (Tag::Name, "names"),
        (Tag::DeactivationDate, "Deactivation Date"),
    ] {
        let (mut client, shared) = connected(Version::V2_1);
        let old = id_of(&mut client, "web");
        shared.0.lock().unwrap().garbles = vec![tag];
        let renewed = renew_certificate(&mut client, &old, &RenewOptions::default()).unwrap();
        assert_eq!(kinds(&renewed), [RotationProblemKind::Unread], "{tag:?}");
        let why = &renewed.problems[0].message;
        assert!(why.contains(says), "{tag:?}");
    }
}

/// A certificate whose *State* cannot be read may be *Compromised*: it is not
/// renewed, with its key or with another one, and nothing is asked for.
#[test]
fn one_whose_state_cannot_be_read_is_not_renewed() {
    let (mut client, shared) = connected(Version::V2_1);
    let old = id_of(&mut client, "web");
    let public = new_pair(&mut client);
    let reason = RevocationReason::new(RevocationReasonCode::KeyCompromise);
    client.revoke(&old, reason).send().unwrap();
    shared.0.lock().unwrap().garbles = vec![Tag::State];
    for options in [
        RenewOptions::default(),
        RenewOptions::default().public_key(public),
    ] {
        let why = renew_certificate(&mut client, &old, &options).unwrap_err();
        assert!(matches!(why, KeyError::NotKnown(_)), "{why:?}");
        assert!(why.to_string().contains("State"), "{why}");
    }
    let made = [Operation::ReCertify, Operation::Certify];
    assert!(!sent(&shared).iter().any(|it| made.contains(it)));

    // The inventory says so, and one that ends still warns.
    let found = within(&mut client, 30);
    let web = named(&found, "web");
    assert_eq!((web.state, web.expiring), (None, Some(true)));
    let why = web.error.as_deref().unwrap_or_default();
    assert!(why.contains("State"), "{why}");

    // One that does not say it is as before.
    let mut server = shared.0.lock().unwrap();
    server.garbles.clear();
    server.hides = vec![Tag::State];
    drop(server);
    let found = within(&mut client, 30);
    assert_eq!(named(&found, "web").error, None);
}

/// The same of the certificate that replaces it.
#[test]
fn a_replacement_whose_state_cannot_be_read_is_not_taken_for_one_in_use() {
    let (mut client, shared) = connected(Version::V2_1);
    let old = id_of(&mut client, "web");
    let options = RenewOptions::default();
    let new = renew_certificate(&mut client, &old, &options).unwrap();
    let new = new.created.unique_identifier;
    revoke(&mut client, &new);
    let its = Value::TextString(new.to_string());
    let garbled = keys::Answers(shared, move |_, _, payload: &mut Vec<Ttlv>| {
        if !payload.iter().any(|item| item.value == its) {
            return;
        }
        for item in payload {
            if let (true, Value::Structure(all)) = (item.tag == Tag::Attributes, &mut item.value) {
                for state in all.iter_mut().filter(|one| one.tag == Tag::State) {
                    state.value = Value::LongInteger(0);
                }
            }
        }
    });
    let mut garbled = Client::over(garbled, Version::V2_1);
    let found = within(&mut garbled, 30);
    let mut all = found.certificates.iter();
    let its = all.find(|one| one.unique_identifier == old).unwrap();
    assert_eq!(its.expiring, None);
    let renewed = renew_certificate(&mut garbled, &old, &options).unwrap();
    assert_eq!(kinds(&renewed), [RotationProblemKind::Unread]);
    let why = &renewed.problems[0].message;
    assert!(why.contains("cannot be read"), "{why}");
}

/// The *Certify* that is asked has one *Activation Date*, and no attributes
/// if there are none to ask for.
#[test]
fn the_request_of_a_certify_is_as_kmip_says() {
    let (mut client, shared) = connected(Version::V2_1);
    let old = id_of(&mut client, "shop");
    let hosts = ["shop.example.com", "www.shop.example.com"];
    let request = authority::request("shop.example.com", &hosts, &authority::key());
    let options = RenewOptions::default().certificate_request(request);
    let twice = options
        .clone()
        .offset(3600)
        .attribute(Attribute::ActivationDate(4_000_000_000));
    let why = renew_certificate(&mut client, &old, &twice).unwrap_err();
    assert!(why.to_string().contains("Activation Date"), "{why}");
    assert!(!sent(&shared).contains(&Operation::Certify));
    // An Offset has to be sent with a Re-certify of one that is deactivated.
    let web = id_of(&mut client, "web");
    let dated = RenewOptions::default().attribute(Attribute::ActivationDate(4_000_000_000));
    let why = renew_certificate(&mut client, &web, &dated).unwrap_err();
    assert!(why.to_string().contains("Deactivation Date"), "{why}");
    assert!(!sent(&shared).contains(&Operation::ReCertify));

    let unnamed = DeleteAttributeRequest {
        unique_identifier: Some(old.clone()),
        current_attribute: Some(Attribute::Name(Name::new("shop"))),
        attribute_reference: None,
    };
    client.send(&unnamed).unwrap();
    let renewed = renew_certificate(&mut client, &old, &options).unwrap();
    assert_eq!(renewed.problems, []);
    let server = shared.0.lock().unwrap();
    let items = server.received.iter().flat_map(|m| &m.batch_items);
    let certify = items.filter(|item| item.operation == Operation::Certify);
    let asked: Vec<_> = certify.flat_map(|item| &item.payload).collect();
    assert!(!asked.is_empty());
    assert!(asked.iter().all(|field| field.tag != Tag::Attributes));
}

/// What an earlier call left is a certificate that can be read, or it is not
/// gone on with.
#[test]
fn only_a_certificate_is_gone_on_with() {
    let link = |kind: LinkType, to: &Identifier| {
        Attribute::Link(Link {
            link_type: kind.into(),
            linked_object: to.clone(),
        })
    };
    // A key said to replace it.
    let (mut client, _) = connected(Version::V2_1);
    let old = id_of(&mut client, "web");
    let key = new_pair(&mut client);
    add(
        &mut client,
        &old,
        link(LinkType::ReplacementObjectLink, &key),
    );
    let why = renew_certificate(&mut client, &old, &RenewOptions::default()).unwrap_err();
    assert!(why.to_string().contains("is not a certificate"), "{why}");

    // A key with the name of a renewal that stopped.
    let (mut client, shared) = connected(Version::V2_1);
    shared.0.lock().unwrap().repeats_names = true;
    let old = id_of(&mut client, "web");
    let other = new_pair(&mut client);
    add(
        &mut client,
        &other,
        Attribute::Name(Name::new("web-renewing")),
    );
    let options = RenewOptions::default().public_key(new_pair(&mut client));
    let renewed = renew_certificate(&mut client, &old, &options).unwrap();
    is_in_place(&mut client, &renewed, &old, "web");
    assert_eq!(names(&mut client, &other), ["web-renewing"]);

    // A certificate of the new key that was destroyed: its record says so.
    let (mut client, _) = connected(Version::V2_1);
    let old = id_of(&mut client, "web");
    let public = new_pair(&mut client);
    let options = RenewOptions::default().public_key(public.clone());
    let gone = register(&mut client, "gone", b"any".to_vec());
    add(&mut client, &public, link(LinkType::CertificateLink, &gone));
    client.destroy(&gone).send().unwrap();
    let renewed = renew_certificate(&mut client, &old, &options).unwrap();
    is_in_place(&mut client, &renewed, &old, "web");

    // One that the server knows nothing of.
    let (mut client, _) = connected(Version::V2_1);
    let old = id_of(&mut client, "web");
    let public = new_pair(&mut client);
    let options = RenewOptions::default().public_key(public.clone());
    let unknown = "unknown".into();
    add(
        &mut client,
        &public,
        link(LinkType::CertificateLink, &unknown),
    );
    let why = renew_certificate(&mut client, &old, &options);
    assert!(is_refused(&why, "Certificate Link"), "{why:?}");
}

/// One that ends before the *Offset* passes would never be of use.
#[test]
fn one_that_ends_before_it_is_active_does_not_take_the_name() {
    let (mut client, shared) = connected(Version::V2_1);
    let old = id_of(&mut client, "web");
    shared.0.lock().unwrap().issued_days = 1;
    let options = RenewOptions::default()
        .public_key(new_pair(&mut client))
        .offset(7 * DAY as u32);
    let renewed = renew_certificate(&mut client, &old, &options).unwrap();
    assert_eq!(kinds(&renewed), [RotationProblemKind::Dates]);
    assert_eq!(renewed.replaced.names, ["web"]);

    // Nor with the date among the attributes, of one that waits as the old.
    let value = client.get(&old).send().unwrap().object;
    let ManagedObject::Certificate(web) = value else {
        panic!("{old} is not a certificate")
    };
    let idle = register(&mut client, "idle", web.certificate_value);
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    let active = i64::try_from(now.as_secs()).unwrap() + 7 * DAY as i64;
    let options = RenewOptions::default()
        .certificate_request(authority::request(
            "web.example.com",
            &[],
            &authority::key(),
        ))
        .attribute(Attribute::ActivationDate(active));
    let renewed = renew_certificate(&mut client, &idle, &options).unwrap();
    assert_eq!(kinds(&renewed), [RotationProblemKind::Dates]);
    assert_eq!(renewed.replaced.names, ["idle"]);
}

/// On a server that does not delete a name it is changed to another, which is
/// not one to move in the next call.
#[test]
fn the_name_the_old_one_was_left_with_stays() {
    let (mut client, shared) = connected(Version::V2_1);
    shared.0.lock().unwrap().ignores = vec![Operation::DeleteAttribute];
    let old = id_of(&mut client, "web");
    let options = RenewOptions::default().public_key(new_pair(&mut client));
    for _ in 0..2 {
        let renewed = renew_certificate(&mut client, &old, &options).unwrap();
        assert_eq!(renewed.problems, []);
        assert_eq!(renewed.created.names, ["web"]);
        assert_eq!(renewed.replaced.names, [format!("web-replaced-{old}")]);
    }
}

/// On a server that lets several objects have the name of a renewal that
/// stopped, whether one of them is its certificate is known, or it is not gone
/// on.
#[test]
fn what_has_the_name_of_a_renewal_is_not_guessed() {
    let waiting = || Attribute::Name(Name::new("web-renewing"));
    let left = |client: &mut Client, shared: &Shared| {
        shared.0.lock().unwrap().repeats_names = true;
        let old = id_of(client, "web");
        for _ in 0..2 {
            let key = new_pair(client);
            add(client, &key, waiting());
        }
        let value = x509(&authority::key(), &["web.example.com"], 0, 90);
        let made = register(client, "web-renewing", value);
        client.activate(&made).send().unwrap();
        (old, made)
    };

    // Two other objects do not hide it, nor does a server that gives one of
    // them each time.
    for page in [usize::MAX, 1] {
        let (mut client, shared) = connected(Version::V2_1);
        let (old, made) = left(&mut client, &shared);
        shared.0.lock().unwrap().longest_page = page;
        let options = RenewOptions::default().public_key(new_pair(&mut client));
        let renewed = renew_certificate(&mut client, &old, &options).unwrap();
        assert_eq!(renewed.created.unique_identifier, made);
    }

    // A server that does not look at the type: what it does not say is told.
    let (mut client, shared) = connected(Version::V2_1);
    let (old, _) = left(&mut client, &shared);
    let options = RenewOptions::default().public_key(new_pair(&mut client));
    shared.0.lock().unwrap().ignores_types = true;
    let stored = shared.0.lock().unwrap().stored();
    let why = renew_certificate(&mut client, &old, &options).unwrap_err();
    assert!(matches!(why, KeyError::NotKnown(_)), "{why}");
    assert_eq!(shared.0.lock().unwrap().stored(), stored);
}

/// The names the old one was left with do not move, whatever was done to renew
/// it again.
#[test]
fn a_name_that_was_left_aside_is_not_that_of_a_renewal() {
    let (mut client, shared) = connected(Version::V2_1);
    let old = id_of(&mut client, "web");
    let aside = format!("api-replaced-{old}");
    add(&mut client, &old, Attribute::Name(Name::new(aside.clone())));
    shared.0.lock().unwrap().ignores = vec![Operation::DeleteAttribute];
    let options = RenewOptions::default().public_key(new_pair(&mut client));
    let renewed = renew_certificate(&mut client, &old, &options).unwrap();
    assert_eq!(renewed.problems, []);
    assert_eq!(renewed.created.names, ["web"]);
    let mut kept = renewed.replaced.names;
    kept.sort();
    assert_eq!(kept, [aside, format!("web-replaced-{old}")]);
}

/// A renewal that stopped with the name taken from the old one is not said to
/// be done if the names of the new one cannot be read.
#[test]
fn the_names_of_the_new_one_that_cannot_be_read_are_told() {
    let (mut client, shared) = connected(Version::V2_1);
    let old = id_of(&mut client, "web");
    let options = RenewOptions::default().public_key(new_pair(&mut client));
    let new = renew_certificate(&mut client, &old, &options).unwrap();
    let new = new.created.unique_identifier;
    // As it was then: neither has the name.
    add(
        &mut client,
        &new,
        Attribute::Name(Name::new("web-renewing")),
    );
    let unnamed = DeleteAttributeRequest {
        unique_identifier: Some(new.clone()),
        current_attribute: Some(Attribute::Name(Name::new("web"))),
        attribute_reference: None,
    };
    client.send(&unnamed).unwrap();

    let its = Value::TextString(new.to_string());
    let garbled = keys::Answers(shared, move |_, _, payload: &mut Vec<Ttlv>| {
        if !payload.iter().any(|item| item.value == its) {
            return;
        }
        for item in payload {
            if let (true, Value::Structure(all)) = (item.tag == Tag::Attributes, &mut item.value) {
                for name in all.iter_mut().filter(|one| one.tag == Tag::Name) {
                    name.value = Value::LongInteger(0);
                }
            }
        }
    });
    let mut garbled = Client::over(garbled, Version::V2_1);
    let renewed = renew_certificate(&mut garbled, &old, &options).unwrap();
    assert_eq!(kinds(&renewed), [RotationProblemKind::Unread]);
    // Once they can be, the name moves.
    let renewed = renew_certificate(&mut client, &old, &options).unwrap();
    is_in_place(&mut client, &renewed, &old, "web");
}

/// The algorithm of the signature and that of the key, which are not the
/// same thing: here all are signed by an EC key.
#[test]
fn it_says_the_algorithms_of_a_certificate() {
    let (mut client, _) = connected(Version::V2_1);
    let stock = within(&mut client, 0);
    let web = named(&stock, "web");
    assert_eq!(
        web.signature_algorithm.as_deref(),
        Some("ecdsa-with-SHA256")
    );
    assert_eq!(
        (web.key_algorithm.as_deref(), web.key_length),
        (Some("EC"), Some(256))
    );
    let broken = named(&stock, "broken");
    assert_eq!(
        (&broken.signature_algorithm, &broken.key_algorithm),
        (&None, &None)
    );

    let rsa = PKey::from_rsa(openssl::rsa::Rsa::generate(2048).unwrap()).unwrap();
    register(&mut client, "rsa", x509(&rsa, &["rsa"], -1, 9));
    let ed25519 = PKey::generate_ed25519().unwrap();
    let public = PKey::public_key_from_der(&ed25519.public_key_to_der().unwrap()).unwrap();
    let subject = authority::subject("ed25519");
    let end = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + DAY;
    let of_ed25519 = authority::certificate(&subject, &["ed25519"], &public, end as i64);
    register(&mut client, "ed25519", of_ed25519);
    let found = within(&mut client, 0);
    let rsa = named(&found, "rsa");
    assert_eq!(
        rsa.signature_algorithm.as_deref(),
        Some("sha256WithRSAEncryption")
    );
    assert_eq!(
        (rsa.key_algorithm.as_deref(), rsa.key_length),
        (Some("RSA"), Some(2048))
    );
    let ed25519 = named(&found, "ed25519");
    assert_eq!(
        (ed25519.key_algorithm.as_deref(), ed25519.key_length),
        (Some("Ed25519"), None)
    );
}

/// The CBOM of the keys and the certificates: every reference has its
/// component, and what could not be read is said.
#[test]
fn the_cbom_has_the_certificates() {
    for &version in Version::ALL {
        let (mut client, _) = connected(version);
        let found = within(&mut client, 30);
        let keys = inventory(&mut client, InventoryOptions::default()).unwrap();
        assert!(!keys.cbom().contains("\"certificate\""), "not asked for");
        let bom: serde_json::Value = serde_json::from_str(&keys.cbom_with(&found)).unwrap();
        let components = bom["components"].as_array().unwrap();
        let component = |reference: &str| {
            let mut all = components.iter().filter(|it| it["bom-ref"] == reference);
            let found = all
                .next()
                .unwrap_or_else(|| panic!("no {reference}: {bom:#}"));
            assert!(all.next().is_none(), "{reference} twice");
            found
        };
        let certificate = |name: &str| {
            let id = &named(&found, name).unique_identifier;
            let it = component(&format!("certificate:{id}"));
            assert_eq!(it["cryptoProperties"]["assetType"], "certificate");
            (it, &it["cryptoProperties"]["certificateProperties"])
        };
        let property = |it: &serde_json::Value, name: &str| {
            let all = it["properties"].as_array().unwrap().iter();
            let name = format!("kmipkit:{name}");
            let its = all.filter(|one| one["name"] == name.as_str());
            its.map(|one| one["value"].as_str().unwrap().to_string())
                .collect::<Vec<_>>()
        };

        // Its key is in the inventory.
        let (web, its) = certificate("web");
        assert_eq!(web["name"], "web");
        assert_eq!(its["subjectName"], "CN=web.example.com, O=Example");
        assert_eq!(its["issuerName"], "CN=Fake authority");
        assert_eq!(its["certificateFormat"], "X.509");
        let end = its["notValidAfter"].as_str().unwrap();
        assert!(end.len() == 20 && end.ends_with('Z'), "{end}");
        assert!(its["notValidBefore"].as_str().unwrap() < end);
        assert_eq!(its["signatureAlgorithmRef"], "algorithm:ecdsa-with-SHA256");
        component("algorithm:ecdsa-with-SHA256");
        let key = named(&found, "web").public_key.as_ref().unwrap();
        assert_eq!(its["subjectPublicKeyRef"], format!("key:{key}"));
        component(&format!("key:{key}"));
        assert_eq!(property(web, "state"), ["Active"]);
        assert_eq!(property(web, "serial-number"), ["1234"]);
        assert!(property(web, "public-key").is_empty());

        // That of this one is not: it is the one in the certificate.
        let (shop, its) = certificate("shop");
        assert_eq!(
            property(shop, "alternative-name"),
            ["DNS:shop.example.com", "DNS:www.shop.example.com"]
        );
        let key = component(its["subjectPublicKeyRef"].as_str().unwrap());
        let material = &key["cryptoProperties"]["relatedCryptoMaterialProperties"];
        assert_eq!(
            (&material["type"], &material["size"]),
            (&"public-key".into(), &256.into())
        );
        assert_eq!(material["algorithmRef"], "algorithm:EC");
        component("algorithm:EC");
        assert_eq!(property(key, "quantum-safe"), ["no"]);

        let (broken, its) = certificate("broken");
        assert!(its.is_null());
        let why = property(broken, "error");
        assert!(why[0].contains("not an X.509 certificate"), "{why:?}");

        // No claim of a day, and complete only if both lists are.
        assert!(!bom.to_string().contains("expiring"));
        assert_eq!(bom["metadata"]["properties"][0]["value"], "true");
        let mut some = found.clone();
        some.complete = false;
        let bom: serde_json::Value = serde_json::from_str(&keys.cbom_with(&some)).unwrap();
        assert_eq!(bom["metadata"]["properties"][0]["value"], "false");

        // A key that is not listed is told, and the certificate has it.
        let mut none = keys.clone();
        none.keys.clear();
        let bom = none.cbom_with(&found);
        assert!(!bom.contains("\"key:"), "{bom}");
        assert!(bom.contains("kmipkit:public-key"), "{bom}");
    }
}

/// One with the name of a renewal and a link to the public key, and another
/// key inside, is not the certificate of that key.
#[test]
fn a_certificate_of_another_key_does_not_take_the_name() {
    for (version, refers) in keys::servers() {
        let (mut client, shared) = connected(version);
        keys::set_refers(&shared, refers);
        let old = id_of(&mut client, "web");
        let public = new_pair(&mut client);
        let ends = today() + 300 * DAY as i64;
        let other = public_half(&authority::key());
        let subject = authority::subject("web.example.com");
        let value = authority::certificate(&subject, &[], &other, ends);
        let other = register(&mut client, "web-renewing", value);
        client.activate(&other).send().unwrap();
        let link = match version {
            Version::V3_0 => Attribute::PublicKeyLink(Identifier::Reference(public.to_string())),
            _ => Attribute::Link(Link {
                link_type: LinkType::PublicKeyLink.into(),
                linked_object: public.clone(),
            }),
        };
        add(&mut client, &other, link);
        let options = RenewOptions::default().public_key(public.clone());
        let renewed = renew_certificate(&mut client, &old, &options).unwrap();
        assert_eq!(kinds(&renewed), [RotationProblemKind::NotAsReplaced]);
        let why = format!("the key of {other} is not that of the public key {public}");
        assert_eq!(renewed.problems[0].message, why);
        assert_eq!(renewed.replaced.names, ["web"]);
        assert_eq!(renewed.replaced.replaced_by, None);
        assert_eq!(names(&mut client, &old), ["web"]);
    }
}

/// A public key that cannot be read is that of the certificate if it says so
/// itself, by its own link.
#[test]
fn a_public_key_that_cannot_be_read_says_which_its_certificate_is() {
    for linked in [true, false] {
        let (mut client, shared) = connected(Version::V2_1);
        let old = id_of(&mut client, "web");
        let public = new_pair(&mut client);
        let options = RenewOptions::default().public_key(public.clone());
        // No other object is asked for by its value once it is issued but the
        // new certificate, first.
        let change = {
            let public = public.to_string();
            move |_, _, payload: &mut Vec<Ttlv>| {
                let of_it = payload
                    .iter()
                    .any(|item| item.value == Value::TextString(public.clone()));
                payload.retain(|item| item.tag != Tag::PublicKey || !of_it);
                if of_it && !linked {
                    for item in payload {
                        if let Value::Structure(fields) = &mut item.value {
                            fields.retain(|field| field.tag != Tag::Link);
                        }
                    }
                }
            }
        };
        let mut client = Client::over(keys::Answers(shared, change), Version::V2_1);
        let renewed = renew_certificate(&mut client, &old, &options).unwrap();
        if linked {
            is_in_place(&mut client, &renewed, &old, "web");
        } else {
            assert_eq!(kinds(&renewed), [RotationProblemKind::Unread]);
            let why = &renewed.problems[0].message;
            assert!(why.contains("cannot be compared"), "{why}");
            assert_eq!(renewed.replaced.names, ["web"]);
        }
    }
}

/// *Revoke* changes the state of one object, not that of the certificate.
#[test]
fn a_key_that_is_compromised_gets_no_other_certificate() {
    for &version in Version::ALL {
        for own in [true, false] {
            for private in [true, false] {
                let (mut client, shared) = connected(version);
                let old = id_of(&mut client, "web");
                let web = within(&mut client, 0);
                let public = match own {
                    true => named(&web, "web").public_key.clone().unwrap(),
                    false => new_pair(&mut client),
                };
                let mut revoked = public.clone();
                if private {
                    let wanted = match version {
                        Version::V3_0 => Tag::PrivateKeyLink,
                        _ => Tag::Link,
                    };
                    let links = keys::read(&mut client, &public, wanted);
                    revoked = links
                        .iter()
                        .find_map(|link| match link {
                            Attribute::PrivateKeyLink(id) => Some(id.to_string().into()),
                            Attribute::Link(link) if link.link_type == LinkType::PrivateKeyLink => {
                                Some(link.linked_object.clone())
                            }
                            _ => None,
                        })
                        .unwrap();
                }
                let reason = RevocationReason::new(RevocationReasonCode::KeyCompromise);
                client.revoke(&revoked, reason).send().unwrap();
                shared.0.lock().unwrap().received.clear();
                let options = match own {
                    true => RenewOptions::default(),
                    false => RenewOptions::default().public_key(public),
                };
                let why = renew_certificate(&mut client, &old, &options);
                assert!(is_refused(&why, "is Compromised"), "{why:?}");
                let issues = [Operation::Certify, Operation::ReCertify];
                assert!(!sent(&shared).iter().any(|it| issues.contains(it)));
            }
        }
    }
}

#[test]
fn a_certificate_with_very_many_names_is_not_renewed() {
    for (more, moves) in [(63, true), (64, false)] {
        let (mut client, shared) = connected(Version::V2_1);
        let old = id_of(&mut client, "web");
        for number in 0..more {
            let name = Attribute::Name(Name::new(format!("web-{number}")));
            add(&mut client, &old, name);
        }
        shared.0.lock().unwrap().received.clear();
        let renewed = renew_certificate(&mut client, &old, &RenewOptions::default());
        if moves {
            let renewed = renewed.unwrap();
            assert_eq!(renewed.problems, []);
            assert_eq!(renewed.created.names.len(), 64);
        } else {
            let why = renewed.unwrap_err().to_string();
            assert!(
                why.contains("65 names") && why.contains("at most 64"),
                "{why}"
            );
            assert!(!sent(&shared).contains(&Operation::ReCertify));
        }
    }
}

/// What the server calls an object is no line of its own.
#[test]
fn a_problem_of_a_renewal_is_on_one_line() {
    let (mut client, shared) = connected(Version::V2_1);
    let old = id_of(&mut client, "web");
    let to = "9\nanother line\u{1b}[2K";
    shared.0.lock().unwrap().renumber(&old.to_string(), to);
    shared.0.lock().unwrap().issued_days = 5;
    let renewed = renew_certificate(&mut client, to, &RenewOptions::default()).unwrap();
    assert_eq!(kinds(&renewed), [RotationProblemKind::Dates]);
    let why = &renewed.problems[0].message;
    assert!(why.contains("9\\nanother line\\u{1b}[2K"), "{why}");
    assert!(!why.contains(char::is_control), "{why:?}");
    // The identifier is as it is.
    assert_eq!(renewed.replaced.unique_identifier.to_string(), to);
}

fn today() -> i64 {
    let now = SystemTime::now().duration_since(UNIX_EPOCH);
    now.unwrap().as_secs() as i64
}

/// A renewal that stopped is not gone on with for a pair that was *Compromised*
/// meanwhile.
#[test]
fn a_key_compromised_since_does_not_get_the_names() {
    for own in [true, false] {
        for private in [true, false] {
            let (mut client, shared) = connected(Version::V2_1);
            let old = id_of(&mut client, "web");
            let web = within(&mut client, 0);
            let public = match own {
                true => named(&web, "web").public_key.clone().unwrap(),
                false => new_pair(&mut client),
            };
            let options = match own {
                true => RenewOptions::default(),
                false => RenewOptions::default().public_key(public.clone()),
            };
            shared.0.lock().unwrap().refuses = vec![Operation::Activate];
            let first = renew_certificate(&mut client, &old, &options).unwrap();
            // A Re-certify leaves it Active.
            let left = if own {
                &[][..]
            } else {
                &[RotationProblemKind::NotActive]
            };
            assert_eq!(kinds(&first), left);
            shared.0.lock().unwrap().refuses.clear();
            let mut revoked = public.clone();
            if private {
                let links = keys::read(&mut client, &public, Tag::Link);
                let private = links.iter().find_map(|link| match link {
                    Attribute::Link(link) if link.link_type == LinkType::PrivateKeyLink => {
                        Some(link.linked_object.clone())
                    }
                    _ => None,
                });
                revoked = private.unwrap();
            }
            let reason = RevocationReason::new(RevocationReasonCode::KeyCompromise);
            client.revoke(&revoked, reason).send().unwrap();
            shared.0.lock().unwrap().received.clear();
            let why = renew_certificate(&mut client, &old, &options);
            assert!(is_refused(&why, "is Compromised"), "{why:?}");
            let reads = [Operation::Get, Operation::GetAttributes, Operation::Locate];
            assert!(sent(&shared).iter().all(|it| reads.contains(it)));
        }
    }
}

/// One asked for with an *Activation Date* waits for it, as with an *Offset*.
#[test]
fn with_an_activation_date_the_new_one_waits() {
    // Valid already, or from then on.
    for from in [-1, 2] {
        let (mut client, _) = connected(Version::V2_1);
        let own = ["own.example.com"];
        let old = register(&mut client, "own", x509(&authority::key(), &own, -1, 1));
        client.activate(&old).send().unwrap();
        let public = new_pair(&mut client);
        let key = public_of(&mut client, &public);
        // As if the server had made it so, and the answer had been lost.
        let made = x509_of(&key, &authority::key(), &own, from, 300);
        let made = register(&mut client, "own-renewing", made);
        let link = |kind: LinkType, to: &Identifier| {
            Attribute::Link(Link {
                link_type: kind.into(),
                linked_object: to.clone(),
            })
        };
        add(&mut client, &made, link(LinkType::PublicKeyLink, &public));
        add(&mut client, &public, link(LinkType::CertificateLink, &made));
        let options = |date| {
            let options = RenewOptions::default().public_key(public.clone());
            options.attribute(Attribute::ActivationDate(date))
        };
        let later = options(today() + 2 * DAY as i64);
        let renewed = renew_certificate(&mut client, &old, &later).unwrap();
        assert_eq!(renewed.problems, [], "{from}");
        assert_eq!(renewed.created.unique_identifier, made);
        assert_eq!(renewed.created.state, Some(State::PreActive));
        assert_eq!(renewed.created.names, ["own"]);
        // The date has come.
        if from < 0 {
            let come = options(today() - 60);
            let renewed = renew_certificate(&mut client, &old, &come).unwrap();
            assert_eq!(renewed.problems, []);
            assert_eq!(renewed.created.state, Some(State::Active));
        }
    }
}

/// One that ends before it begins is valid at no time.
#[test]
fn one_that_ends_before_it_begins_does_not_take_the_name() {
    let (mut client, _) = connected(Version::V2_1);
    let own = ["own.example.com"];
    let old = register(&mut client, "own", x509(&authority::key(), &own, -1, 1));
    client.activate(&old).send().unwrap();
    let public = new_pair(&mut client);
    let key = public_of(&mut client, &public);
    // Within what two clocks may be apart.
    let (from, until) = (today() + 200, today() + 100);
    let made = x509_between(&key, &authority::key(), &own, from, until);
    register(&mut client, "own-renewing", made);
    let options = RenewOptions::default().public_key(public);
    let renewed = renew_certificate(&mut client, &old, &options).unwrap();
    assert_eq!(kinds(&renewed), [RotationProblemKind::Dates]);
    assert_eq!(renewed.replaced.names, ["own"]);
    assert_eq!(renewed.created.state, Some(State::PreActive));
}

/// The name it had until then does not stay, whoever gave it the other: it would
/// be one to move in the next renewal.
#[test]
fn the_name_of_a_renewal_is_taken_away_at_its_end() {
    for old_has in [true, false] {
        let (mut client, shared) = connected(Version::V2_1);
        shared.0.lock().unwrap().repeats_names = true;
        let old = id_of(&mut client, "web");
        let options = RenewOptions::default();
        let first = renew_certificate(&mut client, &old, &options).unwrap();
        let new = &first.created.unique_identifier;
        add(&mut client, new, Attribute::Name(Name::new("web-renewing")));
        if old_has {
            add(&mut client, &old, Attribute::Name(Name::new("web")));
        }
        let again = renew_certificate(&mut client, &old, &options).unwrap();
        is_in_place(&mut client, &again, &old, "web");
        // One that the server does not take away is not a problem.
        add(&mut client, new, Attribute::Name(Name::new("web-renewing")));
        shared.0.lock().unwrap().refuses = vec![Operation::DeleteAttribute];
        let again = renew_certificate(&mut client, &old, &options).unwrap();
        assert_eq!(again.problems, []);
    }
}
