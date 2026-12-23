//! The certificates of a server (decision 0059), against the fake server of
//! the library's tests, which is a certificate authority here: which expire
//! soon, and a renewal that never loses the old one nor the new one.

mod keys;

use std::time::Duration;

use keys::fake::{Shared, authority};
use keys::{names, sent, turns};
use kmipkit::protocol::Identifier;
use kmipkit::protocol::attributes::{Attribute, Link, Name, RevocationReason};
use kmipkit::protocol::objects::{Certificate, ManagedObject};
use kmipkit::protocol::operations::{AddAttributeRequest, DeleteAttributeRequest, RegisterRequest};
use kmipkit::spec::{
    CertificateType, CryptographicAlgorithm, LinkType, ObjectType, Operation, RevocationReasonCode,
    State, Tag,
};
use kmipkit::{Client, Error, Version};
use kmipkit_agility::{
    CertificateInventory, InventoryCertificate, InventoryOptions, KeyError, RenewOptions, Renewed,
    RotationProblemKind, certificates, renew_certificate,
};
use openssl::asn1::Asn1Time;
use openssl::hash::MessageDigest;
use openssl::pkey::{PKey, Private};
use openssl::x509::X509;
use openssl::x509::extension::SubjectAlternativeName;

const DAY: u64 = 86_400;

fn connected(version: Version) -> (Client, Shared) {
    let shared = Shared::new(&[version]);
    let mut server = shared.0.lock().unwrap();
    server.issues = true;
    server.unique_names = true;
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
        .create_key_pair(CryptographicAlgorithm::Ec, 256)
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
    for version in Version::ALL {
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
    for version in Version::ALL {
        let (mut client, shared) = connected(version);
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
    for version in Version::ALL {
        let (mut client, _) = connected(version);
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
    let why = renew_certificate(&mut client, &old, &options).unwrap_err();
    assert!(matches!(why, KeyError::Client(Error::Refused(_))), "{why}");
    assert!(why.to_string().contains("Subject Alternative Names"));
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
    for (version, ended) in Version::ALL.map(|v| [(v, false), (v, true)]).concat() {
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

/// A certificate of `key` for `hosts`, the first of them its *Common Name*,
/// valid from and until so many days from now.
fn x509(key: &PKey<Private>, hosts: &[&str], from: i64, until: i64) -> Vec<u8> {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
    let day = |days: i64| now.as_ref().unwrap().as_secs() as i64 + days * DAY as i64;
    let public = PKey::public_key_from_der(&key.public_key_to_der().unwrap()).unwrap();
    let subject = authority::subject(hosts[0]);
    let made = authority::certificate(&subject, hosts, &public, day(until));
    let made = X509::from_der(&made).unwrap();
    // The authority of the tests begins every one a day ago.
    let mut again = X509::builder().unwrap();
    again.set_version(2).unwrap();
    again.set_serial_number(made.serial_number()).unwrap();
    again.set_subject_name(made.subject_name()).unwrap();
    again.set_issuer_name(made.issuer_name()).unwrap();
    again.set_pubkey(&public).unwrap();
    let begin = Asn1Time::from_unix(day(from)).unwrap();
    again.set_not_before(&begin).unwrap();
    again.set_not_after(made.not_after()).unwrap();
    let mut names = SubjectAlternativeName::new();
    for host in hosts {
        names.dns(host);
    }
    let names = names.build(&again.x509v3_context(None, None)).unwrap();
    again.append_extension(names).unwrap();
    again.sign(key, MessageDigest::sha256()).unwrap();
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
    for (version, destroyed) in Version::ALL.map(|v| [(v, false), (v, true)]).concat() {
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
        if destroyed {
            client.destroy(&new).send().unwrap();
        } else {
            revoke(&mut client, &new);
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
    for (from, linked, kind) in [
        (2, true, Some(RotationProblemKind::Dates)),
        (-1, false, Some(RotationProblemKind::NotAsReplaced)),
        (-1, true, None),
    ] {
        let (mut client, _) = connected(Version::V2_1);
        let key = authority::key();
        let own = ["own.example.com"];
        let old = register(&mut client, "own", x509(&key, &own, -1, 1));
        client.activate(&old).send().unwrap();
        // As if an earlier call had made it, and stopped.
        let public = new_pair(&mut client);
        let made = x509(&authority::key(), &own, from, 300);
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
        let has: &[&str] = if kind.is_some() { &["own"] } else { &[] };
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
