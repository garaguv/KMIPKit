//! More of the common tests (`common_cases.rs`): the settings in each place that
//! takes them, and what a server that says what it saw is needed for.

mod certificates;
mod fake;
mod servers;
mod watching;

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use certificates::Certificates;
use fake::Shared;
use kmipkit::client::*;
use kmipkit::codec::{Naming, json, xml};
use kmipkit::envelope::{self, Envelope};
use kmipkit::protocol::Identifier;
use kmipkit::protocol::attributes::Attribute;
use kmipkit::protocol::credential::Credential;
use kmipkit::protocol::operations::{
    CreateRequest, Data, DestroyRequest, GetAttributesRequest, KeyPurpose, Operation,
};
use kmipkit::spec::{AsynchronousIndicator, CryptographicUsageMask};
use kmipkit::transfer::{TransferOptions, TransferOutcome, transfer};
use kmipkit::transport::{self, Encoding, Transport};
use kmipkit::ttlv::{self, Limits, Ttlv};
use kmipkit::{Client, Error, ErrorKind, Version, vendors};

/// The fields of each `data` line of the case `name`.
fn rows(name: &str) -> Vec<Vec<&'static str>> {
    let list = include_str!("../../../tests/common/cases.txt");
    let found: Vec<Vec<&str>> = list
        .lines()
        .skip_while(|line| *line != format!("case {name}"))
        .skip(1)
        .take_while(|line| !line.starts_with("case "))
        .filter_map(|line| line.strip_prefix("data "))
        .map(|line| line.split(' ').collect())
        .collect();
    assert!(!found.is_empty(), "no data of {name}");
    found
}

/// The bytes a line has in hexadecimal.
fn hex(text: &str) -> Vec<u8> {
    let byte = |at| u8::from_str_radix(&text[at..at + 2], 16).unwrap();
    (0..text.len()).step_by(2).map(byte).collect()
}

/// What says the setting `name` to anything that has the methods of the settings.
macro_rules! say {
    ($to:expr, $name:expr) => {
        match $name {
            "tag_names" => $to.tag_names(TagNames::Hexadecimal),
            "enumeration_names" => $to.enumeration_names(EnumerationNames::Hexadecimal),
            "mask_names" => $to.mask_names(MaskNames::Number),
            "extension_names" => $to.extension_names(ExtensionNames::ByName),
            "json_numbers" => $to.json_numbers(JsonNumbers::Hexadecimal),
            "json_date_times" => $to.json_date_times(JsonDateTimes::Hexadecimal),
            "structure_types" => $to.structure_types(StructureTypes::Written),
            "xml_namespace" => $to.xml_namespace(XmlNamespace::Written),
            "text_reading" => $to.text_reading(TextReading::Strict),
            "unreadable_attributes" => $to.unreadable_attributes(UnreadableAttributes::Keep),
            "identifier_check" => $to.identifier_check(IdentifierCheck::Off),
            "keep_unread_answer" => $to.keep_unread_answer(4096),
            "nothing" => $to,
            other => panic!("{other}"),
        }
    };
}

fn builder(certificates: &Certificates, port: u16, encoding: Encoding) -> ClientBuilder {
    Client::builder("localhost")
        .port(port)
        .tls(certificates.config())
        .encoding(encoding)
        .version(Version::V2_1)
        .vendor(vendors::find("Cosmian KMS").unwrap())
}

fn field() -> Ttlv {
    vendors::cosmian::Tag::CertificateAttributes.structure(Vec::new())
}

fn create() -> CreateRequest {
    let (mut client, usage) = (
        Client::over(Shared::new(&[Version::V2_1]), Version::V2_1),
        CryptographicUsageMask::ENCRYPT | CryptographicUsageMask::DECRYPT,
    );
    let call = client
        .create_aes_key(256, KeyPurpose::Encrypt)
        .unwrap()
        .usage(usage);
    call.attribute(Attribute::ActivationDate(7)).into_request()
}

fn attributes() -> GetAttributesRequest {
    GetAttributesRequest::default().with(|made| made.unique_identifier = Some("fake-1".into()))
}

/// What came of a request, in the words of the lines: the request itself as the
/// server got it, or `taken`, `refused` or `kept`.
fn came<T>(result: Result<T, Error>, echo: bool) -> String {
    match result {
        Err(Error::Server { message, .. }) if echo => message.unwrap().to_string(),
        Ok(_) => "taken".into(),
        Err(error) => {
            assert!(!error.nothing_was_sent(), "{error:?}");
            match error.unread_answer() {
                Some(answer) if String::from_utf8_lossy(answer.bytes()).contains("hunter2") => {
                    "kept".into()
                }
                _ => "refused".into(),
            }
        }
    }
}

/// Sends `request` with the setting `name` said in the place `place`, by itself or
/// in a `Settings`; `None` if there are no more places.
fn sent<O: Operation + Clone>(
    connect: impl Fn() -> ClientBuilder,
    request: &O,
    echo: bool,
    name: &str,
    place: usize,
) -> Option<String> {
    let extra = if echo { vec![field()] } else { Vec::new() };
    let alone = say!(Settings::new(), name);
    let options = || {
        let extra = extra.iter().cloned();
        extra.fold(CallOptions::new(), CallOptions::extension_field)
    };
    let plain = || connect().connect().unwrap();
    let result = match place {
        0 => {
            let client = say!(connect(), name).connect();
            client.unwrap().send_with(request, &options())
        }
        1 => {
            let client = connect().settings(alone).connect();
            client.unwrap().send_with(request, &options())
        }
        2 => {
            let mut client = plain();
            client.set_settings(alone);
            client.send_with(request, &options())
        }
        3 | 4 => {
            let mut client = plain();
            let mut batch = client.batch();
            batch = match place {
                3 => say!(batch, name),
                _ => batch.settings(alone),
            };
            let receipt = batch.add(request).unwrap();
            batch.extensions(&receipt, extra).unwrap();
            batch.send().and_then(|results| results.get(&receipt))
        }
        5 => plain().send_with(request, &say!(options(), name)),
        6 => plain().send_with(request, &options().settings(alone)),
        _ => return None,
    };
    Some(came(result, echo))
}

#[test]
fn common_settings_in_each_place() {
    let certificates = Certificates::new();
    let echo = servers::serve_echo(&certificates);
    let mut ran = 0;
    for line in rows("settings_in_each_place") {
        let [name, _, how, wanted] = line[..].try_into().unwrap();
        let encoding = match how {
            "xml" => Encoding::Xml,
            _ => Encoding::Json,
        };
        let echoes = ["json", "xml"].contains(&how);
        let watched = (!echoes).then(|| watching::watch(&certificates, watching::How::named(how)));
        let port = watched.as_ref().map_or(echo, |server| server.port);
        let connect = || builder(&certificates, port, encoding);
        let sent = |name: &str, place| match echoes {
            true => sent(connect, &create(), true, name, place),
            false => sent(connect, &attributes(), false, name, place),
        };
        let is = |came: &str| match echoes {
            true => came.contains(&String::from_utf8(hex(wanted)).unwrap()),
            false => came == wanted,
        };
        let mut place = 0;
        while let Some(came) = sent(name, place) {
            assert!(is(&came), "{line:?}, place {place}: {came}");
            let without = sent("nothing", place).unwrap();
            assert!(!is(&without), "{line:?}, place {place}: {without}");
            place += 1;
        }
        assert_eq!(place, 7);

        // The calls of one operation.
        let mut client = connect().connect().unwrap();
        for in_one in [false, true] {
            let settings = say!(Settings::new(), name);
            let came = match echoes {
                true => {
                    let call = client.create_aes_key(256, KeyPurpose::Encrypt).unwrap();
                    let call = call.with(|request| *request = create());
                    let call = call.extension_field(field());
                    came(
                        match in_one {
                            true => call.settings(settings),
                            false => say!(call, name),
                        }
                        .send(),
                        true,
                    )
                }
                false => {
                    let call = client.get_attributes("fake-1");
                    came(
                        match in_one {
                            true => call.settings(settings),
                            false => say!(call, name),
                        }
                        .send(),
                        false,
                    )
                }
            };
            assert!(is(&came), "{line:?}: {came}");
        }
        ran += 1;
    }
    assert!(ran > 12);
}

/// The same, of the calls of the asynchronous client.
#[cfg(feature = "tokio")]
#[tokio::test]
async fn the_calls_of_the_asynchronous_client_take_every_setting() {
    let certificates = Certificates::new();
    let port = servers::serve_echo(&certificates);
    let json = builder(&certificates, port, Encoding::Json);
    let mut client = json.connect_async().await.unwrap();
    let mut before = Vec::new();
    for name in [
        "nothing",
        "tag_names",
        "enumeration_names",
        "mask_names",
        "extension_names",
        "json_numbers",
        "json_date_times",
        "structure_types",
    ] {
        let call = client.create_aes_key(256, KeyPurpose::Encrypt).unwrap();
        let call = call.with(|request| *request = create());
        let sent = came(say!(call.extension_field(field()), name).send().await, true);
        assert!(!before.contains(&sent), "{name}: {sent}");
        before.push(sent);
    }
}

#[test]
fn common_naming_of_an_item() {
    let limits = Limits::default();
    for line in rows("naming_of_an_item") {
        let [name, how, item, text] = line[..].try_into().unwrap();
        let item = ttlv::decode(&hex(item)).unwrap();
        let text = String::from_utf8(hex(text)).unwrap();
        let none = Naming::default();
        let mut names = Naming::default();
        match name {
            "mask_numbers" => names.mask_numbers = true,
            "hexadecimal_date_times" => names.hexadecimal_date_times = true,
            "hexadecimal_tags" => names.hexadecimal_tags = true,
            "hexadecimal_enumerations" => names.hexadecimal_enumerations = true,
            "hexadecimal_numbers" => names.hexadecimal_numbers = true,
            "structure_types" => names.structure_types = true,
            "xml_namespace" => names.xml_namespace = true,
            "vendor_names" => {
                names.vendors = vec![vendors::find("Cosmian KMS").unwrap()];
                names.vendor_names = true;
            }
            "strict_reading" => names.strict_reading = true,
            _ => panic!("{name}"),
        }
        let write = |names| match how {
            "json" => json::encode_naming(&item, names).unwrap(),
            _ => xml::encode_naming(&item, names).unwrap(),
        };
        let read = |text: &str, names| match how {
            "json" => json::decode_naming(text, &limits, names).ok(),
            _ => xml::decode_naming(text, &limits, names).ok(),
        };
        if name == "strict_reading" {
            assert_eq!(read(&text, &names), None);
            assert_eq!(read(&text, &none), Some(item));
            continue;
        }
        let written = write(&names);
        assert!(written.contains(&text), "{line:?}: {written}");
        assert_eq!(read(&written, &names).as_ref(), Some(&item), "{line:?}");
        assert!(!write(&none).contains(&text), "{line:?}");
    }
}

#[test]
fn common_names_of_another_version() {
    for line in rows("names_of_another_version") {
        let [how, item, has, has_not] = line[..].try_into().unwrap();
        let item = ttlv::decode(&hex(item)).unwrap();
        let [has, has_not] = [has, has_not].map(|text| String::from_utf8(hex(text)).unwrap());
        let (written, read) = match how {
            "json" => {
                let text = json::encode(&item).unwrap();
                let read = json::decode(&text).unwrap();
                (text, read)
            }
            _ => {
                let text = xml::encode(&item).unwrap();
                let read = xml::decode(&text).unwrap();
                (text, read)
            }
        };
        assert!(written.contains(&has), "{has}: {written}");
        assert!(!written.contains(&has_not), "{has_not}: {written}");
        assert_eq!(read, item);
    }
}

/// A client in memory, and the messages it sends.
fn in_memory() -> (Client, impl Fn() -> Vec<Vec<u8>>) {
    struct Sent(Arc<Mutex<Vec<Vec<u8>>>>, Shared);
    impl Transport for Sent {
        fn exchange(&mut self, request: &[u8]) -> Result<Vec<u8>, transport::Error> {
            self.0.lock().unwrap().push(request.to_vec());
            self.1.exchange(request)
        }
    }
    let sent = Arc::<Mutex<Vec<Vec<u8>>>>::default();
    let server = Shared::new(&[Version::V2_1]);
    let client = Client::over(Sent(Arc::clone(&sent), server), Version::V2_1);
    (client, move || sent.lock().unwrap().clone())
}

fn has(message: &[u8], part: &[u8]) -> bool {
    message.windows(part.len()).any(|own| own == part)
}

#[test]
fn common_batch_that_names_by_index() {
    let (mut client, sent) = in_memory();
    let encrypt = client.encrypt("key", Data::Index(1)).into_request();
    let destroy =
        DestroyRequest::default().with(|made| made.unique_identifier = Some(Identifier::Index(2)));
    let mut batch = client.batch();
    batch.add(&destroy).unwrap();
    batch.add(&encrypt).unwrap();
    batch.send().unwrap();
    for line in rows("batch_that_names_by_index") {
        assert!(has(&sent()[0], &hex(line[0])), "{line:?}");
    }
}

/// What the case says, of a client or of a pool that is open: `$echo` is one of
/// the server `echo`, and `$given` of `watch given`.
macro_rules! changed_while_open {
    ($echo:ident, $given:ident $($wait:tt)*) => {{
        let device = Credential::Device {
            device_serial_number: Some("SN-0042".into()),
            password: None,
            device_identifier: None,
            network_identifier: None,
            machine_identifier: None,
            media_identifier: None,
        };
        let (create, options) = (create(), CallOptions::new().extension_field(field()));
        macro_rules! echoed {
            () => { came($echo.send_with(&create, &options)$($wait)*, true) };
        }
        assert!(!echoed!().contains("SN-0042"));
        $echo.add_credential(device.clone());
        assert!(echoed!().contains("SN-0042"));
        assert!($echo.remove_credential(&device));
        assert!(!$echo.remove_credential(&device));
        let text = echoed!();
        assert!(!text.contains("SN-0042") && !text.contains("CertificateAttributes"), "{text}");
        assert!(text.to_lowercase().contains("0x540001"), "{text}");
        $echo.add_vendor(vendors::find("Cosmian KMS").unwrap());
        assert!(echoed!().contains("CertificateAttributes"));

        macro_rules! read {
            () => { came($given.send(&attributes())$($wait)*, false) };
        }
        assert_eq!(read!(), "refused");
        $given.set_settings(Settings::new().unreadable_attributes(UnreadableAttributes::Keep));
        assert_eq!(read!(), "taken");
        $given.set_settings(Settings::new().unreadable_attributes(UnreadableAttributes::Fail));
        assert_eq!(read!(), "refused");
        $given.set_settings(Settings::new().mask_names(MaskNames::Number));
        assert_eq!($given.settings().mask_names, Some(MaskNames::Number));
    }};
}

#[test]
fn common_client_changed_while_open() {
    let certificates = Certificates::new();
    let to = |port| {
        Client::builder("localhost")
            .port(port)
            .tls(certificates.config())
            .version(Version::V2_1)
    };
    let echo = || {
        let builder = to(servers::serve_echo(&certificates)).encoding(Encoding::Json);
        builder.extension_names(ExtensionNames::ByName)
    };
    let watched = watching::watch(&certificates, watching::How::named("given"));
    let given = || to(watched.port);
    let (mut client, mut other) = (echo().connect().unwrap(), given().connect().unwrap());
    changed_while_open!(client, other);
    #[cfg(feature = "tokio")]
    {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        runtime.block_on(async {
            let (pool, other) = (
                echo().pool_async(1).await.unwrap(),
                given().pool_async(1).await.unwrap(),
            );
            changed_while_open!(pool, other.await);
        });
    }
}

#[test]
fn common_batch_that_may_be_answered_later() {
    let indicator = hex(rows("batch_that_may_be_answered_later")[0][0]);
    let (mut client, sent) = in_memory();
    let destroy =
        DestroyRequest::default().with(|made| made.unique_identifier = Some("key".into()));
    let mut batch = client
        .batch()
        .asynchronous(AsynchronousIndicator::Mandatory);
    batch.add(&destroy).unwrap();
    batch.send().unwrap();
    let mut batch = client.batch();
    batch.add(&destroy).unwrap();
    batch.send().unwrap();
    let has: Vec<bool> = sent().iter().map(|sent| has(sent, &indicator)).collect();
    assert_eq!(has, [true, false]);
}

#[test]
fn common_retry_as_it_was_said() {
    let certificates = Certificates::new();
    let connected = |how, retry: Retry, connect: Retry| {
        let server = watching::watch(&certificates, watching::How::named(how));
        builder(&certificates, server.port, Encoding::Ttlv)
            .retry(retry)
            .connect_retry(connect)
            .connect()
            .unwrap()
    };
    for line in rows("retry_as_it_was_said") {
        let numbers: Vec<u32> = line[0].split(':').map(|n| n.parse().unwrap()).collect();
        let milliseconds = |n: u32| Duration::from_millis(n.into());
        let mut retry = Retry::times(numbers[0]).delay(milliseconds(numbers[1]));
        if numbers[2] != 0 {
            retry = retry.backoff(numbers[2]);
        }
        if numbers[3] != 0 {
            retry = retry.max_delay(milliseconds(numbers[3]));
        }
        let least = milliseconds(line[1].parse().unwrap());
        let took = |started: Instant| {
            let took = started.elapsed();
            assert!(
                took >= least && took < Duration::from_secs(20),
                "{line:?}: {took:?}"
            );
        };
        let mut client = connected("loses-2", retry.clone(), Retry::never());
        let started = Instant::now();
        client.locate().send().unwrap();
        took(started);
        let started = Instant::now();
        connected("closes-2", Retry::never(), retry);
        took(started);
    }
    let once = Retry::times(1);
    let mut client = connected("loses-1", once.clone(), Retry::never());
    let lost = client
        .create_aes_key(256, KeyPurpose::Encrypt)
        .unwrap()
        .send()
        .unwrap_err();
    assert!(lost.is_connection_failure() && !lost.nothing_was_sent());
    let also = once.clone().also([kmipkit::spec::Operation::Create]);
    let mut client = connected("loses-1", also, Retry::never());
    client
        .create_aes_key(256, KeyPurpose::Encrypt)
        .unwrap()
        .send()
        .unwrap();
    for part in [false, true] {
        let also = once.clone().also([kmipkit::spec::Operation::Encrypt]);
        let mut client = connected("loses-1", also, Retry::never());
        let call = client.encrypt("a-key", b"one").with(|request| {
            request.init_indicator = part.then_some(true);
        });
        let error = call.send().unwrap_err();
        assert_eq!(error.is_connection_failure(), part, "{error:?}");
    }
}

#[test]
fn common_transfer_that_cannot_begin() {
    let certificates = Certificates::new();
    let (source, target) =
        servers::serve_transfer(&certificates, fake::moving::Moves::ExportAndImport);
    let connect = |port| {
        builder(&certificates, port, Encoding::Ttlv)
            .connect()
            .unwrap()
    };
    let (mut from, mut to) = (connect(source.port), connect(target.port));
    let journal = std::env::temp_dir().join(format!("kmipkit-common-{}", std::process::id()));
    let options = TransferOptions::everything().wrapping_key("nothing", "kek-target");
    let error = transfer(&mut from, &mut to, "old", &journal, &options).unwrap_err();
    let _ = std::fs::remove_file(journal);
    assert_eq!(error.kind(), ErrorKind::Configuration);
    assert!(error.to_string().contains("`nothing`"), "{error}");
    assert!(!error.nothing_was_sent());
    assert_eq!(target.state.lock().unwrap().stored(), 1);
}

#[test]
fn common_transfer_journal_of_an_older_version() {
    let certificates = Certificates::new();
    let (source, target) =
        servers::serve_transfer(&certificates, fake::moving::Moves::ExportAndImport);
    let connect = |port| {
        builder(&certificates, port, Encoding::Ttlv)
            .connect()
            .unwrap()
    };
    let (mut from, mut to) = (connect(source.port), connect(target.port));
    let journal = std::env::temp_dir().join(format!("kmipkit-older-{}", std::process::id()));
    let options = TransferOptions::only(["aes", "aes-old"]).allow_clear_material(true);
    let mut run = || {
        let report = transfer(&mut from, &mut to, "old", &journal, &options).unwrap();
        let outcomes = report.objects.iter().map(|its| its.outcome);
        outcomes.collect::<Vec<_>>()
    };
    assert_eq!(run(), [TransferOutcome::Moved; 2]);
    let older = hex(rows("transfer_journal_of_an_older_version")[0][0]);
    std::fs::write(&journal, &older).unwrap();
    assert_eq!(run(), [TransferOutcome::AlreadyThere; 2]);
    assert_eq!(std::fs::read(&journal).unwrap(), older);
    std::fs::remove_file(journal).unwrap();
}

/// One that says neither `everything` nor `only`, or both, does not compile.
#[test]
fn common_transfer_that_says_nothing() {
    let certificates = Certificates::new();
    let (source, target) =
        servers::serve_transfer(&certificates, fake::moving::Moves::ExportAndImport);
    let connect = |port| {
        builder(&certificates, port, Encoding::Ttlv)
            .connect()
            .unwrap()
    };
    let (mut from, mut to) = (connect(source.port), connect(target.port));
    let journal = std::env::temp_dir().join(format!("kmipkit-nothing-{}", std::process::id()));
    let none = TransferOptions::only([""; 0]);
    let report = transfer(&mut from, &mut to, "old", &journal, &none).unwrap();
    let _ = std::fs::remove_file(journal);
    assert!(report.is_complete() && report.objects.is_empty());
    assert_eq!(target.state.lock().unwrap().stored(), 1);
}

#[test]
fn common_envelope_rewrapped_alone() {
    let certificates = Certificates::new();
    let server = servers::serve(&certificates, 0);
    server.state.lock().unwrap().authenticates = true;
    let mut client = builder(&certificates, server.port, Encoding::Ttlv)
        .connect()
        .unwrap();
    let mut key = || {
        let usage = CryptographicUsageMask::ENCRYPT | CryptographicUsageMask::DECRYPT;
        let made = client
            .create_aes_key(256, KeyPurpose::Encrypt)
            .unwrap()
            .usage(usage)
            .send()
            .unwrap();
        client.activate(&made.unique_identifier).send().unwrap();
        made.unique_identifier.to_string()
    };
    let (old, new) = (key(), key());
    let folder = std::env::temp_dir().join(format!("kmipkit-alone-{}", std::process::id()));
    std::fs::create_dir_all(&folder).unwrap();
    let file = |name: &str| folder.join(name);
    std::fs::write(file("plain"), b"what is sealed").unwrap();
    let envelope = Envelope::new(&old);
    let sealed = envelope.seal_file(&mut client, file("plain"), file("sealed"), b"a file");
    sealed.unwrap();
    for target in ["second", "sealed"] {
        let moved = envelope.rewrap_file(&mut client, file("sealed"), file(target), &new);
        moved.unwrap();
        assert_eq!(envelope::info_file(file(target)).unwrap().key, new);
        Envelope::new(&new)
            .open_file(&mut client, file(target), file("opened"), b"a file")
            .unwrap();
        assert_eq!(std::fs::read(file("opened")).unwrap(), b"what is sealed");
    }
    std::fs::remove_dir_all(&folder).unwrap();
}
