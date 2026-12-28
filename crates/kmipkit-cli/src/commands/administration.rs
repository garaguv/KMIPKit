//! What a server is told of itself and of who uses it: its constraints and its
//! defaults, the tickets of its sessions, its users, and the requests it answers
//! later.

use kmipkit::Error;
use kmipkit::protocol::attributes::Attribute;
use kmipkit::protocol::credential::{Credential, Ticket};
use kmipkit::protocol::objects::{Certificate, ManagedObject, PasswordCredential};
use kmipkit::protocol::operations::{
    Constraints, DefaultsInformation, LeaseTime, ObjectGroups, Objects, Operations, Payload,
    QueryAsynchronousRequestsRequest, Right, Rights, SetConstraintsRequest, SetDefaultsRequest,
};
use kmipkit::protocol::{Enumerated, Identifier};
use kmipkit::spec::{
    CancellationResult, CertificateType, CredentialType, Enumeration, ObjectType, Operation,
    QueryFunction, Tag,
};
use kmipkit::transport::Encoding;
use kmipkit::ttlv::{self, Ttlv};
use kmipkit::{Client, Secret, Version};
use kmipkit_agility::Guard;
use serde_json::{Value, json};

use super::{DRY_RUN, OUT, OWNER_ONLY, YES, fill, hex, number, owner_file};
use crate::args::{Args, Command, Flag, Run, command, confirm, flag, many};
use crate::connection::Settings;
use crate::server::credentials_in;
use crate::{Done, FINDINGS, Failure, OK, items};

const NONE: Flag = flag(
    "none",
    "",
    "Instead of a file: the server is left without any.",
);
const LEASE: Flag = flag(
    "lease",
    "SECONDS",
    "How long the ticket is good for. Default: what the server says.",
);
const REQUESTS: Flag = flag(
    "requests",
    "N",
    "For how many requests the ticket is good. Default: what the server says.",
);
const SHOW: Flag = flag(
    "show",
    "",
    "Print it on standard output, with what is secret in it.",
);
const OPERATIONS: Flag = flag(
    "operations",
    "LIST",
    "The operations of KMIP, separated by commas: get,\"get attributes\".",
);
const OBJECTS: Flag = flag(
    "objects",
    "LIST",
    "Only on these objects: their identifiers, separated by commas. Default: on any.",
);
const GROUP: Flag = flag(
    "group",
    "NAME",
    "Only on the objects of this Object Group, by its name; in KMIP 3.0, by its identifier.",
);
const GROUP_OF_USERS: Flag = flag(
    "group",
    "ID",
    "The group the user is in: the identifier that group create gave.",
);
const NAME: Flag = flag("name", "NAME", "Its name.");
const CREDENTIAL: Flag = flag(
    "credential",
    "ID",
    "What the user authenticates with: the identifier that credential create gave.",
);
const TYPE: Flag = flag(
    "type",
    "password|certificate",
    "What the file has: the text of a password, or a certificate in PEM or DER. Default: the object of KMIP, in JSON, XML or TTLV.",
);
const ATTRIBUTE: Flag = many(
    "attribute",
    "NAME=VALUE",
    "An attribute it is made with: NAME=VALUE, VENDOR:NAME=VALUE, or @FILE.",
);
const IDS: Flag = flag(
    "ids",
    "",
    "Only their correlation values, one in each line, for a command that takes -.",
);

/// Its commands.
pub const COMMANDS: &[Command] = &[
    command(
        "constraints get",
        "",
        &[OUT],
        "The values that the server requires of the attributes of its objects (Get Constraints, from KMIP 2.1 on). With --out, also in a file that constraints set takes.",
        "kmipkit constraints get --out constraints.json",
        Run::Client(constraints_get),
    ),
    command(
        "constraints set",
        "[FILE|-]",
        &[NONE, YES, DRY_RUN],
        "Replaces all the constraints of the server, for everybody who uses it (Set Constraints, from KMIP 2.1 on). Asks first.",
        "kmipkit constraints set constraints.json --dry-run",
        Run::Client(constraints_set),
    ),
    command(
        "defaults get",
        "",
        &[OUT],
        "The attributes that the server gives to a new object when who makes it does not say them (Query). With --out, also in a file that defaults set takes.",
        "kmipkit defaults get --out defaults.json",
        Run::Client(defaults_get),
    ),
    command(
        "defaults set",
        "[FILE|-]",
        &[NONE, YES, DRY_RUN],
        "Replaces all the defaults of the server, for everybody who uses it (Set Defaults, from KMIP 2.1 on). Asks first.",
        "kmipkit defaults set defaults.json --dry-run",
        Run::Client(defaults_set),
    ),
    command(
        "session login",
        "",
        &[LEASE, REQUESTS, OUT, SHOW, DRY_RUN],
        "Asks for a ticket (Login) to authenticate with from then on, as you are now: a file for --credential-file.",
        "kmipkit session login --lease 3600 --out ticket.json",
        Run::Client(login),
    ),
    command(
        "session delegate",
        "",
        &[
            OPERATIONS, OBJECTS, GROUP, LEASE, REQUESTS, OUT, SHOW, DRY_RUN,
        ],
        "Asks for a ticket to give to somebody else (Delegated Login), who can do with it only the operations it says: a file for --credential-file.",
        "kmipkit session delegate --operations get --objects 1f0c2a --requests 1 --out ticket.json",
        Run::Client(delegate),
    ),
    command(
        "session logout",
        "FILE|-",
        &[DRY_RUN],
        "Ends the ticket that a file has (Logout): it is good for nothing more. The file is left.",
        "kmipkit session logout ticket.json",
        Run::Client(logout),
    ),
    command(
        "user create",
        "",
        &[NAME, CREDENTIAL, GROUP_OF_USERS, ATTRIBUTE, YES, DRY_RUN],
        "Makes a user of the server (Create User, KMIP 3.0). Asks first.",
        "kmipkit user create --name ana --credential 7b21c0",
        Run::Client(user),
    ),
    command(
        "group create",
        "",
        &[NAME, ATTRIBUTE, YES, DRY_RUN],
        "Makes a group of users of the server (Create Group, KMIP 3.0). Asks first.",
        "kmipkit group create --name operators",
        Run::Client(group),
    ),
    command(
        "credential create",
        "FILE|-",
        &[TYPE, NAME, ATTRIBUTE, YES, DRY_RUN],
        "Keeps in the server what a user will authenticate with (Create Credential, KMIP 3.0): a password, a certificate, or a credential object of KMIP. Asks first.",
        "kmipkit credential create ana.password --type password --name ana",
        Run::Client(credential),
    ),
    command(
        "async list",
        "",
        &[OPERATIONS, IDS],
        "The requests that the server has not finished (Query Asynchronous Requests, from KMIP 2.1 on).",
        "kmipkit async list",
        Run::Client(pending),
    ),
    command(
        "async poll",
        "VALUE",
        &[OUT, SHOW],
        "Asks for the result of a request that is answered later (Poll), by its correlation value. Exit status 3 while there is none.",
        "kmipkit async poll 0a1b2c --out answer.json",
        Run::Client(poll),
    ),
    command(
        "async cancel",
        "ID|-",
        &[DRY_RUN],
        "Asks the server not to go on with a request that is answered later (Cancel), by its correlation value, and says whether it was in time: exit status 3 if not.",
        "kmipkit async cancel 0a1b2c",
        Run::Client(cancel),
    ),
    command(
        "async process",
        "ID|-",
        &[DRY_RUN],
        "Asks the server to do now a request that is answered later (Process, from KMIP 2.1 on), by its correlation value: the next async poll has its result.",
        "kmipkit async process 0a1b2c",
        Run::Client(process),
    ),
];

type Answer = Result<Done, Failure>;

fn other(error: impl ToString) -> Failure {
    Failure::Other(error.to_string(), None)
}

// --- Constraints and defaults ----------------------------------------------

/// Constraints or defaults: for objects of these types, of these groups, these
/// attributes.
struct Rule<'a> {
    types: Vec<Enumerated<ObjectType>>,
    groups: Option<&'a ObjectGroups>,
    attributes: &'a [Attribute],
}

fn of_constraints(all: Option<&Constraints>) -> Vec<Rule<'_>> {
    let all = all.into_iter().flat_map(|all| &all.constraints);
    all.map(|one| Rule {
        types: (one.object_types.iter())
            .flat_map(|types| types.object_types.clone())
            .collect(),
        groups: one.object_groups.as_ref(),
        attributes: one.attributes.as_deref().unwrap_or_default(),
    })
    .collect()
}

fn of_defaults(all: Option<&DefaultsInformation>) -> Vec<Rule<'_>> {
    let all = all.into_iter().flat_map(|all| &all.object_defaults);
    all.map(|one| {
        let several = one.object_types.iter();
        let several = several.flat_map(|types| types.object_types.clone());
        Rule {
            types: one.object_type.into_iter().chain(several).collect(),
            groups: one.object_groups.as_ref(),
            attributes: &one.attributes,
        }
    })
    .collect()
}

/// The rules as `--json` gives them, and a line for each.
fn told(rules: &[Rule<'_>], args: &Args, version: Version) -> Result<(Value, String), Failure> {
    let names = Settings::read(args)?.names()?;
    let (mut all, mut text) = (Vec::new(), String::new());
    for rule in rules {
        let types: Vec<String> = rule.types.iter().map(ToString::to_string).collect();
        let groups = rule.groups.into_iter().flat_map(|of| &of.groups);
        let groups: Vec<String> = groups.map(ToString::to_string).collect();
        let (mut attributes, mut values) = (Vec::new(), Vec::new());
        for attribute in rule.attributes {
            let (name, value) = items::shown(attribute, version, &names)?;
            values.push(format!("{name}: {}", items::in_a_line(&value)));
            attributes.push(json!({"name": name, "value": value}));
        }
        let mut line = match types.is_empty() {
            true => "any object".into(),
            false => types.join(", "),
        };
        if !groups.is_empty() {
            line.push_str(&format!(" of {}", groups.join(", ")));
        }
        line.push_str(&format!("  {}", values.join("; ")));
        text.push_str(&(line.replace('\n', "\\n") + "\n"));
        all.push(json!({"object_types": types, "groups": groups, "attributes": attributes}));
    }
    if all.is_empty() {
        text = "none\n".into();
    }
    Ok((json!(all), text))
}

/// What the server has: told, and in the file of `--out`.
fn have(
    args: &Args,
    what: &str,
    rules: (Value, String),
    item: Result<Vec<Ttlv>, String>,
) -> Answer {
    let (rules, mut text) = rules;
    let out = args.value("out");
    if let Some(out) = out {
        let item = item.map_err(other)?;
        let item = item.first().ok_or_else(|| {
            other(format!(
                "the server has no {what}: there is nothing to write to {out}"
            ))
        })?;
        let names = Settings::read(args)?.names()?;
        fill(
            owner_file(out)?,
            out,
            &items::write(item, Encoding::Json, &names)?,
        )?;
        text.push_str(&format!("written to {out}{OWNER_ONLY}\n"));
    }
    Ok(Done::ok(json!({what: rules, "file": out}), text))
}

/// What the server will have: the item of the file, or nothing with `--none`.
fn wanted(args: &Args) -> Result<Vec<Ttlv>, Failure> {
    let path = match (args.operands.as_slice(), args.on("none")) {
        ([], true) => return Ok(Vec::new()),
        ([path], false) => path,
        _ => {
            return Err(Failure::Usage(format!(
                "{} takes a file, or --none",
                args.command.path
            )));
        }
    };
    let names = Settings::read(args)?.names()?;
    let read = items::item(&items::bytes(path)?, &names);
    let (item, _) = read.map_err(|why| Failure::Usage(format!("{path}: {why}")))?;
    Ok(vec![item])
}

/// Why the file is not what `constraints set` or `defaults set` takes.
fn not_these(args: &Args, tag: Tag, why: impl ToString) -> Failure {
    let path = args.operands.first().map_or("--none", String::as_str);
    Failure::Usage(format!(
        "{path}: it has to be a {} of KMIP: {}",
        tag.name(),
        why.to_string()
    ))
}

/// Asks before the constraints or the defaults of a server are replaced.
fn replace(
    args: &Args,
    what: &str,
    now: Result<String, Failure>,
    then: &str,
) -> Result<(), Failure> {
    let now = now.unwrap_or_else(|failure| format!("(not known: {})\n", failure.said().1));
    confirm(
        args,
        &format!(
            "This replaces the {what} of the whole server, for everybody who uses it.\nNow:\n{now}After it:\n{then}"
        ),
    )
}

fn constraints_get(args: &Args, client: &mut Client, _: Option<&Guard>) -> Answer {
    let version = client.version();
    let constraints = client.get_constraints().send()?.constraints;
    let rules = told(&of_constraints(constraints.as_ref()), args, version)?;
    let item = SetConstraintsRequest { constraints }.encode(version);
    have(
        args,
        "constraints",
        rules,
        item.map_err(|error| error.to_string()),
    )
}

fn constraints_set(args: &Args, client: &mut Client, _: Option<&Guard>) -> Answer {
    let version = client.version();
    let request = SetConstraintsRequest::decode(&wanted(args)?, version)
        .map_err(|why| not_these(args, Tag::Constraints, why))?;
    let (rules, then) = told(&of_constraints(request.constraints.as_ref()), args, version)?;
    let now = client.get_constraints().send().map_err(Failure::from);
    let now = now.and_then(|now| told(&of_constraints(now.constraints.as_ref()), args, version));
    replace(args, "constraints", now.map(|(_, text)| text), &then)?;
    client.send(&request)?;
    Ok(Done::ok(
        json!({"constraints": rules}),
        format!("the constraints of the server are now:\n{then}"),
    ))
}

fn read_defaults(client: &mut Client) -> Result<Option<DefaultsInformation>, Failure> {
    let answer = client
        .query([QueryFunction::QueryDefaultsInformation])
        .send()?;
    Ok(answer.defaults_information)
}

fn defaults_get(args: &Args, client: &mut Client, _: Option<&Guard>) -> Answer {
    let version = client.version();
    let defaults_information = read_defaults(client)?;
    let rules = told(&of_defaults(defaults_information.as_ref()), args, version)?;
    let item = SetDefaultsRequest {
        defaults_information,
    }
    .encode(version);
    have(
        args,
        "defaults",
        rules,
        item.map_err(|error| error.to_string()),
    )
}

fn defaults_set(args: &Args, client: &mut Client, _: Option<&Guard>) -> Answer {
    let version = client.version();
    let request = SetDefaultsRequest::decode(&wanted(args)?, version)
        .map_err(|why| not_these(args, Tag::DefaultsInformation, why))?;
    let (rules, then) = told(
        &of_defaults(request.defaults_information.as_ref()),
        args,
        version,
    )?;
    let now = read_defaults(client).and_then(|now| told(&of_defaults(now.as_ref()), args, version));
    replace(args, "defaults", now.map(|(_, text)| text), &then)?;
    client.send(&request)?;
    Ok(Done::ok(
        json!({"defaults": rules}),
        format!("the defaults of the server are now:\n{then}"),
    ))
}

// --- Tickets ---------------------------------------------------------------

/// What `ask` gets of the server, in the new file of `--out` if there is one. The
/// file is made first: an answer that cannot be written is lost. If there is
/// nothing to write, or it fails, there is no file.
fn kept<T>(
    args: &Args,
    ask: impl FnOnce() -> Result<(T, Option<Secret<Vec<u8>>>), Failure>,
) -> Result<T, Failure> {
    let Some(out) = args.value("out").filter(|_| !args.on("dry-run")) else {
        return ask().map(|(answer, _)| answer);
    };
    let file = owner_file(out)?;
    let asked = ask();
    if let Ok((answer, Some(bytes))) = asked {
        fill(file, out, &bytes)?;
        return Ok(answer);
    }
    let _ = std::fs::remove_file(out);
    asked.map(|(answer, _)| answer)
}

/// Gets a ticket and gives it as the credential it is.
fn ticket(
    args: &Args,
    client: &mut Client,
    ask: impl FnOnce(&mut Client) -> Result<Ticket, Error>,
) -> Answer {
    let (out, show) = (args.value("out"), args.on("show"));
    if out.is_none() && !show {
        return Err(Failure::Usage(format!(
            "{} writes the ticket to --out FILE; to the terminal only with --show, as who has it can use it",
            args.command.path
        )));
    }
    let names = Settings::read(args)?.names()?;
    let (kind, text) = kept(args, || {
        let ticket = ask(client)?;
        let kind = ticket.ticket_type.to_string();
        let item = Credential::Ticket(ticket).encode(client.version());
        let text = items::write(&item.map_err(other)?, Encoding::Json, &names)?;
        Ok(((kind, text.clone()), Some(text)))
    })?;
    let mut said = String::new();
    if let Some(out) = out {
        said = format!("a ticket ({kind}) in {out}{OWNER_ONLY}: kmipkit --credential-file {out}\n");
    }
    let credential: Option<Value> = (show.then(|| serde_json::from_slice(&text)))
        .transpose()
        .map_err(other)?;
    if show {
        said.push_str(&String::from_utf8_lossy(&text));
    }
    Ok(Done::ok(
        json!({"ticket_type": kind, "file": out, "credential": credential}),
        said,
    ))
}

fn lease(args: &Args) -> Result<Option<LeaseTime>, Failure> {
    let seconds = number(args, "lease", "a number of seconds")?;
    Ok(seconds.map(LeaseTime::Interval))
}

fn requests(args: &Args) -> Result<Option<i32>, Failure> {
    let read = |text: &str| text.parse().ok().filter(|many: &i32| *many > 0);
    args.value("requests")
        .map(|text| {
            read(text)
                .ok_or_else(|| Failure::Usage(format!("--requests {text}: how many, 1 or more")))
        })
        .transpose()
}

fn login(args: &Args, client: &mut Client, _: Option<&Guard>) -> Answer {
    let (lease, count) = (lease(args)?, requests(args)?);
    ticket(args, client, |client| {
        let call = client.login().with(|login| {
            (login.lease_time, login.request_count) = (lease, count);
        });
        Ok(call.send()?.ticket)
    })
}

fn list(text: &str) -> impl Iterator<Item = &str> {
    text.split(',').map(str::trim).filter(|one| !one.is_empty())
}

/// The operations of `--operations`.
fn operations(args: &Args) -> Result<Option<Operations>, Failure> {
    let Some(text) = args.value("operations") else {
        return Ok(None);
    };
    let read = |name: &str| {
        let found = items::find::<Operation>(name).map(Enumerated::from);
        found.ok_or_else(|| Failure::Usage(format!("--operations {name}: no operation of KMIP")))
    };
    let operations: Vec<_> = list(text).map(read).collect::<Result<_, _>>()?;
    match operations.is_empty() {
        true => Err(Failure::Usage("--operations names none".into())),
        false => Ok(Some(Operations { operations })),
    }
}

fn delegate(args: &Args, client: &mut Client, _: Option<&Guard>) -> Answer {
    args.needed("operations")?;
    let (lease, count) = (lease(args)?, requests(args)?);
    let objects = args.value("objects").map(|text| Objects {
        unique_identifiers: list(text).map(Identifier::from).collect(),
    });
    // An empty list could be read as any object.
    if (objects.iter()).any(|objects| objects.unique_identifiers.is_empty()) {
        return Err(Failure::Usage("--objects names none".into()));
    }
    // Before KMIP 3.0 a group is a name, and there an object that is linked to.
    let group = |group: &str| match client.version() < Version::V3_0 {
        true => Identifier::Id(group.into()),
        false => Identifier::Reference(group.into()),
    };
    let right = Right {
        usage_limits: None,
        operations: operations(args)?,
        objects,
        object_groups: args.value("group").map(|name| ObjectGroups {
            groups: vec![group(name)],
        }),
    };
    ticket(args, client, |client| {
        let rights = Rights {
            rights: vec![right],
        };
        let call = client.delegated_login(rights).with(|login| {
            (login.lease_time, login.request_count) = (lease, count);
        });
        Ok(call.send()?.ticket)
    })
}

fn logout(args: &Args, client: &mut Client, _: Option<&Guard>) -> Answer {
    let path = args.operand()?;
    let read = credentials_in(&items::bytes(path)?).into_iter().flatten();
    let mut tickets = read.filter_map(|credential| match credential {
        Credential::Ticket(ticket) => Some(ticket),
        _ => None,
    });
    let (Some(ticket), None) = (tickets.next(), tickets.next()) else {
        return Err(Failure::Usage(format!(
            "{path}: it has to have one ticket, as session login writes it"
        )));
    };
    client.logout(ticket).send()?;
    Ok(Done::ok(
        json!({"file": path, "logged_out": true}),
        format!("{path}: its ticket is good for nothing more\n"),
    ))
}

// --- Users -----------------------------------------------------------------

/// The attributes of `--name` and `--attribute`.
fn attributes(args: &Args, version: Version) -> Result<Vec<Attribute>, Failure> {
    let names = Settings::read(args)?.names()?;
    let name = args.value("name").map(|name| Attribute::Name(name.into()));
    let given = items::attributes(args, "attribute", version, &names)?;
    Ok(name.into_iter().chain(given).collect())
}

fn made(id: &Identifier) -> Done {
    Done::ok(json!({"id": id.to_string()}), format!("{id}\n"))
}

/// Asks before something of who can use the server is made.
fn ask(args: &Args, what: &str) -> Result<(), Failure> {
    let name = args.value("name").unwrap_or("without a name");
    confirm(args, &format!("This makes {what} of the server: {name}"))
}

fn user(args: &Args, client: &mut Client, _: Option<&Guard>) -> Answer {
    let mut attributes = attributes(args, client.version())?;
    let link = |id: &str| Identifier::Reference(id.into());
    let credential = args.value("credential").map(link);
    let group = args.value("group").map(link);
    attributes.extend(credential.map(Attribute::CredentialLink));
    attributes.extend(group.map(Attribute::GroupLink));
    ask(args, "a user")?;
    let call = client
        .create_user()
        .with(|made| made.attributes = attributes);
    Ok(made(&call.send()?.unique_identifier))
}

fn group(args: &Args, client: &mut Client, _: Option<&Guard>) -> Answer {
    let attributes = attributes(args, client.version())?;
    ask(args, "a group of users")?;
    let call = client
        .create_group()
        .with(|made| made.attributes = attributes);
    Ok(made(&call.send()?.unique_identifier))
}

/// The credential of a file, and its type.
fn credential_of(
    args: &Args,
    version: Version,
) -> Result<(CredentialType, ManagedObject), Failure> {
    let path = args.operand()?;
    let bytes = items::bytes(path)?;
    let wrong = |why: &str| Failure::Usage(format!("{path}: {why}"));
    let object = match args.value("type") {
        Some("password") => {
            let text = std::str::from_utf8(&bytes).map_err(|_| wrong("it is not text in UTF-8"))?;
            let password = text.trim_end_matches(['\r', '\n']);
            if password.is_empty() {
                return Err(wrong("it is empty"));
            }
            ManagedObject::PasswordCredential(PasswordCredential {
                password: Some(password.into()),
                password_salt: None,
                password_salt_algorithm: None,
                salted_password: None,
                iteration_count: None,
            })
        }
        Some("certificate") => {
            use openssl::x509::X509;
            let read = X509::from_pem(&bytes).or_else(|_| X509::from_der(&bytes));
            let der = read.and_then(|certificate| certificate.to_der());
            ManagedObject::Certificate(Certificate {
                certificate_type: CertificateType::X509.into(),
                certificate_value: der.map_err(|_| wrong("it is not a certificate"))?,
            })
        }
        Some(other) => {
            return Err(Failure::Usage(format!(
                "--type {other}: password or certificate; the others go in a file of KMIP, without --type"
            )));
        }
        None => {
            let names = Settings::read(args)?.names()?;
            // Why it cannot be read is not said: it could have a password in it.
            let read = items::item(&bytes, &names).ok();
            read.and_then(|(item, _)| ManagedObject::decode(&item, version).ok())
                .ok_or_else(|| {
                    wrong("it is not a credential object of KMIP, in JSON, XML or TTLV; a password or a certificate needs --type")
                })?
        }
    };
    let kind = match &object {
        ManagedObject::PasswordCredential(_) => CredentialType::Password,
        ManagedObject::DeviceCredential(_) => CredentialType::Device,
        ManagedObject::HashedPasswordCredential(_) => CredentialType::HashedPassword,
        ManagedObject::OtpCredential(_) => CredentialType::OneTimePassword,
        ManagedObject::Certificate(_) => CredentialType::Certificate,
        other => {
            let what = other.object_type().name();
            return Err(wrong(&format!("a {what} is not a credential")));
        }
    };
    Ok((kind, object))
}

fn credential(args: &Args, client: &mut Client, _: Option<&Guard>) -> Answer {
    let attributes = attributes(args, client.version())?;
    let (kind, object) = credential_of(args, client.version())?;
    let what = Enumerated::from(kind);
    ask(args, &format!("a credential ({what})"))?;
    let call = client
        .create_credential(kind, object)
        .with(|made| made.attributes = attributes);
    Ok(made(&call.send()?.unique_identifier))
}

// --- Requests that are answered later --------------------------------------

/// The *Asynchronous Correlation Value* of the operand, and the same as this
/// program writes it.
fn correlation(args: &Args) -> Result<(String, Vec<u8>), Failure> {
    let text = args.operand()?;
    let digits: Option<Vec<u32>> = text.chars().map(|digit| digit.to_digit(16)).collect();
    let digits = digits.filter(|digits| !digits.is_empty() && digits.len() % 2 == 0);
    let digits = digits.ok_or_else(|| {
        Failure::Usage(format!(
            "{text}: a correlation value is in hexadecimal, two digits for each byte"
        ))
    })?;
    let pairs = digits.chunks(2);
    let bytes: Vec<u8> = pairs.map(|two| (two[0] * 16 + two[1]) as u8).collect();
    Ok((hex(&bytes), bytes))
}

fn pending(args: &Args, client: &mut Client, _: Option<&Guard>) -> Answer {
    let found = client.send(&QueryAsynchronousRequestsRequest {
        asynchronous_correlation_values: None,
        operations: operations(args)?,
    })?;
    let found = found.asynchronous_requests;
    if args.on("ids") {
        let ids = found
            .iter()
            .map(|one| hex(&one.asynchronous_correlation_value));
        let ids: Vec<String> = ids.collect();
        let text = ids.iter().map(|id| format!("{id}\n")).collect::<String>();
        return Ok(Done::ok(json!({"ids": ids}), text));
    }
    let (mut all, mut text) = (Vec::new(), String::new());
    for one in found {
        // It comes in microseconds, and a date is said in seconds.
        let date = ttlv::Value::DateTime(one.submission_date.div_euclid(1_000_000));
        let date = items::shown_value(&Ttlv::new(Tag::InitialDate, date), &Default::default());
        let id = hex(&one.asynchronous_correlation_value);
        let (operation, stage) = (one.operation.to_string(), one.processing_stage.to_string());
        text.push_str(&format!(
            "{id}  {operation}  {stage}  {}\n",
            items::in_a_line(&date)
        ));
        all.push(json!({"id": id, "operation": operation, "stage": stage, "submitted": date}));
    }
    if all.is_empty() {
        text.push_str("none\n");
    }
    Ok(Done::ok(json!({"requests": all}), text))
}

fn poll(args: &Args, client: &mut Client, _: Option<&Guard>) -> Answer {
    let (id, value) = correlation(args)?;
    let (out, show) = (args.value("out"), args.on("show"));
    let names = Settings::read(args)?.names()?;
    let payload = kept(args, || {
        let polled = match client.poll(value).send() {
            Err(Error::Pending(_)) => return Ok((None, None)),
            polled => polled?,
        };
        let fields = polled.encode(client.version()).map_err(other)?;
        let item = Ttlv::structure(Tag::ResponsePayload, fields);
        let text = items::write(&item, Encoding::Json, &names)?;
        Ok((Some((item, text.clone())), Some(text)))
    })?;
    let Some((item, json)) = payload else {
        return Ok(Done {
            json: json!({"id": id, "pending": true, "payload": null, "hidden": !show, "file": null}),
            text: format!("{id}: not finished\n"),
            code: FINDINGS,
        });
    };
    let mut text = format!("{id}: finished\n");
    if let Some(out) = out {
        text.push_str(&format!(
            "{} bytes written to {out}{OWNER_ONLY}\n",
            json.len()
        ));
    }
    let payload: Option<Value> = (show.then(|| serde_json::from_slice(&json)))
        .transpose()
        .map_err(other)?;
    text.push_str(&match show {
        true => String::from_utf8_lossy(&json).into_owned(),
        false => kmipkit::codec::describe_naming(&item, &names),
    });
    Ok(Done {
        json: json!({"id": id, "pending": false, "payload": payload, "hidden": !show, "file": out}),
        text,
        code: OK,
    })
}

fn cancel(args: &Args, client: &mut Client, _: Option<&Guard>) -> Answer {
    let (id, value) = correlation(args)?;
    let result = client.cancel(value).send()?.cancellation_result;
    let canceled = result == CancellationResult::Canceled;
    let said = result.to_string();
    Ok(Done {
        json: json!({"id": id, "canceled": canceled, "result": said}),
        text: format!("{id}: {said}\n"),
        code: if canceled { OK } else { FINDINGS },
    })
}

fn process(args: &Args, client: &mut Client, _: Option<&Guard>) -> Answer {
    let (id, value) = correlation(args)?;
    client.process(value).send()?;
    Ok(Done::ok(
        json!({"id": id, "processed": true}),
        format!("{id}: async poll has its result\n"),
    ))
}
