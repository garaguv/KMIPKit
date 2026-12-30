//! The calls of the Rust client (`crates/kmipkit/src/client/calls`) that the
//! shortcuts of Java, C#, C++ and Go, which are written by hand, leave out: one
//! for each other operation, with the arguments of Rust's and in its order. Their
//! generators write them (decision 0028 of docs/decisions). They have no methods
//! of their own: `with` changes any other field. Python and Node.js have them as
//! the methods of the operations, which take every field.

use crate::python::SHORTCUTS;

/// A call of the Rust client.
pub(crate) struct Start {
    /// Its operation, whose name it has (`re_certify`).
    pub(crate) operation: &'static str,
    /// The fields of the request it takes, in Rust's order.
    pub(crate) takes: &'static [&'static str],
    /// The field Rust fills besides them, if there is one.
    pub(crate) fills: Option<(&'static str, Fill)>,
}

/// What a start puts in a field that its arguments do not say.
#[derive(Clone, Copy)]
pub(crate) enum Fill {
    /// The *Object Type* of the managed object in this other field.
    TypeOf(&'static str),
    /// A value of an enumeration, by both names in the specification.
    Value(&'static str, &'static str),
}

/// A list a start takes one of: Rust's `derive_key` takes one object.
pub(crate) const ONE: (&str, &str) = ("derive_key", "unique_identifiers");

const fn start(operation: &'static str, takes: &'static [&'static str]) -> Start {
    Start {
        operation,
        takes,
        fills: None,
    }
}

const ID: &[&str] = &["unique_identifier"];
const CORRELATION: &[&str] = &["asynchronous_correlation_value"];

pub(crate) const STARTS: &[Start] = &[
    start(
        "derive_key",
        &[
            "object_type",
            "unique_identifiers",
            "derivation_method",
            "derivation_parameters",
        ],
    ),
    start("re_certify", ID),
    start("check", ID),
    start("get_attribute_list", ID),
    start("obtain_lease", ID),
    start(
        "get_usage_allocation",
        &["unique_identifier", "usage_limits_count"],
    ),
    start("archive", ID),
    start("recover", ID),
    start("validate", &[]),
    start("query", &["query_functions"]),
    start("cancel", CORRELATION),
    start("poll", CORRELATION),
    Start {
        operation: "put",
        takes: &["unique_identifier", "object"],
        fills: Some(("put_function", Fill::Value("Put Function", "New"))),
    },
    start("notify", &["unique_identifier", "attributes"]),
    start("discover_versions", &[]),
    start("rng_retrieve", &["data_length"]),
    start("rng_seed", &["data"]),
    start("hash", &["cryptographic_parameters", "data"]),
    Start {
        operation: "create_split_key",
        takes: &["split_key_parts", "split_key_threshold", "split_key_method"],
        fills: Some(("object_type", Fill::Value("Object Type", "Split Key"))),
    },
    start("join_split_key", &["object_type", "unique_identifiers"]),
    Start {
        operation: "import",
        takes: &["unique_identifier", "object"],
        fills: Some(("object_type", Fill::TypeOf("object"))),
    },
    start("export", ID),
    start("log", &["log_message"]),
    start("login", &[]),
    start("logout", &["ticket"]),
    start("delegated_login", &["rights"]),
    start(
        "adjust_attribute",
        &[
            "unique_identifier",
            "attribute_reference",
            "adjustment_type",
        ],
    ),
    start("set_endpoint_role", &["endpoint_role"]),
    start("pkcs11", &["function"]),
    start("interop", &["interop_function", "interop_identifier"]),
    start("re_provision", &[]),
    start("set_defaults", &["defaults_information"]),
    start("set_constraints", &["constraints"]),
    start("get_constraints", &[]),
    start("query_asynchronous_requests", &[]),
    start("process", CORRELATION),
    start("ping", &[]),
    start("obliterate", ID),
    start("create_user", &[]),
    start("create_group", &[]),
    start("create_credential", &["credential_type", "credential"]),
    start("deactivate", ID),
    start("encapsulate", ID),
    start("decapsulate", &["unique_identifier", "data"]),
];

/// The start of `operation`, or none if it is written by hand. An operation with
/// neither is an error: a new one needs its line here.
pub(crate) fn of(operation: &str) -> Result<Option<&'static Start>, String> {
    let found = STARTS.iter().find(|start| start.operation == operation);
    let by_hand = SHORTCUTS.iter().any(|each| each.operation == operation);
    match (found, by_hand) {
        (None, false) => Err(format!(
            "{operation}: no start in crates/xtask/src/starts.rs"
        )),
        (Some(_), true) => Err(format!("{operation}: its start is written by hand")),
        (found, _) => Ok(found),
    }
}

/// The name of a parameter, in Rust: that of its field, and `id` for the object.
pub(crate) fn parameter(operation: &str, field: &'static str) -> &'static str {
    match field {
        "unique_identifier" => "id",
        field if (operation, field) == ONE => "id",
        "asynchronous_correlation_value" => "correlation_value",
        field => field,
    }
}

/// Every choice of one from each list, the first list changing slowest.
pub(crate) fn choices<T: Clone>(lists: &[Vec<T>]) -> Vec<Vec<T>> {
    let mut out = vec![Vec::new()];
    for list in lists {
        out = out
            .iter()
            .flat_map(|before| {
                list.iter()
                    .map(|one| before.iter().chain([one]).cloned().collect())
            })
            .collect();
    }
    out
}
