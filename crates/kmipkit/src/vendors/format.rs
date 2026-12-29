//! The format of `vendor.yaml`: what a vendor's product adds to KMIP.
//!
//! The format is written once, in [`KEYS`]: every key, where it goes, what its
//! value may be, what happens without it, and an example. From that table come
//! what a wrong file is told, the JSON Schema for editors
//! (`docs/schemas/kmip-vendor.schema.json`), the tables of `vendors/README.md`
//! and the comments of `vendors/example.yaml`, which `cargo xtask codegen`
//! writes: none can say what the others do not.
//!
//! This module reads and checks a file, and nothing else. What the
//! specification has is asked of a [`Standard`], so that `cargo xtask` uses the
//! same module (by `#[path]`) for the vendors built into the library: a file
//! loaded at run time, one checked by `kmipkit vendor check` and a built-in one
//! are read by the same code. The YAML is read with the reader of the server
//! profiles (`profiles/format.rs`), as strictly.
//!
//! Everything that is wrong is said at once ([`check`], [`parse`]), and nothing
//! is guessed. A file without `format` is one of KMIPKit 1.5.0, whose keys had
//! other names: [`parse`] still reads it.
#![allow(dead_code)] // the library and the generator use different parts

use std::collections::BTreeMap;

use crate::profiles::format::{self, Fields, Need, Node, Position, Problem, problem};

/// The file of a vendor, in its directory of `vendors/`.
pub const FILE_NAME: &str = "vendor.yaml";

/// The version of the format this module reads: the value of `format:`.
pub const FORMAT: &str = "1";

/// The deepest nesting: the document, its enumerations, one of them, its
/// rows, a row.
const MAX_DEPTH: usize = 5;

/// The item types a tag or a vendor attribute can have, as the *Item Type*
/// table names them.
pub const ITEM_TYPES: &[&str] = &[
    "Structure",
    "Integer",
    "Long Integer",
    "Big Integer",
    "Enumeration",
    "Boolean",
    "Text String",
    "Byte String",
    "Date Time",
    "Interval",
    "Date Time Extended",
];

// ---------------------------------------------------------------------------
// The format
// ---------------------------------------------------------------------------

/// A mapping of the file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Place {
    /// The file itself.
    File,
    /// `tags`.
    Tags,
    /// A table of `enumerations`.
    Enumeration,
    /// A table of `masks`.
    Mask,
    /// `attributes`.
    Attributes,
    /// A row of `tags`.
    Tag,
    /// A row of a table of `enumerations`.
    Value,
    /// A row of a table of `masks`.
    Bit,
    /// A row of `attributes`.
    Attribute,
}

use Place::{Attribute as A, Attributes, Bit as B, Enumeration, Mask, Tag as T, Tags, Value as V};

impl Place {
    /// What a person calls it.
    pub fn text(self) -> &'static str {
        match self {
            Place::File => "the file",
            Tags => "`tags`",
            Enumeration => "a table of `enumerations`",
            Mask => "a table of `masks`",
            Attributes => "`attributes`",
            T => "a tag",
            V => "a value",
            B => "a bit",
            A => "an attribute",
        }
    }
}

const FILE: &[Place] = &[Place::File];
const BLOCKS: &[Place] = &[Tags, Enumeration, Mask, Attributes];
const ROWS: &[Place] = &[T, V, B, A];
const SHOWN: &[Place] = &[Tags, Enumeration, Mask, Attributes, T, V, B, A];
const ANY: &[Place] = &[Place::File, Tags, Enumeration, Mask, Attributes, T, V, B, A];

/// One key of the format.
#[derive(Debug)]
pub struct Key {
    pub name: &'static str,
    /// The mappings it goes in.
    pub places: &'static [Place],
    pub required: bool,
    /// What it is.
    pub what: &'static str,
    /// What happens without it; empty if it is required.
    pub left_out: &'static str,
    /// What is easy to get wrong.
    pub mistake: &'static str,
    /// What its value may be.
    pub form: Form,
    /// The key with a right value.
    pub example: &'static str,
}

/// Every key, in the order a file has them.
pub const KEYS: &[Key] = &[
    Key {
        name: "format",
        places: FILE,
        required: true,
        what: "The number of this format, so that it can grow.",
        left_out: "",
        mistake: "Leaving it out. A program takes the file for one of KMIPKit 1.5.0, whose keys had other names.",
        form: Form::Format,
        example: "format: 1",
    },
    Key {
        name: "product",
        places: FILE,
        required: true,
        what: "The name of the product, as people say it. It is how a program names the product.",
        left_out: "",
        mistake: "A version in the name (Acme KMS 2.1). Versions go in `since` and `until`.",
        form: Form::Product,
        example: "product: Acme KMS",
    },
    Key {
        name: "short_name",
        places: FILE,
        required: false,
        what: "What the product is called in code: `acme` gives `Acme.Tag.RACK_POSITION` in Java and Python, `acme::Tag::RackPosition` in Rust and C++.",
        left_out: "It is made from `product`: `Acme KMS` gives `acme_kms`, and `AcmeKms.Tag.RACK_POSITION`.",
        mistake: "Changing it later. Every program that uses the constants would have to change.",
        form: Form::ShortName,
        example: "short_name: acme",
    },
    Key {
        name: "website",
        places: FILE,
        required: false,
        what: "The page of the product, for whoever reads the file or the documentation of the code.",
        left_out: "No page is given.",
        mistake: "A page that needs an account.",
        form: Form::Website,
        example: "website: https://example.com/acme-kms",
    },
    Key {
        name: "since",
        places: ANY,
        required: false,
        what: "The first version of the product that has it. Said for the file or for a table, it holds for all its rows, but for those that say their own.",
        left_out: "Every version has it, as far as anybody knows.",
        mistake: "Two numbers (2.1). A version has three.",
        form: Form::Version,
        example: "since: \"2.1.0\"",
    },
    Key {
        name: "since_is",
        places: ANY,
        required: false,
        what: "What is known of the versions before `since`: `introduced`, that they do not have it, and a request that uses it is not sent to them; `verified`, nothing, because `since` is only the oldest version that was looked at.",
        left_out: "It is `introduced`.",
        mistake: "Leaving it out when the product is not yours and you looked at one version only. Write `verified`.",
        form: Form::SinceIs,
        example: "since_is: introduced",
    },
    Key {
        name: "tags",
        places: FILE,
        required: false,
        what: "What has a tag of its own: a field of a request or of an answer, an attribute, a structure.",
        left_out: "The product has none.",
        mistake: "The rows without `rows:` above them.",
        form: Form::Block,
        example: "tags:",
    },
    Key {
        name: "enumerations",
        places: FILE,
        required: false,
        what: "The values the product adds to the enumerations of KMIP, a table for each, under the name KMIP gives it (`Object Type`). An operation is a value of `Operation`. The values of an enumeration of your own go under the name of its tag, which is in `tags` with the type `Enumeration`.",
        left_out: "The product adds none.",
        mistake: "The name without its spaces (ObjectType).",
        form: Form::Tables,
        example: "enumerations:",
    },
    Key {
        name: "masks",
        places: FILE,
        required: false,
        what: "The bits the product adds to the masks of KMIP, a table for each, under the name KMIP gives it (`Cryptographic Usage Mask`).",
        left_out: "The product adds none.",
        mistake: "A mask under `enumerations`.",
        form: Form::Tables,
        example: "masks:",
    },
    Key {
        name: "attributes",
        places: FILE,
        required: false,
        what: "The Vendor Attributes of the product: attributes that have a name in place of a tag.",
        left_out: "The product has none.",
        mistake: "An attribute that has a tag of its own. That one goes in `tags`.",
        form: Form::Block,
        example: "attributes:",
    },
    Key {
        name: "vendor_identification",
        places: &[Attributes],
        required: true,
        what: "The Vendor Identification of these attributes, as it travels: the one of the product when nobody has changed it.",
        left_out: "",
        mistake: "The name of the product with its spaces. KMIP allows letters, digits, `_` and `.` only.",
        form: Form::Identification,
        example: "vendor_identification: acme",
    },
    Key {
        name: "evidence",
        places: SHOWN,
        required: false,
        what: "What shows that it is so: a page of a manual and its date, a file of public sources and its version. Said for a table, it holds for all its rows, but for those that say their own. It helps a reader to check a file that was not written by whoever makes the product.",
        left_out: "Nothing is missing if the product is yours: the file is your word.",
        mistake: "A place where code should go. Nothing in this file says where code goes.",
        form: Form::Evidence,
        example: "evidence: Administration guide, 2026-03, page 12",
    },
    Key {
        name: "rows",
        places: BLOCKS,
        required: true,
        what: "The list, a row for each thing.",
        left_out: "",
        mistake: "Forgetting the `-` that begins each row.",
        form: Form::Rows,
        example: "rows:",
    },
    Key {
        name: "value",
        places: &[T],
        required: true,
        what: "The number of the tag.",
        left_out: "",
        mistake: "A number that begins with 42. Those are the tags of KMIP.",
        form: Form::TagNumber,
        example: "value: \"54A001\"",
    },
    Key {
        name: "value",
        places: &[V],
        required: true,
        what: "The number of the value.",
        left_out: "",
        mistake: "Fewer than eight digits, or `0x` before them.",
        form: Form::ValueNumber,
        example: "value: \"8000A001\"",
    },
    Key {
        name: "value",
        places: &[B],
        required: true,
        what: "The bit, one only, of those that no version of KMIP uses.",
        left_out: "",
        mistake: "The place of the bit (24) in place of its number (01000000).",
        form: Form::BitNumber,
        example: "value: \"01000000\"",
    },
    Key {
        name: "attribute_name",
        places: &[A],
        required: true,
        what: "The Attribute Name, as it travels, to the letter.",
        left_out: "",
        mistake: "The name for people. That one is `name`.",
        form: Form::AttributeName,
        example: "attribute_name: rack-room",
    },
    Key {
        name: "name",
        places: ROWS,
        required: true,
        what: "Its name for people, from which each language makes its own: `Rack Position` gives `RackPosition` or `RACK_POSITION`.",
        left_out: "",
        mistake: "Two names that differ only in their spaces or their capitals. Some language would write both the same.",
        form: Form::Name,
        example: "name: Rack Position",
    },
    Key {
        name: "wire_name",
        places: &[T, V, B],
        required: false,
        what: "How the product writes it in JSON and in XML, to the letter.",
        left_out: "It is written there as a number, which is what KMIP says for what is not of KMIP.",
        mistake: "Writing what you suppose. Look at a message of the product. A name that KMIP gives to something else is left out.",
        form: Form::WireName,
        example: "wire_name: RackPosition",
    },
    Key {
        name: "type",
        places: &[T, A],
        required: true,
        what: "The type of its value, by the name KMIP gives it.",
        left_out: "",
        mistake: "The name a language gives it (string, int32).",
        form: Form::ItemType,
        example: "type: Text String",
    },
    Key {
        name: "fields",
        places: &[T],
        required: false,
        what: "For a tag of type `Structure`: the names of the tags that go inside, of KMIP or of this file.",
        left_out: "The documentation does not say what is inside.",
        mistake: "The numbers of the tags. Here go their names.",
        form: Form::Fields,
        example: "fields: [Rack Position, Unique Identifier]",
    },
    Key {
        name: "client",
        places: &[A],
        required: true,
        what: "Who writes it: `sets`, a client may send it; `reads`, only the server writes it.",
        left_out: "",
        mistake: "`reads` for one that a client may set and read. That is `sets`.",
        form: Form::Client,
        example: "client: sets",
    },
    Key {
        name: "description",
        places: ROWS,
        required: false,
        what: "What it is and when it is used, in one line of English. It goes in the documentation of the constant in every language.",
        left_out: "The documentation has only its name, its number and its versions.",
        mistake: "Repeating the name.",
        form: Form::Description,
        example: "description: Where the unit is, counted from the bottom of the rack.",
    },
    Key {
        name: "until",
        places: ROWS,
        required: false,
        what: "The last version of the product that has it.",
        left_out: "The product still has it.",
        mistake: "Taking the row away in its place. Whoever has an older version still needs it.",
        form: Form::Version,
        example: "until: \"3.4.0\"",
    },
];

/// The key `name` of `place`.
pub fn key(place: Place, name: &str) -> Option<&'static Key> {
    KEYS.iter()
        .find(|key| key.name == name && key.places.contains(&place))
}

/// What the value of a key may be. What the reader accepts and what the schema
/// says of it are here, one beside the other.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Form {
    Format,
    Product,
    Name,
    ShortName,
    Website,
    Version,
    SinceIs,
    TagNumber,
    ValueNumber,
    BitNumber,
    WireName,
    ItemType,
    Client,
    Identification,
    AttributeName,
    Description,
    Evidence,
    /// A list of names.
    Fields,
    /// A mapping with `rows`.
    Block,
    /// A mapping of names, each with a mapping with `rows`.
    Tables,
    /// A list of mappings.
    Rows,
}

impl Form {
    /// What it must be, for a person.
    pub fn expected(self) -> &'static str {
        match self {
            Form::Format => "the number 1",
            Form::Product => {
                "one line of letters, digits, spaces and - _ . , : / # ( ) + ^, that begins with a letter or a digit"
            }
            Form::Name => {
                "one line of letters, digits, spaces and - _ . , : / # ( ) + ^, that begins with a letter and is not Self, Super nor Crate"
            }
            Form::ShortName => {
                "small letters and digits, with _ between words, that begins with a letter and is not a word that a language keeps for itself"
            }
            Form::Website => "an address that begins with https:// or http://, without spaces",
            Form::Version => "a version of three numbers, major.minor.patch",
            Form::SinceIs => "introduced or verified",
            Form::TagNumber => "six hexadecimal digits, from 540000 to 54FFFF",
            Form::ValueNumber => "eight hexadecimal digits, from 80000000 to 8FFFFFFF",
            Form::BitNumber => "eight hexadecimal digits with one bit, of those KMIP leaves free",
            Form::WireName => {
                "letters, digits and _, beginning with a letter, and nothing that XML writes for an item without a name (TTLV, x540001)"
            }
            Form::ItemType => {
                "Structure, Integer, Long Integer, Big Integer, Enumeration, Boolean, Text String, Byte String, Date Time, Interval or Date Time Extended"
            }
            Form::Client => "sets or reads",
            Form::Identification => "letters, digits, _ and .",
            Form::AttributeName => "visible ASCII characters, without spaces, quotes or \\",
            Form::Description => {
                "one line of ASCII without a backquote nor any of \" \\ < > [ ] { } * & @ |, which are not text in the comments of some language"
            }
            Form::Evidence => "one line of ASCII without a backquote",
            Form::Fields => "a list of names of tags",
            Form::Block => "a mapping with `rows`",
            Form::Tables => "a mapping from the name of each to its `rows`",
            Form::Rows => "a list of rows",
        }
    }

    /// The only values there are; empty if they cannot be counted.
    pub fn choices(self) -> &'static [&'static str] {
        match self {
            Form::Format => &[FORMAT],
            Form::SinceIs => &["introduced", "verified"],
            Form::ItemType => ITEM_TYPES,
            Form::Client => &["sets", "reads"],
            _ => &[],
        }
    }

    /// What a text must match, as JSON Schema writes it; empty for the others.
    /// Looser than [`accepts`](Self::accepts) where a pattern cannot say it.
    pub fn pattern(self) -> &'static str {
        match self {
            Form::Product => "^[A-Za-z0-9][A-Za-z0-9 ._,:/#()+^-]*$",
            Form::Name => "^[A-Za-z][A-Za-z0-9 ._,:/#()+^-]*$",
            Form::ShortName => "^[a-z][a-z0-9]*(_[a-z0-9]+)*$",
            Form::Website => "^https?://[!-;=?-_a-z~]+$",
            Form::Version => "^[0-9]{1,5}\\.[0-9]{1,5}\\.[0-9]{1,5}$",
            Form::TagNumber => "^54[0-9A-Fa-f]{4}$",
            Form::ValueNumber => "^8[0-9A-Fa-f]{7}$",
            Form::BitNumber => "^[0-9A-Fa-f]{8}$",
            Form::WireName => "^[A-Za-z][A-Za-z0-9_]*$",
            Form::Identification => "^[A-Za-z0-9_.]+$",
            Form::AttributeName => "^[!#-&(-\\[\\]-~]+$",
            Form::Description => "^[ !#-%'-)+-;=?A-Z^_a-z~]+$",
            Form::Evidence => "^[ -_a-~]+$",
            _ => "",
        }
    }

    /// Whether `text` may be the value.
    pub fn accepts(self, text: &str) -> bool {
        let all = |ok: fn(char) -> bool| !text.is_empty() && text.chars().all(ok);
        let begins = |ok: fn(&char) -> bool| text.starts_with(|c: char| ok(&c));
        let digits =
            |count: usize| text.len() == count && text.chars().all(|c| c.is_ascii_hexdigit());
        match self {
            Form::Format | Form::SinceIs | Form::ItemType | Form::Client => {
                self.choices().contains(&text)
            }
            Form::Product => begins(char::is_ascii_alphanumeric) && all(is_of_a_name),
            Form::Name => {
                begins(char::is_ascii_alphabetic)
                    && all(is_of_a_name)
                    && !NO_VARIANT.contains(&&*camel(text))
            }
            Form::ShortName => {
                begins(char::is_ascii_lowercase)
                    && all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
                    && !text.contains("__")
                    && !text.ends_with('_')
                    && !text.ends_with("_test")
                    && !NO_MODULE.split_whitespace().any(|word| word == text)
            }
            Form::Website => {
                let rest = (text.strip_prefix("https://")).or(text.strip_prefix("http://"));
                rest.is_some_and(|rest| !rest.is_empty())
                    && all(|c| c.is_ascii_graphic() && !"<>`{|}".contains(c))
            }
            Form::Version => format::version(text).is_some(),
            Form::TagNumber => digits(6) && begins(|c| *c == '5') && &text[1..2] == "4",
            Form::ValueNumber => digits(8) && begins(|c| *c == '8'),
            Form::BitNumber => digits(8),
            Form::WireName => {
                // `x540001` is how XML may write the tag 540001.
                let number = text.len() == 7
                    && text.starts_with(['x', 'X'])
                    && text[1..].chars().all(|c| c.is_ascii_hexdigit());
                begins(char::is_ascii_alphabetic)
                    && all(|c| c.is_ascii_alphanumeric() || c == '_')
                    && !number
                    && text != "TTLV"
            }
            // KMIP 2.1 section 4.62.
            Form::Identification => all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.'),
            // It is written between quotes in eight languages.
            Form::AttributeName => all(|c| c.is_ascii_graphic() && !"\"'\\".contains(c)),
            Form::Description => {
                all(|c| (c == ' ' || c.is_ascii_graphic()) && !"\"\\<>[]{}*&@`|".contains(c))
            }
            Form::Evidence => all(|c| (c == ' ' || c.is_ascii_graphic()) && c != '`'),
            Form::Fields | Form::Block | Form::Tables | Form::Rows => false,
        }
    }

    /// Whether KMIPKit 1.5.0 asked it of a file: what it did not ask is not
    /// asked of a file of then.
    fn asked_by_1_5_0(self) -> bool {
        !matches!(
            self,
            Form::Product | Form::Name | Form::Website | Form::Description | Form::Evidence
        )
    }
}

fn is_of_a_name(c: char) -> bool {
    c.is_ascii_alphanumeric() || " -_.,:/#()+^".contains(c)
}

/// The names that cannot be a variant of Rust.
const NO_VARIANT: [&str; 3] = ["Self", "Super", "Crate"];

/// What cannot be a module of Rust, a namespace of C++ or a package of Go, nor,
/// with its first letter in upper case, a class: the words those languages keep, and
/// the names that the generated code uses or that are taken in the repository.
const NO_MODULE: &str = "\
    abstract alignas alignof and and_eq as asm async atomic_cancel atomic_commit auto await become \
    bitand bitor bool box break case catch chan char char16_t char32_t char8_t class compl concept const const_cast \
    const_eval const_expr constexpr consteval constinit continue contract_assert co_await co_return co_yield crate \
    decltype default defer delete do double dyn dynamic_cast else enum explicit export extern \
    fallthrough false final float fn for friend from func gen go goto if impl import in inline int \
    interface let long loop macro map match mod module move mut mutable namespace new noexcept not \
    not_eq nullptr operator or or_eq override package priv private protected pub public range raw \
    ref reflexpr register reinterpret_cast requires return safe select self short signed sizeof static \
    static_assert static_cast struct super switch synchronized template this thread_local throw \
    trait true try type typedef typeid typename typeof union unsigned unsized use using var \
    virtual void volatile wchar_t where while xor xor_eq yield \
    agility boolean cmd examples format generated internal kmipkit linux loaded main nil none object \
    otel protocol read spec sqlfield std string structures system testdata tests ttlv unix vendor \
    vendors windows";

/// What an enumeration of the vendor's own cannot be called: what the generated
/// code has beside it.
const NO_TABLE: &[&str] = &[
    "Attribute",
    "Enumerated",
    "ExtensionItems",
    "Extensions",
    "Final",
    "From",
    "IntEnum",
    "Into",
    "ItemType",
    "Life",
    "Option",
    "Product",
    "ProductVersion",
    "Result",
    "Since",
    "String",
    "Tag",
    "TagEntry",
    "TagId",
    "Ttlv",
    "Value",
    "ValueEntry",
    "Vec",
    "Vendor",
];

// ---------------------------------------------------------------------------
// The names in code
// ---------------------------------------------------------------------------

/// The words of a name: its runs of letters and digits.
fn words(name: &str) -> impl Iterator<Item = &str> {
    name.split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|word| !word.is_empty())
}

/// `RackPosition`: each word with a capital, and two numbers in a row kept
/// apart with `_`; `write` writes the rest of a word.
fn joined(name: &str, write: impl Fn(&str, &mut String)) -> String {
    let mut out = String::new();
    for word in words(name) {
        if out.ends_with(|c: char| c.is_ascii_digit())
            && word.starts_with(|c: char| c.is_ascii_digit())
        {
            out.push('_');
        }
        out.push(word.as_bytes()[0].to_ascii_uppercase().into());
        write(word, &mut out);
    }
    out
}

/// `UpperCamelCase`, for Rust, C# and the classes of the others: a word in
/// capitals is an acronym (`AES` gives `Aes`).
pub fn camel(name: &str) -> String {
    joined(name, |word, out| {
        let acronym = word.chars().any(|c| c.is_ascii_alphabetic())
            && !word.chars().any(|c| c.is_ascii_lowercase());
        match acronym {
            true => out.push_str(&word[1..].to_ascii_lowercase()),
            false => out.push_str(&word[1..]),
        }
    })
}

/// `UpperCamelCase` with the acronyms as they are, for C++ and Go.
pub fn pascal(name: &str) -> String {
    joined(name, |word, out| out.push_str(&word[1..]))
}

/// `SCREAMING_SNAKE_CASE`, for the constants of C, Java, Python and Node.js.
pub fn screaming(name: &str) -> String {
    let words: Vec<String> = words(name).map(str::to_ascii_uppercase).collect();
    words.join("_")
}

// ---------------------------------------------------------------------------
// What a file has
// ---------------------------------------------------------------------------

/// What the specification has, for the checks.
pub trait Standard {
    /// Whether KMIP has a tag of that name (`Unique Identifier`).
    fn has_tag(&self, name: &str) -> bool;
    /// Whether a reader of JSON or XML takes `wire_name` for a tag of KMIP.
    fn has_tag_named(&self, wire_name: &str) -> bool;
    /// What KMIP leaves to vendors of the enumeration or the mask `table`;
    /// `None` if it has no such table.
    fn room(&self, table: &str) -> Option<Room>;
    /// The enumerations and the masks that have room for vendors.
    fn tables(&self) -> Vec<&str>;
    /// Whether a reader of JSON or XML takes `wire_name` for a value of
    /// `table`.
    fn has_value_named(&self, table: &str, wire_name: &str) -> bool;
}

/// What KMIP leaves to vendors of a table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Room {
    /// The values `8XXXXXXX` of an enumeration.
    Values,
    /// These bits of a mask.
    Bits(u32),
}

/// A `vendor.yaml`, read and checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct File {
    pub product: String,
    /// What it is called in code: `short_name`, or what `product` gives.
    pub short_name: String,
    /// Empty if it is not said, as every other text here.
    pub website: String,
    /// Its tags, sorted by number.
    pub tags: Vec<Tag>,
    /// Its values of enumerations and its bits of masks, sorted by number, by
    /// the name of the table.
    pub tables: BTreeMap<String, Vec<Value>>,
    /// The *Vendor Identification* of the attributes; empty without any.
    pub vendor_identification: String,
    pub attributes: Vec<Attribute>,
}

/// When a row exists: its `since`, `until` and `since_is`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Life {
    /// `None`: in every version.
    pub since: Option<format::Version>,
    pub until: Option<format::Version>,
    pub introduced: bool,
}

/// A row of `tags`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tag {
    pub value: u32,
    pub name: String,
    pub wire_name: String,
    /// One of [`ITEM_TYPES`].
    pub item_type: String,
    /// The names of what goes inside a *Structure*.
    pub fields: Vec<String>,
    pub life: Life,
    pub description: String,
    pub evidence: String,
}

/// A row of `enumerations` or of `masks`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Value {
    pub value: u32,
    pub name: String,
    pub wire_name: String,
    pub life: Life,
    pub description: String,
    pub evidence: String,
}

/// A row of `attributes`: KMIP has the structure *Vendor Attribute*, the
/// vendor gives the name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attribute {
    pub attribute_name: String,
    pub name: String,
    /// One of [`ITEM_TYPES`].
    pub item_type: String,
    /// Whether a client may set it, or only read it.
    pub client_sets: bool,
    pub life: Life,
    pub description: String,
    pub evidence: String,
}

// ---------------------------------------------------------------------------
// Reading it
// ---------------------------------------------------------------------------

/// Reads the tables in `text`, in this format or in that of KMIPKit 1.5.0; or
/// says all that is wrong, in the order of the file.
pub fn parse(text: &str, standard: &impl Standard) -> Result<File, Vec<Problem>> {
    read(text, standard, &[], true)
}

/// Reads the tables in `text`, in this format and no other. `known` are the
/// products there are tables of: the short name and the name of each.
pub fn check(
    text: &str,
    standard: &impl Standard,
    known: &[(String, String)],
) -> Result<File, Vec<Problem>> {
    read(text, standard, known, false)
}

fn read(
    text: &str,
    standard: &impl Standard,
    known: &[(String, String)],
    old_too: bool,
) -> Result<File, Vec<Problem>> {
    let (document, problems) =
        format::document_and_repeated(text, MAX_DEPTH).map_err(|problem| vec![problem])?;
    let Node::Map(entries, at) = document else {
        let why = "the file is a mapping of keys, which begins with `format: 1`";
        return Err(vec![problem(document.position(), "", why)]);
    };
    let old = old_too && !entries.iter().any(|(key, ..)| key == "format");
    let mut reader = Reader {
        standard,
        old,
        problems,
        seen: Vec::new(),
        own: Vec::new(),
        inside: Vec::new(),
    };
    let file = reader.file(Fields::new(entries, at, ""), known);
    let mut problems = reader.problems;
    if problems.is_empty() {
        return Ok(file);
    }
    problems.sort_by_key(|problem| (problem.line, problem.column));
    if old {
        problems.push(Problem::whole(
            "format",
            "the file has no `format`, and was read as one of KMIPKit 1.5.0; one of now begins with \
             `format: 1`"
                .into(),
        ));
    }
    Err(problems)
}

/// What a table, or the whole file, says once for its rows.
#[derive(Clone, Default)]
struct Defaults {
    since: Option<format::Version>,
    /// With where it is written, and its key.
    since_is: Option<(String, Position, String)>,
    evidence: String,
}

struct Reader<'a, S> {
    standard: &'a S,
    /// Whether the file is one of KMIPKit 1.5.0.
    old: bool,
    problems: Vec<Problem>,
    /// What only one row may have: the place, the table and the kind of what it is, its
    /// text, and where it was.
    seen: Vec<(String, String, Position)>,
    /// The tags of the file whose values are an enumeration of its own.
    own: Vec<String>,
    /// The fields of its structures: the name, the key and where it is.
    inside: Vec<(String, String, Position)>,
}

impl<S: Standard> Reader<'_, S> {
    fn file(&mut self, mut file: Fields, known: &[(String, String)]) -> File {
        let place = Place::File;
        if !self.old {
            self.text(&mut file, place, "format");
        }
        let product_at = file.entries.iter().find(|(key, ..)| key == "product");
        let product_at = product_at.map_or(file.at, |(_, _, node)| node.position());
        let product = self.text(&mut file, place, "product").unwrap_or_default().0;
        let given = file.entries.iter().find(|(key, ..)| key == "short_name");
        let given = given.map(|(_, _, node)| node.position());
        let short_name = match self.old {
            true => None,
            false => self.text(&mut file, place, "short_name"),
        };
        let short_name = short_name.map_or_else(|| format::name_of(&product), |(name, _)| name);
        let made = !self.old && given.is_none() && !product.is_empty();
        if made && !Form::ShortName.accepts(&short_name) {
            let why = format!(
                "{product:?} gives the short name {short_name:?}, which cannot be a name in code; write \
                 one: `short_name: acme`"
            );
            self.problems.push(problem(product_at, "product", why));
        }
        for (short, name) in known {
            let same = name.eq_ignore_ascii_case(&product);
            if same != (*short == short_name) {
                let why = match same {
                    true => format!("KMIPKit has {name} already, as `short_name: {short}`"),
                    false => format!(
                        "the short name {short:?} is that of {name}, which KMIPKit has already; write \
                         another: `short_name: acme`"
                    ),
                };
                let (key, at) = match given {
                    Some(at) => ("short_name", at),
                    None => ("product", product_at),
                };
                self.problems.push(problem(at, key, why));
            }
        }
        // Of 1.5.0: the `source` of the file is where the product is.
        let website = match self.old {
            true => self.old_text(&mut file, "source", true),
            false => self.text(&mut file, place, "website").unwrap_or_default().0,
        };
        let defaults = self.defaults(&mut file, place, &Defaults::default(), false);

        let mut tags = Vec::new();
        for (mut row, defaults) in self.rows_of(file.take("tags"), Tags, "tags", &defaults) {
            tags.push(self.tag(&mut row, &defaults));
            self.finish(row, Place::Tag);
        }
        self.structures(&tags);
        tags.sort_by_key(|tag: &Tag| tag.value);

        let mut tables = BTreeMap::new();
        for (kind, table, row) in [
            ("enumerations", Enumeration, Place::Value),
            ("masks", Mask, Place::Bit),
        ] {
            let Some((_, node)) = file.take(kind) else {
                continue;
            };
            let Some(all) = self.mapping(kind, node, Form::Tables) else {
                continue;
            };
            for (name, at, node) in all.entries {
                let key = format!("{kind}.{name}");
                let Some(room) = self.room(table, &name, at, &key, &short_name) else {
                    continue;
                };
                let mut values = Vec::new();
                for (mut fields, defaults) in self.rows_of(Some((at, node)), table, &key, &defaults)
                {
                    values.push(self.value(&mut fields, row, &defaults, &name, room));
                    self.finish(fields, row);
                }
                values.sort_by_key(|value: &Value| value.value);
                tables.insert(name, values);
            }
        }

        let mut vendor_identification = String::new();
        let mut attributes = Vec::new();
        if let Some((at, mut node)) = file.take("attributes") {
            if let Node::Map(entries, at) = &mut node {
                let mut table = Fields::new(std::mem::take(entries), *at, "attributes.");
                let written = self.text(&mut table, Attributes, "vendor_identification");
                vendor_identification = written.unwrap_or_default().0;
                *entries = table.entries;
            }
            let rows = self.rows_of(Some((at, node)), Attributes, "attributes", &defaults);
            for (mut row, defaults) in rows {
                attributes.push(self.attribute(&mut row, &defaults));
                self.finish(row, Place::Attribute);
            }
        }
        self.finish(file, place);
        File {
            product,
            short_name,
            website,
            tags,
            tables,
            vendor_identification,
            attributes,
        }
    }

    /// The rows of a table, each with what is said for all of them.
    fn rows_of(
        &mut self,
        table: Option<(Position, Node)>,
        place: Place,
        key: &str,
        defaults: &Defaults,
    ) -> Vec<(Fields, Defaults)> {
        let Some((_, node)) = table else {
            return Vec::new();
        };
        let Some(mut table) = self.mapping(key, node, Form::Block) else {
            return Vec::new();
        };
        let defaults = self.defaults(&mut table, place, defaults, false);
        let rows = match table.take("rows") {
            Some((_, Node::List(rows, _))) => rows,
            Some((_, other)) => {
                let why = "it must be a list, each row with its `-`: `- { value: ..., name: ... }`";
                (self.problems).push(problem(other.position(), &format!("{key}.rows"), why));
                Vec::new()
            }
            None => {
                let why = "is required: the list of what is in it, below `rows:`";
                (self.problems).push(problem(table.at, &format!("{key}.rows"), why));
                Vec::new()
            }
        };
        self.finish(table, place);
        let rows = rows.into_iter().enumerate();
        rows.filter_map(|(index, row)| self.mapping(&format!("{key}[{index}]"), row, Form::Rows))
            .map(|row| (row, defaults.clone()))
            .collect()
    }

    fn tag(&mut self, row: &mut Fields, defaults: &Defaults) -> Tag {
        let place = Place::Tag;
        let value = self.number(row, place, "tags").unwrap_or_default();
        let (name, name_at) = self.name(row, place, "Tag");
        let wire_name = self.wire_name(row, place, "tags", |standard, name| {
            standard.has_tag_named(name).then_some("a tag of KMIP")
        });
        let item_type = self.text(row, place, "type").unwrap_or_default().0;
        // In 1.5.0 it was a type as any other.
        if item_type == "Enumeration" && !self.old {
            if self.standard.room(&name).is_some() {
                let why = format!(
                    "KMIP has an enumeration {name:?}, so the values of this tag could not be told from \
                     those; write another name: `name: Acme {name}`"
                );
                self.at(name_at, row, "name", why);
            } else if let Some(table) = self.standard.tables().into_iter().find(|table| {
                camel(table) == camel(&name)
                    || pascal(table) == pascal(&name)
                    || screaming(table) == screaming(&name)
            }) {
                let why = format!(
                    "in the code, {name:?} would have the same name as the enumeration {table:?} of KMIP; \
                     write another: `name: Acme {table}`"
                );
                self.at(name_at, row, "name", why);
            }
            self.own.push(name.clone());
        }
        let fields = self.fields(row, &item_type);
        let (life, evidence, description) = self.rest(row, place, defaults);
        Tag {
            value,
            name,
            wire_name,
            item_type,
            fields,
            life,
            evidence,
            description,
        }
    }

    /// The names of `fields`, which [`structures`](Self::structures) looks for
    /// when all the tags are read.
    fn fields(&mut self, row: &mut Fields, item_type: &str) -> Vec<String> {
        let Some((at, node)) = (if self.old { None } else { row.take("fields") }) else {
            return Vec::new();
        };
        let Node::List(items, _) = node else {
            let why =
                "it must be a list of names of tags: `fields: [Rack Position, Unique Identifier]`";
            self.at(node.position(), row, "fields", why.into());
            return Vec::new();
        };
        if !item_type.is_empty() && item_type != "Structure" {
            let why =
                format!("only a `Structure` has fields inside, and this is `type: {item_type}`");
            self.at(at, row, "fields", why);
        }
        let mut names: Vec<String> = Vec::new();
        for item in items {
            match item {
                Node::Text(name, at) if names.contains(&name) => {
                    self.at(at, row, "fields", format!("{name:?} is there twice"));
                }
                Node::Text(name, at) => {
                    let key = format!("{}fields", row.prefix);
                    self.inside.push((name.clone(), key, at));
                    names.push(name);
                }
                other => {
                    let why =
                        "each is the name of a tag: `fields: [Rack Position, Unique Identifier]`";
                    self.at(other.position(), row, "fields", why.into());
                }
            }
        }
        names
    }

    /// Whether each field of a structure is a tag of KMIP or of the file.
    fn structures(&mut self, tags: &[Tag]) {
        for (name, key, at) in std::mem::take(&mut self.inside) {
            if self.standard.has_tag(&name) || tags.iter().any(|tag| tag.name == name) {
                continue;
            }
            let near = nearest(&name, tags.iter().map(|tag| tag.name.as_str()));
            let why = format!(
                "{name:?} is not the name of a tag of KMIP nor of this file{near}; write it as it is \
                 there: `fields: [Rack Position, Unique Identifier]`"
            );
            self.problems.push(problem(at, &key, why));
        }
    }

    /// What KMIP leaves to vendors of the table `name`; `None`, with a problem,
    /// if there is no such table.
    fn room(
        &mut self,
        place: Place,
        name: &str,
        at: Position,
        key: &str,
        short_name: &str,
    ) -> Option<Room> {
        let room = self.standard.room(name);
        let own = place == Enumeration && self.own.iter().any(|own| own == name);
        let why = match (place, room) {
            (Enumeration, Some(Room::Values)) | (Mask, Some(Room::Bits(_))) => return room,
            (_, Some(Room::Values)) => {
                format!("{name:?} is an enumeration of KMIP: it goes below `enumerations:`")
            }
            (_, Some(Room::Bits(_))) => {
                format!("{name:?} is a mask of KMIP: it goes below `masks:`")
            }
            (_, None) if own => {
                let class = camel(name);
                if !NO_TABLE.contains(&&*class) && class != camel(short_name) {
                    return Some(Room::Values);
                }
                format!("{class} is something else in the code: give the tag {name:?} another name")
            }
            (_, None) => {
                let (what, own, example) = match place {
                    Mask => ("a mask", "", "Cryptographic Usage Mask:"),
                    _ => (
                        "an enumeration",
                        ", nor is it a tag of this file with `type: Enumeration`",
                        "Object Type:",
                    ),
                };
                let tables = self.standard.tables();
                let near = nearest(name, tables.into_iter());
                format!(
                    "{name:?} is not {what} of KMIP{own}{near}; write it as KMIP does, with its spaces: \
                     `{example}`"
                )
            }
        };
        self.problems.push(problem(at, key, why));
        None
    }

    fn value(
        &mut self,
        row: &mut Fields,
        place: Place,
        defaults: &Defaults,
        table: &str,
        room: Room,
    ) -> Value {
        let at = value_at(row);
        let value = self.number(row, place, table);
        if let (Room::Bits(free), Some(value)) = (room, value)
            && (!value.is_power_of_two() || value & free == 0)
        {
            let first = 1_u32 << free.trailing_zeros();
            let why = format!(
                "{value:08X} is not one of the bits KMIP leaves to vendors in {table} ({free:08X}), one \
                 only: `value: \"{first:08X}\"`"
            );
            self.at(at, row, "value", why);
        }
        let (name, _) = self.name(row, place, table);
        let wire_name = self.wire_name(row, place, table, |standard, name| {
            (standard.has_value_named(table, name)).then_some("a value of KMIP")
        });
        let (life, evidence, description) = self.rest(row, place, defaults);
        Value {
            value: value.unwrap_or_default(),
            name,
            wire_name,
            life,
            evidence,
            description,
        }
    }

    fn attribute(&mut self, row: &mut Fields, defaults: &Defaults) -> Attribute {
        let place = Place::Attribute;
        let written = self.text(row, place, "attribute_name");
        let attribute_name = written.map_or_else(String::new, |(text, at)| {
            self.once(at, row, place, "attribute_name", "attributes", &text);
            text
        });
        let (name, name_at) = self.name(row, place, "Attribute");
        if camel(&name) == "VendorIdentification" && !self.old {
            let why =
                "the code has that name beside the attributes; write another: `name: Rack Room`";
            self.at(name_at, row, "name", why.into());
        }
        let item_type = self.text(row, place, "type").unwrap_or_default().0;
        let client = self.text(row, place, "client").unwrap_or_default().0;
        let (life, evidence, description) = self.rest(row, place, defaults);
        Attribute {
            attribute_name,
            name,
            item_type,
            client_sets: client == "sets",
            life,
            evidence,
            description,
        }
    }

    // --- The keys of several places ----------------------------------------

    /// The number of a row; `None`, with a problem, if it has none.
    fn number(&mut self, row: &mut Fields, place: Place, table: &str) -> Option<u32> {
        let (text, at) = self.text(row, place, "value")?;
        self.once(at, row, place, "value", table, &text.to_ascii_uppercase());
        u32::from_str_radix(&text, 16).ok()
    }

    /// The `name` of a row of `table`, which no other row may have, nor one
    /// that some language would write the same.
    fn name(&mut self, row: &mut Fields, place: Place, table: &str) -> (String, Position) {
        let Some((name, at)) = self.text(row, place, "name") else {
            return (String::new(), row.at);
        };
        if !self.once(at, row, place, "name", table, &name) || self.old {
            return (name, at);
        }
        if camel(&name) == camel(table) {
            let why = format!(
                "in C# a name cannot be that of the class it is in, {}; write another: `name: Acme {name}`",
                camel(table)
            );
            self.at(at, row, "name", why);
        }
        // What Rust and C#, C++ and Go, and the others call it: in C and in Go
        // the name of the table is part of it.
        let names = [
            format!("{}::{}", camel(table), camel(&name)),
            format!("{}{}", pascal(table), pascal(&name)),
            format!("{}_{}", screaming(table), screaming(&name)),
        ];
        let before = (self.seen.iter())
            .find(|(kind, text, _)| kind == "code" && names.contains(text))
            .map(|(.., at)| at.line);
        if let Some(line) = before {
            let why = format!(
                "in the code, {name:?} would have the same name as that of line {line}; write another"
            );
            self.at(at, row, "name", why);
        }
        self.seen
            .extend(names.map(|name| ("code".to_string(), name, at)));
        (name, at)
    }

    /// The `wire_name` of a row; `taken` says what KMIP gives that name to.
    fn wire_name(
        &mut self,
        row: &mut Fields,
        place: Place,
        table: &str,
        taken: impl Fn(&S, &str) -> Option<&'static str>,
    ) -> String {
        let Some((name, at)) = self.text(row, place, "wire_name") else {
            return String::new();
        };
        self.once(at, row, place, "wire_name", table, &name);
        if let Some(what) = taken(self.standard, &name) {
            let why = format!(
                "{name:?} is the name of {what}: leave `wire_name` out, and it is written as a number"
            );
            self.at(at, row, "wire_name", why);
        }
        name
    }

    /// The life, the evidence and the description of a row.
    fn rest(
        &mut self,
        row: &mut Fields,
        place: Place,
        defaults: &Defaults,
    ) -> (Life, String, String) {
        let said = row.entries.iter().find(|(key, ..)| key == "until");
        let until_at = said.map_or(row.at, |(_, _, node)| node.position());
        let row_at = row.at;
        let defaults = self.defaults(row, place, defaults, true);
        let until = self.version(row, place, "until");
        if until
            .zip(defaults.since)
            .is_some_and(|(until, since)| until < since)
        {
            let why = "`until` is before `since`: it is the last version that has it";
            self.at(until_at, row, "until", why.into());
        }
        let since_is = defaults
            .since_is
            .map_or_else(String::new, |(text, ..)| text);
        let introduced = match (&*since_is, self.old) {
            ("introduced", _) | ("", false) => true,
            ("", true) => {
                let why = "`since_is` is `introduced` or `verified`, and is required";
                self.at(row_at, row, "since_is", why.into());
                false
            }
            _ => false,
        };
        let mut evidence = defaults.evidence;
        let description = match self.old {
            false => self.text(row, place, "description").unwrap_or_default().0,
            // Of 1.5.0: `note`, which said what an attribute is, and of the
            // others something more of where they come from.
            true => {
                let note = self.old_text(row, "note", false);
                if place == Place::Attribute || note.is_empty() {
                    note
                } else {
                    evidence = format!("{evidence}; {note}");
                    String::new()
                }
            }
        };
        let life = Life {
            since: defaults.since,
            until,
            introduced,
        };
        (life, evidence, description)
    }

    /// What `before` says for the rows, with what `fields` says in its place.
    /// Of a row, all has been said: `whole`.
    fn defaults(
        &mut self,
        fields: &mut Fields,
        place: Place,
        before: &Defaults,
        whole: bool,
    ) -> Defaults {
        let since = self.version(fields, place, "since").or(before.since);
        let since_is = self.text(fields, place, "since_is");
        let since_is = since_is.map(|(text, at)| (text, at, format!("{}since_is", fields.prefix)));
        let since_is = since_is.or_else(|| before.since_is.clone());
        // Said once, however many rows it is for.
        if let Some((_, at, key)) = &since_is
            && whole
            && !self.old
            && since.is_none()
            && !(self.problems.iter())
                .any(|one| (one.line, one.column) == (at.line, at.column) && one.key == *key)
        {
            let why = "it says what `since` is, and there is no `since`: `since: \"2.1.0\"`";
            self.problems.push(problem(*at, key, why));
        }
        let evidence = match (self.old, place) {
            (_, Place::File) => String::new(),
            (true, _) => self.old_text(fields, "source", false),
            (false, _) => {
                (self.text(fields, place, "evidence")).map_or_else(String::new, |(text, _)| text)
            }
        };
        let or = |own: String, before: &str| {
            if own.is_empty() {
                before.to_string()
            } else {
                own
            }
        };
        let all = Defaults {
            since,
            since_is,
            evidence: or(evidence, &before.evidence),
        };
        if whole && self.old {
            let at = fields.at;
            if all.since.is_none() {
                let why = "every row says since which version of the product it exists (`since`)";
                self.at(at, fields, "since", why.into());
            }
            if all.evidence.is_empty() {
                let why = "every row says where it comes from (`source`)";
                self.at(at, fields, "source", why.into());
            }
        }
        all
    }

    fn version(&mut self, row: &mut Fields, place: Place, name: &str) -> Option<format::Version> {
        let (text, _) = self.text(row, place, name)?;
        format::version(&text)
    }

    // --- Reading a key -----------------------------------------------------

    /// The text of a key and where it is; `None`, with a problem if it is
    /// required or is not what it must be.
    fn text(&mut self, row: &mut Fields, place: Place, name: &str) -> Option<(String, Position)> {
        let key = key(place, name).expect("a key of the format");
        let expected = |why: String| {
            format!(
                "{why}; it must be {}: `{}`",
                key.form.expected(),
                key.example
            )
        };
        let row_at = row.at;
        match row.line(name, Need::Optional) {
            Ok(Some((text, at))) => {
                let asked = !self.old || key.form.asked_by_1_5_0();
                if !asked || key.form.accepts(&text) {
                    return Some((text, at));
                }
                self.at(at, row, name, expected(format!("{text:?} is not right")));
            }
            Ok(None) if key.required => {
                self.at(row_at, row, name, expected("is required".into()));
            }
            Ok(None) => {}
            Err(mut problem) => {
                problem.message = expected(problem.message);
                self.problems.push(problem);
            }
        }
        None
    }

    /// The text of a key that only KMIPKit 1.5.0 has.
    fn old_text(&mut self, row: &mut Fields, name: &str, required: bool) -> String {
        let need = if required {
            Need::Required
        } else {
            Need::Optional
        };
        match row.line(name, need) {
            Ok(text) => text.unwrap_or_default().0,
            Err(problem) => {
                self.problems.push(problem);
                String::new()
            }
        }
    }

    /// Whether no row of `table` had that text in that key; a problem if one had.
    /// A `table` may have the name of another in another `place`.
    fn once(
        &mut self,
        at: Position,
        row: &Fields,
        place: Place,
        key: &str,
        table: &str,
        text: &str,
    ) -> bool {
        let kind = format!("{place:?}.{table}.{key}");
        let before = (self.seen.iter())
            .find(|(seen, known, _)| *seen == kind && known == text)
            .map(|(.., at)| at.line);
        if let Some(line) = before {
            let why = format!("{text:?} appears twice: line {line} has it too");
            self.at(at, row, key, why);
        }
        self.seen.push((kind, text.to_string(), at));
        before.is_none()
    }

    fn mapping(&mut self, key: &str, node: Node, form: Form) -> Option<Fields> {
        match node {
            Node::Map(entries, at) => Some(Fields::new(entries, at, &format!("{key}."))),
            other => {
                let why = match form {
                    Form::Tables => {
                        "it must be a mapping: the name of each, and below it its `rows:`"
                    }
                    Form::Rows => "a row is a mapping of keys: `- { value: ..., name: ... }`",
                    _ => "it must be a mapping, with the list of its rows below `rows:`",
                };
                self.problems.push(problem(other.position(), key, why));
                None
            }
        }
    }

    /// A problem for each key no one took.
    fn finish(&mut self, fields: Fields, place: Place) {
        for (name, at, _) in &fields.entries {
            let here = (KEYS.iter()).filter(|key| key.places.contains(&place));
            let elsewhere: Vec<&str> = (KEYS.iter())
                .filter(|key| key.name == name)
                .flat_map(|key| key.places)
                .map(|place| place.text())
                .collect();
            let why = match (name.as_str(), place) {
                _ if self.old => "the format has no such key".to_string(),
                ("source", Place::File) => {
                    "KMIPKit 1.5.0 called it so; it is `website` now, and may be left out".into()
                }
                ("source", _) => {
                    "KMIPKit 1.5.0 called it so; it is `evidence` now, and may be left out".into()
                }
                ("note", _) => {
                    "KMIPKit 1.5.0 called it so; what the thing is goes in `description` now, and what \
                     shows it in `evidence`"
                        .into()
                }
                _ if !elsewhere.is_empty() => format!(
                    "{} does not have this key, which is of {}",
                    place.text(),
                    elsewhere.join(", ")
                ),
                _ => format!(
                    "the format has no such key{}",
                    nearest(name, here.map(|key| key.name))
                ),
            };
            let key = format!("{}{name}", fields.prefix);
            self.problems.push(problem(*at, &key, why));
        }
    }

    /// A problem of the key `name` of `row`.
    fn at(&mut self, at: Position, row: &Fields, name: &str, why: String) {
        self.problems
            .push(problem(at, &format!("{}{name}", row.prefix), why));
    }
}

/// Where the `value` of a row is.
fn value_at(row: &Fields) -> Position {
    let value = row.entries.iter().find(|(key, ..)| key == "value");
    value.map_or(row.at, |(_, _, node)| node.position())
}

/// `; is it "Object Type"?`, for what is nearly one of `names`.
fn nearest<'a>(written: &str, names: impl Iterator<Item = &'a str>) -> String {
    let plain = |text: &str| -> Vec<char> {
        (text.chars().filter(char::is_ascii_alphanumeric))
            .map(|c| c.to_ascii_lowercase())
            .collect()
    };
    let written = plain(written);
    let near = names
        .map(|name| (distance(&written, &plain(name)), name))
        .min_by_key(|(distance, _)| *distance)
        .filter(|(distance, _)| *distance <= 1 + written.len() / 5);
    near.map_or_else(String::new, |(_, name)| format!("; is it {name:?}?"))
}

/// How many letters have to change for one to be the other.
fn distance(one: &[char], other: &[char]) -> usize {
    let mut row: Vec<usize> = (0..=other.len()).collect();
    for (i, a) in one.iter().enumerate() {
        let mut corner = row[0];
        row[0] = i + 1;
        for (j, b) in other.iter().enumerate() {
            let change = corner + usize::from(a != b);
            corner = row[j + 1];
            row[j + 1] = change.min(corner + 1).min(row[j] + 1);
        }
    }
    row[other.len()]
}

/// Whether a reader takes one name for the other: unless reading is strict,
/// those that differ only in underscores are the same.
pub fn alike(one: &str, other: &str) -> bool {
    one.replace('_', "") == other.replace('_', "")
}
