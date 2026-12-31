//! The settings a profile may set, as the probe measures them: their
//! values, which channels they matter on, and what a profile's note says
//! of each (what it changes, and what the standard says, with its clause).

use kmipkit::client::{
    EnumerationNames, ExtensionNames, JsonDateTimes, JsonNumbers, MaskNames, Negotiation, Settings,
    StructureTypes, TagNames, TextReading, UnreadableAttributes, XmlNamespace,
};
use kmipkit::profiles::Setting;

use crate::wire::Channel;

/// One setting a profile may set (`docs/profiles/format.md`), in the order
/// of that page.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum Knob {
    TagNames,
    EnumerationNames,
    MaskNames,
    ExtensionNames,
    JsonNumbers,
    JsonDateTimes,
    StructureTypes,
    XmlNamespace,
    TextReading,
    UnreadableAttributes,
    Negotiation,
}

impl Knob {
    pub const ALL: &[Knob] = &[
        Knob::TagNames,
        Knob::EnumerationNames,
        Knob::MaskNames,
        Knob::ExtensionNames,
        Knob::JsonNumbers,
        Knob::JsonDateTimes,
        Knob::StructureTypes,
        Knob::XmlNamespace,
        Knob::TextReading,
        Knob::UnreadableAttributes,
        Knob::Negotiation,
    ];

    /// The settings of how a request is written in JSON and XML that the
    /// requests of [`cases`](crate::cases) measure, without an object.
    pub const WRITTEN: &[Knob] = &[
        Knob::TagNames,
        Knob::EnumerationNames,
        Knob::MaskNames,
        Knob::JsonNumbers,
        Knob::JsonDateTimes,
        Knob::StructureTypes,
        Knob::XmlNamespace,
    ];

    /// Its name in a profile.
    pub fn name(self) -> &'static str {
        self.values()[0].name()
    }

    /// Its two values, the first the one KMIP's own examples use (the
    /// standard form), which is the library's default for every setting
    /// but the two of reading: `text_reading` and `negotiation` are
    /// measured from the strict value, `strict` and `only_refusals`, and
    /// the library's default is the other.
    pub fn values(self) -> [Setting; 2] {
        match self {
            Knob::TagNames => [
                Setting::TagNames(TagNames::ByName),
                Setting::TagNames(TagNames::Hexadecimal),
            ],
            Knob::EnumerationNames => [
                Setting::EnumerationNames(EnumerationNames::ByName),
                Setting::EnumerationNames(EnumerationNames::Hexadecimal),
            ],
            Knob::MaskNames => [
                Setting::MaskNames(MaskNames::ByName),
                Setting::MaskNames(MaskNames::Number),
            ],
            Knob::ExtensionNames => [
                Setting::ExtensionNames(ExtensionNames::Hexadecimal),
                Setting::ExtensionNames(ExtensionNames::ByName),
            ],
            Knob::JsonNumbers => [
                Setting::JsonNumbers(JsonNumbers::Number),
                Setting::JsonNumbers(JsonNumbers::Hexadecimal),
            ],
            Knob::JsonDateTimes => [
                Setting::JsonDateTimes(JsonDateTimes::Text),
                Setting::JsonDateTimes(JsonDateTimes::Hexadecimal),
            ],
            Knob::StructureTypes => [
                Setting::StructureTypes(StructureTypes::Omitted),
                Setting::StructureTypes(StructureTypes::Written),
            ],
            Knob::XmlNamespace => [
                Setting::XmlNamespace(XmlNamespace::Omitted),
                Setting::XmlNamespace(XmlNamespace::Written),
            ],
            Knob::TextReading => [
                Setting::TextReading(TextReading::Strict),
                Setting::TextReading(TextReading::Lenient),
            ],
            Knob::UnreadableAttributes => [
                Setting::UnreadableAttributes(UnreadableAttributes::Fail),
                Setting::UnreadableAttributes(UnreadableAttributes::Keep),
            ],
            Knob::Negotiation => [
                Setting::Negotiation(Negotiation::OnlyRefusals),
                Setting::Negotiation(Negotiation::UnreadableIsRefusal),
            ],
        }
    }

    /// The standard value: the first of [`values`](Knob::values).
    pub fn standard(self) -> Setting {
        self.values()[0]
    }

    /// Whether the setting changes anything on `channel`.
    pub fn applies(self, channel: Channel) -> bool {
        match self {
            Knob::JsonNumbers | Knob::JsonDateTimes => channel == Channel::JsonHttps,
            Knob::XmlNamespace => channel == Channel::XmlHttps,
            Knob::TagNames
            | Knob::EnumerationNames
            | Knob::MaskNames
            | Knob::ExtensionNames
            | Knob::StructureTypes
            | Knob::TextReading => channel.is_text(),
            Knob::UnreadableAttributes | Knob::Negotiation => true,
        }
    }

    /// What a profile's note says the setting changes, given the value the
    /// server needs.
    pub fn change(self, value: Setting) -> &'static str {
        match (self, value.value()) {
            (Knob::TagNames, _) => {
                "Every tag of KMIP is written as its number in hexadecimal instead of by name in JSON and XML."
            }
            (Knob::EnumerationNames, _) => {
                "Every enumeration value of KMIP is written as its number in hexadecimal (\"0x00000006\") instead of by name in JSON and XML. Reading accepts both."
            }
            (Knob::MaskNames, _) => {
                "A mask (Cryptographic Usage Mask...) is written as its number, like any other Integer, never as the names of its bits (\"Encrypt|Decrypt\"). Reading still accepts both."
            }
            (Knob::ExtensionNames, _) => {
                "The items of the server's vendor are written by the names the vendor gives them instead of in hexadecimal in JSON and XML."
            }
            (Knob::JsonNumbers, _) => {
                "Integers, Long Integers, Intervals and Booleans are written in JSON as hexadecimal strings (\"0x0000000A\") instead of JSON numbers."
            }
            (Knob::JsonDateTimes, _) => {
                "A Date-Time is written in JSON as the number of seconds in hexadecimal (\"0x000000003A505520\") instead of ISO 8601 text."
            }
            (Knob::StructureTypes, _) => {
                "Every structure is written with its type (\"type\":\"Structure\") in JSON and XML."
            }
            (Knob::XmlNamespace, _) => {
                "The root element of an XML message is written in the namespace urn:oasis:tc:kmip:xmlns."
            }
            (Knob::TextReading, "lenient") => {
                "When reading XML or JSON, a name that is not the normalized one is also accepted if exactly one tag or value has a name that differs from it only in underscores or in upper and lower case. Writing always uses the normalized name. (Lenient is also the default: the profile says it so that the default may change without breaking this server.)"
            }
            (Knob::TextReading, _) => {
                "Only the forms of the KMIP Profiles are read in JSON and XML."
            }
            (Knob::UnreadableAttributes, "keep") => {
                "A response is read without the attributes that cannot be read, which are kept, as they arrived, in its unread_attributes field, instead of failing."
            }
            (Knob::UnreadableAttributes, _) => {
                "A response with an attribute that cannot be read fails."
            }
            (Knob::Negotiation, "unreadable_is_refusal") => {
                "An answer to Discover Versions that cannot be read also counts as a refusal of the version it was asked in, and the next one is tried. (It is also the default: the profile says it so that the default may change without breaking this server.)"
            }
            (Knob::Negotiation, _) => {
                "Only a refusal of Discover Versions makes the client try the next version."
            }
        }
    }

    /// What the standard says, with its clause, for a profile's note.
    pub fn standard_clause(self) -> &'static str {
        match self {
            Knob::TagNames => {
                "Both forms are valid: a tag is its name or \"0x\" and its six hexadecimal digits (KMIP Profiles 2.1 §5.4.1.3 for XML and §5.5.1.3 for JSON, Tags). The name stays the default."
            }
            Knob::EnumerationNames => {
                "Both forms are valid. XML: the value \"is either a hex string or the CamelCase enum text\" (KMIP Profiles 2.1 §5.4.1.6.7, Enumeration); JSON: the value may contain a \"Hex string representation of 32-bit unsigned big-endian value\" (§5.5.1.6.7). The name stays the default."
            }
            Knob::MaskNames => {
                "Both forms are valid: a mask \"can also be encoded as a String containing mask components\" (KMIP Profiles 2.1 §5.4.1.6.4 for XML and §5.5.1.6.4 for JSON, Integer - Special case for Masks); every mask of the test cases of KMIP is written with names, which stays the default."
            }
            Knob::ExtensionNames => {
                "The Profiles give no name to an extension: it is written in hexadecimal, which a server must read (KMIP Profiles 2.1 §5.5.1.3 and §5.4.1.3, Tags: \"Producers may however choose to use hex values for these tags to ensure they are understood by all consumers\")."
            }
            Knob::JsonNumbers => {
                "Both forms are valid in JSON: a number or a hexadecimal string (KMIP Profiles 2.1 §5.5.1.6: Integer, Long Integer, Boolean, Interval). The JSON number stays the default."
            }
            Knob::JsonDateTimes => {
                "Both forms are valid in JSON: ISO 8601 text or a hexadecimal string (KMIP Profiles 2.1 §5.5.1.6: Date-Time). The text stays the default."
            }
            Knob::StructureTypes => {
                "The type of a structure is optional (KMIP Profiles 2.1 §5.4.1.4 for XML and §5.5.1.4 for JSON), and the messages of the test cases leave it out, which stays the default."
            }
            Knob::XmlNamespace => {
                "The root element is in urn:oasis:tc:kmip:xmlns \"if namespaces are required\" (KMIP Profiles 2.1 §5.4); the messages of the test cases have none, which stays the default."
            }
            Knob::TextReading => {
                "The normalized names are those of the KMIP Profiles (2.1 §5.4.1.1 for XML and §5.5.1.1 for JSON, Normalizing Names): \"SHA_256\", \"InvalidMessage\"."
            }
            Knob::UnreadableAttributes => {
                "An attribute has the type KMIP defines for it in the version of the message (KMIP 2.1 §4, Attributes), and nothing says what a client does with a response that has one otherwise: failing stays the default."
            }
            Knob::Negotiation => {
                "A message has the layout of the version in its header (KMIP 2.1 §9.16 and 3.0 §9.14, Protocol Version), and a server refuses a version it does not support with the Result Reason Unsupported Protocol Version."
            }
        }
    }
}

/// The value each setting has in a request of the probe: one for each of
/// [`Knob::ALL`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct Choice {
    values: [Setting; Knob::ALL.len()],
}

impl Choice {
    /// The standard value of every setting.
    pub fn standard() -> Choice {
        Choice {
            values: std::array::from_fn(|index| Knob::ALL[index].standard()),
        }
    }

    pub fn get(&self, knob: Knob) -> Setting {
        self.values[index(knob)]
    }

    /// The same, with `knob` set to `value`.
    pub fn with(mut self, knob: Knob, value: Setting) -> Choice {
        self.values[index(knob)] = value;
        self
    }

    /// The client's settings for these values.
    pub fn settings(&self) -> Settings {
        let mut settings = Settings::new();
        for value in self.values {
            settings = match value {
                Setting::TagNames(v) => settings.tag_names(v),
                Setting::EnumerationNames(v) => settings.enumeration_names(v),
                Setting::MaskNames(v) => settings.mask_names(v),
                Setting::ExtensionNames(v) => settings.extension_names(v),
                Setting::JsonNumbers(v) => settings.json_numbers(v),
                Setting::JsonDateTimes(v) => settings.json_date_times(v),
                Setting::StructureTypes(v) => settings.structure_types(v),
                Setting::XmlNamespace(v) => settings.xml_namespace(v),
                Setting::TextReading(v) => settings.text_reading(v),
                Setting::UnreadableAttributes(v) => settings.unreadable_attributes(v),
                // Not a setting of a call: the probe measures it itself.
                _ => settings,
            };
        }
        settings
    }

    /// The values that matter on `channel` and are not the standard's, as
    /// the report writes them (`mask_names: number`); `standard` if none.
    pub fn forms(&self, channel: Channel) -> String {
        let changed: Vec<String> = Knob::ALL
            .iter()
            .copied()
            .filter(|knob| knob.applies(channel) && self.get(*knob) != knob.standard())
            .map(|knob| format!("{}: {}", knob.name(), self.get(knob).value()))
            .collect();
        if changed.is_empty() {
            "standard".into()
        } else {
            changed.join(", ")
        }
    }
}

fn index(knob: Knob) -> usize {
    Knob::ALL
        .iter()
        .position(|k| *k == knob)
        .expect("every knob is in ALL")
}
