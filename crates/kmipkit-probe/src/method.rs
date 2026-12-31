//! How a setting is decided (amendment A6 of the plan of the probe).
//!
//! For each channel in JSON or XML and each KMIP version the server
//! answers on it (a *cell*), the settings of how a request is written start
//! at their standard values, the baseline. Each setting in turn is tried
//! with each of its values, the others as the baseline says, on the
//! requests of its corpus ([`Case::of`]); the baseline takes the standard
//! value if it works, or else the other one if that works. That is
//! repeated until a whole round changes nothing (a fixed point), since one
//! setting's requests may also need another's value. A setting for which
//! no value works is tried again together with each value of each other
//! setting (pairs). What was found in each cell is then put together per
//! setting ([`Outcome`]): a value the server needs must work in every cell,
//! or it is a conflict for a person.
//!
//! A request works in a cell when the server answers it as it answers the
//! same request in TTLV (the control): see [`crate::cases`]. Without a channel in
//! TTLV, a request works when it is answered as the same one without what the
//! setting changes ([`Case::without_it`]), and one that works with neither value
//! is not used: the server may read it, and not do what it asks.

use std::collections::{BTreeMap, HashMap};

use kmipkit::Version;
use kmipkit::client::{TextReading, UnreadableAttributes};
use kmipkit::profiles::Setting;
use kmipkit::protocol::Identifier;
use kmipkit::protocol::operations::{DiscoverVersionsRequest, GetAttributesRequest};
use kmipkit::ttlv::Ttlv;

use crate::cases::Case;
use crate::knobs::{Choice, Knob};
use crate::session::{Answer, Session};
use crate::wire::Channel;
use crate::{Finding, Reached};

/// What was found for one setting, over every channel and version.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Outcome {
    /// The standard value worked everywhere it was tried.
    StandardWorks,
    /// The server needs this value (by its name in a profile: `number`),
    /// and it worked everywhere it was tried.
    Needs(&'static str),
    /// No value worked somewhere: a deviation no setting covers, for a
    /// person.
    NoValueWorks,
    /// A setting of reading: no answer needed anything but the standard.
    NotObserved,
    /// Not measured, and why.
    NotProbed(String),
    /// One channel or version needs one value and another refuses it: for
    /// a person, who knows which the program uses.
    Conflict(String),
}

impl Outcome {
    /// Whether a person has to decide something.
    pub fn needs_a_person(&self) -> bool {
        matches!(self, Outcome::NoValueWorks | Outcome::Conflict(_))
    }

    /// The outcome in the report's words.
    pub fn describe(&self) -> String {
        match self {
            Outcome::StandardWorks => "standard works".into(),
            Outcome::Needs(value) => format!("needs {value}"),
            Outcome::NoValueWorks => "no value works".into(),
            Outcome::NotObserved => "not observed".into(),
            Outcome::NotProbed(why) => format!("not probed: {why}"),
            Outcome::Conflict(why) => format!("conflict: {why}"),
        }
    }
}

/// What was found in one cell for one setting.
#[derive(Debug, Clone)]
pub(crate) struct KnobCell {
    /// Each value, whether every request of the corpus worked with it, and
    /// the numbers of those requests.
    pub tried: Vec<(Setting, bool, Vec<usize>)>,
    pub outcome: CellOutcome,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum CellOutcome {
    Standard,
    Needs(Setting),
    NoValue,
    NotProbed(String),
}

/// One channel in JSON or XML, at one KMIP version.
#[derive(Debug, Clone)]
pub(crate) struct Cell {
    pub channel: Channel,
    pub version: Version,
    /// The settings that work there: the fixed point.
    pub baseline: Choice,
    pub knobs: BTreeMap<Knob, KnobCell>,
    /// How many rounds the fixed point took, whether the last changed
    /// nothing, and the pairs adopted.
    pub rounds: usize,
    pub settled: bool,
    pub pairs: Vec<String>,
}

/// An answer that strict reading refused and lenient reading read: the
/// numbers of both requests.
#[derive(Debug, Clone)]
pub(crate) struct Loose {
    pub channel: Channel,
    pub version: Version,
    pub strict: usize,
    pub lenient: usize,
}

/// The answer to *Discover Versions* asked in one version.
#[derive(Debug, Clone)]
pub(crate) struct Asked {
    pub version: Version,
    pub number: usize,
    /// The forms of the request that are not the standard's.
    pub forms: String,
    pub answer: Answer,
    /// The versions it listed, when it was done.
    pub listed: Vec<String>,
}

/// What a request in JSON or XML is: the same one is sent once.
type Sent = (Channel, Version, Case, Choice);

/// The measuring of a run.
pub(crate) struct Measure<'a> {
    pub session: &'a mut Session,
    pub run: &'a str,
    /// The TTLV channel the requests in JSON and XML are compared with.
    pub control: Option<Channel>,
    /// The forms in which the server reads a message over the channel that is
    /// measured.
    start: Choice,
    cache: HashMap<Sent, (Vec<usize>, Answer)>,
    controls: HashMap<(Version, Case), (usize, Answer)>,
    pub loose: Vec<Loose>,
    /// The name of the probe's own key, if it made one ([`Measure::made`]).
    object: Option<String>,
}

/// The most rounds of the fixed point: each changes at least one setting,
/// and a setting has two values.
const MAX_ROUNDS: usize = 8;

impl<'a> Measure<'a> {
    pub fn new(session: &'a mut Session, run: &'a str, control: Option<Channel>) -> Measure<'a> {
        Measure {
            session,
            run,
            control,
            start: Choice::standard(),
            cache: HashMap::new(),
            controls: HashMap::new(),
            loose: Vec::new(),
            object: None,
        }
    }

    /// The probe has a key, with this name: what was asked of the one that was not
    /// there is asked again.
    pub fn made(&mut self, name: String) {
        self.object = Some(name);
        self.cache
            .retain(|(_, _, case, _), _| *case != Case::Placeholder);
        self.controls
            .retain(|(_, case), _| *case != Case::Placeholder);
    }

    /// Asks *Discover Versions* over `channel` in each of `versions`,
    /// newest first, as the client's negotiation does, written with
    /// `choice`.
    pub fn negotiate(
        &mut self,
        channel: Channel,
        versions: &[Version],
        choice: Choice,
    ) -> Vec<Asked> {
        let mut asked = Vec::new();
        let mut newest_first = versions.to_vec();
        newest_first.sort();
        newest_first.reverse();
        // Read leniently, as the library does by default: what is measured
        // here is the layout of the answer.
        let settings = choice
            .with(
                Knob::TextReading,
                Setting::TextReading(TextReading::Lenient),
            )
            .settings();
        let forms = choice.forms(channel);
        for version in newest_first {
            if self.session.interrupted() {
                break;
            }
            let request = DiscoverVersionsRequest::default();
            let (number, result) = self.session.send(
                channel,
                version,
                "Discover Versions",
                &forms,
                &request,
                settings,
                false,
            );
            let (answer, listed) = match result {
                Ok(response) => (
                    Answer::Done,
                    response
                        .protocol_versions
                        .iter()
                        .map(|v| format!("{}.{}", v.major, v.minor))
                        .collect(),
                ),
                Err(error) => (crate::session::answer_of(&error), Vec::new()),
            };
            asked.push(Asked {
                version,
                number,
                forms: forms.clone(),
                answer,
                listed,
            });
        }
        asked
    }

    /// The forms in which the server reads a whole message over `channel`, a
    /// channel in JSON or XML where it answered in no version when asked in
    /// the standard ones: those of the settings that change every message,
    /// the fewest changes first, and the first of `versions` it answers in
    /// them. `None` if it answers in none of them.
    pub fn opening(&mut self, channel: Channel, versions: &[Version]) -> Option<(Version, Choice)> {
        let knobs: Vec<Knob> = [
            Knob::TagNames,
            Knob::EnumerationNames,
            Knob::StructureTypes,
            Knob::JsonNumbers,
            Knob::XmlNamespace,
        ]
        .into_iter()
        .filter(|knob| knob.applies(channel))
        .collect();
        let mut sets: Vec<u32> = (1..1 << knobs.len()).collect();
        sets.sort_by_key(|set| (set.count_ones(), *set));
        for set in sets {
            let mut choice = Choice::standard();
            for (bit, knob) in knobs.iter().enumerate() {
                if set & (1 << bit) != 0 {
                    choice = choice.with(*knob, knob.values()[1]);
                }
            }
            let asked = self.negotiate(channel, versions, choice);
            if let Some(agreed) = asked.iter().find(|asked| asked.answer == Answer::Done) {
                return Some((agreed.version, choice));
            }
        }
        None
    }

    /// What `case` is answered in `version` if it is read, and the requests
    /// that show it: the answer in TTLV, the first time it is asked, or, without
    /// a channel in TTLV, that over `channel` to the same without what it measures.
    fn control(&mut self, channel: Channel, version: Version, case: Case) -> (Vec<usize>, Answer) {
        let Some(control) = self.control else {
            return match case.without_it() {
                Some(rest) => self.send(channel, version, rest, self.start),
                None => (Vec::new(), Answer::Done),
            };
        };
        if let Some((number, answer)) = self.controls.get(&(version, case)) {
            return (vec![*number], answer.clone());
        }
        let found = case.sends(
            self.session,
            control,
            version,
            Choice::standard(),
            self.run,
            self.object.as_deref(),
        );
        self.controls.insert((version, case), found.clone());
        (vec![found.0], found.1)
    }

    /// `case` over `channel` in `version` with `choice`: the numbers of the
    /// requests sent and the answer. An answer that strict reading cannot
    /// read is asked again read leniently, and that one counts.
    fn send(
        &mut self,
        channel: Channel,
        version: Version,
        case: Case,
        choice: Choice,
    ) -> (Vec<usize>, Answer) {
        let key = (channel, version, case, choice);
        if let Some(found) = self.cache.get(&key) {
            return found.clone();
        }
        let (first, answer) = case.sends(
            self.session,
            channel,
            version,
            choice,
            self.run,
            self.object.as_deref(),
        );
        let found = if matches!(answer, Answer::Unreadable(_))
            && choice.get(Knob::TextReading) == Setting::TextReading(TextReading::Strict)
        {
            let lenient = choice.with(
                Knob::TextReading,
                Setting::TextReading(TextReading::Lenient),
            );
            let (second, again) = case.sends(
                self.session,
                channel,
                version,
                lenient,
                self.run,
                self.object.as_deref(),
            );
            // A connection that failed or a request that was not sent shows
            // nothing of how the answer is written.
            if matches!(again, Answer::Done | Answer::Refused { .. }) {
                self.loose.push(Loose {
                    channel,
                    version,
                    strict: first,
                    lenient: second,
                });
            }
            (vec![first, second], again)
        } else {
            (vec![first], answer)
        };
        self.cache.insert(key, found.clone());
        found
    }

    /// Whether every request of `knob`'s corpus works over `channel` in
    /// `version` with `choice`, and the numbers of the requests; `None`
    /// when TTLV answered none of them in a way they can be compared with
    /// (without TTLV, when none is answered as one that is read with any value of
    /// `knob`), or the run was told to stop meanwhile.
    fn works(
        &mut self,
        channel: Channel,
        version: Version,
        knob: Knob,
        choice: Choice,
    ) -> Result<(bool, Vec<usize>), String> {
        let mut all = true;
        let mut numbers = Vec::new();
        let mut compared = 0;
        let mut uninformative = Vec::new();
        const INTERRUPTED: &str = "the run was interrupted";
        for case in Case::of(knob) {
            if self.session.interrupted() {
                return Err(INTERRUPTED.into());
            }
            let (control_numbers, control) = self.control(channel, version, *case);
            if self.control.is_some() && !control.is_informative() {
                uninformative.push(format!(
                    "{} in TTLV: {} ({})",
                    case.label(),
                    control.describe(),
                    numbers_text(&control_numbers)
                ));
                continue;
            }
            if self.control.is_none() {
                let answers = knob.values().map(|value| {
                    let choice = choice.with(knob, value);
                    self.send(channel, version, *case, choice)
                });
                if self.session.interrupted() {
                    return Err(INTERRUPTED.into());
                }
                let read = |(_, answer): &(_, Answer)| answer.signature() == control.signature();
                if !control.is_informative() || !answers.iter().any(read) {
                    uninformative.push(format!(
                        "{}: {} ({})",
                        case.label(),
                        answers[0].1.describe(),
                        numbers_text(&answers[0].0)
                    ));
                    continue;
                }
            }
            compared += 1;
            let (sent, answer) = self.send(channel, version, *case, choice);
            if matches!(answer, Answer::NotSent(_)) && self.session.interrupted() {
                return Err(INTERRUPTED.into());
            }
            numbers.extend(control_numbers);
            numbers.extend(sent);
            if answer.signature() != control.signature() {
                all = false;
            }
        }
        if compared == 0 {
            return Err(format!(
                "{}: {}",
                if self.control.is_some() {
                    "the server did not take its requests in TTLV either"
                } else {
                    "the server took its requests in no form, and there is no channel in TTLV \
                     to see whether it takes them"
                },
                uninformative.join("; ")
            ));
        }
        numbers.sort_unstable();
        numbers.dedup();
        Ok((all, numbers))
    }

    fn evaluate(
        &mut self,
        channel: Channel,
        version: Version,
        knob: Knob,
        baseline: Choice,
    ) -> KnobCell {
        let mut tried = Vec::new();
        for value in knob.values() {
            if self.session.interrupted() {
                return KnobCell {
                    tried,
                    outcome: CellOutcome::NotProbed("the run was interrupted".into()),
                };
            }
            match self.works(channel, version, knob, baseline.with(knob, value)) {
                Ok((works, numbers)) => tried.push((value, works, numbers)),
                Err(why) => {
                    return KnobCell {
                        tried,
                        outcome: CellOutcome::NotProbed(why),
                    };
                }
            }
        }
        let outcome = if tried[0].1 {
            CellOutcome::Standard
        } else if tried[1].1 {
            CellOutcome::Needs(tried[1].0)
        } else {
            CellOutcome::NoValue
        };
        KnobCell { tried, outcome }
    }

    /// The settings of how a request is written, over `channel` in
    /// `version`: the fixed point from `start`, then pairs.
    pub fn cell(&mut self, channel: Channel, version: Version, start: Choice) -> Cell {
        let knobs: Vec<Knob> = Knob::WRITTEN
            .iter()
            .copied()
            .filter(|knob| knob.applies(channel))
            .collect();
        self.start = start;
        let mut baseline = start;
        let mut results: BTreeMap<Knob, KnobCell> = BTreeMap::new();
        let mut rounds = 0;
        let mut settled = false;
        while rounds < MAX_ROUNDS {
            rounds += 1;
            let mut changed = false;
            for knob in &knobs {
                let found = self.evaluate(channel, version, *knob, baseline);
                let best = match &found.outcome {
                    CellOutcome::Standard => knob.standard(),
                    CellOutcome::Needs(value) => *value,
                    _ => baseline.get(*knob),
                };
                if best != baseline.get(*knob) {
                    baseline = baseline.with(*knob, best);
                    changed = true;
                }
                results.insert(*knob, found);
            }
            settled = !changed;
            if settled || self.session.interrupted() {
                break;
            }
        }
        // A setting no value of which works alone: together with another.
        let with = |wanted: fn(&CellOutcome) -> bool| -> Vec<Knob> {
            let found = results.iter().filter(|(_, found)| wanted(&found.outcome));
            found.map(|(knob, _)| *knob).collect()
        };
        let worked =
            with(|outcome| matches!(outcome, CellOutcome::Standard | CellOutcome::Needs(_)));
        let missing = with(if self.control.is_some() {
            |outcome| *outcome == CellOutcome::NoValue
        } else {
            // Without TTLV, one whose requests work with no value is not probed.
            |outcome| matches!(outcome, CellOutcome::NoValue | CellOutcome::NotProbed(_))
        });
        let (found, pairs) = in_pairs(&knobs, worked, &missing, baseline, |knob, choice| {
            matches!(self.works(channel, version, knob, choice), Ok((true, _)))
        });
        baseline = found;
        if !pairs.is_empty() {
            for knob in &knobs {
                let mut found = self.evaluate(channel, version, *knob, baseline);
                // Its own requests may work in the standard form, and those
                // of the setting it was changed for only in the other.
                let value = baseline.get(*knob);
                if found.outcome == CellOutcome::Standard && value != knob.standard() {
                    found.outcome = CellOutcome::Needs(value);
                }
                results.insert(*knob, found);
            }
        }
        Cell {
            channel,
            version,
            baseline,
            knobs: results,
            rounds,
            settled,
            pairs,
        }
    }

    /// Whether the settings the server needs, each found in some cell, work
    /// all together in every one, as the profile will give them. Where they
    /// do not, those that the cell does without are a conflict. Only a cell
    /// that was not measured with just those is asked again.
    pub fn together(&mut self, cells: &[Cell], findings: &mut [Finding]) {
        if findings.iter().any(|found| found.outcome.needs_a_person()) {
            return; // a person decides already
        }
        let needed: Vec<(Knob, Setting)> = Knob::WRITTEN
            .iter()
            .copied()
            .filter_map(|knob| {
                let found = findings.iter().find(|found| found.setting == knob.name())?;
                let Outcome::Needs(value) = found.outcome else {
                    return None;
                };
                let values = knob.values();
                Some((knob, values.into_iter().find(|v| v.value() == value)?))
            })
            .collect();
        for cell in cells {
            self.start = cell.baseline;
            let mut choice = Choice::standard();
            for (knob, value) in &needed {
                if knob.applies(cell.channel) {
                    choice = choice.with(*knob, *value);
                }
            }
            if cell.settled && choice.forms(cell.channel) == cell.baseline.forms(cell.channel) {
                continue;
            }
            let mut refused = Vec::new();
            let mut evidence = Vec::new();
            for knob in cell.knobs.keys() {
                if let Ok((false, numbers)) = self.works(cell.channel, cell.version, *knob, choice)
                {
                    refused.push(knob.name());
                    evidence.extend(numbers);
                }
            }
            if refused.is_empty() {
                continue;
            }
            let mut guilty: Vec<&str> = (needed.iter())
                .filter(|(knob, value)| {
                    knob.applies(cell.channel) && *value != cell.baseline.get(*knob)
                })
                .map(|(knob, _)| knob.name())
                .collect();
            if guilty.is_empty() {
                guilty.clone_from(&refused);
            }
            let why = format!(
                "{} {} does not answer with every setting that is needed somewhere together \
                 ({}): the requests of {} fail",
                cell.channel.label(),
                cell.version,
                choice.forms(cell.channel),
                refused.join(", ")
            );
            for found in findings.iter_mut() {
                if guilty.contains(&found.setting) {
                    found.outcome = Outcome::Conflict(why.clone());
                    found.evidence.extend(&evidence);
                    found.details.push(why.clone());
                }
            }
            return;
        }
    }

    /// *Get Attributes* of the probe's object `id` over `channel` in
    /// `version`, with every attribute: whether one could not be read and
    /// was read once kept apart. The numbers of the requests, and `Some`
    /// with the second when it needed `keep`.
    pub fn attributes(
        &mut self,
        channel: Channel,
        version: Version,
        id: &Identifier,
        choice: Choice,
    ) -> (usize, Answer, Option<(usize, Answer)>, Vec<Ttlv>) {
        let request = GetAttributesRequest {
            unique_identifier: Some(id.clone()),
            attribute_references: Vec::new(),
        };
        let what = "Get Attributes (the probe's own key, every attribute)";
        let failing = choice
            .with(
                Knob::TextReading,
                Setting::TextReading(TextReading::Lenient),
            )
            .with(
                Knob::UnreadableAttributes,
                Setting::UnreadableAttributes(UnreadableAttributes::Fail),
            );
        let forms = failing.forms(channel);
        let (first, result) = self.session.send(
            channel,
            version,
            what,
            &forms,
            &request,
            failing.settings(),
            false,
        );
        let answer = match &result {
            Ok(_) => Answer::Done,
            Err(error) => crate::session::answer_of(error),
        };
        if !matches!(answer, Answer::Unreadable(_)) || self.session.interrupted() {
            return (first, answer, None, Vec::new());
        }
        let keeping = failing.with(
            Knob::UnreadableAttributes,
            Setting::UnreadableAttributes(UnreadableAttributes::Keep),
        );
        let forms = keeping.forms(channel);
        let (second, result) = self.session.send(
            channel,
            version,
            what,
            &forms,
            &request,
            keeping.settings(),
            false,
        );
        let (again, unread) = match result {
            Ok(response) => (Answer::Done, response.unread_attributes),
            Err(error) => (crate::session::answer_of(&error), Vec::new()),
        };
        (first, answer, Some((second, again)), unread)
    }
}

/// For each setting of `missing`, no value of which works alone, the first
/// of its values that works together with another value of another setting
/// of `knobs`: the choice with all the pairs found, and each in words. A
/// pair is taken only if the requests of every setting of `worked` still
/// work with it, and those of a setting an earlier pair was taken for.
/// `works` says whether those of a setting do with a choice.
fn in_pairs(
    knobs: &[Knob],
    mut worked: Vec<Knob>,
    missing: &[Knob],
    mut choice: Choice,
    mut works: impl FnMut(Knob, Choice) -> bool,
) -> (Choice, Vec<String>) {
    let mut pairs = Vec::new();
    for knob in missing.iter().copied() {
        let candidates = knobs
            .iter()
            .filter(|other| **other != knob)
            .flat_map(|other| other.values().map(|value| (*other, value)))
            .filter(|(other, value)| *value != choice.get(*other))
            .flat_map(|(other, with)| knob.values().map(|value| (value, other, with)));
        for (value, other, with) in candidates {
            let candidate = choice.with(knob, value).with(other, with);
            let mut needed = knobs
                .iter()
                .filter(|each| **each == knob || worked.contains(each));
            if needed.all(|each| works(*each, candidate)) {
                choice = candidate;
                worked.push(knob);
                pairs.push(format!(
                    "{}: {} works only together with {}: {}",
                    knob.name(),
                    value.value(),
                    other.name(),
                    with.value()
                ));
                break;
            }
        }
    }
    (choice, pairs)
}

/// What opening a channel shows of `knob`, where there is no TTLV to compare
/// with: the server answered no message over it in the standard forms, nor
/// with fewer changes than those it answered to. The outcome, the numbers of
/// the requests and a line for the report; `None` if no channel needed it.
pub(crate) fn opened(knob: Knob, reached: &Reached) -> Option<(Outcome, Vec<usize>, String)> {
    let standard = knob.standard();
    let (channel, choice) = (reached.opened.iter())
        .find(|(channel, choice)| knob.applies(*channel) && choice.get(knob) != standard)?;
    let value = choice.get(knob).value();
    let mut evidence = Vec::new();
    for (asked_over, asked) in &reached.asked {
        if asked_over == channel {
            evidence.extend(asked.iter().flatten().map(|asked| asked.number));
        }
    }
    let other = (reached.usable().into_iter())
        .find(|other| knob.applies(*other) && reached.forms(*other).get(knob) == standard);
    let outcome = match other {
        Some(other) => Outcome::Conflict(format!(
            "{} needs {value}, and {} answers without it: there is no channel in TTLV to see \
             whether it also does with it",
            channel.label(),
            other.label()
        )),
        None => Outcome::Needs(value),
    };
    let line = format!(
        "{}: the server answered no message in the standard forms, and did with {}",
        channel.label(),
        choice.forms(*channel)
    );
    Some((outcome, evidence, line))
}

/// What the cells found for one setting of how a request is written, put
/// together: the outcome, the numbers of the requests that show it, and a
/// line per cell for the report.
pub(crate) fn combine(knob: Knob, cells: &[Cell]) -> (Outcome, Vec<usize>, Vec<String>) {
    let mut lines = Vec::new();
    let mut evidence = Vec::new();
    let mut needed: Vec<(Setting, String)> = Vec::new();
    let mut none = Vec::new();
    let mut probed = 0;
    let mut not_probed = Vec::new();
    for cell in cells {
        let Some(found) = cell.knobs.get(&knob) else {
            continue;
        };
        let place = format!("{} {}", cell.channel.label(), cell.version);
        let tried: Vec<String> = found
            .tried
            .iter()
            .map(|(value, works, numbers)| {
                format!(
                    "{} {} ({})",
                    value.value(),
                    if *works { "works" } else { "refused" },
                    numbers_text(numbers)
                )
            })
            .collect();
        let line = match &found.outcome {
            CellOutcome::Standard => format!("{place}: standard works; {}", tried.join(", ")),
            CellOutcome::Needs(value) => {
                needed.push((*value, place.clone()));
                for (_, _, numbers) in &found.tried {
                    evidence.extend(numbers.iter().copied());
                }
                format!("{place}: needs {}; {}", value.value(), tried.join(", "))
            }
            CellOutcome::NoValue => {
                none.push(place.clone());
                for (_, _, numbers) in &found.tried {
                    evidence.extend(numbers.iter().copied());
                }
                format!("{place}: no value works; {}", tried.join(", "))
            }
            CellOutcome::NotProbed(why) => {
                not_probed.push(format!("{place}: {why}"));
                format!("{place}: not probed: {why}")
            }
        };
        if !matches!(found.outcome, CellOutcome::NotProbed(_)) {
            probed += 1;
        }
        lines.push(line);
    }
    evidence.sort_unstable();
    evidence.dedup();
    if !none.is_empty() {
        return (Outcome::NoValueWorks, evidence, lines);
    }
    if probed == 0 {
        let why = if not_probed.is_empty() {
            "no channel in JSON or XML where it matters answered".to_string()
        } else {
            not_probed.join("; ")
        };
        return (Outcome::NotProbed(why), evidence, lines);
    }
    let Some((value, _)) = needed.first().cloned() else {
        return (Outcome::StandardWorks, evidence, lines);
    };
    if let Some((other, place)) = needed.iter().find(|(v, _)| *v != value) {
        return (
            Outcome::Conflict(format!(
                "{place} needs {}, and {} elsewhere",
                other.value(),
                value.value()
            )),
            evidence,
            lines,
        );
    }
    // The value needed must work where the standard did too.
    for cell in cells {
        let Some(found) = cell.knobs.get(&knob) else {
            continue;
        };
        if found.outcome == CellOutcome::Standard
            && let Some((_, false, numbers)) = found.tried.iter().find(|(v, _, _)| *v == value)
        {
            evidence.extend(numbers.iter().copied());
            evidence.sort_unstable();
            evidence.dedup();
            return (
                Outcome::Conflict(format!(
                    "{} needs {}, and {} {} refuses it ({})",
                    needed
                        .iter()
                        .map(|(_, place)| place.as_str())
                        .collect::<Vec<_>>()
                        .join(", "),
                    value.value(),
                    cell.channel.label(),
                    cell.version,
                    numbers_text(numbers)
                )),
                evidence,
                lines,
            );
        }
    }
    (Outcome::Needs(value.value()), evidence, lines)
}

/// Request numbers as the report writes them: `#3, #4`.
pub(crate) fn numbers_text(numbers: &[usize]) -> String {
    numbers
        .iter()
        .map(|n| format!("#{n}"))
        .collect::<Vec<_>>()
        .join(", ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::{Address, Link};

    /// The *ID Placeholder* stands for the key: what was answered when there was none
    /// says nothing of how it is read. The rest is not asked again.
    #[test]
    fn a_key_that_is_made_has_its_requests_sent_again() {
        let address = Address {
            host: "127.0.0.1".into(),
            tls_port: 1,
            https_port: 1,
            https_path: "/kmip".into(),
            tls: kmipkit::transport::tls::TlsConfig::new(),
        };
        let mut session = Session::new(Link::live(address, false), Vec::new(), None, None, None);
        let mut measure = Measure::new(&mut session, "ab12", None);
        let sent = |measure: &mut Measure<'_>, case| {
            let (channel, choice) = (Channel::JsonHttps, Choice::standard());
            measure.send(channel, Version::V2_1, case, choice).0
        };
        let cases = [Case::Placeholder, Case::LocateName];
        let before = cases.map(|case| sent(&mut measure, case));
        assert_eq!(cases.map(|case| sent(&mut measure, case)), before);
        measure.made("kmipkit-probe-ab12-1".into());
        assert_ne!(sent(&mut measure, Case::Placeholder), before[0]);
        assert_eq!(sent(&mut measure, Case::LocateName), before[1]);
    }

    /// Two settings that each need another: the pair found for the second
    /// does not undo the one found for the first.
    #[test]
    fn a_pair_does_not_undo_another() {
        let (tags, enumerations, masks) = (Knob::TagNames, Knob::EnumerationNames, Knob::MaskNames);
        let knobs = [tags, enumerations, masks, Knob::StructureTypes];
        let other = |knob: Knob, choice: Choice| choice.get(knob) == knob.values()[1];
        // The tags need the types written; the enumerations need the masks as
        // numbers, or, before that in the order, the tags by name.
        let works = |knob: Knob, choice: Choice| match knob {
            Knob::TagNames => other(tags, choice) && other(Knob::StructureTypes, choice),
            Knob::EnumerationNames => {
                other(enumerations, choice) && (!other(tags, choice) || other(masks, choice))
            }
            _ => true,
        };
        // As they are after the first pair: the types are no longer omitted.
        let start = Choice::standard();
        let (found, pairs) = in_pairs(
            &knobs,
            vec![masks, Knob::StructureTypes],
            &[tags, enumerations],
            start,
            works,
        );
        assert_eq!(pairs.len(), 2, "{pairs:?}");
        for knob in knobs {
            assert!(works(knob, found), "{knob:?}: {pairs:?}");
        }
    }
}
