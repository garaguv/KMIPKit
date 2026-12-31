//! Which profile a server needs, from what it says about itself in its
//! answer to *Query*. Only a suggestion: nothing here applies a profile.

use std::fmt;

use super::{Profile, Table, VersionFrom, parse_version, tables};
use crate::protocol::operations::QueryResponse;
use crate::vendors::ProductVersion;

/// What a server says it is, and the profiles there are for it: what
/// [`identify`] and [`Client::detect_profile`](crate::Client::detect_profile)
/// give. A suggestion for the program, which decides: no profile is ever
/// applied by it.
///
/// It is `#[non_exhaustive]`: a field added later is not a breaking change.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Detected {
    /// *Vendor Identification*, as the server wrote it but
    /// for the spaces around it.
    pub vendor_identification: Option<String>,
    /// *Server Name* of *Server Information*, as the server wrote it but
    /// for the spaces around it.
    pub server_name: Option<String>,
    /// *Product Name* of *Server Information*, as the server wrote it but
    /// for the spaces around it.
    pub product_name: Option<String>,
    /// *Server Version* of *Server Information*, as the server wrote it but
    /// for the spaces around it.
    pub server_version: Option<String>,
    /// The version of the product, when it is `major.minor.patch`.
    pub version: Option<ProductVersion>,
    /// The product, as a profile names it, when a profile identifies the
    /// server ([`Table::identifies`]); `None` when none does.
    pub product: Option<&'static str>,
    /// The profiles prepared for this product at this version: those
    /// loaded first, then the built-in one. Mostly one, or none.
    pub profiles: Vec<Profile>,
    /// When no profile was prepared for this version: the profile of the
    /// nearest older version the library knows; of two for that version,
    /// the first in the order of `profiles`. Never a profile for this
    /// server: it may have fixed what that one works around, or broken
    /// something else. Only the program can decide to try it.
    pub nearest: Option<Profile>,
}

impl Detected {
    /// The first of [`Detected::profiles`]: the profile for the server, if
    /// there is one.
    pub fn profile(&self) -> Option<Profile> {
        self.profiles.first().copied()
    }
}

impl fmt::Display for Detected {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // A version that is `major.minor.patch` as it is; any other text,
        // the server's, quoted and escaped, as below: nothing it says
        // breaks a line of a log.
        let version = match (&self.server_version, self.version) {
            (None, _) => "(no version)".to_string(),
            (Some(text), Some(_)) => text.clone(),
            (Some(text), None) => format!("{text:?}"),
        };
        let Some(product) = self.product else {
            if self.vendor_identification.is_none()
                && self.server_name.is_none()
                && self.product_name.is_none()
                && self.server_version.is_none()
            {
                return f.write_str("the server does not say which product it is");
            }
            return write!(
                f,
                "no profile identifies the server: Vendor Identification {:?}, Server Name {:?}, \
                 Product Name {:?}, Server Version {:?}",
                self.vendor_identification.as_deref().unwrap_or(""),
                self.server_name.as_deref().unwrap_or(""),
                self.product_name.as_deref().unwrap_or(""),
                self.server_version.as_deref().unwrap_or(""),
            );
        };
        if let Some(profile) = self.profile() {
            write!(
                f,
                "the server is {product} {version}; its profile: {profile}"
            )?;
            if self.profiles.len() > 1 {
                let others: Vec<String> =
                    self.profiles[1..].iter().map(ToString::to_string).collect();
                write!(f, " (also: {})", others.join(", "))?;
            }
            return Ok(());
        }
        write!(
            f,
            "the server is {product} {version}, and there is no profile for that version"
        )?;
        if let Some(nearest) = self.nearest {
            write!(
                f,
                "; the nearest older one is {nearest}, which may not suit it: only the program \
                 can decide to use it"
            )?;
        }
        Ok(())
    }
}

/// Whether two texts are equal but for ASCII case.
fn same(expected: &str, found: Option<&str>) -> bool {
    found.is_some_and(|found| found.trim().eq_ignore_ascii_case(expected))
}

/// Whether the answer is from the product of `table`.
fn identifies(table: &Table, answer: &Detected) -> bool {
    let Some(identifies) = table.identifies else {
        return false;
    };
    same(
        identifies.vendor_identification,
        answer.vendor_identification.as_deref(),
    ) && identifies
        .server_name
        .is_none_or(|name| same(name, answer.server_name.as_deref()))
        && identifies
            .product_name
            .is_none_or(|name| same(name, answer.product_name.as_deref()))
}

/// Which profile the server that gave `answer` needs: compares its *Vendor
/// Identification* and *Server Information* with what each profile says
/// identifies its product ([`Table::identifies`]), loaded profiles first,
/// and the version with those each was prepared for. It suggests and
/// applies nothing.
///
/// ```
/// use kmipkit::protocol::operations::{QueryResponse, ServerInformation};
/// use kmipkit::profiles;
///
/// let mut answer = QueryResponse::default();
/// answer.vendor_identification = Some("cosmian".into());
/// answer.server_information = Some(ServerInformation::default().with(|server| {
///     server.server_name = Some("Cosmian KMS".into());
///     server.server_version = Some("5.30.0".into());
/// }));
/// let detected = profiles::identify(&answer);
/// assert_eq!(detected.profile(), Some(profiles::cosmian_kms("5.30.0")?));
///
/// // A version no profile was prepared for: only the nearest older one.
/// answer.server_information.as_mut().unwrap().server_version = Some("5.31.0".into());
/// let detected = profiles::identify(&answer);
/// assert_eq!(detected.profile(), None);
/// assert_eq!(detected.nearest, Some(profiles::cosmian_kms("5.30.0")?));
/// # Ok::<(), profiles::Error>(())
/// ```
pub fn identify(answer: &QueryResponse) -> Detected {
    let information = answer.server_information.as_ref();
    let text = |field: Option<&String>| field.map(|text| text.trim().to_string());
    let mut detected = Detected {
        vendor_identification: text(answer.vendor_identification.as_ref()),
        server_name: text(information.and_then(|i| i.server_name.as_ref())),
        product_name: text(information.and_then(|i| i.product_name.as_ref())),
        server_version: text(information.and_then(|i| i.server_version.as_ref())),
        version: None,
        product: None,
        profiles: Vec::new(),
        nearest: None,
    };
    detected.version = detected.server_version.as_deref().and_then(parse_version);
    // The loaded ones first: a program that loaded a profile for its
    // server meant it.
    let mut all = tables();
    all.sort_by_key(|table| table.built_in);
    let identifying: Vec<&'static Table> = all
        .into_iter()
        .filter(|table| identifies(table, &detected))
        .collect();
    detected.product = identifying.first().map(|table| table.product);
    let version = identifying.first().and_then(|table| {
        table
            .identifies
            .and_then(|identifies| match identifies.version_from {
                VersionFrom::ServerVersion => detected.version,
            })
    });
    let Some(version) = version else {
        return detected;
    };
    for table in &identifying {
        if table.versions.contains(&version) {
            detected.profiles.push(Profile { table, version });
        }
    }
    if detected.profiles.is_empty() {
        detected.nearest = identifying
            .iter()
            .flat_map(|table| {
                table
                    .versions
                    .iter()
                    .filter(|known| **known < version)
                    .map(|known| Profile {
                        table,
                        version: *known,
                    })
            })
            // The first of the newest: in the order of `identifying`, as
            // `profiles` are (`max_by_key` would keep the last).
            .reduce(|best, next| {
                if next.version > best.version {
                    next
                } else {
                    best
                }
            });
    }
    detected
}

impl crate::Client {
    /// Asks the server what it is (*Query* with *Query Server Information*)
    /// and which profile there is for it: [`identify`] of the answer. Only
    /// a suggestion: the connection goes on as it was, and the program
    /// decides whether to make another with the profile.
    ///
    /// A refusal of *Query*, or an answer that cannot be read, is the
    /// error of that call.
    ///
    /// ```no_run
    /// use kmipkit::Client;
    ///
    /// let mut client = Client::builder("kms.example.com").connect()?;
    /// let detected = client.detect_profile()?;
    /// println!("{detected}");
    /// if let Some(profile) = detected.profile() {
    ///     let client = Client::builder("kms.example.com").profile(profile).connect()?;
    /// #   drop(client);
    /// }
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn detect_profile(&mut self) -> Result<Detected, crate::Error> {
        use crate::spec::QueryFunction;
        let answer = self.query([QueryFunction::QueryServerInformation]).send()?;
        let detected = identify(&answer);
        log_detected(self.core.calls.conn(), &detected);
        Ok(detected)
    }
}

#[cfg(feature = "tokio")]
impl crate::aio::Client {
    /// Asks the server what it is and which profile there is for it, as
    /// [`Client::detect_profile`](crate::Client::detect_profile) does.
    pub async fn detect_profile(&mut self) -> Result<Detected, crate::Error> {
        use crate::spec::QueryFunction;
        let answer = self
            .query([QueryFunction::QueryServerInformation])
            .send()
            .await?;
        let detected = identify(&answer);
        log_detected(self.core.calls.conn(), &detected);
        Ok(detected)
    }
}

/// Logs what a server said it is, and the profile there is for it.
fn log_detected(conn: u64, detected: &Detected) {
    crate::logging::log_line_of!(
        info,
        crate::logging::PROFILES,
        crate::logging::Ids::conn(conn),
        "the server says what it is: {}",
        detected.to_string().replace('\n', "; ")
    );
}
