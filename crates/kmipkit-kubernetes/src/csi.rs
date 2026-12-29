//! The provider of the Secrets Store CSI Driver: what a pod mounts with a
//! SecretProviderClass of `provider: kmipkit`. The driver calls it on a Unix
//! socket of the node (`proto/service.proto`) and writes the files itself.
//!
//! It asks the API server for the KmipConnection and for nothing else: the
//! certificate and the key of the client come in the call, from the Secret
//! the volume names in `nodePublishSecretRef`. So a node has no way to read
//! a Secret that none of its pods mounts.

use std::collections::BTreeMap;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::time::Duration;

use kube::Client;
use serde::Deserialize;
use tokio::net::UnixListener;
use tokio::signal::unix::{SignalKind, signal};
use tokio_stream::wrappers::UnixListenerStream;
use tonic::{Request, Response, Status};
use zeroize::Zeroizing;

use crate::bounds::{Bounds, Turns};
use crate::kms::{self, Credentials, Failure};
use crate::operator::{connection, with_kms};
use crate::v1alpha1::csi_driver_provider_server::{CsiDriverProvider, CsiDriverProviderServer};
use crate::v1alpha1::{
    File, MountRequest, MountResponse, ObjectVersion, VersionRequest, VersionResponse,
};

/// The name of the provider: the `provider` of a SecretProviderClass, and
/// that of the socket the driver looks for.
pub const NAME: &str = "kmipkit";

/// The most files of a volume: as many as the keys of a KmipSyncedSecret. One
/// provider answers all the pods of the node.
const MOST: usize = 64;

/// The most bytes of `objects`, and of what its anchors and aliases make of it:
/// far more than the paths and the names of all the files need.
const LONGEST: usize = 256 * 1024;

/// How many volumes of a namespace may wait for their turn. Each is in memory
/// with its Secret, and the driver asks again for one that is not let to.
const WAITING: usize = 16;

/// What the driver sends of a SecretProviderClass and of the pod.
#[derive(Deserialize)]
struct Attributes {
    connection: Option<String>,
    objects: Option<String>,
    /// Written by the kubelet over whatever the volume says.
    #[serde(rename = "csi.storage.k8s.io/pod.namespace")]
    namespace: Option<String>,
}

/// One file: an element of `objects`.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Entry {
    path: String,
    name: Option<String>,
    unique_identifier: Option<String>,
}

/// The files `objects` asks for.
fn entries(objects: &str) -> Result<Vec<Entry>, Failure> {
    let invalid = |message: String| Failure::new("InvalidParameters", message);
    if objects.len() > LONGEST {
        return Err(invalid(format!(
            "objects: it has more than {LONGEST} bytes"
        )));
    }
    let options = serde_saphyr::options! {
        budget: serde_saphyr::budget! {
            max_total_scalar_bytes: LONGEST,
            max_events: 10_000,
            max_recorded_anchor_events: 10_000,
        },
    };
    let entries: Vec<Entry> = serde_saphyr::from_str_with_options(objects, options)
        .map_err(|error| invalid(format!("objects: {error}")))?;
    if entries.is_empty() {
        return Err(invalid("objects: there is none".into()));
    }
    if entries.len() > MOST {
        return Err(invalid(format!("objects: there are more than {MOST}")));
    }
    for (index, entry) in entries.iter().enumerate() {
        // Those the driver takes: inside the volume, and written one way.
        let fine = |part: &str| {
            !part.is_empty()
                && part != "."
                && !part.starts_with("..")
                && !part.contains(char::is_control)
        };
        if !entry.path.split('/').all(fine) {
            return Err(invalid(format!(
                "objects: {:?} is not a path inside the volume",
                entry.path
            )));
        }
        if entries[..index]
            .iter()
            .any(|before| before.path == entry.path)
        {
            return Err(invalid(format!(
                "objects: {:?} is written twice",
                entry.path
            )));
        }
        let inside = |file: &str, folder: &str| {
            (file.strip_prefix(folder)).is_some_and(|rest| rest.starts_with('/'))
        };
        if let Some(before) = entries[..index]
            .iter()
            .find(|before| inside(&before.path, &entry.path) || inside(&entry.path, &before.path))
        {
            return Err(invalid(format!(
                "objects: {:?} and {:?}: one is a file and the folder of the other",
                before.path, entry.path
            )));
        }
    }
    Ok(entries)
}

/// The provider.
pub struct Provider {
    client: Client,
    bounds: Bounds,
    turns: Turns,
}

impl Provider {
    /// One that asks `client`, the API server, for the connections.
    pub fn new(client: Client, bounds: Bounds) -> Provider {
        Provider {
            client,
            bounds,
            turns: Turns::new(&bounds),
        }
    }

    async fn files(&self, request: MountRequest) -> Result<MountResponse, Failure> {
        let secrets = Zeroizing::new(request.secrets);
        let invalid = |what: &str| Failure::new("InvalidParameters", what);
        let attributes: Attributes = serde_json::from_str(&request.attributes)
            .map_err(|_| invalid("the attributes of the volume are not a map of texts"))?;
        let mode: u32 = serde_json::from_str(&request.permission)
            .map_err(|_| invalid("the permission of the files is not a number"))?;
        let namespace = attributes
            .namespace
            .ok_or_else(|| invalid("the driver did not say the namespace of the pod"))?;
        let name = attributes.connection.ok_or_else(|| {
            invalid("parameters.connection is missing: the KmipConnection to use")
        })?;
        let objects = attributes
            .objects
            .ok_or_else(|| invalid("parameters.objects is missing: the objects to mount"))?;
        let entries = entries(&objects)?;
        let turn = self.turns.take(&namespace, WAITING).await.ok_or_else(|| {
            Failure::new(
                "Busy",
                format!("{WAITING} volumes of the namespace wait for the KMS already"),
            )
        })?;
        let connection = connection(&self.client, &namespace, &name).await?;
        // Null, or empty, without a nodePublishSecretRef.
        let given: Option<BTreeMap<String, String>> = serde_json::from_str(&secrets)
            .map_err(|_| invalid("the Secret of the volume is not a map of texts"))?;
        let given = given.filter(|given| !given.is_empty()).ok_or_else(|| {
            invalid(&format!(
                "the volume has no nodePublishSecretRef: it must name {:?}, the Secret of the KmipConnection {name:?}",
                connection.spec.secret_name
            ))
        })?;
        let who = Credentials::new(
            given
                .into_iter()
                .map(|(key, value)| (key, value.into_bytes()))
                .collect(),
        )?;
        let mut left = self.bounds.bytes;
        with_kms(connection, who, self.bounds, move |client| {
            // Until the thread ends, which may be after the driver gave up.
            let _turn = turn;
            let fetch = |entry: Entry| {
                let (name, id) = (entry.name.as_deref(), entry.unique_identifier.as_deref());
                let material = kms::fetch(client, name, id, &mut left).map_err(|error| {
                    Failure::new(&error.reason, format!("{}: {}", entry.path, error.message))
                })?;
                if let Some(state) = &material.revoked {
                    let what = format!(
                        "{} is {state} in the KMS, and is given because the volume names it by its identifier: {}",
                        material.id, entry.path
                    );
                    log::warn!("a volume of {namespace}: {}", kms::short(what));
                }
                Ok::<_, Failure>((entry.path, material))
            };
            // All of them before the answer, whose copies nobody erases: if one
            // fails, there are none.
            let fetched: Vec<_> = entries.into_iter().map(fetch).collect::<Result<_, _>>()?;
            let mut response = MountResponse::default();
            for (path, material) in fetched {
                // An object of KMIP never changes its bytes: which one it is
                // says whether the file changed.
                response.object_version.push(ObjectVersion {
                    id: path.clone(),
                    version: material.id,
                });
                response.files.push(File {
                    path,
                    mode: (mode & 0o777) as i32,
                    contents: material.bytes.to_vec(),
                });
            }
            Ok(response)
        })
        .await
    }
}

/// How long the driver waits for the answer, as gRPC says it: `120S`, `4500m`.
fn patience(request: &Request<MountRequest>) -> Option<Duration> {
    let text = request.metadata().get("grpc-timeout")?.to_str().ok()?;
    let (number, unit) = text.split_at_checked(text.len().checked_sub(1)?)?;
    let nanoseconds = match unit {
        "H" => 3_600_000_000_000,
        "M" => 60_000_000_000,
        "S" => 1_000_000_000,
        "m" => 1_000_000,
        "u" => 1_000,
        "n" => 1,
        _ => return None,
    };
    let number: u32 = number.parse().ok()?; // At most eight digits.
    Some(Duration::from_nanos(u64::from(number) * nanoseconds))
}

#[tonic::async_trait]
impl CsiDriverProvider for Provider {
    async fn version(
        &self,
        _: Request<VersionRequest>,
    ) -> Result<Response<VersionResponse>, Status> {
        Ok(Response::new(VersionResponse {
            version: "v1alpha1".into(),
            runtime_name: NAME.into(),
            runtime_version: env!("CARGO_PKG_VERSION").into(),
        }))
    }

    async fn mount(
        &self,
        request: Request<MountRequest>,
    ) -> Result<Response<MountResponse>, Status> {
        let patience = patience(&request);
        let files = self.files(request.into_inner());
        // Before the driver gives up: then the events of the pod would say only
        // that a deadline passed.
        let files = match patience.map(|all| all * 9 / 10) {
            None => files.await,
            Some(most) => tokio::time::timeout(most, files).await.unwrap_or_else(|_| {
                Err(Failure::new(
                    "KmipTimeout",
                    format!(
                        "the KMS did not give the objects in {} seconds; timeoutSeconds and exchangeTimeoutSeconds of the connection, if they are less, say which request it does not answer",
                        most.as_secs()
                    ),
                ))
            }),
        };
        files.map(Response::new).map_err(|failure| {
            log::warn!("a volume was not mounted: {failure}");
            // The driver puts it in the events of the pod.
            Status::failed_precondition(failure.to_string())
        })
    }
}

/// Answers the driver on `socket`, until the program is told to end.
pub async fn serve(client: Client, socket: &Path, bounds: Bounds) -> io::Result<()> {
    // The socket of a pod that ended before.
    match tokio::fs::remove_file(socket).await {
        Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
        _ => {}
    }
    let listener = UnixListener::bind(socket)?;
    // For the driver, which is root: nobody else of the node.
    tokio::fs::set_permissions(socket, std::fs::Permissions::from_mode(0o600)).await?;
    log::info!("the provider answers on {}", socket.display());
    let mut end = signal(SignalKind::terminate())?;
    tonic::transport::Server::builder()
        .add_service(CsiDriverProviderServer::new(Provider::new(client, bounds)))
        .serve_with_incoming_shutdown(UnixListenerStream::new(listener), async move {
            end.recv().await;
        })
        .await
        .map_err(io::Error::other)?;
    let _ = tokio::fs::remove_file(socket).await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// How the YAML of `objects` is read, which a new version of its parser
    /// must not change.
    #[test]
    fn objects_are_read_as_they_are_written() {
        let read = |name: &str| {
            let read = entries(&format!("- path: a\n  name: {name}\n")).map_err(|e| e.message);
            read.unwrap().remove(0).name
        };
        // A name is a text, also when it looks like something else.
        for name in [
            "007",
            "1_000",
            "0x10",
            "1e5",
            "1.0",
            "yes",
            "off",
            "true",
            ".inf",
            "12:30",
            "2024-01-01",
        ] {
            assert_eq!(read(name).as_deref(), Some(name));
        }
        assert_eq!(read("'null'").as_deref(), Some("null"));
        assert_eq!(read("!!str 1").as_deref(), Some("1"));
        for nothing in ["", "~", "null"] {
            assert_eq!(read(nothing), None);
        }
        // A tag of one `!` is of an application, and changes nothing.
        assert_eq!(read("!binary aGk=").as_deref(), Some("aGk="));

        // Anchors and merge keys: what the element says wins.
        let merged = entries("- &x {path: a, name: n}\n- {<<: *x, path: b}\n");
        let merged = merged.map_err(|e| e.message).unwrap();
        assert_eq!(merged[1].path, "b");
        assert_eq!(merged[1].name.as_deref(), Some("n"));

        // A key given twice is an error, and so is a second document.
        for refused in [
            "- path: a\n  name: b\n  name: b\n",
            "- path: a\n---\n- path: b\n",
        ] {
            assert!(entries(refused).is_err(), "{refused}");
        }
    }

    /// It is read before anything else is known of who sends it.
    #[test]
    fn objects_are_small_and_so_is_what_their_aliases_make() {
        let said = |objects: &str| entries(objects).err().map(|failure| failure.message);
        // As many files as there may be, with names as long as the operator takes.
        let long = |number| format!("- {{path: f{number}, name: {}}}\n", "n".repeat(1024));
        let all: String = (0..MOST).map(long).collect();
        assert_eq!(said(&all), None);
        let more = format!("{all}#{}", " ".repeat(LONGEST));
        assert!(said(&more).unwrap().contains("bytes"));

        let name = "n".repeat(LONGEST / 8);
        let aliases = |count: usize| {
            let rest = (0..count).map(|number| format!("- {{path: f{number}, name: *x}}\n"));
            format!(
                "- {{path: f, name: &x {name}}}\n{}",
                rest.collect::<String>()
            )
        };
        assert_eq!(said(&aliases(6)), None);
        assert!(said(&aliases(8)).is_some());
        // Anchors inside anchors: each keeps what is in those within.
        let deep = format!("{}{}", "&a [".repeat(60), "a,".repeat(1_000));
        assert!(said(&format!("- {{path: f, <<: {deep}")).is_some());
    }
}
