//! The operator: a controller for each resource of [`crate::api`], which
//! looks at the KMS, does what is missing and says it in the status.
//!
//! It watches its own resources and never a Secret: watching one kind of
//! object is reading all of them. The Secrets it needs, it asks for by name,
//! each time, and keeps none.

use std::collections::BTreeMap;
use std::fmt::Debug;
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use futures_util::StreamExt;
use k8s_openapi::ByteString;
use k8s_openapi::api::core::v1::Secret as KubeSecret;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::{Condition, Time};
use k8s_openapi::jiff::Timestamp;
use kmipkit::Secret;
use kmipkit::protocol::Identifier;
use kube::api::{ObjectMeta, Patch, PatchParams, PostParams};
use kube::runtime::controller::{Action, Config, Controller};
use kube::runtime::reflector::{ObjectRef, Store};
use kube::runtime::{Predicate, WatchStreamExt, predicates, reflector, watcher};
use kube::{Api, Client, Resource, ResourceExt};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::json;
use tokio::runtime::Handle;
use tokio::signal::unix::{SignalKind, signal};
use zeroize::Zeroize;

use crate::api::{
    ConnectionStatus, DeletionPolicy, KmipConnection, KmipObject, KmipSyncedSecret, ObjectStatus,
    Origin, SyncedSecretStatus,
};
use crate::bounds::{Bounds, Turns};
use crate::kms::{self, Credentials, Failure, SECRET_NOT_FOUND};

/// What keeps a KmipObject with `deletionPolicy: Destroy` until its object is
/// destroyed.
pub const FINALIZER: &str = "kmipkit.github.io/destroy";

/// The `uniqueIdentifierType` of an object that the server names by a *Reference*.
const REFERENCE: &str = "Reference";

/// The soonest something that fails is tried again.
const SOONEST: Duration = Duration::from_secs(5);

/// What a reconciler needs.
pub struct Operator {
    /// The API server.
    pub client: Client,
    /// What each look may take.
    pub bounds: Bounds,
}

impl From<kube::Error> for Failure {
    fn from(error: kube::Error) -> Failure {
        match error {
            kube::Error::Api(status) if status.code == 403 => Failure::new(
                "Forbidden",
                format!(
                    "{}. The operator reads and writes Secrets only where it is told to: bind the \
                     ClusterRole kmipkit-secrets to it in this namespace (docs/kubernetes.md)",
                    status.message
                ),
            ),
            kube::Error::Api(status) => Failure::new("KubernetesRefused", status.message.clone()),
            error => Failure::new("KubernetesUnreachable", error.to_string()),
        }
    }
}

/// Erases the values of a Secret read from the API server or sent to it.
fn wipe(secret: &mut KubeSecret) {
    for value in secret.data.iter_mut().flat_map(BTreeMap::values_mut) {
        value.0.zeroize();
    }
}

/// The contents of a Secret of `namespace`.
async fn contents(
    client: &Client,
    namespace: &str,
    name: &str,
) -> Result<BTreeMap<String, Vec<u8>>, Failure> {
    let secret = Api::<KubeSecret>::namespaced(client.clone(), namespace)
        .get_opt(name)
        .await?;
    let secret = secret.ok_or_else(|| {
        Failure::new(
            SECRET_NOT_FOUND,
            format!("there is no Secret {name:?} in this namespace"),
        )
    })?;
    Ok(secret
        .data
        .unwrap_or_default()
        .into_iter()
        .map(|(key, value)| (key, value.0))
        .collect())
}

/// The connection `name` of `namespace`: that one, and no other's.
pub async fn connection(
    client: &Client,
    namespace: &str,
    name: &str,
) -> Result<KmipConnection, Failure> {
    let found = Api::<KmipConnection>::namespaced(client.clone(), namespace)
        .get_opt(name)
        .await?;
    found.ok_or_else(|| {
        Failure::new(
            "ConnectionNotFound",
            format!("there is no KmipConnection {name:?} in this namespace"),
        )
    })
}

/// Runs `work` with a client of `connection`, on a thread that may wait: the
/// library is synchronous. The connection is closed after it. If this is
/// dropped before it ends, the thread asks nothing more of the KMS.
pub async fn with_kms<T: Send + 'static>(
    connection: KmipConnection,
    who: Credentials,
    bounds: Bounds,
    work: impl FnOnce(&mut kmipkit::Client) -> Result<T, Failure> + Send + 'static,
) -> Result<T, Failure> {
    let here = Arc::new(());
    let waits = Arc::downgrade(&here);
    let done =
        tokio::task::spawn_blocking(move || kms::with(&connection.spec, who, &bounds, waits, work))
            .await;
    drop(here);
    done.unwrap_or_else(|_| {
        Err(Failure::new(
            "Internal",
            "the call to the KMS ended abruptly",
        ))
    })
}

impl Operator {
    async fn kms<T: Send + 'static>(
        &self,
        namespace: &str,
        name: &str,
        work: impl FnOnce(&mut kmipkit::Client) -> Result<T, Failure> + Send + 'static,
    ) -> Result<T, Failure> {
        let connection = connection(&self.client, namespace, name).await?;
        self.kms_of(namespace, connection, work).await
    }

    async fn kms_of<T: Send + 'static>(
        &self,
        namespace: &str,
        connection: KmipConnection,
        work: impl FnOnce(&mut kmipkit::Client) -> Result<T, Failure> + Send + 'static,
    ) -> Result<T, Failure> {
        let who = Credentials::new(
            contents(&self.client, namespace, &connection.spec.secret_name).await?,
        )?;
        with_kms(connection, who, self.bounds, work).await
    }
}

/// The condition `Ready` that `outcome` makes of the ones before: a success
/// with nothing new to say (`None`) leaves the words of the last one.
fn ready(
    before: &[Condition],
    generation: Option<i64>,
    outcome: &Result<Option<(&str, String)>, Failure>,
) -> Vec<Condition> {
    let last = before.iter().find(|condition| condition.type_ == "Ready");
    let (status, reason, message) = match outcome {
        Ok(Some((reason, message))) => ("True", (*reason).to_string(), kms::short(message.clone())),
        Ok(None) => match last.filter(|last| last.status == "True") {
            Some(last) => ("True", last.reason.clone(), last.message.clone()),
            None => (
                "True",
                "AsDeclared".into(),
                "the KMS has what is declared".into(),
            ),
        },
        Err(failure) => ("False", failure.reason.clone(), failure.message.clone()),
    };
    let since = last
        .filter(|last| last.status == status)
        .map(|last| last.last_transition_time.clone());
    vec![Condition {
        type_: "Ready".into(),
        status: status.into(),
        reason,
        message,
        observed_generation: generation,
        last_transition_time: since.unwrap_or_else(|| Time(Timestamp::now())),
    }]
}

/// When to look again: every `refresh` seconds, and sooner while it fails,
/// waiting each time as long as it has been failing.
fn next(conditions: &[Condition], refresh: u32) -> Action {
    let refresh = Duration::from_secs(refresh.into());
    let failing = conditions
        .iter()
        .find(|condition| condition.status != "True");
    Action::requeue(failing.map_or(refresh, |condition| {
        let seconds = Timestamp::now().as_second() - condition.last_transition_time.0.as_second();
        Duration::from_secs(seconds.max(0).unsigned_abs())
            .max(SOONEST)
            .min(refresh)
    }))
}

/// Writes the status, if it changed, and a line in the log if its condition
/// did.
async fn report<K, S>(
    api: &Api<K>,
    of: &K,
    before: Option<&S>,
    now: &S,
    conditions: impl Fn(&S) -> &[Condition],
) -> Result<(), kube::Error>
where
    K: Resource<DynamicType = ()> + Clone + Debug + DeserializeOwned,
    S: Serialize + PartialEq,
{
    if before == Some(now) {
        return Ok(());
    }
    let said = |status: &S| {
        conditions(status)
            .first()
            .map(|one| (one.reason.clone(), one.message.clone()))
    };
    if let Some((reason, message)) =
        said(now).filter(|now| before.and_then(said).as_ref() != Some(now))
    {
        log::info!(
            "{} {}/{}: {reason}: {message}",
            K::kind(&()),
            of.namespace().unwrap_or_default(),
            of.name_any()
        );
    }
    api.patch_status(
        &of.name_any(),
        &PatchParams::default(),
        &Patch::Merge(json!({"status": now})),
    )
    .await?;
    Ok(())
}

/// Tries a connection.
pub async fn reconcile_connection(
    one: Arc<KmipConnection>,
    operator: Arc<Operator>,
) -> Result<Action, kube::Error> {
    let namespace = one.namespace().unwrap_or_default();
    let before = one.status.clone().unwrap_or_default();
    let answer = operator
        .kms_of(&namespace, KmipConnection::clone(&one), kms::check)
        .await;
    let version = answer.as_ref().ok().map(|(version, _)| version.to_string());
    let outcome = answer.map(|(version, note)| {
        let said = format!("the server speaks KMIP {version}{note}");
        Some(("Connected", said))
    });
    let now = ConnectionStatus {
        kmip_version: version,
        conditions: ready(&before.conditions, one.metadata.generation, &outcome),
    };
    let api = Api::namespaced(operator.client.clone(), &namespace);
    report(&api, &*one, one.status.as_ref(), &now, |status| {
        &status.conditions
    })
    .await?;
    Ok(next(&now.conditions, one.spec.refresh_seconds))
}

/// Puts the finalizer on `one`, or takes it off.
async fn finalize(api: &Api<KmipObject>, one: &KmipObject, on: bool) -> Result<(), kube::Error> {
    let mut all: Vec<&str> = one
        .finalizers()
        .iter()
        .map(String::as_str)
        .filter(|name| *name != FINALIZER)
        .collect();
    if on {
        all.push(FINALIZER);
    }
    // With its version: a list somebody else has just changed is not lost.
    let patch =
        json!({"metadata": {"finalizers": all, "resourceVersion": one.metadata.resource_version}});
    api.patch_metadata(
        &one.name_any(),
        &PatchParams::default(),
        &Patch::Merge(patch),
    )
    .await?;
    Ok(())
}

/// Makes the object of the KMS be there; destroys it when the resource goes,
/// if it says so.
pub async fn reconcile_object(
    one: Arc<KmipObject>,
    operator: Arc<Operator>,
) -> Result<Action, kube::Error> {
    let namespace = one.namespace().unwrap_or_default();
    let api: Api<KmipObject> = Api::namespaced(operator.client.clone(), &namespace);
    let before = one.status.clone().unwrap_or_default();
    let known: Vec<String> = [
        &before.unique_identifier,
        &before.public_key_unique_identifier,
    ]
    .into_iter()
    .flatten()
    .cloned()
    .collect();
    let destroys = one.spec.deletion_policy == DeletionPolicy::Destroy;
    let held = one.finalizers().iter().any(|name| name == FINALIZER);
    let spec = one.spec.clone();

    if one.metadata.deletion_timestamp.is_some() {
        if !held {
            return Ok(Action::await_change());
        }
        let of_kind = match before.unique_identifier_type.as_deref() {
            Some(REFERENCE) => Identifier::Reference,
            _ => Identifier::Id,
        };
        // Nothing was ever seen: nothing to destroy, and no KMS to wait for.
        if destroys && !known.is_empty() {
            let destroyed = operator
                .kms(&namespace, &one.spec.connection, move |client| {
                    let known: Vec<_> = known.into_iter().map(of_kind).collect();
                    kms::destroy(client, &spec, &known)
                })
                .await;
            match destroyed {
                Ok(ids) => log::info!(
                    "KmipObject {namespace}/{}: destroyed {ids:?}",
                    one.name_any()
                ),
                Err(failure) => {
                    let failure = Failure::new(
                        &failure.reason,
                        format!(
                            "not destroyed yet, set deletionPolicy to Retain to let it be: {}",
                            failure.message
                        ),
                    );
                    let conditions =
                        ready(&before.conditions, one.metadata.generation, &Err(failure));
                    let now = ObjectStatus {
                        conditions,
                        ..before
                    };
                    report(&api, &one, one.status.as_ref(), &now, |status| {
                        &status.conditions
                    })
                    .await?;
                    return Ok(next(&now.conditions, one.spec.refresh_seconds));
                }
            }
        }
        finalize(&api, &one, false).await?;
        return Ok(Action::await_change());
    }
    if destroys != held {
        finalize(&api, &one, destroys).await?;
    }

    let source = one
        .spec
        .secret_data
        .as_ref()
        .map(|secret| secret.value_from.clone());
    let (client, runtime, of) = (
        operator.client.clone(),
        Handle::current(),
        namespace.clone(),
    );
    // Asked for only when there is something to register.
    let value = move || {
        let source =
            source.ok_or_else(|| Failure::new("InvalidSpec", "secretData has no valueFrom"))?;
        let mut all = runtime.block_on(contents(&client, &of, &source.secret_name))?;
        let value = all.remove(&source.key).map(Secret::new);
        all.values_mut().for_each(Zeroize::zeroize);
        value.filter(|value| !value.is_empty()).ok_or_else(|| {
            // It is there: not as one that went once its value was registered.
            Failure::new(
                "InvalidSecret",
                format!(
                    "the Secret {:?} has no {:?}, or it is empty",
                    source.secret_name, source.key
                ),
            )
        })
    };
    let seen = known.clone();
    let ensured = operator
        .kms(&namespace, &one.spec.connection, move |client| {
            kms::ensure(client, &spec, &seen, value)
        })
        .await;
    let now = match ensured {
        Ok(ensured) => {
            let ids: Vec<String> = ensured
                .objects
                .iter()
                .map(|object| object.id.to_string())
                .collect();
            let news = if ensured.created {
                Some(("Created", format!("made in the KMS: {}", ids.join(", "))))
            } else if known.is_empty() {
                let compared = if ensured.uncompared {
                    ". Whether it is the value declared is not known: the Secret with it is not there"
                } else {
                    ""
                };
                Some((
                    "Found",
                    format!("it was in the KMS already: {}{compared}", ids.join(", ")),
                ))
            } else if known != ids {
                Some((
                    "Rotated",
                    format!(
                        "the name leads now to {}; it was {}",
                        ids.join(", "),
                        known.join(", ")
                    ),
                ))
            } else {
                None
            };
            let first = ensured.objects.first();
            ObjectStatus {
                unique_identifier: ids.first().cloned(),
                public_key_unique_identifier: ids.get(1).cloned(),
                unique_identifier_type: first
                    .filter(|object| matches!(object.id, Identifier::Reference(_)))
                    .map(|_| REFERENCE.into()),
                state: first
                    .and_then(|object| object.state)
                    .map(|state| state.to_string()),
                extra_usage: ensured.extra_usage,
                conditions: ready(&before.conditions, one.metadata.generation, &Ok(news)),
            }
        }
        Err(failure) => ObjectStatus {
            conditions: ready(&before.conditions, one.metadata.generation, &Err(failure)),
            ..before
        },
    };
    report(&api, &one, one.status.as_ref(), &now, |status| {
        &status.conditions
    })
    .await?;
    Ok(next(&now.conditions, one.spec.refresh_seconds))
}

/// What a look at a KmipSyncedSecret did.
struct Synced {
    objects: Vec<Origin>,
    /// Those that were revoked, and are given because their identifier is
    /// declared.
    revoked: Vec<String>,
    resource_version: Option<String>,
    drifted: bool,
}

/// Makes the Secret have what the KMS has.
async fn sync(
    one: &KmipSyncedSecret,
    operator: &Operator,
    before: &SyncedSecretStatus,
) -> Result<Synced, Failure> {
    let namespace = one.namespace().unwrap_or_default();
    let wanted = one.spec.data.clone();
    let mut left = operator.bounds.bytes;
    let fetched = operator
        .kms(&namespace, &one.spec.connection, move |client| {
            wanted
                .iter()
                .map(|of| {
                    let (name, id) = (of.name.as_deref(), of.unique_identifier.as_deref());
                    kms::fetch(client, name, id, &mut left).map_err(|error| {
                        Failure::new(&error.reason, format!("{}: {}", of.key, error.message))
                    })
                })
                .collect::<Result<Vec<_>, _>>()
        })
        .await?;
    let keys = || one.spec.data.iter().map(|of| of.key.clone());
    let objects = keys()
        .zip(&fetched)
        .map(|(key, of)| Origin {
            key,
            unique_identifier: of.id.clone(),
        })
        .collect();
    let revoked = keys()
        .zip(&fetched)
        .filter_map(|(key, of)| Some(format!("{key} is {} in the KMS", of.revoked.as_ref()?)))
        .collect();
    let data = keys()
        .zip(fetched.iter().map(|of| ByteString(of.bytes.to_vec())))
        .collect();
    drop(fetched);

    let api: Api<KubeSecret> = Api::namespaced(operator.client.clone(), &namespace);
    let mut wanted = KubeSecret {
        metadata: ObjectMeta {
            name: Some(one.spec.secret_name.clone()),
            labels: Some([("app.kubernetes.io/managed-by".into(), "kmipkit".into())].into()),
            // It goes with this resource, and says whose it is.
            owner_references: one.controller_owner_ref(&()).map(|owner| vec![owner]),
            ..ObjectMeta::default()
        },
        data: Some(data),
        ..KubeSecret::default()
    };
    let written = write(&api, one, &mut wanted, before).await;
    wipe(&mut wanted);
    let (resource_version, drifted) = written?;
    Ok(Synced {
        objects,
        revoked,
        resource_version,
        drifted,
    })
}

/// Writes `wanted` if the Secret is not that already. Gives its version, and
/// whether somebody else had changed or deleted it.
async fn write(
    api: &Api<KubeSecret>,
    one: &KmipSyncedSecret,
    wanted: &mut KubeSecret,
    before: &SyncedSecretStatus,
) -> Result<(Option<String>, bool), Failure> {
    let name = &one.spec.secret_name;
    let ours = before.secret_resource_version.as_ref();
    let Some(mut has) = api.get_opt(name).await? else {
        let mut made = api.create(&PostParams::default(), wanted).await?;
        wipe(&mut made);
        return Ok((made.resource_version(), ours.is_some()));
    };
    let same = has.data == wanted.data;
    wipe(&mut has);
    if !has
        .owner_references()
        .iter()
        .any(|owner| Some(&owner.uid) == one.metadata.uid.as_ref())
    {
        return Err(Failure::new(
            "SecretNotOurs",
            format!(
                "the Secret {name:?} exists and was not made by this resource: it is not touched"
            ),
        ));
    }
    if same {
        return Ok((has.resource_version(), false));
    }
    let drifted = ours.is_some() && ours != has.metadata.resource_version.as_ref();
    // What others wrote in its metadata stays, and its version makes the API
    // server refuse this if it changed since it was read.
    has.data = wanted.data.take();
    let written = api.replace(name, &PostParams::default(), &has).await;
    wipe(&mut has);
    let mut written = written?;
    wipe(&mut written);
    Ok((written.resource_version(), drifted))
}

/// Keeps a Secret in step with the KMS.
pub async fn reconcile_synced(
    one: Arc<KmipSyncedSecret>,
    operator: Arc<Operator>,
) -> Result<Action, kube::Error> {
    if one.metadata.deletion_timestamp.is_some() {
        return Ok(Action::await_change());
    }
    let before = one.status.clone().unwrap_or_default();
    let now = match sync(&one, &operator, &before).await {
        Ok(synced) => {
            let restored =
                "the Secret had been changed or deleted by somebody else, and was put back";
            let news = if !synced.revoked.is_empty() {
                let restored = match synced.drifted {
                    true => format!(". And {restored}"),
                    false => String::new(),
                };
                Some((
                    "Revoked",
                    format!(
                        "the Secret has what the KMS has, by the identifiers declared, but {}{restored}",
                        synced.revoked.join(", ")
                    ),
                ))
            } else if synced.drifted {
                Some(("Restored", restored.to_string()))
            } else if synced.objects != before.objects {
                let all: Vec<String> = synced
                    .objects
                    .iter()
                    .map(|of| format!("{} is {}", of.key, of.unique_identifier))
                    .collect();
                Some((
                    "Synced",
                    format!("the Secret has what the KMS has: {}", all.join(", ")),
                ))
            } else {
                None
            };
            SyncedSecretStatus {
                objects: synced.objects,
                secret_resource_version: synced.resource_version,
                last_drift_time: if synced.drifted {
                    Some(Time(Timestamp::now()))
                } else {
                    before.last_drift_time
                },
                conditions: ready(&before.conditions, one.metadata.generation, &Ok(news)),
            }
        }
        // The Secret stays as it was: a KMS that does not answer stops no pod.
        Err(failure) => SyncedSecretStatus {
            conditions: ready(&before.conditions, one.metadata.generation, &Err(failure)),
            ..before
        },
    };
    let api = Api::namespaced(
        operator.client.clone(),
        &one.namespace().unwrap_or_default(),
    );
    report(&api, &*one, one.status.as_ref(), &now, |status| {
        &status.conditions
    })
    .await?;
    Ok(next(&now.conditions, one.spec.refresh_seconds))
}

/// The resources of `store` that `of` says something about.
fn about<K>(
    store: &Store<K>,
    namespace: Option<String>,
    of: impl Fn(&K) -> bool,
) -> Vec<ObjectRef<K>>
where
    K: Resource<DynamicType = ()> + Clone,
{
    store
        .state()
        .iter()
        .filter(|one| one.namespace() == namespace && of(one))
        .map(|one| ObjectRef::from_obj(&**one))
        .collect()
}

/// A controller that looks at a resource when what it declares changes (its
/// generation, which a deletion raises too) or an annotation does, and not
/// when its status does: a server that never says the same words twice would
/// have the operator wake itself with each status it writes, without a rest.
fn controller<K>(client: &Client) -> Controller<K>
where
    K: Resource<DynamicType = ()> + Clone + Debug + DeserializeOwned + Send + Sync + 'static,
{
    let (reader, writer) = reflector::store();
    let changed = watcher(Api::<K>::all(client.clone()), watcher::Config::default())
        .reflect(writer)
        .applied_objects()
        .predicate_filter(
            predicates::generation.combine(predicates::annotations),
            Default::default(),
        );
    Controller::for_stream(changed, reader)
}

/// Runs a controller until the program is told to end. Each resource waits for
/// a turn of its namespace: the limit of the controller itself is one for all of
/// them, and those of a KMS that is slow would have it whole.
async fn run<K, F>(
    controller: Controller<K>,
    reconcile: fn(Arc<K>, Arc<Operator>) -> F,
    operator: Arc<Operator>,
) where
    K: Resource<DynamicType = ()> + Clone + Debug + DeserializeOwned + Send + Sync + 'static,
    F: Future<Output = Result<Action, kube::Error>> + Send + 'static,
{
    let store = controller.store();
    let turns = Arc::new(Turns::new(&operator.bounds));
    let in_turn = {
        let turns = Arc::clone(&turns);
        move |one: Arc<K>, operator: Arc<Operator>| {
            let (turns, store) = (Arc::clone(&turns), store.clone());
            async move {
                // Any number may wait here: they have nothing in memory yet.
                let namespace = one.namespace().unwrap_or_default();
                let turn = turns.take(&namespace, usize::MAX).await;
                // It may have changed meanwhile, or gone.
                let now = store.get(&ObjectRef::from_obj(&*one));
                let (Some(_turn), Some(one)) = (turn, now) else {
                    return Ok(Action::await_change());
                };
                Box::pin(reconcile(one, operator)).await
            }
        }
    };
    // Those that wait do not begin when the program is told to end.
    match signal(SignalKind::terminate()) {
        Ok(mut end) => drop(tokio::spawn(async move {
            end.recv().await;
            turns.end();
        })),
        Err(error) => log::warn!("the signal to end is not heard: {error}"),
    }
    controller
        .with_config(Config::default().concurrency(0))
        .shutdown_on_signal()
        .run(in_turn, |_, _, _| Action::requeue(SOONEST * 6), operator)
        .for_each(|result| async move {
            if let Err(error) = result {
                log::warn!("{}: {error}", K::kind(&()));
            }
        })
        .await;
}

/// The operator, until the program is told to end.
pub async fn serve(client: Client, bounds: Bounds) {
    let all = watcher::Config::default;
    let operator = Arc::new(Operator {
        client: client.clone(),
        bounds,
    });
    let connections = || Api::<KmipConnection>::all(client.clone());

    let objects = controller::<KmipObject>(&client);
    let store = objects.store();
    // A connection that begins to work, or changes, wakes what waits for it.
    let objects = objects.watches(connections(), all(), move |changed| {
        about(&store, changed.namespace(), |one| {
            one.spec.connection == changed.name_any()
        })
    });

    let synced = controller::<KmipSyncedSecret>(&client);
    let (store, other) = (synced.store(), synced.store());
    let synced = synced
        .watches(connections(), all(), move |changed| {
            about(&store, changed.namespace(), |one| {
                one.spec.connection == changed.name_any()
            })
        })
        // And so does a key seen rotated.
        .watches(
            Api::<KmipObject>::all(client.clone()),
            all(),
            move |changed| {
                about(&other, changed.namespace(), |one| {
                    one.spec.connection == changed.spec.connection
                        && one
                            .spec
                            .data
                            .iter()
                            .any(|of| of.name.as_ref() == Some(&changed.spec.name))
                })
            },
        );

    log::info!("the operator is watching");
    tokio::join!(
        run(
            controller::<KmipConnection>(&client),
            reconcile_connection,
            Arc::clone(&operator)
        ),
        run(objects, reconcile_object, Arc::clone(&operator)),
        run(synced, reconcile_synced, operator),
    );
}
