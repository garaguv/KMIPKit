//! The two halves of KMIPKit in Kubernetes, one program
//! (`docs/kubernetes.md`): the operator, which makes what the resources of
//! [`api`] declare true, and the provider of the Secrets Store CSI Driver,
//! which gives a pod objects of a KMS as files.

// The columns of each CRD are of the same type.
#[allow(clippy::duplicated_attributes)]
pub mod api;
pub mod bounds;
pub mod csi;
pub mod kms;
pub mod operator;

/// The provider interface of the Secrets Store CSI Driver, made from
/// `proto/service.proto` when this is built.
#[allow(missing_docs, clippy::all)]
pub mod v1alpha1 {
    tonic::include_proto!("v1alpha1");
}
