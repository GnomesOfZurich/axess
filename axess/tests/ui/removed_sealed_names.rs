// The sealed checks are not tower layers and their callers are not map
// values: the 0.20 names of the layers and of the values they inserted are
// gone.
use axess::bearer::{BearerTokenLayer, WorkloadIdentity};
use axess::service_secret::{ServiceCaller, ServiceSecretLayer};

fn main() {
    let _ = std::any::type_name::<(ServiceCaller, ServiceSecretLayer)>();
    let _ = std::any::type_name::<(WorkloadIdentity, BearerTokenLayer)>();
}
