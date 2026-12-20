// A request proof verified under the key it carries is a `CarriedKeyProof`,
// not a `VerifiedRequestProof`: it becomes one only once its key is compared
// with the key expected for the device.
use axess_factors::key_proof::{CarriedKeyProof, VerifiedRequestProof};

fn trusted(carried: CarriedKeyProof) -> VerifiedRequestProof {
    carried
}

fn main() {}
