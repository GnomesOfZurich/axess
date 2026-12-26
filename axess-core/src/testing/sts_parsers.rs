//! The readers of the two documents AWS STS answers with, private to the
//! crate. The fuzz crate reaches them here. Nothing here is for an
//! application.

use crate::workload::outbound::cloud_sts::aws::{
    AssumeRoleWithWebIdentityResponse, StsErrorFields, parse_success,
};

/// The answer a success document holds; `None` when it is refused.
pub fn read_sts_answer(body: &str) -> Option<AssumeRoleWithWebIdentityResponse> {
    parse_success(body).ok()
}

/// What a refusal's document says, each field as the document writes it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct StsRefusalFields {
    /// `Type` of the root's `Error`.
    pub fault_type: Option<String>,
    /// `Code` of the root's `Error`.
    pub code: Option<String>,
    /// `Message` of the root's `Error`.
    pub message: Option<String>,
    /// The request id element of the root.
    pub request_id: Option<String>,
}

/// The fields of a refusal's document, or of as much of one as was read.
pub fn read_sts_refusal(body: &str) -> StsRefusalFields {
    let read = StsErrorFields::read(body);
    StsRefusalFields {
        fault_type: read.fault_type,
        code: read.code,
        message: read.message,
        request_id: read.request_id,
    }
}
