//! The record body a transaction carries.

use crate::verifier::cbor_walker::{reassemble_label_309_value, unwrap_auxiliary_data, TxSlices};
use crate::verifier::types::VerifierIssue;

/// What a transaction carries under metadata label 309.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CarriedRecordBody {
    /// The record body, reassembled from its chunks.
    Carried(Vec<u8>),
    /// The transaction carries no metadata under label 309.
    Absent,
    /// The auxiliary data cannot be read.
    Malformed(String),
    /// The value under label 309 is not the chunk array a record is carried
    /// in. The issue is the one the structural layer raises for it.
    Unassembled(VerifierIssue),
}

/// The record body a transaction carries under metadata label 309, read from
/// the parts of a transaction that is already bound to its hash.
#[must_use]
pub fn record_body_carried_by(components: &TxSlices) -> CarriedRecordBody {
    let label_309 = match &components.aux_data {
        None => None,
        Some(aux) => match unwrap_auxiliary_data(aux) {
            Ok(unwrapped) => unwrapped.label_309_value,
            Err(error) => return CarriedRecordBody::Malformed(error.message),
        },
    };
    let Some(label_309) = label_309 else {
        return CarriedRecordBody::Absent;
    };
    match reassemble_label_309_value(&label_309) {
        Ok(body) => CarriedRecordBody::Carried(body),
        Err(error) => CarriedRecordBody::Unassembled(VerifierIssue::new(
            error.code,
            Vec::new(),
            error.message,
        )),
    }
}
