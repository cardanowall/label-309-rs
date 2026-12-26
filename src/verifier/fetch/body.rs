//! A body between a stream and one piece of memory.

use std::io::Read;

use super::egress::{BodyFailed, EgressBody};

/// `bytes` as the body of a transport answer.
#[must_use]
pub fn body_of_bytes(bytes: Vec<u8>) -> Box<dyn Read + Send> {
    Box::new(std::io::Cursor::new(bytes))
}

/// The whole of a body in one piece of memory. Only for a body that is known
/// to be small enough to hold: one that is read through the recording egress
/// is never longer than the byte ceiling of its call.
///
/// # Errors
///
/// The body failed; the failure itself is the result of the call that
/// handed the body out.
pub fn collect_body(body: &mut EgressBody<'_>) -> Result<Vec<u8>, BodyFailed> {
    let mut whole = Vec::new();
    while let Some(piece) = body.next_piece()? {
        whole.extend_from_slice(piece);
    }
    Ok(whole)
}
