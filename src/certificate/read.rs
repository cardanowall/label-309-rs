//! Reading a certificate file.
//!
//! [`read_inclusion_certificate`] takes any JSON value and answers with either
//! the certificate, typed, or the first thing that keeps the value from being
//! one. Each field is stated once below (its name, whether the file must
//! carry it, and the values it may hold) in the order of the companion
//! document, which is also the order defects are found in: the rejection
//! names the first one.
//!
//! Rules that hold for every field:
//!
//! - a member that is `null` reads as a member that is absent;
//! - members this version does not know are ignored and not handed on;
//! - a number is read by its value, so `309.0` is the integer 309, while a
//!   text or a boolean is never a number.
//!
//! What the reader settles is whether the file is a certificate. Whether an
//! item proves anything (its index lies in the tree, its leaf and proof are
//! digests, the proof folds to the root) is the verifier's question, answered
//! per item, so one bad item does not hide the verdicts of the others.

use serde_json::{Map, Value};

use crate::poe_standard::PathSegment;

use super::constants::{CERTIFICATE_TREE_ALG, INCLUSION_CERTIFICATE_FORMAT_V1, METADATA_LABEL_309};
use super::field_rules::{
    block_time_iso, digest_from_hex, is_transaction_hash, ANCHOR_CHAIN, MAX_BLOCK_TIME, MAX_COUNT,
    MAX_TREE_SIZE,
};
use super::types::{
    InclusionCertificateAnchor, InclusionCertificateItem, InclusionCertificateMerkle,
    InclusionCertificateRejection, InclusionCertificateRejectionReason as Reason,
    InclusionCertificateV1, InclusionCertificateVerification,
};

/// The certificate a JSON value is.
///
/// # Errors
///
/// The first defect that keeps the value from being a certificate this
/// version reads, and where it is.
pub fn read_inclusion_certificate(
    input: &Value,
) -> Result<InclusionCertificateV1, InclusionCertificateRejection> {
    certificate(input, &mut Path::default())
}

// -----------------------------------------------------------------------------
// The certificate, field by field
// -----------------------------------------------------------------------------

fn certificate(value: &Value, path: &mut Path) -> Reading<InclusionCertificateV1> {
    let mut member = Members::of(value, path, Reason::NotAnObject)?;
    Ok(InclusionCertificateV1 {
        format: member.required(
            "format",
            only_text(INCLUSION_CERTIFICATE_FORMAT_V1, Reason::UnsupportedFormat),
        )?,
        generated_at: member.optional("generated_at", text)?,
        anchor: member.required("anchor", anchor)?,
        merkle: member.required("merkle", merkle)?,
        items: member.required("items", at_least_one(list_of(item), Reason::NoItems))?,
        claim: member.required("claim", text)?,
        verification: member.required("verification", verification)?,
    })
}

fn anchor(value: &Value, path: &mut Path) -> Reading<InclusionCertificateAnchor> {
    let mut member = Members::of(value, path, Reason::InvalidField)?;
    let chain = member.required("chain", only_text(ANCHOR_CHAIN, Reason::UnsupportedAnchor))?;
    let network = member.required("network", text)?;
    let tx_hash = member.required("tx_hash", text_that(is_transaction_hash))?;
    let metadata_label = member.required(
        "metadata_label",
        only_integer(METADATA_LABEL_309, Reason::UnsupportedAnchor),
    )?;
    let block_time = member.required("block_time", natural(0, MAX_BLOCK_TIME))?;
    Ok(InclusionCertificateAnchor {
        chain,
        network,
        tx_hash,
        metadata_label,
        block_time,
        // The rendering is a function of the time, so exactly one text is
        // right.
        block_time_iso: member.required(
            "block_time_iso",
            only_text(&block_time_iso(block_time), Reason::InvalidField),
        )?,
        block_height: member.optional("block_height", count)?,
        slot: member.optional("slot", count)?,
        confirmations_at_generation: member.optional("confirmations_at_generation", count)?,
        explorer_urls: member.optional("explorer_urls", list_of(text))?,
    })
}

fn merkle(value: &Value, path: &mut Path) -> Reading<InclusionCertificateMerkle> {
    let mut member = Members::of(value, path, Reason::InvalidField)?;
    Ok(InclusionCertificateMerkle {
        tree_alg: member.required(
            "tree_alg",
            only_text(CERTIFICATE_TREE_ALG, Reason::UnsupportedTreeAlg),
        )?,
        root: member.required("root", text_that(is_digest))?,
        tree_size: member.required("tree_size", tree_size)?,
        leaves_list_uri: member.optional("leaves_list_uri", text)?,
        leaves_list_url: member.optional("leaves_list_url", text)?,
    })
}

fn item(value: &Value, path: &mut Path) -> Reading<InclusionCertificateItem> {
    let mut member = Members::of(value, path, Reason::InvalidField)?;
    Ok(InclusionCertificateItem {
        leaf: member.required("leaf", text)?,
        leaf_alg: member.optional("leaf_alg", text)?,
        // Any integer reads: a producer writes -1 for a target it did not
        // find.
        index: member.required("index", integer(-SAFE, SAFE))?,
        proof: member.required("proof", list_of(text))?,
        verified: member.required("verified", flag)?,
        label: member.optional("label", text)?,
        error: member.optional("error", text)?,
    })
}

fn verification(value: &Value, path: &mut Path) -> Reading<InclusionCertificateVerification> {
    let mut member = Members::of(value, path, Reason::InvalidField)?;
    Ok(InclusionCertificateVerification {
        method: member.optional("method", text)?,
        independent_tools: member.optional("independent_tools", list_of(text))?,
        requires_issuer_trust: member.optional("requires_issuer_trust", flag)?,
        time_asserted_by: member.optional("time_asserted_by", text)?,
    })
}

// -----------------------------------------------------------------------------
// The parser the fields above are written in
// -----------------------------------------------------------------------------
//
// A reader turns a present value into its typed form or rejects it. The path
// is one list for the whole reading: a step into a member or an element
// pushes its segment and pops it on the way out, so walking a long list
// allocates nothing, and a rejection copies the path as it stands.

/// One step from a value into it.
#[derive(Clone, Copy)]
enum Step {
    Member(&'static str),
    Element(usize),
}

/// The way from the certificate to the value being read.
#[derive(Default)]
struct Path(Vec<Step>);

type Reading<T> = Result<T, InclusionCertificateRejection>;

fn reject<T>(reason: Reason, path: &Path) -> Reading<T> {
    Err(InclusionCertificateRejection {
        reason,
        path: path
            .0
            .iter()
            .map(|step| match *step {
                Step::Member(name) => PathSegment::Key(name.to_string()),
                Step::Element(index) => PathSegment::Index(index),
            })
            .collect(),
    })
}

fn step<T>(
    path: &mut Path,
    segment: Step,
    read: impl FnOnce(&Value, &mut Path) -> Reading<T>,
    value: &Value,
) -> Reading<T> {
    path.0.push(segment);
    let result = read(value, path)?;
    path.0.pop();
    Ok(result)
}

/// The members of one object of the file.
struct Members<'v, 'p> {
    object: &'v Map<String, Value>,
    path: &'p mut Path,
}

impl<'v, 'p> Members<'v, 'p> {
    /// `otherwise` is the reason when `value` is not an object.
    fn of(value: &'v Value, path: &'p mut Path, otherwise: Reason) -> Reading<Self> {
        match value {
            Value::Object(object) => Ok(Self { object, path }),
            _ => reject(otherwise, path),
        }
    }

    fn present(&self, name: &str) -> Option<&'v Value> {
        self.object.get(name).filter(|value| !value.is_null())
    }

    /// The named member, which the file must carry.
    fn required<T>(
        &mut self,
        name: &'static str,
        read: impl FnOnce(&Value, &mut Path) -> Reading<T>,
    ) -> Reading<T> {
        match self.present(name) {
            Some(found) => step(self.path, Step::Member(name), read, found),
            None => {
                self.path.0.push(Step::Member(name));
                reject(Reason::MissingField, self.path)
            }
        }
    }

    /// The named member when the file carries it.
    fn optional<T>(
        &mut self,
        name: &'static str,
        read: impl FnOnce(&Value, &mut Path) -> Reading<T>,
    ) -> Reading<Option<T>> {
        self.present(name)
            .map(|found| step(self.path, Step::Member(name), read, found))
            .transpose()
    }
}

fn text(value: &Value, path: &mut Path) -> Reading<String> {
    match value {
        Value::String(text) => Ok(text.clone()),
        _ => reject(Reason::InvalidField, path),
    }
}

fn flag(value: &Value, path: &mut Path) -> Reading<bool> {
    match value {
        Value::Bool(flag) => Ok(*flag),
        _ => reject(Reason::InvalidField, path),
    }
}

/// The largest integer a JSON number carries exactly in every
/// implementation, which bounds every number of a certificate.
const SAFE: i64 = (1 << 53) - 1;

/// The integer a JSON number stands for, when it stands for one within
/// `-(2^53 - 1) ..= 2^53 - 1`. The spelling does not matter: `309`, `309.0`
/// and `3.09e2` are one number, and `-0` is zero.
fn integral(value: &Value) -> Option<i64> {
    let Value::Number(number) = value else {
        return None;
    };
    let whole = match number.as_i64() {
        Some(whole) => whole,
        // An integer beyond `i64` is beyond every range as well.
        None if number.is_u64() => return None,
        None => {
            let float = number.as_f64()?;
            if float.fract() != 0.0 || float.abs() > SAFE as f64 {
                return None;
            }
            // Within these bounds the conversion is exact.
            float as i64
        }
    };
    (-SAFE..=SAFE).contains(&whole).then_some(whole)
}

/// A JSON number whose value is an integer in `min ..= max`.
fn integer(min: i64, max: i64) -> impl Fn(&Value, &mut Path) -> Reading<i64> {
    move |value, path| match integral(value) {
        Some(whole) if (min..=max).contains(&whole) => Ok(whole),
        _ => reject(Reason::InvalidField, path),
    }
}

/// A JSON number whose value is an integer in `min ..= max`, none of them
/// negative.
fn natural(min: u64, max: u64) -> impl Fn(&Value, &mut Path) -> Reading<u64> {
    move |value, path| {
        let whole = integral(value).and_then(|whole| u64::try_from(whole).ok());
        match whole {
            Some(whole) if (min..=max).contains(&whole) => Ok(whole),
            _ => reject(Reason::InvalidField, path),
        }
    }
}

/// A height, a slot or a number of confirmations.
fn count(value: &Value, path: &mut Path) -> Reading<u64> {
    natural(0, MAX_COUNT)(value, path)
}

fn tree_size(value: &Value, path: &mut Path) -> Reading<usize> {
    let size = natural(1, MAX_TREE_SIZE)(value, path)?;
    // A platform whose addresses are too short for the tree cannot fold its
    // proofs either.
    usize::try_from(size).or_else(|_| reject(Reason::InvalidField, path))
}

fn text_that(holds: fn(&str) -> bool) -> impl Fn(&Value, &mut Path) -> Reading<String> {
    move |value, path| {
        let read = text(value, path)?;
        if holds(&read) {
            Ok(read)
        } else {
            reject(Reason::InvalidField, path)
        }
    }
}

fn is_digest(hex: &str) -> bool {
    digest_from_hex(hex).is_some()
}

/// The one text this version accepts in a field. A value of another type is
/// an invalid field; a text that is not `expected` is rejected with
/// `otherwise`.
fn only_text(
    expected: &str,
    otherwise: Reason,
) -> impl Fn(&Value, &mut Path) -> Reading<String> + '_ {
    move |value, path| {
        let read = text(value, path)?;
        if read == expected {
            Ok(read)
        } else {
            reject(otherwise, path)
        }
    }
}

/// The one number this version accepts in a field, by the same rule.
fn only_integer(expected: u64, otherwise: Reason) -> impl Fn(&Value, &mut Path) -> Reading<u64> {
    move |value, path| {
        let read = integer(-SAFE, SAFE)(value, path)?;
        if u64::try_from(read) == Ok(expected) {
            Ok(expected)
        } else {
            reject(otherwise, path)
        }
    }
}

fn list_of<T>(
    element: impl Fn(&Value, &mut Path) -> Reading<T>,
) -> impl Fn(&Value, &mut Path) -> Reading<Vec<T>> {
    move |value, path| match value {
        Value::Array(entries) => entries
            .iter()
            .enumerate()
            .map(|(index, entry)| step(path, Step::Element(index), &element, entry))
            .collect(),
        _ => reject(Reason::InvalidField, path),
    }
}

fn at_least_one<T>(
    list: impl Fn(&Value, &mut Path) -> Reading<Vec<T>>,
    otherwise: Reason,
) -> impl Fn(&Value, &mut Path) -> Reading<Vec<T>> {
    move |value, path| {
        let entries = list(value, path)?;
        if entries.is_empty() {
            reject(otherwise, path)
        } else {
            Ok(entries)
        }
    }
}
