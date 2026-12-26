//! The issues of one run, and what they mean for the verdict.
//!
//! The report's issue list merges the structural validator's output with
//! every verifier-layer code the run raises. Each issue gets a class where it
//! is raised, and the verdict follows from the classes:
//!
//! - `Record`: the record is wrong, whoever verifies it. Verdict `failed`.
//! - `Run`: this run could not establish something. Verdict `unverifiable`.
//!
//! Most codes always mean the same thing, so the class has a default by code.
//! The exception is passed in at the place that knows better: a failure that
//! cannot tell a wrong credential from tampered bytes is `Run` there and
//! `Record` once another copy proved the credential right.

use std::cell::RefCell;

use crate::poe_standard::{ErrorCode, PathSegment, Severity, ValidationIssue};
use crate::verifier::types::{compare_verifier_issues, Verdict, VerifierIssue};

/// What an error-severity issue says about the verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IssueClass {
    /// The record is wrong.
    Record,
    /// The run could not establish something: the network, a provider, a
    /// policy of this deployment, or the credentials the caller brought.
    Run,
}

/// The class an issue of `code` has unless the place that raises it knows
/// better.
#[must_use]
pub const fn default_issue_class(code: ErrorCode) -> IssueClass {
    match code {
        // The network, a provider, or a policy of this deployment.
        ErrorCode::TxNotFound
        | ErrorCode::ProviderUnavailable
        | ErrorCode::TxIntegrityMismatch
        | ErrorCode::ContentUnavailable
        | ErrorCode::ContentFetchLimitExceeded
        | ErrorCode::CiphertextUnavailable
        | ErrorCode::MerkleLeavesUnavailable
        | ErrorCode::UriTargetForbidden
        // The credentials the caller brought.
        | ErrorCode::WrongRecipientKey
        | ErrorCode::WrongDecryptionInputShape
        | ErrorCode::EncPassphraseEmpty
        | ErrorCode::EncPassphraseUnnormalizable
        | ErrorCode::KdfDerivationFailed => IssueClass::Run,
        _ => IssueClass::Record,
    }
}

/// A text segment of an issue path: a map key.
pub(crate) fn key(name: &str) -> PathSegment {
    PathSegment::Key(name.to_string())
}

/// A numeric segment of an issue path: an index into a list.
pub(crate) const fn at(index: usize) -> PathSegment {
    PathSegment::Index(index)
}

/// The issues of one run. Pipeline steps append; the report sorts once.
#[derive(Debug, Default)]
pub struct IssueSink {
    entries: RefCell<Vec<(VerifierIssue, IssueClass)>>,
}

impl IssueSink {
    /// An empty sink.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Add an issue with the severity and class its code has by default.
    pub fn add(&self, code: ErrorCode, path: Vec<PathSegment>, message: impl Into<String>) {
        self.add_as(code, path, message, None, None);
    }

    /// Add an issue. `severity` is a promoted reading of a code that has two
    /// (no code may be softened below its registry severity); `class` is set
    /// by a place that knows better than the default of the code.
    pub fn add_as(
        &self,
        code: ErrorCode,
        path: Vec<PathSegment>,
        message: impl Into<String>,
        severity: Option<Severity>,
        class: Option<IssueClass>,
    ) {
        self.entries.borrow_mut().push((
            VerifierIssue {
                path,
                code,
                severity: severity.unwrap_or(code.severity()),
                message: message.into(),
            },
            class.unwrap_or(default_issue_class(code)),
        ));
    }

    /// As [`IssueSink::add`], unless the sink already holds an issue with the
    /// same code, path and severity: two steps may conclude the same fact
    /// about the same place, and the report carries it once.
    pub fn add_once(&self, code: ErrorCode, path: Vec<PathSegment>, message: impl Into<String>) {
        let severity = code.severity();
        let duplicate = self.entries.borrow().iter().any(|(issue, _)| {
            issue.code == code && issue.severity == severity && issue.path == path
        });
        if !duplicate {
            self.add(code, path, message);
        }
    }

    /// Issues raised elsewhere (the structural validator), each of its code's
    /// default class.
    pub fn push_all(&self, issues: &[ValidationIssue]) {
        let mut entries = self.entries.borrow_mut();
        for issue in issues {
            entries.push((VerifierIssue::from(issue), default_issue_class(issue.code)));
        }
    }

    /// As [`IssueSink::push_all`], for issues that already have the report's
    /// form.
    pub fn push_all_issues(&self, issues: Vec<VerifierIssue>) {
        let mut entries = self.entries.borrow_mut();
        for issue in issues {
            let class = default_issue_class(issue.code);
            entries.push((issue, class));
        }
    }

    /// The issues in the order of a report: by path, and by the registry
    /// order of the code under one path.
    #[must_use]
    pub fn sorted(&self) -> Vec<VerifierIssue> {
        let mut issues: Vec<VerifierIssue> = self
            .entries
            .borrow()
            .iter()
            .map(|(issue, _)| issue.clone())
            .collect();
        issues.sort_by(compare_verifier_issues);
        issues
    }

    /// The class the run gave to its issues of `code`: `Record` when one of
    /// them is held against the record, `None` when it raised no such issue.
    /// A caller that acts on one finding of a run (an exit status, say) reads
    /// the weight of the finding here, where the place that raised it put it,
    /// instead of keeping a table of codes of its own.
    #[must_use]
    pub fn class_of(&self, code: ErrorCode) -> Option<IssueClass> {
        let mut found = None;
        for (issue, class) in self.entries.borrow().iter() {
            if issue.code != code {
                continue;
            }
            if *class == IssueClass::Record {
                return Some(IssueClass::Record);
            }
            found = Some(IssueClass::Run);
        }
        found
    }

    /// The verdict the issues allow: `valid`, `unverifiable` or `failed`.
    /// Only error severity counts, and an error about the record outweighs
    /// any number of errors about the run.
    #[must_use]
    pub fn verdict(&self) -> Verdict {
        let mut saw_run_error = false;
        for (issue, class) in self.entries.borrow().iter() {
            if issue.severity != Severity::Error {
                continue;
            }
            if *class == IssueClass::Record {
                return Verdict::Failed;
            }
            saw_run_error = true;
        }
        if saw_run_error {
            Verdict::Unverifiable
        } else {
            Verdict::Valid
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_class_of_a_code_is_the_one_given_where_it_was_raised() {
        let issues = IssueSink::new();
        assert_eq!(issues.class_of(ErrorCode::TamperedCiphertext), None);

        // A copy that does not open under a credential nobody proved right:
        // the run cannot tell why, whatever the default of the code is.
        issues.add_as(
            ErrorCode::TamperedCiphertext,
            vec![key("items"), at(0), key("enc")],
            "no passphrase opens the copy",
            None,
            Some(IssueClass::Run),
        );
        assert_eq!(
            issues.class_of(ErrorCode::TamperedCiphertext),
            Some(IssueClass::Run)
        );
        assert_eq!(issues.class_of(ErrorCode::TamperedHeader), None);

        // The same code about another item, held against the record: one such
        // issue is enough.
        issues.add(
            ErrorCode::TamperedCiphertext,
            vec![key("items"), at(1), key("enc")],
            "the bytes at their address do not decrypt",
        );
        assert_eq!(
            issues.class_of(ErrorCode::TamperedCiphertext),
            Some(IssueClass::Record)
        );
    }
}
