//! One error type whose kind keeps absent, unreadable, oversized, refused and
//! changed outcomes apart.
use std::{fmt, io};

/// What kind of outcome an [`Error`] reports. Callers decide on the kind; the
/// operation text and OS cause are for people.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum ErrorKind {
    /// The named directory, file or process does not exist.
    Absent,
    /// The object exists but could not be opened, queried or read.
    Unreadable,
    /// The file holds more than the caller's byte bound.
    Oversized,
    /// The object exists but its owner, protection or type is not the private,
    /// current-user form required.
    SecurityRefusal,
    /// The caller passed a name or value this crate never interprets, such as
    /// a nested or ambiguous leaf name or a relative directory path.
    InvalidInput,
    /// The observed object changed or exited while it was being verified, or
    /// is not the one expected.
    Changed,
}

impl ErrorKind {
    fn describe(self) -> &'static str {
        match self {
            Self::Absent => "absent",
            Self::Unreadable => "unreadable",
            Self::Oversized => "exceeds its size bound",
            Self::SecurityRefusal => "refused by security policy",
            Self::InvalidInput => "invalid input",
            Self::Changed => "changed during verification",
        }
    }
}

/// A failed verification or read: its [`ErrorKind`], the operation that
/// failed, and the operating-system cause when there is one.
#[derive(Debug)]
pub struct Error {
    kind: ErrorKind,
    operation: &'static str,
    source: Option<io::Error>,
}

impl Error {
    #[cfg_attr(
        not(windows),
        allow(dead_code, reason = "Only Windows builds raise errors.")
    )]
    pub(crate) fn new(kind: ErrorKind, operation: &'static str) -> Self {
        Self {
            kind,
            operation,
            source: None,
        }
    }

    #[cfg_attr(
        not(windows),
        allow(dead_code, reason = "Only Windows builds raise errors.")
    )]
    pub(crate) fn with_source(kind: ErrorKind, operation: &'static str, source: io::Error) -> Self {
        Self {
            kind,
            operation,
            source: Some(source),
        }
    }

    /// The same cause, reported as `kind` from `operation`.
    #[cfg_attr(
        not(windows),
        allow(dead_code, reason = "Only Windows builds raise errors.")
    )]
    pub(crate) fn reclassify(self, kind: ErrorKind, operation: &'static str) -> Self {
        Self {
            kind,
            operation,
            ..self
        }
    }

    /// The kind of outcome, for the caller's decision.
    pub fn kind(&self) -> ErrorKind {
        self.kind
    }

    /// What was being done when this failed.
    pub fn operation(&self) -> &'static str {
        self.operation
    }

    /// The Windows error code behind this failure, when there is one.
    pub fn raw_os_error(&self) -> Option<i32> {
        self.source.as_ref().and_then(io::Error::raw_os_error)
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.operation, self.kind.describe())?;
        if let Some(source) = &self.source {
            write!(f, ": {source}")?;
        }
        Ok(())
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.source
            .as_ref()
            .map(|source| source as &(dyn std::error::Error + 'static))
    }
}
