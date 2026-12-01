//! Stable failure surface of the OpenIDA kernel.
//!
//! Every public operation returns [`Result`], and every failure carries a code
//! that callers can compare instead of parsing prose. The code stays the same
//! when the message is reworded or translated.
//!
//! The code is not chosen by the caller: it is derived from a [`Failure`]
//! variant, and a failure is built only through the fixed factories. An owner
//! failure is projected with [`IdaError::from_owner`], which maps the owner's
//! documented code onto a known variant instead of accepting an arbitrary
//! string from product code.

use std::fmt;

/// Result of one kernel operation.
pub type Result<T> = std::result::Result<T, IdaError>;

/// Failure class behind one stable code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Failure {
    /// The file is not a decodable container.
    Parse,
    /// An offset, length or handle is outside the file.
    Range,
    /// The format or feature is recognised but not implemented.
    Unsupported,
    /// A read, write or unexpected failure.
    Io,
    /// A declared length exceeds a decoder budget.
    Budget,
    /// The session handle is closed or unknown.
    HandleInvalid,
}

impl Failure {
    /// Stable wire code; the only place a code string exists.
    fn code(self) -> &'static str {
        match self {
            Self::Parse => "binary/parse",
            Self::Range => "binary/range",
            Self::Unsupported => "binary/unsupported",
            Self::Io => "binary/io",
            Self::Budget => "binary/budget",
            Self::HandleInvalid => "handle/invalid",
        }
    }

    /// Maps a documented owner code onto its variant; an unknown code degrades
    /// to I/O, the same way an unknown transport message does.
    fn from_owner_code(code: &'static str) -> Self {
        match code {
            "binary/parse" => Self::Parse,
            "binary/range" => Self::Range,
            "binary/unsupported" => Self::Unsupported,
            "binary/io" => Self::Io,
            "binary/budget" => Self::Budget,
            "handle/invalid" => Self::HandleInvalid,
            _ => Self::Io,
        }
    }
}

/// Stable failure with a comparable code and a human-readable message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdaError {
    failure: Failure,
    message: String,
}

impl IdaError {
    fn of(failure: Failure, message: impl Into<String>) -> Self {
        Self { failure, message: message.into() }
    }

    /// A recognised container could not be decoded.
    pub fn parse(message: impl Into<String>) -> Self {
        Self::of(Failure::Parse, message)
    }

    /// An offset, length or handle falls outside what the file provides.
    pub fn range(message: impl Into<String>) -> Self {
        Self::of(Failure::Range, message)
    }

    /// The file or feature is not supported by this build.
    pub fn unsupported(message: impl Into<String>) -> Self {
        Self::of(Failure::Unsupported, message)
    }

    /// The file could not be read or written.
    pub fn io(message: impl Into<String>) -> Self {
        Self::of(Failure::Io, message)
    }

    /// A declared length is over the byte budget a decoder allows.
    pub fn budget(message: impl Into<String>) -> Self {
        Self::of(Failure::Budget, message)
    }

    /// The session handle is closed or unknown.
    pub fn handle_invalid(message: impl Into<String>) -> Self {
        Self::of(Failure::HandleInvalid, message)
    }

    /// The stable code, such as `binary/parse`.
    pub fn code(&self) -> &'static str {
        self.failure.code()
    }

    /// The human-readable message without the code prefix.
    pub fn message(&self) -> &str {
        &self.message
    }

    /// Projects a failure whose owner only exposes a code string.
    pub(crate) fn from_owner(code: &'static str, message: impl Into<String>) -> Self {
        Self::of(Failure::from_owner_code(code), message)
    }
}

impl fmt::Display for IdaError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}: {}", self.code(), self.message)
    }
}

impl std::error::Error for IdaError {}

impl From<std::io::Error> for IdaError {
    fn from(error: std::io::Error) -> Self {
        Self::io(error.to_string())
    }
}

impl From<data_binary_inspect::InspectError> for IdaError {
    fn from(error: data_binary_inspect::InspectError) -> Self {
        use data_binary_inspect::InspectError;

        let failure = match &error {
            InspectError::Io(_) => Failure::Io,
            InspectError::Parse(_) => Failure::Parse,
            InspectError::Unsupported(_) => Failure::Unsupported,
            InspectError::Range(_) => Failure::Range,
        };
        Self::of(failure, error.message())
    }
}

impl From<data_binary_container::ContainerError> for IdaError {
    fn from(error: data_binary_container::ContainerError) -> Self {
        Self::from_owner(error.code(), error.message())
    }
}
