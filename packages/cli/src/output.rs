//! What a command writes on its standard output, and what becomes of it when that fails.
//!
//! A reader that is gone (`| head`, a log collector that ended) is no error: the command ends as if
//! it had read on. Any other error (a full disk) is the output's, and is told as such.

use std::io::{self, ErrorKind};

use thiserror::Error;

use crate::errors::ProcessError;

/// The output of a command could not be written.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("the output cannot be written: {message}")]
pub struct OutputError {
    /// Whether its reader is gone, which is no failure of the command.
    pub closed: bool,
    /// The system's error.
    pub message: String,
}

impl From<io::Error> for OutputError {
    fn from(error: io::Error) -> OutputError {
        OutputError {
            closed: error.kind() == ErrorKind::BrokenPipe,
            message: error.to_string(),
        }
    }
}

/// The result of a write to the output, whose error names the output.
pub(crate) fn written(result: io::Result<()>) -> Result<(), ProcessError> {
    result.map_err(|error| ProcessError::Output(error.into()))
}
