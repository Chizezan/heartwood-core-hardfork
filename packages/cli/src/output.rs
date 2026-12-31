//! What a command writes on its standard output and error, and what becomes of it when that fails:
//! never a panic, as `println!` has it.
//!
//! A reader that is gone (`| head`, a log collector that ended) is no error: the command ends as if
//! it had read on. Any other error (a full disk) is the output's, and is told as such: [`ended`]
//! looks at it once the command is over. A command whose answer was the text ([`out!`](crate::out),
//! [`outln!`](crate::outln)) then fails; one that did its work and told of it ([`done!`](crate::done),
//! [`doneln!`](crate::doneln)) does not, or it would be run again. What cannot be written on standard
//! error ([`errln!`](crate::errln)) can be told nowhere.
//!
//! `println!` and its like are denied in the crates of the commands (`clippy::print_stdout`,
//! `clippy::print_stderr`).

use std::fmt::Arguments;
use std::io::{self, ErrorKind, Write};
use std::process::ExitCode;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};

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

/// The first error of this process's standard output that was not a reader gone.
static LOST: OnceLock<OutputError> = OnceLock::new();
/// Whether the command told of work it did.
static DONE: AtomicBool = AtomicBool::new(false);

/// Keep the error of a write to standard output for [`ended`], unless its reader is gone.
pub fn keep(result: io::Result<()>) {
    if let Err(error) = result.map_err(OutputError::from)
        && !error.closed
    {
        let _ = LOST.set(error);
    }
}

/// Write `text`, (a part of) a command's answer, on standard output.
pub fn answer(text: Arguments<'_>) {
    let mut out = io::stdout().lock();
    keep(out.write_fmt(text).and_then(|()| out.flush()));
}

/// Write `text`, which tells of work the command did, on standard output.
pub fn report(text: Arguments<'_>) {
    DONE.store(true, Ordering::SeqCst);
    answer(text);
}

/// Write `text` on standard error; a terminal that closed or a reader that ended is no error.
pub fn tell(text: Arguments<'_>) {
    let _ = io::stderr().write_fmt(text);
}

/// The exit status of a command that ended with `status`: `unwritten` when it is 0 and the
/// command's answer could not be written, which is told on standard error.
pub fn ended(status: ExitCode, unwritten: u8) -> ExitCode {
    match LOST.get() {
        Some(error) if status == ExitCode::SUCCESS && DONE.load(Ordering::SeqCst) => {
            tell(format_args!(
                "warning: {error}; what the command had to do is done\n"
            ));
            status
        }
        Some(error) => {
            tell(format_args!("{error}\n"));
            match status == ExitCode::SUCCESS {
                true => ExitCode::from(unwritten),
                false => status,
            }
        }
        None => status,
    }
}

/// `print!` for a command's answer ([`output`](crate::output)).
#[macro_export]
macro_rules! out {
    ($($text:tt)*) => { $crate::output::answer(format_args!($($text)*)) };
}

/// `println!` for a command's answer ([`output`](crate::output)).
#[macro_export]
macro_rules! outln {
    ($($text:tt)*) => { $crate::output::answer(format_args!("{}\n", format_args!($($text)*))) };
}

/// `print!` for what tells of work done ([`output`](crate::output)).
#[macro_export]
macro_rules! done {
    ($($text:tt)*) => { $crate::output::report(format_args!($($text)*)) };
}

/// `println!` for what tells of work done ([`output`](crate::output)).
#[macro_export]
macro_rules! doneln {
    ($($text:tt)*) => { $crate::output::report(format_args!("{}\n", format_args!($($text)*))) };
}

/// `eprintln!` that a closed standard error does not end ([`output`](crate::output)).
#[macro_export]
macro_rules! errln {
    ($($text:tt)*) => { $crate::output::tell(format_args!("{}\n", format_args!($($text)*))) };
}
