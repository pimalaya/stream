//! Blocking std answers to io-free's program runs.
//!
//! A coroutine needing a program run (a secret command, a sendmail) asks
//! [`ProcessExec`] and the application answers it. [`ProcessHost`] is
//! that answer for a blocking std application.
//!
//! [`ProcessExec`]: io_free::process::ProcessExec

use std::{
    io::{IsTerminal, Write, stdin},
    process::{Command, Stdio},
};

use io_free::process::{ProcessCommand, ProcessOutput};
use log::{debug, trace};

/// Runs the programs an application's coroutines ask for.
#[derive(Clone, Copy, Debug, Default)]
pub struct ProcessHost {
    /// Lends the terminal to a program given no input, when there is
    /// one, so that it can prompt; otherwise it reads nothing.
    pub terminal: bool,
}

impl ProcessHost {
    /// Runs `command` to its end.
    ///
    /// A program given input reads it from a pipe. One failing to start
    /// is reported with no exit code and the reason on its standard
    /// error.
    pub fn exec(&self, command: ProcessCommand) -> ProcessOutput {
        let Some((program, args)) = command.argv.split_first() else {
            return failed("Empty command");
        };

        let stdin_mode = match (command.stdin.is_empty(), self.terminal) {
            (false, _) => Stdio::piped(),
            (true, true) if stdin().is_terminal() => Stdio::inherit(),
            (true, _) => Stdio::null(),
        };

        debug!("run program");
        trace!("program: {program}");

        let spawned = Command::new(program)
            .args(args)
            .stdin(stdin_mode)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn();

        let mut child = match spawned {
            Ok(child) => child,
            Err(err) => return failed(&err.to_string()),
        };

        if let Some(mut input) = child.stdin.take() {
            let _ = input.write_all(&command.stdin);
        }

        match child.wait_with_output() {
            Ok(output) => ProcessOutput {
                status: output.status.code(),
                stdout: output.stdout,
                stderr: output.stderr,
            },
            Err(err) => failed(&err.to_string()),
        }
    }
}

/// The output of a program that could not run, saying why.
fn failed(reason: &str) -> ProcessOutput {
    ProcessOutput {
        status: None,
        stdout: Vec::new(),
        stderr: reason.as_bytes().to_vec(),
    }
}

#[cfg(test)]
mod tests {
    use io_free::process::ProcessCommand;

    use crate::process::ProcessHost;

    fn command(argv: &[&str], stdin: &[u8]) -> ProcessCommand {
        ProcessCommand {
            argv: argv.iter().map(|arg| String::from(*arg)).collect(),
            stdin: stdin.to_vec(),
        }
    }

    #[test]
    fn a_program_reads_its_input_and_reports_its_output() {
        let host = ProcessHost::default();
        let script = "cat; echo oops >&2; exit 3";

        let output = host.exec(command(&["/bin/sh", "-c", script], b"hello"));

        assert_eq!(output.status, Some(3));
        assert_eq!(output.stdout, b"hello");
        assert_eq!(output.stderr, b"oops\n");
    }

    #[test]
    fn a_program_given_nothing_reads_nothing() {
        let host = ProcessHost { terminal: false };

        let output = host.exec(command(&["/bin/sh", "-c", "cat; echo done"], b""));

        assert_eq!(output.status, Some(0));
        assert_eq!(output.stdout, b"done\n");
    }

    #[test]
    fn a_program_failing_to_start_says_why() {
        let host = ProcessHost::default();

        let output = host.exec(command(&["/nonexistent/program"], b""));
        assert_eq!(output.status, None);
        assert!(!output.stderr.is_empty());

        let output = host.exec(command(&[], b""));
        assert_eq!(output.status, None);
        assert_eq!(output.stderr, b"Empty command");
    }
}
