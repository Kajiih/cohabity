//! Unlocked stdout/stderr writer preserving the planned [`ExitCode`] on `BrokenPipe`.

use std::io;

use crate::domain::DiagnosticCode;

use super::ExitCode;

/// Output stream target for unlocked CLI and report writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamTarget {
    /// Standard output stream (`fd 1`).
    Stdout,
    /// Standard error stream (`fd 2`).
    Stderr,
}

/// Writes `content` completely and flushes without locking standard streams.
///
/// `BrokenPipe` (`EPIPE`) terminates output quietly without altering `planned_exit`, so piping
/// a drifted `check` or pending `diff` into `head` never masks its exit code. Other I/O errors
/// escalate `Clean` and `PendingWrites` to `Fatal` (emitting a best-effort diagnostic to stderr
/// when stdout fails) while leaving `Drift`, `Fatal`, and `Interrupted` intact.
#[must_use]
pub fn write_stream(target: StreamTarget, content: &str, planned_exit: ExitCode) -> ExitCode {
    if content.is_empty() {
        return planned_exit;
    }
    match target {
        StreamTarget::Stdout => write_and_flush(
            &mut io::stdout(),
            content,
            planned_exit,
            Some(&mut io::stderr()),
        ),
        StreamTarget::Stderr => write_and_flush(&mut io::stderr(), content, planned_exit, None),
    }
}

fn write_and_flush(
    writer: &mut dyn io::Write,
    content: &str,
    planned_exit: ExitCode,
    error_sink: Option<&mut dyn io::Write>,
) -> ExitCode {
    if let Err(error) = writer
        .write_all(content.as_bytes())
        .and_then(|()| writer.flush())
    {
        if error.kind() != io::ErrorKind::BrokenPipe
            && let Some(stderr) = error_sink
        {
            let _ = writeln!(
                stderr,
                "error[{}]: failed to write stdout: {error}",
                DiagnosticCode::Io.as_str()
            );
            let _ = stderr.flush();
        }
        return classify_io_error(&error, planned_exit);
    }
    planned_exit
}

fn classify_io_error(error: &io::Error, planned_exit: ExitCode) -> ExitCode {
    if error.kind() == io::ErrorKind::BrokenPipe {
        return planned_exit;
    }
    match planned_exit {
        ExitCode::Clean | ExitCode::PendingWrites => ExitCode::Fatal,
        ExitCode::Drift | ExitCode::Fatal | ExitCode::Interrupted => planned_exit,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct BrokenPipeWriter;

    impl io::Write for BrokenPipeWriter {
        fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
            Err(io::Error::new(io::ErrorKind::BrokenPipe, "closed pipe"))
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    struct OtherIoWriter;

    impl io::Write for OtherIoWriter {
        fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
            Err(io::Error::new(io::ErrorKind::PermissionDenied, "denied"))
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn broken_pipe_preserves_planned_exit_code_silently() {
        let mut stderr = Vec::new();
        assert_eq!(
            write_and_flush(
                &mut BrokenPipeWriter,
                "hello",
                ExitCode::Clean,
                Some(&mut stderr)
            ),
            ExitCode::Clean
        );
        assert_eq!(
            write_and_flush(
                &mut BrokenPipeWriter,
                "hello",
                ExitCode::Drift,
                Some(&mut stderr)
            ),
            ExitCode::Drift
        );
        assert_eq!(
            write_and_flush(
                &mut BrokenPipeWriter,
                "hello",
                ExitCode::PendingWrites,
                Some(&mut stderr),
            ),
            ExitCode::PendingWrites
        );
        assert_eq!(stderr, Vec::<u8>::new());
    }

    #[test]
    fn non_pipe_io_error_escalates_clean_and_pending_and_notes_stderr() {
        let mut stderr = Vec::new();
        assert_eq!(
            write_and_flush(
                &mut OtherIoWriter,
                "hello",
                ExitCode::Clean,
                Some(&mut stderr)
            ),
            ExitCode::Fatal
        );
        assert_eq!(
            write_and_flush(&mut OtherIoWriter, "hello", ExitCode::PendingWrites, None,),
            ExitCode::Fatal
        );
        assert_eq!(
            write_and_flush(&mut OtherIoWriter, "hello", ExitCode::Drift, None),
            ExitCode::Drift
        );
        assert!(
            String::from_utf8(stderr)
                .unwrap()
                .contains("error[io]: failed to write stdout: denied")
        );
    }
}
