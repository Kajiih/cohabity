//! Unlocked stdout/stderr writer treating `BrokenPipe` cleanly as exit code `0`.

use std::io;

use crate::domain::ExitCode;

/// Output stream target for unlocked CLI and report writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamTarget {
    /// Standard output stream (`fd 1`).
    Stdout,
    /// Standard error stream (`fd 2`).
    Stderr,
}

/// Writes `content` completely and flushes without locking standard streams; `BrokenPipe` returns `0`.
#[must_use]
pub fn write_stream(target: StreamTarget, content: &str, success_exit: ExitCode) -> ExitCode {
    match target {
        StreamTarget::Stdout => write_and_flush(&mut io::stdout(), content, success_exit),
        StreamTarget::Stderr => write_and_flush(&mut io::stderr(), content, success_exit),
    }
}

fn write_and_flush(writer: &mut dyn io::Write, content: &str, success_exit: ExitCode) -> ExitCode {
    if let Err(error) = writer
        .write_all(content.as_bytes())
        .and_then(|()| writer.flush())
    {
        return classify_io_error(&error);
    }
    success_exit
}

fn classify_io_error(error: &io::Error) -> ExitCode {
    if error.kind() == io::ErrorKind::BrokenPipe {
        ExitCode::Clean
    } else {
        ExitCode::Fatal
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
    fn broken_pipe_maps_to_clean_and_other_errors_map_to_fatal() {
        assert_eq!(
            write_and_flush(&mut BrokenPipeWriter, "hello", ExitCode::Drift),
            ExitCode::Clean
        );
        assert_eq!(
            write_and_flush(&mut OtherIoWriter, "hello", ExitCode::Clean),
            ExitCode::Fatal
        );
    }
}
