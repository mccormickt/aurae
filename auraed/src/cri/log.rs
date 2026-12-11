/* -------------------------------------------------------------------------- *\
 *                |   █████╗ ██╗   ██╗██████╗  █████╗ ███████╗ |              *
 *                |  ██╔══██╗██║   ██║██╔══██╗██╔══██╗██╔════╝ |              *
 *                |  ███████║██║   ██║██████╔╝███████║█████╗   |              *
 *                |  ██╔══██║██║   ██║██╔══██╗██╔══██║██╔══╝   |              *
 *                |  ██║  ██║╚██████╔╝██║  ██║██║  ██║███████╗ |              *
 *                |  ╚═╝  ╚═╝ ╚═════╝ ╚═╝  ╚═╝╚═╝  ╚═╝╚══════╝ |              *
 *                +--------------------------------------------+              *
 *                                                                            *
 *                         Distributed Systems Runtime                        *
 * -------------------------------------------------------------------------- *
 * Copyright 2022 - 2024, the aurae contributors                              *
 * SPDX-License-Identifier: Apache-2.0                                        *
\* -------------------------------------------------------------------------- */

//! Async CRI container log streamer.
//!
//! Reads container `stdout` and `stderr` streams and writes CRI-formatted log
//! entries:
//!
//! ```text
//! <RFC3339Nano timestamp> <stdout|stderr> <F|P> <content>\n
//! ```
//!
//! Supports atomic log file reopening during rotation without losing lines and
//! optional forwarding to Aurae's [`LogChannel`].

use crate::logging::log_channel::LogChannel;
use chrono::{DateTime, SecondsFormat, Utc};
use std::fmt;
use std::io::{self, ErrorKind};
use std::path::{Path, PathBuf};
use tokio::fs::{self, File, OpenOptions};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::sync::{mpsc, oneshot, watch};
use tracing::warn;

/// Default maximum payload length (in bytes) per CRI log line before splitting
/// with the partial (`P`) tag.
pub const DEFAULT_MAX_LINE_BYTES: usize = 16 * 1024;

const WRITER_QUEUE_CAPACITY: usize = 256;
const REOPEN_QUEUE_CAPACITY: usize = 16;
const READ_CHUNK_SIZE: usize = 4096;

/// Output stream identifier written into each CRI log entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogStream {
    /// Standard output stream (`stdout`).
    Stdout,
    /// Standard error stream (`stderr`).
    Stderr,
}

impl LogStream {
    /// Returns the CRI stream token (`"stdout"` or `"stderr"`).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Stdout => "stdout",
            Self::Stderr => "stderr",
        }
    }
}

impl fmt::Display for LogStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// CRI line completeness tag.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogTag {
    /// Full line terminated by a newline (`F`).
    Full,
    /// Partial line chunk not terminated by a newline (`P`).
    Partial,
}

impl LogTag {
    /// Returns the CRI tag token (`"F"` or `"P"`).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Full => "F",
            Self::Partial => "P",
        }
    }
}

impl fmt::Display for LogTag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Formats a single CRI log entry with an RFC3339Nano UTC timestamp.
///
/// Format: `<RFC3339Nano> <stdout|stderr> <F|P> <content>\n`.
pub fn format_cri_log_line(
    timestamp: DateTime<Utc>,
    stream: LogStream,
    tag: LogTag,
    content: &[u8],
) -> Vec<u8> {
    let ts = timestamp.to_rfc3339_opts(SecondsFormat::Nanos, true);
    let prefix = format!("{ts} {} {} ", stream.as_str(), tag.as_str());
    let mut out = Vec::with_capacity(prefix.len() + content.len() + 1);
    out.extend_from_slice(prefix.as_bytes());
    out.extend_from_slice(content);
    out.push(b'\n');
    out
}

#[derive(Debug)]
struct LogMessage {
    formatted: Vec<u8>,
}

/// Handle to a running asynchronous CRI log streamer for one container.
#[derive(Debug, Clone)]
pub struct CriLogger {
    log_path: PathBuf,
    reopen_tx: mpsc::Sender<oneshot::Sender<io::Result<()>>>,
    finished_rx: watch::Receiver<bool>,
}

impl CriLogger {
    /// Starts streaming `stdout` and `stderr` into `log_path` using the default
    /// maximum line size ([`DEFAULT_MAX_LINE_BYTES`]).
    pub async fn start<R1, R2>(
        log_path: PathBuf,
        stdout: Option<R1>,
        stderr: Option<R2>,
        log_channel: Option<LogChannel>,
    ) -> io::Result<Self>
    where
        R1: AsyncRead + Unpin + Send + 'static,
        R2: AsyncRead + Unpin + Send + 'static,
    {
        Self::start_with_max_line_bytes(
            log_path,
            stdout,
            stderr,
            log_channel,
            DEFAULT_MAX_LINE_BYTES,
        )
        .await
    }

    /// Starts streaming `stdout` and `stderr` into `log_path`, splitting lines
    /// that exceed `max_line_bytes` into `P` (partial) chunks followed by an
    /// `F` (full) terminating chunk.
    pub async fn start_with_max_line_bytes<R1, R2>(
        log_path: PathBuf,
        stdout: Option<R1>,
        stderr: Option<R2>,
        log_channel: Option<LogChannel>,
        max_line_bytes: usize,
    ) -> io::Result<Self>
    where
        R1: AsyncRead + Unpin + Send + 'static,
        R2: AsyncRead + Unpin + Send + 'static,
    {
        if max_line_bytes == 0 {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "max_line_bytes must be greater than zero",
            ));
        }

        if let Some(parent) = log_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).await?;
        }

        let initial_file = open_log_file(&log_path).await?;

        let (entry_tx, entry_rx) = mpsc::channel(WRITER_QUEUE_CAPACITY);
        let (reopen_tx, reopen_rx) = mpsc::channel(REOPEN_QUEUE_CAPACITY);
        let (finished_tx, finished_rx) = watch::channel(false);

        if let Some(reader) = stdout {
            let tx = entry_tx.clone();
            drop(tokio::spawn(read_stream_loop(
                reader,
                LogStream::Stdout,
                max_line_bytes,
                tx,
            )));
        }

        if let Some(reader) = stderr {
            let tx = entry_tx.clone();
            drop(tokio::spawn(read_stream_loop(
                reader,
                LogStream::Stderr,
                max_line_bytes,
                tx,
            )));
        }

        // Drop the local sender so the writer task exits once both reader tasks
        // reach EOF and drop their clones.
        drop(entry_tx);

        let writer_path = log_path.clone();
        drop(tokio::spawn(writer_loop(
            writer_path,
            initial_file,
            entry_rx,
            reopen_rx,
            log_channel,
            finished_tx,
        )));

        Ok(Self { log_path, reopen_tx, finished_rx })
    }

    /// Returns the host path of the CRI log file.
    pub fn log_path(&self) -> &Path {
        &self.log_path
    }

    /// Atomically flushes the current log file and opens a fresh handle at
    /// [`Self::log_path`] for CRI `ReopenContainerLog` log rotation.
    ///
    /// Incoming stream lines remain buffered in the writer queue during the
    /// swap so no log lines are lost.
    pub async fn reopen(&self) -> io::Result<()> {
        let (ack_tx, ack_rx) = oneshot::channel();
        self.reopen_tx.send(ack_tx).await.map_err(|_| {
            io::Error::new(ErrorKind::BrokenPipe, "CRI log writer has stopped")
        })?;
        ack_rx.await.map_err(|_| {
            io::Error::new(
                ErrorKind::BrokenPipe,
                "CRI log writer stopped before acknowledging reopen",
            )
        })?
    }

    /// Waits until both input streams reach EOF and the writer task flushes and
    /// closes the log file.
    pub async fn wait(&self) {
        let mut rx = self.finished_rx.clone();
        let _ = rx.wait_for(|&done| done).await;
    }
}

async fn open_log_file(path: &Path) -> io::Result<File> {
    OpenOptions::new().create(true).append(true).open(path).await
}

async fn read_stream_loop<R>(
    mut reader: R,
    stream: LogStream,
    max_line_bytes: usize,
    tx: mpsc::Sender<LogMessage>,
) where
    R: AsyncRead + Unpin + Send + 'static,
{
    let mut read_buf = vec![0u8; READ_CHUNK_SIZE];
    let mut line_buf: Vec<u8> = Vec::new();

    loop {
        match reader.read(&mut read_buf).await {
            Ok(0) => {
                if !line_buf.is_empty() {
                    let formatted = format_cri_log_line(
                        Utc::now(),
                        stream,
                        LogTag::Partial,
                        &line_buf,
                    );
                    let _ = tx.send(LogMessage { formatted }).await;
                }
                break;
            }
            Ok(n) => {
                let mut pos = 0;
                while pos < n {
                    let remaining = &read_buf[pos..n];
                    if let Some(nl_offset) =
                        remaining.iter().position(|&b| b == b'\n')
                    {
                        let mut segment = &remaining[..nl_offset];
                        while line_buf.len() + segment.len() > max_line_bytes {
                            let take = max_line_bytes - line_buf.len();
                            line_buf.extend_from_slice(&segment[..take]);
                            segment = &segment[take..];
                            let formatted = format_cri_log_line(
                                Utc::now(),
                                stream,
                                LogTag::Partial,
                                &line_buf,
                            );
                            line_buf.clear();
                            if tx.send(LogMessage { formatted }).await.is_err()
                            {
                                return;
                            }
                        }
                        line_buf.extend_from_slice(segment);
                        let formatted = format_cri_log_line(
                            Utc::now(),
                            stream,
                            LogTag::Full,
                            &line_buf,
                        );
                        line_buf.clear();
                        if tx.send(LogMessage { formatted }).await.is_err() {
                            return;
                        }
                        pos += nl_offset + 1;
                    } else {
                        let mut segment = remaining;
                        while line_buf.len() + segment.len() >= max_line_bytes {
                            let take = max_line_bytes - line_buf.len();
                            line_buf.extend_from_slice(&segment[..take]);
                            segment = &segment[take..];
                            let formatted = format_cri_log_line(
                                Utc::now(),
                                stream,
                                LogTag::Partial,
                                &line_buf,
                            );
                            line_buf.clear();
                            if tx.send(LogMessage { formatted }).await.is_err()
                            {
                                return;
                            }
                        }
                        line_buf.extend_from_slice(segment);
                        pos = n;
                    }
                }
            }
            Err(err) => {
                warn!(
                    error = %err,
                    stream = stream.as_str(),
                    "CRI log reader encountered I/O error"
                );
                if !line_buf.is_empty() {
                    let formatted = format_cri_log_line(
                        Utc::now(),
                        stream,
                        LogTag::Partial,
                        &line_buf,
                    );
                    let _ = tx.send(LogMessage { formatted }).await;
                }
                break;
            }
        }
    }
}

async fn writer_loop(
    log_path: PathBuf,
    mut file: File,
    mut entry_rx: mpsc::Receiver<LogMessage>,
    mut reopen_rx: mpsc::Receiver<oneshot::Sender<io::Result<()>>>,
    log_channel: Option<LogChannel>,
    finished_tx: watch::Sender<bool>,
) {
    let mut reopen_closed = false;

    loop {
        tokio::select! {
            biased;
            res = reopen_rx.recv(), if !reopen_closed => {
                match res {
                    Some(ack) => {
                        let flush_res = file.flush().await;
                        let open_res = match flush_res {
                            Ok(()) => open_log_file(&log_path).await,
                            Err(err) => Err(err),
                        };
                        match open_res {
                            Ok(new_file) => {
                                file = new_file;
                                let _ = ack.send(Ok(()));
                            }
                            Err(err) => {
                                let _ = ack.send(Err(err));
                            }
                        }
                    }
                    None => {
                        reopen_closed = true;
                    }
                }
            }
            maybe_msg = entry_rx.recv() => {
                match maybe_msg {
                    Some(msg) => {
                        if let Err(err) = file.write_all(&msg.formatted).await {
                            warn!(
                                error = %err,
                                path = %log_path.display(),
                                "failed writing CRI log entry"
                            );
                        } else if let Err(err) = file.flush().await {
                            warn!(
                                error = %err,
                                path = %log_path.display(),
                                "failed flushing CRI log entry"
                            );
                        }
                        if let Some(ref channel) = log_channel {
                            let trimmed = msg
                                .formatted
                                .strip_suffix(b"\n")
                                .unwrap_or(&msg.formatted);
                            channel.send(
                                String::from_utf8_lossy(trimmed).into_owned(),
                            );
                        }
                    }
                    None => {
                        let _ = file.flush().await;
                        break;
                    }
                }
            }
        }
    }

    let _ = finished_tx.send(true);
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;
    use tempfile::TempDir;
    use tokio::io::{AsyncWriteExt, duplex};

    fn parse_cri_line(line: &str) -> (DateTime<Utc>, &str, &str, &str) {
        let mut parts = line.splitn(4, ' ');
        let ts_raw = parts.next().expect("timestamp");
        let stream = parts.next().expect("stream");
        let tag = parts.next().expect("tag");
        let content = parts.next().expect("content");
        let ts = DateTime::parse_from_rfc3339(ts_raw)
            .expect("valid RFC3339Nano timestamp")
            .with_timezone(&Utc);
        (ts, stream, tag, content)
    }

    #[test]
    fn format_cri_log_line_uses_rfc3339_nano_format() {
        let ts = Utc
            .with_ymd_and_hms(2026, 5, 1, 12, 30, 45)
            .single()
            .expect("valid date")
            + chrono::Duration::nanoseconds(123_456_789);

        let full =
            format_cri_log_line(ts, LogStream::Stdout, LogTag::Full, b"hello");
        assert_eq!(
            String::from_utf8(full).expect("utf8"),
            "2026-05-01T12:30:45.123456789Z stdout F hello\n"
        );

        let partial = format_cri_log_line(
            ts,
            LogStream::Stderr,
            LogTag::Partial,
            b"part1",
        );
        assert_eq!(
            String::from_utf8(partial).expect("utf8"),
            "2026-05-01T12:30:45.123456789Z stderr P part1\n"
        );
    }

    #[tokio::test]
    async fn streams_full_and_partial_lines_from_stdout_and_stderr() {
        let dir = TempDir::new().expect("tempdir");
        let log_path = dir.path().join("pod/container.log");

        let (mut stdout_w, stdout_r) = duplex(1024);
        let (mut stderr_w, stderr_r) = duplex(1024);

        let logger = CriLogger::start_with_max_line_bytes(
            log_path.clone(),
            Some(stdout_r),
            Some(stderr_r),
            None,
            8,
        )
        .await
        .expect("start logger");

        assert_eq!(logger.log_path(), log_path.as_path());

        // 18-byte line splits into 8 (P) + 8 (P) + 2 (F), followed by an
        // exact-size 8-byte full line and an empty full line.
        stdout_w
            .write_all(b"123456789012345678\nexactlen\n\n")
            .await
            .expect("write stdout");
        drop(stdout_w);

        // Unterminated trailing line on stderr emits as P on EOF.
        stderr_w.write_all(b"err line\ntrail").await.expect("write stderr");
        drop(stderr_w);

        logger.wait().await;

        let contents =
            tokio::fs::read_to_string(&log_path).await.expect("read log file");
        let mut stdout_entries = Vec::new();
        let mut stderr_entries = Vec::new();
        for line in contents.lines() {
            let (_ts, stream, tag, msg) = parse_cri_line(line);
            match stream {
                "stdout" => {
                    stdout_entries.push((tag.to_string(), msg.to_string()))
                }
                "stderr" => {
                    stderr_entries.push((tag.to_string(), msg.to_string()))
                }
                other => panic!("unexpected stream: {other}"),
            }
        }

        assert_eq!(
            stdout_entries,
            vec![
                ("P".to_string(), "12345678".to_string()),
                ("P".to_string(), "90123456".to_string()),
                ("F".to_string(), "78".to_string()),
                ("F".to_string(), "exactlen".to_string()),
                ("F".to_string(), String::new()),
            ]
        );
        assert_eq!(
            stderr_entries,
            vec![
                ("F".to_string(), "err line".to_string()),
                ("P".to_string(), "trail".to_string()),
            ]
        );
    }

    #[tokio::test]
    async fn live_reopen_rotates_log_file_without_losing_lines_and_forwards_to_channel()
     {
        let dir = TempDir::new().expect("tempdir");
        let log_path = dir.path().join("0.log");
        let rotated_path = dir.path().join("0.log.1");

        let (mut stdout_w, stdout_r) = duplex(1024);
        let log_channel = LogChannel::new("cri-test");
        let mut log_rx = log_channel.subscribe();

        let logger = CriLogger::start(
            log_path.clone(),
            Some(stdout_r),
            Option::<tokio::io::DuplexStream>::None,
            Some(log_channel),
        )
        .await
        .expect("start logger");

        stdout_w
            .write_all(b"line-before-1\nline-before-2\n")
            .await
            .expect("write before");
        let item1 = log_rx.recv().await.expect("channel item 1");
        let item2 = log_rx.recv().await.expect("channel item 2");
        assert!(item1.line.ends_with(" stdout F line-before-1"));
        assert!(item2.line.ends_with(" stdout F line-before-2"));

        // Rotate the log file on disk, then trigger atomic reopen.
        tokio::fs::rename(&log_path, &rotated_path).await.expect("rename log");
        logger.reopen().await.expect("reopen log");

        stdout_w
            .write_all(b"line-after-1\nline-after-2\n")
            .await
            .expect("write after");
        let item3 = log_rx.recv().await.expect("channel item 3");
        let item4 = log_rx.recv().await.expect("channel item 4");
        assert!(item3.line.ends_with(" stdout F line-after-1"));
        assert!(item4.line.ends_with(" stdout F line-after-2"));

        drop(stdout_w);
        logger.wait().await;

        let rotated = tokio::fs::read_to_string(&rotated_path)
            .await
            .expect("read rotated");
        let current =
            tokio::fs::read_to_string(&log_path).await.expect("read current");

        let rotated_msgs: Vec<String> =
            rotated.lines().map(|l| parse_cri_line(l).3.to_string()).collect();
        let current_msgs: Vec<String> =
            current.lines().map(|l| parse_cri_line(l).3.to_string()).collect();

        assert_eq!(rotated_msgs, vec!["line-before-1", "line-before-2"]);
        assert_eq!(current_msgs, vec!["line-after-1", "line-after-2"]);
    }

    #[tokio::test]
    async fn start_rejects_zero_max_line_bytes() {
        let dir = TempDir::new().expect("tempdir");
        let log_path = dir.path().join("bad.log");
        let res = CriLogger::start_with_max_line_bytes(
            log_path,
            Option::<tokio::io::DuplexStream>::None,
            Option::<tokio::io::DuplexStream>::None,
            None,
            0,
        )
        .await;
        assert!(res.is_err());
    }

    #[tokio::test]
    async fn reassembles_chunked_writes_into_single_full_line() {
        let dir = TempDir::new().expect("tempdir");
        let log_path = dir.path().join("chunked.log");
        let (mut stdout_w, stdout_r) = duplex(64);

        let logger = CriLogger::start(
            log_path.clone(),
            Some(stdout_r),
            Option::<tokio::io::DuplexStream>::None,
            None,
        )
        .await
        .expect("start logger");

        stdout_w.write_all(b"hel").await.expect("write part 1");
        stdout_w.flush().await.expect("flush part 1");
        tokio::task::yield_now().await;
        stdout_w.write_all(b"lo world\n").await.expect("write part 2");
        drop(stdout_w);

        logger.wait().await;

        let contents =
            tokio::fs::read_to_string(&log_path).await.expect("read log");
        let lines: Vec<&str> = contents.lines().collect();
        assert_eq!(lines.len(), 1);
        let (_ts, stream, tag, msg) = parse_cri_line(lines[0]);
        assert_eq!((stream, tag, msg), ("stdout", "F", "hello world"));
    }
}
