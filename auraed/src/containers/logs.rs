// SPDX-License-Identifier: Apache-2.0
//! A slow or disconnected reader never backpressures the workload's pipes.

use super::now;
use futures::{stream, stream::BoxStream};
use proto::containers::ContainerServiceReadLogsResponse as Record;
use std::collections::VecDeque;
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::sync::watch;
use tonic::Status;

const MAX_BYTES: usize = 4 * 1024 * 1024;
const MAX_RECORDS: usize = 4096;
const CHUNK: usize = 16 * 1024;

#[derive(Debug, Default)]
struct Spool {
    entries: VecDeque<Record>,
    last: u64,
    bytes: usize,
    closed: bool,
    error: Option<Status>,
}

impl Spool {
    fn offset(&self, cursor: u64) -> Result<usize, Status> {
        let first = self.last - self.entries.len() as u64;
        if !(first..=self.last).contains(&cursor) {
            return Err(Status::out_of_range(format!(
                "log cursor {cursor} outside retained range {first}..={}",
                self.last
            )));
        }
        Ok((cursor - first) as usize)
    }
}

#[derive(Clone, Debug)]
pub(super) struct Logs(watch::Sender<Spool>);

impl Logs {
    pub(super) fn capture(
        stdout: impl AsyncRead + Unpin + Send + 'static,
        stderr: impl AsyncRead + Unpin + Send + 'static,
    ) -> Self {
        let logs = Self(watch::Sender::new(Spool::default()));
        let writer = logs.clone();
        drop(tokio::spawn(async move {
            let (out, err) = tokio::join!(
                writer.drain(stdout, false),
                writer.drain(stderr, true)
            );
            writer.0.send_modify(|s| {
                s.closed = true;
                s.error = out.and(err).err().map(super::internal);
            });
        }));
        logs
    }

    async fn drain(
        &self,
        mut reader: impl AsyncRead + Unpin,
        stderr: bool,
    ) -> std::io::Result<()> {
        let mut buf = [0; 8192];
        let mut line = Vec::new();
        loop {
            let n = reader.read(&mut buf).await?;
            if n == 0 {
                if !line.is_empty() {
                    self.push(stderr, true, line);
                }
                return Ok(());
            }
            for &byte in &buf[..n] {
                if byte == b'\n' {
                    self.push(stderr, false, std::mem::take(&mut line));
                } else {
                    if line.len() == CHUNK {
                        self.push(stderr, true, std::mem::take(&mut line));
                    }
                    line.push(byte);
                }
            }
        }
    }

    fn push(&self, stderr: bool, partial: bool, data: Vec<u8>) {
        self.0.send_modify(|s| {
            s.last += 1;
            s.bytes += data.len();
            s.entries.push_back(Record {
                cursor: s.last,
                timestamp: now(),
                stderr,
                partial,
                data: data.into(),
            });
            while s.bytes > MAX_BYTES || s.entries.len() > MAX_RECORDS {
                if let Some(old) = s.entries.pop_front() {
                    s.bytes -= old.data.len();
                }
            }
        });
    }

    pub(super) async fn finished(&self) {
        let _ = self.0.subscribe().wait_for(|s| s.closed).await;
    }

    pub(super) fn read(
        &self,
        cursor: u64,
        follow: bool,
    ) -> Result<BoxStream<'static, Result<Record, Status>>, Status> {
        let rx = self.0.subscribe();
        let end = {
            let s = rx.borrow();
            let _ = s.offset(cursor)?;
            (!follow).then_some(s.last)
        };
        Ok(Box::pin(stream::try_unfold(
            (rx, cursor),
            move |(mut rx, cursor)| async move {
                loop {
                    {
                        let s = rx.borrow_and_update();
                        if end != Some(cursor) {
                            let offset = s.offset(cursor)?;
                            if let Some(record) = s.entries.get(offset).cloned()
                            {
                                drop(s);
                                return Ok(Some((record, (rx, cursor + 1))));
                            }
                        }
                        if s.closed || end.is_some() {
                            return s.error.clone().map_or(Ok(None), Err);
                        }
                    }
                    if rx.changed().await.is_err() {
                        return Ok(None);
                    }
                }
            },
        )))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use futures::TryStreamExt;
    use tokio::io::AsyncWriteExt;

    #[tokio::test]
    async fn follow_and_resume_binary_lines_across_both_streams() {
        let (mut tx, rx) = tokio::io::duplex(32);
        let logs = Logs::capture(rx, &b"\xff\n"[..]);
        let mut reader = logs.read(0, true).unwrap();
        let err = reader.try_next().await.unwrap().unwrap();
        assert!(err.stderr && !err.partial && err.timestamp > 0);
        assert_eq!(&err.data[..], b"\xff");
        let empty = logs.read(err.cursor, false).unwrap();
        tx.write_all(b"\na\nb").await.unwrap();
        drop(tx);
        logs.finished().await;
        assert!(empty.try_collect::<Vec<_>>().await.unwrap().is_empty());
        let rest = logs
            .read(err.cursor, false)
            .unwrap()
            .try_collect::<Vec<_>>()
            .await
            .unwrap();
        assert_eq!(rest, reader.try_collect::<Vec<_>>().await.unwrap());
        assert_eq!(rest.len(), 3);
        assert!(rest[0].data.is_empty() && !rest[0].partial);
        assert_eq!(&rest[1].data[..], b"a");
        assert!(rest[2].partial && !rest[2].stderr);
        assert_eq!(&rest[2].data[..], b"b");
    }

    #[tokio::test]
    async fn eviction_rejects_stale_and_future_cursors_including_slow_followers()
     {
        let logs = Logs::capture(
            std::io::Cursor::new(vec![0; MAX_BYTES + 1]),
            tokio::io::empty(),
        );
        let mut slow = logs.read(0, true).unwrap();
        logs.finished().await;
        assert_eq!(
            slow.try_next().await.unwrap_err().code(),
            tonic::Code::OutOfRange
        );
        assert!(logs.read(0, false).is_err());
        assert!(logs.read(u64::MAX, false).is_err());
        let retained =
            logs.read(1, false).unwrap().try_collect::<Vec<_>>().await.unwrap();
        assert_eq!(retained.len(), MAX_BYTES / CHUNK);
        assert!(retained.iter().all(|r| r.partial && r.data.len() <= CHUNK));
        let lines = Logs::capture(
            std::io::Cursor::new(vec![b'\n'; MAX_RECORDS + 1]),
            tokio::io::empty(),
        );
        lines.finished().await;
        assert!(lines.read(0, true).is_err());
        assert!(lines.read(1, true).is_ok());
    }
}
