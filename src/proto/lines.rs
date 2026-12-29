// SPDX-License-Identifier: AGPL-3.0-or-later

//! Reading newline-delimited messages from a peer that may be anyone.

use std::io::{Error, ErrorKind, Result};

use tokio::io::{AsyncBufReadExt, AsyncRead, BufReader};

/// The longest line a miner may send.
pub const MINER_LINE: usize = 64 * 1024;
/// The longest line a pool may send. A job carries the coinbase in hex, which a
/// pool that pays hundreds of miners in it makes long.
pub const POOL_LINE: usize = 1024 * 1024;

/// Lines of at most `max` bytes. Without a limit a peer that never sends a
/// newline has the proxy collect its bytes until the memory is gone.
pub struct Lines<R> {
    reader: BufReader<R>,
    line: Vec<u8>,
    max: usize,
}

impl<R: AsyncRead + Unpin> Lines<R> {
    pub fn new(reader: R, max: usize) -> Self {
        Self {
            reader: BufReader::new(reader),
            line: Vec::new(),
            max,
        }
    }

    /// The next line without its newline, or `None` at the end of the stream.
    /// Cancel-safe: what was read of a line so far waits for the next call.
    pub async fn next_line(&mut self) -> Result<Option<String>> {
        loop {
            let chunk = self.reader.fill_buf().await?;
            if chunk.is_empty() && self.line.is_empty() {
                return Ok(None);
            }
            let end = chunk.iter().position(|b| *b == b'\n');
            let part = &chunk[..end.unwrap_or(chunk.len())];
            if self.line.len() + part.len() > self.max {
                return Err(Error::new(ErrorKind::InvalidData, "line too long"));
            }
            self.line.extend_from_slice(part);
            let (taken, last) = (part.len() + usize::from(end.is_some()), chunk.is_empty());
            self.reader.consume(taken);
            if end.is_some() || last {
                let line = String::from_utf8(std::mem::take(&mut self.line));
                return line
                    .map(Some)
                    .map_err(|e| Error::new(ErrorKind::InvalidData, e));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::io::AsyncWriteExt;

    #[tokio::test]
    async fn lines_come_whole_whatever_the_chunks_and_cancellations() {
        let (mut tx, rx) = tokio::io::duplex(64);
        let mut lines = Lines::new(rx, 100);
        tx.write_all(b"one\ntwo").await.unwrap();
        assert_eq!(lines.next_line().await.unwrap().as_deref(), Some("one"));
        let wait = Duration::from_millis(20);
        let cancelled = tokio::time::timeout(wait, lines.next_line()).await;
        assert!(cancelled.is_err(), "the line is not complete");
        tx.write_all(b" and a half\n\nlast").await.unwrap();
        drop(tx);
        for want in [Some("two and a half"), Some(""), Some("last"), None] {
            assert_eq!(lines.next_line().await.unwrap().as_deref(), want);
        }
    }

    #[tokio::test]
    async fn a_line_without_end_is_an_error() {
        let endless = tokio::io::repeat(b'x');
        let mut lines = Lines::new(endless, MINER_LINE);
        assert!(lines.next_line().await.is_err());
        let exact: &[u8] = b"12345\n123456\n";
        let mut lines = Lines::new(exact, 5);
        assert_eq!(lines.next_line().await.unwrap().as_deref(), Some("12345"));
        assert!(lines.next_line().await.is_err());
    }
}
