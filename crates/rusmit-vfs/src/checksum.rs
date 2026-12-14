use md5::{Digest, Md5};
use rusmit_core::{CancellationToken, RusmitError, RusmitResult};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChecksumAlgorithm {
    Md5,
    Sha256,
}

pub struct ChecksumStream {
    algorithm: ChecksumAlgorithm,
    md5: Md5,
    sha256: Sha256,
    bytes_hashed: u64,
}

impl ChecksumStream {
    pub fn new(algorithm: ChecksumAlgorithm) -> Self {
        Self {
            algorithm,
            md5: Md5::new(),
            sha256: Sha256::new(),
            bytes_hashed: 0,
        }
    }

    pub fn algorithm(&self) -> ChecksumAlgorithm {
        self.algorithm
    }

    pub fn update(&mut self, chunk: &[u8]) {
        self.bytes_hashed += chunk.len() as u64;
        match self.algorithm {
            ChecksumAlgorithm::Md5 => self.md5.update(chunk),
            ChecksumAlgorithm::Sha256 => self.sha256.update(chunk),
        }
    }

    pub fn finalize_hex(self) -> String {
        match self.algorithm {
            ChecksumAlgorithm::Md5 => hex::encode(self.md5.finalize()),
            ChecksumAlgorithm::Sha256 => hex::encode(self.sha256.finalize()),
        }
    }

    pub fn bytes_hashed(&self) -> u64 {
        self.bytes_hashed
    }
}

pub struct ChecksumReader<R> {
    inner: R,
    stream: ChecksumStream,
}

impl<R> ChecksumReader<R> {
    pub fn new(inner: R, algorithm: ChecksumAlgorithm) -> Self {
        Self {
            inner,
            stream: ChecksumStream::new(algorithm),
        }
    }

    pub fn algorithm(&self) -> ChecksumAlgorithm {
        self.stream.algorithm()
    }

    pub fn bytes_hashed(&self) -> u64 {
        self.stream.bytes_hashed()
    }

    pub fn into_inner(self) -> (R, String) {
        (self.inner, self.stream.finalize_hex())
    }

    pub fn finalize_hex(self) -> String {
        self.stream.finalize_hex()
    }
}

impl<R: AsyncRead + Unpin> AsyncRead for ChecksumReader<R> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let res = Pin::new(&mut self.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &res {
            let after = buf.filled().len();
            if after > before {
                let slice = &buf.filled()[before..after];
                self.stream.update(slice);
            }
        }
        res
    }
}

pub struct ChecksumWriter<W> {
    inner: W,
    stream: ChecksumStream,
}

impl<W> ChecksumWriter<W> {
    pub fn new(inner: W, algorithm: ChecksumAlgorithm) -> Self {
        Self {
            inner,
            stream: ChecksumStream::new(algorithm),
        }
    }

    pub fn algorithm(&self) -> ChecksumAlgorithm {
        self.stream.algorithm()
    }

    pub fn bytes_hashed(&self) -> u64 {
        self.stream.bytes_hashed()
    }

    pub fn into_inner(self) -> (W, String) {
        (self.inner, self.stream.finalize_hex())
    }

    pub fn finalize_hex(self) -> String {
        self.stream.finalize_hex()
    }
}

impl<W: AsyncWrite + Unpin> AsyncWrite for ChecksumWriter<W> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let res = Pin::new(&mut self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = res {
            if n > 0 {
                self.stream.update(&buf[..n]);
            }
        }
        res
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

pub async fn hash_async_reader<R: AsyncRead + Unpin>(
    reader: &mut R,
    algorithm: ChecksumAlgorithm,
    cancel: &CancellationToken,
) -> RusmitResult<String> {
    let mut stream = ChecksumStream::new(algorithm);
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("checksum hashing cancelled"));
        }
        let n = reader.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        stream.update(&buf[..n]);
    }
    Ok(stream.finalize_hex())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn streaming_sha256_matches_known_vector() {
        let mut stream = ChecksumStream::new(ChecksumAlgorithm::Sha256);
        stream.update(b"abc");
        assert_eq!(stream.bytes_hashed(), 3);
        assert_eq!(
            stream.finalize_hex(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn streaming_md5_matches_known_vector() {
        let mut stream = ChecksumStream::new(ChecksumAlgorithm::Md5);
        stream.update(b"abc");
        assert_eq!(stream.bytes_hashed(), 3);
        assert_eq!(stream.finalize_hex(), "900150983cd24fb0d6963f7d28e17f72");
    }

    #[tokio::test]
    async fn checksum_reader_and_writer_proxy_streams() {
        let payload = b"rusmit streaming checksum verification";
        let mut reader = ChecksumReader::new(&payload[..], ChecksumAlgorithm::Sha256);
        let mut out = Vec::new();
        reader.read_to_end(&mut out).await.expect("read succeeds");
        assert_eq!(out, payload);
        assert_eq!(reader.bytes_hashed(), payload.len() as u64);
        let (_, read_sha) = reader.into_inner();

        let sink = Vec::<u8>::new();
        let mut writer = ChecksumWriter::new(sink, ChecksumAlgorithm::Sha256);
        writer.write_all(payload).await.expect("write succeeds");
        writer.flush().await.expect("flush succeeds");
        let (written, write_sha) = writer.into_inner();
        assert_eq!(written, payload);
        assert_eq!(read_sha, write_sha);

        let mut md5_reader = ChecksumReader::new(&payload[..], ChecksumAlgorithm::Md5);
        let mut discard = Vec::new();
        md5_reader
            .read_to_end(&mut discard)
            .await
            .expect("md5 read succeeds");
        assert_ne!(md5_reader.finalize_hex(), write_sha);
    }
}
