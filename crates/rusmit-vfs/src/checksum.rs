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
            let slice = &buf[..n];
            if !slice.is_empty() {
                self.stream.update(slice);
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
    use rusmit_core::ErrorKind;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn checksum_stream_reader_writer_and_async_hash_matrix() {
        let empty_md5 = "d41d8cd98f00b204e9800998ecf8427e";
        let empty_sha = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        let abc_md5 = "900150983cd24fb0d6963f7d28e17f72";
        let abc_sha = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

        let boundary = vec![0x5Au8; 64 * 1024];
        let over_boundary = vec![0xA5u8; 64 * 1024 + 19];

        let payloads: Vec<(&[u8], Option<&str>, Option<&str>)> = vec![
            (b"", Some(empty_md5), Some(empty_sha)),
            (b"abc", Some(abc_md5), Some(abc_sha)),
            (&boundary, None, None),
            (&over_boundary, None, None),
        ];

        let cancel = CancellationToken::new();
        let mut checked = 0usize;
        for (data, known_md5, known_sha) in &payloads {
            for alg in [ChecksumAlgorithm::Md5, ChecksumAlgorithm::Sha256] {
                let mut stream = ChecksumStream::new(alg);
                assert_eq!(stream.algorithm(), alg);
                for chunk in data.chunks(4097) {
                    stream.update(chunk);
                }
                assert_eq!(stream.bytes_hashed(), data.len() as u64);
                let direct_hex = stream.finalize_hex();

                let mut rdr = ChecksumReader::new(*data, alg);
                assert_eq!(rdr.algorithm(), alg);
                let mut read_out = Vec::new();
                rdr.read_to_end(&mut read_out).await.expect("reader");
                assert_eq!(read_out, *data);
                assert_eq!(rdr.bytes_hashed(), data.len() as u64);
                let (_, rdr_hex) = rdr.into_inner();
                assert_eq!(rdr_hex, direct_hex);

                let mut rdr2 = ChecksumReader::new(*data, alg);
                let mut sink_tmp = Vec::new();
                rdr2.read_to_end(&mut sink_tmp).await.expect("reader2");
                assert_eq!(rdr2.finalize_hex(), direct_hex);

                let mut wr = ChecksumWriter::new(Vec::<u8>::new(), alg);
                assert_eq!(wr.algorithm(), alg);
                wr.write_all(data).await.expect("write");
                wr.flush().await.expect("flush");
                wr.shutdown().await.expect("shutdown");
                assert_eq!(wr.bytes_hashed(), data.len() as u64);
                let (written, wr_hex) = wr.into_inner();
                assert_eq!(written, *data);
                assert_eq!(wr_hex, direct_hex);

                let mut wr2 = ChecksumWriter::new(Vec::<u8>::new(), alg);
                wr2.write_all(data).await.expect("write2");
                assert_eq!(wr2.finalize_hex(), direct_hex);

                let mut cursor = *data;
                let async_hex = hash_async_reader(&mut cursor, alg, &cancel)
                    .await
                    .expect("hash");
                assert_eq!(async_hex, direct_hex);

                match (alg, known_md5, known_sha) {
                    (ChecksumAlgorithm::Md5, Some(exp), _) => assert_eq!(direct_hex, *exp),
                    (ChecksumAlgorithm::Sha256, _, Some(exp)) => assert_eq!(direct_hex, *exp),
                    _ => {}
                }
            }
            checked += 1;
        }
        assert_eq!(checked, payloads.len());

        let pre_cancel = CancellationToken::new();
        pre_cancel.cancel();
        let mut slice = &b"cancelled payload"[..];
        let err = hash_async_reader(&mut slice, ChecksumAlgorithm::Sha256, &pre_cancel)
            .await
            .expect_err("cancelled hash_async_reader must fail");
        assert_eq!(err.kind, ErrorKind::Cancelled);
    }
}
