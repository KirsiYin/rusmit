use crate::error::{RusmitError, RusmitResult};
use chardetng::EncodingDetector as ChardetDetector;
use encoding_rs::{Encoding, UTF_8, UTF_16BE, UTF_16LE};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EncodingDetectionResult {
    pub mime_charset: String,
    pub decoded: String,
    pub had_replacements: bool,
    pub confidence: f32,
}

impl EncodingDetectionResult {
    pub fn clamped_confidence(raw: f32) -> f32 {
        if raw.is_nan() {
            0.0
        } else {
            raw.clamp(0.0, 1.0)
        }
    }
}

#[derive(Debug, Default, Clone)]
pub struct EncodingDetector {
    pub strict: bool,
}

impl EncodingDetector {
    pub fn new(strict: bool) -> Self {
        Self { strict }
    }

    pub fn detect(&self, bytes: &[u8]) -> RusmitResult<EncodingDetectionResult> {
        if let Some(bom_res) = self.detect_bom(bytes)? {
            return Ok(bom_res);
        }

        if contains_iso_2022_jp_escape(bytes) {
            let (decoded, _, had_replacements) = encoding_rs::ISO_2022_JP.decode(bytes);
            if self.strict && had_replacements {
                return Err(RusmitError::malformed_response(
                    "invalid byte sequence for ISO-2022-JP",
                ));
            }
            let confidence = if had_replacements { 0.4 } else { 0.95 };
            return Ok(EncodingDetectionResult {
                mime_charset: "ISO-2022-JP".to_string(),
                decoded: decoded.into_owned(),
                had_replacements,
                confidence: EncodingDetectionResult::clamped_confidence(confidence),
            });
        }

        if let Ok(utf8) = std::str::from_utf8(bytes) {
            return Ok(EncodingDetectionResult {
                mime_charset: "UTF-8".to_string(),
                decoded: utf8.to_string(),
                had_replacements: false,
                confidence: 1.0,
            });
        }

        let mut detector = ChardetDetector::new();
        detector.feed(bytes, true);
        let encoding: &'static Encoding = detector.guess(None, true);
        let (decoded, _, had_replacements) = encoding.decode(bytes);
        if self.strict && had_replacements {
            return Err(RusmitError::malformed_response(format!(
                "invalid byte sequence for detected encoding {}",
                encoding.name()
            )));
        }

        let confidence = if had_replacements { 0.4 } else { 0.85 };
        Ok(EncodingDetectionResult {
            mime_charset: encoding.name().to_string(),
            decoded: decoded.into_owned(),
            had_replacements,
            confidence: EncodingDetectionResult::clamped_confidence(confidence),
        })
    }

    fn detect_bom(&self, bytes: &[u8]) -> RusmitResult<Option<EncodingDetectionResult>> {
        if let Some(rest) = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]) {
            let (decoded, had_replacements) = UTF_8.decode_without_bom_handling(rest);
            if self.strict && had_replacements {
                return Err(RusmitError::malformed_response(
                    "invalid UTF-8 byte sequence after BOM",
                ));
            }
            return Ok(Some(EncodingDetectionResult {
                mime_charset: "UTF-8".to_string(),
                decoded: decoded.into_owned(),
                had_replacements,
                confidence: if had_replacements { 0.4 } else { 1.0 },
            }));
        }
        if let Some(rest) = bytes.strip_prefix(&[0xFF, 0xFE]) {
            return self.decode_utf16_bom(rest, UTF_16LE, "UTF-16LE").map(Some);
        }
        if let Some(rest) = bytes.strip_prefix(&[0xFE, 0xFF]) {
            return self.decode_utf16_bom(rest, UTF_16BE, "UTF-16BE").map(Some);
        }
        Ok(None)
    }

    fn decode_utf16_bom(
        &self,
        rest: &[u8],
        enc: &'static Encoding,
        label: &str,
    ) -> RusmitResult<EncodingDetectionResult> {
        let (decoded, had_replacements) = enc.decode_without_bom_handling(rest);
        let flagged = had_replacements || rest.len() % 2 != 0;
        if self.strict && flagged {
            return Err(RusmitError::malformed_response(format!(
                "invalid {label} byte sequence after BOM"
            )));
        }
        Ok(EncodingDetectionResult {
            mime_charset: label.to_string(),
            decoded: decoded.into_owned(),
            had_replacements: flagged,
            confidence: if flagged { 0.4 } else { 1.0 },
        })
    }

    pub fn decode_with_hint(
        &self,
        bytes: &[u8],
        hint_charset: Option<&str>,
    ) -> RusmitResult<EncodingDetectionResult> {
        if let Some(bom_res) = self.detect_bom(bytes)? {
            return Ok(bom_res);
        }

        if let Some(enc) = hint_charset.and_then(|h| Encoding::for_label(h.trim().as_bytes())) {
            let (decoded, _, had_replacements) = enc.decode(bytes);
            if !had_replacements {
                return Ok(EncodingDetectionResult {
                    mime_charset: enc.name().to_string(),
                    decoded: decoded.into_owned(),
                    had_replacements: false,
                    confidence: 0.95,
                });
            }
            if self.strict {
                return Err(RusmitError::malformed_response(format!(
                    "invalid byte sequence for hinted encoding {}",
                    enc.name()
                )));
            }
        }

        self.detect(bytes)
    }
}

fn contains_iso_2022_jp_escape(bytes: &[u8]) -> bool {
    bytes
        .windows(3)
        .any(|w| matches!(w, b"\x1b$B" | b"\x1b$@" | b"\x1b(B" | b"\x1b(J" | b"\x1b(I"))
}

pub fn decode_remote_name(
    bytes: &[u8],
    hint_charset: Option<&str>,
) -> RusmitResult<EncodingDetectionResult> {
    EncodingDetector::new(false).decode_with_hint(bytes, hint_charset)
}

pub fn encode_for_remote(text: &str, target_charset: &str) -> RusmitResult<Vec<u8>> {
    let norm = target_charset.trim().to_ascii_lowercase();
    if matches!(norm.as_str(), "utf-8" | "utf8") {
        return Ok(text.as_bytes().to_vec());
    }
    if matches!(norm.as_str(), "utf-16le" | "utf16le") {
        let mut out = Vec::with_capacity(text.len() * 2);
        for u in text.encode_utf16() {
            out.extend_from_slice(&u.to_le_bytes());
        }
        return Ok(out);
    }
    if matches!(norm.as_str(), "utf-16be" | "utf16be") {
        let mut out = Vec::with_capacity(text.len() * 2);
        for u in text.encode_utf16() {
            out.extend_from_slice(&u.to_be_bytes());
        }
        return Ok(out);
    }

    let enc = Encoding::for_label(norm.as_bytes()).ok_or_else(|| {
        RusmitError::configuration_invalid(format!("unsupported target charset '{target_charset}'"))
    })?;
    let (encoded, _, had_unmappable) = enc.encode(text);
    if had_unmappable {
        return Err(RusmitError::malformed_response(format!(
            "text contains characters unrepresentable in charset {}",
            enc.name()
        )));
    }
    Ok(encoded.into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::ErrorKind;

    #[test]
    fn encoding_detection_bom_iso2022_and_strict_vs_lenient_matrix() {
        // Confidence clamping & ISO-2022-JP escape helper
        let clamp_cases = [
            (-0.5f32, 0.0f32),
            (0.0, 0.0),
            (0.75, 0.75),
            (1.75, 1.0),
            (f32::NAN, 0.0),
            (f32::INFINITY, 1.0),
        ];
        let mut clamp_count = 0usize;
        for (raw, exp) in &clamp_cases {
            assert_eq!(EncodingDetectionResult::clamped_confidence(*raw), *exp);
            clamp_count += 1;
        }
        assert_eq!(clamp_count, clamp_cases.len());

        for esc in [
            &b"\x1b$B"[..],
            &b"\x1b$@"[..],
            &b"\x1b(B"[..],
            &b"\x1b(J"[..],
            &b"\x1b(I"[..],
        ] {
            assert!(contains_iso_2022_jp_escape(esc));
        }
        assert!(!contains_iso_2022_jp_escape(b"plain-ascii"));

        let sjis_sample: &[u8] = &[
            0x83, 0x65, 0x83, 0x58, 0x83, 0x67, 0x83, 0x74, 0x83, 0x40, 0x83, 0x43, 0x83, 0x8b,
            b'.', b't', b'x', b't',
        ];
        let valid_cases: Vec<(&[u8], &str, &str)> = vec![
            ("hello-世界".as_bytes(), "UTF-8", "hello-世界"),
            (&[0xEF, 0xBB, 0xBF, b'h', b'i'], "UTF-8", "hi"),
            (&[0xFF, 0xFE, b'A', 0x00, b'B', 0x00], "UTF-16LE", "AB"),
            (&[0xFE, 0xFF, 0x00, b'Z'], "UTF-16BE", "Z"),
            (b"\x1b$B$3$s$K$A$O\x1b(B", "ISO-2022-JP", "こんにちは"),
            (sjis_sample, "Shift_JIS", "テストファイル.txt"),
        ];

        let strict = EncodingDetector::new(true);
        let lenient = EncodingDetector::new(false);
        let mut valid_count = 0usize;
        for (bytes, exp_charset, exp_text) in &valid_cases {
            let res = strict.detect(bytes).expect("strict detect valid");
            assert_eq!(res.mime_charset, *exp_charset);
            assert_eq!(res.decoded, *exp_text);
            assert!(!res.had_replacements);
            valid_count += 1;
        }
        assert_eq!(valid_count, valid_cases.len());

        // Malformed BOM & ISO-2022-JP sequences fail in strict mode, succeed with replacements in lenient mode
        let malformed_cases: Vec<&[u8]> = vec![
            &[0xEF, 0xBB, 0xBF, 0xFF, 0xFE],
            &[0xFF, 0xFE, b'A'],
            &[0xFE, 0xFF, b'A'],
            b"\x1b$B\xff\xfe\x1b(B",
        ];
        for bad in &malformed_cases {
            let err = strict
                .detect(bad)
                .expect_err("strict must reject malformed");
            assert_eq!(err.kind, ErrorKind::MalformedResponse);
            let ok = lenient
                .detect(bad)
                .expect("lenient falls back with replacement");
            assert!(ok.had_replacements);
            assert_eq!(ok.confidence, 0.4);
        }
    }

    #[test]
    fn remote_name_hinted_decode_and_encode_charset_matrix() {
        let roundtrip_cases = [
            ("hello-世界.txt", "utf-8", "UTF-8"),
            ("hello-世界.txt", "UTF8", "UTF-8"),
            ("テスト.txt", "Shift_JIS", "Shift_JIS"),
        ];
        let mut checked = 0usize;
        for (text, target_cs, expected_mime) in &roundtrip_cases {
            let encoded = encode_for_remote(text, target_cs).expect("encode succeeds");
            let decoded = decode_remote_name(&encoded, Some(target_cs)).expect("decode succeeds");
            assert_eq!(decoded.mime_charset, *expected_mime);
            assert_eq!(decoded.decoded, *text);
            checked += 1;
        }
        assert_eq!(checked, roundtrip_cases.len());

        // UTF-16LE and UTF-16BE encoding without BOM + hinted decode
        let le_bytes = encode_for_remote("Az", "utf-16le").expect("utf-16le");
        assert_eq!(le_bytes, vec![b'A', 0x00, b'z', 0x00]);
        let be_bytes = encode_for_remote("Az", "UTF16BE").expect("utf-16be");
        assert_eq!(be_bytes, vec![0x00, b'A', 0x00, b'z']);

        // BOM overrides wrong hint in decode_with_hint
        let bom_override = EncodingDetector::new(true)
            .decode_with_hint(&[0xEF, 0xBB, 0xBF, b'o', b'k'], Some("Shift_JIS"))
            .expect("BOM wins over hint");
        assert_eq!(bom_override.mime_charset, "UTF-8");
        assert_eq!(bom_override.decoded, "ok");

        // Strict vs lenient invalid hinted bytes and unknown hint fallback
        let strict_err = EncodingDetector::new(true)
            .decode_with_hint(&[0x81, 0x00], Some("Shift_JIS"))
            .expect_err("strict hint rejects invalid Shift_JIS");
        assert_eq!(strict_err.kind, ErrorKind::MalformedResponse);

        let fallback = decode_remote_name(b"ascii.txt", Some("nonexistent-label"))
            .expect("unknown hint falls back to detect");
        assert_eq!(fallback.decoded, "ascii.txt");

        assert_eq!(
            encode_for_remote("hello", "no-such-charset-999")
                .expect_err("unknown charset")
                .kind,
            ErrorKind::ConfigurationInvalid
        );
        assert_eq!(
            encode_for_remote("テスト", "windows-1252")
                .expect_err("unmappable")
                .kind,
            ErrorKind::MalformedResponse
        );
    }
}
