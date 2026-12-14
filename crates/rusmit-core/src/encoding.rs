use crate::error::{RusmitError, RusmitResult};
use chardetng::EncodingDetector as ChardetDetector;
use encoding_rs::{Encoding, UTF_16BE, UTF_16LE, UTF_8};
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
            let (decoded, had_replacements) = UTF_16LE.decode_without_bom_handling(rest);
            let odd_trailing = rest.len() % 2 != 0;
            let flagged = had_replacements || odd_trailing;
            if self.strict && flagged {
                return Err(RusmitError::malformed_response(
                    "invalid UTF-16LE byte sequence after BOM",
                ));
            }
            return Ok(Some(EncodingDetectionResult {
                mime_charset: "UTF-16LE".to_string(),
                decoded: decoded.into_owned(),
                had_replacements: flagged,
                confidence: if flagged { 0.4 } else { 1.0 },
            }));
        }
        if let Some(rest) = bytes.strip_prefix(&[0xFE, 0xFF]) {
            let (decoded, had_replacements) = UTF_16BE.decode_without_bom_handling(rest);
            let odd_trailing = rest.len() % 2 != 0;
            let flagged = had_replacements || odd_trailing;
            if self.strict && flagged {
                return Err(RusmitError::malformed_response(
                    "invalid UTF-16BE byte sequence after BOM",
                ));
            }
            return Ok(Some(EncodingDetectionResult {
                mime_charset: "UTF-16BE".to_string(),
                decoded: decoded.into_owned(),
                had_replacements: flagged,
                confidence: if flagged { 0.4 } else { 1.0 },
            }));
        }
        Ok(None)
    }

    pub fn decode_with_hint(
        &self,
        bytes: &[u8],
        hint_charset: Option<&str>,
    ) -> RusmitResult<EncodingDetectionResult> {
        if let Some(bom_res) = self.detect_bom(bytes)? {
            return Ok(bom_res);
        }

        if let Some(hint) = hint_charset {
            if let Some(enc) = Encoding::for_label(hint.trim().as_bytes()) {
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
    fn detects_utf8_and_shift_jis() {
        let detector = EncodingDetector::new(false);
        let utf8_res = detector
            .detect("hello-世界".as_bytes())
            .expect("utf8 should decode");
        assert_eq!(utf8_res.mime_charset, "UTF-8");
        assert_eq!(utf8_res.decoded, "hello-世界");
        assert!(!utf8_res.had_replacements);

        // Shift_JIS bytes for "テストファイル.txt"
        let sjis_bytes: &[u8] = &[
            0x83, 0x65, 0x83, 0x58, 0x83, 0x67, 0x83, 0x74, 0x83, 0x40, 0x83, 0x43, 0x83, 0x8b,
            b'.', b't', b'x', b't',
        ];
        let sjis_res = detector
            .detect(sjis_bytes)
            .expect("shift_jis should decode");
        assert_eq!(sjis_res.mime_charset, "Shift_JIS");
        assert_eq!(sjis_res.decoded, "テストファイル.txt");
    }

    #[test]
    fn detects_boms_and_rejects_malformed_strict() {
        let detector = EncodingDetector::new(true);

        let utf8_bom = [0xEF, 0xBB, 0xBF, b'h', b'i'];
        let res = detector.detect(&utf8_bom).expect("utf8 bom");
        assert_eq!(res.mime_charset, "UTF-8");
        assert_eq!(res.decoded, "hi");
        assert_eq!(res.confidence, 1.0);

        let utf16le_bom = [0xFF, 0xFE, b'A', 0x00, b'B', 0x00];
        let res_le = detector.detect(&utf16le_bom).expect("utf16le bom");
        assert_eq!(res_le.mime_charset, "UTF-16LE");
        assert_eq!(res_le.decoded, "AB");

        let utf16be_bom = [0xFE, 0xFF, 0x00, b'Z'];
        let res_be = detector.detect(&utf16be_bom).expect("utf16be bom");
        assert_eq!(res_be.mime_charset, "UTF-16BE");
        assert_eq!(res_be.decoded, "Z");

        // Truncated odd-length UTF-16LE after BOM must fail in strict mode
        let err = detector
            .detect(&[0xFF, 0xFE, b'A'])
            .expect_err("odd UTF-16LE must fail in strict mode");
        assert_eq!(err.kind, ErrorKind::MalformedResponse);
    }

    #[test]
    fn decode_and_encode_remote_name_roundtrips() {
        let sjis = encode_for_remote("テスト.txt", "Shift_JIS").expect("encode shift_jis");
        let dec = decode_remote_name(&sjis, Some("Shift_JIS")).expect("decode with hint");
        assert_eq!(dec.mime_charset, "Shift_JIS");
        assert_eq!(dec.decoded, "テスト.txt");

        let err = encode_for_remote("hello", "no-such-charset-999")
            .expect_err("unknown charset must fail");
        assert_eq!(err.kind, ErrorKind::ConfigurationInvalid);

        let unmappable = encode_for_remote("テスト", "windows-1252")
            .expect_err("unmappable Japanese in cp1252 must fail");
        assert_eq!(unmappable.kind, ErrorKind::MalformedResponse);
    }

    #[test]
    fn detects_iso_2022_jp_before_utf8_and_strict_hint_rejects_malformed() {
        let strict = EncodingDetector::new(true);
        let iso_bytes = b"\x1b$B$3$s$K$A$O\x1b(B";
        let iso_res = strict.detect(iso_bytes).expect("ISO-2022-JP should decode");
        assert_eq!(iso_res.mime_charset, "ISO-2022-JP");
        assert_eq!(iso_res.decoded, "こんにちは");
        assert!(!iso_res.had_replacements);

        let err = strict
            .decode_with_hint(&[0x81, 0x00], Some("Shift_JIS"))
            .expect_err("strict decode_with_hint must reject invalid Shift_JIS bytes");
        assert_eq!(err.kind, ErrorKind::MalformedResponse);
    }

    #[test]
    fn confidence_clamped_unit_interval() {
        assert_eq!(EncodingDetectionResult::clamped_confidence(-0.5), 0.0);
        assert_eq!(EncodingDetectionResult::clamped_confidence(1.75), 1.0);
        assert_eq!(EncodingDetectionResult::clamped_confidence(f32::NAN), 0.0);
        assert_eq!(EncodingDetectionResult::clamped_confidence(0.75), 0.75);
    }
}
