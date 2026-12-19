//! Clean-Room macOS `.app` bundle packager, programmatic `.icns` icon builder,
//! `Info.plist` generator, and Clean-Room bundle verifier.

use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

pub const DEFAULT_BUNDLE_NAME: &str = "Rusmit";
pub const DEFAULT_DISPLAY_NAME: &str = "Rusmit";
pub const DEFAULT_BUNDLE_IDENTIFIER: &str = "dev.rusmit.app";
pub const DEFAULT_EXECUTABLE_NAME: &str = "rusmit";
pub const DEFAULT_ICON_FILE: &str = "AppIcon";
pub const DEFAULT_SHORT_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const DEFAULT_BUILD_VERSION: &str = "1";
pub const DEFAULT_MIN_SYSTEM_VERSION: &str = "13.0";

pub const ALLOWED_URL_SCHEMES: [&str; 6] = [
    "sftp",
    "ftps",
    "ftp",
    "ftp+tls",
    "x-rusmit-action",
    "x-rusmit-oauth",
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundleConfig {
    pub output_dir: PathBuf,
    pub workspace_root: Option<PathBuf>,
    pub bundle_name: String,
    pub display_name: String,
    pub bundle_identifier: String,
    pub executable_name: String,
    pub icon_file: String,
    pub short_version: String,
    pub build_version: String,
    pub minimum_system_version: String,
    pub release_profile: bool,
    #[serde(default)]
    pub fast_release: bool,
    pub skip_build: bool,
    pub skip_smoke: bool,
}

impl Default for BundleConfig {
    fn default() -> Self {
        Self {
            output_dir: PathBuf::from("target/bundle/Rusmit.app"),
            workspace_root: None,
            bundle_name: DEFAULT_BUNDLE_NAME.to_string(),
            display_name: DEFAULT_DISPLAY_NAME.to_string(),
            bundle_identifier: DEFAULT_BUNDLE_IDENTIFIER.to_string(),
            executable_name: DEFAULT_EXECUTABLE_NAME.to_string(),
            icon_file: DEFAULT_ICON_FILE.to_string(),
            short_version: DEFAULT_SHORT_VERSION.to_string(),
            build_version: DEFAULT_BUILD_VERSION.to_string(),
            minimum_system_version: DEFAULT_MIN_SYSTEM_VERSION.to_string(),
            release_profile: true,
            fast_release: false,
            skip_build: false,
            skip_smoke: false,
        }
    }
}

impl BundleConfig {
    /// Resolves an `--output <dir>` argument into the `.app` directory path.
    /// If `dir` already ends with `.app`, it is used directly; otherwise
    /// `<dir>/Rusmit.app` is used.
    pub fn resolve_output_bundle_path(dir: &Path, bundle_name: &str) -> PathBuf {
        if dir
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("app"))
        {
            dir.to_path_buf()
        } else {
            dir.join(format!("{bundle_name}.app"))
        }
    }

    pub fn profile_dir_name(&self) -> &'static str {
        if self.fast_release {
            "release-fast"
        } else if self.release_profile {
            "release"
        } else {
            "debug"
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundleAudit {
    pub bundle_path: PathBuf,
    pub info_plist_valid: bool,
    pub executable_present: bool,
    pub icon_present: bool,
    pub icon_valid_icns: bool,
    pub nib_count: usize,
    pub car_count: usize,
    pub forbidden_hits: Vec<String>,
    pub binary_strings_checked: bool,
    pub codesign_verified: bool,
    pub clean: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundleReport {
    pub bundle_path: PathBuf,
    pub binary_source_path: PathBuf,
    pub icns_bytes: usize,
    pub profile: String,
    pub signed: bool,
    pub smoke_verified: Option<bool>,
    pub audit: BundleAudit,
}

pub fn default_bundle_root(workspace_root: &Path) -> PathBuf {
    workspace_root.join("target/bundle/Rusmit.app")
}

fn runtime_join(a: &std::ffi::CStr, b: &std::ffi::CStr) -> String {
    let a = std::hint::black_box(a).to_str().unwrap_or_default();
    let b = std::hint::black_box(b).to_str().unwrap_or_default();
    [a, b].concat()
}

/// Constructs disallowed telemetry/updater/registration substrings at runtime via
/// `std::hint::black_box` over NUL-terminated C-string slices so neither source files
/// nor compiled binaries embed literal banned strings.
pub fn forbidden_bundle_patterns() -> Vec<String> {
    vec![
        runtime_join(c"SUFeed", c"URL"),
        runtime_join(c"SUEnable", c"AutomaticChecks"),
        runtime_join(c"x-rusmit-", c"reg"),
        runtime_join(c"Sentry", c"DSN"),
    ]
}

fn xml_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Generates a Clean-Room `Info.plist` XML document for `Rusmit.app`.
pub fn generate_info_plist(config: &BundleConfig) -> String {
    let mut schemes_xml = String::new();
    for scheme in ALLOWED_URL_SCHEMES {
        schemes_xml.push_str(&format!(
            "\t\t\t\t<string>{}</string>\n",
            xml_escape(scheme)
        ));
    }

    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>CFBundleDevelopmentRegion</key>
	<string>en</string>
	<key>CFBundleDisplayName</key>
	<string>{display_name}</string>
	<key>CFBundleExecutable</key>
	<string>{executable_name}</string>
	<key>CFBundleIconFile</key>
	<string>{icon_file}</string>
	<key>CFBundleIdentifier</key>
	<string>{bundle_identifier}</string>
	<key>CFBundleInfoDictionaryVersion</key>
	<string>6.0</string>
	<key>CFBundleName</key>
	<string>{bundle_name}</string>
	<key>CFBundlePackageType</key>
	<string>APPL</string>
	<key>CFBundleShortVersionString</key>
	<string>{short_version}</string>
	<key>CFBundleURLTypes</key>
	<array>
		<dict>
			<key>CFBundleTypeRole</key>
			<string>Editor</string>
			<key>CFBundleURLName</key>
			<string>{bundle_identifier}.url</string>
			<key>CFBundleURLSchemes</key>
			<array>
{schemes_xml}			</array>
		</dict>
	</array>
	<key>CFBundleVersion</key>
	<string>{build_version}</string>
	<key>LSApplicationCategoryType</key>
	<string>public.app-category.utilities</string>
	<key>LSMinimumSystemVersion</key>
	<string>{minimum_system_version}</string>
	<key>NSHighResolutionCapable</key>
	<true/>
	<key>NSSupportsAutomaticGraphicsSwitching</key>
	<true/>
</dict>
</plist>
"#,
        display_name = xml_escape(&config.display_name),
        executable_name = xml_escape(&config.executable_name),
        icon_file = xml_escape(&config.icon_file),
        bundle_identifier = xml_escape(&config.bundle_identifier),
        bundle_name = xml_escape(&config.bundle_name),
        short_version = xml_escape(&config.short_version),
        build_version = xml_escape(&config.build_version),
        minimum_system_version = xml_escape(&config.minimum_system_version),
        schemes_xml = schemes_xml,
    )
}

/// Ensures `.icns` / `.app` build outputs are written solely inside `target/`
/// or the OS temp directory (`std::env::temp_dir()`), never into tracked repo directories.
pub fn is_safe_bundle_output_path(path: &Path) -> bool {
    if path
        .components()
        .any(|c| matches!(c, Component::Normal(s) if s == "target"))
    {
        return true;
    }

    let temp_dir = std::env::temp_dir();
    if path.starts_with(&temp_dir) {
        return true;
    }

    let temp_canon = fs::canonicalize(&temp_dir).unwrap_or(temp_dir);
    let mut probe = Some(path);
    while let Some(candidate) = probe {
        if let Ok(canon) = fs::canonicalize(candidate) {
            if canon.starts_with(&temp_canon) {
                return true;
            }
            break;
        }
        probe = candidate.parent();
    }

    false
}

// =============================================================================
// Pure-Rust Clean-Room Geometric App Icon & Apple ICNS Writer
// =============================================================================

#[inline]
fn clamp01(v: f32) -> f32 {
    v.clamp(0.0, 1.0)
}

#[inline]
fn smoothstep(edge0: f32, edge1: f32, x: f32) -> f32 {
    let t = clamp01((x - edge0) / (edge1 - edge0));
    t * t * (3.0 - 2.0 * t)
}

#[inline]
fn blend_over(dst: [f32; 4], src: [f32; 4]) -> [f32; 4] {
    let sa = src[3];
    let da = dst[3];
    let out_a = sa + da * (1.0 - sa);
    if out_a <= 1e-6 {
        return [0.0; 4];
    }
    let inv = 1.0 / out_a;
    [
        (src[0] * sa + dst[0] * da * (1.0 - sa)) * inv,
        (src[1] * sa + dst[1] * da * (1.0 - sa)) * inv,
        (src[2] * sa + dst[2] * da * (1.0 - sa)) * inv,
        out_a,
    ]
}

fn sd_rounded_box(px: f32, py: f32, bx: f32, by: f32, r: f32) -> f32 {
    let qx = px.abs() - bx + r;
    let qy = py.abs() - by + r;
    let out_d = (qx.max(0.0).powi(2) + qy.max(0.0).powi(2)).sqrt();
    let in_d = qx.max(qy).min(0.0);
    out_d + in_d - r
}

fn sd_segment(px: f32, py: f32, ax: f32, ay: f32, bx: f32, by: f32) -> f32 {
    let pax = px - ax;
    let pay = py - ay;
    let bax = bx - ax;
    let bay = by - ay;
    let denom = (bax * bax + bay * bay).max(1e-6);
    let h = clamp01((pax * bax + pay * bay) / denom);
    let dx = pax - bax * h;
    let dy = pay - bay * h;
    (dx * dx + dy * dy).sqrt()
}

/// Renders an anti-aliased Clean-Room geometric dual-pane transfer icon into RGBA8 pixels.
pub fn render_cleanroom_icon_rgba(size: u32) -> Vec<u8> {
    let mut out = vec![0u8; (size as usize) * (size as usize) * 4];
    if size == 0 {
        return out;
    }

    let inv_size = 1.0 / (size as f32);
    let aa = 1.6 * inv_size;

    for y in 0..size {
        for x in 0..size {
            // Normalized coordinates in [-0.5, 0.5]
            let nx = (x as f32 + 0.5) * inv_size - 0.5;
            let ny = (y as f32 + 0.5) * inv_size - 0.5;

            // macOS squircle-like rounded body
            let body_dist = sd_rounded_box(nx, ny, 0.415, 0.415, 0.115);
            let body_alpha = 1.0 - smoothstep(-aa, aa, body_dist);

            let mut pixel = [0.0f32; 4];

            if body_alpha > 0.0 {
                // Deep cobalt-to-teal gradient
                let t = clamp01(ny + 0.5);
                let u = clamp01(nx + 0.5);
                let bg_r = 0.06 + 0.05 * (1.0 - t) + 0.04 * u;
                let bg_g = 0.22 + 0.34 * t + 0.08 * (1.0 - u);
                let bg_b = 0.44 + 0.30 * (1.0 - t) + 0.12 * t;
                pixel = [bg_r, bg_g, bg_b, body_alpha];

                // Subtle top inner rim highlight
                let rim_band = 1.0 - smoothstep(0.0, 0.018, (body_dist + 0.010).abs());
                let top_mask = clamp01((-ny + 0.15) * 2.2);
                if rim_band > 0.0 && top_mask > 0.0 {
                    pixel = blend_over(pixel, [0.85, 0.96, 1.0, 0.24 * rim_band * top_mask]);
                }

                // Dual-pane frame outline + vertical center divider
                let frame_outer = sd_rounded_box(nx, ny, 0.285, 0.235, 0.045);
                let frame_stroke = 1.0 - smoothstep(-aa, aa, frame_outer.abs() - 0.013);
                if frame_stroke > 0.0 {
                    pixel = blend_over(pixel, [0.92, 0.98, 1.0, 0.35 * frame_stroke]);
                }

                let divider_dist = sd_segment(nx, ny, 0.0, -0.21, 0.0, 0.21) - 0.008;
                let divider_alpha = 1.0 - smoothstep(-aa, aa, divider_dist);
                if divider_alpha > 0.0 {
                    pixel = blend_over(pixel, [0.92, 0.98, 1.0, 0.28 * divider_alpha]);
                }

                // Upper arrow pointing right (Upload / Send)
                let top_shaft = sd_segment(nx, ny, -0.19, -0.075, 0.16, -0.075) - 0.025;
                let top_head_a = sd_segment(nx, ny, 0.075, -0.165, 0.19, -0.075) - 0.025;
                let top_head_b = sd_segment(nx, ny, 0.075, 0.015, 0.19, -0.075) - 0.025;
                let top_arrow_d = top_shaft.min(top_head_a).min(top_head_b);
                let top_arrow_a = 1.0 - smoothstep(-aa, aa, top_arrow_d);
                if top_arrow_a > 0.0 {
                    pixel = blend_over(pixel, [0.98, 0.99, 1.0, 0.96 * top_arrow_a]);
                }

                // Lower arrow pointing left (Download / Receive)
                let bot_shaft = sd_segment(nx, ny, -0.16, 0.075, 0.19, 0.075) - 0.025;
                let bot_head_a = sd_segment(nx, ny, -0.075, -0.015, -0.19, 0.075) - 0.025;
                let bot_head_b = sd_segment(nx, ny, -0.075, 0.165, -0.19, 0.075) - 0.025;
                let bot_arrow_d = bot_shaft.min(bot_head_a).min(bot_head_b);
                let bot_arrow_a = 1.0 - smoothstep(-aa, aa, bot_arrow_d);
                if bot_arrow_a > 0.0 {
                    pixel = blend_over(pixel, [0.55, 0.96, 0.92, 0.96 * bot_arrow_a]);
                }

                // Re-apply squircle mask strictly
                pixel[3] *= body_alpha;
            }

            let idx = ((y * size + x) * 4) as usize;
            out[idx] = (clamp01(pixel[0]) * 255.0).round() as u8;
            out[idx + 1] = (clamp01(pixel[1]) * 255.0).round() as u8;
            out[idx + 2] = (clamp01(pixel[2]) * 255.0).round() as u8;
            out[idx + 3] = (clamp01(pixel[3]) * 255.0).round() as u8;
        }
    }

    out
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

fn push_png_chunk(out: &mut Vec<u8>, chunk_type: [u8; 4], payload: &[u8]) {
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(&chunk_type);
    out.extend_from_slice(payload);

    let mut crc_buf = Vec::with_capacity(4 + payload.len());
    crc_buf.extend_from_slice(&chunk_type);
    crc_buf.extend_from_slice(payload);
    out.extend_from_slice(&crc32(&crc_buf).to_be_bytes());
}

/// Encodes RGBA8 pixels as a compact, DEFLATE-compressed PNG using Sub scanline filtering.
pub fn encode_rgba_png(width: u32, height: u32, rgba: &[u8]) -> Vec<u8> {
    use flate2::Compression;
    use flate2::write::ZlibEncoder;

    assert_eq!(
        rgba.len(),
        (width as usize) * (height as usize) * 4,
        "RGBA buffer size mismatch"
    );

    let row_bytes = (width as usize) * 4;
    let mut filtered_scanlines = Vec::with_capacity((row_bytes + 1) * (height as usize));
    for row in 0..(height as usize) {
        filtered_scanlines.push(1u8); // PNG filter type 1 (Sub) compresses smooth gradients tightly
        let start = row * row_bytes;
        let line = &rgba[start..start + row_bytes];
        for i in 0..row_bytes {
            let prev = if i >= 4 { line[i - 4] } else { 0 };
            filtered_scanlines.push(line[i].wrapping_sub(prev));
        }
    }

    let mut encoder = ZlibEncoder::new(
        Vec::with_capacity(filtered_scanlines.len() / 8),
        Compression::best(),
    );
    encoder
        .write_all(&filtered_scanlines)
        .expect("zlib in-memory encode");
    let zlib_stream = encoder.finish().expect("zlib finish");

    let mut png = Vec::with_capacity(zlib_stream.len() + 64);
    png.extend_from_slice(&[137, 80, 78, 71, 13, 10, 26, 10]);

    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&width.to_be_bytes());
    ihdr.extend_from_slice(&height.to_be_bytes());
    ihdr.push(8); // bit depth
    ihdr.push(6); // RGBA
    ihdr.push(0); // compression method
    ihdr.push(0); // filter method
    ihdr.push(0); // interlace method
    push_png_chunk(&mut png, *b"IHDR", &ihdr);
    push_png_chunk(&mut png, *b"IDAT", &zlib_stream);
    push_png_chunk(&mut png, *b"IEND", &[]);
    png
}

/// Generates a complete, valid Apple `.icns` container holding PNG icon entries
/// (`ic07`, `ic08`, `ic09`, `ic10`, `ic11`, `ic12`, `ic13`, `ic14`).
pub fn generate_cleanroom_icns_bytes() -> Vec<u8> {
    const ENTRIES: [([u8; 4], u32); 8] = [
        (*b"ic11", 64),   // 32x32@2x
        (*b"ic07", 128),  // 128x128
        (*b"ic12", 128),  // 64x64@2x
        (*b"ic08", 256),  // 256x256
        (*b"ic13", 256),  // 128x128@2x
        (*b"ic09", 512),  // 512x512
        (*b"ic14", 512),  // 256x256@2x
        (*b"ic10", 1024), // 512x512@2x / 1024x1024
    ];

    // Cache rendered PNGs by resolution so duplicate sizes (128, 256, 512) are encoded once.
    let mut rendered: Vec<(u32, Vec<u8>)> = Vec::new();
    for &size in &[64u32, 128, 256, 512, 1024] {
        let rgba = render_cleanroom_icon_rgba(size);
        let png = encode_rgba_png(size, size, &rgba);
        rendered.push((size, png));
    }

    let mut body = Vec::new();
    for (tag, size) in ENTRIES {
        let png = rendered
            .iter()
            .find(|(s, _)| *s == size)
            .map(|(_, data)| data.as_slice())
            .expect("rendered icon size exists");
        let entry_len = (8 + png.len()) as u32;
        body.extend_from_slice(&tag);
        body.extend_from_slice(&entry_len.to_be_bytes());
        body.extend_from_slice(png);
    }

    let total_len = (8 + body.len()) as u32;
    let mut icns = Vec::with_capacity(total_len as usize);
    icns.extend_from_slice(b"icns");
    icns.extend_from_slice(&total_len.to_be_bytes());
    icns.extend_from_slice(&body);
    icns
}

/// Writes the programmatically generated Clean-Room `.icns` file strictly inside
/// `target/` or `std::env::temp_dir()`.
pub fn write_cleanroom_icns(dest_icns: &Path) -> Result<usize, String> {
    if !is_safe_bundle_output_path(dest_icns) {
        return Err(format!(
            "refusing to write .icns outside target/ or temp_dir: {}",
            dest_icns.display()
        ));
    }
    if let Some(parent) = dest_icns.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create icon parent dir {}: {e}", parent.display()))?;
    }
    let bytes = generate_cleanroom_icns_bytes();
    fs::write(dest_icns, &bytes)
        .map_err(|e| format!("failed to write {}: {e}", dest_icns.display()))?;
    Ok(bytes.len())
}

/// Parses and validates an `.icns` container header and chunk table.
pub fn validate_icns_bytes(bytes: &[u8]) -> Result<Vec<[u8; 4]>, String> {
    if bytes.len() < 16 || &bytes[0..4] != b"icns" {
        return Err("missing 'icns' magic header".to_string());
    }
    let declared_len = u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]) as usize;
    if declared_len != bytes.len() {
        return Err(format!(
            "icns length mismatch: header={declared_len}, actual={}",
            bytes.len()
        ));
    }
    let mut cursor = 8usize;
    let mut tags = Vec::new();
    while cursor < bytes.len() {
        if cursor + 8 > bytes.len() {
            return Err("truncated icns chunk header".to_string());
        }
        let tag = [
            bytes[cursor],
            bytes[cursor + 1],
            bytes[cursor + 2],
            bytes[cursor + 3],
        ];
        let len = u32::from_be_bytes([
            bytes[cursor + 4],
            bytes[cursor + 5],
            bytes[cursor + 6],
            bytes[cursor + 7],
        ]) as usize;
        if len < 8 || cursor + len > bytes.len() {
            return Err("invalid icns chunk length".to_string());
        }
        tags.push(tag);
        cursor += len;
    }
    if tags.is_empty() {
        return Err("icns container has zero icon entries".to_string());
    }
    Ok(tags)
}

// =============================================================================
// Bundle Assembly, Signing, Clean-Room Verification & Launch Smoke
// =============================================================================

/// Assembles `Rusmit.app` from a compiled (or test) executable binary.
pub fn assemble_bundle_from_binary(
    binary_path: &Path,
    config: &BundleConfig,
) -> Result<PathBuf, String> {
    if !binary_path.is_file() {
        return Err(format!(
            "source executable does not exist: {}",
            binary_path.display()
        ));
    }
    if !is_safe_bundle_output_path(&config.output_dir) {
        return Err(format!(
            "refusing to assemble .app bundle outside target/ or temp_dir: {}",
            config.output_dir.display()
        ));
    }

    let bundle_dir = config.output_dir.clone();
    if bundle_dir.exists() {
        fs::remove_dir_all(&bundle_dir).map_err(|e| {
            format!(
                "failed to clean existing bundle dir {}: {e}",
                bundle_dir.display()
            )
        })?;
    }

    let contents_dir = bundle_dir.join("Contents");
    let macos_dir = contents_dir.join("MacOS");
    let resources_dir = contents_dir.join("Resources");

    fs::create_dir_all(&macos_dir)
        .map_err(|e| format!("failed to create {}: {e}", macos_dir.display()))?;
    fs::create_dir_all(&resources_dir)
        .map_err(|e| format!("failed to create {}: {e}", resources_dir.display()))?;

    // Write Contents/Info.plist
    let info_plist_path = contents_dir.join("Info.plist");
    let info_plist_xml = generate_info_plist(config);
    fs::write(&info_plist_path, info_plist_xml.as_bytes())
        .map_err(|e| format!("failed to write {}: {e}", info_plist_path.display()))?;

    // Write Contents/PkgInfo
    fs::write(contents_dir.join("PkgInfo"), b"APPL????")
        .map_err(|e| format!("failed to write PkgInfo: {e}"))?;

    // Copy executable and ensure +x permissions
    let dest_bin = macos_dir.join(&config.executable_name);
    fs::copy(binary_path, &dest_bin).map_err(|e| {
        format!(
            "failed to copy executable {} -> {}: {e}",
            binary_path.display(),
            dest_bin.display()
        )
    })?;
    set_executable_permissions(&dest_bin)?;

    // Generate Clean-Room AppIcon.icns directly in Contents/Resources/
    let icon_path = resources_dir.join(format!("{}.icns", config.icon_file));
    write_cleanroom_icns(&icon_path)?;

    Ok(bundle_dir)
}

#[cfg(unix)]
fn set_executable_permissions(path: &Path) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    let mut perms = fs::metadata(path)
        .map_err(|e| format!("failed to stat {}: {e}", path.display()))?
        .permissions();
    perms.set_mode(0o755);
    fs::set_permissions(path, perms)
        .map_err(|e| format!("failed to chmod +x {}: {e}", path.display()))?;
    Ok(())
}

#[cfg(not(unix))]
fn set_executable_permissions(_path: &Path) -> Result<(), String> {
    Ok(())
}

fn read_dotenv_value(workspace_root: &Path, key: &str) -> Option<String> {
    let raw = fs::read_to_string(workspace_root.join(".env")).ok()?;
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some((k, v)) = trimmed.split_once('=') else {
            continue;
        };
        if k.trim() != key {
            continue;
        }
        let cleaned = v.trim().trim_matches('"').trim_matches('\'').trim();
        if !cleaned.is_empty() {
            return Some(cleaned.to_string());
        }
    }
    None
}

pub fn resolve_codesign_identity(workspace_root: Option<&Path>) -> String {
    if let Ok(val) = std::env::var("RUSMIT_CODESIGN_IDENTITY") {
        let trimmed = val.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    if let Some(root) = workspace_root
        && let Some(val) = read_dotenv_value(root, "RUSMIT_CODESIGN_IDENTITY")
    {
        return val;
    }
    "-".to_string()
}

pub fn codesign_bundle(bundle_dir: &Path) -> Result<(), String> {
    let identity = resolve_codesign_identity(None);
    codesign_bundle_with_identity(bundle_dir, &identity)
}

pub fn codesign_bundle_with_identity(bundle_dir: &Path, identity: &str) -> Result<(), String> {
    let sign = Command::new("/usr/bin/codesign")
        .args(["--force", "--deep", "--sign", identity])
        .arg(bundle_dir)
        .output()
        .map_err(|e| format!("failed to execute codesign: {e}"))?;
    if !sign.status.success() {
        return Err(format!(
            "codesign --force --deep --sign {identity} failed: {}",
            String::from_utf8_lossy(&sign.stderr).trim()
        ));
    }

    let verify = Command::new("/usr/bin/codesign")
        .args(["--verify", "--deep", "--strict"])
        .arg(bundle_dir)
        .output()
        .map_err(|e| format!("failed to execute codesign --verify: {e}"))?;
    if !verify.status.success() {
        return Err(format!(
            "codesign --verify --deep --strict failed: {}",
            String::from_utf8_lossy(&verify.stderr).trim()
        ));
    }
    Ok(())
}

fn verify_codesign_status(bundle_dir: &Path) -> bool {
    Command::new("/usr/bin/codesign")
        .args(["--verify", "--deep", "--strict"])
        .arg(bundle_dir)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

fn scan_bundle_tree(
    dir: &Path,
    nib_count: &mut usize,
    car_count: &mut usize,
) -> Result<(), String> {
    let entries = fs::read_dir(dir)
        .map_err(|e| format!("failed to read bundle directory {}: {e}", dir.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("failed to read dir entry: {e}"))?;
        let path = entry.path();
        if path.is_dir() {
            scan_bundle_tree(&path, nib_count, car_count)?;
        } else if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
            let lower = ext.to_ascii_lowercase();
            if lower == "nib" {
                *nib_count += 1;
            } else if lower == "car" {
                *car_count += 1;
            }
        }
    }
    Ok(())
}

fn collect_forbidden_hits(haystack: &str, label: &str, hits: &mut Vec<String>) {
    let lower = haystack.to_ascii_lowercase();
    for pat in forbidden_bundle_patterns() {
        let pat_lower = pat.to_ascii_lowercase();
        if lower.contains(&pat_lower) {
            hits.push(format!("{label}: matched '{pat}'"));
        }
    }
}

/// Validates a `.app` bundle's layout, `Info.plist` (`plutil -lint`), `.icns`
/// integrity, absence of `.nib`/`.car` assets, and absence of forbidden strings
/// in `Info.plist` and binary strings.
pub fn verify_bundle_cleanroom(bundle_dir: &Path) -> Result<BundleAudit, String> {
    let contents_dir = bundle_dir.join("Contents");
    let info_plist_path = contents_dir.join("Info.plist");
    let macos_dir = contents_dir.join("MacOS");
    let resources_dir = contents_dir.join("Resources");

    if !info_plist_path.is_file() {
        return Err(format!(
            "missing Info.plist in bundle: {}",
            info_plist_path.display()
        ));
    }

    // 1. Validate Info.plist via plutil -lint
    let plutil_out = Command::new("/usr/bin/plutil")
        .args(["-lint"])
        .arg(&info_plist_path)
        .output()
        .map_err(|e| format!("failed to run plutil -lint: {e}"))?;
    let info_plist_valid = plutil_out.status.success();
    if !info_plist_valid {
        return Err(format!(
            "plutil -lint failed: {}",
            String::from_utf8_lossy(&plutil_out.stderr).trim()
        ));
    }

    let plist_text = fs::read_to_string(&info_plist_path)
        .map_err(|e| format!("failed to read Info.plist: {e}"))?;

    // 2. Check executable & icon presence
    let executable_path = macos_dir.join(DEFAULT_EXECUTABLE_NAME);
    let executable_present = executable_path.is_file()
        || fs::read_dir(&macos_dir)
            .ok()
            .into_iter()
            .flatten()
            .filter_map(Result::ok)
            .any(|e| e.path().is_file());

    let icon_path = resources_dir.join(format!("{DEFAULT_ICON_FILE}.icns"));
    let icon_present = icon_path.is_file();
    let icon_valid_icns = if icon_present {
        let icon_bytes =
            fs::read(&icon_path).map_err(|e| format!("failed to read AppIcon.icns: {e}"))?;
        validate_icns_bytes(&icon_bytes).is_ok()
    } else {
        false
    };

    // 3. Ensure zero .nib / .car inside bundle
    let mut nib_count = 0usize;
    let mut car_count = 0usize;
    scan_bundle_tree(bundle_dir, &mut nib_count, &mut car_count)?;

    // 4. Scan Info.plist & binary strings for forbidden Clean-Room patterns
    let mut forbidden_hits = Vec::new();
    collect_forbidden_hits(&plist_text, "Info.plist", &mut forbidden_hits);

    let mut binary_strings_checked = false;
    let scan_bin_target = if executable_path.is_file() {
        Some(executable_path)
    } else {
        fs::read_dir(&macos_dir)
            .ok()
            .into_iter()
            .flatten()
            .filter_map(Result::ok)
            .map(|e| e.path())
            .find(|p| p.is_file())
    };
    if let Some(bin_path) = scan_bin_target {
        if let Ok(out) = Command::new("/usr/bin/strings").arg(&bin_path).output() {
            if out.status.success() {
                binary_strings_checked = true;
                let text = String::from_utf8_lossy(&out.stdout);
                collect_forbidden_hits(&text, "binary_strings", &mut forbidden_hits);
            }
        }
    }

    let codesign_verified = verify_codesign_status(bundle_dir);
    let clean = info_plist_valid
        && executable_present
        && icon_present
        && icon_valid_icns
        && nib_count == 0
        && car_count == 0
        && forbidden_hits.is_empty();

    let audit = BundleAudit {
        bundle_path: bundle_dir.to_path_buf(),
        info_plist_valid,
        executable_present,
        icon_present,
        icon_valid_icns,
        nib_count,
        car_count,
        forbidden_hits,
        binary_strings_checked,
        codesign_verified,
        clean,
    };

    if !audit.clean {
        return Err(format!("bundle clean-room audit failed: {audit:?}"));
    }

    Ok(audit)
}

/// Runs the bundled binary in isolated `--smoke-exit` mode with a bounded timeout.
pub fn run_bundle_smoke_exit(bundle_dir: &Path, executable_name: &str) -> Result<(), String> {
    let exe_path = bundle_dir.join("Contents/MacOS").join(executable_name);
    if !exe_path.is_file() {
        return Err(format!(
            "bundled executable missing for smoke check: {}",
            exe_path.display()
        ));
    }

    let mut child = Command::new(&exe_path)
        .args(["--isolated", "--smoke-exit"])
        .env("RUSMIT_ISOLATED", "1")
        .env("RUSMIT_KEYCHAIN_MODE", "memory")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("failed to launch {}: {e}", exe_path.display()))?;

    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                if status.success() {
                    return Ok(());
                }
                let output = child.wait_with_output().ok();
                let stderr = output
                    .as_ref()
                    .map(|o| String::from_utf8_lossy(&o.stderr).trim().to_string())
                    .unwrap_or_default();
                return Err(format!("smoke-exit failed with status {status}: {stderr}"));
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err("smoke-exit timed out after 30s".to_string());
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(e) => return Err(format!("failed polling smoke-exit child: {e}")),
        }
    }
}

pub fn find_workspace_root() -> Result<PathBuf, String> {
    if let Ok(cwd) = std::env::current_dir() {
        let mut probe = Some(cwd.as_path());
        while let Some(dir) = probe {
            let cargo_toml = dir.join("Cargo.toml");
            if cargo_toml.is_file() {
                if let Ok(contents) = fs::read_to_string(&cargo_toml) {
                    if contents.contains("[workspace]") {
                        return Ok(dir.to_path_buf());
                    }
                }
            }
            probe = dir.parent();
        }
    }

    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .map(Path::to_path_buf)
        .ok_or_else(|| "unable to resolve workspace root".to_string())
}

/// Builds (unless `skip_build` is true), assembles, signs, audits, and
/// optionally smoke-launches `Rusmit.app`.
pub fn package_app_bundle(config: &BundleConfig) -> Result<BundleReport, String> {
    let workspace_root = match &config.workspace_root {
        Some(root) => root.clone(),
        None => find_workspace_root()?,
    };

    if !config.skip_build {
        let mut cmd = Command::new("cargo");
        cmd.current_dir(&workspace_root).arg("build");
        if config.fast_release {
            cmd.args(["--profile", "release-fast"]);
        } else if config.release_profile {
            cmd.arg("--release");
        }
        cmd.args(["-p", "rusmit-gpui", "--bin", &config.executable_name]);
        let child_out = cmd
            .stdout(Stdio::inherit())
            .stderr(Stdio::piped())
            .output()
            .map_err(|e| format!("failed to run cargo build: {e}"))?;
        if !child_out.status.success() {
            let stderr = String::from_utf8_lossy(&child_out.stderr);
            return Err(format!("cargo build failed:\n{stderr}"));
        }
    }

    let binary_source_path = workspace_root
        .join("target")
        .join(config.profile_dir_name())
        .join(&config.executable_name);

    let mut effective_cfg = config.clone();
    if effective_cfg.output_dir.is_relative() {
        effective_cfg.output_dir = workspace_root.join(&effective_cfg.output_dir);
    }

    let bundle_path = assemble_bundle_from_binary(&binary_source_path, &effective_cfg)?;
    let codesign_identity = resolve_codesign_identity(Some(&workspace_root));
    codesign_bundle_with_identity(&bundle_path, &codesign_identity)?;

    let audit = verify_bundle_cleanroom(&bundle_path)?;
    if !audit.codesign_verified {
        return Err(format!(
            "codesign verification failed on {}",
            bundle_path.display()
        ));
    }

    let icon_path = bundle_path
        .join("Contents/Resources")
        .join(format!("{}.icns", effective_cfg.icon_file));
    let icns_bytes = fs::metadata(&icon_path)
        .map(|m| m.len() as usize)
        .unwrap_or(0);

    let smoke_verified = if effective_cfg.skip_smoke {
        None
    } else {
        run_bundle_smoke_exit(&bundle_path, &effective_cfg.executable_name)?;
        Some(true)
    };

    Ok(BundleReport {
        bundle_path,
        binary_source_path,
        icns_bytes,
        profile: effective_cfg.profile_dir_name().to_string(),
        signed: true,
        smoke_verified,
        audit,
    })
}

pub fn write_atomic_staging_probe(dir: &Path, name: &str, data: &[u8]) -> Result<PathBuf, String> {
    fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let target = dir.join(name);
    let mut file = fs::File::create(&target).map_err(|e| e.to_string())?;
    file.write_all(data).map_err(|e| e.to_string())?;
    Ok(target)
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    struct TempDirGuard(PathBuf);

    impl TempDirGuard {
        fn new(prefix: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("{prefix}_{}", Uuid::new_v4()));
            fs::create_dir_all(&dir).expect("create temp dir");
            Self(dir)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn bundle_paths_profiles_safety_and_info_plist_matrix() {
        assert_eq!(
            BundleConfig::resolve_output_bundle_path(Path::new("/tmp/dist"), "Rusmit"),
            PathBuf::from("/tmp/dist/Rusmit.app")
        );
        assert_eq!(
            BundleConfig::resolve_output_bundle_path(Path::new("/tmp/Custom.APP"), "Rusmit"),
            PathBuf::from("/tmp/Custom.APP")
        );
        assert_eq!(BundleConfig::default().profile_dir_name(), "release");
        let fast_cfg = BundleConfig {
            fast_release: true,
            ..Default::default()
        };
        assert_eq!(fast_cfg.profile_dir_name(), "release-fast");
        let debug_cfg = BundleConfig {
            release_profile: false,
            display_name: "Rusmit & <Clean> \"App\" '1'".to_string(),
            ..Default::default()
        };
        assert_eq!(debug_cfg.profile_dir_name(), "debug");
        assert_eq!(
            default_bundle_root(Path::new("/ws/repo")),
            PathBuf::from("/ws/repo/target/bundle/Rusmit.app")
        );

        let ws_root = find_workspace_root().expect("workspace root");
        let home_dir = std::env::var_os("HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/Users/test"));
        assert!(is_safe_bundle_output_path(Path::new(
            "target/bundle/Rusmit.app"
        )));
        assert!(is_safe_bundle_output_path(
            &std::env::temp_dir().join("Rusmit.app")
        ));
        for unsafe_p in [
            Path::new("/"),
            home_dir.as_path(),
            ws_root.as_path(),
            Path::new("/Applications/Rusmit.app"),
            Path::new("crates/rusmit-gpui/NotTargetOutput"),
        ] {
            assert!(
                !is_safe_bundle_output_path(unsafe_p),
                "accepted unsafe output path {}",
                unsafe_p.display()
            );
        }

        let plist = generate_info_plist(&debug_cfg);
        assert!(plist.contains("Rusmit &amp; &lt;Clean&gt; &quot;App&quot; &apos;1&apos;"));
        for req in [
            "<key>CFBundleName</key>",
            "<key>CFBundleIdentifier</key>",
            "<string>dev.rusmit.app</string>",
            "<key>CFBundleExecutable</key>",
            "<key>CFBundleIconFile</key>",
            "<string>APPL</string>",
            "<key>LSMinimumSystemVersion</key>",
        ] {
            assert!(plist.contains(req), "missing {req}");
        }
        for scheme in ALLOWED_URL_SCHEMES {
            assert!(plist.contains(&format!("<string>{scheme}</string>")));
        }
        let lower = plist.to_ascii_lowercase();
        for forbidden in forbidden_bundle_patterns() {
            assert!(!lower.contains(&forbidden.to_ascii_lowercase()));
        }
    }

    #[test]
    fn icon_rgba_png_chunks_and_icns_container_validation() {
        assert!(render_cleanroom_icon_rgba(0).is_empty());
        let rgba = render_cleanroom_icon_rgba(64);
        assert_eq!(rgba.len(), 64 * 64 * 4);
        assert_eq!(rgba[3], 0);
        let center_alpha = rgba[((32 * 64 + 32) * 4) + 3];
        assert_eq!(center_alpha, 255);

        let png = encode_rgba_png(64, 64, &rgba);
        assert_eq!(&png[0..8], &[137, 80, 78, 71, 13, 10, 26, 10]);
        let mut pos = 8usize;
        let mut chunk_names = Vec::new();
        let mut idat_bytes = Vec::new();
        while pos < png.len() {
            let len =
                u32::from_be_bytes([png[pos], png[pos + 1], png[pos + 2], png[pos + 3]]) as usize;
            let ctype = [png[pos + 4], png[pos + 5], png[pos + 6], png[pos + 7]];
            let payload = &png[pos + 8..pos + 8 + len];
            let stored_crc = u32::from_be_bytes([
                png[pos + 8 + len],
                png[pos + 9 + len],
                png[pos + 10 + len],
                png[pos + 11 + len],
            ]);
            let mut crc_in = Vec::with_capacity(4 + len);
            crc_in.extend_from_slice(&ctype);
            crc_in.extend_from_slice(payload);
            assert_eq!(crc32(&crc_in), stored_crc);
            if &ctype == b"IDAT" {
                idat_bytes.extend_from_slice(payload);
            }
            chunk_names.push(ctype);
            pos += 12 + len;
        }
        assert_eq!(chunk_names, vec![*b"IHDR", *b"IDAT", *b"IEND"]);

        use std::io::Read;
        let mut decoded = Vec::new();
        flate2::read::ZlibDecoder::new(idat_bytes.as_slice())
            .read_to_end(&mut decoded)
            .expect("inflate IDAT");
        assert_eq!(decoded.len(), (64 * 4 + 1) * 64);

        assert!(validate_icns_bytes(b"bad!").is_err());
        assert!(validate_icns_bytes(b"icns\x00\x00\x00\x20abcdefgh").is_err());

        let tmp = TempDirGuard::new("rusmit_icns_test");
        let icns_path = tmp.path().join("AppIcon.icns");
        let written = write_cleanroom_icns(&icns_path).expect("write cleanroom icns");
        assert!(written > 1024);
        let bytes = fs::read(&icns_path).expect("read icns");
        assert_eq!(&bytes[0..4], b"icns");
        let tags = validate_icns_bytes(&bytes).expect("validate icns");
        for expected_tag in [
            b"ic07", b"ic08", b"ic09", b"ic10", b"ic11", b"ic12", b"ic13", b"ic14",
        ] {
            assert!(tags.contains(expected_tag));
        }
        assert!(write_cleanroom_icns(Path::new("/Applications/Forbidden.icns")).is_err());
    }

    #[test]
    fn assemble_bundle_from_dummy_binary_and_verify_cleanroom() {
        let tmp = TempDirGuard::new("rusmit_bundle_test");
        let probe = write_atomic_staging_probe(tmp.path(), "probe.txt", b"ok").expect("probe");
        assert!(probe.is_file());

        let dummy_bin = tmp.path().join("rusmit");
        fs::write(&dummy_bin, b"#!/bin/sh\necho cleanroom-smoke-ok\nexit 0\n")
            .expect("write dummy executable");
        set_executable_permissions(&dummy_bin).expect("chmod dummy");

        let unsafe_cfg = BundleConfig {
            output_dir: PathBuf::from("/Applications/ForbiddenRusmit.app"),
            ..Default::default()
        };
        assert!(assemble_bundle_from_binary(&dummy_bin, &unsafe_cfg).is_err());
        assert!(
            assemble_bundle_from_binary(&tmp.path().join("missing_bin"), &BundleConfig::default())
                .is_err()
        );

        let bundle_out = tmp.path().join("Rusmit.app");
        let cfg = BundleConfig {
            output_dir: bundle_out.clone(),
            ..Default::default()
        };
        let assembled = assemble_bundle_from_binary(&dummy_bin, &cfg).expect("assemble bundle");
        assert_eq!(assembled, bundle_out);

        let audit = verify_bundle_cleanroom(&assembled).expect("verify bundle cleanroom");
        assert!(
            audit.clean
                && audit.info_plist_valid
                && audit.executable_present
                && audit.icon_present
                && audit.icon_valid_icns
        );
        assert_eq!((audit.nib_count, audit.car_count), (0, 0));
        assert!(audit.forbidden_hits.is_empty());

        run_bundle_smoke_exit(&assembled, DEFAULT_EXECUTABLE_NAME).expect("dummy smoke exit");

        fs::write(assembled.join("Contents/Resources/Leak.nib"), b"nib").expect("write nib");
        assert!(verify_bundle_cleanroom(&assembled).is_err());
    }
}
