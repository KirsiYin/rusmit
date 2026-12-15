#![cfg(feature = "gpui-native")]

use rusmit_gpui::ui::gpui::{point, px, size};
use rusmit_gpui::ui::theme::ThemePalette;
use rusmit_gpui::ui::widgets::{
    CONTEXT_MENU_CHROME_HEIGHT_PX, CONTEXT_MENU_ITEM_HEIGHT_PX, CONTEXT_MENU_SEPARATOR_HEIGHT_PX,
    CONTEXT_MENU_VIEWPORT_MARGIN_PX, compute_context_menu_bounds, format_eta_seconds,
    format_transfer_bytes, render_progress_bar,
};
use rusmit_gpui::{JobByteProgress, ThemeMode};
use std::process::Command;

#[test]
fn ui_layout_context_menu_progress_formatters_and_theme_palettes() {
    // 1. Context menu viewport clamping (standard 1240x752, compact 640x360, and top-left origin)
    let (items, seps) = (14usize, 5usize);
    let rendered_h = (items as f32 * CONTEXT_MENU_ITEM_HEIGHT_PX)
        + (seps as f32 * CONTEXT_MENU_SEPARATOR_HEIGHT_PX)
        + CONTEXT_MENU_CHROME_HEIGHT_PX;

    let (left, top, width, max_h) = compute_context_menu_bounds(
        point(px(1180.0), px(720.0)),
        size(px(1240.0), px(752.0)),
        items,
        seps,
    );
    assert!(left + width <= 1240.0 - CONTEXT_MENU_VIEWPORT_MARGIN_PX + 0.1);
    assert!(top + rendered_h <= 752.0 - CONTEXT_MENU_VIEWPORT_MARGIN_PX + 0.1);
    assert!(max_h >= rendered_h);

    let (_sx, stop, _sw, smax_h) = compute_context_menu_bounds(
        point(px(300.0), px(340.0)),
        size(px(640.0), px(360.0)),
        items,
        seps,
    );
    assert!(stop >= 0.0 && stop + smax_h <= 360.0 - CONTEXT_MENU_VIEWPORT_MARGIN_PX + 0.1);

    let (ox, oy, _, _) =
        compute_context_menu_bounds(point(px(2.0), px(2.0)), size(px(1024.0), px(768.0)), 4, 1);
    assert!(ox >= CONTEXT_MENU_VIEWPORT_MARGIN_PX - 0.1);
    assert!(oy >= CONTEXT_MENU_VIEWPORT_MARGIN_PX - 0.1);

    // 2. Transfer byte/ETA formatters & progress bar states
    assert_eq!(format_transfer_bytes(512), "512 B");
    assert_eq!(format_transfer_bytes(2048), "2.0 KiB");
    assert_eq!(format_transfer_bytes(5 * 1024 * 1024), "5.0 MiB");
    assert_eq!(format_transfer_bytes(2 * 1024 * 1024 * 1024), "2.00 GiB");
    assert_eq!(format_eta_seconds(0, 1024), None);
    assert_eq!(format_eta_seconds(1024, 0), None);
    assert_eq!(format_eta_seconds(4500, 1000).as_deref(), Some("~5s left"));
    assert_eq!(
        format_eta_seconds(125_000, 1000).as_deref(),
        Some("~2m 5s left")
    );
    assert_eq!(
        format_eta_seconds(7_320_000, 1000).as_deref(),
        Some("~2h 2m left")
    );

    let known_prog = JobByteProgress {
        bytes_transferred: 256,
        total_bytes: Some(1024),
        bytes_per_second: 128,
    };
    let unknown_prog = JobByteProgress {
        bytes_transferred: 256,
        total_bytes: None,
        bytes_per_second: 128,
    };
    assert_eq!(known_prog.fraction(), Some(0.25));
    assert_eq!(unknown_prog.fraction(), None);

    // 3. All 4 ThemePalette surfaces + progress bar element variants
    let light = ThemePalette::for_mode(ThemeMode::Light, None);
    let dark = ThemePalette::for_mode(ThemeMode::Dark, None);
    let hc = ThemePalette::high_contrast();
    let sys_headless = ThemePalette::for_mode(ThemeMode::System, None);
    assert!(!light.is_dark && !sys_headless.is_dark);
    assert!(dark.is_dark && hc.is_dark);
    assert_ne!(light.input_bg, dark.input_bg);
    assert_ne!(dark.window_bg, hc.window_bg);
    assert_ne!(light.text_primary, dark.text_primary);

    for frac in [Some(0.0), known_prog.fraction(), Some(1.0), None] {
        let _bar = render_progress_bar(frac, dark.accent, dark.border_subtle, 6.0);
    }
}

#[test]
fn gpui_window_renders_full_width_inputs_and_syncs_dark_light_palettes() {
    let bin = env!("CARGO_BIN_EXE_rusmit");
    let output = Command::new(bin)
        .arg("--isolated")
        .arg("--smoke-ui-audit")
        .env("RUSMIT_ISOLATED", "1")
        .output()
        .expect("launch rusmit --smoke-ui-audit");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "rusmit --smoke-ui-audit failed (status {:?}):\nstdout:\n{stdout}\nstderr:\n{stderr}",
        output.status.code()
    );
    assert!(
        stdout.contains("UI_AUDIT_OK") && stdout.contains("failures=0"),
        "unexpected --smoke-ui-audit stdout:\n{stdout}\nstderr:\n{stderr}"
    );
}
