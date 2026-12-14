#![cfg(feature = "gpui-native")]

use rusmit_gpui::ui::gpui::{point, px, size};
use rusmit_gpui::ui::theme::ThemePalette;
use rusmit_gpui::ui::widgets::{
    compute_context_menu_bounds, CONTEXT_MENU_CHROME_HEIGHT_PX, CONTEXT_MENU_ITEM_HEIGHT_PX,
    CONTEXT_MENU_SEPARATOR_HEIGHT_PX, CONTEXT_MENU_VIEWPORT_MARGIN_PX,
};
use std::process::Command;

#[test]
fn context_menu_keeps_bottom_delete_item_strictly_inside_viewport() {
    // Remote pane context menu has 14 items (including Send Raw Command... and Delete) + 5 separators
    let items = 14usize;
    let seps = 5usize;
    let rendered_h = (items as f32 * CONTEXT_MENU_ITEM_HEIGHT_PX)
        + (seps as f32 * CONTEXT_MENU_SEPARATOR_HEIGHT_PX)
        + CONTEXT_MENU_CHROME_HEIGHT_PX;

    // Right-clicking near the bottom-right corner of a 1240x752 content viewport
    let (left, top, width, max_h) = compute_context_menu_bounds(
        point(px(1180.0), px(720.0)),
        size(px(1240.0), px(752.0)),
        items,
        seps,
    );
    assert!(left + width <= 1240.0 - CONTEXT_MENU_VIEWPORT_MARGIN_PX + 0.1);
    assert!(
        top + rendered_h <= 752.0 - CONTEXT_MENU_VIEWPORT_MARGIN_PX + 0.1,
        "bottom Delete item overflowed viewport: top={top}, rendered_h={rendered_h}"
    );
    assert!(max_h >= rendered_h);

    // Even in a compact 360px-tall split window, max_h caps the card inside viewport for scrolling
    let (_sx, stop, _sw, smax_h) = compute_context_menu_bounds(
        point(px(300.0), px(340.0)),
        size(px(640.0), px(360.0)),
        items,
        seps,
    );
    assert!(stop >= 0.0);
    assert!(
        stop + smax_h <= 360.0 - CONTEXT_MENU_VIEWPORT_MARGIN_PX + 0.1,
        "compact viewport card exceeded bounds: top={stop}, max_h={smax_h}"
    );
}

#[test]
fn theme_palettes_have_distinct_light_and_dark_surfaces() {
    let light = ThemePalette::light();
    let dark = ThemePalette::dark();
    assert!(!light.is_dark);
    assert!(dark.is_dark);
    assert_ne!(light.input_bg, dark.input_bg);
    assert_ne!(light.elevated_bg, dark.elevated_bg);
    assert_ne!(light.text_primary, dark.text_primary);
    assert_ne!(light.border, dark.border);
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
