use crate::state::ThemeMode;
use gpui::{
    canvas, div, point, prelude::*, px, rgb, rgba, AnyElement, Bounds, Hsla, PathBuilder, Pixels,
    Point, Window,
};

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ThemePalette {
    pub is_dark: bool,
    pub window_bg: Hsla,
    pub sidebar_bg: Hsla,
    pub toolbar_bg: Hsla,
    pub surface_bg: Hsla,
    pub surface_alt_bg: Hsla,
    pub card_bg: Hsla,
    pub elevated_bg: Hsla,
    pub input_bg: Hsla,
    pub border: Hsla,
    pub border_subtle: Hsla,
    pub focus_ring: Hsla,
    pub text_primary: Hsla,
    pub text_secondary: Hsla,
    pub text_muted: Hsla,
    pub text_on_accent: Hsla,
    pub accent: Hsla,
    pub accent_hover: Hsla,
    pub accent_soft: Hsla,
    pub selection_bg: Hsla,
    pub selection_inactive_bg: Hsla,
    pub success: Hsla,
    pub success_soft: Hsla,
    pub warning: Hsla,
    pub warning_soft: Hsla,
    pub danger: Hsla,
    pub danger_soft: Hsla,
    pub badge_bg: Hsla,
    pub overlay_scrim: Hsla,
    pub folder_tint: Hsla,
    pub file_tint: Hsla,
    pub remote_tint: Hsla,
}

impl ThemePalette {
    pub fn light() -> Self {
        Self {
            is_dark: false,
            window_bg: rgb(0xf5f5f7).into(),
            sidebar_bg: rgb(0xeceef2).into(),
            toolbar_bg: rgb(0xf7f8fa).into(),
            surface_bg: rgb(0xffffff).into(),
            surface_alt_bg: rgb(0xf8f9fb).into(),
            card_bg: rgb(0xffffff).into(),
            elevated_bg: rgb(0xffffff).into(),
            input_bg: rgb(0xffffff).into(),
            border: rgb(0xd4d7dd).into(),
            border_subtle: rgb(0xe7e9ee).into(),
            focus_ring: rgba(0x007aff66).into(),
            text_primary: rgb(0x1d1d1f).into(),
            text_secondary: rgb(0x52565e).into(),
            text_muted: rgb(0x868a93).into(),
            text_on_accent: rgb(0xffffff).into(),
            accent: rgb(0x0a66ff).into(),
            accent_hover: rgb(0x0052d9).into(),
            accent_soft: rgba(0x0a66ff1a).into(),
            selection_bg: rgba(0x0a66ff26).into(),
            selection_inactive_bg: rgba(0x868a9322).into(),
            success: rgb(0x1d8f4e).into(),
            success_soft: rgba(0x1d8f4e1a).into(),
            warning: rgb(0xc47b00).into(),
            warning_soft: rgba(0xc47b001a).into(),
            danger: rgb(0xd93025).into(),
            danger_soft: rgba(0xd930251a).into(),
            badge_bg: rgb(0xe5e8ee).into(),
            overlay_scrim: rgba(0x0f172a55).into(),
            folder_tint: rgb(0x2d8cf0).into(),
            file_tint: rgb(0x6e7681).into(),
            remote_tint: rgb(0x0f9d8a).into(),
        }
    }

    pub fn dark() -> Self {
        Self {
            is_dark: true,
            window_bg: rgb(0x1e2024).into(),
            sidebar_bg: rgb(0x24272c).into(),
            toolbar_bg: rgb(0x282b31).into(),
            surface_bg: rgb(0x1b1d21).into(),
            surface_alt_bg: rgb(0x212429).into(),
            card_bg: rgb(0x262930).into(),
            elevated_bg: rgb(0x2c3038).into(),
            input_bg: rgb(0x1c1f26).into(),
            border: rgb(0x434956).into(),
            border_subtle: rgb(0x2d3139).into(),
            focus_ring: rgba(0x3b82f688).into(),
            text_primary: rgb(0xf1f3f5).into(),
            text_secondary: rgb(0xb0b7c3).into(),
            text_muted: rgb(0x7c8492).into(),
            text_on_accent: rgb(0xffffff).into(),
            accent: rgb(0x3b82f6).into(),
            accent_hover: rgb(0x2563eb).into(),
            accent_soft: rgba(0x3b82f626).into(),
            selection_bg: rgba(0x3b82f638).into(),
            selection_inactive_bg: rgba(0x7c849228).into(),
            success: rgb(0x34d399).into(),
            success_soft: rgba(0x34d39922).into(),
            warning: rgb(0xfbbf24).into(),
            warning_soft: rgba(0xfbbf2422).into(),
            danger: rgb(0xf87171).into(),
            danger_soft: rgba(0xf8717122).into(),
            badge_bg: rgb(0x333842).into(),
            overlay_scrim: rgba(0x00000078).into(),
            folder_tint: rgb(0x60a5fa).into(),
            file_tint: rgb(0x9ca3af).into(),
            remote_tint: rgb(0x2dd4bf).into(),
        }
    }

    pub fn for_mode(mode: ThemeMode, window: Option<&Window>) -> Self {
        match mode {
            ThemeMode::Light => Self::light(),
            ThemeMode::Dark => Self::dark(),
            ThemeMode::System => {
                if let Some(w) = window {
                    match w.appearance() {
                        gpui::WindowAppearance::Dark | gpui::WindowAppearance::VibrantDark => {
                            Self::dark()
                        }
                        _ => Self::light(),
                    }
                } else {
                    Self::light()
                }
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IconKind {
    Folder,
    File,
    Symlink,
    Server,
    Cloud,
    Lock,
    Key,
    Refresh,
    Back,
    Forward,
    Up,
    Split,
    Single,
    IconMode,
    ListMode,
    ColumnMode,
    GalleryMode,
    Connect,
    Sync,
    Activity,
    Transcript,
    Search,
    Settings,
    Close,
    Check,
    Warning,
    Error,
    Info,
    Plus,
    Minus,
    Trash,
    Edit,
    Eye,
    Terminal,
    Sidebar,
    Link,
    Download,
    Upload,
}

/// Renders a crisp, clean-room vector icon using GPUI PathBuilder primitives.
/// Zero external `.icns`, `.nib`, or `.car` assets are referenced.
pub fn render_icon(kind: IconKind, size_px: f32, color: Hsla) -> AnyElement {
    let icon_size = px(size_px);
    div()
        .w(icon_size)
        .h(icon_size)
        .flex_none()
        .child(
            canvas(
                move |_bounds, _window, _cx| {},
                move |bounds: Bounds<Pixels>, _, window, _cx| {
                    paint_icon(kind, bounds, color, window);
                },
            )
            .size_full(),
        )
        .into_any_element()
}

fn pt(bounds: Bounds<Pixels>, nx: f32, ny: f32) -> Point<Pixels> {
    point(
        bounds.origin.x + bounds.size.width * nx,
        bounds.origin.y + bounds.size.height * ny,
    )
}

fn stroke_line(window: &mut Window, a: Point<Pixels>, b: Point<Pixels>, width: f32, color: Hsla) {
    let mut pb = PathBuilder::stroke(px(width));
    pb.move_to(a);
    pb.line_to(b);
    if let Ok(path) = pb.build() {
        window.paint_path(path, color);
    }
}

fn stroke_rect(
    window: &mut Window,
    bounds: Bounds<Pixels>,
    rect: [f32; 4],
    width: f32,
    color: Hsla,
) {
    let [x0, y0, x1, y1] = rect;
    let mut pb = PathBuilder::stroke(px(width));
    pb.move_to(pt(bounds, x0, y0));
    pb.line_to(pt(bounds, x1, y0));
    pb.line_to(pt(bounds, x1, y1));
    pb.line_to(pt(bounds, x0, y1));
    pb.close();
    if let Ok(path) = pb.build() {
        window.paint_path(path, color);
    }
}

fn fill_rect(
    window: &mut Window,
    bounds: Bounds<Pixels>,
    x0: f32,
    y0: f32,
    x1: f32,
    y1: f32,
    color: Hsla,
) {
    let mut pb = PathBuilder::fill();
    pb.move_to(pt(bounds, x0, y0));
    pb.line_to(pt(bounds, x1, y0));
    pb.line_to(pt(bounds, x1, y1));
    pb.line_to(pt(bounds, x0, y1));
    pb.close();
    if let Ok(path) = pb.build() {
        window.paint_path(path, color);
    }
}

fn paint_icon(kind: IconKind, b: Bounds<Pixels>, color: Hsla, window: &mut Window) {
    let sw = (f32::from(b.size.width) * 0.1).clamp(1.2, 2.2);
    match kind {
        IconKind::Folder => {
            let mut pb = PathBuilder::fill();
            pb.move_to(pt(b, 0.10, 0.22));
            pb.line_to(pt(b, 0.42, 0.22));
            pb.line_to(pt(b, 0.50, 0.32));
            pb.line_to(pt(b, 0.90, 0.32));
            pb.line_to(pt(b, 0.90, 0.82));
            pb.line_to(pt(b, 0.10, 0.82));
            pb.close();
            if let Ok(path) = pb.build() {
                window.paint_path(path, color.opacity(0.88));
            }
        }
        IconKind::File => {
            let mut pb = PathBuilder::stroke(px(sw));
            pb.move_to(pt(b, 0.22, 0.12));
            pb.line_to(pt(b, 0.62, 0.12));
            pb.line_to(pt(b, 0.78, 0.28));
            pb.line_to(pt(b, 0.78, 0.88));
            pb.line_to(pt(b, 0.22, 0.88));
            pb.close();
            if let Ok(path) = pb.build() {
                window.paint_path(path, color);
            }
            stroke_line(
                window,
                pt(b, 0.34, 0.48),
                pt(b, 0.66, 0.48),
                sw * 0.85,
                color,
            );
            stroke_line(
                window,
                pt(b, 0.34, 0.64),
                pt(b, 0.66, 0.64),
                sw * 0.85,
                color,
            );
        }
        IconKind::Symlink => {
            stroke_rect(window, b, [0.16, 0.18, 0.84, 0.84], sw, color);
            stroke_line(window, pt(b, 0.32, 0.68), pt(b, 0.70, 0.30), sw, color);
            stroke_line(window, pt(b, 0.46, 0.30), pt(b, 0.70, 0.30), sw, color);
            stroke_line(window, pt(b, 0.70, 0.30), pt(b, 0.70, 0.54), sw, color);
        }
        IconKind::Server => {
            stroke_rect(window, b, [0.14, 0.18, 0.86, 0.44], sw, color);
            stroke_rect(window, b, [0.14, 0.56, 0.86, 0.82], sw, color);
            fill_rect(window, b, 0.24, 0.28, 0.32, 0.34, color);
            fill_rect(window, b, 0.24, 0.66, 0.32, 0.72, color);
        }
        IconKind::Cloud => {
            let mut pb = PathBuilder::stroke(px(sw));
            pb.move_to(pt(b, 0.24, 0.72));
            pb.line_to(pt(b, 0.78, 0.72));
            pb.line_to(pt(b, 0.86, 0.58));
            pb.line_to(pt(b, 0.74, 0.44));
            pb.line_to(pt(b, 0.62, 0.30));
            pb.line_to(pt(b, 0.42, 0.32));
            pb.line_to(pt(b, 0.30, 0.46));
            pb.line_to(pt(b, 0.18, 0.56));
            pb.close();
            if let Ok(path) = pb.build() {
                window.paint_path(path, color);
            }
        }
        IconKind::Lock => {
            stroke_rect(window, b, [0.22, 0.46, 0.78, 0.86], sw, color);
            let mut pb = PathBuilder::stroke(px(sw));
            pb.move_to(pt(b, 0.34, 0.46));
            pb.line_to(pt(b, 0.34, 0.26));
            pb.line_to(pt(b, 0.66, 0.26));
            pb.line_to(pt(b, 0.66, 0.46));
            if let Ok(path) = pb.build() {
                window.paint_path(path, color);
            }
        }
        IconKind::Key => {
            stroke_rect(window, b, [0.14, 0.34, 0.44, 0.64], sw, color);
            stroke_line(window, pt(b, 0.44, 0.49), pt(b, 0.88, 0.49), sw, color);
            stroke_line(window, pt(b, 0.72, 0.49), pt(b, 0.72, 0.64), sw, color);
            stroke_line(window, pt(b, 0.86, 0.49), pt(b, 0.86, 0.64), sw, color);
        }
        IconKind::Refresh => {
            let mut pb = PathBuilder::stroke(px(sw));
            pb.move_to(pt(b, 0.78, 0.34));
            pb.line_to(pt(b, 0.50, 0.20));
            pb.line_to(pt(b, 0.22, 0.38));
            pb.line_to(pt(b, 0.22, 0.66));
            pb.line_to(pt(b, 0.50, 0.82));
            pb.line_to(pt(b, 0.78, 0.66));
            if let Ok(path) = pb.build() {
                window.paint_path(path, color);
            }
            stroke_line(window, pt(b, 0.64, 0.34), pt(b, 0.82, 0.34), sw, color);
            stroke_line(window, pt(b, 0.78, 0.18), pt(b, 0.78, 0.36), sw, color);
        }
        IconKind::Back => {
            stroke_line(window, pt(b, 0.66, 0.22), pt(b, 0.34, 0.50), sw, color);
            stroke_line(window, pt(b, 0.34, 0.50), pt(b, 0.66, 0.78), sw, color);
        }
        IconKind::Forward => {
            stroke_line(window, pt(b, 0.34, 0.22), pt(b, 0.66, 0.50), sw, color);
            stroke_line(window, pt(b, 0.66, 0.50), pt(b, 0.34, 0.78), sw, color);
        }
        IconKind::Up => {
            stroke_line(window, pt(b, 0.50, 0.78), pt(b, 0.50, 0.22), sw, color);
            stroke_line(window, pt(b, 0.26, 0.44), pt(b, 0.50, 0.22), sw, color);
            stroke_line(window, pt(b, 0.74, 0.44), pt(b, 0.50, 0.22), sw, color);
        }
        IconKind::Split => {
            stroke_rect(window, b, [0.12, 0.18, 0.88, 0.82], sw, color);
            stroke_line(window, pt(b, 0.50, 0.18), pt(b, 0.50, 0.82), sw, color);
        }
        IconKind::Single => {
            stroke_rect(window, b, [0.16, 0.18, 0.84, 0.82], sw, color);
        }
        IconKind::IconMode => {
            fill_rect(window, b, 0.16, 0.16, 0.44, 0.44, color);
            fill_rect(window, b, 0.56, 0.16, 0.84, 0.44, color);
            fill_rect(window, b, 0.16, 0.56, 0.44, 0.84, color);
            fill_rect(window, b, 0.56, 0.56, 0.84, 0.84, color);
        }
        IconKind::ListMode => {
            stroke_line(window, pt(b, 0.16, 0.26), pt(b, 0.84, 0.26), sw, color);
            stroke_line(window, pt(b, 0.16, 0.50), pt(b, 0.84, 0.50), sw, color);
            stroke_line(window, pt(b, 0.16, 0.74), pt(b, 0.84, 0.74), sw, color);
        }
        IconKind::ColumnMode => {
            stroke_rect(window, b, [0.12, 0.18, 0.88, 0.82], sw, color);
            stroke_line(window, pt(b, 0.37, 0.18), pt(b, 0.37, 0.82), sw, color);
            stroke_line(window, pt(b, 0.63, 0.18), pt(b, 0.63, 0.82), sw, color);
        }
        IconKind::GalleryMode => {
            stroke_rect(window, b, [0.18, 0.18, 0.82, 0.62], sw, color);
            fill_rect(window, b, 0.18, 0.72, 0.34, 0.84, color);
            fill_rect(window, b, 0.42, 0.72, 0.58, 0.84, color);
            fill_rect(window, b, 0.66, 0.72, 0.82, 0.84, color);
        }
        IconKind::Connect => {
            stroke_line(window, pt(b, 0.16, 0.50), pt(b, 0.42, 0.50), sw, color);
            stroke_line(window, pt(b, 0.58, 0.50), pt(b, 0.84, 0.50), sw, color);
            stroke_rect(window, b, [0.38, 0.30, 0.62, 0.70], sw, color);
        }
        IconKind::Sync => {
            stroke_line(window, pt(b, 0.20, 0.36), pt(b, 0.80, 0.36), sw, color);
            stroke_line(window, pt(b, 0.64, 0.22), pt(b, 0.80, 0.36), sw, color);
            stroke_line(window, pt(b, 0.80, 0.64), pt(b, 0.20, 0.64), sw, color);
            stroke_line(window, pt(b, 0.36, 0.78), pt(b, 0.20, 0.64), sw, color);
        }
        IconKind::Activity => {
            let mut pb = PathBuilder::stroke(px(sw));
            pb.move_to(pt(b, 0.12, 0.52));
            pb.line_to(pt(b, 0.30, 0.52));
            pb.line_to(pt(b, 0.42, 0.22));
            pb.line_to(pt(b, 0.58, 0.78));
            pb.line_to(pt(b, 0.70, 0.52));
            pb.line_to(pt(b, 0.88, 0.52));
            if let Ok(path) = pb.build() {
                window.paint_path(path, color);
            }
        }
        IconKind::Transcript | IconKind::Terminal => {
            stroke_rect(window, b, [0.14, 0.18, 0.86, 0.82], sw, color);
            stroke_line(window, pt(b, 0.26, 0.38), pt(b, 0.42, 0.50), sw, color);
            stroke_line(window, pt(b, 0.42, 0.50), pt(b, 0.26, 0.62), sw, color);
            stroke_line(window, pt(b, 0.48, 0.64), pt(b, 0.72, 0.64), sw, color);
        }
        IconKind::Search => {
            stroke_rect(window, b, [0.18, 0.18, 0.62, 0.62], sw, color);
            stroke_line(
                window,
                pt(b, 0.58, 0.58),
                pt(b, 0.84, 0.84),
                sw * 1.1,
                color,
            );
        }
        IconKind::Settings => {
            stroke_rect(window, b, [0.24, 0.24, 0.76, 0.76], sw, color);
            stroke_rect(window, b, [0.42, 0.42, 0.58, 0.58], sw, color);
        }
        IconKind::Close => {
            stroke_line(window, pt(b, 0.24, 0.24), pt(b, 0.76, 0.76), sw, color);
            stroke_line(window, pt(b, 0.76, 0.24), pt(b, 0.24, 0.76), sw, color);
        }
        IconKind::Check => {
            stroke_line(
                window,
                pt(b, 0.20, 0.54),
                pt(b, 0.42, 0.74),
                sw * 1.1,
                color,
            );
            stroke_line(
                window,
                pt(b, 0.42, 0.74),
                pt(b, 0.80, 0.26),
                sw * 1.1,
                color,
            );
        }
        IconKind::Warning => {
            let mut pb = PathBuilder::stroke(px(sw));
            pb.move_to(pt(b, 0.50, 0.16));
            pb.line_to(pt(b, 0.86, 0.82));
            pb.line_to(pt(b, 0.14, 0.82));
            pb.close();
            if let Ok(path) = pb.build() {
                window.paint_path(path, color);
            }
            stroke_line(window, pt(b, 0.50, 0.40), pt(b, 0.50, 0.62), sw, color);
            fill_rect(window, b, 0.47, 0.69, 0.53, 0.75, color);
        }
        IconKind::Error => {
            stroke_rect(window, b, [0.16, 0.16, 0.84, 0.84], sw, color);
            stroke_line(window, pt(b, 0.34, 0.34), pt(b, 0.66, 0.66), sw, color);
            stroke_line(window, pt(b, 0.66, 0.34), pt(b, 0.34, 0.66), sw, color);
        }
        IconKind::Info => {
            stroke_rect(window, b, [0.18, 0.18, 0.82, 0.82], sw, color);
            fill_rect(window, b, 0.46, 0.30, 0.54, 0.38, color);
            stroke_line(window, pt(b, 0.50, 0.46), pt(b, 0.50, 0.70), sw, color);
        }
        IconKind::Plus => {
            stroke_line(window, pt(b, 0.50, 0.20), pt(b, 0.50, 0.80), sw, color);
            stroke_line(window, pt(b, 0.20, 0.50), pt(b, 0.80, 0.50), sw, color);
        }
        IconKind::Minus => {
            stroke_line(window, pt(b, 0.20, 0.50), pt(b, 0.80, 0.50), sw, color);
        }
        IconKind::Trash => {
            stroke_line(window, pt(b, 0.20, 0.26), pt(b, 0.80, 0.26), sw, color);
            stroke_rect(window, b, [0.26, 0.26, 0.74, 0.84], sw, color);
            stroke_line(window, pt(b, 0.40, 0.16), pt(b, 0.60, 0.16), sw, color);
        }
        IconKind::Edit => {
            stroke_line(window, pt(b, 0.20, 0.80), pt(b, 0.72, 0.28), sw, color);
            stroke_line(window, pt(b, 0.20, 0.80), pt(b, 0.36, 0.80), sw, color);
        }
        IconKind::Eye => {
            stroke_rect(window, b, [0.16, 0.34, 0.84, 0.66], sw, color);
            fill_rect(window, b, 0.43, 0.43, 0.57, 0.57, color);
        }
        IconKind::Sidebar => {
            stroke_rect(window, b, [0.14, 0.18, 0.86, 0.82], sw, color);
            stroke_line(window, pt(b, 0.38, 0.18), pt(b, 0.38, 0.82), sw, color);
        }
        IconKind::Link => {
            stroke_rect(window, b, [0.16, 0.36, 0.52, 0.64], sw, color);
            stroke_rect(window, b, [0.48, 0.36, 0.84, 0.64], sw, color);
        }
        IconKind::Download => {
            stroke_line(window, pt(b, 0.50, 0.18), pt(b, 0.50, 0.68), sw, color);
            stroke_line(window, pt(b, 0.30, 0.48), pt(b, 0.50, 0.68), sw, color);
            stroke_line(window, pt(b, 0.70, 0.48), pt(b, 0.50, 0.68), sw, color);
            stroke_line(window, pt(b, 0.20, 0.82), pt(b, 0.80, 0.82), sw, color);
        }
        IconKind::Upload => {
            stroke_line(window, pt(b, 0.50, 0.70), pt(b, 0.50, 0.20), sw, color);
            stroke_line(window, pt(b, 0.30, 0.40), pt(b, 0.50, 0.20), sw, color);
            stroke_line(window, pt(b, 0.70, 0.40), pt(b, 0.50, 0.20), sw, color);
            stroke_line(window, pt(b, 0.20, 0.82), pt(b, 0.80, 0.82), sw, color);
        }
    }
}
