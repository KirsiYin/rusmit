use crate::ui::theme::{render_icon, IconKind, ThemePalette};
use crate::ui::widgets::{
    render_badge, render_button, render_icon_button, render_toggle_switch, ButtonVariant,
};
use crate::ui::RootWindowView;
use gpui::{div, prelude::*, px, AnyElement, ClipboardItem, Context, Window};
use rusmit_core::TranscriptDirection;

pub fn render_transcript_drawer(
    view: &mut RootWindowView,
    palette: ThemePalette,
    _window: &mut Window,
    cx: &mut Context<RootWindowView>,
) -> AnyElement {
    let model = &view.state.transcript_drawer;
    if !model.open {
        return div().into_any_element();
    }

    let entries: Vec<_> = model.filtered_entries().into_iter().cloned().collect();
    let total_count = model.entries.len();
    let filter_dir = model.filter_direction;
    let auto_scroll = model.auto_scroll;

    let view_ent_refresh = cx.entity();
    let view_ent_clear = cx.entity();
    let view_ent_export = cx.entity();
    let view_ent_close = cx.entity();

    div()
        .id("transcript-drawer")
        .w_full()
        .h(px(210.))
        .flex_none()
        .bg(palette.surface_alt_bg)
        .border_t_1()
        .border_color(palette.border)
        .flex()
        .flex_col()
        // Header bar
        .child(
            div()
                .w_full()
                .min_h(px(34.))
                .px(px(10.))
                .py(px(4.))
                .flex_none()
                .bg(palette.toolbar_bg)
                .border_b_1()
                .border_color(palette.border_subtle)
                .flex()
                .flex_row()
                .flex_wrap()
                .items_center()
                .justify_between()
                .gap(px(8.))
                .child(
                    div()
                        .flex()
                        .flex_wrap()
                        .items_center()
                        .gap(px(8.))
                        .child(render_icon(IconKind::Transcript, 14.0, palette.accent))
                        .child(
                            div()
                                .text_xs()
                                .font_weight(gpui::FontWeight::SEMIBOLD)
                                .text_color(palette.text_primary)
                                .child(format!("Transcript ({total_count})")),
                        )
                        .children(
                            [
                                (None, "All"),
                                (Some(TranscriptDirection::Outgoing), "Client → Server"),
                                (Some(TranscriptDirection::Incoming), "Server → Client"),
                                (Some(TranscriptDirection::System), "System"),
                            ]
                            .into_iter()
                            .enumerate()
                            .map(|(ix, (dir, lbl))| {
                                let active = filter_dir == dir;
                                div()
                                    .id(("tr-dir", ix))
                                    .px(px(7.))
                                    .py(px(2.))
                                    .rounded(px(10.))
                                    .bg(if active {
                                        palette.accent
                                    } else {
                                        palette.badge_bg
                                    })
                                    .text_xs()
                                    .text_color(if active {
                                        palette.text_on_accent
                                    } else {
                                        palette.text_secondary
                                    })
                                    .cursor_pointer()
                                    .on_click(cx.listener(move |v, _, _, cx| {
                                        v.state.transcript_drawer.filter_direction = dir;
                                        cx.notify();
                                    }))
                                    .child(lbl)
                            }),
                        ),
                )
                .child(
                    div()
                        .flex()
                        .flex_wrap()
                        .items_center()
                        .gap(px(6.))
                        .child(
                            div()
                                .w(px(160.))
                                .flex()
                                .items_center()
                                .child(view.inputs.transcript_filter.clone()),
                        )
                        .child(render_toggle_switch(
                            "tr-autoscroll",
                            "Auto-scroll",
                            auto_scroll,
                            palette,
                            {
                                let view_ent = cx.entity();
                                move |_, cx| {
                                    view_ent.update(cx, |v, cx| {
                                        v.state.transcript_drawer.auto_scroll =
                                            !v.state.transcript_drawer.auto_scroll;
                                        cx.notify();
                                    });
                                }
                            },
                        ))
                        .child(render_button(
                            "tr-refresh-btn",
                            "Refresh",
                            ButtonVariant::Secondary,
                            false,
                            palette,
                            move |_, cx| {
                                view_ent_refresh.update(cx, |v, cx| {
                                    v.refresh_transcript_entries(cx);
                                });
                            },
                        ))
                        .child(render_button(
                            "tr-export-btn",
                            "Copy Log",
                            ButtonVariant::Secondary,
                            entries.is_empty(),
                            palette,
                            move |_, cx| {
                                view_ent_export.update(cx, |v, cx| {
                                    let text = v.state.transcript_drawer.export_text();
                                    cx.write_to_clipboard(ClipboardItem::new_string(text));
                                    v.set_status("Copied transcript to clipboard", false);
                                });
                            },
                        ))
                        .child(render_button(
                            "tr-clear-btn",
                            "Clear",
                            ButtonVariant::Secondary,
                            total_count == 0,
                            palette,
                            move |_, cx| {
                                view_ent_clear.update(cx, |v, cx| {
                                    v.clear_transcript_log(cx);
                                });
                            },
                        ))
                        .child(render_icon_button(
                            "tr-close-btn",
                            IconKind::Close,
                            false,
                            palette,
                            move |_, cx| {
                                view_ent_close.update(cx, |v, cx| {
                                    v.state.transcript_drawer.open = false;
                                    cx.notify();
                                });
                            },
                        )),
                ),
        )
        // Log rows
        .child(
            div()
                .id("transcript-scroll")
                .w_full()
                .flex_1()
                .min_h_0()
                .overflow_y_scroll()
                .p(px(8.))
                .bg(palette.surface_bg)
                .flex()
                .flex_col()
                .gap(px(3.))
                .when(entries.is_empty(), |d| {
                    d.child(
                        div()
                            .p(px(12.))
                            .text_xs()
                            .text_color(palette.text_muted)
                            .child("No protocol transcript events yet."),
                    )
                })
                .children(entries.into_iter().enumerate().map(|(ix, entry)| {
                    let (dir_lbl, dir_color) = match entry.direction {
                        TranscriptDirection::Outgoing => ("→ OUT", palette.accent),
                        TranscriptDirection::Incoming => ("← IN", palette.success),
                        TranscriptDirection::System => ("• SYS", palette.text_muted),
                    };
                    div()
                        .id(("tr-entry", ix))
                        .px(px(6.))
                        .py(px(2.))
                        .rounded(px(4.))
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap(px(8.))
                        .child(
                            div()
                                .text_xs()
                                .text_color(palette.text_muted)
                                .child(entry.timestamp_utc.format("%H:%M:%S").to_string()),
                        )
                        .child(render_badge(dir_lbl, dir_color.opacity(0.15), dir_color))
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .text_xs()
                                .text_color(palette.text_primary)
                                .child(entry.text),
                        )
                })),
        )
        .into_any_element()
}
